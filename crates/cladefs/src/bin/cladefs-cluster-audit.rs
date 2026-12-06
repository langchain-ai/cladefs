// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! End-of-branch cluster and host invariant auditor for RewindVM deterministic exploration
//! (board 15732).
//!
//! Two subcommands:
//! - `host`: runs locally inside a host VM (`host-a` / `host-b`) after the workload finishes:
//!   1. Scans `/tmp/logs/cladefsd.log` for panics, BUGGIFY violations, assertion failures, and
//!      fatal signals.
//!   2. Checks `/proc/<pid>/fd` against `--max-fds` for file-descriptor leaks.
//!   3. When `--check-drain-ms > 0`, sends `SIGTERM` to `cladefsd` and verifies it exits cleanly
//!      within the deadline (catching shutdown/drain wedges).
//!   4. Walks `--data-root` (`/data/cells`, `/data/jbod0`, `/data/jbod1`, `/data/ephemeral`) for
//!      post-drain on-disk metadata contradictions and re-scans `/tmp/logs/cladefsd.log` to catch
//!      any drop-time panics (such as `OpenCell::drop`).
//! - `cluster`: runs on `driver` after the workload finishes:
//!   1. Reads `--model` JSON (if present) and fetches live bucket keys from `--s3` via
//!      `GET /_audit/keys?bucket=<bucket>` (falling back to unsigned S3 ListObjectsV2
//!      `GET /<bucket>?list-type=2` XML parsing on 404). Verifies every live, non-ephemeral cell
//!      with `expected_min_commits > 0` still has its `head` and objects in S3.
//!   2. Invokes `cladefs-cluster-audit host` on each host in `--hosts` over `chaos-agent`'s TCP
//!      `EXEC` protocol and propagates any host failure immediately via `always_fail`.
//!   3. Emits `bucket_cell::buggify::probe("cluster_audit_passed")` on clean pass.

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(all(target_os = "linux", not(madsim)))]
mod imp {
    use anyhow::{Context, Result, anyhow, bail};
    use bucket_cell::buggify;
    use bucket_cell::layout::{self, CellId};
    use serde_json::Value;
    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};
    use url::Url;

    const DEFAULT_DATA_ROOT: &str = "/data";
    const DEFAULT_PID_FILE: &str = "/run/cladefsd/cladefsd.pid";
    const DEFAULT_LOG_FILE: &str = "/tmp/logs/cladefsd.log";
    const DEFAULT_MAX_FDS: usize = 256;
    const DEFAULT_S3_URL: &str = "http://10.0.0.1:9000";
    const DEFAULT_BUCKET: &str = "cladefs";
    const DEFAULT_CLUSTER_DRAIN_MS: u64 = 3000;
    const EPHEMERAL_HOST_HEADER: &str = "cladefs ephemeral host ";
    const MAX_WALK_DEPTH: usize = 8;
    const MAX_S3_LIST_PAGES: usize = 1000;

    fn usage() -> &'static str {
        "usage:\n  \
         cladefs-cluster-audit host [--data-root /data] [--pid-file /run/cladefsd/cladefsd.pid] \
         [--log-file /tmp/logs/cladefsd.log] [--max-fds 256] [--check-drain-ms 0]\n  \
         cladefs-cluster-audit cluster [--s3 http://10.0.0.1:9000] [--bucket cladefs] \
         [--model /tmp/chaos-model.json] [--hosts 10.0.0.2:9100,10.0.0.3:9100] \
         [--check-drain-ms 3000] [--max-fds 256] [--data-root /data] \
         [--pid-file /run/cladefsd/cladefsd.pid]"
    }

    fn audit_fail(id: &str, tag: &str, msg: &str) -> ! {
        buggify::always_fail(id, msg);
        eprintln!("{tag} {msg}");
        std::process::exit(1);
    }

    fn one_line(text: &str) -> String {
        let s = text.replace(['\r', '\n'], " ");
        let trimmed = s.trim();
        if trimmed.len() > 512 {
            let mut truncated: String = trimmed.chars().take(512).collect();
            truncated.push_str("...");
            truncated
        } else {
            trimmed.to_owned()
        }
    }

    fn next_flag_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str> {
        *i += 1;
        args.get(*i).map(String::as_str).ok_or_else(|| anyhow!("missing value for {flag}"))
    }

    // -------------------------------------------------------------------------
    // `host` subcommand
    // -------------------------------------------------------------------------

    struct HostArgs {
        data_root: PathBuf,
        pid_file: PathBuf,
        log_file: PathBuf,
        max_fds: usize,
        check_drain_ms: u64,
    }

    fn parse_host_args(args: &[String]) -> Result<HostArgs> {
        let mut out = HostArgs {
            data_root: PathBuf::from(DEFAULT_DATA_ROOT),
            pid_file: PathBuf::from(DEFAULT_PID_FILE),
            log_file: PathBuf::from(DEFAULT_LOG_FILE),
            max_fds: DEFAULT_MAX_FDS,
            check_drain_ms: 0,
        };
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            if let Some(val) = arg.strip_prefix("--data-root=") {
                out.data_root = PathBuf::from(val);
            } else if arg == "--data-root" {
                out.data_root = PathBuf::from(next_flag_value(args, &mut i, arg)?);
            } else if let Some(val) = arg.strip_prefix("--pid-file=") {
                out.pid_file = PathBuf::from(val);
            } else if arg == "--pid-file" {
                out.pid_file = PathBuf::from(next_flag_value(args, &mut i, arg)?);
            } else if let Some(val) = arg.strip_prefix("--log-file=") {
                out.log_file = PathBuf::from(val);
            } else if arg == "--log-file" {
                out.log_file = PathBuf::from(next_flag_value(args, &mut i, arg)?);
            } else if let Some(val) = arg.strip_prefix("--max-fds=") {
                out.max_fds = val.parse().with_context(|| format!("invalid --max-fds {val:?}"))?;
            } else if arg == "--max-fds" {
                let val = next_flag_value(args, &mut i, arg)?;
                out.max_fds = val.parse().with_context(|| format!("invalid --max-fds {val:?}"))?;
            } else if let Some(val) = arg.strip_prefix("--check-drain-ms=") {
                out.check_drain_ms =
                    val.parse().with_context(|| format!("invalid --check-drain-ms {val:?}"))?;
            } else if arg == "--check-drain-ms" {
                let val = next_flag_value(args, &mut i, arg)?;
                out.check_drain_ms =
                    val.parse().with_context(|| format!("invalid --check-drain-ms {val:?}"))?;
            } else if arg == "-h" || arg == "--help" {
                println!("{}", usage());
                std::process::exit(0);
            } else {
                bail!("unknown host flag {arg:?}\n{}", usage());
            }
            i += 1;
        }
        Ok(out)
    }

    /// The first line of the daemon's log at `log_path` that says it panicked or found
    /// corruption; none if no line does, or if there is no log and `ran`, whether a daemon ran
    /// here by its pid file, says none did. A log unreadable, or missing for a daemon that ran,
    /// fails the audit.
    fn find_panic_line(log_path: &Path, ran: bool) -> Option<String> {
        let bytes = match fs::read(log_path) {
            Ok(bytes) => bytes,
            // No log and no daemon ran here: none logged a panic.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && !ran => return None,
            Err(err) => audit_fail(
                "cladefsd_log_unreadable",
                "DAEMON_LOG_UNREADABLE",
                &format!("log={} err={err}", log_path.display()),
            ),
        };
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            if line.contains("panicked at")
                || line.contains("BUGGIFY VIOLATION")
                || line.contains("assertion failed")
                || line.contains("assertion `")
                || line.contains("SIGSEGV")
                || line.contains("SIGABRT")
                || line.contains("fatal runtime error")
                || line.contains("placed in another tenant's arena")
                || line.contains("an object's part, by its tag")
                || line.contains("an object's part, by its CRC")
                || line.contains("an object's part, by zstd")
                || line.contains("an object's part, cut short")
                || line.contains("an object's trailer, by its magic")
                || line.contains("has invalid frame trailer")
                || line.contains("checksum mismatch")
                || line.contains("MAC mismatch")
                || line.contains("fatal error persisting a VM's memory")
            {
                return Some(line.to_owned());
            }
        }
        None
    }

    fn check_daemon_log(log_path: &Path, phase: &str, ran: bool) {
        if let Some(line) = find_panic_line(log_path, ran) {
            audit_fail(
                "cladefsd_panic",
                "DAEMON_PANIC_CORRUPT",
                &format!("phase={phase} log={} line={}", log_path.display(), one_line(&line)),
            );
        }
    }

    fn read_pid_with_grace(pid_file: &Path, grace: Duration) -> Option<i32> {
        let deadline = Instant::now() + grace;
        loop {
            if let Ok(raw) = fs::read_to_string(pid_file)
                && let Ok(pid) = raw.trim().parse::<i32>()
                && pid > 0
            {
                return Some(pid);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// Returns true while `/proc/<pid>` exists and is not in Zombie (`Z`) or Dead (`X`) state.
    fn proc_is_alive(pid: i32) -> bool {
        let stat_path = format!("/proc/{pid}/stat");
        let Ok(stat) = fs::read_to_string(&stat_path) else {
            return false;
        };
        // In `/proc/<pid>/stat`, field 2 (`comm`) is enclosed in `(...)` and may contain spaces
        // or parentheses; the process state char immediately follows the last `')'`.
        let Some((_, rest)) = stat.rsplit_once(')') else {
            return true;
        };
        let state = rest.trim_start().chars().next();
        !matches!(state, Some('Z' | 'X' | 'x'))
    }

    /// Returns whether `/proc/<pid>/status` shows `SIGTERM` (signal 15, bit 14) blocked in
    /// `SigBlk`, or `None` if the status file cannot be read.
    fn proc_blocks_sigterm(pid: i32) -> Option<bool> {
        // Unreadable (the process gone, or procfs failing): none; the caller decides.
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("SigBlk:") {
                // Not hex: none, as for an unreadable status; the caller decides.
                let mask = u64::from_str_radix(hex.trim(), 16).ok()?;
                return Some((mask & (1u64 << (libc::SIGTERM - 1))) != 0);
            }
        }
        None
    }

    fn count_open_fds(pid: i32) -> Result<Option<usize>> {
        let fd_dir = format!("/proc/{pid}/fd");
        match fs::read_dir(&fd_dir) {
            Ok(entries) => {
                let mut count = 0usize;
                for entry in entries {
                    if entry.is_ok() {
                        count += 1;
                    }
                }
                Ok(Some(count))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).with_context(|| format!("reading {fd_dir}")),
        }
    }

    #[derive(Default)]
    struct HygieneStats {
        cells_scanned: usize,
        ephemeral_files: usize,
        unmade: usize,
        promoting: usize,
        promote_prepared: usize,
        migrating: usize,
        store_deleted: usize,
    }

    fn audit_cell_dir(dir: &Path, stats: &mut HygieneStats) {
        let has_store = dir.join(local_cell::DESCRIPTION).is_file();
        let has_store_deleted = dir.join("store.deleted").is_file();
        let has_unmade = dir.join("unmade").exists();
        let has_promoting = dir.join(local_cell::PROMOTING_MARKER).exists();
        let has_promoted = dir.join(local_cell::PROMOTED_MARKER).exists();
        let has_prepared = dir.join(local_cell::PROMOTE_PREPARED_MARKER).exists();
        let has_migrating = dir.join("migrating").exists();

        if !(has_store
            || has_store_deleted
            || has_unmade
            || has_promoting
            || has_promoted
            || has_prepared
            || has_migrating)
        {
            return;
        }

        stats.cells_scanned += 1;
        if has_unmade {
            stats.unmade += 1;
        }
        if has_promoting {
            stats.promoting += 1;
        }
        if has_prepared {
            stats.promote_prepared += 1;
        }
        if has_migrating {
            stats.migrating += 1;
        }
        if has_store_deleted {
            stats.store_deleted += 1;
        }

        // Invariant 1: `commit_delete_host` atomically renames `store` -> `store.deleted`, and no
        // code path ever creates a live `store` inside a tombstoned directory.
        if has_store && has_store_deleted {
            audit_fail(
                "metadata_hygiene",
                "METADATA_HYGIENE_CORRUPT",
                &format!("cell directory {} contains both store and store.deleted", dir.display()),
            );
        }

        // Invariant 2: `promoted` is only written after an already-made ephemeral cell completes
        // `promote_dir`; it can never coexist with `unmade`.
        if has_promoted && has_unmade {
            audit_fail(
                "metadata_hygiene",
                "METADATA_HYGIENE_CORRUPT",
                &format!("cell directory {} contains both promoted and unmade", dir.display()),
            );
        }

        // Invariant 3: `promote_dir` atomically replaces `store` with `ephemeral: false` and syncs
        // the directory BEFORE writing `PROMOTED_MARKER`. If `store` parses cleanly as ephemeral
        // alongside `promoted`, promotion durability ordering was violated. (An unparseable `store`
        // is ignored so intentional `tamper-file` tests cannot cause false positives.)
        if has_promoted && has_store && matches!(local_cell::host_ephemeral(dir), Ok(true)) {
            audit_fail(
                "metadata_hygiene",
                "METADATA_HYGIENE_CORRUPT",
                &format!(
                    "cell directory {} has promoted marker while store is still ephemeral",
                    dir.display()
                ),
            );
        }
    }

    fn walk_cell_tree(dir: &Path, depth: usize, stats: &mut HygieneStats) {
        if depth > MAX_WALK_DEPTH {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return;
        };
        if !meta.is_dir() {
            return;
        }

        audit_cell_dir(dir, stats);

        // Once inside a cell directory, don't recurse into its internal extent/segment/log dirs.
        if dir.join(local_cell::DESCRIPTION).exists()
            || dir.join("store.deleted").exists()
            || dir.join("unmade").exists()
        {
            return;
        }

        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if name == "part-cache" {
                continue;
            }
            if let Ok(ft) = entry.file_type()
                && ft.is_dir()
            {
                walk_cell_tree(&path, depth + 1, stats);
            }
        }
    }

    fn is_ephemeral_staged(path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.ends_with(".new") || name.contains(".new."))
    }

    fn verify_ephemeral_record(path: &Path) {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                audit_fail(
                    "metadata_hygiene",
                    "METADATA_HYGIENE_CORRUPT",
                    &format!("failed reading ephemeral journal {}: {err}", path.display()),
                );
            }
        };
        let mut parts = bytes.splitn(2, |&b| b == b'\n');
        let first = parts.next().unwrap_or_default();
        let json = parts.next().unwrap_or_default();
        let Ok(header) = std::str::from_utf8(first) else {
            audit_fail(
                "metadata_hygiene",
                "METADATA_HYGIENE_CORRUPT",
                &format!("ephemeral journal {} has non-UTF8 header", path.display()),
            );
        };
        let Some(ver_str) = header.strip_prefix(EPHEMERAL_HOST_HEADER) else {
            audit_fail(
                "metadata_hygiene",
                "METADATA_HYGIENE_CORRUPT",
                &format!(
                    "ephemeral journal {} has invalid header {:?}",
                    path.display(),
                    one_line(header)
                ),
            );
        };
        let version = if !ver_str.is_empty() && ver_str.bytes().all(|b| b.is_ascii_digit()) {
            // Digits that overflow a u32: no version, which fails the audit below.
            ver_str.parse::<u32>().ok()
        } else {
            None
        };
        let Some(version) = version else {
            audit_fail(
                "metadata_hygiene",
                "METADATA_HYGIENE_CORRUPT",
                &format!(
                    "ephemeral journal {} has non-numeric version {:?}",
                    path.display(),
                    ver_str
                ),
            );
        };
        if let Err(err) = cladefs_core::ephemeral_host::FORMAT.check(version) {
            audit_fail(
                "metadata_hygiene",
                "METADATA_HYGIENE_CORRUPT",
                &format!("ephemeral journal {} has unsupported version: {err}", path.display()),
            );
        }
        if let Err(err) = serde_json::from_slice::<Value>(json) {
            audit_fail(
                "metadata_hygiene",
                "METADATA_HYGIENE_CORRUPT",
                &format!("ephemeral journal {} has corrupt JSON body: {err}", path.display()),
            );
        }
    }

    fn audit_ephemeral_dir(eph_dir: &Path, stats: &mut HygieneStats) {
        if !eph_dir.is_dir() {
            return;
        }
        let incarnation = eph_dir.join("incarnation");
        if incarnation.is_file() {
            stats.ephemeral_files += 1;
            verify_ephemeral_record(&incarnation);
        }
        for sub in ["cells", "accepted"] {
            let sub_dir = eph_dir.join(sub);
            let Ok(entries) = fs::read_dir(&sub_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if is_ephemeral_staged(&path) {
                    continue;
                }
                if let Ok(ft) = entry.file_type()
                    && ft.is_file()
                {
                    stats.ephemeral_files += 1;
                    verify_ephemeral_record(&path);
                }
            }
        }
    }

    fn cmd_host(args: &[String]) -> Result<()> {
        let cfg = parse_host_args(args)?;

        // Read daemon PID (with brief grace in case host loop is mid-restart).
        let pid = read_pid_with_grace(&cfg.pid_file, Duration::from_millis(500));

        // Check 1: No panics / BUGGIFY violations / assertion failures / fatal signals in log.
        check_daemon_log(&cfg.log_file, "pre-drain", pid.is_some());

        // Check 2: File descriptor leak check.
        let mut observed_fds: Option<usize> = None;
        let mut alive_pid: Option<i32> = None;
        if let Some(p) = pid
            && proc_is_alive(p)
        {
            if let Some(fd_count) = count_open_fds(p)? {
                observed_fds = Some(fd_count);
                alive_pid = Some(p);
                if fd_count > cfg.max_fds {
                    audit_fail(
                        "fd_leak",
                        "FD_LEAK_CORRUPT",
                        &format!("pid={p} open_fds={fd_count} max_fds={}", cfg.max_fds),
                    );
                }
            }
        }

        // Check 3: Clean SIGTERM drain within strict deadline (when `--check-drain-ms > 0`).
        let mut drained_ms: Option<u128> = None;
        if cfg.check_drain_ms > 0
            && let Some(p) = alive_pid
        {
            // If `cladefsd` was just spawned (e.g. right after a nemesis reboot), wait briefly
            // for the kernel `fork`->`execve`->`main()` path to install its `SIGTERM` block
            // (`SigBlk` bit 14) so we don't kill it before `main()` starts.
            let ready_deadline = Instant::now() + Duration::from_millis(500);
            // A status unreadable while it lives is no sign of readiness: waited on to the deadline.
            while proc_is_alive(p)
                && !proc_blocks_sigterm(p).unwrap_or(false)
                && Instant::now() < ready_deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            let start = Instant::now();
            // SAFETY: `p` is a positive PID read from `cladefsd`'s pid file; `libc::kill` with
            // `SIGTERM` is a standard POSIX syscall with no memory-safety preconditions.
            let rc = unsafe { libc::kill(p, libc::SIGTERM) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    bail!("kill({p}, SIGTERM) failed: {err}");
                }
                drained_ms = Some(0);
            } else {
                let deadline = start + Duration::from_millis(cfg.check_drain_ms);
                let mut exited = false;
                loop {
                    if !proc_is_alive(p) {
                        exited = true;
                        break;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                if !exited {
                    audit_fail(
                        "drain_wedge",
                        "DRAIN_WEDGE_CORRUPT",
                        &format!(
                            "cladefsd pid={p} failed to exit within {}ms after SIGTERM",
                            cfg.check_drain_ms
                        ),
                    );
                }
                drained_ms = Some(start.elapsed().as_millis());
                // Allow a brief beat for stderr/log flushing after daemon process exit.
                std::thread::sleep(Duration::from_millis(25));
            }
        }

        // Check 4: Post-drain on-disk metadata hygiene + post-drain daemon log re-scan.
        let mut stats = HygieneStats::default();
        for sub in ["cells", "jbod0", "jbod1"] {
            let root = cfg.data_root.join(sub);
            if root.is_dir() {
                walk_cell_tree(&root, 0, &mut stats);
            }
        }
        audit_ephemeral_dir(&cfg.data_root.join("ephemeral"), &mut stats);

        // Re-scan daemon log after SIGTERM drain to catch drop-time panics (e.g. `OpenCell::drop`).
        check_daemon_log(&cfg.log_file, "post-drain", pid.is_some());

        println!(
            "HOST_AUDIT_OK pid={} fds={} drained_ms={} cells={} eph_files={} \
             transient=(unmade={},promoting={},prepared={},migrating={},deleted={})",
            pid.map_or_else(|| "none".to_owned(), |p| p.to_string()),
            observed_fds.map_or_else(|| "none".to_owned(), |n| n.to_string()),
            drained_ms.map_or_else(|| "skip".to_owned(), |ms| ms.to_string()),
            stats.cells_scanned,
            stats.ephemeral_files,
            stats.unmade,
            stats.promoting,
            stats.promote_prepared,
            stats.migrating,
            stats.store_deleted,
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // `cluster` subcommand
    // -------------------------------------------------------------------------

    struct ClusterArgs {
        s3: String,
        bucket: String,
        model: Option<PathBuf>,
        hosts: Vec<String>,
        check_drain_ms: u64,
        max_fds: usize,
        data_root: String,
        pid_file: String,
    }

    fn parse_cluster_args(args: &[String]) -> Result<ClusterArgs> {
        let mut out = ClusterArgs {
            s3: DEFAULT_S3_URL.to_owned(),
            bucket: DEFAULT_BUCKET.to_owned(),
            model: None,
            hosts: Vec::new(),
            check_drain_ms: DEFAULT_CLUSTER_DRAIN_MS,
            max_fds: DEFAULT_MAX_FDS,
            data_root: DEFAULT_DATA_ROOT.to_owned(),
            pid_file: DEFAULT_PID_FILE.to_owned(),
        };
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            if let Some(val) = arg.strip_prefix("--s3=") {
                out.s3 = val.to_owned();
            } else if arg == "--s3" {
                out.s3 = next_flag_value(args, &mut i, arg)?.to_owned();
            } else if let Some(val) = arg.strip_prefix("--bucket=") {
                out.bucket = val.to_owned();
            } else if arg == "--bucket" {
                out.bucket = next_flag_value(args, &mut i, arg)?.to_owned();
            } else if let Some(val) = arg.strip_prefix("--model=") {
                out.model = Some(PathBuf::from(val));
            } else if arg == "--model" {
                out.model = Some(PathBuf::from(next_flag_value(args, &mut i, arg)?));
            } else if let Some(val) = arg.strip_prefix("--hosts=") {
                out.hosts = parse_hosts_list(val);
            } else if arg == "--hosts" {
                let val = next_flag_value(args, &mut i, arg)?;
                out.hosts = parse_hosts_list(val);
            } else if let Some(val) = arg.strip_prefix("--check-drain-ms=") {
                out.check_drain_ms =
                    val.parse().with_context(|| format!("invalid --check-drain-ms {val:?}"))?;
            } else if arg == "--check-drain-ms" {
                let val = next_flag_value(args, &mut i, arg)?;
                out.check_drain_ms =
                    val.parse().with_context(|| format!("invalid --check-drain-ms {val:?}"))?;
            } else if let Some(val) = arg.strip_prefix("--max-fds=") {
                out.max_fds = val.parse().with_context(|| format!("invalid --max-fds {val:?}"))?;
            } else if arg == "--max-fds" {
                let val = next_flag_value(args, &mut i, arg)?;
                out.max_fds = val.parse().with_context(|| format!("invalid --max-fds {val:?}"))?;
            } else if let Some(val) = arg.strip_prefix("--data-root=") {
                out.data_root = val.to_owned();
            } else if arg == "--data-root" {
                out.data_root = next_flag_value(args, &mut i, arg)?.to_owned();
            } else if let Some(val) = arg.strip_prefix("--pid-file=") {
                out.pid_file = val.to_owned();
            } else if arg == "--pid-file" {
                out.pid_file = next_flag_value(args, &mut i, arg)?.to_owned();
            } else if arg == "-h" || arg == "--help" {
                println!("{}", usage());
                std::process::exit(0);
            } else {
                bail!("unknown cluster flag {arg:?}\n{}", usage());
            }
            i += 1;
        }
        Ok(out)
    }

    fn parse_hosts_list(raw: &str) -> Vec<String> {
        raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect()
    }

    fn uri_encode_component(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for b in raw.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
        out
    }

    fn xml_unescape(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(amp) = rest.find('&') {
            out.push_str(&rest[..amp]);
            let after = &rest[amp + 1..];
            if let Some(semi) = after.find(';') {
                let entity = &after[..semi];
                match entity {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "quot" => out.push('"'),
                    "apos" => out.push('\''),
                    _ => {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
                rest = &after[semi + 1..];
            } else {
                out.push('&');
                rest = after;
            }
        }
        out.push_str(rest);
        out
    }

    fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = xml.find(&open)? + open.len();
        let end = xml[start..].find(&close)? + start;
        Some(xml_unescape(&xml[start..end]))
    }

    fn decode_http_chunked(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_line = &raw[pos..pos + rel_end];
            let size_hex = size_line.split(|&b| b == b';').next().unwrap_or(size_line);
            let Ok(size_str) = std::str::from_utf8(size_hex) else {
                break;
            };
            let Ok(chunk_len) = usize::from_str_radix(size_str.trim(), 16) else {
                break;
            };
            pos += rel_end + 2;
            if chunk_len == 0 {
                break;
            }
            let end = pos.saturating_add(chunk_len).min(raw.len());
            out.extend_from_slice(&raw[pos..end]);
            pos = end;
            if raw.get(pos..pos + 2) == Some(b"\r\n") {
                pos += 2;
            }
        }
        out
    }

    struct HttpEndpoint {
        addr: SocketAddr,
        host_header: String,
    }

    fn parse_http_endpoint(raw_url: &str) -> Result<HttpEndpoint> {
        let parsed =
            Url::parse(raw_url).with_context(|| format!("parsing --s3 URL {raw_url:?}"))?;
        if parsed.scheme() != "http" {
            bail!("--s3 URL must use http:// (got {raw_url:?})");
        }
        let host =
            parsed.host_str().ok_or_else(|| anyhow!("--s3 URL {raw_url:?} is missing a host"))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let host_header = format!("{host}:{port}");
        let addr = host_header
            .to_socket_addrs()
            .with_context(|| format!("resolving {host_header}"))?
            .next()
            .ok_or_else(|| anyhow!("no socket address resolved for {host_header}"))?;
        Ok(HttpEndpoint { addr, host_header })
    }

    fn http_get(
        endpoint: &HttpEndpoint,
        path_and_query: &str,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>)> {
        let mut stream = TcpStream::connect_timeout(&endpoint.addr, timeout)
            .with_context(|| format!("connecting to {}", endpoint.host_header))?;
        // Not zero, as connect_timeout's was: can't fail.
        let _ = stream.set_read_timeout(Some(timeout));
        // Not zero, as connect_timeout's was: can't fail.
        let _ = stream.set_write_timeout(Some(timeout));

        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            endpoint.host_header
        );
        stream.write_all(req.as_bytes()).context("writing HTTP GET request")?;
        stream.flush().context("flushing HTTP GET request")?;

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).context("reading HTTP GET response")?;

        let Some(hdr_end) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            bail!(
                "malformed HTTP response from {} (missing header terminator)",
                endpoint.host_header
            );
        };
        let hdr_text = std::str::from_utf8(&resp[..hdr_end]).context("non-UTF8 HTTP headers")?;
        let mut lines = hdr_text.lines();
        let status_line = lines.next().ok_or_else(|| anyhow!("empty HTTP status line"))?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| anyhow!("missing HTTP status code in {status_line:?}"))?
            .parse()
            .with_context(|| format!("parsing HTTP status code in {status_line:?}"))?;
        let chunked = lines.any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        let body_raw = &resp[hdr_end + 4..];
        let body = if chunked { decode_http_chunked(body_raw) } else { body_raw.to_vec() };
        Ok((status, body))
    }

    enum FetchKeysOutcome {
        Keys(BTreeSet<String>),
        BucketMissing,
    }

    fn fetch_s3_list_v2_once(endpoint: &HttpEndpoint, bucket: &str) -> Result<FetchKeysOutcome> {
        let mut keys = BTreeSet::new();
        let mut token: Option<String> = None;
        let bucket_enc = uri_encode_component(bucket);

        for _page in 0..MAX_S3_LIST_PAGES {
            let path_and_query = match &token {
                Some(tok) => format!(
                    "/{bucket_enc}?list-type=2&continuation-token={}",
                    uri_encode_component(tok)
                ),
                None => format!("/{bucket_enc}?list-type=2"),
            };
            let (status, body) = http_get(endpoint, &path_and_query, Duration::from_millis(1000))?;
            if status == 404 {
                return Ok(FetchKeysOutcome::BucketMissing);
            }
            if status != 200 {
                bail!("S3 ListObjectsV2 {path_and_query} returned HTTP {status}");
            }
            let xml = String::from_utf8_lossy(&body);
            let mut rest = xml.as_ref();
            while let Some(a) = rest.find("<Key>") {
                rest = &rest[a + 5..];
                if let Some(b) = rest.find("</Key>") {
                    keys.insert(xml_unescape(&rest[..b]));
                    rest = &rest[b + 6..];
                } else {
                    break;
                }
            }
            let truncated = extract_xml_tag(&xml, "IsTruncated")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if !truncated {
                return Ok(FetchKeysOutcome::Keys(keys));
            }
            let Some(next) = extract_xml_tag(&xml, "NextContinuationToken") else {
                return Ok(FetchKeysOutcome::Keys(keys));
            };
            if token.as_deref() == Some(next.as_str()) {
                return Ok(FetchKeysOutcome::Keys(keys));
            }
            token = Some(next);
        }
        bail!(
            "S3 ListObjectsV2 pagination exceeded {MAX_S3_LIST_PAGES} pages for bucket {bucket:?}"
        );
    }

    fn fetch_bucket_keys_once(endpoint: &HttpEndpoint, bucket: &str) -> Result<FetchKeysOutcome> {
        let audit_path = format!("/_audit/keys?bucket={}", uri_encode_component(bucket));
        let (status, body) = http_get(endpoint, &audit_path, Duration::from_millis(1000))?;
        match status {
            200 => {
                let parsed: Value = serde_json::from_slice(&body)
                    .with_context(|| format!("parsing JSON from {audit_path}"))?;
                let arr = parsed
                    .get("keys")
                    .and_then(Value::as_array)
                    .ok_or_else(|| anyhow!("{audit_path} JSON missing \"keys\" array"))?;
                let mut keys = BTreeSet::new();
                for entry in arr {
                    if let Some(k) = entry.as_str() {
                        keys.insert(k.to_owned());
                    }
                }
                Ok(FetchKeysOutcome::Keys(keys))
            }
            404 | 405 | 400 | 501 => fetch_s3_list_v2_once(endpoint, bucket),
            other => bail!("GET {audit_path} returned HTTP {other}"),
        }
    }

    /// Fetches live keys for `bucket` from `--s3`, retrying briefly up to 2s if a nemesis
    /// partition is still healing.
    fn fetch_bucket_keys(endpoint: &HttpEndpoint, bucket: &str) -> Result<FetchKeysOutcome> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match fetch_bucket_keys_once(endpoint, bucket) {
                Ok(outcome) => return Ok(outcome),
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(err);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    fn bucket_has_live_cell(keys: &BTreeSet<String>, raw_id: &str) -> (bool, bool) {
        if let Ok(cell_id) = raw_id.parse::<CellId>() {
            let prefix = cell_id.prefix();
            let nested_prefix = format!("/{prefix}");
            let head_key = layout::head(cell_id);
            let nested_head = format!("/{head_key}");
            let mut has_any = false;
            let mut has_head = false;
            for k in keys {
                if k.starts_with(&prefix) || k.contains(&nested_prefix) {
                    has_any = true;
                    if k.as_str() == head_key || k.ends_with(&nested_head) {
                        has_head = true;
                        break;
                    }
                }
            }
            return (has_any, has_head);
        }

        // Fallback if a model uses a raw cell ID without `<tenant>/`.
        let needle = match base32_id::parse(raw_id) {
            Some(n) => format!("/cells/{}/", base32_id::Padded(n)),
            None => format!("/{raw_id}/"),
        };
        let has_any = keys.iter().any(|k| k.contains(&needle));
        (has_any, has_any)
    }

    enum AgentReply {
        Ok(i32, String),
        Timeout(String),
        Unreachable(String),
    }

    fn shell_quote(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len() + 2);
        out.push('\'');
        for ch in raw.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }

    fn agent_exec_once(addr: SocketAddr, timeout_ms: u64, cmd: &str) -> AgentReply {
        let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
            Ok(s) => s,
            Err(err) => return AgentReply::Unreachable(format!("connect {addr}: {err}")),
        };
        let io_timeout = Duration::from_millis(timeout_ms.saturating_add(2000));
        // Not zero: can't fail.
        let _ = stream.set_read_timeout(Some(io_timeout));
        // Not zero: can't fail.
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

        let req = format!("EXEC {timeout_ms} {cmd}\n");
        if let Err(err) = stream.write_all(req.as_bytes()).and_then(|()| stream.flush()) {
            return AgentReply::Unreachable(format!("write {addr}: {err}"));
        }

        let mut reader = BufReader::new(stream);
        let mut hdr = String::new();
        if let Err(err) = reader.read_line(&mut hdr) {
            return AgentReply::Unreachable(format!("read header {addr}: {err}"));
        }
        let parts: Vec<&str> = hdr.split_whitespace().collect();
        match parts.as_slice() {
            ["RC", rc_s, len_s] => {
                let rc = rc_s.parse::<i32>().unwrap_or(1);
                let len = len_s.parse::<usize>().unwrap_or(0).min(64 * 1024);
                let mut buf = vec![0u8; len];
                // Its output cut short: for diagnostics alone; the verdict is its rc, read already.
                let _ = reader.read_exact(&mut buf);
                AgentReply::Ok(rc, String::from_utf8_lossy(&buf).into_owned())
            }
            ["TIMEOUT", len_s] => {
                let len = len_s.parse::<usize>().unwrap_or(0).min(64 * 1024);
                let mut buf = vec![0u8; len];
                // Its output cut short: for diagnostics alone; the verdict, a timeout, is read
                // already.
                let _ = reader.read_exact(&mut buf);
                AgentReply::Timeout(String::from_utf8_lossy(&buf).into_owned())
            }
            _ => AgentReply::Unreachable(format!("malformed reply from {addr}: {:?}", hdr.trim())),
        }
    }

    /// Invokes `cmd` on `host_addr` over `chaos-agent`'s TCP `EXEC` protocol, retrying briefly
    /// across nemesis partitions/pauses/restarts without stalling past `max_virtual_ms`.
    fn agent_exec_with_retry(host_addr: &str, timeout_ms: u64, cmd: &str) -> AgentReply {
        // Unresolvable: answered unreachable, naming the address.
        let addr = match host_addr.to_socket_addrs().ok().and_then(|mut it| it.next()) {
            Some(a) => a,
            None => return AgentReply::Unreachable(format!("invalid host address {host_addr:?}")),
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            match agent_exec_once(addr, timeout_ms, cmd) {
                AgentReply::Unreachable(_) if attempts < 2 || Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(150));
                }
                reply => return reply,
            }
        }
    }

    fn classify_host_failure(out: &str) -> &'static str {
        if out.contains("FD_LEAK_CORRUPT") {
            "fd_leak"
        } else if out.contains("DRAIN_WEDGE_CORRUPT") {
            "drain_wedge"
        } else if out.contains("DAEMON_PANIC_CORRUPT")
            || out.contains("panicked at")
            || out.contains("BUGGIFY VIOLATION")
        {
            "cladefsd_panic"
        } else if out.contains("METADATA_HYGIENE_CORRUPT") {
            "metadata_hygiene"
        } else {
            "host_audit_failed"
        }
    }

    fn cmd_cluster(args: &[String]) -> Result<()> {
        let cfg = parse_cluster_args(args)?;
        let endpoint = parse_http_endpoint(&cfg.s3)?;

        // Load optional chaos model JSON.
        let model: Option<Value> = match &cfg.model {
            Some(path) => match fs::read_to_string(path) {
                Ok(text) => Some(
                    serde_json::from_str(&text)
                        .with_context(|| format!("parsing --model JSON {}", path.display()))?,
                ),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(err).with_context(|| format!("reading --model {}", path.display()));
                }
            },
            None => None,
        };

        // 1. Bucket completeness audit.
        let primary_keys = match fetch_bucket_keys(&endpoint, &cfg.bucket) {
            Ok(FetchKeysOutcome::Keys(keys)) => keys,
            Ok(FetchKeysOutcome::BucketMissing) => BTreeSet::new(),
            Err(err) => {
                audit_fail(
                    "bucket_audit_unreachable",
                    "BUCKET_AUDIT_UNREACHABLE",
                    &format!("s3={} bucket={} err={err:#}", cfg.s3, cfg.bucket),
                );
            }
        };
        let total_primary_keys = primary_keys.len();
        let mut bucket_cache: HashMap<String, Option<BTreeSet<String>>> = HashMap::new();
        bucket_cache.insert(cfg.bucket.clone(), Some(primary_keys));

        let mut verified_cells = 0usize;
        if let Some(cells) = model.as_ref().and_then(|m| m.get("cells")).and_then(Value::as_array) {
            for cell in cells {
                let Some(id) = cell.get("id").and_then(Value::as_str).filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let kind = cell.get("kind").and_then(Value::as_str).unwrap_or("");
                let deleted = cell.get("deleted").and_then(Value::as_bool).unwrap_or(false);
                let is_ephemeral = cell.get("ephemeral").and_then(Value::as_bool).unwrap_or(false);
                let expected_min_commits =
                    cell.get("expected_min_commits").and_then(Value::as_u64).unwrap_or(0);
                if deleted || kind == "ephemeral" || is_ephemeral || expected_min_commits == 0 {
                    continue;
                }

                let cell_bucket = cell
                    .get("bucket")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(cfg.bucket.as_str());

                if !bucket_cache.contains_key(cell_bucket) {
                    // Secondary bucket name in multi-bucket suites: audit if hosted on `--s3`,
                    // skip if absent on this S3 endpoint (served by a separate S3 node).
                    let fetched = match fetch_bucket_keys(&endpoint, cell_bucket) {
                        Ok(FetchKeysOutcome::Keys(keys)) => Some(keys),
                        Ok(FetchKeysOutcome::BucketMissing) => None,
                        Err(err) => audit_fail(
                            "bucket_audit_unreachable",
                            "BUCKET_AUDIT_UNREACHABLE",
                            &format!("s3={} bucket={cell_bucket} err={err:#}", cfg.s3),
                        ),
                    };
                    bucket_cache.insert(cell_bucket.to_owned(), fetched);
                }

                let Some(keys) = bucket_cache.get(cell_bucket).and_then(Option::as_ref) else {
                    continue;
                };

                let (has_any, has_head) = bucket_has_live_cell(keys, id);
                if !has_any || !has_head {
                    let owner = cell.get("owner_host").and_then(Value::as_str).unwrap_or("unknown");
                    audit_fail(
                        "bucket_cell_vanished",
                        "BUCKET_DATA_LOSS_CORRUPT",
                        &format!(
                            "live committed cell {id} (kind={kind} bucket={cell_bucket} \
                             owner={owner} expected_min_commits={expected_min_commits}) \
                             missing from bucket (has_any={has_any} has_head={has_head} \
                             bucket_keys={})",
                            keys.len()
                        ),
                    );
                }
                verified_cells += 1;
            }
        }

        // 2. Per-host audits via `chaos-agent` TCP EXEC protocol.
        let host_cmd = format!(
            "/bin/cladefs-cluster-audit host --data-root {} --pid-file {} --max-fds {} \
             --check-drain-ms {}",
            shell_quote(&cfg.data_root),
            shell_quote(&cfg.pid_file),
            cfg.max_fds,
            cfg.check_drain_ms,
        );
        let exec_timeout_ms = cfg.check_drain_ms.saturating_add(5000).max(5000);

        let mut hosts_verified = 0usize;
        let mut unreachable_hosts: Vec<String> = Vec::new();
        for host in &cfg.hosts {
            match agent_exec_with_retry(host, exec_timeout_ms, &host_cmd) {
                AgentReply::Ok(0, out) => {
                    hosts_verified += 1;
                    println!("HOST_AUDIT_PASS host={host} {}", one_line(&out));
                }
                AgentReply::Ok(rc, out) => {
                    let fail_id = classify_host_failure(&out);
                    audit_fail(
                        fail_id,
                        "HOST_AUDIT_CORRUPT",
                        &format!("host={host} rc={rc} output={}", one_line(&out)),
                    );
                }
                AgentReply::Timeout(out) => {
                    audit_fail(
                        "host_audit_timeout",
                        "HOST_AUDIT_TIMEOUT",
                        &format!(
                            "host={host} timeout_ms={exec_timeout_ms} output={}",
                            one_line(&out)
                        ),
                    );
                }
                AgentReply::Unreachable(err) => {
                    // Under active nemesis (`max_crashed = 1`), one host VM may currently be
                    // powered off or partitioned; skip it if at least one peer host is audited,
                    // and fail hard only if NO host in the cluster could be audited.
                    println!("HOST_AUDIT_SKIPPED_UNREACHABLE host={host} err={err}");
                    unreachable_hosts.push(format!("{host}: {err}"));
                }
            }
        }
        if !cfg.hosts.is_empty() && hosts_verified == 0 {
            audit_fail(
                "host_audit_unreachable",
                "HOST_AUDIT_UNREACHABLE",
                &format!("no hosts reachable for audit: {}", unreachable_hosts.join("; ")),
            );
        }

        // 3. Emit RewindVM coverage probe on clean pass.
        buggify::probe("cluster_audit_passed");
        println!(
            "CLUSTER_AUDIT_PASSED bucket={} bucket_keys={} live_cells_verified={} \
             hosts_verified={} hosts_skipped_unreachable={}",
            cfg.bucket,
            total_primary_keys,
            verified_cells,
            hosts_verified,
            unreachable_hosts.len(),
        );
        Ok(())
    }

    pub fn run() -> Result<()> {
        let args: Vec<String> = std::env::args().collect();
        let Some(sub) = args.get(1).map(String::as_str) else {
            bail!("{}", usage());
        };
        match sub {
            "host" => cmd_host(&args[2..]),
            "cluster" => cmd_cluster(&args[2..]),
            "-h" | "--help" => {
                println!("{}", usage());
                Ok(())
            }
            other => bail!("unknown subcommand {other:?}\n{}", usage()),
        }
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn main() {
    if let Err(err) = imp::run() {
        eprintln!("CLUSTER_AUDIT_FATAL: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(not(all(target_os = "linux", not(madsim))))]
fn main() {
    eprintln!("cladefs-cluster-audit runs on Linux outside madsim only");
    std::process::exit(2);
}
