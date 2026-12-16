// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Reproducible local latency benchmark for cold FUSE disk-volume mounts (board 16869, board 16870):
//! replicates `browsish`'s Cloudflare Container cold attach (32 GiB XFS `volume.img` over
//! `cladefsd` FUSE backed by S3/R2 at 100 ms RTT, empty local disk + part cache) after periodic
//! sync cycles that scatter the 64 MiB XFS log ring and L1 radix-tree nodes across historic small
//! segments.
//!
//! Run on Linux as root (needs `/dev/fuse`, `/dev/loop-control`, `mkfs.xfs`, `mount`, `umount`):
//! ```sh
//! bazel build //crates/cladefs:fuse_cold_mount_test
//! sudo bazel-bin/crates/cladefs/fuse_cold_mount_test --ignored --nocapture
//! ```

#![cfg(all(target_os = "linux", not(madsim)))]

mod common;

use bucket_cell::bucket::{Bucket as _, PutMode};
use bucket_cell::fault_proxy::FaultProxy;
use bucket_cell::s3_server::{BUCKET, S3Server};
use cladefs::config::{Config, DiskEntryConfig, FuseSync, PlacementSpec};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// 32 GiB disk image, matching `browsish` (`34359738368` bytes, height-4 radix tree, 64 MiB XFS log).
const VOLUME_CAPACITY: u64 = 32 << 30;

/// Default simulated R2 round-trip latency.
const DEFAULT_RTT_MS: u64 = 100;

/// Resolves a Bazel `$(rootpath ...)` binary path whether invoked via `bazel test` (cwd in
/// runfiles) or directly via `sudo bazel-bin/crates/cladefs/fuse_cold_mount_test`.
fn resolve_bin(raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    // The daemon and its control from `CLADEFS_BENCH_BIN_DIR`, if set, by their commands' names:
    // a release build's, which the test, whose dev-dependencies turn on `testing`, cannot be
    // (board 16967). Bazel gives the test its own builds of them, named `<command>_for_test`.
    if let Some(dir) = std::env::var_os("CLADEFS_BENCH_BIN_DIR") {
        let name = p.file_name().unwrap().to_str().unwrap();
        return Path::new(&dir).join(name.strip_suffix("_for_test").unwrap_or(name));
    }
    if p.exists() {
        return p;
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut runfiles = exe.as_os_str().to_owned();
        runfiles.push(".runfiles");
        let candidate = PathBuf::from(runfiles).join("_main").join(&p);
        if candidate.exists() {
            return candidate;
        }
    }
    p
}

/// 32-byte deterministic local master key (hex) for encryption parity with production.
fn master_key_hex() -> String {
    (0..32u8).map(|b| format!("{b:02x}")).collect()
}

/// A bucket served by a local S3 server behind a latency proxy, formatted as production's are
/// (`cladefsctl format-bucket`, which writes `identity` and `buckets`), and the environment its
/// daemons and `cladefsctl` reach it with.
struct Bench {
    runtime: tokio::runtime::Runtime,
    server: S3Server,
    proxy: FaultProxy,
    bucket_url: String,
    master_key: String,
    s3_env: Vec<(String, String)>,
}

impl Bench {
    /// Prefix of the bucket's objects in the S3 server's bucket.
    const PREFIX: &str = "bench/";

    /// A new bucket at 0 ms RTT, its `formats` gates seeded at `storage` first if given (an older
    /// storage ratchet's, as `browsish`'s buckets formatted at `e3415b68` are).
    fn start(storage: Option<u32>) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let server = runtime.block_on(async { S3Server::start(None) });
        let proxy = FaultProxy::start(server.address()).unwrap();
        let bucket_url = format!("s3://{BUCKET}/bench");
        let master_key = master_key_hex();
        let mut s3_env: Vec<(String, String)> =
            server.options().into_iter().map(|(k, v)| (k.to_ascii_uppercase(), v)).collect();
        s3_env.retain(|(k, _)| k != "AWS_ENDPOINT");
        s3_env.push(("AWS_ENDPOINT".to_owned(), proxy.endpoint()));
        if let Some(storage) = storage {
            runtime.block_on(async {
                let bucket = server.bucket(Self::PREFIX);
                let gates =
                    formats::Gates { storage, removed_fxfs: formats::gates::OLDEST_REMOVED_FXFS };
                bucket
                    .put(bucket_cell::layout::FORMATS, gates.encode().into(), PutMode::Create)
                    .await
                    .unwrap();
            });
        }
        let mut fmt = Command::new(resolve_bin(env!("CARGO_BIN_EXE_cladefsctl")));
        for name in ["CLADEFSD_GRPC", "CLADEFSD_BUCKET", "CLADEFSD_TOKEN", "CLADEFS_CONFIG"] {
            fmt.env_remove(name);
        }
        fmt.args(["format-bucket", &bucket_url])
            .env("CLADEFS_MASTER_KEY", &master_key)
            .env_remove("CLADEFS_KMS");
        for (k, v) in &s3_env {
            fmt.env(k, v);
        }
        let out = fmt.output().expect("running cladefsctl format-bucket");
        assert!(
            out.status.success(),
            "format-bucket failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self { runtime, server, proxy, bucket_url, master_key, s3_env }
    }

    /// A daemon of its bucket's on `host_dir`, at placement `token`, run as `options` say.
    fn daemon(&self, host_dir: &Path, token: u64, options: Options) -> (RunningDaemon, Duration) {
        let Self { bucket_url, s3_env, master_key, .. } = self;
        RunningDaemon::start_with(host_dir, bucket_url, s3_env, master_key, token, options)
    }

    fn snapshot(&self) -> S3Snapshot {
        S3Snapshot::capture(&self.server, &self.proxy)
    }

    /// The keys of its bucket's objects that are read evidence.
    fn evidence(&self) -> Vec<String> {
        let bucket = self.server.bucket(Self::PREFIX);
        let listed = self.runtime.block_on(async { bucket.list("").await.unwrap() });
        let evidence = listed.into_iter().filter(|meta| {
            matches!(
                bucket_cell::layout::kind(&meta.key),
                bucket_cell::layout::Kind::Evidence { .. }
            )
        });
        evidence.map(|meta| meta.key).collect()
    }
}

/// Counts of S3 requests by HTTP operation kind plus total proxy-observed requests.
#[derive(Clone, Debug, Default)]
struct S3Snapshot {
    by_kind: BTreeMap<&'static str, u64>,
    proxy_requests: u64,
}

impl S3Snapshot {
    fn capture(server: &S3Server, proxy: &FaultProxy) -> Self {
        Self { by_kind: server.requests(), proxy_requests: proxy.counts().requests }
    }

    fn delta_since(&self, earlier: &Self) -> S3Delta {
        let mut by_kind = BTreeMap::new();
        for (&k, &v) in &self.by_kind {
            let prev = earlier.by_kind.get(k).copied().unwrap_or(0);
            let diff = v.saturating_sub(prev);
            if diff > 0 {
                by_kind.insert(k, diff);
            }
        }
        S3Delta { by_kind, total: self.proxy_requests.saturating_sub(earlier.proxy_requests) }
    }
}

#[derive(Clone, Debug, Default)]
struct S3Delta {
    by_kind: BTreeMap<&'static str, u64>,
    total: u64,
}

impl S3Delta {
    fn summary(&self) -> String {
        if self.by_kind.is_empty() {
            return format!("{} reqs", self.total);
        }
        let parts: Vec<String> = self.by_kind.iter().map(|(k, v)| format!("{k}={v}")).collect();
        format!("{} ({})", self.total, parts.join(", "))
    }
}

/// Guard that unmounts an XFS mountpoint on drop if still mounted.
struct MountGuard {
    mountpoint: PathBuf,
    mounted: bool,
}

impl MountGuard {
    fn mount_xfs(volume: &Path, mountpoint: &Path) -> Self {
        std::fs::create_dir_all(mountpoint).unwrap();
        run_cmd(
            "mount",
            &[
                "-t",
                "xfs",
                "-o",
                "loop,noatime",
                volume.to_str().unwrap(),
                mountpoint.to_str().unwrap(),
            ],
        );
        Self { mountpoint: mountpoint.to_owned(), mounted: true }
    }

    fn unmount(mut self) {
        if self.mounted {
            run_cmd("umount", &[self.mountpoint.to_str().unwrap()]);
            self.mounted = false;
        }
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if self.mounted {
            // Best-effort cleanup on test panic so loop devices and mountpoints are not leaked.
            let _ = Command::new("umount").arg("-l").arg(&self.mountpoint).status();
            self.mounted = false;
        }
    }
}

/// How a benchmark's daemon runs.
#[derive(Clone, Copy)]
struct Options {
    fsync: FuseSync,
    /// `bucket.defer_warm`.
    defer_warm: bool,
    /// Whether it keeps ephemeral cells (`disk.ephemeral_journal`), as a host forking them does.
    ephemeral: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { fsync: FuseSync::Uploaded, defer_warm: false, ephemeral: false }
    }
}

/// Running `cladefsd` child process with graceful SIGTERM shutdown and kill-on-drop fallback.
struct RunningDaemon {
    child: Option<Child>,
    control: PathBuf,
    fuse_mount: PathBuf,
}

impl RunningDaemon {
    fn start(
        host_dir: &Path,
        bucket_url: &str,
        s3_env: &[(String, String)],
        master_key: &str,
        token: u64,
        fsync: FuseSync,
    ) -> (Self, Duration) {
        let options = Options { fsync, ..Options::default() };
        Self::start_with(host_dir, bucket_url, s3_env, master_key, token, options)
    }

    fn start_with(
        host_dir: &Path,
        bucket_url: &str,
        s3_env: &[(String, String)],
        master_key: &str,
        token: u64,
        Options { fsync, defer_warm, ephemeral }: Options,
    ) -> (Self, Duration) {
        let disk_dir = host_dir.join("disk0");
        let fuse_mount = host_dir.join("fuse");
        std::fs::create_dir_all(&disk_dir).unwrap();
        std::fs::create_dir_all(&fuse_mount).unwrap();

        let control = host_dir.join("control.sock");
        let vm_socket = host_dir.join("vms.sock");

        let mut cfg = Config::default();
        cfg.daemon.vm_socket = Some(vm_socket.clone());
        cfg.daemon.control_socket = Some(control.clone());
        cfg.daemon.token = Some(token);
        cfg.bucket.url = Some(bucket_url.to_owned());
        cfg.bucket.upload_interval_secs = Some(1);
        cfg.bucket.defer_warm = defer_warm;
        cfg.disk.part_cache = true;
        cfg.kms.allow_local = Some(true);
        cfg.fuse.mountpoint = Some(fuse_mount.clone());
        cfg.fuse.fsync = fsync;
        if ephemeral {
            cfg.disk.ephemeral_journal = Some(host_dir.join("ephemeral"));
        }
        if std::env::var_os("CLADEFS_BENCH_REQUESTS").is_some() {
            cfg.telemetry.log_level =
                Some("info,bucket_cell::object_bucket=debug,bucket_cell::fetch=debug".to_owned());
        }
        cfg.disks.push(DiskEntryConfig {
            id: None,
            path: disk_dir,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: PlacementSpec::ReadWrite,
            durable: false,
            wal_dir: None,
        });

        let config_path = common::write_config(&host_dir.join("cladefs.toml"), &cfg);
        let started = Instant::now();
        let mut cmd = Command::new(resolve_bin(env!("CARGO_BIN_EXE_cladefsd")));
        cmd.args(["--config", config_path.to_str().unwrap()])
            .env("CLADEFS_MASTER_KEY", master_key)
            .env_remove("CLADEFS_KMS")
            .env_remove("CLADEFSD_BUCKET")
            .env_remove("CLADEFSD_TOKEN")
            .stdout(Stdio::null());
        // Each request of object storage logged, if `CLADEFS_BENCH_REQUESTS` names a directory, to
        // a file there named for its host's: what a boot's steps wait on, in order (board 16958).
        match std::env::var_os("CLADEFS_BENCH_REQUESTS") {
            Some(logs) => {
                let host = host_dir.file_name().unwrap().to_str().unwrap();
                let log = File::create(Path::new(&logs).join(format!("{host}.log"))).unwrap();
                cmd.stderr(Stdio::from(log));
            }
            None => {
                cmd.stderr(Stdio::piped());
            }
        }
        for (k, v) in s3_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawning cladefsd");

        let deadline = Instant::now() + Duration::from_secs(60);
        let fuse_str = fuse_mount.to_str().unwrap().to_owned();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let mut stderr = String::new();
                if let Some(mut err_pipe) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut err_pipe, &mut stderr);
                }
                panic!("cladefsd exited prematurely ({status}):\n{stderr}");
            }
            let sockets_ready = std::os::unix::net::UnixStream::connect(&control).is_ok()
                && std::os::unix::net::UnixStream::connect(&vm_socket).is_ok();
            let fuse_ready = sockets_ready
                && std::fs::read_to_string("/proc/self/mounts")
                    .map(|m| m.contains(&fuse_str))
                    .unwrap_or(false);
            if fuse_ready {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "cladefsd failed to serve control socket and FUSE mount within 60s"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let elapsed = started.elapsed();
        (Self { child: Some(child), control, fuse_mount }, elapsed)
    }

    fn cladefsctl(&self, args: &[&str]) -> String {
        let mut cmd = Command::new(resolve_bin(env!("CARGO_BIN_EXE_cladefsctl")));
        for name in ["CLADEFSD_GRPC", "CLADEFSD_BUCKET", "CLADEFSD_TOKEN", "CLADEFS_CONFIG"] {
            cmd.env_remove(name);
        }
        cmd.arg("--socket").arg(&self.control).args(args);
        let out = cmd.output().expect("running cladefsctl");
        assert!(
            out.status.success(),
            "cladefsctl {args:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn volume_path(&self, cell: &str) -> PathBuf {
        self.fuse_mount.join(cell).join("volume.img")
    }

    /// Gracefully drains and stops `cladefsd` via SIGTERM, ensuring FUSE unmounts cleanly.
    fn stop_gracefully(mut self) {
        if let Some(mut child) = self.child.take() {
            let pid = child.id().to_string();
            let _ = Command::new("kill").args(["-TERM", &pid]).status();
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match child.try_wait().unwrap() {
                    Some(status) => {
                        if !status.success() || std::env::var_os("CLADEFS_BENCH_DEBUG").is_some() {
                            let mut stderr = String::new();
                            if let Some(mut err_pipe) = child.stderr.take() {
                                let _ = std::io::Read::read_to_string(&mut err_pipe, &mut stderr);
                            }
                            eprintln!("cladefsd exited with {status} on SIGTERM:\n{stderr}");
                        }
                        break;
                    }
                    None if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    None => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Best-effort cleanup on test panic.
            let _ = child.kill();
            let _ = child.wait();
            let _ = Command::new("umount").arg("-l").arg(&self.fuse_mount).status();
        }
    }
}

fn run_cmd(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().unwrap_or_else(|e| {
        panic!("failed to spawn {program} {args:?}: {e}");
    });
    assert!(
        out.status.success(),
        "{program} {args:?} failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn check_prerequisites() {
    let uid = run_cmd("id", &["-u"]);
    assert_eq!(
        uid.trim(),
        "0",
        "fuse_cold_mount benchmark must run as root (for FUSE + loop + XFS)"
    );
    assert!(Path::new("/dev/fuse").exists(), "/dev/fuse missing");
    assert!(Path::new("/dev/loop-control").exists(), "/dev/loop-control missing");
    for tool in ["mkfs.xfs", "mount", "umount", "sync"] {
        let status = Command::new("which").arg(tool).stdout(Stdio::null()).status().unwrap();
        assert!(status.success(), "required tool `{tool}` not found in PATH");
    }
}

#[derive(Debug)]
struct PhaseResult {
    ms: u128,
    s3: S3Delta,
}

#[derive(Debug)]
struct AttachReport {
    label: String,
    daemon: PhaseResult,
    take: PhaseResult,
    stat: PhaseResult,
    open_fd: PhaseResult,
    mount: PhaseResult,
    total_ms: u128,
    total_s3: u64,
}

impl AttachReport {
    fn print_row(&self) {
        let open_ms = self.stat.ms + self.open_fd.ms;
        let open_reqs = self.stat.s3.total + self.open_fd.s3.total;
        println!(
            "| {:<24} | {:>5} ms ({:>2}) | {:>5} ms ({:>2}) | {:>5} ms ({:>2}) [{}+{}] | {:>6} ms ({:>3}) | {:>6} ms ({:>3}) |",
            self.label,
            self.daemon.ms,
            self.daemon.s3.total,
            self.take.ms,
            self.take.s3.total,
            open_ms,
            open_reqs,
            self.stat.ms,
            self.open_fd.ms,
            self.mount.ms,
            self.mount.s3.total,
            self.total_ms,
            self.total_s3,
        );
    }

    fn print_details(&self) {
        println!("  [{}] S3 breakdown:", self.label);
        println!("    daemon:  {:>5} ms | {}", self.daemon.ms, self.daemon.s3.summary());
        println!("    take:    {:>5} ms | {}", self.take.ms, self.take.s3.summary());
        println!("    stat:    {:>5} ms | {}", self.stat.ms, self.stat.s3.summary());
        println!("    open_fd: {:>5} ms | {}", self.open_fd.ms, self.open_fd.s3.summary());
        println!("    mount:   {:>5} ms | {}", self.mount.ms, self.mount.s3.summary());
    }
}

struct SegmentStats {
    total_segments: usize,
    under_64k: usize,
    under_256k: usize,
    total_bytes: u64,
    median_bytes: u64,
}

fn inspect_segments(
    runtime: &tokio::runtime::Runtime,
    server: &S3Server,
    prefix: &str,
) -> SegmentStats {
    let bucket = server.bucket(prefix);
    let objects = runtime.block_on(async { bucket.list("").await.unwrap() });
    let mut sizes: Vec<u64> = objects
        .into_iter()
        .filter(|m| {
            matches!(bucket_cell::layout::kind(&m.key), bucket_cell::layout::Kind::Segment { .. })
        })
        .map(|m| m.size)
        .collect();
    sizes.sort_unstable();
    let total_segments = sizes.len();
    let under_64k = sizes.iter().filter(|&&s| s <= 64 << 10).count();
    let under_256k = sizes.iter().filter(|&&s| s <= 256 << 10).count();
    let total_bytes: u64 = sizes.iter().sum();
    let median_bytes = if sizes.is_empty() { 0 } else { sizes[sizes.len() / 2] };
    SegmentStats { total_segments, under_64k, under_256k, total_bytes, median_bytes }
}

struct Scenario {
    storage_version: u32,
    commits: usize,
    rtt_ms: u64,
}

fn run_scenario(scenario: Scenario) -> (AttachReport, AttachReport, SegmentStats) {
    check_prerequisites();
    let bench = Bench::start(Some(scenario.storage_version));
    let Bench { runtime, server, proxy, bucket_url, master_key, s3_env } = &bench;
    let prefix = Bench::PREFIX;

    let workdir = tempfile::tempdir().unwrap();

    // --- SETUP PHASE (0 ms RTT): create 32 GiB XFS volume + N periodic sync commits ---
    let setup_dir = workdir.path().join("setup_host");
    let (setup_daemon, _) =
        RunningDaemon::start(&setup_dir, &bucket_url, &s3_env, &master_key, 1, FuseSync::Uploaded);
    let cap_str = VOLUME_CAPACITY.to_string();
    let cell = setup_daemon.cladefsctl(&["create", "--kind", "disk", &cap_str]).trim().to_owned();
    let setup_volume = setup_daemon.volume_path(&cell);
    run_cmd("mkfs.xfs", &["-q", setup_volume.to_str().unwrap()]);

    let setup_xfs = workdir.path().join("setup_xfs");
    let expected_last_payload = format!("commit-payload-{}", scenario.commits);
    {
        let mnt = MountGuard::mount_xfs(&setup_volume, &setup_xfs);
        // Simulate periodic 2-minute browser/profile syncs: each cycle creates/updates a batch of
        // small files + directory entries (advancing XFS's 64 MiB circular log by ~64–128 KiB per
        // cycle so `xlog_verify_head` and `xlog_find_head` span dozens of historic segments and
        // cold L1 radix-tree nodes) and flushes via `sync -f`.
        for i in 1..=scenario.commits {
            let dir = setup_xfs.join(format!("profile_{:03}", i % 32));
            std::fs::create_dir_all(&dir).unwrap();
            let mut rng = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            for j in 0..24usize {
                let path = dir.join(format!("state_{i:04}_{j:02}.dat"));
                let mut f =
                    OpenOptions::new().create(true).write(true).truncate(true).open(&path).unwrap();
                let mut buf = vec![0u8; 4096];
                // Half semi-random bytes (realistic browser/SQLite payload compressibility).
                for chunk in buf[..2048].chunks_exact_mut(8) {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    chunk.copy_from_slice(&rng.to_le_bytes());
                }
                if j == 0 {
                    let marker = format!("commit-payload-{i}");
                    buf[..marker.len()].copy_from_slice(marker.as_bytes());
                }
                f.write_all(&buf).unwrap();
            }
            // Force one XFS log flush + FUSE_FSYNC (uploaded segment) per cycle.
            run_cmd("sync", &["-f", setup_xfs.to_str().unwrap()]);
        }
        mnt.unmount();
    }
    setup_daemon.stop_gracefully();

    let seg_stats = inspect_segments(&runtime, &server, prefix);
    assert!(
        seg_stats.total_segments >= scenario.commits,
        "expected >= {} segments after {} commits, got {}",
        scenario.commits,
        scenario.commits,
        seg_stats.total_segments
    );

    // --- MEASURED COLD ATTACH PHASE (100 ms RTT, empty local disk + empty part cache) ---
    proxy.set_latency(Duration::from_millis(scenario.rtt_ms));

    let cold_dir = workdir.path().join("cold_host");
    let s0 = S3Snapshot::capture(&server, &proxy);
    let (cold_daemon, daemon_dur) =
        RunningDaemon::start(&cold_dir, &bucket_url, &s3_env, &master_key, 2, FuseSync::Uploaded);
    let s1 = S3Snapshot::capture(&server, &proxy);

    let take_t0 = Instant::now();
    cold_daemon.cladefsctl(&["take", "--kind", "disk", &cap_str, &cell, "2"]);
    let take_dur = take_t0.elapsed();
    let s2 = S3Snapshot::capture(&server, &proxy);

    // Mirror `browsish-volume attach`: `[ -f "$image" ]` (`stat(2)`) then `exec 8<"$image"` (`open(2)`).
    let cold_volume = cold_daemon.volume_path(&cell);
    let stat_t0 = Instant::now();
    let meta = std::fs::metadata(&cold_volume).expect("stat volume.img");
    assert_eq!(meta.len(), VOLUME_CAPACITY);
    let stat_dur = stat_t0.elapsed();
    let s3 = S3Snapshot::capture(&server, &proxy);

    let open_t0 = Instant::now();
    let held_fd = File::open(&cold_volume).expect("open volume.img");
    let open_dur = open_t0.elapsed();
    let s4 = S3Snapshot::capture(&server, &proxy);

    let cold_xfs = workdir.path().join("cold_xfs");
    let mount_t0 = Instant::now();
    let cold_mnt = MountGuard::mount_xfs(&cold_volume, &cold_xfs);
    let mount_dur = mount_t0.elapsed();
    let s5 = S3Snapshot::capture(&server, &proxy);

    // Verify mounted filesystem integrity.
    let verify_path = cold_xfs
        .join(format!("profile_{:03}", scenario.commits % 32))
        .join(format!("state_{:04}_00.dat", scenario.commits));
    let read_back = std::fs::read(&verify_path).expect("reading last committed file");
    assert!(
        read_back.starts_with(expected_last_payload.as_bytes()),
        "mounted XFS payload mismatch"
    );

    cold_mnt.unmount();
    drop(held_fd);

    let cold_report = AttachReport {
        label: format!("cold v{} ({}c)", scenario.storage_version, scenario.commits),
        daemon: PhaseResult { ms: daemon_dur.as_millis(), s3: s1.delta_since(&s0) },
        take: PhaseResult { ms: take_dur.as_millis(), s3: s2.delta_since(&s1) },
        stat: PhaseResult { ms: stat_dur.as_millis(), s3: s3.delta_since(&s2) },
        open_fd: PhaseResult { ms: open_dur.as_millis(), s3: s4.delta_since(&s3) },
        mount: PhaseResult { ms: mount_dur.as_millis(), s3: s5.delta_since(&s4) },
        total_ms: (daemon_dur + take_dur + stat_dur + open_dur + mount_dur).as_millis(),
        total_s3: s5.delta_since(&s0).total,
    };

    // --- WARM LOCAL CACHE REFERENCE (same host dir with populated PartCache, 100 ms RTT) ---
    cold_daemon.stop_gracefully();

    let w0 = S3Snapshot::capture(&server, &proxy);
    let (warm_daemon, warm_daemon_dur) =
        RunningDaemon::start(&cold_dir, &bucket_url, &s3_env, &master_key, 3, FuseSync::Uploaded);
    let w1 = S3Snapshot::capture(&server, &proxy);
    // Cell is already present on warm_daemon's local disk; no `take` needed.
    let warm_volume = warm_daemon.volume_path(&cell);
    let w_stat_t0 = Instant::now();
    let w_meta = std::fs::metadata(&warm_volume).expect("warm stat volume.img");
    assert_eq!(w_meta.len(), VOLUME_CAPACITY);
    let w_stat_dur = w_stat_t0.elapsed();
    let w2 = S3Snapshot::capture(&server, &proxy);

    let w_open_t0 = Instant::now();
    let w_held_fd = File::open(&warm_volume).expect("warm open volume.img");
    let w_open_dur = w_open_t0.elapsed();
    let w3 = S3Snapshot::capture(&server, &proxy);

    let warm_xfs = workdir.path().join("warm_xfs");
    let w_mount_t0 = Instant::now();
    let warm_mnt = MountGuard::mount_xfs(&warm_volume, &warm_xfs);
    let w_mount_dur = w_mount_t0.elapsed();
    let w4 = S3Snapshot::capture(&server, &proxy);

    warm_mnt.unmount();
    drop(w_held_fd);
    warm_daemon.stop_gracefully();

    let warm_report = AttachReport {
        label: format!("warm v{} ({}c)", scenario.storage_version, scenario.commits),
        daemon: PhaseResult { ms: warm_daemon_dur.as_millis(), s3: w1.delta_since(&w0) },
        take: PhaseResult { ms: 0, s3: S3Delta::default() },
        stat: PhaseResult { ms: w_stat_dur.as_millis(), s3: w2.delta_since(&w1) },
        open_fd: PhaseResult { ms: w_open_dur.as_millis(), s3: w3.delta_since(&w2) },
        mount: PhaseResult { ms: w_mount_dur.as_millis(), s3: w4.delta_since(&w3) },
        total_ms: (warm_daemon_dur + w_stat_dur + w_open_dur + w_mount_dur).as_millis(),
        total_s3: w4.delta_since(&w0).total,
    };

    (cold_report, warm_report, seg_stats)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn print_header(rtt_ms: u64) {
    println!("\n=== Cold FUSE 32 GiB XFS Attach Benchmark (RTT = {rtt_ms} ms) ===");
    println!(
        "| {:<24} | {:>13} | {:>13} | {:>23} | {:>15} | {:>15} |",
        "scenario", "daemon (S3)", "take (S3)", "open (S3) [stat+fd]", "mount (S3)", "total (S3)"
    );
    println!("|---|---:|---:|---:|---:|---:|");
}

#[test]
#[ignore = "root's: mounts FUSE and XFS on a loop device under 100 ms S3 RTT (board 16870)"]
fn cold_xfs_mount_repro_storage_v5() {
    let rtt_ms = env_u64("CLADEFS_BENCH_RTT_MS", DEFAULT_RTT_MS);
    let custom_commits =
        std::env::var("CLADEFS_BENCH_COMMITS").ok().and_then(|v| v.parse::<usize>().ok());
    let commit_counts: Vec<usize> = match custom_commits {
        Some(n) => vec![n],
        None => vec![35, 70],
    };

    let mut results = Vec::new();
    for commits in commit_counts {
        let (cold, warm, stats) = run_scenario(Scenario {
            storage_version: bucket_cell::layout::STORAGE_SHARED_FAST_WAL,
            commits,
            rtt_ms,
        });
        println!(
            "Setup segments (storage=5, {commits} commits): {} total, {} <= 64 KiB, {} <= 256 KiB, median {} B, total {} KiB",
            stats.total_segments,
            stats.under_64k,
            stats.under_256k,
            stats.median_bytes,
            stats.total_bytes >> 10
        );
        results.push((cold, warm));
    }

    print_header(rtt_ms);
    for (cold, warm) in &results {
        cold.print_row();
        warm.print_row();
    }
    println!();
    for (cold, warm) in &results {
        cold.print_details();
        warm.print_details();
    }
}

#[test]
#[ignore = "root's: mounts FUSE and XFS on a loop device under 100 ms S3 RTT (board 16870)"]
fn cold_xfs_mount_repro_current_storage() {
    let rtt_ms = env_u64("CLADEFS_BENCH_RTT_MS", DEFAULT_RTT_MS);
    let commits = env_u64("CLADEFS_BENCH_COMMITS", 35) as usize;
    let storage_version = formats::Gates::current().storage;

    let (cold, warm, stats) = run_scenario(Scenario { storage_version, commits, rtt_ms });
    println!(
        "Setup segments (storage={storage_version}, {commits} commits): {} total, {} <= 64 KiB, {} <= 256 KiB, median {} B, total {} KiB",
        stats.total_segments,
        stats.under_64k,
        stats.under_256k,
        stats.median_bytes,
        stats.total_bytes >> 10
    );
    print_header(rtt_ms);
    cold.print_row();
    warm.print_row();
    println!();
    cold.print_details();
    warm.print_details();
}

/// Measures `bucket.defer_warm = true` + persistent disk boot read-evidence across two cold wakes
/// on an aged 32 GiB XFS volume with 16 incompressible 128 KiB profile files spread across
/// distinct segments (simulating Chrome's cold profile reads).
#[test]
#[ignore = "root's: mounts FUSE and XFS on a loop device under 100 ms S3 RTT"]
fn cold_xfs_mount_defer_warm_and_boot_evidence() {
    check_prerequisites();

    let rtt_ms = env_u64("CLADEFS_BENCH_RTT_MS", DEFAULT_RTT_MS);
    let bench = Bench::start(None);
    let Bench { server, proxy, bucket_url, master_key, s3_env, .. } = &bench;

    let workdir = tempfile::tempdir().unwrap();

    // Build an aged profile volume with 16 incompressible 1.125 MiB files in separate segments
    // (each > 1 MiB `extent_frame::PART` so general single-part small-segment warming skips them,
    // mirroring real aged Chrome SQLite/Cache/V8 profile files) followed by 8 newer overwrite
    // commits.
    let setup_dir = workdir.path().join("setup");
    let (setup_daemon, _) =
        RunningDaemon::start(&setup_dir, &bucket_url, &s3_env, &master_key, 1, FuseSync::Uploaded);
    let cap_str = VOLUME_CAPACITY.to_string();
    let cell = setup_daemon.cladefsctl(&["create", "--kind", "disk", &cap_str]).trim().to_owned();
    let setup_volume = setup_daemon.volume_path(&cell);
    run_cmd("mkfs.xfs", &["-q", setup_volume.to_str().unwrap()]);

    let setup_xfs = workdir.path().join("setup_xfs");
    let setup_mnt = MountGuard::mount_xfs(&setup_volume, &setup_xfs);
    let mut profile_files: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..16u64 {
        let mut data = Vec::with_capacity(1152 << 10);
        let mut s = (i + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        while data.len() < (1152 << 10) {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            data.extend_from_slice(&z.to_le_bytes());
        }
        let rel = format!("profile_{i:02}.bin");
        std::fs::write(setup_xfs.join(&rel), &data).unwrap();
        run_cmd("sync", &["-f", setup_xfs.to_str().unwrap()]);
        profile_files.push((rel, data));
    }
    for j in 0..8u64 {
        let p = setup_xfs.join(format!("recent_{j:02}.dat"));
        std::fs::write(&p, vec![(j as u8).wrapping_add(1); 16 << 10]).unwrap();
        run_cmd("sync", &["-f", setup_xfs.to_str().unwrap()]);
    }
    setup_mnt.unmount();
    setup_daemon.stop_gracefully();

    proxy.set_latency(Duration::from_millis(rtt_ms));

    let run_wake = |dir_name: &str, label: &str, token: u64, defer_warm: bool| {
        let host_dir = workdir.path().join(dir_name);
        let read_before = server.reads().len();
        let s0 = S3Snapshot::capture(&server, &proxy);
        let options = Options { defer_warm, ..Options::default() };
        let (daemon, daemon_dur) = bench.daemon(&host_dir, token, options);
        let s1 = S3Snapshot::capture(&server, &proxy);
        let take_t0 = Instant::now();
        let token_str = token.to_string();
        daemon.cladefsctl(&["take", "--kind", "disk", &cap_str, &cell, &token_str]);
        let take_dur = take_t0.elapsed();
        let s2 = S3Snapshot::capture(&server, &proxy);

        let vol = daemon.volume_path(&cell);
        let open_t0 = Instant::now();
        assert_eq!(std::fs::metadata(&vol).unwrap().len(), VOLUME_CAPACITY);
        let fd = File::open(&vol).unwrap();
        let open_dur = open_t0.elapsed();
        let s3 = S3Snapshot::capture(&server, &proxy);

        let xfs_dir = workdir.path().join(format!("{dir_name}_xfs"));
        let mount_t0 = Instant::now();
        let mnt = MountGuard::mount_xfs(&vol, &xfs_dir);
        let mount_dur = mount_t0.elapsed();
        let s4 = S3Snapshot::capture(&server, &proxy);

        // Simulate Chrome synchronously reading its 16 older profile files one by one.
        let read_t0 = Instant::now();
        for (rel, expected) in &profile_files {
            let got = std::fs::read(xfs_dir.join(rel)).unwrap();
            assert_eq!(&got, expected, "{label}: mismatch reading {rel}");
        }
        let read_dur = read_t0.elapsed();
        let s5 = S3Snapshot::capture(&server, &proxy);
        // What its reads cost: the bytes fetched for the bytes read, as browsish's profile cell
        // measures (board 16978); what it read into memory ahead of reads that go around the
        // extent cache (none: its prediction goes to the part cache alone); and no byte of an
        // immutable object fetched twice.
        let [prefetches, page_ins, read_bytes] =
            ["prefetches", "prefetch_page_ins", "read_bytes"].map(|name| counter(&daemon, name));
        let counters = daemon.cladefsctl(&["counters"]);
        let downloaded = (counters.lines())
            .find_map(|l| l.strip_prefix("object_storage.downloaded_bytes "))
            .map_or(0, |n| n.trim().parse::<u64>().unwrap());
        println!(
            "  costs [{label}]: {prefetches} parts ahead, {page_ins} paged in, {downloaded} bytes \
             downloaded for {read_bytes} read ({:.1}x)",
            downloaded as f64 / read_bytes.max(1) as f64,
        );
        let twice = report_fetched_twice(dir_name, &server.reads()[read_before..]);
        assert_eq!(page_ins, 0, "{label}: read into memory ahead of reads around it");
        assert_eq!(twice, 0, "{label}: GETs that fetched bytes again");

        mnt.unmount();
        drop(fd);
        // Allow detached boot-evidence recording PUT to land under simulated RTT.
        std::thread::sleep(Duration::from_millis(rtt_ms * 4 + 250));
        daemon.stop_gracefully();

        let d_daemon = s1.delta_since(&s0);
        let d_take = s2.delta_since(&s1);
        let d_open = s3.delta_since(&s2);
        let d_mount = s4.delta_since(&s3);
        let d_read = s5.delta_since(&s4);
        let d_total = s5.delta_since(&s0);
        println!(
            "| {:<28} | {:>5}ms ({:>2}) | {:>5}ms ({:>2}) | {:>4}ms ({:>2}) | {:>5}ms ({:>2}) | {:>5}ms ({:>2}) | {:>5}ms ({:>3}) |",
            label,
            daemon_dur.as_millis(),
            d_daemon.total,
            take_dur.as_millis(),
            d_take.total,
            open_dur.as_millis(),
            d_open.total,
            mount_dur.as_millis(),
            d_mount.total,
            read_dur.as_millis(),
            d_read.total,
            (daemon_dur + take_dur + open_dur + mount_dur + read_dur).as_millis(),
            d_total.total,
        );
        println!(
            "  details [{label}]: daemon=({}) take=({}) mount=({}) profile=({})",
            d_daemon.summary(),
            d_take.summary(),
            d_mount.summary(),
            d_read.summary(),
        );
        (daemon_dur, take_dur, mount_dur, read_dur)
    };

    println!("\n=== Defer-Warm + Persistent Boot Read-Evidence Benchmark (RTT = {rtt_ms} ms) ===");
    println!(
        "| {:<28} | {:>12} | {:>12} | {:>11} | {:>12} | {:>12} | {:>13} |",
        "wake", "daemon (S3)", "take (S3)", "open (S3)", "mount (S3)", "profile (S3)", "total (S3)"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|");
    let (d1, t1, _, r1) = run_wake("wake1", "wake1 (defer, no evidence)", 2, true);
    let evidence_objs = bench.evidence().len();
    assert!(evidence_objs > 0, "wake1 must persist at least one disk boot evidence recording");
    let (d2, t2, _, r2) = run_wake("wake2", "wake2 (defer, with evidence)", 3, true);
    let (d3, t3, _, _) = run_wake("wake3", "wake3 (sync, with evidence)", 4, false);
    println!(
        "\ndefer_warm daemon+take: {}ms+{}ms={}ms (defer) vs {}ms+{}ms={}ms (sync); evidence objs after wake1: {evidence_objs}; aged profile read: {} ms -> {} ms",
        d2.as_millis(),
        t2.as_millis(),
        (d2 + t2).as_millis(),
        d3.as_millis(),
        t3.as_millis(),
        (d3 + t3).as_millis(),
        r1.as_millis(),
        r2.as_millis()
    );
    assert!(
        r2 < r1 / 2,
        "expected boot read-evidence prefetch to cut aged profile reads by >2x ({} ms -> {} ms)",
        r1.as_millis(),
        r2.as_millis()
    );
    let _ = (d1, t1);
}

/// `count` files of 1.125 MiB of incompressible bytes, each over a part (`extent_frame::PART`),
/// seeded by `seed`: what a runtime's bundle holds.
fn incompressible_files(seed: u64, count: u64) -> Vec<(String, Vec<u8>)> {
    (0..count)
        .map(|i| {
            let mut data = Vec::with_capacity(1152 << 10);
            let mut s = (seed + i + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            while data.len() < (1152 << 10) {
                s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = s;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                data.extend_from_slice(&z.to_le_bytes());
            }
            (format!("runtime_{i:03}.bin"), data)
        })
        .collect()
}

/// Whether the object at `key`, a key of the bench's bucket's, never changes once written: a
/// segment's, an extent's or a checkpoint's, whose bytes a host fetches once and keeps in its part
/// cache. A cell's head and states, and the bucket's records, are read again by the protocols
/// that read them, as they may have changed.
fn immutable(key: &str) -> bool {
    use bucket_cell::layout::Kind;
    let key = key.strip_prefix(Bench::PREFIX).unwrap_or(key);
    let kind = bucket_cell::layout::kind(key);
    matches!(kind, Kind::Segment { .. } | Kind::Extent { .. } | Kind::Checkpoint { .. })
}

/// Of `reads`, a boot's GETs, each object's and range, those of immutable objects ([`immutable`])
/// that read bytes an earlier one did.
fn fetched_twice(reads: &[(String, std::ops::Range<u64>)]) -> Vec<(String, std::ops::Range<u64>)> {
    let mut by_object: BTreeMap<&str, Vec<std::ops::Range<u64>>> = BTreeMap::new();
    for (key, range) in reads.iter().filter(|(key, _)| immutable(key)) {
        by_object.entry(key).or_default().push(range.clone());
    }
    let mut twice = Vec::new();
    for (key, mut ranges) in by_object {
        ranges.sort_by_key(|range| (range.start, range.end));
        let mut end = 0;
        for range in ranges {
            if range.start < end {
                twice.push((key.to_owned(), range.clone()));
            }
            end = end.max(range.end);
        }
    }
    twice
}

/// Prints what of `reads`, a boot's GETs, fetched bytes of immutable objects again
/// ([`fetched_twice`]), with the GETs of the first few such objects in order, which say which
/// fetched them first, under `name`; and how many there were.
fn report_fetched_twice(name: &str, reads: &[(String, std::ops::Range<u64>)]) -> usize {
    let twice = fetched_twice(reads);
    let bytes: u64 = twice.iter().map(|(_, range)| range.end - range.start).sum();
    for (key, range) in &twice {
        println!("| {name:<8} | fetched again: {key} {}..{}", range.start, range.end);
    }
    let mut shown: Vec<&str> = twice.iter().map(|(key, _)| key.as_str()).collect();
    shown.dedup();
    for key in shown.into_iter().take(3) {
        let all = reads.iter().filter(|(k, _)| k.as_str() == key).map(|(_, r)| format!("{r:?}"));
        println!("| {name:<8} | {key} read as {}", all.collect::<Vec<_>>().join(", "));
    }
    println!("| {name:<8} | {} GETs fetched bytes again, {bytes} bytes |", twice.len());
    twice.len()
}

/// The daemon's counter `name`, as `cladefsctl stats` prints it.
fn counter(daemon: &RunningDaemon, name: &str) -> u64 {
    let stats = daemon.cladefsctl(&["stats", "--leave-out", "vms"]);
    let line = format!("cladefsd.counters.{name} ");
    let value = stats.lines().find_map(|l| l.strip_prefix(&line));
    value.unwrap_or_else(|| panic!("no {name} in {stats}")).trim().parse().unwrap()
}

/// Board 16943: `browsish`'s runtime boot. Its runtime (Chrome and its rootfs) is a version of a
/// 32 GiB XFS image; each container is a fresh host with an empty disk and part cache, over a
/// bucket at `CLADEFS_BENCH_RTT_MS`, which forks the version ephemerally, loop-mounts the fork's
/// `volume.img`, reads its runtime's files as Chrome's start reads its bundle, and is destroyed a
/// few seconds after: its daemon killed, nothing closed. The first boot's recording, written as it
/// went, survives its host; the second boot predicts its reads, fetches them ahead, and reads
/// the runtime more than twice as fast.
#[test]
#[ignore = "root's: mounts FUSE and XFS on a loop device under 100 ms S3 RTT (board 16943)"]
fn ephemeral_forks_of_a_version_boot_from_earlier_forks_evidence() {
    check_prerequisites();
    let rtt_ms = env_u64("CLADEFS_BENCH_RTT_MS", DEFAULT_RTT_MS);
    let files = env_u64("CLADEFS_BENCH_FILES", 32);
    let bench = Bench::start(None);
    let workdir = tempfile::tempdir().unwrap();
    let runtime_files = incompressible_files(0, files);

    // The runtime's version, made at 0 ms RTT.
    let (setup, _) = bench.daemon(&workdir.path().join("setup"), 1, Options::default());
    let cap_str = VOLUME_CAPACITY.to_string();
    let cell = setup.cladefsctl(&["create", "--kind", "disk", &cap_str]).trim().to_owned();
    let setup_volume = setup.volume_path(&cell);
    run_cmd("mkfs.xfs", &["-q", setup_volume.to_str().unwrap()]);
    let setup_xfs = workdir.path().join("setup_xfs");
    let mnt = MountGuard::mount_xfs(&setup_volume, &setup_xfs);
    for (rel, data) in &runtime_files {
        std::fs::write(setup_xfs.join(rel), data).unwrap();
        run_cmd("sync", &["-f", setup_xfs.to_str().unwrap()]);
    }
    mnt.unmount();
    let version = setup.cladefsctl(&["version", &cell]).trim().to_owned();
    setup.stop_gracefully();

    bench.proxy.set_latency(Duration::from_millis(rtt_ms));
    let options = Options { ephemeral: true, ..Options::default() };
    let boot = |name: &str, token: u64| {
        let read_before = bench.server.reads().len();
        let (daemon, _) = bench.daemon(&workdir.path().join(name), token, options);
        let s0 = bench.snapshot();
        let fork_t0 = Instant::now();
        let fork = daemon.cladefsctl(&["fork-version", "--ephemeral", &cell, &version]);
        let fork = fork.trim().to_owned();
        let fork_dur = fork_t0.elapsed();
        let volume = daemon.volume_path(&fork);
        let fd = File::open(&volume).unwrap();
        let mount_t0 = Instant::now();
        let xfs = workdir.path().join(format!("{name}_xfs"));
        let mnt = MountGuard::mount_xfs(&volume, &xfs);
        let mount_dur = mount_t0.elapsed();
        let read_t0 = Instant::now();
        for (rel, expected) in &runtime_files {
            let got = std::fs::read(xfs.join(rel)).unwrap();
            assert!(&got == expected, "{name}: {rel} differs");
        }
        let read_dur = read_t0.elapsed();
        let delta = bench.snapshot().delta_since(&s0);
        // Destroyed a few seconds after it served, as a container is: its daemon killed first,
        // nothing closed, then the mounts over it let go of. Its counters read just before, its
        // boot's measure among them, counted as it goes (board 16958).
        std::thread::sleep(Duration::from_secs(2));
        let prefetches = counter(&daemon, "prefetches");
        let counted = [
            "predicted_units",
            "predicted_read",
            "read_unpredicted",
            "prefetch_page_ins",
            "fetched_bytes",
            "read_bytes",
        ]
        .map(|name| format!("{name} {}", counter(&daemon, name)));
        let downloaded = daemon.cladefsctl(&["counters"]);
        let downloaded =
            downloaded.lines().find(|l| l.starts_with("object_storage.downloaded_bytes"));
        drop(daemon);
        drop(mnt);
        drop(fd);
        let reads = &bench.server.reads()[read_before..];
        let twice = report_fetched_twice(name, reads);
        // And how often it read the objects that change: each again a round trip (board 16980).
        let mut mutable: BTreeMap<&str, usize> = BTreeMap::new();
        for (key, _) in reads.iter().filter(|(key, _)| !immutable(key)) {
            *mutable.entry(key.as_str()).or_default() += 1;
        }
        let again = mutable.iter().filter(|(_, n)| **n > 1).map(|(k, n)| format!("{k} {n}x"));
        println!("| {name:<8} | read more than once: {} |", again.collect::<Vec<_>>().join(", "));
        println!(
            "| {name:<8} | fork {:>5} ms | mount {:>5} ms | runtime {:>6} ms | {:>5} parts ahead | {} |",
            fork_dur.as_millis(),
            mount_dur.as_millis(),
            read_dur.as_millis(),
            prefetches,
            delta.summary(),
        );
        println!("|          | {} | {} |", counted.join(", "), downloaded.unwrap_or("-"));
        (read_dur, prefetches, twice)
    };

    println!("\n=== Ephemeral forks of a version booting (RTT = {rtt_ms} ms, {files} files) ===");
    let (first, first_ahead, first_twice) = boot("first", 2);
    let recorded = bench.evidence();
    assert!(!recorded.is_empty(), "the first boot's recording must survive its host's kill");
    let (second, second_ahead, second_twice) = boot("second", 3);
    println!(
        "runtime read: {} ms -> {} ms; parts fetched ahead: {first_ahead} -> {second_ahead}; recordings: {}",
        first.as_millis(),
        second.as_millis(),
        recorded.len(),
    );
    // No byte of an object fetched twice in a boot: the fork-version's prefetch, the opening's
    // and the guest's reads join each other's fetches or find what they fetched in the part cache
    // (board 16968: a boot that downloaded every predicted part twice).
    assert_eq!((first_twice, second_twice), (0, 0), "GETs that fetched bytes again, by boot");
    assert_eq!(first_ahead, 0, "the first boot has no prediction");
    assert!(second_ahead > files, "the second boot fetches its runtime's parts ahead");
    assert!(
        second < first / 2,
        "expected the version's boot evidence to cut the runtime's reads by >2x ({} ms -> {} ms)",
        first.as_millis(),
        second.as_millis(),
    );
}
