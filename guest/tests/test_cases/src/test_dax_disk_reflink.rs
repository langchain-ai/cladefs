// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Heavy XFS reflink (`reflink=1`, `-o dax=always`, `su=2m,sw=1`) Firecracker KVM E2E stress and
//! durability test on `/dev/vext0` (`F_DISK`).
//!
//! Exercises the shared `reflink_stress` engine (`FICLONE` chains/fan-out, `FICLONERANGE`
//! cross-file/PMD-crossing/holes/unwritten/self-clone, multi-target `FIDEDUPERANGE` SAME+DIFFERS,
//! aligned & unaligned `copy_file_range`, `FALLOC_FL_UNSHARE_RANGE`, `PUNCH_HOLE`, `ZERO_RANGE`,
//! `COLLAPSE_RANGE`, `INSERT_RANGE`, unaligned `ftruncate`, fragmented multi-extent CoW,
//! concurrent multi-threaded reader/CoW-writer/cloner churn, `MAP_SHARED` PMD/PTE no-`msync` CoW,
//! `FIEMAP_EXTENT_SHARED` assertions, and deterministic multi-file `reflink-fsx`) across three
//! phases with cold bucket restores:
//!
//! 1. **`write`**: formats a 1 GiB `F_DISK` cell with XFS (`-d su=2m,sw=1 -m reflink=1 -b size=4096`),
//!    mounts `-o dax=always`, runs the full directed matrix and Round 1 of multi-file `reflink-fsx`,
//!    verifies both against the host-side Untracked DAX Mutation Oracle (`VerifyDiskDax`), and
//!    syncs the cell to a shared bucket.
//! 2. **`reclaim_crash`**: cold-restores the cell onto a fresh `cladefsd` daemon with eager
//!    private-page reclaim (`CLADEFS_DISK_PRIVATE_BYTES=0`) and bucket latency (15 ms), verifies
//!    Phase 1 files survived cold restore, executes Round 2 of deterministic multi-file
//!    `reflink-fsx`, `fsync`s all live files and directories, launches active background reflink/CoW
//!    churn, asserts host `cladefsd_disk_reclaimed_nodes_total > 0`, and immediately `SIGKILL`s
//!    Firecracker mid-flight.
//! 3. **`verify`**: cold-restores onto a third fresh daemon, mounts XFS `-o dax=always` (replaying
//!    the XFS journal), drops caches, verifies `STATX_ATTR_DAX`, checks EVERY byte of EVERY
//!    directed file and Round 1+2 `reflink-fsx` file via both `pread` and `MAP_SHARED` against the
//!    replayed in-memory model, runs a final host-side `VerifyDiskDax` barrier after clean `umount`,
//!    and verifies on-disk XFS metadata with `xfs_repair -n`.

use macros::{guest, host};

pub struct TestDaxDiskReflink;

const MIB: u64 = 1 << 20;
const DISK_CAP: u64 = 1024 * MIB;
#[cfg(feature = "host")]
const WINDOW: u64 = DISK_CAP;
#[cfg(feature = "host")]
const VCPUS: u8 = 4;
#[cfg(feature = "host")]
const RAM_MIB: u32 = 1024;

const PHASE_ENV: &str = "CLADEFS_REFLINK_PHASE";
const SEED_ENV: &str = "CLADEFS_REFLINK_SEED";
const OPS_ENV: &str = "CLADEFS_REFLINK_OPS";
const ORACLE_ENV: &str = "CLADEFS_REFLINK_ORACLE";

#[cfg(feature = "host")]
const DEFAULT_SEED: u64 = 0x7265_666c_696e_6b46;
#[cfg(feature = "host")]
const DEFAULT_OPS: usize = 120;

const ORACLE_PORT: u32 = 5085;
const CRASH_PORT: u32 = 5086;

#[host]
mod host {
    use super::*;
    use crate::common::{
        cladefs_guest_should_run, control, create_disk_cell, give_to_the_jail,
        guest_kernel_slowness, setup_rootfs, spawn_host_daemon, wait_closed,
    };
    use crate::dax_oracle::{bind_oracle_listener, wait_vm_with_oracle};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, PlaceCellRequest, SyncCellRequest,
    };
    use std::ffi::{CString, OsStr};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::time::Duration;

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache xfsprogs xfsprogs-extra util-linux
";

    struct ManagedDaemon<'a> {
        test_setup: &'a TestSetup,
        child: std::process::Child,
    }

    impl<'a> ManagedDaemon<'a> {
        fn new(test_setup: &'a TestSetup, child: std::process::Child) -> Self {
            Self { test_setup, child }
        }

        fn stop(mut self) {
            let pid = self.child.id();
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = self.test_setup.unregister_cleanup_pid(pid);
        }
    }

    impl Drop for ManagedDaemon<'_> {
        fn drop(&mut self) {
            if matches!(self.child.try_wait(), Ok(None)) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
            let _ = self.test_setup.unregister_cleanup_pid(self.child.id());
        }
    }

    #[derive(Debug, Default)]
    struct DiskReclaimMetrics {
        reclaimed_nodes: u64,
        reclaimed_bytes: u64,
    }

    fn scrape_disk_reclaim(address: SocketAddr) -> anyhow::Result<DiskReclaimMetrics> {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))
            .with_context(|| format!("connecting to daemon metrics at {address}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        let (head, body) = response.split_once("\r\n\r\n").context("malformed metrics response")?;
        ensure!(head.starts_with("HTTP/1.1 200"), "metrics HTTP error: {head}");
        let mut out = DiskReclaimMetrics::default();
        for line in body.lines() {
            if let Some((name, val)) = line.split_once(' ') {
                let parsed = val.trim().parse::<u64>().ok();
                match (name, parsed) {
                    ("cladefsd_disk_reclaimed_nodes_total", Some(v)) => out.reclaimed_nodes = v,
                    ("cladefsd_disk_reclaimed_bytes_total", Some(v)) => out.reclaimed_bytes = v,
                    _ => {}
                }
            }
        }
        Ok(out)
    }

    fn sync_cell(cladefsd: &Path, cell: cladefs::CellId) -> anyhow::Result<()> {
        control(cladefsd)?.call(async |client| {
            client.sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id }).await
        })?;
        Ok(())
    }

    fn place_cold_cell(cladefsd: &Path, cell: cladefs::CellId, token: u64) -> anyhow::Result<()> {
        let ctrl = control(cladefsd)?;
        ctrl.call(async |client| {
            client
                .create_cell(CreateCellRequest {
                    capacity: DISK_CAP,
                    tenant: cell.tenant,
                    cell: cell.id,
                    kind: CellKind::Disk.into(),
                    ..Default::default()
                })
                .await
        })
        .with_context(|| format!("create_cell {cell} for cold restore token={token}"))?;
        ctrl.call(async |client| {
            client.place_cell(PlaceCellRequest { tenant: cell.tenant, cell: cell.id, token }).await
        })
        .with_context(|| format!("place_cell {cell} token={token}"))?;
        Ok(())
    }

    fn build_vm(
        phase: &str,
        seed: u64,
        ops: usize,
        use_oracle: bool,
        cell: cladefs::CellId,
        cladefsd: &Path,
    ) -> anyhow::Result<Vm> {
        let mut vm = Vm::new(VCPUS, RAM_MIB)?;
        vm.memory_backend(cladefsd);
        vm.guest_kernel()?;
        vm.cell_id_served("disk", cell, DISK_CAP, 0, cladefsd);
        vm.disk_window(WINDOW);
        vm.env(&CString::new(format!("{PHASE_ENV}={phase}"))?);
        vm.env(&CString::new(format!("{SEED_ENV}={seed}"))?);
        vm.env(&CString::new(format!("{OPS_ENV}={ops}"))?);
        vm.env(&CString::new(format!("{ORACLE_ENV}={}", u8::from(use_oracle)))?);
        vm.root_image(&format!("{phase}.rootfs.ext4"));
        Ok(vm)
    }

    fn run_phase_with_optional_oracle(
        test_setup: &TestSetup,
        root: &Path,
        phase: &str,
        seed: u64,
        ops: usize,
        cell: cladefs::CellId,
        cladefsd: &Path,
        min_barriers: usize,
    ) -> anyhow::Result<()> {
        let use_oracle = cfg!(target_os = "linux");
        let vm_name = format!("{phase}-vm");
        let mut vm = build_vm(phase, seed, ops, use_oracle, cell, cladefsd)?;
        if use_oracle {
            let (uds, listener) = bind_oracle_listener(&test_setup.test_case, phase, ORACLE_PORT)?;
            let sock_path = format!("{}_{ORACLE_PORT}", uds.display());
            give_to_the_jail(Path::new(&sock_path))?;
            vm.vsock(&uds);
            let fc =
                vm.spawn_api(root, &test_setup.test_case, &vm_name, &Vm::api_socket(&vm_name))?;
            wait_vm_with_oracle(
                fc,
                &uds,
                ORACLE_PORT,
                &listener,
                cladefsd,
                &[cell],
                phase,
                Duration::from_secs(180),
                min_barriers,
            )?;
        } else {
            let fc =
                vm.spawn_api(root, &test_setup.test_case, &vm_name, &Vm::api_socket(&vm_name))?;
            let (status, console) = fc.wait()?;
            crate::vm::split_console(std::fs::File::open(&console)?)?;
            ensure!(status.success(), "phase {phase} VM exited {status}");
        }
        Ok(())
    }

    impl TestDaxDiskReflink {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            use std::os::unix::fs::PermissionsExt as _;

            let root = setup_rootfs(test_setup)?;
            let dir = &test_setup.tmp_dir;
            let seed: u64 = std::env::var(SEED_ENV)
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.strip_prefix("0x")
                        .map(|hex| u64::from_str_radix(hex, 16))
                        .unwrap_or_else(|| s.parse::<u64>())
                        .context("parsing CLADEFS_REFLINK_SEED")
                })
                .transpose()?
                .unwrap_or(DEFAULT_SEED);
            let ops: usize = std::env::var(OPS_ENV)
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| s.parse::<usize>().context("parsing CLADEFS_REFLINK_OPS"))
                .transpose()?
                .unwrap_or(DEFAULT_OPS);
            eprintln!("dax-disk-xfs-reflink: seed={seed:#x} ops={ops}");

            let bucket_dir = dir.join("shared-bucket");
            std::fs::create_dir_all(&bucket_dir)?;
            let bucket_url = format!("file://{}/", bucket_dir.display());
            let sockets = tempfile::Builder::new().prefix("cladefs-reflink").tempdir()?;
            std::fs::set_permissions(sockets.path(), std::fs::Permissions::from_mode(0o755))?;

            // --- Phase 1: Directed matrix + Round 1 multi-file reflink-fsx + VerifyDiskDax ---
            let write_roots = dir.join("write-cells");
            std::fs::create_dir_all(&write_roots)?;
            let write_sock = sockets.path().join("write-daemon.sock");
            let write_daemon = ManagedDaemon::new(
                test_setup,
                spawn_host_daemon(
                    test_setup,
                    &write_sock,
                    "write-daemon",
                    &[
                        ("CLADEFSD_BUCKET", OsStr::new(&bucket_url)),
                        ("CLADEFSD_TOKEN", OsStr::new("1")),
                        ("CLADEFSD_ROOTS", write_roots.as_os_str()),
                    ],
                    2 << 30,
                )?,
            );
            let cell = create_disk_cell(&write_sock, DISK_CAP)?;
            run_phase_with_optional_oracle(
                test_setup,
                &root,
                "write",
                seed,
                ops,
                cell,
                &write_sock,
                2,
            )?;
            wait_closed(&write_sock, cell)?;
            sync_cell(&write_sock, cell).context("syncing phase 1 reflink cell to bucket")?;
            write_daemon.stop();

            // --- Phase 2: Cold-restore + eager reclaim (0) + Round 2 + SIGKILL crash ---
            let crash_roots = dir.join("crash-cells");
            std::fs::create_dir_all(&crash_roots)?;
            let crash_sock = sockets.path().join("crash-daemon.sock");
            let crash_metrics_addr = crate::measure::metrics_address()?;
            let crash_metrics_str = crash_metrics_addr.to_string();
            let crash_daemon = ManagedDaemon::new(
                test_setup,
                spawn_host_daemon(
                    test_setup,
                    &crash_sock,
                    "crash-daemon",
                    &[
                        ("CLADEFSD_BUCKET", OsStr::new(&bucket_url)),
                        ("CLADEFSD_TOKEN", OsStr::new("2")),
                        ("CLADEFSD_ROOTS", crash_roots.as_os_str()),
                        ("CLADEFS_BUCKET_LATENCY_MS", OsStr::new("15")),
                        ("CLADEFS_DISK_PRIVATE_BYTES", OsStr::new("0")),
                        ("CLADEFSD_METRICS", OsStr::new(&crash_metrics_str)),
                    ],
                    2 << 30,
                )?,
            );
            place_cold_cell(&crash_sock, cell, 2)?;

            let uds_crash = std::env::temp_dir()
                .join(format!("cladefs-reflink-{}-crash.vsock", std::process::id()));
            let listen_path = format!("{}_{CRASH_PORT}", uds_crash.display());
            let _ = std::fs::remove_file(&listen_path);
            let listener = UnixListener::bind(&listen_path)
                .with_context(|| format!("binding {listen_path}"))?;
            give_to_the_jail(Path::new(&listen_path))?;

            let mut crash_vm = build_vm("reclaim_crash", seed, ops, false, cell, &crash_sock)?;
            crash_vm.vsock(&uds_crash);
            let mut crash_fc = crash_vm.spawn_api(
                &root,
                &test_setup.test_case,
                "crash-vm",
                &Vm::api_socket("crash-vm"),
            )?;
            let stream = crash_fc.accept_within(&listener, Some(Duration::from_secs(300)))?;
            let mut writer = stream.try_clone()?;
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            ensure!(
                line.trim() == "ready-for-sigkill",
                "reclaim_crash guest sent unexpected vsock line {line:?}"
            );

            let crash_metrics = scrape_disk_reclaim(crash_metrics_addr)?;
            eprintln!("dax-disk-xfs-reflink: reclaim_crash metrics={crash_metrics:?}");
            #[cfg(target_os = "linux")]
            ensure!(
                crash_metrics.reclaimed_nodes > 0,
                "Phase 2 (eager reclaim during reflink stress) reclaimed 0 F_DISK nodes: \
                 {crash_metrics:?}"
            );

            // Confirm the guest and its background reflink churn workers are still healthy right
            // up to SIGKILL (after the metrics scrape), so an early worker failure or guest exit
            // can never hide behind SIGKILL.
            writeln!(writer, "ping")?;
            writer.flush()?;
            line.clear();
            reader.read_line(&mut line)?;
            ensure!(
                line.trim() == "alive",
                "reclaim_crash guest failed final pre-SIGKILL health check: {line:?}"
            );
            drop(reader);
            drop(writer);

            // Hard crash (SIGKILL) while background reflink/CoW threads are actively mutating,
            // and verify Firecracker actually died from SIGKILL.
            let crash_console = crash_fc.kill_expect_sigkill()?;
            let _ = std::fs::remove_file(&listen_path);
            crate::vm::split_console(std::fs::File::open(&crash_console)?)?;
            wait_closed(&crash_sock, cell)?;
            sync_cell(&crash_sock, cell).context("syncing post-SIGKILL reflink cell to bucket")?;
            crash_daemon.stop();

            // --- Phase 3: Cold-restore journal replay + full byte-for-byte + xfs_repair -n ---
            let verify_roots = dir.join("verify-cells");
            std::fs::create_dir_all(&verify_roots)?;
            let verify_sock = sockets.path().join("verify-daemon.sock");
            let verify_daemon = ManagedDaemon::new(
                test_setup,
                spawn_host_daemon(
                    test_setup,
                    &verify_sock,
                    "verify-daemon",
                    &[
                        ("CLADEFSD_BUCKET", OsStr::new(&bucket_url)),
                        ("CLADEFSD_TOKEN", OsStr::new("3")),
                        ("CLADEFSD_ROOTS", verify_roots.as_os_str()),
                    ],
                    2 << 30,
                )?,
            );
            place_cold_cell(&verify_sock, cell, 3)?;
            run_phase_with_optional_oracle(
                test_setup,
                &root,
                "verify",
                seed,
                ops,
                cell,
                &verify_sock,
                1,
            )?;
            verify_daemon.stop();

            println!("OK dax-disk-xfs-reflink");
            Ok(())
        }
    }

    impl Test for TestDaxDiskReflink {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            (360.0 * guest_kernel_slowness().unwrap_or(1.0)) as u64
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            self.run(&test_setup)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if output.contains("OK dax-disk-xfs-reflink") {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail(format!("missing OK dax-disk-xfs-reflink\n{output}"))
            }
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_dax::{DaxOracleClient, try_vsock_connect};
    use nix::libc;
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    #[allow(dead_code)]
    mod reflink_stress {
        use nix::libc;
        include!("../../../../crates/cladefs_lisafs_guest/src/reflink_stress.rs");
    }

    use reflink_stress::{
        ReflinkFsxModel, ReflinkStressConfig, ReflinkStressReport, run_directed, verify_directed,
    };

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";
    const WORK_DIR: &str = "/mnt/disk/reflink";
    const BG_DIR: &str = "/mnt/disk/bg";

    fn wait_for_disk() {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !Path::new("/sys/block/vext0").exists() {
            assert!(Instant::now() < deadline, "no /dev/vext0 30 s after boot");
            std::thread::sleep(Duration::from_millis(10));
        }
        let sectors: u64 =
            fs::read_to_string("/sys/block/vext0/size").unwrap().trim().parse().unwrap();
        assert_eq!(sectors * 512, DISK_CAP, "unexpected /dev/vext0 size");
    }

    fn run(program: &str, args: &[&str]) {
        let status = std::process::Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap_or_else(|e| panic!("spawning {program}: {e}"));
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn mount_xfs() {
        fs::create_dir_all(MNT).unwrap();
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let data = CString::new("dax=always").unwrap();
        // SAFETY: Valid NUL-terminated C strings alive for `mount(2)`.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), c"xfs".as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount xfs -o dax=always: {}", std::io::Error::last_os_error());
    }

    fn umount_xfs() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: Valid NUL-terminated C string alive for `umount(2)`.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount {MNT}: {}", std::io::Error::last_os_error());
    }

    fn settle_and_verify(oracle: &mut Option<DaxOracleClient>, label: &str) {
        if let Some(client) = oracle.as_mut() {
            client.verify_settled(label, &[MNT]);
        } else {
            // SAFETY: Plain `sync(2)` before clean unmount.
            unsafe { libc::sync() };
            umount_xfs();
        }
    }

    struct BgChurnHandle {
        iters: Vec<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
        first_err: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    }

    impl BgChurnHandle {
        fn check_err(&self) {
            if let Some(err) = self.first_err.lock().unwrap().as_ref() {
                panic!("background reflink churn failed: {err}");
            }
        }

        fn wait_for_progress(&self, min_iters_per_worker: usize, timeout: Duration) {
            let deadline = std::time::Instant::now() + timeout;
            loop {
                self.check_err();
                if self
                    .iters
                    .iter()
                    .all(|c| c.load(std::sync::atomic::Ordering::Acquire) >= min_iters_per_worker)
                {
                    return;
                }
                if std::time::Instant::now() >= deadline {
                    let counts: Vec<usize> = self
                        .iters
                        .iter()
                        .map(|c| c.load(std::sync::atomic::Ordering::Acquire))
                        .collect();
                    panic!(
                        "timed out waiting for background reflink churn workers to reach \
                         {min_iters_per_worker} iterations (counts={counts:?})"
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    fn spawn_background_reflink_churn() -> BgChurnHandle {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const FICLONE: u32 = 0x4004_9409;
        fs::create_dir_all(BG_DIR).unwrap();
        let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let mut iters = Vec::new();
        for worker in 0..2usize {
            let counter = Arc::new(AtomicUsize::new(0));
            iters.push(Arc::clone(&counter));
            let err_slot = Arc::clone(&first_err);
            std::thread::spawn(move || {
                let src_path = format!("{BG_DIR}/bg_src_{worker}.bin");
                let dst_path = format!("{BG_DIR}/bg_dst_{worker}.bin");
                let mut iter = 0u64;
                let mut buf = vec![0x55u8; 4 << 20];
                loop {
                    let step = (|| -> std::io::Result<()> {
                        let seed_byte =
                            ((iter as u8).wrapping_mul(29).wrapping_add(worker as u8)) | 1;
                        buf.fill(seed_byte);
                        let src = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(&src_path)?;
                        src.write_all_at(&buf, 0)?;
                        let dst = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(&dst_path)?;
                        // SAFETY: Valid open descriptors; `FICLONE` takes `src_fd` by value.
                        let rc =
                            unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
                        if rc != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        let patch = [seed_byte ^ 0xff; 64 * 1024];
                        dst.write_all_at(&patch, ((iter % 32) as u64) * 4096)?;
                        dst.sync_data()?;
                        Ok(())
                    })();
                    if let Err(err) = step {
                        let mut guard = err_slot.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(format!("worker {worker} iter {iter}: {err}"));
                        }
                        return;
                    }
                    counter.fetch_add(1, Ordering::Release);
                    iter = iter.wrapping_add(1);
                }
            });
        }
        BgChurnHandle { iters, first_err }
    }

    impl Test for TestDaxDiskReflink {
        fn in_guest(self: Box<Self>) {
            wait_for_disk();
            let phase = std::env::var(PHASE_ENV).expect("CLADEFS_REFLINK_PHASE");
            let seed: u64 = std::env::var(SEED_ENV).unwrap().parse().unwrap();
            let ops: usize = std::env::var(OPS_ENV).unwrap().parse().unwrap();
            let use_oracle = std::env::var(ORACLE_ENV).as_deref() == Ok("1");
            let round2_seed = seed.wrapping_add(1);
            let round2_ops = (ops / 2).max(48);

            let cfg = ReflinkStressConfig::firecracker(seed, ops);
            let work = Path::new(WORK_DIR);

            match phase.as_str() {
                "write" => {
                    let mut oracle = use_oracle.then(|| DaxOracleClient::connect(ORACLE_PORT));
                    // su=2m,sw=1 aligns extents on 2 MiB boundaries so PMD shared reads + 4K CoW
                    // downgrades are exercised alongside arbitrary unaligned operations.
                    run(
                        "mkfs.xfs",
                        &[
                            "-K",
                            "-f",
                            "-d",
                            "su=2m,sw=1",
                            "-m",
                            "reflink=1",
                            "-b",
                            "size=4096",
                            DEVICE,
                        ],
                    );
                    mount_xfs();
                    fs::create_dir_all(work).unwrap();

                    let mut report = ReflinkStressReport::default();
                    run_directed(work, &cfg, &mut report)
                        .expect("directed XFS reflink matrix failed");
                    eprintln!("dax-disk-xfs-reflink write directed ok: {report:?}");
                    settle_and_verify(&mut oracle, "xfs-reflink-directed");

                    mount_xfs();
                    let mut model = ReflinkFsxModel::new(cfg);
                    model
                        .run_round(work, seed, ops, true, &mut report)
                        .expect("round 1 reflink-fsx failed");
                    eprintln!("dax-disk-xfs-reflink write round1 ok: {report:?}");
                    settle_and_verify(&mut oracle, "xfs-reflink-fsx-r1");
                    if let Some(client) = oracle {
                        client.finish();
                    }
                }
                "reclaim_crash" => {
                    mount_xfs();
                    verify_directed(work, &cfg)
                        .expect("directed files mismatch after cold restore");
                    let mut model = ReflinkFsxModel::replay_rounds(cfg, &[(seed, ops)]);
                    model
                        .verify_on_disk(work)
                        .expect("round 1 fsx files mismatch after cold restore");

                    let mut report = ReflinkStressReport::default();
                    model
                        .run_round(work, round2_seed, round2_ops, false, &mut report)
                        .expect("round 2 reflink-fsx failed");
                    eprintln!("dax-disk-xfs-reflink reclaim_crash round2 ok: {report:?}");

                    // Ensure all verified files and directories are durable before launching
                    // background churn and inviting sudden SIGKILL.
                    File::open(work).unwrap().sync_all().unwrap();
                    // SAFETY: Plain `sync(2)` to push round 2 fsynced data through XFS.
                    unsafe { libc::sync() };

                    let bg_churn = spawn_background_reflink_churn();
                    bg_churn.wait_for_progress(2, Duration::from_secs(30));

                    let mut conn = crate::reconnect::exchange(
                        || try_vsock_connect(CRASH_PORT),
                        |f| f.try_clone(),
                    )
                    .expect("connecting to host crash vsock");
                    use std::io::BufRead as _;
                    let mut conn_reader = std::io::BufReader::new(conn.try_clone().unwrap());
                    writeln!(conn, "ready-for-sigkill").unwrap();
                    conn.flush().unwrap();

                    // Respond to host's post-metrics-scrape health ping before SIGKILL so any
                    // background reflink churn error is surfaced immediately to the host.
                    let mut ping = String::new();
                    conn_reader.read_line(&mut ping).expect("reading pre-SIGKILL ping from host");
                    assert_eq!(ping.trim(), "ping", "unexpected host handshake line: {ping:?}");
                    if let Some(err) = bg_churn.first_err.lock().unwrap().as_ref() {
                        let _ = writeln!(conn, "err: {err}");
                        let _ = conn.flush();
                        panic!("background reflink churn failed before SIGKILL: {err}");
                    }
                    writeln!(conn, "alive").unwrap();
                    conn.flush().unwrap();
                    // Wait for host SIGKILL while background reflink/CoW threads keep running.
                    loop {
                        bg_churn.check_err();
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
                "verify" => {
                    let mut oracle = use_oracle.then(|| DaxOracleClient::connect(ORACLE_PORT));
                    mount_xfs();
                    let _ = fs::write("/proc/sys/vm/drop_caches", b"3\n");
                    verify_directed(work, &cfg)
                        .expect("directed files mismatch after SIGKILL + journal replay");
                    let model = ReflinkFsxModel::replay_rounds(
                        cfg,
                        &[(seed, ops), (round2_seed, round2_ops)],
                    );
                    model
                        .verify_on_disk(work)
                        .expect("round 1+2 fsx files mismatch after SIGKILL + journal replay");
                    settle_and_verify(&mut oracle, "xfs-reflink-cold-verify");
                    run("xfs_repair", &["-n", DEVICE]);
                    if let Some(client) = oracle {
                        client.finish();
                    }
                }
                other => panic!("unexpected CLADEFS_REFLINK_PHASE {other:?}"),
            }
        }
    }
}
