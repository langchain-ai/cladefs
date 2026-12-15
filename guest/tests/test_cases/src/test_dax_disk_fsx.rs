// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Hostile-host KVM E2E `fsx`-style verifier on XFS `dax=always` (`/dev/vext0`, board #17386).
//!
//! Catches guest-kernel XFS-DAX + Firecracker + host-kernel UFFD-WP/THP/reclaim/staging/discard
//! data-corruption bugs before users hit them by running a deterministic-seed Rust `fsx` engine
//! inside a real 4-vCPU Firecracker VM across four hostile phases:
//!
//! 0. **`seed`**: formats a 768 MiB `F_DISK` cell with XFS (`-b size=4096`), mounts `-o dax=always`,
//!    seeds a 48 MiB deterministic cold corpus plus initial `fsx` ops on `/mnt/disk/fsx.dat`,
//!    verifies `xfs_repair -n`, and syncs the cell to a shared bucket.
//! 1. **`tight`**: cold-restores the cell onto a brand-new `cladefsd` daemon (fresh empty disk root
//!    and part cache) over a throttled bucket (`CLADEFS_BUCKET_LATENCY_MS=30`) with tight
//!    background reclaim (`CLADEFS_DISK_PRIVATE_BYTES=16M`) AND real cgroup v2 `memory.high` +
//!    `memory.max` pressure on Firecracker. Runs the randomized `fsx` engine (including Go-linker
//!    `OutBuf.Mmap` + `copyHeap()` grow-remap patterns, `fallocate` default/`KEEP_SIZE`/
//!    `PUNCH_HOLE`/`ZERO_RANGE`/`COLLAPSE_RANGE`, `ftruncate`, `MAP_SHARED` read/write/`msync`/
//!    `munmap`, `pread`/`pwrite`, `fsync`, periodic `drop_caches` + full-file byte-for-byte
//!    verification) concurrently with two `> 4 MiB` background writers, `FITRIM`, and cold-corpus
//!    hydration reads. Asserts host `cladefsd_disk_reclaimed_nodes_total > 0`.
//! 2. **`eager`**: cold-restores onto another fresh daemon over a throttled bucket
//!    (`CLADEFS_BUCKET_LATENCY_MS=35`) with eager synchronous reclaim
//!    (`CLADEFS_DISK_PRIVATE_BYTES=0`). Runs another full randomized `fsx` + Go-linker + concurrent
//!    `> 4 MiB` writers + `FITRIM` phase, `fsync`s the `fsx` target and mount directory while
//!    background writers remain active, asserts eager reclaim ran, and immediately `SIGKILL`s
//!    Firecracker mid-flight.
//! 3. **`verify`**: cold-restores onto a fourth fresh daemon (`CLADEFS_BUCKET_LATENCY_MS=25`),
//!    mounts XFS `-o dax=always` (replaying the XFS journal), drops guest caches, verifies every
//!    byte of `/mnt/disk/fsx.dat` (via both `pread` and `MAP_SHARED`) against the replayed
//!    in-memory ground-truth image, verifies the entire 48 MiB cold corpus, unmounts, and runs
//!    `xfs_repair -n`.

use macros::{guest, host};

pub struct TestDaxDiskFsx;

const MIB: u64 = 1 << 20;
const DISK_CAP: u64 = 768 * MIB;
#[cfg(feature = "host")]
const WINDOW: u64 = DISK_CAP;
#[cfg(feature = "host")]
const VCPUS: u8 = 4;
#[cfg(feature = "host")]
const RAM_MIB: u32 = 512;

/// Environment variables passed to the guest agent.
const PHASE_ENV: &str = "CLADEFS_FSX_PHASE";
const SEED_ENV: &str = "CLADEFS_FSX_SEED";
const OPS_ENV: &str = "CLADEFS_FSX_OPS";

const DEFAULT_SEED: u64 = 0x4653_5831_7386_0001;
const DEFAULT_OPS: usize = 120;
#[cfg(feature = "guest")]
const SEED_OPS: usize = 24;

/// Host/guest vsock port used in the `eager` phase to trigger immediate `SIGKILL` right after
/// the final `fsync` completes while background writers remain active.
const CRASH_PORT: u32 = 5089;

#[host]
mod host {
    use super::*;
    use crate::common::{
        cladefs_guest_should_run, control, create_disk_cell, give_to_the_jail, setup_rootfs,
        spawn_host_daemon, wait_closed,
    };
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
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache xfsprogs xfsprogs-extra util-linux
";

    /// Cgroup v2 `memory.high` throttle ceiling for Firecracker in Phase 1 (`tight`).
    const TIGHT_CGROUP_HIGH: u64 = 160 * MIB;
    /// Cgroup v2 `memory.max` ceiling for Firecracker in Phase 1 (`tight`), chosen so
    /// `governor::disk_reclaim_watermark(288 MiB) = 144 MiB` triggers `pid_cgroup_pressured`
    /// once Firecracker exceeds 144 MiB while swap remains enabled to avoid OOM kills.
    const TIGHT_CGROUP_MAX: u64 = 288 * MIB;

    /// Guard that stops, reaps, and unregisters a test-spawned `cladefsd` process.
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
        wp_faults: u64,
    }

    fn scrape_disk_reclaim(address: SocketAddr) -> anyhow::Result<DiskReclaimMetrics> {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))
            .with_context(|| format!("connecting to daemon metrics at {address}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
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
                    ("cladefsd_disk_wp_faults_total", Some(v)) => out.wp_faults = v,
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

    fn place_cold_cell(
        cladefsd: &Path,
        cell: cladefs::CellId,
        token: u64,
    ) -> anyhow::Result<()> {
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
        cell: cladefs::CellId,
        cladefsd: &Path,
        cgroup_pressure: bool,
    ) -> anyhow::Result<Vm> {
        let mut vm = Vm::new(VCPUS, RAM_MIB)?;
        vm.memory_backend(cladefsd);
        vm.guest_kernel()?;
        vm.cell_id_served("disk", cell, DISK_CAP, 0, cladefsd);
        vm.disk_window(WINDOW);
        vm.env(&CString::new(format!("{PHASE_ENV}={phase}"))?);
        vm.env(&CString::new(format!("{SEED_ENV}={seed}"))?);
        vm.env(&CString::new(format!("{OPS_ENV}={ops}"))?);
        vm.root_image(&format!("{phase}.rootfs.ext4"));
        if cgroup_pressure {
            vm.cgroup_memory_pressure(TIGHT_CGROUP_HIGH, TIGHT_CGROUP_MAX);
        }
        Ok(vm)
    }

    fn run_clean_phase(
        test_setup: &TestSetup,
        root: &Path,
        phase: &str,
        seed: u64,
        ops: usize,
        cell: cladefs::CellId,
        cladefsd: &Path,
        cgroup_pressure: bool,
    ) -> anyhow::Result<()> {
        let vm_name = format!("{phase}-vm");
        let vm = build_vm(phase, seed, ops, cell, cladefsd, cgroup_pressure)?;
        let fc =
            vm.spawn_api(root, &test_setup.test_case, &vm_name, &Vm::api_socket(&vm_name))?;
        let (status, console) = fc.wait()?;
        crate::vm::split_console(std::fs::File::open(&console)?)?;
        ensure!(status.success(), "phase {phase} VM exited {status}");
        Ok(())
    }

    impl TestDaxDiskFsx {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            use std::os::unix::fs::PermissionsExt as _;

            let root = setup_rootfs(test_setup)?;
            let dir = &test_setup.tmp_dir;
            let seed: u64 = std::env::var(SEED_ENV)
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| s.parse::<u64>().context("parsing CLADEFS_FSX_SEED"))
                .transpose()?
                .unwrap_or(DEFAULT_SEED);
            let ops: usize = std::env::var(OPS_ENV)
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| s.parse::<usize>().context("parsing CLADEFS_FSX_OPS"))
                .transpose()?
                .unwrap_or(DEFAULT_OPS);
            eprintln!("dax-disk-xfs-fsx-hostile: seed={seed:#x} ops={ops}");

            let bucket_dir = dir.join("shared-bucket");
            std::fs::create_dir_all(&bucket_dir)?;
            let bucket_url = format!("file://{}/", bucket_dir.display());
            let sockets = tempfile::Builder::new().prefix("cladefs-fsx").tempdir()?;
            // `tempfile::tempdir()` creates mode 0700 owned by root under `CLADEFS_FIRECRACKER_JAIL=1`;
            // make the directory traversable so jailed Firecracker (UID 64000) can reach `*-daemon.sock`.
            std::fs::set_permissions(sockets.path(), std::fs::Permissions::from_mode(0o755))?;

            // --- Phase 0: Seed disk cell + 48 MiB cold corpus, sync to shared bucket ---
            let seed_roots = dir.join("seed-cells");
            std::fs::create_dir_all(&seed_roots)?;
            let seed_sock = sockets.path().join("seed-daemon.sock");
            let seed_daemon = ManagedDaemon::new(
                test_setup,
                spawn_host_daemon(
                    test_setup,
                    &seed_sock,
                    "seed-daemon",
                    &[
                        ("CLADEFSD_BUCKET", OsStr::new(&bucket_url)),
                        ("CLADEFSD_TOKEN", OsStr::new("1")),
                        ("CLADEFSD_ROOTS", seed_roots.as_os_str()),
                    ],
                    2 << 30,
                )?,
            );
            let cell = create_disk_cell(&seed_sock, DISK_CAP)?;
            run_clean_phase(test_setup, &root, "seed", seed, ops, cell, &seed_sock, false)?;
            wait_closed(&seed_sock, cell)?;
            sync_cell(&seed_sock, cell).context("syncing seeded cell to bucket")?;
            seed_daemon.stop();

            // --- Phase 1: Cold-restore + throttled bucket (30ms) + tight background reclaim
            //     (16 MiB) + real cgroup v2 memory.high/memory.max pressure ---
            let tight_roots = dir.join("tight-cells");
            std::fs::create_dir_all(&tight_roots)?;
            let tight_sock = sockets.path().join("tight-daemon.sock");
            let tight_metrics_addr = crate::measure::metrics_address()?;
            let tight_metrics_str = tight_metrics_addr.to_string();
            let tight_daemon = ManagedDaemon::new(
                test_setup,
                spawn_host_daemon(
                    test_setup,
                    &tight_sock,
                    "tight-daemon",
                    &[
                        ("CLADEFSD_BUCKET", OsStr::new(&bucket_url)),
                        ("CLADEFSD_TOKEN", OsStr::new("2")),
                        ("CLADEFSD_ROOTS", tight_roots.as_os_str()),
                        ("CLADEFS_BUCKET_LATENCY_MS", OsStr::new("30")),
                        ("CLADEFS_DISK_PRIVATE_BYTES", OsStr::new("16M")),
                        ("CLADEFSD_METRICS", OsStr::new(&tight_metrics_str)),
                    ],
                    2 << 30,
                )?,
            );
            place_cold_cell(&tight_sock, cell, 2)?;
            run_clean_phase(test_setup, &root, "tight", seed, ops, cell, &tight_sock, true)?;
            let tight_metrics = scrape_disk_reclaim(tight_metrics_addr)?;
            eprintln!("dax-disk-xfs-fsx-hostile: tight metrics={tight_metrics:?}");
            #[cfg(target_os = "linux")]
            ensure!(
                tight_metrics.reclaimed_nodes > 0,
                "Phase 1 (tight background reclaim + cgroup memory.high) reclaimed 0 F_DISK nodes: \
                 {tight_metrics:?}"
            );
            wait_closed(&tight_sock, cell)?;
            sync_cell(&tight_sock, cell).context("syncing phase 1 cell to bucket")?;
            tight_daemon.stop();

            // --- Phase 2: Cold-restore + throttled bucket (35ms) + eager synchronous reclaim
            //     (CLADEFS_DISK_PRIVATE_BYTES=0) + SIGKILL mid-flight ---
            let eager_roots = dir.join("eager-cells");
            std::fs::create_dir_all(&eager_roots)?;
            let eager_sock = sockets.path().join("eager-daemon.sock");
            let eager_metrics_addr = crate::measure::metrics_address()?;
            let eager_metrics_str = eager_metrics_addr.to_string();
            let eager_daemon = ManagedDaemon::new(
                test_setup,
                spawn_host_daemon(
                    test_setup,
                    &eager_sock,
                    "eager-daemon",
                    &[
                        ("CLADEFSD_BUCKET", OsStr::new(&bucket_url)),
                        ("CLADEFSD_TOKEN", OsStr::new("3")),
                        ("CLADEFSD_ROOTS", eager_roots.as_os_str()),
                        ("CLADEFS_BUCKET_LATENCY_MS", OsStr::new("35")),
                        ("CLADEFS_DISK_PRIVATE_BYTES", OsStr::new("0")),
                        ("CLADEFSD_METRICS", OsStr::new(&eager_metrics_str)),
                    ],
                    2 << 30,
                )?,
            );
            place_cold_cell(&eager_sock, cell, 3)?;

            let uds_eager =
                std::env::temp_dir().join(format!("cladefs-fsx-{}-eager.vsock", std::process::id()));
            let listen_path = format!("{}_{CRASH_PORT}", uds_eager.display());
            let _ = std::fs::remove_file(&listen_path);
            let listener = UnixListener::bind(&listen_path)
                .with_context(|| format!("binding {listen_path}"))?;
            give_to_the_jail(Path::new(&listen_path))?;

            let mut eager_vm = build_vm("eager", seed, ops, cell, &eager_sock, false)?;
            eager_vm.vsock(&uds_eager);
            let mut eager_fc = eager_vm.spawn_api(
                &root,
                &test_setup.test_case,
                "eager-vm",
                &Vm::api_socket("eager-vm"),
            )?;
            let stream = eager_fc.accept_within(&listener, Some(Duration::from_secs(240)))?;
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            ensure!(
                line.trim() == "ready-for-sigkill",
                "eager guest sent unexpected vsock line {line:?}"
            );
            drop(reader);

            let eager_metrics = scrape_disk_reclaim(eager_metrics_addr)?;
            eprintln!("dax-disk-xfs-fsx-hostile: eager metrics={eager_metrics:?}");
            #[cfg(target_os = "linux")]
            ensure!(
                eager_metrics.reclaimed_nodes > 0,
                "Phase 2 (eager CLADEFS_DISK_PRIVATE_BYTES=0) reclaimed 0 F_DISK nodes: \
                 {eager_metrics:?}"
            );

            // Hard crash (SIGKILL) while background >4 MiB writers and FITRIM remain active!
            let eager_console = eager_fc.kill()?;
            let _ = std::fs::remove_file(&listen_path);
            crate::vm::split_console(std::fs::File::open(&eager_console)?)?;
            wait_closed(&eager_sock, cell)?;
            sync_cell(&eager_sock, cell).context("syncing post-SIGKILL cell to bucket")?;
            eager_daemon.stop();

            // --- Phase 3: Post-crash cold-restore verification ---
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
                        ("CLADEFSD_TOKEN", OsStr::new("4")),
                        ("CLADEFSD_ROOTS", verify_roots.as_os_str()),
                        ("CLADEFS_BUCKET_LATENCY_MS", OsStr::new("25")),
                    ],
                    2 << 30,
                )?,
            );
            place_cold_cell(&verify_sock, cell, 4)?;
            run_clean_phase(test_setup, &root, "verify", seed, ops, cell, &verify_sock, false)?;
            verify_daemon.stop();

            println!("OK dax-disk-xfs-fsx-hostile");
            Ok(())
        }
    }

    impl Test for TestDaxDiskFsx {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            480
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            if let Err(err) = self.run(&test_setup) {
                eprintln!("{err:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if !output.contains("OK dax-disk-xfs-fsx-hostile") {
                return TestOutcome::Fail(format!(
                    "missing OK dax-disk-xfs-fsx-hostile\n{output}"
                ));
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_dax::{is_dax, try_vsock_connect};
    use nix::libc;
    use std::collections::VecDeque;
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";
    const FSX_PATH: &str = "/mnt/disk/fsx.dat";
    const COLD_DIR: &str = "/mnt/disk/cold";
    const BG_DIR: &str = "/mnt/disk/bg";
    const UNSYNCED_PATH: &str = "/mnt/disk/unsynced-before-crash";

    const PAGE: usize = 4096;
    const FSX_MAX_LEN: usize = 24 << 20;
    const COLD_FILES: usize = 8;
    const COLD_FILE_LEN: usize = 6 << 20;

    // Linux fallocate mode flags (architecture-independent Linux ABI values).
    const FALLOC_FL_KEEP_SIZE: libc::c_int = 0x01;
    const FALLOC_FL_PUNCH_HOLE: libc::c_int = 0x02;
    const FALLOC_FL_COLLAPSE_RANGE: libc::c_int = 0x08;
    const FALLOC_FL_ZERO_RANGE: libc::c_int = 0x10;

    /// `FS_IOC_FIEMAP`: `_IOWR('f', 11, struct fiemap)`.
    const FS_IOC_FIEMAP: libc::Ioctl = 0xc020_660b_u32 as libc::Ioctl;
    const FIEMAP_FLAG_SYNC: u32 = 1;
    /// `FITRIM`: `_IOWR('X', 121, struct fstrim_range)`.
    const FITRIM: libc::Ioctl = 0xc018_5879_u32 as libc::Ioctl;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FiemapExtent {
        logical: u64,
        physical: u64,
        length: u64,
        reserved64: [u64; 2],
        flags: u32,
        reserved: [u32; 3],
    }

    #[repr(C)]
    #[derive(Default)]
    struct Fiemap {
        start: u64,
        length: u64,
        flags: u32,
        mapped_extents: u32,
        extent_count: u32,
        reserved: u32,
        extents: [FiemapExtent; 8],
    }

    /// Deterministic SplitMix64 PRNG so every failure is 100% reproducible from its seed.
    #[derive(Clone)]
    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn usize_lt(&mut self, bound: usize) -> usize {
            assert!(bound > 0);
            (self.next_u64() as usize) % bound
        }

        fn usize_range(&mut self, lo: usize, hi_incl: usize) -> usize {
            assert!(lo <= hi_incl);
            lo + self.usize_lt(hi_incl - lo + 1)
        }

        fn chance(&mut self, num: u64, den: u64) -> bool {
            (self.next_u64() % den) < num
        }

        /// Picks an offset in `0..=limit`, strongly biased toward interesting boundaries:
        /// 0, 4 KiB page edges, 680 KiB `BlockDevice` node edges, 2 MiB THP/PMD edges,
        /// 4 MiB staging boundaries, and arbitrary unaligned offsets.
        fn pick_offset(&mut self, limit: usize) -> usize {
            if limit == 0 {
                return 0;
            }
            match self.next_u64() % 10 {
                0 => 0,
                1 => {
                    // Page-aligned offset
                    let pages = limit / PAGE;
                    if pages == 0 { 0 } else { self.usize_range(0, pages) * PAGE }
                }
                2 => {
                    // Straddling a 4 KiB page boundary
                    let pages = limit / PAGE;
                    if pages == 0 {
                        self.usize_range(0, limit)
                    } else {
                        let p = self.usize_range(1, pages) * PAGE;
                        p.saturating_sub(self.usize_range(1, 512)).min(limit)
                    }
                }
                3 => {
                    // Near a 680 KiB BlockDevice node boundary
                    const NODE: usize = 680 << 10;
                    let nodes = limit / NODE;
                    if nodes == 0 {
                        self.usize_range(0, limit)
                    } else {
                        let n = self.usize_range(1, nodes) * NODE;
                        let jitter = self.usize_range(0, 8192);
                        n.saturating_sub(4096).saturating_add(jitter).min(limit)
                    }
                }
                4 => {
                    // Near a 2 MiB THP / PMD boundary
                    const PMD: usize = 2 << 20;
                    let pmds = limit / PMD;
                    if pmds == 0 {
                        self.usize_range(0, limit)
                    } else {
                        let m = self.usize_range(1, pmds) * PMD;
                        let jitter = self.usize_range(0, 8192);
                        m.saturating_sub(4096).saturating_add(jitter).min(limit)
                    }
                }
                _ => self.usize_range(0, limit),
            }
        }

        /// Picks an I/O length in `1..=max_len`, mixing tiny unaligned, multi-page, node-spanning,
        /// THP-spanning, and `> 4 MiB` staging-triggering sizes.
        fn pick_len(&mut self, max_len: usize) -> usize {
            assert!(max_len > 0);
            let chosen = match self.next_u64() % 12 {
                0..=2 => self.usize_range(1, 8192),
                3..=5 => self.usize_range(4096, 256 << 10),
                6..=8 => self.usize_range(256 << 10, 2 << 20),
                9..=10 => self.usize_range(2 << 20, 6 << 20),
                _ => self.usize_range(4 << 20, 8 << 20),
            };
            chosen.min(max_len).max(1)
        }
    }

    /// Deterministic non-zero payload byte uniquely identifying `(tag, offset)`.
    /// Never returns `0x00` so unexpected zero-fills (like board #17386) are guaranteed to fail
    /// verification on every corrupted byte.
    #[inline]
    fn data_byte(tag: u64, offset: usize) -> u8 {
        let mut x = tag
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ (offset as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        let b = (x as u8) ^ ((x >> 8) as u8);
        if b == 0 { 0xa5 } else { b }
    }

    fn fill_payload(buf: &mut [u8], tag: u64, start_offset: usize) {
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = data_byte(tag, start_offset + i);
        }
    }

    fn cold_byte(file_idx: usize, offset: usize) -> u8 {
        data_byte(0xc01d_0000_0000_0000u64 | (file_idx as u64), offset)
    }

    fn wait_for_disk() {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::path::Path::new("/sys/block/vext0").exists() {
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
            .unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn mount_xfs() {
        fs::create_dir_all(MNT).unwrap();
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let data = CString::new("dax=always").unwrap();
        // SAFETY: plain NUL-terminated C strings alive for the call.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), c"xfs".as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount xfs -o dax=always: {}", std::io::Error::last_os_error());
    }

    fn umount_xfs() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: plain NUL-terminated C string alive for the call.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount: {}", std::io::Error::last_os_error());
    }

    fn drop_caches() {
        if let Err(err) = fs::write("/proc/sys/vm/drop_caches", b"3\n") {
            eprintln!("fsx: warning: drop_caches failed: {err}");
        }
    }

    fn fiemap_at(file: &File, offset: u64) -> String {
        let mut map = Fiemap {
            start: offset,
            length: 4 << 20,
            flags: FIEMAP_FLAG_SYNC,
            extent_count: 8,
            ..Default::default()
        };
        // SAFETY: `map` is a properly sized `struct fiemap` buffer alive for the ioctl.
        let ret = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut map) };
        if ret != 0 {
            return format!("FIEMAP failed: {}", std::io::Error::last_os_error());
        }
        let found = &map.extents[..map.mapped_extents as usize];
        let parts: Vec<String> = found
            .iter()
            .map(|e| {
                format!(
                    "[log={:#x}..{:#x} phys={:#x} flags={:#x}]",
                    e.logical,
                    e.logical + e.length,
                    e.physical,
                    e.flags
                )
            })
            .collect();
        if parts.is_empty() { "no extents (hole)".to_owned() } else { parts.join(", ") }
    }

    fn fallocate_raw(file: &File, mode: libc::c_int, off: usize, len: usize) -> std::io::Result<()> {
        // SAFETY: `file` holds a valid open descriptor; offsets fit in `libc::off_t`.
        let ret = unsafe {
            libc::fallocate(file.as_raw_fd(), mode, off as libc::off_t, len as libc::off_t)
        };
        if ret == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    fn do_fitrim() -> std::io::Result<u64> {
        let mnt = File::open(MNT)?;
        let mut range = [0u64, u64::MAX, 0u64];
        // SAFETY: `range` is a valid 3x u64 `struct fstrim_range` alive for the ioctl.
        let ret = unsafe { libc::ioctl(mnt.as_raw_fd(), FITRIM, range.as_mut_ptr()) };
        if ret == 0 { Ok(range[1]) } else { Err(std::io::Error::last_os_error()) }
    }

    /// Raw page-aligned `MAP_SHARED` window into `file` covering `[off..off + len)`.
    struct MmapSlice {
        base: *mut u8,
        map_len: usize,
        delta: usize,
        len: usize,
    }

    impl MmapSlice {
        fn new(file: &File, off: usize, len: usize, writable: bool) -> Self {
            assert!(len > 0);
            let map_off = off & !(PAGE - 1);
            let delta = off - map_off;
            let map_len = delta + len;
            let prot = if writable { libc::PROT_READ | libc::PROT_WRITE } else { libc::PROT_READ };
            // SAFETY: kernel chooses address; caller guarantees `off + len <= file_len`.
            let base = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    prot,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    map_off as libc::off_t,
                )
            };
            assert_ne!(
                base,
                libc::MAP_FAILED,
                "mmap(off={off:#x}, len={len:#x}, writable={writable}): {}",
                std::io::Error::last_os_error()
            );
            Self { base: base.cast(), map_len, delta, len }
        }

        fn read_into(&self, dst: &mut [u8]) {
            assert_eq!(dst.len(), self.len);
            // SAFETY: `self.delta + self.len <= self.map_len`, readable mapping.
            unsafe {
                std::ptr::copy_nonoverlapping(self.base.add(self.delta), dst.as_mut_ptr(), self.len)
            };
        }

        fn write_from(&mut self, src: &[u8]) {
            self.write_at(0, src);
        }

        fn write_at(&mut self, rel_off: usize, src: &[u8]) {
            assert!(rel_off.checked_add(src.len()).unwrap() <= self.len);
            // SAFETY: `self.delta + rel_off + src.len() <= self.map_len`, writable mapping.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    src.as_ptr(),
                    self.base.add(self.delta + rel_off),
                    src.len(),
                )
            };
        }

        fn msync(&self, flags: libc::c_int) {
            // SAFETY: `self.base` is page-aligned and live for `self.map_len`.
            let rc = unsafe { libc::msync(self.base.cast(), self.map_len, flags) };
            assert_eq!(rc, 0, "msync(flags={flags}): {}", std::io::Error::last_os_error());
        }
    }

    impl Drop for MmapSlice {
        fn drop(&mut self) {
            // SAFETY: owns this mapping exclusively.
            let rc = unsafe { libc::munmap(self.base.cast(), self.map_len) };
            assert_eq!(rc, 0, "munmap: {}", std::io::Error::last_os_error());
        }
    }

    fn seed_cold_corpus() {
        fs::create_dir_all(COLD_DIR).unwrap();
        let mut chunk = vec![0u8; MIB as usize];
        for idx in 0..COLD_FILES {
            let path = format!("{COLD_DIR}/cold-{idx:02}.bin");
            let mut file = File::create(&path).unwrap();
            for off in (0..COLD_FILE_LEN).step_by(chunk.len()) {
                for (i, slot) in chunk.iter_mut().enumerate() {
                    *slot = cold_byte(idx, off + i);
                }
                file.write_all(&chunk).unwrap();
            }
            file.sync_all().unwrap();
            assert!(is_dax(&path), "{path} must be DAX");
        }
    }

    fn verify_cold_corpus(phase: &str) {
        let mut buf = vec![0u8; MIB as usize];
        for idx in 0..COLD_FILES {
            let path = format!("{COLD_DIR}/cold-{idx:02}.bin");
            assert!(is_dax(&path), "{phase}: {path} must be DAX");
            let file = File::open(&path).unwrap();
            assert_eq!(
                file.metadata().unwrap().len(),
                COLD_FILE_LEN as u64,
                "{phase}: {path} length mismatch"
            );
            for off in (0..COLD_FILE_LEN).step_by(buf.len()) {
                file.read_exact_at(&mut buf, off as u64).unwrap();
                for (i, &got) in buf.iter().enumerate() {
                    let want = cold_byte(idx, off + i);
                    if got != want {
                        let abs = off + i;
                        let zeros = buf[i..].iter().take_while(|&&b| b == 0).count();
                        panic!(
                            "CORRUPTION in cold corpus {path} (phase={phase}) at offset {abs:#x}: \
                             got={got:#04x} expected={want:#04x} leading_zeros={zeros} fiemap={}",
                            fiemap_at(&file, abs as u64)
                        );
                    }
                }
            }
        }
    }

    /// Probes whether `FALLOC_FL_COLLAPSE_RANGE` succeeds on this XFS `dax=always` mount.
    fn probe_collapse_range() -> bool {
        let path = format!("{MNT}/.collapse-probe");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let data = vec![0x5au8; 4 * PAGE];
        file.write_all_at(&data, 0).unwrap();
        let ok = match fallocate_raw(&file, FALLOC_FL_COLLAPSE_RANGE, PAGE, PAGE) {
            Ok(()) => true,
            Err(err) if err.raw_os_error() == Some(libc::EOPNOTSUPP) => false,
            Err(err) => panic!("unexpected FALLOC_FL_COLLAPSE_RANGE probe error: {err}"),
        };
        drop(file);
        let _ = fs::remove_file(&path);
        ok
    }

    /// Deterministic `fsx` operation generated from the PRNG and current logical file size.
    #[derive(Clone, Debug)]
    enum FsxOp {
        Pwrite { off: usize, len: usize },
        Pread { off: usize, len: usize },
        MmapWrite { off: usize, len: usize, msync_mode: u8 },
        MmapRead { off: usize, len: usize },
        GoLinkerGrowRemap { fresh_truncate: bool, initial_len: usize, extra_len: usize, patch_len: usize, pause_ms: u64 },
        Truncate { new_len: usize },
        FallocDefault { off: usize, len: usize },
        FallocKeepSize { off: usize, len: usize },
        FallocPunchHole { off: usize, len: usize },
        FallocZeroRange { off: usize, len: usize, keep_size: bool },
        FallocCollapseRange { off: usize, len: usize },
        Fsync { data_only: bool },
    }

    /// Deterministic `fsx` state machine holding the in-memory ground-truth image.
    struct FsxEngine {
        seed: u64,
        phase: String,
        collapse_supported: bool,
        ref_buf: Vec<u8>,
        op_seq: u64,
        history: VecDeque<String>,
    }

    impl FsxEngine {
        fn new(seed: u64, phase: &str, collapse_supported: bool) -> Self {
            Self {
                seed,
                phase: phase.to_owned(),
                collapse_supported,
                ref_buf: Vec::new(),
                op_seq: 0,
                history: VecDeque::with_capacity(64),
            }
        }

        fn record(&mut self, desc: String) {
            if self.history.len() == 64 {
                self.history.pop_front();
            }
            self.history.push_back(desc);
        }

        fn next_op(&mut self, rng: &mut Rng, force_go_linker: bool) -> FsxOp {
            let cur_len = self.ref_buf.len();
            if force_go_linker {
                return self.gen_go_linker(rng, cur_len);
            }
            if cur_len == 0 {
                let len = rng.usize_range(PAGE, 4 << 20);
                return FsxOp::Pwrite { off: 0, len };
            }
            match rng.next_u64() % 100 {
                0..=19 => {
                    let off = rng.pick_offset(FSX_MAX_LEN - 1);
                    let len = rng.pick_len(FSX_MAX_LEN - off);
                    FsxOp::Pwrite { off, len }
                }
                20..=37 => {
                    let off = rng.pick_offset(cur_len - 1);
                    let len = rng.pick_len(cur_len - off);
                    let msync_mode = (rng.next_u64() % 3) as u8;
                    FsxOp::MmapWrite { off, len, msync_mode }
                }
                38..=45 => {
                    let off = rng.pick_offset(cur_len - 1);
                    let len = rng.pick_len((cur_len - off).min(4 << 20));
                    FsxOp::Pread { off, len }
                }
                46..=53 => {
                    let off = rng.pick_offset(cur_len - 1);
                    let len = rng.pick_len((cur_len - off).min(4 << 20));
                    FsxOp::MmapRead { off, len }
                }
                54..=60 => self.gen_go_linker(rng, cur_len),
                61..=68 => {
                    let new_len = if rng.chance(1, 3) && cur_len > PAGE {
                        rng.pick_offset(cur_len - 1)
                    } else {
                        rng.pick_offset(FSX_MAX_LEN)
                    };
                    FsxOp::Truncate { new_len }
                }
                69..=74 => {
                    let off = rng.pick_offset(FSX_MAX_LEN - 1);
                    let len = rng.pick_len(FSX_MAX_LEN - off);
                    FsxOp::FallocDefault { off, len }
                }
                75..=79 => {
                    let off = rng.pick_offset(FSX_MAX_LEN - 1);
                    let len = rng.pick_len(FSX_MAX_LEN - off);
                    FsxOp::FallocKeepSize { off, len }
                }
                80..=86 => {
                    let off = rng.pick_offset(cur_len - 1);
                    let len = rng.pick_len(cur_len - off);
                    FsxOp::FallocPunchHole { off, len }
                }
                87..=92 => {
                    let keep_size = rng.chance(1, 2);
                    let off = rng.pick_offset(if keep_size { cur_len - 1 } else { FSX_MAX_LEN - 1 });
                    let max_len = if keep_size { cur_len - off } else { FSX_MAX_LEN - off };
                    let len = rng.pick_len(max_len);
                    FsxOp::FallocZeroRange { off, len, keep_size }
                }
                93..=96 if self.collapse_supported && cur_len >= 3 * PAGE => {
                    // XFS COLLAPSE_RANGE requires block-aligned off & len with off + len < cur_len.
                    let max_end_pages = (cur_len - 1) / PAGE;
                    if max_end_pages >= 2 {
                        let off_page = rng.usize_lt(max_end_pages - 1);
                        let max_len_pages = (max_end_pages - off_page).min(512);
                        let len_pages = rng.usize_range(1, max_len_pages);
                        FsxOp::FallocCollapseRange { off: off_page * PAGE, len: len_pages * PAGE }
                    } else {
                        FsxOp::Fsync { data_only: rng.chance(1, 2) }
                    }
                }
                _ => FsxOp::Fsync { data_only: rng.chance(1, 2) },
            }
        }

        fn gen_go_linker(&self, rng: &mut Rng, cur_len: usize) -> FsxOp {
            let fresh_truncate = cur_len < (2 << 20) || rng.chance(2, 3);
            let initial_len = if fresh_truncate {
                // Mix exact 2 MiB multiples (like Go's 62 MiB = 0x3E00000) and mid-node sizes.
                if rng.chance(1, 2) {
                    rng.usize_range(2, 6) * (2 << 20)
                } else {
                    rng.usize_range(2 << 20, 12 << 20)
                }
            } else {
                cur_len.min(12 << 20)
            };
            let max_extra = (FSX_MAX_LEN - initial_len).min(6 << 20).max(PAGE);
            let extra_len = rng.usize_range(256 << 10, max_extra);
            let patch_len = rng.usize_range(64, PAGE).min(initial_len);
            let pause_ms = if rng.chance(1, 2) { rng.usize_range(5, 25) as u64 } else { 0 };
            FsxOp::GoLinkerGrowRemap {
                fresh_truncate,
                initial_len,
                extra_len,
                patch_len,
                pause_ms,
            }
        }

        /// Applies `op` to the in-memory model alone (used to reconstruct exact ground truth
        /// across phases without storing a multi-MiB oracle file on the host).
        fn apply_model(&mut self, op: &FsxOp) {
            self.op_seq += 1;
            let seq = self.op_seq;
            match *op {
                FsxOp::Pwrite { off, len } | FsxOp::MmapWrite { off, len, .. } => {
                    if off + len > self.ref_buf.len() {
                        self.ref_buf.resize(off + len, 0);
                    }
                    fill_payload(&mut self.ref_buf[off..off + len], seq, off);
                }
                FsxOp::GoLinkerGrowRemap {
                    fresh_truncate,
                    initial_len,
                    extra_len,
                    patch_len,
                    ..
                } => {
                    let grown_len = initial_len + extra_len;
                    if fresh_truncate {
                        self.ref_buf.clear();
                    }
                    self.ref_buf.resize(initial_len, 0);
                    fill_payload(&mut self.ref_buf[0..initial_len], seq.wrapping_mul(3) ^ 1, 0);
                    self.ref_buf.resize(grown_len, 0);
                    fill_payload(
                        &mut self.ref_buf[initial_len..grown_len],
                        seq.wrapping_mul(3) ^ 2,
                        initial_len,
                    );
                    fill_payload(&mut self.ref_buf[0..patch_len], seq.wrapping_mul(3) ^ 3, 0);
                }
                FsxOp::Truncate { new_len } => {
                    self.ref_buf.resize(new_len, 0);
                }
                FsxOp::FallocDefault { off, len } => {
                    if off + len > self.ref_buf.len() {
                        self.ref_buf.resize(off + len, 0);
                    }
                }
                FsxOp::FallocKeepSize { .. }
                | FsxOp::Pread { .. }
                | FsxOp::MmapRead { .. }
                | FsxOp::Fsync { .. } => {}
                FsxOp::FallocPunchHole { off, len } => {
                    let end = (off + len).min(self.ref_buf.len());
                    if off < end {
                        self.ref_buf[off..end].fill(0);
                    }
                }
                FsxOp::FallocZeroRange { off, len, keep_size } => {
                    if !keep_size && off + len > self.ref_buf.len() {
                        self.ref_buf.resize(off + len, 0);
                    }
                    let end = (off + len).min(self.ref_buf.len());
                    if off < end {
                        self.ref_buf[off..end].fill(0);
                    }
                }
                FsxOp::FallocCollapseRange { off, len } => {
                    self.ref_buf.drain(off..off + len);
                }
            }
        }

        /// Executes `op` on `file` and updates the in-memory ground-truth model.
        fn execute(&mut self, file: &File, op: &FsxOp) {
            let next_seq = self.op_seq + 1;
            self.record(format!("#{next_seq} (len={:#x}): {op:?}", self.ref_buf.len()));
            match *op {
                FsxOp::Pwrite { off, len } => {
                    let mut buf = vec![0u8; len];
                    fill_payload(&mut buf, next_seq, off);
                    file.write_all_at(&buf, off as u64).unwrap();
                    self.apply_model(op);
                }
                FsxOp::Pread { off, len } => {
                    let mut actual = vec![0u8; len];
                    file.read_exact_at(&mut actual, off as u64).unwrap();
                    self.check_slice(file, "pread", off, &actual, &self.ref_buf[off..off + len]);
                    self.apply_model(op);
                }
                FsxOp::MmapWrite { off, len, msync_mode } => {
                    let mut map = MmapSlice::new(file, off, len, true);
                    // Pre-fault & check existing bytes via MAP_SHARED before overwriting.
                    let mut before = vec![0u8; len];
                    map.read_into(&mut before);
                    self.check_slice(
                        file,
                        "mmap-before-write",
                        off,
                        &before,
                        &self.ref_buf[off..off + len],
                    );
                    let mut payload = vec![0u8; len];
                    fill_payload(&mut payload, next_seq, off);
                    map.write_from(&payload);
                    match msync_mode {
                        0 => map.msync(libc::MS_SYNC),
                        1 => map.msync(libc::MS_ASYNC),
                        _ => {} // No msync, matching Go linker OutBuf.Mmap!
                    }
                    drop(map);
                    self.apply_model(op);
                }
                FsxOp::MmapRead { off, len } => {
                    let map = MmapSlice::new(file, off, len, false);
                    let mut actual = vec![0u8; len];
                    map.read_into(&mut actual);
                    drop(map);
                    self.check_slice(file, "mmap-read", off, &actual, &self.ref_buf[off..off + len]);
                    self.apply_model(op);
                }
                FsxOp::GoLinkerGrowRemap {
                    fresh_truncate,
                    initial_len,
                    extra_len,
                    patch_len,
                    pause_ms,
                } => {
                    // Exact Go cmd/link OutBuf.Mmap + copyHeap() + buildid pwrite sequence
                    // (board #17386):
                    // 1. fallocate + ftruncate(initial_len) + mmap(MAP_SHARED) + stores (no msync)
                    // 2. munmap + optional pause while host reclaim / concurrent writers race
                    // 3. fallocate(grown_len) + ftruncate(grown_len) + mmap + tail stores + munmap
                    // 4. pwrite page-0 patch
                    let grown_len = initial_len + extra_len;
                    if fresh_truncate {
                        file.set_len(0).unwrap();
                    }
                    fallocate_raw(file, 0, 0, initial_len).unwrap();
                    file.set_len(initial_len as u64).unwrap();

                    let mut first_payload = vec![0u8; initial_len];
                    fill_payload(&mut first_payload, next_seq.wrapping_mul(3) ^ 1, 0);
                    {
                        let mut map1 = MmapSlice::new(file, 0, initial_len, true);
                        map1.write_from(&first_payload);
                        // Intentionally no msync before munmap!
                    }
                    if pause_ms > 0 {
                        std::thread::sleep(Duration::from_millis(pause_ms));
                    }

                    fallocate_raw(file, 0, 0, grown_len).unwrap();
                    file.set_len(grown_len as u64).unwrap();
                    let mut tail_payload = vec![0u8; extra_len];
                    fill_payload(&mut tail_payload, next_seq.wrapping_mul(3) ^ 2, initial_len);
                    {
                        let mut map2 = MmapSlice::new(file, 0, grown_len, true);
                        // Write only the grown tail [initial_len..grown_len) via the full
                        // remapped view, exactly like Go's `copy(out.buf[oldLen:], out.heap)`.
                        map2.write_at(initial_len, &tail_payload);
                    }

                    let mut patch = vec![0u8; patch_len];
                    fill_payload(&mut patch, next_seq.wrapping_mul(3) ^ 3, 0);
                    file.write_all_at(&patch, 0).unwrap();

                    self.apply_model(op);
                    self.verify_full(file, false);
                }
                FsxOp::Truncate { new_len } => {
                    file.set_len(new_len as u64).unwrap();
                    self.apply_model(op);
                }
                FsxOp::FallocDefault { off, len } => {
                    fallocate_raw(file, 0, off, len).unwrap();
                    self.apply_model(op);
                }
                FsxOp::FallocKeepSize { off, len } => {
                    fallocate_raw(file, FALLOC_FL_KEEP_SIZE, off, len).unwrap();
                    self.apply_model(op);
                }
                FsxOp::FallocPunchHole { off, len } => {
                    fallocate_raw(file, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off, len)
                        .unwrap();
                    self.apply_model(op);
                }
                FsxOp::FallocZeroRange { off, len, keep_size } => {
                    let mode = if keep_size {
                        FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE
                    } else {
                        FALLOC_FL_ZERO_RANGE
                    };
                    fallocate_raw(file, mode, off, len).unwrap();
                    self.apply_model(op);
                }
                FsxOp::FallocCollapseRange { off, len } => {
                    fallocate_raw(file, FALLOC_FL_COLLAPSE_RANGE, off, len).unwrap();
                    self.apply_model(op);
                }
                FsxOp::Fsync { data_only } => {
                    if data_only {
                        file.sync_data().unwrap();
                    } else {
                        file.sync_all().unwrap();
                    }
                    self.apply_model(op);
                }
            }
        }

        fn run_phase_ops(&mut self, file: Option<&File>, phase_salt: u64, count: usize) {
            let mut rng = Rng::new(self.seed ^ phase_salt);
            for i in 0..count {
                // Ensure Go-linker grow-remap runs early, mid, and late in every active phase.
                let force_go_linker = count >= 64 && (i == 4 || i == count / 2 || i + 2 == count);
                let op = self.next_op(&mut rng, force_go_linker);
                match file {
                    Some(f) => {
                        self.execute(f, &op);
                        if (i + 1) % 16 == 0 {
                            self.verify_full(f, (i + 1) % 32 == 0);
                        }
                    }
                    None => {
                        let next_seq = self.op_seq + 1;
                        self.record(format!(
                            "#{next_seq} (replayed, len={:#x}): {op:?}",
                            self.ref_buf.len()
                        ));
                        self.apply_model(&op);
                    }
                }
            }
        }

        fn verify_full(&self, file: &File, do_drop_caches: bool) {
            if do_drop_caches {
                drop_caches();
            }
            let actual_len = file.metadata().unwrap().len();
            assert_eq!(
                actual_len,
                self.ref_buf.len() as u64,
                "LENGTH MISMATCH (seed={:#x} phase={} op={}): disk={actual_len:#x} \
                 expected={:#x}\nrecent ops:\n{}",
                self.seed,
                self.phase,
                self.op_seq,
                self.ref_buf.len(),
                self.format_history()
            );
            if self.ref_buf.is_empty() {
                return;
            }
            // 1. Full byte-for-byte pread verification.
            let mut chunk = vec![0u8; MIB as usize];
            for off in (0..self.ref_buf.len()).step_by(chunk.len()) {
                let len = chunk.len().min(self.ref_buf.len() - off);
                file.read_exact_at(&mut chunk[..len], off as u64).unwrap();
                self.check_slice(file, "verify-pread", off, &chunk[..len], &self.ref_buf[off..off + len]);
            }
            // 2. Full byte-for-byte MAP_SHARED verification.
            let map = MmapSlice::new(file, 0, self.ref_buf.len(), false);
            let mut mapped_chunk = vec![0u8; MIB as usize];
            for off in (0..self.ref_buf.len()).step_by(mapped_chunk.len()) {
                let len = mapped_chunk.len().min(self.ref_buf.len() - off);
                // SAFETY: `off + len <= self.ref_buf.len() == map.len`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        map.base.add(off),
                        mapped_chunk.as_mut_ptr(),
                        len,
                    );
                }
                self.check_slice(
                    file,
                    "verify-mmap",
                    off,
                    &mapped_chunk[..len],
                    &self.ref_buf[off..off + len],
                );
            }
        }

        fn summarize_file_mismatches(&self, file: &File) -> String {
            let total_len = self.ref_buf.len();
            let mut chunk = vec![0u8; MIB as usize];
            let mut spans: Vec<(usize, usize, bool)> = Vec::new();
            let mut cur_start: Option<usize> = None;
            let mut cur_all_zeros = true;
            let mut total_bad = 0usize;
            let mut total_zero_bad = 0usize;

            for off in (0..total_len).step_by(chunk.len()) {
                let len = chunk.len().min(total_len - off);
                if file.read_exact_at(&mut chunk[..len], off as u64).is_err() {
                    return "full-file mismatch scan failed (pread error)".to_owned();
                }
                for i in 0..len {
                    let abs = off + i;
                    let got = chunk[i];
                    let want = self.ref_buf[abs];
                    if got != want {
                        total_bad += 1;
                        if got == 0 {
                            total_zero_bad += 1;
                        }
                        match cur_start {
                            Some(_) => cur_all_zeros &= got == 0,
                            None => {
                                cur_start = Some(abs);
                                cur_all_zeros = got == 0;
                            }
                        }
                    } else if let Some(start) = cur_start.take() {
                        if spans.len() < 16 {
                            spans.push((start, abs, cur_all_zeros));
                        }
                    }
                }
            }
            if let Some(start) = cur_start.take()
                && spans.len() < 16
            {
                spans.push((start, total_len, cur_all_zeros));
            }
            let rendered: Vec<String> = spans
                .iter()
                .map(|&(s, e, z)| format!("[{s:#x}..{e:#x} len={:#x} all_zeros={z}]", e - s))
                .collect();
            format!(
                "total_bad={total_bad:#x} ({total_bad} B), total_zero_bad={total_zero_bad:#x}, \
                 spans({}): {}",
                spans.len(),
                rendered.join(", ")
            )
        }

        fn check_slice(&self, file: &File, via: &str, base_off: usize, actual: &[u8], expected: &[u8]) {
            assert_eq!(actual.len(), expected.len());
            let Some(first) = actual.iter().zip(expected).position(|(a, b)| a != b) else {
                return;
            };
            let abs_off = base_off + first;
            let mismatch_run = actual[first..]
                .iter()
                .zip(&expected[first..])
                .take_while(|(a, b)| a != b)
                .count();
            let all_zeros = actual[first..first + mismatch_run].iter().all(|&b| b == 0);
            let preview_len = mismatch_run.min(32);
            let got_hex: Vec<String> =
                actual[first..first + preview_len].iter().map(|b| format!("{b:02x}")).collect();
            let want_hex: Vec<String> =
                expected[first..first + preview_len].iter().map(|b| format!("{b:02x}")).collect();
            panic!(
                "DATA CORRUPTION ({via}, seed={:#x}, phase={}, op={}, file_len={:#x}):\n\
                 first_mismatch={abs_off:#x} slice_run={mismatch_run:#x} ({mismatch_run} B) \
                 all_zeros={all_zeros}\n\
                 full_file_map         = {}\n\
                 got[..{preview_len}]  = {}\n\
                 want[..{preview_len}] = {}\n\
                 fiemap({abs_off:#x})  = {}\n\
                 recent ops:\n{}",
                self.seed,
                self.phase,
                self.op_seq,
                self.ref_buf.len(),
                self.summarize_file_mismatches(file),
                got_hex.join(" "),
                want_hex.join(" "),
                fiemap_at(file, abs_off as u64),
                self.format_history(),
            );
        }

        fn format_history(&self) -> String {
            self.history.iter().map(|s| format!("  {s}")).collect::<Vec<_>>().join("\n")
        }
    }

    /// Background stressors running across the remaining vCPUs alongside `fsx`:
    /// - 2 writers repeatedly creating, writing (`> 4 MiB` via `pwrite` or `MAP_SHARED`),
    ///   `fsync`ing, verifying, and unlinking scratch files (driving `BlockDevice::stage()`,
    ///   reclaim, and XFS extent churn).
    /// - 1 thread reading random cold-corpus slices (driving throttled bucket hydration) and
    ///   issuing `FITRIM` (driving concurrent host-side discard).
    struct BackgroundStressors {
        stop: Arc<AtomicBool>,
        failed: Arc<AtomicBool>,
        handles: Vec<std::thread::JoinHandle<()>>,
    }

    impl BackgroundStressors {
        fn start(seed: u64) -> Self {
            fs::create_dir_all(BG_DIR).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let failed = Arc::new(AtomicBool::new(false));
            let mut handles = Vec::new();

            for worker_id in 0..2usize {
                let stop = Arc::clone(&stop);
                let failed = Arc::clone(&failed);
                handles.push(std::thread::spawn(move || {
                    let res = std::panic::catch_unwind(|| {
                        let mut rng =
                            Rng::new(seed ^ 0xbaad_0000u64 ^ ((worker_id as u64 + 1) << 32));
                        let mut iter = 0u64;
                        let path = format!("{BG_DIR}/writer-{worker_id}.bin");
                        while !stop.load(Ordering::Acquire) {
                            iter += 1;
                            // Always strictly > 4 MiB (5..=9 MiB) to hit BlockDevice::stage().
                            let len = rng.usize_range(5 << 20, 9 << 20);
                            let tag = ((worker_id as u64 + 1) << 48) | iter;
                            let mut payload = vec![0u8; len];
                            fill_payload(&mut payload, tag, 0);

                            let file = OpenOptions::new()
                                .read(true)
                                .write(true)
                                .create(true)
                                .truncate(true)
                                .open(&path)
                                .unwrap();
                            if iter % 2 == 0 {
                                file.write_all_at(&payload, 0).unwrap();
                            } else {
                                fallocate_raw(&file, 0, 0, len).unwrap();
                                file.set_len(len as u64).unwrap();
                                let mut map = MmapSlice::new(&file, 0, len, true);
                                map.write_from(&payload);
                            }
                            file.sync_all().unwrap();

                            // Verify every byte we just wrote before unlinking.
                            let mut check = vec![0u8; MIB as usize];
                            for off in (0..len).step_by(check.len()) {
                                let n = check.len().min(len - off);
                                file.read_exact_at(&mut check[..n], off as u64).unwrap();
                                if check[..n] != payload[off..off + n] {
                                    let i = check[..n]
                                        .iter()
                                        .zip(&payload[off..off + n])
                                        .position(|(a, b)| a != b)
                                        .unwrap();
                                    let abs = off + i;
                                    panic!(
                                        "CORRUPTION in background >4MiB writer-{worker_id} \
                                         iter={iter} len={len:#x} at {abs:#x}: \
                                         got={:#04x} want={:#04x} fiemap={}",
                                        check[i],
                                        payload[abs],
                                        fiemap_at(&file, abs as u64)
                                    );
                                }
                            }
                            drop(file);
                            let _ = fs::remove_file(&path);
                        }
                    });
                    if res.is_err() {
                        failed.store(true, Ordering::Release);
                        stop.store(true, Ordering::Release);
                    }
                }));
            }

            // Cold-corpus hydration + FITRIM stressor thread.
            {
                let stop = Arc::clone(&stop);
                let failed = Arc::clone(&failed);
                handles.push(std::thread::spawn(move || {
                    let res = std::panic::catch_unwind(|| {
                        let mut rng = Rng::new(seed ^ 0x7121_0000_0000_0001);
                        let mut buf = vec![0u8; 512 << 10];
                        let mut trim_rounds = 0u64;
                        while !stop.load(Ordering::Acquire) {
                            // Read a random slice of a cold corpus file to overlap bucket
                            // hydration with active fsx writes & reclaim.
                            let idx = rng.usize_lt(COLD_FILES);
                            let path = format!("{COLD_DIR}/cold-{idx:02}.bin");
                            let off = rng.usize_lt(COLD_FILE_LEN - buf.len());
                            let file = File::open(&path).unwrap();
                            file.read_exact_at(&mut buf, off as u64).unwrap();
                            for (i, &got) in buf.iter().enumerate() {
                                let want = cold_byte(idx, off + i);
                                assert_eq!(
                                    got, want,
                                    "CORRUPTION during concurrent cold read {path} at {:#x}",
                                    off + i
                                );
                            }
                            drop(file);

                            // Run FITRIM periodically to exercise concurrent discard paths.
                            if let Err(err) = do_fitrim() {
                                panic!("concurrent FITRIM failed: {err}");
                            }
                            trim_rounds += 1;
                            if trim_rounds % 8 == 0 {
                                eprintln!("fsx: background FITRIM completed {trim_rounds} rounds");
                            }
                            std::thread::sleep(Duration::from_millis(30));
                        }
                    });
                    if res.is_err() {
                        failed.store(true, Ordering::Release);
                        stop.store(true, Ordering::Release);
                    }
                }));
            }

            Self { stop, failed, handles }
        }

        fn check_healthy(&self) {
            assert!(
                !self.failed.load(Ordering::Acquire),
                "a background stressor (>4 MiB writer / FITRIM / cold reader) panicked"
            );
        }

        fn stop_and_join(mut self) {
            self.stop.store(true, Ordering::Release);
            for h in self.handles.drain(..) {
                h.join().expect("background stressor thread panicked");
            }
            self.check_healthy();
        }
    }

    const SALT_SEED: u64 = 0x1111_2222_3333_4444;
    const SALT_TIGHT: u64 = 0x5555_6666_7777_8888;
    const SALT_EAGER: u64 = 0x9999_aaaa_bbbb_cccc;

    impl Test for TestDaxDiskFsx {
        fn in_guest(self: Box<Self>) {
            wait_for_disk();
            let phase = std::env::var(PHASE_ENV).expect("CLADEFS_FSX_PHASE");
            let seed: u64 = std::env::var(SEED_ENV)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_SEED);
            let ops: usize = std::env::var(OPS_ENV)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_OPS);
            eprintln!("fsx guest: phase={phase} seed={seed:#x} ops={ops}");

            match phase.as_str() {
                "seed" => {
                    run("mkfs.xfs", &["-q", "-f", "-b", "size=4096", DEVICE]);
                    mount_xfs();
                    let collapse = probe_collapse_range();
                    assert!(
                        collapse,
                        "expected XFS dax=always (4 KiB blocks) to support FALLOC_FL_COLLAPSE_RANGE"
                    );
                    seed_cold_corpus();

                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(FSX_PATH)
                        .unwrap();
                    assert!(is_dax(FSX_PATH), "{FSX_PATH} must be DAX");
                    let mut engine = FsxEngine::new(seed, "seed", true);
                    engine.run_phase_ops(Some(&file), SALT_SEED, SEED_OPS);
                    file.sync_all().unwrap();
                    engine.verify_full(&file, true);
                    drop(file);
                    File::open(MNT).unwrap().sync_all().unwrap();
                    umount_xfs();
                    run("xfs_repair", &["-n", DEVICE]);
                    eprintln!("fsx guest: seed phase complete (len={:#x})", engine.ref_buf.len());
                }
                "tight" => {
                    mount_xfs();
                    let file = OpenOptions::new().read(true).write(true).open(FSX_PATH).unwrap();
                    assert!(is_dax(FSX_PATH), "{FSX_PATH} must be DAX");
                    let mut engine = FsxEngine::new(seed, "tight", true);
                    engine.run_phase_ops(None, SALT_SEED, SEED_OPS);
                    engine.verify_full(&file, true);

                    // Start background cold-corpus hydration + >4 MiB writers + FITRIM while the
                    // cold corpus is still unhydrated on this fresh daemon, so throttled bucket
                    // hydration overlaps directly with fsx writes, staging, and background reclaim.
                    let bg = BackgroundStressors::start(seed ^ SALT_TIGHT);
                    engine.run_phase_ops(Some(&file), SALT_TIGHT, ops);
                    bg.stop_and_join();

                    file.sync_all().unwrap();
                    engine.verify_full(&file, true);
                    verify_cold_corpus("tight-end");
                    drop(file);
                    File::open(MNT).unwrap().sync_all().unwrap();
                    umount_xfs();
                    run("xfs_repair", &["-n", DEVICE]);
                    eprintln!("fsx guest: tight phase complete (len={:#x})", engine.ref_buf.len());
                }
                "eager" => {
                    mount_xfs();
                    let file = OpenOptions::new().read(true).write(true).open(FSX_PATH).unwrap();
                    assert!(is_dax(FSX_PATH), "{FSX_PATH} must be DAX");
                    let mut engine = FsxEngine::new(seed, "eager", true);
                    engine.run_phase_ops(None, SALT_SEED, SEED_OPS);
                    engine.run_phase_ops(None, SALT_TIGHT, ops);
                    engine.verify_full(&file, true);

                    // Leave background >4 MiB writers, cold hydration, and FITRIM running through
                    // the SIGKILL crash!
                    let bg = BackgroundStressors::start(seed ^ SALT_EAGER);
                    engine.run_phase_ops(Some(&file), SALT_EAGER, ops);
                    bg.check_healthy();

                    // Persist the exact final fsx.dat state via fsync before SIGKILL.
                    file.sync_all().unwrap();
                    File::open(MNT).unwrap().sync_all().unwrap();
                    engine.verify_full(&file, false);

                    // Write an unsynced scratch file so journal replay has live dirty metadata.
                    let mut unsynced = File::create(UNSYNCED_PATH).unwrap();
                    unsynced.write_all(&vec![0xee; 64 * 1024]).unwrap();

                    bg.check_healthy();
                    let deadline = Instant::now() + Duration::from_secs(30);
                    let mut host = loop {
                        if let Ok(s) = try_vsock_connect(CRASH_PORT) {
                            break s;
                        }
                        assert!(Instant::now() < deadline, "timed out connecting to host vsock");
                        std::thread::sleep(Duration::from_millis(20));
                    };
                    writeln!(host, "ready-for-sigkill").unwrap();
                    host.flush().unwrap();
                    // Wait for host SIGKILL while background stressors keep hammering the disk.
                    std::thread::sleep(Duration::from_secs(120));
                    panic!("host did not SIGKILL eager VM");
                }
                "verify" => {
                    mount_xfs();
                    drop_caches();
                    let file = File::open(FSX_PATH).unwrap();
                    assert!(is_dax(FSX_PATH), "{FSX_PATH} must be DAX");
                    let mut engine = FsxEngine::new(seed, "verify", true);
                    engine.run_phase_ops(None, SALT_SEED, SEED_OPS);
                    engine.run_phase_ops(None, SALT_TIGHT, ops);
                    engine.run_phase_ops(None, SALT_EAGER, ops);
                    engine.verify_full(&file, true);
                    drop(file);
                    verify_cold_corpus("verify");
                    umount_xfs();
                    run("xfs_repair", &["-n", DEVICE]);
                    eprintln!(
                        "fsx guest: post-crash cold-restore verification passed (len={:#x})",
                        engine.ref_buf.len()
                    );
                }
                other => panic!("unexpected {PHASE_ENV}={other:?}"),
            }
        }
    }
}
