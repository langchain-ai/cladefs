// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The sandbox team's load (cladefs's TASK-57, TASK-62): PostgreSQL's pgbench makes its database,
//! at scale 50, on a fork of a base cell, through a DAX window, its cells in a bucket 25 ms away,
//! as theirs was. It broke Fxfs twice: a kernel panic in a truncate (TASK-58), then the primary
//! key's parallel build reading back other data than its workers wrote (TASK-59). A base VM makes
//! the base's filesystem; the host forks it through a daemon of its own; a VM as theirs boots on
//! the fork, makes the database, and checks it: every account there once. Then pgbench runs on it,
//! as theirs did, where Fxfs's journal shut down on a write to a sealed extent (TASK-91.1). After
//! each run, the database is checked whole (its balances, amcheck, its pages' checksums), and again
//! once it has recovered from a stop as if it crashed (TASK-119.4). With a DAX window
//! (fxfs-guest-pgbench-dax) or without (fxfs-guest-pgbench); and without, its first run probed
//! (TASK-91.14): profiled, the guest's time by symbol and the callers of its hot spinlock on the
//! console (fxfs-guest-pgbench-profile; with DAX, fxfs-guest-pgbench-dax-profile, TASK-91.16); or,
//! as the sandbox team's CPU-bound run, with synchronous_commit off, its locks' contention, on a
//! kernel that counts it (fxfs-guest-pgbench-locks, scripts/build-guest-kernel.sh's
//! CLADEFS_GUEST_KERNEL_LOCK_STAT). Or, without DAX, with PostgreSQL's fsync off
//! (fxfs-guest-pgbench-nofsync): the load as fast as it goes when nothing waits for the cell's
//! commits, which the load with fsync on is measured against on the same host (TASK-91.17). And on
//! ext4 with DAX on writable virtio-pmem (pgbench-ext4-dax-pmem), a copy of a base image of its
//! own: a static DAX device, storage as memory, which the sandbox team measure the DAX window
//! against (TASK-131.5).
//!
//! cladefs: and for copy-on-write DAX (doc-13, TASK-164.5), on a database the base's VM makes,
//! which each VM runs pgbench on a fork of, its files read in, not created, which DAX maps, every
//! first cell to a page a copy on the host (fxfs-guest-pgbench-forked, -dax-forked); and so, each
//! VM kept running once its runs are done, the host's memory measured as each is added
//! (`crate::measure`): what a VM more costs the host (fxfs-guest-pgbench-density, -dax-density).
//! CLADEFS_PGBENCH_RUNS and CLADEFS_PGBENCH_RUN_SECS set the runs, CLADEFS_PGBENCH_SCALE its scale,
//! CLADEFS_PGBENCH_DENSITY_MEMORY_MIB the density cases' VMs' memory (1024), and
//! CLADEFS_PGBENCH_DAEMON_MEMORY the daemon's, in bytes (a page cache of the host's free memory
//! unless set). With CLADEFS_PGBENCH_COLD set, the forks' VMs are served by a daemon started once
//! the base's has drained and stopped, with a part cache of its own, empty, and nothing in memory:
//! a host forking another host's base, which holds none of its data (TASK-225).

use macros::{guest, host};

pub struct TestPgbench {
    #[cfg_attr(feature = "guest", allow(dead_code))]
    storage: Storage,
    #[cfg_attr(feature = "host", allow(dead_code))]
    probe: Probe,
    /// Whether PostgreSQL fsyncs, as it does by default.
    #[cfg_attr(feature = "host", allow(dead_code))]
    fsync: bool,
    #[cfg_attr(feature = "guest", allow(dead_code))]
    database: Database,
}

impl TestPgbench {
    /// The case on `storage`: each VM making its database, PostgreSQL fsyncing, no run probed.
    pub fn on(storage: Storage) -> Self {
        let database = Database::Made;
        Self { storage, probe: Probe::None, fsync: true, database }
    }

    /// The case with pgbench's first run probed for `probe`.
    pub fn probed(self, probe: Probe) -> Self {
        Self { probe, ..self }
    }

    /// The case with PostgreSQL's fsync off.
    pub fn without_fsync(self) -> Self {
        Self { fsync: false, ..self }
    }

    /// cladefs: the case with its VMs' databases from `database` (TASK-164.5).
    pub fn with_database(self, database: Database) -> Self {
        Self { database, ..self }
    }
}

/// What the database is stored on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    /// cladefs: ext4 with DAX on writable virtio-pmem, on a copy of a base image (TASK-131.5).
    Ext4DaxPmem,
    /// cladefs: ext4 with DAX on a block-device cell's virtio-extent disk (board 14870).
    Ext4DaxDisk,
    /// cladefs: XFS with DAX on a block-device cell's virtio-extent disk (board 14870).
    XfsDaxDisk,
    /// cladefs: ext4 on a virtio-blk disk whose flushes the host drops (Firecracker's cache_type
    /// Unsafe), on a copy of a base image: the sandbox team's runtime (TASK-91.8).
    Ext4BlkUnsafe,
    /// cladefs: as `Ext4BlkUnsafe`, each flush a host fsync (cache_type Writeback): its durable
    /// counterpart (TASK-91.8).
    Ext4BlkWriteback,
    /// cladefs: as `Ext4BlkWriteback`, the copy on a loop device, as a VM host's local disk images
    /// are (TASK-350.1).
    Ext4LoopWriteback,
    /// cladefs: as `Ext4LoopWriteback`, its flushes dropped (cache_type Unsafe).
    Ext4LoopUnsafe,
}

/// What a run of pgbench's first is probed for (TASK-91.14).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    None,
    /// The guest's CPUs sampled, with their call chains.
    Profile,
    /// Its locks' contention, with synchronous_commit off, which the guest's kernel counts.
    Locks,
}

/// cladefs: where each VM's database comes from, and how the VMs run (TASK-164.5).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Database {
    /// Each VM makes its own, on a fork of an empty base, one VM after another.
    Made,
    /// The base's VM makes it; each VM runs pgbench on a fork of the base, one after another: on
    /// files read in, not created, which a DAX window maps.
    Forked,
    /// As `Forked`, but each VM, its runs done, keeps running until the last VM's are: the host's
    /// memory measured before the first and as each is done (`crate::measure`), what each VM more
    /// costs the host.
    Density,
}

/// pgbench's scale, 100,000 accounts a unit: CLADEFS_PGBENCH_SCALE, or the sandbox team's 50.
/// fxfs-guest-sandboxes' short run loads less (TASK-330.1).
fn scale() -> u64 {
    count("CLADEFS_PGBENCH_SCALE", 50).max(1)
}

/// The pgbench runs a VM makes, CLADEFS_PGBENCH_RUNS, or the sandbox team's five.
fn runs() -> usize {
    count("CLADEFS_PGBENCH_RUNS", 5).max(1) as usize
}

/// Each run's seconds: CLADEFS_PGBENCH_RUN_SECS, or the sandbox team's 60.
fn run_secs() -> u64 {
    count("CLADEFS_PGBENCH_RUN_SECS", 60).max(1)
}

/// The environment's `name`, a count, or `default`, unset or empty.
fn count(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => {
            value.parse().unwrap_or_else(|_| panic!("{name} is a count, not {value:?}"))
        }
        _ => default,
    }
}

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::loop_device::LoopIo;
    use crate::vm::{DiskCache, Firecracker, Vm};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context;
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, ForkCellRequest, FsyncLevel, StatCellRequest,
    };
    use std::ffi::{CString, OsStr};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// The cells' capacity, as the sandbox team's.
    const CAPACITY: u64 = 16 << 30;
    /// The ext4 images' size: the database's, its WAL's and the runs' history's, with room.
    const PMEM_SIZE: u64 = 8 << 30;

    /// The fork's VM's DAX window: CLADEFS_PGBENCH_WINDOW_MIB's, or a large one, the host's memory
    /// (`crate::common::dax_window`, TASK-227); 2 GiB before, the sandbox team's, whose runs
    /// decayed more in 8 GiB than in 2.
    fn window() -> anyhow::Result<u64> {
        match std::env::var("CLADEFS_PGBENCH_WINDOW_MIB") {
            Ok(mib) => Ok(mib.parse::<u64>()? << 20),
            Err(_) => crate::common::dax_window(crate::common::Window::Large),
        }
    }

    /// The VMs' vCPUs: CLADEFS_PGBENCH_VCPUS, or 2.
    fn vcpus() -> anyhow::Result<u8> {
        Ok(u8::try_from(setting("CLADEFS_PGBENCH_VCPUS", 2)?)?)
    }

    /// The loading VM's memory, in MiB: CLADEFS_PGBENCH_MEMORY_MIB, or 4096. Less of it makes the
    /// guest short of memory as the database loads, where the sandbox team's 2 GiB DAX VM failed
    /// (TASK-99).
    fn load_memory() -> anyhow::Result<u32> {
        Ok(u32::try_from(setting("CLADEFS_PGBENCH_MEMORY_MIB", 4096)?)?)
    }

    /// cladefs: the daemon's memory, in bytes: CLADEFS_PGBENCH_DAEMON_MEMORY, or none, a page cache
    /// of the host's free memory (TASK-501).
    fn daemon_memory() -> anyhow::Result<Option<u64>> {
        optional_setting("CLADEFS_PGBENCH_DAEMON_MEMORY")
    }

    /// cladefs: the memory of a density case's VMs, in MiB: CLADEFS_PGBENCH_DENSITY_MEMORY_MIB, or
    /// 1024, as many of them as a host of 4 vCPUs and 16 GB holds at once (TASK-164.5).
    fn density_memory() -> anyhow::Result<u32> {
        Ok(u32::try_from(setting("CLADEFS_PGBENCH_DENSITY_MEMORY_MIB", 1024)?)?)
    }

    /// How many VMs run pgbench, one after another, each on a fork of the base of its own, all
    /// served by the one daemon: CLADEFS_PGBENCH_VMS, or 1. The sandbox team's runs had one daemon
    /// serve many, whose memory reached its cap from the third on, where most of their crashes
    /// came (TASK-102, TASK-103).
    fn vms() -> usize {
        setting("CLADEFS_PGBENCH_VMS", 1).map_or(1, |vms| vms.max(1) as usize)
    }

    /// cladefs: whether the forks' VMs run on a cold host, CLADEFS_PGBENCH_COLD set (TASK-225).
    fn cold() -> bool {
        std::env::var_os("CLADEFS_PGBENCH_COLD").is_some_and(|cold| !cold.is_empty())
    }

    /// cladefs: if set (milliseconds, e.g. `0`, `2`, `3`, `5`), run disk-cell pgbench in Fast WAL
    /// mode (`FsyncLevel::FastWal`, doc-29) with `CLADEFSD_FAST_WAL_BUCKET=s3://cladefs/wal/`
    /// backed by an in-process HTTP/1.1 S3 server (S3 Express `x-amz-write-offset-bytes` appends
    /// with simulated RTT = `CLADEFS_PGBENCH_FAST_WAL_MS` ms) and a local file cold bucket so
    /// post-test encryption verification inspects the persisted cold bucket after shutdown.
    fn fast_wal_ms() -> anyhow::Result<Option<u64>> {
        optional_setting("CLADEFS_PGBENCH_FAST_WAL_MS")
    }

    /// Optional upload bandwidth cap in MB/s (`1_000_000` bytes/s) on the Fast WAL `wal/` prefix
    /// (e.g. `100` for S3 Express One Zone single-stream throughput). Unset = unlimited.
    fn fast_wal_mbps() -> anyhow::Result<Option<u64>> {
        optional_setting("CLADEFS_PGBENCH_FAST_WAL_MBPS")
    }

    /// Optional bucket `storage` ratchet version to pre-seed into the Fast WAL cold bucket's
    /// `formats` object (e.g. `3` for BlockDevice v2 vs `4` for v3 delta journal A/B runs).
    fn fast_wal_storage_version() -> anyhow::Result<Option<u32>> {
        optional_setting("CLADEFS_PGBENCH_STORAGE_VERSION")?
            .map(|v| u32::try_from(v).context("CLADEFS_PGBENCH_STORAGE_VERSION fits in u32"))
            .transpose()
    }

    /// In-process HTTP/1.1 S3 server hosting the `wal/` prefix for `CLADEFS_PGBENCH_FAST_WAL_MS`
    /// runs, kept alive until the daemon exits.
    struct FastWalServer {
        server: bucket_cell::s3_server::S3Server,
        shutdown: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl FastWalServer {
        fn start(wal_ms: u64, wal_mbps: Option<u64>) -> anyhow::Result<Self> {
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
            let bps = wal_mbps.filter(|&m| m > 0).map(|m| m.saturating_mul(1_000_000));
            let thread = std::thread::Builder::new()
                .name("pgbench-fast-wal-s3".into())
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("pgbench fast-wal tokio runtime");
                    rt.block_on(async move {
                        let server = bucket_cell::s3_server::S3Server::start(None);
                        server.set_prefix_network("wal/", Duration::from_millis(wal_ms), bps);
                        let _ = ready_tx.send(server);
                        let _ = stop_rx.await;
                    });
                })
                .context("spawning pgbench fast-wal S3 server thread")?;
            let server = ready_rx.recv().context("pgbench fast-wal S3 server failed to start")?;
            Ok(Self { server, shutdown: Some(stop_tx), thread: Some(thread) })
        }
    }

    impl Drop for FastWalServer {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown.take() {
                let _ = tx.send(());
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// Stops and reaps a spawned daemon before an in-process [`FastWalServer`] shuts down (even on
    /// early `?` error returns) and unregisters its PID from runner cleanup so PID reuse cannot
    /// signal an unrelated process.
    struct ManagedDaemon<'a> {
        test_setup: &'a TestSetup,
        child: Option<std::process::Child>,
        drain_on_drop: bool,
    }

    impl<'a> ManagedDaemon<'a> {
        fn new(test_setup: &'a TestSetup, child: std::process::Child, drain_on_drop: bool) -> Self {
            Self { test_setup, child: Some(child), drain_on_drop }
        }

        fn id(&self) -> u32 {
            self.child.as_ref().expect("daemon still live").id()
        }

        fn stop_and_wait(&mut self, context: &str) -> anyhow::Result<()> {
            let Some(mut child) = self.child.take() else { return Ok(()) };
            let pid = child.id();
            // SAFETY: a signal to the daemon this case started, which it waits for.
            unsafe { nix::libc::kill(pid as nix::libc::pid_t, nix::libc::SIGTERM) };
            let status = child.wait()?;
            self.test_setup.unregister_cleanup_pid(pid)?;
            anyhow::ensure!(status.success(), "{context}: {status}");
            Ok(())
        }
    }

    impl Drop for ManagedDaemon<'_> {
        fn drop(&mut self) {
            if self.drain_on_drop {
                let _ = self.stop_and_wait("fast-wal daemon drop");
            }
        }
    }

    /// Waits for `cell` on `socket` to finish closing and verifies Fast WAL stayed active and
    /// undegraded (`fsync == FastWal`, `fast_wal == true`, `!fast_wal_degraded`).
    fn check_fast_wal_closed(
        socket: &Path,
        cell: cladefs::CellId,
        phase: &str,
    ) -> anyhow::Result<()> {
        let control = crate::common::control(socket)?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let stat = control.call(async |client| {
                client.stat_cell(StatCellRequest { tenant: cell.tenant, cell: cell.id }).await
            })?;
            if !stat.open {
                anyhow::ensure!(
                    stat.fast_wal,
                    "{phase}: expected fast_wal=true on {cell}, got false"
                );
                anyhow::ensure!(
                    stat.fsync() == FsyncLevel::FastWal,
                    "{phase}: expected fsync=FastWal on {cell}, got {:?}",
                    stat.fsync()
                );
                anyhow::ensure!(
                    !stat.fast_wal_degraded,
                    "{phase}: fast_wal_degraded=true on {cell}"
                );
                return Ok(());
            }
            anyhow::ensure!(Instant::now() < deadline, "{phase}: {cell} stayed open past 60 s");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The environment's `name`, a count, or `default` if it is unset or empty.
    fn setting(name: &str, default: u64) -> anyhow::Result<u64> {
        Ok(optional_setting(name)?.unwrap_or(default))
    }

    /// The environment's `name`, a count, or none if it is unset or empty.
    fn optional_setting(name: &str) -> anyhow::Result<Option<u64>> {
        match std::env::var(name) {
            Ok(value) if !value.is_empty() => {
                Ok(Some(value.parse().with_context(|| format!("{name} is a count"))?))
            }
            _ => Ok(None),
        }
    }

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache postgresql postgresql-contrib perf e2fsprogs xfsprogs
";

    /// Where a VM's filesystem is.
    enum Device<'a> {
        /// `cell`, which the daemon at `cladefsd` serves, with a DAX window of
        /// `window` bytes if not 0.
        Cell { cell: cladefs::CellId, cladefsd: &'a Path, window: u64 },
        /// `cell` served as a block device over its virtio-extent DAX window (board 14870).
        DiskCell { cell: cladefs::CellId, cladefsd: &'a Path, window: u64, fstype: &'static str },
        /// The image at `image`, on writable virtio-pmem, which the guest mounts ext4 on, with DAX.
        Pmem(&'a Path),
        /// cladefs: the image at `image`, on a writable virtio-blk disk whose flushes go as `cache`
        /// has them, which the guest mounts ext4 on (TASK-91.8).
        Blk(&'a Path, DiskCache),
        /// cladefs: as `Blk`, the disk on a loop device over the image (TASK-350.1).
        Loop(&'a Path, DiskCache),
    }

    /// cladefs: the device a case's ext4 images are on (TASK-91.8).
    #[derive(Clone, Copy)]
    enum Image {
        /// Writable virtio-pmem, with DAX.
        Pmem,
        /// A writable virtio-blk disk, its flushes as the cache has them.
        Blk(DiskCache),
        /// cladefs: the same on a loop device (TASK-350.1).
        Loop(DiskCache),
    }

    impl Image {
        /// The device of `image`.
        fn device(self, image: &Path) -> Device<'_> {
            match self {
                Image::Pmem => Device::Pmem(image),
                Image::Blk(cache) => Device::Blk(image, cache),
                Image::Loop(cache) => Device::Loop(image, cache),
            }
        }
    }

    /// A VM of `memory` MiB on `device`, its guest in role `role`: `base`, which makes the base's
    /// filesystem, and its database too with CLADEFS_PGBENCH_BASE_DATABASE; `load`, which makes the
    /// database and runs pgbench on it; or `run`, which runs pgbench on the base's.
    fn machine(role: &str, device: Device, memory: u32) -> anyhow::Result<Vm> {
        let mut vm = Vm::new(vcpus()?, memory)?;
        vm.guest_kernel()?;
        match device {
            Device::Cell { cell, cladefsd, window } => {
                vm.cell_id_served("extents", cell, CAPACITY, window, cladefsd);
            }
            Device::DiskCell { cell, cladefsd, window, fstype } => {
                vm.memory_backend(cladefsd);
                vm.cell_id_served("extents", cell, CAPACITY, 0, cladefsd);
                vm.disk_window(window);
                vm.env(c"CLADEFS_PGBENCH_PMEM=/dev/vext0");
                if fstype != "ext4" {
                    vm.env(&CString::new(format!("CLADEFS_PGBENCH_FSTYPE={fstype}"))?);
                }
            }
            Device::Pmem(image) => {
                let device = vm.pmem("pgbench", image)?;
                vm.env(&CString::new(format!("CLADEFS_PGBENCH_PMEM={device}"))?);
            }
            Device::Blk(image, cache) => {
                let device = vm.disk_cached("pgbench", image, cache)?;
                vm.env(&CString::new(format!("CLADEFS_PGBENCH_BLK={device}"))?);
            }
            Device::Loop(image, cache) => {
                let device = vm.loop_disk("pgbench", image, cache, LoopIo::Buffered)?;
                vm.env(&CString::new(format!("CLADEFS_PGBENCH_BLK={device}"))?);
            }
        }
        vm.env(&CString::new(format!("CLADEFS_PGBENCH_ROLE={role}"))?);
        // Every run's commits not waiting for the journal: what's left is writes' own cost.
        if std::env::var_os("CLADEFS_PGBENCH_ASYNC").is_some() {
            vm.env(c"CLADEFS_PGBENCH_ASYNC=1");
        }
        // cladefs: the runs, as the host has them (TASK-164.5).
        for var in [
            "CLADEFS_PGBENCH_RUNS",
            "CLADEFS_PGBENCH_RUN_SECS",
            "CLADEFS_PGBENCH_SCALE",
            "CLADEFS_PGBENCH_CLIENTS",
            "CLADEFS_PGBENCH_JOBS",
        ] {
            if let Ok(value) = std::env::var(var) {
                vm.env(&CString::new(format!("{var}={value}"))?);
            }
        }
        Ok(vm)
    }

    /// Boots `vm`, named `name`, in Firecracker: its API socket and files named after it, each
    /// VM's its own, as one's socket outlives it. cladefs: its root image too: a density case's VMs
    /// run at once, and each VM's boot made the one image anew under those running on it, whose
    /// guests' ext4 then failed its checksums (r632, TASK-164.5).
    fn boot(
        test_setup: &TestSetup,
        root: &Path,
        name: &str,
        mut vm: Vm,
    ) -> anyhow::Result<Firecracker> {
        vm.root_image(&format!("{name}.rootfs.ext4"));
        vm.spawn_api(root, &test_setup.test_case, name, &Vm::api_socket(name))
    }

    /// Samples, every 2 s until `stop`, what the daemon at `socket` did and has left to upload of
    /// the cell at `cell_dir`: its stats file, `stats`, and the cell's upload lag, appended to
    /// `samples` with the seconds since it started: to see where a run's time goes (TASK-91.2).
    /// And the CPU time of each thread of the VM's process, `vmm`, so far: what the window's
    /// changes cost the VMM, its 'cladefsd client' thread's system time; and KVM's counts of the
    /// VM's exits, faults and flushes, what they cost the guest (TASK-91.16).
    fn sample(
        socket: PathBuf,
        cell: cladefs::CellId,
        stats: PathBuf,
        samples: PathBuf,
        vmm: u32,
        stop: Arc<AtomicBool>,
        expect_fast_wal: bool,
    ) -> std::thread::JoinHandle<anyhow::Result<()>> {
        std::thread::spawn(move || {
            use std::io::Write;
            let control = crate::common::control(&socket)?;
            let mut out = std::fs::File::create(samples)?;
            let started = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(2));
                let stat = control.call(async |client| {
                    client.stat_cell(StatCellRequest { tenant: cell.tenant, cell: cell.id }).await
                })?;
                if expect_fast_wal && stat.open {
                    anyhow::ensure!(
                        stat.fast_wal,
                        "live sample: expected fast_wal=true on {cell}, got false"
                    );
                    anyhow::ensure!(
                        stat.fsync() == FsyncLevel::FastWal,
                        "live sample: expected fsync=FastWal on {cell}, got {:?}",
                        stat.fsync()
                    );
                    anyhow::ensure!(
                        !stat.fast_wal_degraded,
                        "live sample: fast_wal_degraded=true while {cell} was open"
                    );
                }
                writeln!(
                    out,
                    "t={} pending_upload_bytes={} oldest_pending_ms={}",
                    started.elapsed().as_secs(),
                    stat.pending_upload_bytes,
                    stat.oldest_pending_ms
                )?;
                out.write_all(&std::fs::read(&stats).unwrap_or_default())?;
                // Gone once the VM ends, which its last sample before then sums up.
                if let Some(threads) = thread_times(vmm) {
                    writeln!(out, "vmm-threads: {threads}")?;
                }
                if let Some(kvm) = kvm_stats(vmm) {
                    writeln!(out, "kvm: {kvm}")?;
                }
            }
            Ok(())
        })
    }

    /// cladefs: with CLADEFS_HOST_GUEST_PROFILE=DELAY:SECONDS, profiles the guest from the host, as
    /// `perf kvm --guest` does, for SECONDS from DELAY seconds on, its symbols the guest kernel's
    /// vmlinux's (CLADEFS_GUEST_KERNEL), where its text is as linked (KASLR off, TASK-131.6); the
    /// report, the guest's time by symbol, in `report`, which `check` fails unless it names
    /// Fxfs's own. perf records every guest until stopped with SIGINT, by `timeout`: given a
    /// command to run, it would pass that command its own options too.
    fn profile_guest(report: PathBuf) -> Option<std::thread::JoinHandle<anyhow::Result<()>>> {
        let asked = std::env::var("CLADEFS_HOST_GUEST_PROFILE").ok()?;
        Some(std::thread::spawn(move || {
            let (delay, seconds) = asked.split_once(':').context("DELAY:SECONDS")?;
            let (delay, seconds): (u64, u64) = (delay.parse()?, seconds.parse()?);
            let vmlinux = std::env::var("CLADEFS_GUEST_KERNEL").context("CLADEFS_GUEST_KERNEL")?;
            let guest = format!("--guestvmlinux={vmlinux}");
            let data = report.with_extension("data");
            std::thread::sleep(Duration::from_secs(delay));
            let recorded = Command::new("timeout")
                .args(["--signal=INT", &seconds.to_string()])
                .args(["perf", "kvm", "--guest", &guest, "record", "-a", "-o"])
                .arg(&data)
                .output()?;
            anyhow::ensure!(
                data.exists(),
                "perf kvm record: {}: {}",
                recorded.status,
                String::from_utf8_lossy(&recorded.stderr)
            );
            let reported = Command::new("perf")
                .args(["kvm", "--guest", &guest, "report", "--stdio", "--sort", "sym", "-i"])
                .arg(&data)
                .args(["--percent-limit", "0.01"])
                .output()?;
            std::fs::remove_file(&data)?;
            anyhow::ensure!(
                reported.status.success(),
                "perf kvm report: {}: {}",
                reported.status,
                String::from_utf8_lossy(&reported.stderr)
            );
            let symbols = Command::new("nm").args(["-n", "--defined-only", &vmlinux]).output()?;
            anyhow::ensure!(symbols.status.success(), "nm {vmlinux}: {}", symbols.status);
            let text = symbolize(
                &String::from_utf8_lossy(&reported.stdout),
                &String::from_utf8_lossy(&symbols.stdout),
            );
            std::fs::write(&report, text)?;
            Ok(())
        }))
    }

    /// `report`'s guest samples (perf kvm report's `[g] 0xADDRESS` lines, which perf leaves
    /// unresolved, as it found no relocation of the guest's kernel to apply its vmlinux with),
    /// each given the symbol of `nm`'s, the guest kernel's vmlinux's symbols in address order, it
    /// falls in, as the kernel's text is where vmlinux links it; summed by symbol, most first, a
    /// line each, its percentage and name.
    fn symbolize(report: &str, nm: &str) -> String {
        let symbols: Vec<(u64, &str)> = (nm.lines())
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let address = u64::from_str_radix(fields.next()?, 16).ok()?;
                Some((address, fields.nth(1)?))
            })
            .collect();
        let mut by_symbol = std::collections::HashMap::<&str, f64>::new();
        for line in report.lines() {
            let mut fields = line.split_whitespace();
            let (Some(percent), Some("[g]"), Some(address)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let (Some(percent), Some(address)) = (
                percent.strip_suffix('%').and_then(|percent| percent.parse::<f64>().ok()),
                address.strip_prefix("0x").and_then(|hex| u64::from_str_radix(hex, 16).ok()),
            ) else {
                continue;
            };
            let at = symbols.partition_point(|&(start, _)| start <= address);
            let name = at.checked_sub(1).map_or("?", |at| symbols[at].1);
            *by_symbol.entry(name).or_default() += percent;
        }
        let mut sorted: Vec<_> = by_symbol.into_iter().collect();
        sorted.sort_by(|a, b| b.1.total_cmp(&a.1));
        sorted.iter().map(|(name, percent)| format!("{percent:6.2}% {name}\n")).collect()
    }

    /// KVM's counts so far for the VM of process `pid`, as its debugfs directory has them, each
    /// `name=N` separated by spaces, the names in order: its exits by reason, its page faults,
    /// its TLB flushes (TASK-91.16); or none without debugfs, or once the VM is gone.
    fn kvm_stats(pid: u32) -> Option<String> {
        let prefix = format!("{pid}-");
        let dir = std::fs::read_dir("/sys/kernel/debug/kvm")
            .ok()?
            .flatten()
            .find(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))?;
        let mut stats = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(dir.path()).ok()?.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path()) else { continue };
            let Ok(count) = text.trim().parse::<u64>() else { continue };
            stats.insert(entry.file_name().to_string_lossy().into_owned(), count);
        }
        let stats: Vec<String> =
            stats.iter().map(|(name, count)| format!("{name}={count}")).collect();
        Some(stats.join(" "))
    }

    /// The user and system CPU seconds of process `pid`'s threads so far, summed by name, as
    /// `name user=U sys=S` separated by `; `, the names in order; or none once it is gone.
    fn thread_times(pid: u32) -> Option<String> {
        // SAFETY: sysconf has no preconditions.
        let ticks = unsafe { nix::libc::sysconf(nix::libc::_SC_CLK_TCK) } as f64;
        let mut times = std::collections::BTreeMap::<String, (u64, u64)>::new();
        for task in std::fs::read_dir(format!("/proc/{pid}/task")).ok()?.flatten() {
            let Ok(stat) = std::fs::read_to_string(task.path().join("stat")) else { continue };
            // `pid (comm) state ...`: the name may hold spaces and parentheses, the rest not.
            let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else { continue };
            let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
            // utime and stime, the stat's 14th and 15th fields; the state is its 3rd.
            let (Some(user), Some(sys)) = (fields.get(11), fields.get(12)) else { continue };
            let (Ok(user), Ok(sys)) = (user.parse::<u64>(), sys.parse::<u64>()) else { continue };
            let summed = times.entry(stat[open + 1..close].to_owned()).or_default();
            *summed = (summed.0 + user, summed.1 + sys);
        }
        let times: Vec<String> = times
            .iter()
            .map(|(name, (user, sys))| {
                format!("{name} user={:.2} sys={:.2}", *user as f64 / ticks, *sys as f64 / ticks)
            })
            .collect();
        Some(times.join("; "))
    }

    /// Waits for `firecracker`'s VM to end, and passes on what its guest said.
    fn wait(firecracker: Firecracker) -> anyhow::Result<()> {
        let (status, console) = firecracker.wait()?;
        crate::vm::split_console(std::fs::File::open(&console)?)?;
        anyhow::ensure!(status.success(), "a VM exited {status}");
        Ok(())
    }

    /// What VM `vm` of those run one after another names its `what`: the first `what` itself, the
    /// next `what-1`, and so on.
    fn nth(what: &str, vm: usize) -> String {
        match vm {
            0 => what.to_owned(),
            vm => format!("{what}-{vm}"),
        }
    }

    /// The base's cell, and the daemon serving it and its forks.
    struct Served<'a> {
        test_setup: &'a TestSetup,
        root: &'a Path,
        /// The daemon's VM socket.
        socket: PathBuf,
        /// Its stats file (CLADEFSD_STATS).
        stats: PathBuf,
        base: cladefs::CellId,
        /// The DAX window of the VMs on forks of the base, if not 0.
        window: u64,
        /// When true (Fast WAL single-VM run), boot the load VM directly on `base` instead of
        /// forking, because `ForkCell` does not inherit `fast_wal`.
        reuse_base: bool,
    }

    /// A VM running on a fork of the base, and what samples it.
    struct Running {
        firecracker: Firecracker,
        stop: Arc<AtomicBool>,
        sampler: std::thread::JoinHandle<anyhow::Result<()>>,
        profiler: Option<std::thread::JoinHandle<anyhow::Result<()>>>,
    }

    impl Running {
        /// Waits for the VM to end, passing on what its guest said, then for what sampled it.
        fn finish(self) -> anyhow::Result<()> {
            let ended = wait(self.firecracker);
            self.stop.store(true, Ordering::Relaxed);
            self.sampler.join().expect("the sampler panicked")?;
            if let Some(profiler) = self.profiler {
                profiler.join().expect("the profiler panicked")?;
            }
            ended
        }
    }

    impl TestPgbench {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            if fast_wal_ms()?.is_some() {
                anyhow::ensure!(
                    matches!(self.storage, Storage::Ext4DaxDisk | Storage::XfsDaxDisk),
                    "CLADEFS_PGBENCH_FAST_WAL_MS is only supported on Ext4DaxDisk/XfsDaxDisk cases"
                );
            }
            let root = setup_rootfs(test_setup)?;
            match self.storage {
                Storage::Ext4DaxDisk | Storage::XfsDaxDisk => self.run_cells(test_setup, &root),
                Storage::Ext4DaxPmem => Self::run_images(test_setup, &root, Image::Pmem),
                Storage::Ext4BlkUnsafe => {
                    Self::run_images(test_setup, &root, Image::Blk(DiskCache::Unsafe))
                }
                Storage::Ext4BlkWriteback => {
                    Self::run_images(test_setup, &root, Image::Blk(DiskCache::Writeback))
                }
                Storage::Ext4LoopWriteback => {
                    Self::run_images(test_setup, &root, Image::Loop(DiskCache::Writeback))
                }
                Storage::Ext4LoopUnsafe => {
                    Self::run_images(test_setup, &root, Image::Loop(DiskCache::Unsafe))
                }
            }
        }

        /// The base's VM makes ext4 on an image of its own, then each VM loads and runs pgbench on
        /// a copy of it, made as it boots, as bench-fork-ext4-dax-pmem's forks are: each image on
        /// the device `on` makes of it.
        fn run_images(test_setup: &TestSetup, root: &Path, on: Image) -> anyhow::Result<()> {
            // Under `extents`, which what keeps a run's results leaves out (test-linux-host.sh).
            let images = test_setup.tmp_dir.join("extents");
            std::fs::create_dir_all(&images)?;
            let base = images.join("base.img");
            std::fs::File::create(&base)?.set_len(PMEM_SIZE)?;
            wait(boot(test_setup, root, "base", machine("base", on.device(&base), 512)?)?)?;
            for vm in 0..vms() {
                let image = images.join(format!("{}.img", nth("load", vm)));
                crate::common::copy_sparse(&base, &image)?;
                let machine = machine("load", on.device(&image), load_memory()?)?;
                let loaded = wait(boot(test_setup, root, &nth("load", vm), machine)?);
                std::fs::remove_file(&image)?;
                loaded.with_context(|| format!("VM {} of {}", vm + 1, vms()))?;
            }
            Ok(())
        }

        /// The base's VM makes the guest's Fxfs on a cell, and the database too if the VMs run on
        /// its; then each VM runs pgbench on a fork of it, making its database first if not, a
        /// daemon of the case's own serving them all.
        fn run_cells(&self, test_setup: &TestSetup, root: &Path) -> anyhow::Result<()> {
            let dir = &test_setup.tmp_dir;
            // A daemon of its own, whose bucket answers 25 ms late, as the sandbox team's RustFS
            // did, or as CLADEFS_BUCKET_LATENCY_MS says; its socket's path short, as Unix sockets'
            // must be.
            let sockets = tempfile::Builder::new().prefix("cladefs-pgbench").tempdir()?;
            let socket = sockets.path().join("cladefsd.sock");
            let given = std::env::var_os("CLADEFS_BUCKET_LATENCY_MS");
            let bucket = std::env::var_os("CLADEFSD_BUCKET");
            let latency = added_latency(given.as_deref(), bucket.as_deref());
            let stats = dir.join("cladefsd-stats.txt");
            // cladefs: its metrics, which say what its memory holds (`crate::measure`).
            let metrics = crate::measure::metrics_address()?;
            let metrics_at = metrics.to_string();
            let fast_wal_wal_ms = fast_wal_ms()?;
            let fast_wal_wal_mbps = fast_wal_mbps()?;
            let fast_wal_storage = fast_wal_storage_version()?;
            let fast_wal_server = if let Some(wal_ms) = fast_wal_wal_ms {
                anyhow::ensure!(
                    matches!(self.storage, Storage::Ext4DaxDisk | Storage::XfsDaxDisk)
                        && self.database == Database::Made
                        && vms() == 1
                        && !cold(),
                    "CLADEFS_PGBENCH_FAST_WAL_MS only supports single-VM non-cold Database::Made \
                     Ext4DaxDisk/XfsDaxDisk cases"
                );
                if let Some(storage) = fast_wal_storage {
                    let cold_dir = dir.join("cladefsd.bucket");
                    std::fs::create_dir_all(&cold_dir)?;
                    std::fs::write(
                        cold_dir.join("formats"),
                        format!("cladefs format 1\nstorage {storage}\nfxfs 66\n"),
                    )?;
                }
                Some(FastWalServer::start(wal_ms, fast_wal_wal_mbps)?)
            } else {
                None
            };
            let fast_wal_endpoint =
                fast_wal_server.as_ref().map(|s| format!("http://{}", s.server.address()));
            let fast_wal_cold_bucket = fast_wal_server
                .as_ref()
                .map(|_| format!("file://{}/", dir.join("cladefsd.bucket").display()));
            let mut env: Vec<(&str, &OsStr)> = vec![
                ("CLADEFSD_STATS", stats.as_os_str()),
                ("CLADEFSD_METRICS", OsStr::new(&metrics_at)),
            ];
            if let (Some(endpoint), Some(cold_bucket)) =
                (fast_wal_endpoint.as_deref(), fast_wal_cold_bucket.as_deref())
            {
                env.extend([
                    ("CLADEFSD_BUCKET", OsStr::new(cold_bucket)),
                    ("CLADEFSD_FAST_WAL_BUCKET", OsStr::new("s3://cladefs/wal/")),
                    ("AWS_ENDPOINT", OsStr::new(endpoint)),
                    ("AWS_ALLOW_HTTP", OsStr::new("true")),
                    ("AWS_SKIP_SIGNATURE", OsStr::new("true")),
                    ("AWS_REGION", OsStr::new("us-east-1")),
                    // Latency is applied inside FastWalServer on `wal/` so `Faulty` does not
                    // double-delay Fast WAL appends.
                    ("CLADEFS_BUCKET_LATENCY_MS", OsStr::new("0")),
                ]);
            } else {
                env.push(("CLADEFS_BUCKET_LATENCY_MS", latency));
            }
            // Its memory a page cache of the host's free memory, as production's (TASK-358): with a
            // fixed 1 GiB, the guest's working set, a 2 GiB window's, didn't fit, and faults paged
            // in and unpacked again what was evicted, slower as the database grew. Fixed at
            // CLADEFS_PGBENCH_DAEMON_MEMORY bytes if set, as a VM manager may fix it: DAX VMs a
            // daemon of 8 GiB serves (TASK-501).
            let daemon_memory = daemon_memory()?;
            let mut daemon = ManagedDaemon::new(
                test_setup,
                crate::common::spawn_daemon(test_setup, &socket, "cladefsd", &env, daemon_memory)?,
                fast_wal_server.is_some(),
            );
            let disk_window = match self.storage {
                Storage::Ext4DaxDisk | Storage::XfsDaxDisk => {
                    if std::env::var_os("CLADEFS_PGBENCH_WINDOW_MIB").is_some() {
                        let w = window()?;
                        anyhow::ensure!(
                            w >= 512 << 20 && w.is_multiple_of(2 << 20),
                            "CLADEFS_PGBENCH_WINDOW_MIB ({w} bytes) must be a 2 MiB multiple >= 512 MiB"
                        );
                        w
                    } else {
                        PMEM_SIZE
                    }
                }
                _ => 0,
            };
            let base = if fast_wal_server.is_some() {
                let response = crate::common::control(&socket)?.call(async |client| {
                    client
                        .create_cell(CreateCellRequest {
                            capacity: disk_window,
                            kind: CellKind::Disk.into(),
                            fast_wal: Some(true),
                            fsync: FsyncLevel::FastWal.into(),
                            ..Default::default()
                        })
                        .await
                })?;
                cladefs::CellId { tenant: response.tenant, id: response.cell }
            } else {
                match self.storage {
                    Storage::Ext4DaxDisk | Storage::XfsDaxDisk => {
                        crate::common::create_disk_cell(&socket, disk_window)?
                    }
                    _ => crate::common::create_cell(&socket, CAPACITY)?,
                }
            };
            let forked = self.database != Database::Made;
            // cladefs: the base's VM, making the database, as much memory as a VM loading it needs.
            let memory = if forked { load_memory()? } else { 512 };
            let device = match self.storage {
                Storage::Ext4DaxDisk => Device::DiskCell {
                    cell: base,
                    cladefsd: &socket,
                    window: disk_window,
                    fstype: "ext4",
                },
                Storage::XfsDaxDisk => Device::DiskCell {
                    cell: base,
                    cladefsd: &socket,
                    window: disk_window,
                    fstype: "xfs",
                },
                _ => Device::Cell { cell: base, cladefsd: &socket, window: 0 },
            };
            let mut machine = machine("base", device, memory)?;
            if forked {
                machine.env(c"CLADEFS_PGBENCH_BASE_DATABASE=1");
            }
            wait(boot(test_setup, root, "base", machine)?)?;
            let appends_after_base = if let Some(ref s) = fast_wal_server {
                check_fast_wal_closed(&socket, base, "after base")?;
                let reqs = s.server.requests();
                let bytes = s.server.request_bytes();
                let appends = reqs.get("append").copied().unwrap_or(0);
                eprintln!(
                    "fast-wal server after base: wal_ms={} wal_mbps={:?} storage={:?} connections={} requests={reqs:?} bytes={bytes:?}",
                    fast_wal_wal_ms.unwrap_or(0),
                    fast_wal_wal_mbps,
                    fast_wal_storage,
                    s.server.connections(),
                );
                appends
            } else {
                0
            };
            if cold() {
                // cladefs: a host that holds none of the base's data, as one forking another host's
                // base: the base's daemon drains, its uploads done, and stops (SIGTERM, doc-11);
                // another serves the forks, with a part cache of its own, empty, and nothing in
                // memory. Its log and stats are the case's `cladefsd`'s, the base's daemon's log
                // kept beside them.
                daemon.stop_and_wait("the base's daemon drained")?;
                std::fs::rename(dir.join("cladefsd.log"), dir.join("cladefsd-base.log"))?;
                // Its sockets stay where it served, which another daemon listens at only once
                // they're gone.
                for gone in [socket.clone(), socket.with_extension("control")] {
                    match std::fs::remove_file(&gone) {
                        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                            Err(err).with_context(|| format!("removing {}", gone.display()))?
                        }
                        _ => {}
                    }
                }
                // Clear `<disk_root>/part-cache` so the restarted cold daemon starts with an empty
                // part cache while keeping `<disk_root>/cells` (containing the base cell).
                let cold_cache = crate::common::disk_root_for(dir, "cladefsd").join("part-cache");
                if cold_cache.exists() {
                    std::fs::remove_dir_all(&cold_cache)?;
                }
                daemon = ManagedDaemon::new(
                    test_setup,
                    crate::common::spawn_daemon(
                        test_setup,
                        &socket,
                        "cladefsd",
                        &env,
                        daemon_memory,
                    )?,
                    false,
                );
            }
            let served = Served {
                test_setup,
                root,
                socket,
                stats,
                base,
                window: disk_window,
                reuse_base: fast_wal_server.is_some(),
            };
            if self.database == Database::Density {
                let host = crate::measure::HostMemory::new(daemon.id(), metrics);
                return self.run_held(&served, &host);
            }
            let role = if forked { "run" } else { "load" };
            for vm in 0..vms() {
                let running = self.start(&served, role, vm, load_memory()?, None)?;
                running.finish().with_context(|| format!("VM {} of {}", vm + 1, vms()))?;
            }
            if let Some(ref s) = fast_wal_server {
                check_fast_wal_closed(&served.socket, base, "after load")?;
                // Drain and stop `cladefsd` cleanly before dropping the in-process S3 server so
                // final uploads and stats flush while the server is still listening.
                daemon.stop_and_wait("fast-wal daemon drained")?;
                let reqs = s.server.requests();
                let bytes = s.server.request_bytes();
                let final_appends = reqs.get("append").copied().unwrap_or(0);
                let append_bytes = bytes.get("append").copied().unwrap_or(0);
                let avg_append_bytes = append_bytes.checked_div(final_appends).unwrap_or(0);
                eprintln!(
                    "fast-wal server final: wal_ms={} wal_mbps={:?} storage={:?} connections={} requests={reqs:?} bytes={bytes:?} avg_append_bytes={avg_append_bytes}",
                    fast_wal_wal_ms.unwrap_or(0),
                    fast_wal_wal_mbps,
                    fast_wal_storage,
                    s.server.connections(),
                );
                anyhow::ensure!(
                    final_appends > appends_after_base,
                    "expected Fast WAL appends during load workload (after_base={appends_after_base}, final={final_appends})"
                );
            }
            crate::common::say_daemon_stats(test_setup, "cladefsd");
            crate::common::check_durable_median(test_setup, "cladefsd")
        }

        /// cladefs: the VMs of a density case (TASK-164.5), each on a fork of the base, booted one
        /// after another, and kept running once its runs are done, its guest waiting for the
        /// host's word, until the last's are: the host's memory said before the first VM boots
        /// and as each is done, by `host`, what each VM more costs it; then let go, in order.
        fn run_held(
            &self,
            served: &Served,
            host: &crate::measure::HostMemory,
        ) -> anyhow::Result<()> {
            host.say(0, "base", None, "")?;
            let mut held = Vec::new();
            for vm in 0..vms() {
                let requests = crate::measure::Requests::new(&nth("run", vm))?;
                let memory = density_memory()?;
                let mut running = self.start(served, "run", vm, memory, Some(&requests))?;
                let request = (requests.next(&mut running.firecracker))
                    .with_context(|| format!("VM {} of {}", vm + 1, vms()))?;
                host.say(vm + 1, &request.phase, Some(running.firecracker.pid()), &request.guest)?;
                held.push((running, request, requests));
            }
            for (vm, (running, request, _requests)) in held.into_iter().enumerate() {
                request.answer()?;
                running.finish().with_context(|| format!("VM {} of {}", vm + 1, vms()))?;
            }
            Ok(())
        }

        /// Boots VM `vm`, of `memory` MiB, its guest in role `role`, on a fork of the base of its
        /// own, sampling it; its guest asks the host to measure it at `requests`, if given.
        fn start(
            &self,
            served: &Served,
            role: &str,
            vm: usize,
            memory: u32,
            requests: Option<&crate::measure::Requests>,
        ) -> anyhow::Result<Running> {
            let dir = &served.test_setup.tmp_dir;
            let fork = if served.reuse_base {
                served.base
            } else {
                crate::common::control(&served.socket)?
                    .call(async |client| {
                        client
                            .fork_cell(ForkCellRequest {
                                tenant: served.base.tenant,
                                cell: served.base.id,
                                ..Default::default()
                            })
                            .await
                    })
                    .map(|response| cladefs::CellId {
                        tenant: response.tenant,
                        id: response.cell,
                    })?
            };
            let device = match self.storage {
                Storage::Ext4DaxDisk => Device::DiskCell {
                    cell: fork,
                    cladefsd: &served.socket,
                    window: served.window,
                    fstype: "ext4",
                },
                Storage::XfsDaxDisk => Device::DiskCell {
                    cell: fork,
                    cladefsd: &served.socket,
                    window: served.window,
                    fstype: "xfs",
                },
                _ => Device::Cell { cell: fork, cladefsd: &served.socket, window: served.window },
            };
            let mut machine = machine(role, device, memory)?;
            if let Some(requests) = requests {
                machine.vsock(requests.uds());
                machine.env(c"CLADEFS_PGBENCH_MEASURE=1");
            }
            let firecracker = boot(served.test_setup, served.root, &nth(role, vm), machine)?;
            let stop = Arc::new(AtomicBool::new(false));
            let sampler = sample(
                served.socket.clone(),
                fork,
                served.stats.clone(),
                dir.join(format!("{}.txt", nth("samples", vm))),
                firecracker.pid(),
                stop.clone(),
                served.reuse_base,
            );
            let profiler = profile_guest(dir.join(format!("{}.txt", nth("perf-kvm", vm))));
            Ok(Running { firecracker, stop, sampler, profiler })
        }
    }

    impl Test for TestPgbench {
        fn linux_only(&self) -> Option<&'static str> {
            matches!(self.storage, Storage::Ext4LoopWriteback | Storage::Ext4LoopUnsafe)
                .then_some(crate::LINUX_ONLY_LOOP)
        }

        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            // cladefs: a base's VM making the database, as each VM does otherwise.
            let base = if self.database == Database::Made { 0 } else { 600 };
            base + (runs() as u64 * run_secs() + 900) * vms() as u64
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            if let Err(err) = self.run(&test_setup) {
                eprintln!("{err:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8(stdout).unwrap();
            let loaded = format!("OK load {}\n", scale() * 100_000);
            let ran = format!("OK runs {}\nOK checked\n", runs());
            let expected = match self.database {
                Database::Made => format!("OK base\n{}", format!("{loaded}{ran}").repeat(vms())),
                Database::Forked | Database::Density => {
                    format!("{loaded}OK base\n{}", ran.repeat(vms()))
                }
            };
            if output != expected {
                return TestOutcome::Fail(format!("expected {expected:?}, got {output:?}"));
            }
            // The guest's profile from the host, if asked for, symbolized (TASK-131.6).
            if std::env::var_os("CLADEFS_HOST_GUEST_PROFILE").is_some() {
                let report = test_setup.tmp_dir.join("perf-kvm.txt");
                let text = std::fs::read_to_string(&report).unwrap_or_default();
                if text.trim().is_empty() {
                    return TestOutcome::Fail(format!("{}: empty guest profile", report.display()));
                }
            }
            // Record pgbench TPS into `bench-<case>.json` when `CLADEFS_BENCH_RESULTS` is set so
            // `scripts/bench.sh`, `scripts/bench-report.py`, and `scripts/qualify.sh` can report
            // and compare XFS/ext4 pgbench runs (review 292 #1694, review 301 #1764/#1765,
            // review 305 #1775).
            if std::env::var_os("CLADEFS_BENCH_RESULTS").is_some() {
                let mut measured = crate::common::Measured::new(&test_setup.test_case);
                match collect_pgbench_tps(&test_setup.tmp_dir, self.database, vms(), runs()) {
                    Ok(tps_values) => {
                        measured.set_iterations(tps_values.len());
                        measured.higher_values("pgbench.tps", "tps", tps_values);
                        if let Err(err) = measured.save() {
                            return TestOutcome::Fail(format!("saving bench results: {err:#}"));
                        }
                    }
                    Err(reason) => {
                        measured.set_iterations(0);
                        measured.failed("pgbench", reason.clone());
                        if let Err(err) = measured.save() {
                            return TestOutcome::Fail(format!(
                                "{reason}; also failed saving bench results: {err:#}"
                            ));
                        }
                        return TestOutcome::Fail(reason);
                    }
                }
            }
            TestOutcome::Pass
        }
    }

    /// Parses a single `tps = <value> (without initial connection time)` line emitted by pgbench.
    fn parse_pgbench_tps_line(line: &str) -> Option<f64> {
        let rest = line.trim().strip_prefix("tps = ")?;
        let rest = rest.strip_suffix(" (without initial connection time)")?;
        let value = rest.trim().parse::<f64>().ok()?;
        value.is_finite().then_some(value)
    }

    /// Collects pgbench TPS measurements across every VM's Firecracker console log
    /// (`<role>.console.txt`, `<role>-1.console.txt`, ...). Decodes `guest_init` stderr framing
    /// before parsing so TPS lines starting or crossing a stderr frame boundary are never dropped,
    /// and fails if any VM console log is missing or contains fewer/more TPS lines than
    /// `expected_runs` (review 305 #1775, review 307 #1794).
    fn collect_pgbench_tps(
        dir: &Path,
        database: Database,
        expected_vms: usize,
        expected_runs: usize,
    ) -> Result<Vec<f64>, String> {
        let role = match database {
            Database::Made => "load",
            Database::Forked | Database::Density => "run",
        };
        let mut tps_values = Vec::with_capacity(expected_vms.saturating_mul(expected_runs));
        for vm in 0..expected_vms {
            let name = nth(role, vm);
            let console = Firecracker::console_path(dir, &name);
            let bytes = std::fs::read(&console).map_err(|err| {
                format!("reading pgbench console log {}: {err}", console.display())
            })?;
            let decoded = crate::vm::guest_stderr(&bytes);
            let vm_tps: Vec<f64> = decoded.lines().filter_map(parse_pgbench_tps_line).collect();
            if vm_tps.len() != expected_runs {
                return Err(format!(
                    "{}: expected {expected_runs} pgbench TPS lines, found {}",
                    console.display(),
                    vm_tps.len()
                ));
            }
            tps_values.extend(vm_tps);
        }
        if tps_values.is_empty() {
            return Err(format!("no pgbench TPS lines found in {}", dir.display()));
        }
        Ok(tps_values)
    }

    /// cladefs: the milliseconds the case's daemon adds to each of its bucket's requests:
    /// CLADEFS_BUCKET_LATENCY_MS's, `given`, if set; otherwise 25, the sandbox team's RustFS's, to
    /// a bucket here, `bucket` naming one in files or none (the daemon's is then in its memory,
    /// `crate::common::spawn_daemon`), and none to a real one, which is as far as it is. Added to
    /// GCS's, the forked case's restart after its crash, its reads of what the fork inherited
    /// ranged GETs one after another, took more than pg_ctl's 900 s (GCE r740, TASK-209).
    fn added_latency<'a>(given: Option<&'a OsStr>, bucket: Option<&'a OsStr>) -> &'a OsStr {
        let here = bucket.and_then(OsStr::to_str).is_none_or(|url| {
            url.is_empty() || url.starts_with("memory:") || url.starts_with("file:")
        });
        given.unwrap_or(OsStr::new(if here { "25" } else { "" }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The 25 ms stand for a bucket as far as the sandbox team's: added to one in memory or
        /// in files, not to a real one, which is as far as it is.
        #[test]
        fn latency_is_added_to_local_buckets_alone() {
            let at = |given: Option<&str>, bucket: Option<&str>| {
                added_latency(given.map(OsStr::new), bucket.map(OsStr::new)).to_owned()
            };
            assert_eq!(at(None, None), "25");
            assert_eq!(at(None, Some("")), "25");
            assert_eq!(at(None, Some("memory:///e2e")), "25");
            assert_eq!(at(None, Some("file:///dev/shm/bucket")), "25");
            assert_eq!(at(None, Some("gs://bucket/prefix/run")), "");
            assert_eq!(at(None, Some("s3://bucket/prefix")), "");
            assert_eq!(at(Some("50"), Some("gs://bucket/prefix")), "50");
            assert_eq!(at(Some("0"), None), "0");
        }

        /// Hotbed review 305 #1775 & review 307 #1794: TPS collection reads `<role>.console.txt`
        /// (matching `Firecracker::console_path`), strips `guest_init` stderr framing across frame
        /// starts and mid-line frame boundaries, and fails if any VM's console log is missing or
        /// has the wrong number of runs.
        #[test]
        fn collect_pgbench_tps_reads_firecracker_console_paths() {
            use crate::{STDERR_END, STDERR_START, STDOUT_END, STDOUT_START};

            let dir = tempfile::tempdir().unwrap();
            let load_console = Firecracker::console_path(dir.path(), "load");
            assert_eq!(load_console, dir.path().join("load.console.txt"));
            let mut framed = Vec::new();
            // Frame 1: TPS line immediately following STDERR_START.
            framed.push(STDERR_START);
            framed.extend_from_slice(
                b"pgbench: starting\r\ntps = 1123.45 (without initial connection time)\r\n",
            );
            framed.push(STDERR_END);
            // Interleaved guest stdout frame must not corrupt stderr TPS parsing.
            framed.push(STDOUT_START);
            framed.extend_from_slice(b"OK load 5000000\n");
            framed.push(STDOUT_END);
            // Frame 2+3: TPS line split mid-line across STDERR_END / STDERR_START.
            framed.push(STDERR_START);
            framed.extend_from_slice(b"tps = 1198.");
            framed.push(STDERR_END);
            framed.push(STDERR_START);
            framed.extend_from_slice(b"75 (without initial connection time)\n");
            framed.push(STDERR_END);
            std::fs::write(&load_console, framed).unwrap();
            assert_eq!(
                collect_pgbench_tps(dir.path(), Database::Made, 1, 2).unwrap(),
                vec![1123.45, 1198.75]
            );

            // Multi-VM forked / density runs read `run.console.txt`, `run-1.console.txt`, ...
            std::fs::write(
                Firecracker::console_path(dir.path(), "run"),
                [
                    &[STDERR_START][..],
                    b"tps = 900.5 (without initial connection time)\n",
                    &[STDERR_END],
                ]
                .concat(),
            )
            .unwrap();
            std::fs::write(
                Firecracker::console_path(dir.path(), "run-1"),
                "tps = 850.25 (without initial connection time)\n",
            )
            .unwrap();
            assert_eq!(
                collect_pgbench_tps(dir.path(), Database::Density, 2, 1).unwrap(),
                vec![900.5, 850.25]
            );

            // Missing second VM console log must fail.
            let missing_vm = collect_pgbench_tps(dir.path(), Database::Density, 3, 1).unwrap_err();
            assert!(missing_vm.contains("run-2.console.txt"), "{missing_vm}");

            // Fewer TPS lines than expected runs must fail.
            let short_runs = collect_pgbench_tps(dir.path(), Database::Made, 1, 3).unwrap_err();
            assert!(short_runs.contains("expected 3 pgbench TPS lines, found 2"), "{short_runs}");
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;

    use nix::libc;
    use std::ffi::CString;
    use std::fs;
    use std::process::{Command, Output, Stdio};

    const MNT: &str = "/mnt/fxfs";

    /// Mounts the database's filesystem at MNT: the guest's Fxfs on the cell tagged `extents`,
    /// made as it mounts; or, on the virtio-pmem device CLADEFS_PGBENCH_PMEM names, ext4 with DAX,
    /// which must map its files' data in place (TASK-131.5); or on the virtio-blk disk
    /// CLADEFS_PGBENCH_BLK names, ext4 (TASK-91.8). The base (`role`) makes the ext4.
    fn mount(role: &str) {
        fs::create_dir_all(MNT).unwrap();
        let fs = std::env::var("CLADEFS_PGBENCH_FSTYPE").unwrap_or_else(|_| "ext4".to_owned());
        let block_fs = |device: String, data| {
            if device == "/dev/vext0" {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while !std::path::Path::new("/sys/block/vext0").exists() {
                    assert!(std::time::Instant::now() < deadline, "no /dev/vext0 30 s after boot");
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            if role == "base" {
                if fs == "xfs" {
                    let status = Command::new("mkfs.xfs")
                        .args(["-q", "-f", "-b", "size=4096", "-m", "reflink=0", &device])
                        .status();
                    assert!(status.expect("mkfs.xfs").success(), "mkfs.xfs {device}");
                } else {
                    let status = Command::new("mkfs.ext4")
                        .args(["-q", "-F", "-b", "4096", &device])
                        .status();
                    assert!(status.expect("mkfs.ext4").success(), "mkfs.ext4 {device}");
                }
            }
            (device, fs.clone(), data)
        };
        let (source, fstype, data) =
            match (std::env::var("CLADEFS_PGBENCH_PMEM"), std::env::var("CLADEFS_PGBENCH_BLK")) {
                (Ok(device), _) => block_fs(device, "dax=always"),
                (_, Ok(device)) => block_fs(device, ""),
                _ => panic!("CLADEFS_PGBENCH_PMEM or CLADEFS_PGBENCH_BLK must be set"),
            };
        let (source, target, fstype, options) = (
            CString::new(source).unwrap(),
            CString::new(MNT).unwrap(),
            CString::new(fstype).unwrap(),
            CString::new(data).unwrap(),
        );
        let ret = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                0,
                options.as_ptr().cast(),
            )
        };
        assert_eq!(ret, 0, "mount: {}", std::io::Error::last_os_error());
        // ext4 on a device without DAX mounts without it, saying so in the kernel's log alone.
        if !data.is_empty() {
            let mounts = fs::read_to_string("/proc/mounts").unwrap();
            let mounted = mounts.lines().find(|line| line.split(' ').nth(1) == Some(MNT));
            assert!(mounted.is_some_and(|line| line.contains(data)), "{MNT}: {mounted:?}");
        }
    }

    fn unmount() {
        let target = CString::new(MNT).unwrap();
        assert_eq!(unsafe { libc::umount(target.as_ptr()) }, 0, "umount");
    }

    /// Runs `command` as the user postgres, which PostgreSQL runs as, and returns its output,
    /// which must say it succeeded; what it says on stderr, and when it started and how long it
    /// took, go to the console, to follow a slow run.
    fn as_postgres(command: &str) -> Output {
        let start = std::time::Instant::now();
        // The guest's uptime, to set beside the host's samples of the daemon.
        let uptime = fs::read_to_string("/proc/uptime").unwrap_or_default();
        let uptime = uptime.split(' ').next().unwrap_or_default();
        eprintln!("pgbench: at {uptime} s: {command}");
        let output = Command::new("su")
            .args(["postgres", "-s", "/bin/sh", "-c", command])
            .stderr(Stdio::inherit())
            .output()
            .expect("su");
        eprintln!("pgbench: {:.1?}, {}", start.elapsed(), output.status);
        // What the filesystem waited on so far (TASK-91.7), on one line.
        let stats = fs::read_to_string("/proc/fs/cladefs/extents").unwrap_or_default();
        eprintln!("fxfs stats: {}", stats.lines().collect::<Vec<_>>().join(" "));
        if let Ok(flushes) = fs::read_to_string("/sys/block/vext0/flushes") {
            eprintln!("vext0 flushes: {}", flushes.trim());
        }
        // And the device's interrupts and the requests completed without one (TASK-91.15).
        eprintln!("device completions: {}", device_completions().join(" "));
        // And the guest's CPU time so far, in USER_HZ ticks: user nice system idle iowait irq
        // softirq steal (proc(5)), its system time what spinning for requests took (TASK-91.13).
        let stat = fs::read_to_string("/proc/stat").unwrap_or_default();
        eprintln!("guest cpu: {}", stat.lines().next().unwrap_or_default());
        assert!(
            output.status.success(),
            "{command}: {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout)
        );
        output
    }

    /// What `query` returns, through psql at `socket`, unaligned, its rows on lines.
    fn psql(socket: &str, query: &str) -> String {
        let output =
            as_postgres(&format!("psql -h {socket} -v ON_ERROR_STOP=1 -At -c \"{query}\" bench"));
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    /// cladefs: the database is whole (TASK-119.4), after a run that began with each table's
    /// balances summing to `before`: each of pgbench's transactions adds a delta to an account, its
    /// teller and its branch, and logs it in the history, which pgbench empties as a run begins:
    /// each table's balances sum to `before` and the history's deltas. And, with amcheck, every
    /// tuple of the tables is sound, and their indexes hold them all; a page whose checksum fails
    /// fails the query reading it. Returns the balances' sum.
    fn check_data(socket: &str, before: i64) -> i64 {
        let sums = psql(
            socket,
            "select (select coalesce(sum(abalance), 0) from pgbench_accounts), \
             (select coalesce(sum(tbalance), 0) from pgbench_tellers), \
             (select coalesce(sum(bbalance), 0) from pgbench_branches), \
             (select coalesce(sum(delta), 0) from pgbench_history)",
        );
        let sums: Vec<i64> = sums.split('|').map(|sum| sum.parse().unwrap()).collect();
        assert_eq!(sums.len(), 4, "{sums:?}");
        let after = before + sums[3];
        assert_eq!(
            sums[..3],
            [after; 3],
            "accounts, tellers and branches' sums, from {before}, and the history's {}",
            sums[3]
        );
        psql(socket, "create extension if not exists amcheck");
        let tables = "array['pgbench_accounts', 'pgbench_branches', 'pgbench_tellers', \
                      'pgbench_history']::regclass[]";
        let corrupt = psql(
            socket,
            &format!("select count(*) from unnest({tables}) as t(rel), verify_heapam(rel)"),
        );
        assert_eq!(corrupt, "0", "tuples verify_heapam finds corrupt");
        let indexes = psql(
            socket,
            &format!(
                "select count(*) from (select bt_index_check(indexrelid, true) from pg_index \
                 where indrelid = any({tables})) as checked"
            ),
        );
        assert_eq!(indexes, "3", "the pgbench tables' indexes checked");
        after
    }

    /// The extent device's `completions` attribute's lines.
    fn device_completions() -> Vec<String> {
        let driver = "/sys/bus/virtio/drivers/virtio_extent";
        let device = fs::read_dir(driver)
            .into_iter()
            .flatten()
            .flatten()
            .find(|entry| entry.file_name().to_string_lossy().starts_with("virtio"));
        let text = device
            .and_then(|device| fs::read_to_string(device.path().join("completions")).ok())
            .unwrap_or_default();
        text.lines().map(str::to_owned).collect()
    }

    /// Has the kernel count its locks' contention from now on, from nothing (`on`), or stop, and
    /// prints the most contended (/proc/lock_stat, CONFIG_LOCK_STAT).
    fn count_locks(on: bool) {
        if on {
            fs::write("/proc/lock_stat", "0").expect("a kernel counting locks (LOCK_STAT)");
            fs::write("/proc/sys/kernel/lock_stat", "1").unwrap();
            return;
        }
        fs::write("/proc/sys/kernel/lock_stat", "0").unwrap();
        let stat = fs::read_to_string("/proc/lock_stat").unwrap();
        eprintln!("locks: the most contended");
        for line in stat.lines().take(120) {
            eprintln!("{line}");
        }
    }

    /// The guest's CPUs sampled, with their call chains, for most of a run.
    fn profile() -> std::process::Child {
        Command::new("perf")
            .args(["record", "-e", "cpu-clock", "-a", "-g", "-o", "/tmp/perf.data", "--"])
            .args(["sleep", &run_secs().saturating_sub(5).max(1).to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("perf record")
    }

    /// What `profiler` sampled, on the console: the guest's time by command and by symbol, and the
    /// call chains into the paravirtual spinlock's slow path, the round 6 report's 20-42%
    /// (TASK-91.14).
    fn report(profiler: std::process::Child) {
        let status = profiler.wait_with_output().expect("perf record").status;
        assert!(status.success(), "perf record: {status}");
        let perf = |args: &[&str]| {
            let output = Command::new("perf")
                .args(["report", "-i", "/tmp/perf.data", "--stdio", "--no-children"])
                .args(args)
                .output()
                .expect("perf report");
            eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        };
        eprintln!("profile: by command");
        perf(&["--sort", "comm", "-g", "none", "--percent-limit", "0.5"]);
        eprintln!("profile: by symbol");
        perf(&["--sort", "symbol", "-g", "none", "--percent-limit", "0.3"]);
        eprintln!("profile: the spinlock's callers");
        let lock = "__pv_queued_spin_lock_slowpath";
        perf(&["--sort", "symbol", "-S", lock, "-g", "caller,0.5,callee", "--percent-limit", "1"]);
    }

    /// The database's directory, and the server's socket's.
    const DATA: &str = "/mnt/fxfs/pgdata";
    const SOCKET: &str = "/run/postgresql";

    impl TestPgbench {
        /// Starts the server on the database at [`DATA`]: its output to a log of its own, as it
        /// would hold `as_postgres`'s pipe open, which waits for its end.
        fn start(&self) {
            let fsync = if self.fsync { "" } else { " -c fsync=off" };
            let options =
                format!("-c shared_buffers=256MB -k {SOCKET} -c listen_addresses=''{fsync}");
            as_postgres(&format!(
                "pg_ctl -D {DATA} -l {DATA}/server.log -o \"{options}\" -w -t 900 start"
            ));
        }

        /// Makes the database in [`DATA`], with its server, and loads it, every account once.
        fn load(&self) {
            // cladefs: every page checksummed, which reading it checks (TASK-119.4).
            as_postgres(&format!("initdb -D {DATA} -A trust --data-checksums"));
            self.start();
            as_postgres(&format!("createdb -h {SOCKET} bench"));
            as_postgres(&format!("pgbench -h {SOCKET} -i -q -s {} bench", scale()));
            // Every account once: the primary key's build found one twice (TASK-59).
            let query = "select count(*), count(distinct aid) from pgbench_accounts";
            let counted = as_postgres(&format!("psql -h {SOCKET} -At -c '{query}' bench"));
            let accounts = scale() * 100_000;
            assert_eq!(
                String::from_utf8_lossy(&counted.stdout).trim(),
                format!("{accounts}|{accounts}")
            );
            println!("OK load {accounts}");
        }

        /// Runs pgbench on the database, its server running, as the sandbox team's runs, each of
        /// which must end well, checking it after each; then has it recover from a crash, and
        /// checks it again. cladefs: with CLADEFS_PGBENCH_MEASURE, asks the host to measure it once
        /// its runs are done, and waits for the host's word (`crate::measure`, TASK-164.5).
        fn run(&self) {
            // pgbench says each run's tps, on the console, to compare, and PostgreSQL what it wrote
            // so far, its WAL and its relations' pages, to set beside what the device was written
            // (TASK-91.12).
            let written = "select (select wal_bytes from pg_stat_wal), \
                (select sum(writes * op_bytes) from pg_stat_io)";
            // The balances' sum before the last run, and after it.
            let (mut before, mut after) = (0, 0);
            for i in 0..runs() {
                let probe = if i == 0 { self.probe } else { Probe::None };
                let profiler = (probe == Probe::Profile).then(profile);
                if probe == Probe::Locks {
                    count_locks(true);
                }
                let asynchronous = std::env::var_os("CLADEFS_PGBENCH_ASYNC").is_some();
                let options = if probe == Probe::Locks || asynchronous {
                    "PGOPTIONS='-c synchronous_commit=off' "
                } else {
                    ""
                };
                let secs = run_secs();
                let clients = count("CLADEFS_PGBENCH_CLIENTS", 4).max(1);
                let jobs = count("CLADEFS_PGBENCH_JOBS", 2).max(1).min(clients);
                let run = as_postgres(&format!(
                    "{options}pgbench -h {SOCKET} -c {clients} -j {jobs} -T {secs} bench"
                ));
                if let Some(profiler) = profiler {
                    report(profiler);
                }
                if probe == Probe::Locks {
                    count_locks(false);
                }
                eprint!("{}", String::from_utf8_lossy(&run.stdout));
                let written = as_postgres(&format!("psql -h {SOCKET} -At -c '{written}' bench"));
                eprint!("postgres wal|pages written: {}", String::from_utf8_lossy(&written.stdout));
                before = after;
                after = check_data(SOCKET, before);
            }
            println!("OK runs {}", runs());
            // cladefs: what this VM costs the host, its server running still (TASK-164.5).
            if std::env::var_os("CLADEFS_PGBENCH_MEASURE").is_some() {
                crate::measure::measure("ran");
            }
            // cladefs: stopped as if it had crashed, with no checkpoint, it recovers from its WAL,
            // as the filesystem kept it, to a whole database (TASK-119.4).
            as_postgres(&format!("pg_ctl -D {DATA} -w -m immediate stop"));
            self.start();
            assert_eq!(check_data(SOCKET, before), after, "the balances recovered");
            as_postgres(&format!("pg_ctl -D {DATA} -w -m fast stop"));
            // Every page's checksum, the indexes' too, with the server stopped.
            as_postgres(&format!("pg_checksums --check -D {DATA}"));
            println!("OK checked");
        }
    }

    /// Makes the server's socket's directory, and gives it and the database's to PostgreSQL.
    fn prepare() {
        fs::create_dir_all(SOCKET).unwrap();
        let status = Command::new("chown").args(["postgres:postgres", DATA, SOCKET]).status();
        assert!(status.expect("chown").success(), "chown {DATA} {SOCKET}");
    }

    impl Test for TestPgbench {
        fn in_guest(self: Box<Self>) {
            // Every message on the console: a task hung says where, its stack logged at KERN_INFO.
            fs::write("/proc/sys/kernel/printk", "7").unwrap();
            let role = std::env::var("CLADEFS_PGBENCH_ROLE").unwrap();
            mount(&role);
            match role.as_str() {
                // The base's filesystem, made as it mounts, with a directory for the database;
                // cladefs: or with the database, made, loaded and stopped cleanly, which each VM
                // runs pgbench on a fork of (TASK-164.5).
                "base" => {
                    fs::create_dir_all(DATA).unwrap();
                    if std::env::var_os("CLADEFS_PGBENCH_BASE_DATABASE").is_some() {
                        prepare();
                        self.load();
                        as_postgres(&format!("pg_ctl -D {DATA} -w -m fast stop"));
                    }
                    unmount();
                    println!("OK base");
                }
                // Makes the database, then runs pgbench on it: on a fork of the base, or on a cell
                // of its own, which has no directory for it yet (fxfs-guest-sandboxes').
                "load" => {
                    fs::create_dir_all(DATA).unwrap();
                    prepare();
                    self.load();
                    self.run();
                    unmount();
                }
                // cladefs: runs pgbench on the base's database.
                "run" => {
                    prepare();
                    self.start();
                    self.run();
                    unmount();
                }
                role => panic!("no role {role}"),
            }
        }
    }
}
