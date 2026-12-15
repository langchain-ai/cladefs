// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: how many cells a host holds (board 5581, board 5583): VMs booted or restored on XFS
//! `F_DISK` DAX forks of one imported Alpine base, added until a limit is reached, and the count
//! reported.
//!
//! One extent daemon, its memory governed as production's (TASK-358), imports a minimal Alpine
//! image + guest agent as a versioned `Kind::Disk` XFS base (`ImportFilesystem::Xfs`). Each cell is
//! a Firecracker VM of `CLADEFS_CELLS_VCPUS` (default 1) vCPU(s), `CLADEFS_CELLS_VM_MIB` MiB
//! (default 256) RAM, and a `CLADEFS_CELLS_WINDOW_MIB` MiB (default 1024) XFS-DAX root on
//! `/dev/vext0` (`root=/dev/vext0 rootfstype=xfs rootflags=dax=always rootwait`), placed in its own
//! cgroup v2 leaf with `virtio-balloon` free-page reporting enabled.
//!
//! Each guest runs its probes once (warming its working set), reports readiness over vsock, and
//! then runs four probes every second:
//!
//! - `tick`: timer wakeup lateness (guest CPU starvation);
//! - `echo`: `/bin/echo cell` (process spawn/exit);
//! - `cat`: `/bin/cat /etc/os-release` (base file read via DAX);
//! - `fsync`: 4 KiB overwrite + `fsync` of `/var/cells-probe` (fork commit).
//!
//! The host adds VMs in steps of up to half the remaining governor room (clamped to
//! `1..=CLADEFS_CELLS_STEP`, default 16; step 1 starts at 1 VM). Once all of a step's VMs report
//! ready, the host observes a `CLADEFS_CELLS_WINDOW_SECS` (default 10) window and compares every
//! probe's p99 across all VMs, the step's boot/restore p99, and the p99 of its boots' cell work
//! against their budgets (`PROBES`, `BOOT_BUDGET_MS`, `CELL_BUDGET_MS`). One window past budget
//! triggers a re-check window with no VMs added; two in a row stop the ramp at the previous step's
//! count.
//!
//! Limits:
//! - **memory**: governor room left holds less than one more VM;
//! - **full**: the extent daemon refused a fork with `ENOMEM`;
//! - **latency:<probe|boot|cell>**: p99 past budget two windows in a row;
//! - **max**: `CLADEFS_CELLS_MAX` (default 1000) VMs held.
//!
//! A VM exiting unexpectedly, hanging up, going silent for [`SILENT_SECS`], failing to become ready
//! within `CLADEFS_CELLS_READY_SECS` (default 120), or the daemon letting a VM process go is a bug
//! (test failure), never a limit.
//!
//! In `cells-per-host-dax-zygote` (board 7084), only one zygote VM boots on a fork of the base,
//! warms its probes, signals `"ready-to-snap"`, and is paused and snapshotted via `persist_memory`
//! (atomically committing dirty XFS-DAX pages into a disk version alongside the memory cell
//! version). Each VM of the ramp restores that snapshot with a forked memory cell (`Mappings`
//! backend) and forked root disk version (`path_on_host: "0/0"`).

use macros::{guest, host};

pub struct TestCellsPerHost {
    /// Whether each VM restores a snapshotted zygote (`cells-per-host-dax-zygote`) rather than
    /// cold-booting (`cells-per-host-dax`).
    pub zygote: bool,
}

/// The vsock port a guest reports readiness, probes, and memory on (`crate::measure`'s is 5056).
const PORT: u32 = 5057;

/// Per-second guest probes and their p99 latency budgets in milliseconds.
#[cfg_attr(feature = "guest", allow(dead_code))]
const PROBES: [(&str, u64); 4] = [("tick", 100), ("echo", 100), ("cat", 100), ("fsync", 250)];

/// Boot (or zygote restore + guest thaw/ready) p99 budget in milliseconds.
#[cfg_attr(feature = "guest", allow(dead_code))]
const BOOT_BUDGET_MS: u64 = 10_000;

/// The p99 budget of a boot's cell work, in milliseconds (board 16307): the control calls that give
/// a VM its cells, the root's fork (or, restoring, the memory cell's fork and its serving). A boot's
/// cell work is held under 100 ms of its time (doc-33, "Cells made off the bucket path"), as no
/// budget held it before, a boot giving it ten seconds (board 16305).
#[cfg_attr(feature = "guest", allow(dead_code))]
const CELL_BUDGET_MS: u64 = 100;

/// How long a ready guest may stay silent before the case fails it as hung.
#[cfg_attr(feature = "guest", allow(dead_code))]
const SILENT_SECS: u64 = 60;

/// Formats a guest's per-round probe timings (microseconds) in [`PROBES`] order.
#[cfg_attr(feature = "host", allow(dead_code))]
fn probe_line(micros: &[u64; PROBES.len()]) -> String {
    let fields: Vec<String> =
        PROBES.iter().zip(micros).map(|((name, _), us)| format!("{name}={us}")).collect();
    format!("probe {}", fields.join(" "))
}

/// Parses a `probe ...` line into microseconds in [`PROBES`] order.
#[cfg_attr(feature = "guest", allow(dead_code))]
fn probe_of(line: &str) -> Option<[u64; PROBES.len()]> {
    let fields = line.strip_prefix("probe ")?.split(' ').collect::<Vec<_>>();
    if fields.len() != PROBES.len() {
        return None;
    }
    let mut micros = [0; PROBES.len()];
    for ((field, (name, _)), us) in fields.iter().zip(PROBES).zip(&mut micros) {
        *us = field.strip_prefix(name)?.strip_prefix('=')?.parse().ok()?;
    }
    Some(micros)
}

/// Parses a `memory guest_NAME=VALUE ...` line (`crate::measure::itself`).
#[cfg_attr(feature = "guest", allow(dead_code))]
fn memory_of(line: &str) -> Option<std::collections::BTreeMap<String, u64>> {
    (line.strip_prefix("memory ")?.split(' '))
        .map(|field| {
            let (name, value) = field.split_once('=')?;
            Some((name.strip_prefix("guest_")?.to_owned(), value.parse().ok()?))
        })
        .collect()
}

#[host]
mod host {
    use super::*;
    use crate::common::{Measured, cladefs_guest_should_run, control, setup_rootfs};
    use crate::measure::HostMemory;
    use crate::vm::{Firecracker, Vm};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use cladefs::cladefsd::control::proto::{
        ForkCellRequest, ImportFilesystem, ImportImageRequest,
    };
    use cladefs::cladefsd::governor;
    use cladefs::import::testing::oci_layout;
    use cladefs::testing::control_path;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsStr;
    use std::io::{BufRead, BufReader, Read as _, Write};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    const MIB: u64 = 1 << 20;

    /// Minimal Alpine 3.22 rootfs; `setup_rootfs` installs `/guest-agent`.
    const CONTAINERFILE: &str = "FROM alpine:3.22\n";

    /// Ramp configuration read from `CLADEFS_CELLS_*` environment variables.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Settings {
        /// vCPUs per VM.
        vcpus: u8,
        /// Guest RAM per VM, in MiB.
        vm_mib: u32,
        /// XFS-DAX root capacity and pmem window size, in bytes (2 MiB aligned).
        window: u64,
        /// Maximum VMs added per step.
        step: usize,
        /// Maximum VMs held before stopping with `Limit::Max`.
        max: usize,
        /// Minimum VMs required to pass.
        floor: usize,
        /// Observation window per step, in seconds.
        window_secs: u64,
        /// Per-VM readiness timeout after spawn, in seconds.
        ready_secs: u64,
    }

    impl Settings {
        fn from_env() -> anyhow::Result<Self> {
            let count = |name: &str, default: u64| -> anyhow::Result<u64> {
                match std::env::var(name) {
                    Ok(value) if !value.is_empty() => {
                        value.parse().with_context(|| format!("{name} is a count, not {value:?}"))
                    }
                    _ => Ok(default),
                }
            };
            let window_mib = count("CLADEFS_CELLS_WINDOW_MIB", 1024)?;
            ensure!(
                window_mib >= 320 && window_mib.is_multiple_of(2),
                "CLADEFS_CELLS_WINDOW_MIB must be an even MiB value >= 320 (XFS minimum), got \
                 {window_mib}"
            );
            let window = window_mib.checked_mul(MIB).with_context(|| {
                format!("CLADEFS_CELLS_WINDOW_MIB={window_mib} overflows u64 bytes")
            })?;
            let settings = Self {
                vcpus: u8::try_from(count("CLADEFS_CELLS_VCPUS", 1)?)?,
                vm_mib: u32::try_from(count("CLADEFS_CELLS_VM_MIB", 256)?)?,
                window,
                step: usize::try_from(count("CLADEFS_CELLS_STEP", 16)?)?,
                max: usize::try_from(count("CLADEFS_CELLS_MAX", 1000)?)?,
                floor: usize::try_from(count("CLADEFS_CELLS_FLOOR", 1)?)?,
                window_secs: count("CLADEFS_CELLS_WINDOW_SECS", 10)?,
                ready_secs: count("CLADEFS_CELLS_READY_SECS", 120)?,
            };
            ensure!(settings.vcpus >= 1, "CLADEFS_CELLS_VCPUS is 1 at least");
            ensure!(settings.vm_mib >= 1, "CLADEFS_CELLS_VM_MIB is 1 at least");
            ensure!(settings.step >= 1, "CLADEFS_CELLS_STEP is 1 at least");
            ensure!(settings.max >= 1, "CLADEFS_CELLS_MAX is 1 at least");
            ensure!(settings.window_secs >= 1, "CLADEFS_CELLS_WINDOW_SECS is 1 at least");
            Ok(settings)
        }
    }

    /// What stopped the ramp.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Limit {
        /// Governor room left holds less than one more VM.
        Memory,
        /// The extent daemon refused a fork with `ENOMEM` (board 5662).
        Full,
        /// A probe's p99, the boot/restore p99 or the cell work's p99 exceeded its budget two
        /// windows in a row.
        Latency(&'static str),
        /// Reached `CLADEFS_CELLS_MAX`.
        Max,
    }

    impl std::fmt::Display for Limit {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Limit::Memory => write!(f, "memory"),
                Limit::Full => write!(f, "full"),
                Limit::Latency(probe) => write!(f, "latency:{probe}"),
                Limit::Max => write!(f, "max"),
            }
        }
    }

    /// What the ramp does next.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Next {
        /// Start this many additional VMs.
        Add(usize),
        /// Stop the ramp at this limit.
        Stop(Limit),
    }

    /// Result of judging one observation window.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Verdict {
        /// Within every budget: `running` VMs are held.
        Held,
        /// First window past a budget: observe one more window with no VMs added.
        Again,
        /// Second consecutive window past a budget: stop at the previously held count.
        Stop(Limit),
    }

    /// Ramp state machine.
    #[derive(Debug)]
    struct Ramp {
        settings: Settings,
        room_before: u64,
        held: usize,
        past: Option<&'static str>,
    }

    impl Ramp {
        fn new(settings: Settings, room_before: u64) -> Self {
            Self { settings, room_before, held: 0, past: None }
        }

        fn per_vm(&self, room: u64) -> Option<u64> {
            (self.held > 0).then(|| self.room_before.saturating_sub(room) / self.held as u64)
        }

        fn next(&self, room: u64) -> Next {
            let Settings { step, max, .. } = self.settings;
            if self.held >= max {
                return Next::Stop(Limit::Max);
            }
            let Some(per_vm) = self.per_vm(room) else { return Next::Add(1) };
            let fits = room / per_vm.max(1);
            if fits == 0 {
                return Next::Stop(Limit::Memory);
            }
            let half = usize::try_from(fits / 2).unwrap_or(usize::MAX).max(1);
            Next::Add(half.min(step).min(max - self.held))
        }

        fn judged(&mut self, running: usize, past: Option<&'static str>) -> Verdict {
            match (past, self.past) {
                (None, _) => {
                    (self.held, self.past) = (running, None);
                    Verdict::Held
                }
                (Some(probe), None) => {
                    self.past = Some(probe);
                    Verdict::Again
                }
                (Some(probe), Some(_)) => Verdict::Stop(Limit::Latency(probe)),
            }
        }
    }

    /// Governor room available for additional VMs: `available + cached - (headroom + kept)`.
    fn room(available: u64, cached: u64, headroom: u64, kept: u64) -> u64 {
        (available + cached).saturating_sub(headroom + kept)
    }

    /// Nearest-rank `p`th percentile, or 0 if empty.
    fn percentile(values: &mut [u64], p: u64) -> u64 {
        if values.is_empty() {
            return 0;
        }
        values.sort_unstable();
        let rank = (values.len() as u64 * p).div_ceil(100).max(1);
        values[rank as usize - 1]
    }

    /// Returns the first exceeded budget (if any) and each probe's `(p99_ms, max_ms)`.
    /// An empty probe sample set or any running VM missing samples in the window fails budget
    /// judgment (`Some("samples")`) rather than passing silently (hotbed reviews 542, 544,
    /// findings #3496, #3516).
    fn past_budget(
        samples: &[[u64; PROBES.len()]],
        missing_vms: bool,
        boots: &[u64],
        cell_work: &[u64],
    ) -> (Option<&'static str>, Vec<(u64, u64)>) {
        let mut past = (samples.is_empty() || missing_vms).then_some("samples");
        let mut judged = Vec::new();
        for (at, (name, budget)) in PROBES.iter().enumerate() {
            let mut ms: Vec<u64> = samples.iter().map(|sample| sample[at] / 1000).collect();
            let worst = ms.iter().copied().max().unwrap_or(0);
            let p99 = percentile(&mut ms, 99);
            if p99 > *budget && past.is_none() {
                past = Some(*name);
            }
            judged.push((p99, worst));
        }
        let boot = percentile(&mut boots.to_vec(), 99);
        if boot > BOOT_BUDGET_MS && past.is_none() {
            past = Some("boot");
        }
        let cell = percentile(&mut cell_work.to_vec(), 99);
        if cell > CELL_BUDGET_MS && past.is_none() {
            past = Some("cell");
        }
        (past, judged)
    }

    /// Per-VM process memory sample in bytes.
    struct Vmm {
        pss: u64,
        anon: u64,
        shmem: u64,
        page_tables: u64,
    }

    /// Formats the per-VM memory breakdown suffix consumed by `scripts/cells-per-host.py`.
    fn breakdown(
        ram: u64,
        guests: &[&BTreeMap<String, u64>],
        vmms: &[Vmm],
        kvm_tables: u64,
        daemon_anon: u64,
        daemon_cache: u64,
    ) -> anyhow::Result<String> {
        let mean = |sum: u64, count: usize| sum as f64 / count.max(1) as f64 / MIB as f64;
        let mut line = String::new();
        let said = |guest: &BTreeMap<String, u64>, name: &str| {
            guest.get(name).copied().with_context(|| format!("a guest said no {name}"))
        };
        let mut sums = [0; 7];
        for guest in guests {
            let total = said(guest, "total")?;
            let parts = [
                ram.saturating_sub(total),
                total.saturating_sub(said(guest, "available")?),
                said(guest, "slab")?,
                said(guest, "kernel_stack")?,
                said(guest, "page_tables")?,
                said(guest, "cached")?,
                said(guest, "memmap")?,
            ];
            for (sum, part) in sums.iter_mut().zip(parts) {
                *sum += part;
            }
        }
        let names = ["reserved", "used", "slab", "stack", "pt", "cached", "memmap"];
        for (name, sum) in names.iter().zip(sums) {
            line.push_str(&format!(" guest_{name}_mib={:.1}", mean(sum, guests.len())));
        }
        let of = |part: fn(&Vmm) -> u64| vmms.iter().map(part).sum::<u64>();
        for (name, sum) in [
            ("vmm_pss", of(|vmm| vmm.pss)),
            ("vmm_anon", of(|vmm| vmm.anon)),
            ("vmm_shmem", of(|vmm| vmm.shmem)),
            ("vmm_pt", of(|vmm| vmm.page_tables)),
            ("kvm_pt", kvm_tables),
            ("daemon_anon", daemon_anon),
            ("daemon_cache", daemon_cache),
        ] {
            line.push_str(&format!(" {name}_mib={:.1}", mean(sum, vmms.len())));
        }
        Ok(line)
    }

    fn kvm_tables() -> anyhow::Result<u64> {
        let host = crate::measure::meminfo(&std::fs::read_to_string("/proc/meminfo")?);
        Ok(host.get("SecPageTables").copied().unwrap_or(0))
    }

    #[derive(Default)]
    struct Heard {
        samples: Vec<[u64; PROBES.len()]>,
        sampled_vms: BTreeSet<usize>,
        vms: BTreeMap<usize, Guest>,
    }

    #[derive(Default)]
    struct Guest {
        ready_ms: Option<u64>,
        ready_at: Option<Instant>,
        last: Option<Instant>,
        gone: Option<String>,
        memory: Option<BTreeMap<String, u64>>,
    }

    fn hear(vm: usize, stream: UnixStream, heard: Arc<Mutex<Heard>>) {
        let gone = (|| -> Result<(), String> {
            for line in BufReader::new(stream).lines() {
                let line = line.map_err(|err| format!("reading it: {err}"))?;
                let now = Instant::now();
                let mut heard = heard.lock().unwrap();
                if let Some(micros) = probe_of(&line) {
                    heard.samples.push(micros);
                    heard.sampled_vms.insert(vm);
                } else if let Some(ms) = line.strip_prefix("ready uptime_ms=") {
                    let ms = ms.parse().map_err(|_| format!("it said {line:?}"))?;
                    let guest = heard.vms.entry(vm).or_default();
                    guest.ready_ms = Some(ms);
                    guest.ready_at = Some(now);
                } else if let Some(memory) = memory_of(&line) {
                    heard.vms.entry(vm).or_default().memory = Some(memory);
                } else {
                    return Err(format!("it said {line:?}"));
                }
                heard.vms.entry(vm).or_default().last = Some(now);
            }
            Err("it hung up".to_owned())
        })()
        .unwrap_err();
        heard.lock().unwrap().vms.entry(vm).or_default().gone = Some(gone);
    }

    /// Accepts one VM's vsock readiness connection concurrently with sibling spawns so `ready_at`
    /// captures the exact host-clock arrival time (including vCPU scheduling delay after
    /// `/snapshot/load`) without waiting behind later VMs in the batch (hotbed review 544,
    /// finding #3518).
    fn accept_and_hear(
        vm: usize,
        listening: Listening,
        began: Instant,
        within: Duration,
        cancel: Arc<AtomicBool>,
        heard: Arc<Mutex<Heard>>,
        to_guest_tx: mpsc::SyncSender<UnixStream>,
    ) {
        if let Err(err) = listening.listener.set_nonblocking(true) {
            heard.lock().unwrap().vms.entry(vm).or_default().gone =
                Some(format!("setting listener nonblocking: {err}"));
            return;
        }
        let stream = loop {
            match listening.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if cancel.load(Ordering::Relaxed) || began.elapsed() >= within {
                        return;
                    }
                    let mut pfd = nix::libc::pollfd {
                        fd: listening.listener.as_raw_fd(),
                        events: nix::libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `pfd` points to a valid `pollfd` for the open listener fd.
                    let _ = unsafe { nix::libc::poll(&mut pfd, 1, 50) };
                }
                Err(err) => {
                    heard.lock().unwrap().vms.entry(vm).or_default().gone =
                        Some(format!("accepting guest vsock: {err}"));
                    return;
                }
            }
        };
        drop(listening);
        if let Err(err) = stream.set_nonblocking(false) {
            heard.lock().unwrap().vms.entry(vm).or_default().gone =
                Some(format!("setting guest stream blocking: {err}"));
            return;
        }
        match stream.try_clone() {
            Ok(cloned) => {
                let _ = to_guest_tx.send(cloned);
            }
            Err(err) => {
                heard.lock().unwrap().vms.entry(vm).or_default().gone =
                    Some(format!("cloning guest stream: {err}"));
                return;
            }
        }
        hear(vm, stream, heard);
    }

    struct Cell {
        name: String,
        firecracker: Firecracker,
        to_guest: Option<UnixStream>,
        to_guest_rx: Option<mpsc::Receiver<UnixStream>>,
    }

    impl Cell {
        fn to_guest(&mut self) -> Option<&mut UnixStream> {
            if self.to_guest.is_none()
                && let Some(rx) = &self.to_guest_rx
                && let Ok(stream) = rx.try_recv()
            {
                self.to_guest = Some(stream);
                self.to_guest_rx = None;
            }
            self.to_guest.as_mut()
        }
    }

    #[derive(Default)]
    struct Cells {
        list: Vec<Cell>,
        cancel: Arc<AtomicBool>,
    }

    impl Drop for Cells {
        fn drop(&mut self) {
            self.cancel.store(true, Ordering::Relaxed);
            for cell in self.list.drain(..) {
                if let Err(err) = cell.firecracker.kill() {
                    eprintln!("cells-per-host: killing {}: {err:#}", cell.name);
                }
                let api = Vm::api_socket(&cell.name);
                match std::fs::remove_file(&api) {
                    Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                        eprintln!("cells-per-host: removing {}: {err}", api.display());
                    }
                    _ => {}
                }
            }
        }
    }

    struct Listening {
        uds: PathBuf,
        path: PathBuf,
        listener: UnixListener,
    }

    impl Listening {
        fn new(name: &str) -> anyhow::Result<Self> {
            let uds = crate::measure::Requests::uds_of(&format!("cells-{name}"));
            let path = PathBuf::from(format!("{}_{PORT}", uds.display()));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path)
                .with_context(|| format!("listening at {}", path.display()))?;
            Ok(Self { uds, path, listener })
        }
    }

    impl Drop for Listening {
        fn drop(&mut self) {
            for path in [&self.path, &self.uds] {
                match std::fs::remove_file(path) {
                    Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                        eprintln!("cells-per-host: removing {}: {err}", path.display())
                    }
                    _ => {}
                }
            }
        }
    }

    struct Zygote {
        snapshot: PathBuf,
        memory: crate::common::PersistedMemory,
    }

    struct Started {
        name: String,
        firecracker: Firecracker,
        listening: Listening,
        restore_started: Option<Instant>,
        /// How long its cell work took, in milliseconds ([`CELL_BUDGET_MS`]).
        cell_ms: u64,
    }

    /// Owns the spawned `cladefsd` child process and ensures it is killed and reaped on any early
    /// return (hotbed review 542, finding #3500).
    struct DaemonGuard(Option<std::process::Child>);

    impl DaemonGuard {
        fn new(child: std::process::Child) -> Self {
            Self(Some(child))
        }

        fn id(&self) -> u32 {
            self.0.as_ref().expect("daemon still running").id()
        }

        fn stop(&mut self) -> anyhow::Result<()> {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                child.wait()?;
            }
            Ok(())
        }
    }

    impl Drop for DaemonGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    struct Host<'a> {
        test_setup: &'a TestSetup,
        root: PathBuf,
        socket: PathBuf,
        base: cladefs::CellId,
        base_version: u64,
        daemon: DaemonGuard,
        memory: HostMemory,
        settings: Settings,
        zygote: Option<Zygote>,
    }

    impl Host<'_> {
        fn room(&self) -> anyhow::Result<u64> {
            let host = governor::host_memory().context("the host's memory")?;
            let limit = governor::limit(host.total);
            let headroom =
                governor::headroom_of(limit, std::env::var("CLADEFSD_HEADROOM").ok().as_deref())
                    .map_err(anyhow::Error::msg)?;
            let kept = governor::floor_of(limit, std::env::var("CLADEFSD_FLOOR").ok().as_deref())
                .map_err(anyhow::Error::msg)?;
            let gauges = self.memory.gauges()?;
            let cached =
                *gauges.get("cladefsd_memory_bytes").context("no cladefsd_memory_bytes")?;
            Ok(room(host.available, cached, headroom, kept))
        }

        fn vm_dir(&self) -> anyhow::Result<&Path> {
            self.root.parent().context("the root has no parent")
        }

        fn start(&self, vm: usize) -> anyhow::Result<Option<Started>> {
            let name = format!("cell-{vm}");
            match &self.zygote {
                Some(zygote) => self.restore(name, zygote),
                None => self.boot(name),
            }
        }

        fn boot(&self, name: String) -> anyhow::Result<Option<Started>> {
            let forking = Instant::now();
            let fork = match control(&self.socket)?
                .call(async |client| {
                    client
                        .fork_cell(ForkCellRequest {
                            tenant: self.base.tenant,
                            cell: self.base.id,
                            version: self.base_version,
                            ..Default::default()
                        })
                        .await
                })
                .map(|response| cladefs::CellId { tenant: response.tenant, id: response.cell })
            {
                Err(err) if err.errno() == Some(cladefs::Errno::ENOMEM) => {
                    eprintln!("cells-per-host: {name}'s fork refused: {err:#}");
                    return Ok(None);
                }
                forked => forked.with_context(|| format!("forking the base for {name}"))?,
            };
            let cell_ms = forking.elapsed().as_millis() as u64;
            let listening = Listening::new(&name)?;
            let mut machine = Vm::new(self.settings.vcpus, self.settings.vm_mib)?;
            machine.guest_kernel()?;
            machine.memory_backend(&self.socket);
            machine.cell_id_served("root", fork, self.settings.window, 0, &self.socket);
            machine.disk_window(self.settings.window);
            machine.xfs_dax_root();
            machine.vsock(&listening.uds);
            let firecracker = machine
                .spawn_api(&self.root, &self.test_setup.test_case, &name, &Vm::api_socket(&name))
                .with_context(|| format!("booting {name}"))?;
            Ok(Some(Started { name, firecracker, listening, restore_started: None, cell_ms }))
        }

        fn restore(&self, name: String, zygote: &Zygote) -> anyhow::Result<Option<Started>> {
            let listening = Listening::new(&name)?;
            let api = Vm::api_socket(&name);
            let mem_socket = crate::common::memory_socket(&name);
            let serving = Instant::now();
            let fork_mem = match crate::common::serve_forked_memory(
                &self.socket,
                zygote.memory,
                &mem_socket,
            ) {
                Ok(cell) => cell,
                Err(err)
                    if err.downcast_ref::<cladefs::Error>().and_then(cladefs::Error::errno)
                        == Some(cladefs::Errno::ENOMEM) =>
                {
                    eprintln!("cells-per-host: {name}'s memory fork refused: {err:#}");
                    return Ok(None);
                }
                Err(err) => {
                    return Err(err.context(format!("serving forked memory for {name}")));
                }
            };
            let cell_ms = serving.elapsed().as_millis() as u64;
            let mut firecracker = Firecracker::spawn(self.vm_dir()?, &name, &api, None, &[])?;
            firecracker.memory = Some(fork_mem);
            let load = serde_json::json!({
                "snapshot_path": zygote.snapshot,
                "mem_backend": {
                    "backend_type": "Mappings",
                    "backend_path": mem_socket,
                },
                "resume_vm": true,
                "vsock_override": { "uds_path": listening.uds },
                "cladefs_overrides": Vm::streamed_overrides(
                    serde_json::json!([
                        { "id": "root", "path_on_host": "0/0", "cladefsd_socket": self.socket },
                    ]),
                    &["root"],
                    &listening.uds,
                )?,
            });
            let restore_started = Instant::now();
            firecracker
                .request("PUT", "/snapshot/load", &load)
                .with_context(|| format!("restoring the zygote as {name}"))?;
            Ok(Some(Started {
                name,
                firecracker,
                listening,
                restore_started: Some(restore_started),
                cell_ms,
            }))
        }

        fn make_zygote(&self) -> anyhow::Result<Zygote> {
            let made = Instant::now();
            let started = self.boot("zygote".to_owned())?.context("the zygote's fork refused")?;
            let Started { name, mut firecracker, listening, .. } = started;
            let within = Duration::from_secs(self.settings.ready_secs);
            let deadline = made + within;
            let left = deadline.saturating_duration_since(Instant::now());
            ensure!(!left.is_zero(), "the zygote's guest wasn't ready within {within:?}");
            let stream = (firecracker.accept_within(&listening.listener, Some(left)))
                .context("the zygote's guest")?;
            let mut said = Vec::new();
            let mut byte = [0u8; 1];
            while !said.ends_with(b"\n") && said.len() < 64 {
                let left = deadline.saturating_duration_since(Instant::now());
                ensure!(!left.is_zero(), "the zygote's guest wasn't ready within {within:?}");
                stream.set_read_timeout(Some(left))?;
                match (&stream).read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => said.push(byte[0]),
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(err).context("reading the zygote's ready-to-snap greeting");
                    }
                }
            }
            ensure!(
                said == b"ready-to-snap\n",
                "the zygote's guest said {:?}",
                String::from_utf8_lossy(&said)
            );
            let dir = &self.test_setup.tmp_dir;
            let snapshot = dir.join("zygote.snapshot");
            firecracker.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let version = firecracker.persist_memory(&snapshot)?;
            ensure!(version.version != 0, "persist_memory made no version: {version:?}");
            firecracker.kill()?;
            drop(stream);
            match std::fs::remove_file(Vm::api_socket(&name)) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            }
            eprintln!("cells-per-host: made the zygote in {:.1?}", made.elapsed());
            Ok(Zygote { snapshot, memory: version })
        }

        fn let_go(&self) -> anyhow::Result<Vec<String>> {
            let log = self.test_setup.tmp_dir.join("cladefsd.log");
            let log = std::fs::read_to_string(&log)
                .with_context(|| format!("reading {}", log.display()))?;
            Ok((log.lines())
                .filter(|line| line.contains("letting a VM process go"))
                .map(str::to_owned)
                .collect())
        }

        fn breakdown(
            &self,
            cells: &Cells,
            heard: &Heard,
            kvm_before: u64,
        ) -> anyhow::Result<String> {
            let mut vmms = Vec::new();
            for cell in &cells.list {
                let pid = cell.firecracker.pid();
                let rollup = crate::measure::rollup(pid)
                    .with_context(|| format!("{}'s VM process's memory", cell.name))?;
                let status = crate::measure::status(pid)
                    .with_context(|| format!("{}'s VM process's status", cell.name))?;
                let field = |of: &BTreeMap<String, u64>, name: &str| {
                    of.get(name).copied().with_context(|| format!("{}: no {name}", cell.name))
                };
                vmms.push(Vmm {
                    pss: field(&rollup, "Pss")?,
                    anon: field(&rollup, "Pss_Anon")?,
                    shmem: field(&rollup, "Pss_Shmem")?,
                    page_tables: field(&status, "VmPTE")?,
                });
            }
            let guests: Vec<_> =
                heard.vms.values().filter_map(|guest| guest.memory.as_ref()).collect();
            let daemon = crate::measure::rollup(self.daemon.id()).context("the daemon's memory")?;
            let daemon_anon = *daemon.get("Pss_Anon").context("the daemon: no Pss_Anon")?;
            let gauges = self.memory.gauges()?;
            let cache = *gauges.get("cladefsd_memory_bytes").context("no cladefsd_memory_bytes")?;
            let kvm = kvm_tables()?.saturating_sub(kvm_before);
            let mut line = breakdown(
                u64::from(self.settings.vm_mib) * MIB,
                &guests,
                &vmms,
                kvm,
                daemon_anon,
                cache,
            )?;
            let swapped = *daemon.get("Swap").context("the daemon: no Swap")?;
            let reclaimed = *gauges
                .get("cladefsd_vm_reclaim_bytes_total")
                .context("no cladefsd_vm_reclaim_bytes_total")?;
            line.push_str(&format!(
                " daemon_swap_mib={:.1} vm_reclaim_mib={:.1}",
                swapped as f64 / MIB as f64,
                reclaimed as f64 / MIB as f64
            ));
            Ok(line)
        }
    }

    fn check(
        step: usize,
        cells: &mut Cells,
        heard: &Mutex<Heard>,
        host: &Host,
        measured: &mut Measured,
    ) -> anyhow::Result<()> {
        let failed = failures(cells, &heard.lock().unwrap(), host)?;
        for failure in &failed {
            let kind = failure.split_once(':').map_or("check", |(kind, _)| kind);
            measured.failed(kind, failure.clone());
        }
        ensure!(failed.is_empty(), "step {step}: {}", failed.join("; "));
        Ok(())
    }

    fn failures(cells: &mut Cells, heard: &Heard, host: &Host) -> anyhow::Result<Vec<String>> {
        let mut failed = Vec::new();
        for (vm, cell) in cells.list.iter_mut().enumerate() {
            if !cell.firecracker.running()? {
                let console = cell.firecracker.console().display();
                failed.push(format!("vm: {} exited: see {console}", cell.name));
                continue;
            }
            let guest = heard.vms.get(&vm);
            if let Some(gone) = guest.and_then(|guest| guest.gone.as_ref()) {
                failed.push(format!("vm: {}'s guest: {gone}", cell.name));
            } else if let Some(last) = guest.and_then(|guest| guest.last)
                && last.elapsed() > Duration::from_secs(SILENT_SECS)
            {
                failed.push(format!(
                    "vm: {}'s guest said nothing for {:.0} s",
                    cell.name,
                    last.elapsed().as_secs_f64()
                ));
            }
        }
        failed.extend(host.let_go()?.into_iter().map(|line| format!("let go: {line}")));
        Ok(failed)
    }

    fn image(root: &Path, layout: &Path) -> anyhow::Result<()> {
        for mount_point in ["dev", "proc", "sys", "tmp", "var"] {
            std::fs::create_dir_all(root.join(mount_point))?;
        }
        let tar = std::process::Command::new("tar")
            .args(["--numeric-owner", "--owner=0", "--group=0", "-C"])
            .arg(root)
            .args(["-cf", "-", "."])
            .output()
            .context("running tar")?;
        ensure!(tar.status.success(), "tar of {}: {}", root.display(), tar.status);
        oci_layout(layout, "cladefs/cells:1", &[tar.stdout])?;
        Ok(())
    }

    impl TestCellsPerHost {
        fn run(&self, test_setup: &TestSetup, measured: &mut Measured) -> anyhow::Result<()> {
            let settings = Settings::from_env()?;
            eprintln!("cells-per-host: {settings:?}, zygote {}", self.zygote);
            cladefs::cladefsd::raise_open_files_limit().context("raising the open files' limit")?;
            let dir = &test_setup.tmp_dir;
            let root = setup_rootfs(test_setup)?;
            let layout = dir.join("cells-image");
            image(&root, &layout)?;
            let sockets = tempfile::Builder::new().prefix("cladefs-cells").tempdir()?;
            let socket = sockets.path().join("cladefsd.sock");
            let metrics = crate::measure::metrics_address()?;
            let metrics_at = metrics.to_string();
            let env = [("CLADEFSD_METRICS", OsStr::new(&metrics_at))];
            let daemon = DaemonGuard::new(crate::common::spawn_daemon(
                test_setup, &socket, "cladefsd", &env, None,
            )?);
            let imported = Instant::now();
            let imported_resp = control(&socket)?.call(async |client| {
                client
                    .import_image(ImportImageRequest {
                        capacity: settings.window,
                        image: control_path(&layout),
                        reference: "cladefs/cells:1".into(),
                        tenant: 0,
                        filesystem: ImportFilesystem::Xfs.into(),
                        make_version: true,
                        ephemeral: false,
                    })
                    .await
            })?;
            ensure!(imported_resp.version != 0, "expected non-zero version from import_image");
            let base = cladefs::CellId { tenant: imported_resp.tenant, id: imported_resp.cell };
            eprintln!("cells-per-host: imported the XFS base in {:.1?}", imported.elapsed());
            let memory = HostMemory::new(daemon.id(), metrics);
            let mut host = Host {
                test_setup,
                root,
                socket,
                base,
                base_version: imported_resp.version,
                daemon,
                memory,
                settings,
                zygote: None,
            };
            let ramped = match self.zygote {
                true => host.make_zygote().map(|zygote| host.zygote = Some(zygote)),
                false => Ok(()),
            }
            .and_then(|()| self.ramp(&host, measured));
            host.daemon.stop()?;
            ramped?;
            for entry in std::fs::read_dir(dir)? {
                let path = entry?.path();
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                let bulky =
                    [".root", "-cache", ".bucket", "-disk0"].iter().any(|end| name.ends_with(end))
                        || ["base", "cells-image", "rootfs"].contains(&&*name);
                if bulky && path.is_dir() {
                    std::fs::remove_dir_all(&path)
                        .with_context(|| format!("removing {}", path.display()))?;
                }
            }
            Ok(())
        }

        fn ramp(&self, host: &Host, measured: &mut Measured) -> anyhow::Result<()> {
            let settings = host.settings;
            let heard = Arc::new(Mutex::new(Heard::default()));
            let mut cells = Cells::default();
            host.memory.say(0, "base", None, "")?;
            let kvm_before = kvm_tables()?;
            let mut ramp = Ramp::new(settings, host.room()?);
            let (mut step, mut last, mut full) = (0, None, false);
            let mut pending_boots: Vec<u64> = Vec::new();
            let mut pending_cell_work: Vec<u64> = Vec::new();
            let limit = loop {
                if full {
                    break Limit::Full;
                }
                let room = host.room()?;
                let added = match ramp.next(room) {
                    Next::Stop(limit) => break limit,
                    Next::Add(_) if ramp.past.is_some() => 0,
                    Next::Add(count) => count,
                };
                step += 1;
                let first = cells.list.len();
                let within = Duration::from_secs(settings.ready_secs);
                let mut began = Vec::new();
                let mut restore_started = Vec::new();
                let mut cell_work = Vec::new();
                let spawned = Instant::now();
                for vm in first..first + added {
                    let started_at = Instant::now();
                    match host.start(vm)? {
                        Some(Started {
                            name,
                            firecracker,
                            listening,
                            restore_started: restored,
                            cell_ms,
                        }) => {
                            let (tx, rx) = mpsc::sync_channel(1);
                            let cancel = cells.cancel.clone();
                            let heard = heard.clone();
                            std::thread::spawn(move || {
                                accept_and_hear(
                                    vm, listening, started_at, within, cancel, heard, tx,
                                );
                            });
                            cells.list.push(Cell {
                                name,
                                firecracker,
                                to_guest: None,
                                to_guest_rx: Some(rx),
                            });
                            began.push(started_at);
                            restore_started.push(restored);
                            cell_work.push(cell_ms);
                        }
                        None => {
                            full = true;
                            break;
                        }
                    }
                }
                let started_count = cells.list.len() - first;
                // If an ENOMEM refused the very first fork of a batch (including step 1 with zero
                // running VMs), stop immediately without observing an empty/unchanged step or
                // dividing by zero (hotbed review 542, finding #3494).
                if full && started_count == 0 {
                    break Limit::Full;
                }
                let spawn_secs = spawned.elapsed().as_secs_f64();
                let boots = loop {
                    for cell in &mut cells.list[first..] {
                        let _ = cell.to_guest();
                    }
                    let ready: Vec<Option<u64>> = {
                        let heard = heard.lock().unwrap();
                        (first..cells.list.len())
                            .zip(&restore_started)
                            .map(|(vm, restored)| {
                                let guest = heard.vms.get(&vm)?;
                                let ms = match restored {
                                    Some(at) => {
                                        guest.ready_at?.saturating_duration_since(*at).as_millis()
                                            as u64
                                    }
                                    None => guest.ready_ms?,
                                };
                                cells.list[vm].to_guest.as_ref()?;
                                Some(ms)
                            })
                            .collect()
                    };
                    if let Some(ready) = ready.iter().copied().collect::<Option<Vec<u64>>>() {
                        break ready;
                    }
                    check(step, &mut cells, &heard, host, measured)?;
                    let late = (ready.iter().zip(&began))
                        .position(|(ready, began)| ready.is_none() && began.elapsed() >= within);
                    if let Some(late) = late {
                        anyhow::bail!(
                            "step {step}: {} wasn't ready within {within:?} of its spawn",
                            cells.list[first + late].name
                        );
                    }
                    std::thread::sleep(Duration::from_millis(50));
                };
                // Retain the batch's boot/restore timings across a recheck window (`added == 0`)
                // so a failed boot budget cannot be cleared by an empty `boots` slice and a
                // recovered probe window still reports the batch's real boot p99 (hotbed review
                // 542, finding #3495).
                let judged_boots = if boots.is_empty() {
                    pending_boots.clone()
                } else {
                    pending_boots = boots.clone();
                    boots
                };
                // Its cell work, alike (board 16307).
                let judged_cell_work = if cell_work.is_empty() {
                    pending_cell_work.clone()
                } else {
                    pending_cell_work = cell_work.clone();
                    cell_work
                };
                let readied_secs = spawned.elapsed().as_secs_f64();
                {
                    let mut h = heard.lock().unwrap();
                    h.samples.clear();
                    h.sampled_vms.clear();
                }
                std::thread::sleep(Duration::from_secs(settings.window_secs));
                let (samples, sampled_vms) = {
                    let mut h = heard.lock().unwrap();
                    (std::mem::take(&mut h.samples), std::mem::take(&mut h.sampled_vms))
                };
                check(step, &mut cells, &heard, host, measured)?;
                let running = cells.list.len();
                let missing_vms = sampled_vms.len() < running;
                let (past, judged) =
                    past_budget(&samples, missing_vms, &judged_boots, &judged_cell_work);
                let room = host.room()?;
                let per_vm = ramp.room_before.saturating_sub(room) / running.max(1) as u64;
                let mut line = format!(
                    "cells-per-host: step={step} vms={running} added={started_count} room_mib={} \
                     per_vm_mib={:.1} spawn_s={spawn_secs:.1} ready_s={readied_secs:.1} \
                     boot_p99_ms={} cell_p99_ms={} samples={}",
                    room / MIB,
                    per_vm as f64 / MIB as f64,
                    percentile(&mut judged_boots.clone(), 99),
                    percentile(&mut judged_cell_work.clone(), 99),
                    samples.len(),
                );
                for ((name, _), (p99, worst)) in PROBES.iter().zip(&judged) {
                    line.push_str(&format!(" {name}_p99_ms={p99} {name}_max_ms={worst}"));
                }
                line.push_str(&host.breakdown(&cells, &heard.lock().unwrap(), kvm_before)?);
                if let Some(past) = past {
                    line.push_str(&format!(" past={past}"));
                }
                eprintln!("{line}");
                host.memory.say(running, &format!("step-{step}"), None, "")?;
                match ramp.judged(running, past) {
                    Verdict::Held => last = Some((per_vm, judged_boots, judged_cell_work, judged)),
                    Verdict::Again => {}
                    Verdict::Stop(limit) => break limit,
                }
            };
            // Verify clean guest shutdown before emitting the completion line consumed by
            // `scripts/cells-per-host.py` so a failed shutdown can never be certified as passing
            // (hotbed review 542, finding #3497).
            self.stop(&mut cells, measured)?;
            eprintln!("cells-per-host: held={} limit={limit}", ramp.held);
            measured.higher("cells.held", "VMs", ramp.held as f64);
            if let Some((per_vm, mut boots, mut cell_work, judged)) = last {
                measured.lower("cells.per_vm", "MiB", per_vm as f64 / MIB as f64);
                measured.lower("cells.boot_p99", "ms", percentile(&mut boots, 99) as f64);
                measured.lower("cells.cell_p99", "ms", percentile(&mut cell_work, 99) as f64);
                for ((name, _), (p99, _)) in PROBES.iter().zip(judged) {
                    measured.lower(format!("cells.{name}_p99"), "ms", p99 as f64);
                }
            }
            ensure!(
                ramp.held >= settings.floor,
                "held {} VMs, fewer than CLADEFS_CELLS_FLOOR's {}",
                ramp.held,
                settings.floor
            );
            Ok(())
        }

        fn stop(&self, cells: &mut Cells, measured: &mut Measured) -> anyhow::Result<()> {
            cells.cancel.store(true, Ordering::Relaxed);
            for cell in &mut cells.list {
                if let Some(to_guest) = cell.to_guest() {
                    if let Err(err) = to_guest.write_all(b"stop\n") {
                        eprintln!("cells-per-host: telling {} to stop: {err}", cell.name);
                    }
                }
            }
            let mut failed = Vec::new();
            for cell in cells.list.drain(..) {
                let (status, console) = cell.firecracker.wait()?;
                let said = crate::vm::guest_stdout(&std::fs::read(&console)?);
                if !status.success() || !said.lines().any(|line| line == "OK cell") {
                    failed.push(format!("vm: {} exited {status}, saying {said:?}", cell.name));
                }
                let api = Vm::api_socket(&cell.name);
                match std::fs::remove_file(&api) {
                    Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                        return Err(err).with_context(|| format!("removing {}", api.display()));
                    }
                    _ => {}
                }
            }
            for failure in &failed {
                measured.failed("vm", failure.clone());
            }
            ensure!(failed.is_empty(), "{}", failed.join("; "));
            Ok(())
        }
    }

    impl Test for TestCellsPerHost {
        fn linux_only(&self) -> Option<&'static str> {
            Some(crate::LINUX_ONLY_HOST_MEASURES)
        }

        fn should_run(&self) -> ShouldRun {
            if std::env::var_os("CLADEFSD_BIN").is_none() {
                return ShouldRun::No("CLADEFSD_BIN does not name the extent daemon");
            }
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            if self.zygote { 3 * 3600 } else { 5400 }
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let mut measured = Measured::new(&test_setup.test_case);
            let ran = self.run(&test_setup, &mut measured);
            if let Err(err) = &ran {
                eprintln!("{err:#}");
                if !measured.has_failed() {
                    measured.failed("error", format!("{err:#}"));
                }
            }
            if let Err(err) = measured.save() {
                eprintln!("{err:#}");
                std::process::exit(1);
            }
            std::process::exit(if ran.is_ok() { 0 } else { 1 });
        }

        fn check(self: Box<Self>, _stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            TestOutcome::Pass
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn settings() -> Settings {
            Settings {
                vcpus: 1,
                vm_mib: 256,
                window: 1024 * MIB,
                step: 16,
                max: 1000,
                floor: 1,
                window_secs: 10,
                ready_secs: 120,
            }
        }

        const GIB: u64 = 1 << 30;

        #[test]
        fn steps_are_half_the_room_at_each_vms_cost() {
            let before = 20 * GIB;
            let left = |vms: u64| before - vms * 100 * MIB;
            let mut ramp = Ramp::new(settings(), before);
            assert_eq!(ramp.per_vm(before), None);
            assert_eq!(ramp.next(before), Next::Add(1));
            assert_eq!(ramp.judged(1, None), Verdict::Held);
            assert_eq!(ramp.per_vm(left(1)), Some(100 * MIB));
            assert_eq!(ramp.next(left(1)), Next::Add(16));
            assert_eq!(ramp.judged(200, None), Verdict::Held);
            assert_eq!(ramp.next(left(200)), Next::Add(2));
            assert_eq!(ramp.judged(202, None), Verdict::Held);
            assert_eq!(ramp.next(left(202)), Next::Add(1));
            assert_eq!(ramp.judged(203, None), Verdict::Held);
            assert_eq!(ramp.next(left(203)), Next::Add(1));
            assert_eq!(ramp.judged(204, None), Verdict::Held);
            assert_eq!(ramp.next(left(204)), Next::Stop(Limit::Memory));
        }

        #[test]
        fn the_most_vms_cap_a_step_and_stop_the_ramp() {
            let mut ramp = Ramp::new(Settings { max: 20, ..settings() }, 20 * GIB);
            assert_eq!(ramp.judged(17, None), Verdict::Held);
            assert_eq!(ramp.next(20 * GIB - 17 * MIB), Next::Add(3));
            assert_eq!(ramp.judged(20, None), Verdict::Held);
            assert_eq!(ramp.next(20 * GIB - 20 * MIB), Next::Stop(Limit::Max));
        }

        #[test]
        fn a_room_grown_gives_a_whole_step() {
            let mut ramp = Ramp::new(settings(), 10 * GIB);
            assert_eq!(ramp.judged(1, None), Verdict::Held);
            assert_eq!(ramp.per_vm(11 * GIB), Some(0));
            assert_eq!(ramp.next(11 * GIB), Next::Add(16));
        }

        #[test]
        fn two_windows_past_a_budget_in_a_row_stop_the_ramp() {
            let mut ramp = Ramp::new(settings(), 20 * GIB);
            assert_eq!(ramp.judged(17, None), Verdict::Held);
            assert_eq!(ramp.judged(33, Some("fsync")), Verdict::Again);
            assert_eq!(ramp.held, 17);
            assert_eq!(ramp.judged(33, None), Verdict::Held);
            assert_eq!(ramp.held, 33);
            assert_eq!(ramp.judged(49, Some("tick")), Verdict::Again);
            assert_eq!(ramp.judged(49, Some("echo")), Verdict::Stop(Limit::Latency("echo")));
            assert_eq!(ramp.held, 33);
            assert_eq!(Limit::Latency("echo").to_string(), "latency:echo");
            assert_eq!(Limit::Full.to_string(), "full");
        }

        #[test]
        fn the_room_counts_the_daemons_memory_and_leaves_the_headroom() {
            assert_eq!(room(4 * GIB, 6 * GIB, GIB, 0), 9 * GIB);
            assert_eq!(room(4 * GIB, 6 * GIB, GIB, GIB / 2), 8 * GIB + GIB / 2);
            assert_eq!(room(GIB / 2, 0, GIB, 0), 0);
        }

        #[test]
        fn percentiles_are_nearest_rank() {
            let mut hundred: Vec<u64> = (1..=100).rev().collect();
            assert_eq!(percentile(&mut hundred, 99), 99);
            let mut ten: Vec<u64> = (1..=10).collect();
            assert_eq!(percentile(&mut ten, 99), 10);
            assert_eq!(percentile(&mut [], 99), 0);
        }

        #[test]
        fn past_budget_picks_first_exceeded_probe_boot_or_cell_work() {
            let ok = [[1000, 2000, 3000, 4000]];
            assert_eq!(past_budget(&ok, false, &[500], &[20]).0, None);
            assert_eq!(past_budget(&[], false, &[500], &[20]).0, Some("samples"));
            assert_eq!(past_budget(&ok, true, &[500], &[20]).0, Some("samples"));
            let slow_fsync = [[1000, 2000, 3000, 300_000]];
            assert_eq!(past_budget(&slow_fsync, false, &[500], &[20]).0, Some("fsync"));
            assert_eq!(past_budget(&ok, false, &[BOOT_BUDGET_MS + 1], &[20]).0, Some("boot"));
            let cell = [CELL_BUDGET_MS];
            assert_eq!(past_budget(&ok, false, &[500], &cell).0, None);
            let over = [CELL_BUDGET_MS + 1];
            assert_eq!(past_budget(&ok, false, &[500], &over).0, Some("cell"));
            assert_eq!(past_budget(&ok, false, &[BOOT_BUDGET_MS + 1], &over).0, Some("boot"));
        }

        #[test]
        fn a_probe_line_reads_back() {
            assert_eq!(
                probe_of("probe tick=12 echo=3400 cat=560 fsync=78000"),
                Some([12, 3400, 560, 78000])
            );
            assert_eq!(probe_of("probe tick=12 echo=3400"), None);
            assert_eq!(probe_of("ready uptime_ms=100"), None);
        }

        #[test]
        fn a_guests_memory_line_reads_back() {
            let memory = memory_of("memory guest_total=230686720 guest_slab=9437184").unwrap();
            assert_eq!(
                memory,
                BTreeMap::from([("slab".to_owned(), 9_437_184), ("total".to_owned(), 230_686_720)])
            );
            assert_eq!(memory_of("memory guest_total=230686720 slab=9437184"), None);
            assert_eq!(memory_of("memory guest_total=lots"), None);
            assert_eq!(memory_of("probe tick=12 echo=3400 cat=560 fsync=78000"), None);
        }

        #[test]
        fn a_breakdown_is_the_mean_of_the_vms() {
            let guest = |total: u64, available: u64| {
                BTreeMap::from(
                    [
                        ("total", total),
                        ("available", available),
                        ("slab", 8 * MIB),
                        ("kernel_stack", MIB),
                        ("page_tables", MIB / 2),
                        ("cached", 20 * MIB),
                        ("memmap", 4 * MIB),
                    ]
                    .map(|(name, bytes)| (name.to_owned(), bytes)),
                )
            };
            let (one, two) = (guest(220 * MIB, 180 * MIB), guest(218 * MIB, 168 * MIB));
            let vmm =
                |pss: u64| Vmm { pss, anon: pss - 10 * MIB, shmem: 10 * MIB, page_tables: MIB };
            let line = breakdown(
                256 * MIB,
                &[&one, &two],
                &[vmm(60 * MIB), vmm(80 * MIB)],
                6 * MIB,
                3 * MIB,
                50 * MIB,
            )
            .unwrap();
            assert_eq!(
                line,
                " guest_reserved_mib=37.0 guest_used_mib=45.0 guest_slab_mib=8.0 guest_stack_mib=1.0 \
                 guest_pt_mib=0.5 guest_cached_mib=20.0 guest_memmap_mib=4.0 vmm_pss_mib=70.0 \
                 vmm_anon_mib=60.0 vmm_shmem_mib=10.0 vmm_pt_mib=1.0 kvm_pt_mib=3.0 \
                 daemon_anon_mib=1.5 daemon_cache_mib=25.0"
            );
        }

        #[test]
        fn a_guest_missing_a_part_fails_the_breakdown() {
            let guest = BTreeMap::from([("total".to_owned(), 220 * MIB)]);
            let err = breakdown(256 * MIB, &[&guest], &[], 0, 0, 0).unwrap_err();
            assert_eq!(err.to_string(), "a guest said no available");
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use std::fs;
    use std::io::{BufRead, BufReader, Read as _, Write};
    use std::os::unix::fs::FileExt as _;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// How many rounds go between guest `memory` reports (one per default 10 s window).
    const MEMORY_ROUNDS: u64 = 10;

    /// Per-VM file overwritten and fsynced each second on the XFS-DAX fork root.
    const PROBED: &str = "/var/cells-probe";

    struct Probes {
        own: fs::File,
    }

    impl Probes {
        fn new() -> Self {
            let own = fs::OpenOptions::new().write(true).create(true).truncate(false).open(PROBED);
            Self { own: own.unwrap_or_else(|err| panic!("opening {PROBED}: {err}")) }
        }

        fn round(&mut self, late: Duration) -> [u64; PROBES.len()] {
            let timed = |run: &mut dyn FnMut()| {
                let began = Instant::now();
                run();
                began.elapsed().as_micros() as u64
            };
            let command = |argv: &[&str]| {
                let status = Command::new(argv[0])
                    .args(&argv[1..])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                assert!(
                    status.as_ref().is_ok_and(|status| status.success()),
                    "{argv:?}: {status:?}"
                );
            };
            let echo = timed(&mut || command(&["/bin/echo", "cell"]));
            let cat = timed(&mut || command(&["/bin/cat", "/etc/os-release"]));
            let own = &self.own;
            let fsync = timed(&mut || {
                own.write_all_at(&[0x5a; 4096], 0).expect("writing the probe's file");
                own.sync_all().expect("fsyncing the probe's file");
            });
            [late.as_micros() as u64, echo, cat, fsync]
        }
    }

    fn uptime_ms() -> u64 {
        let uptime = fs::read_to_string("/proc/uptime").expect("/proc/uptime");
        let secs: f64 = uptime.split(' ').next().unwrap().parse().expect("/proc/uptime's seconds");
        (secs * 1000.0) as u64
    }

    /// Signals readiness for snapshot without `FIFREEZE`: `persist_memory` atomically commits dirty
    /// XFS-DAX disk pages alongside guest RAM while Firecracker is paused. Waits on the vsock
    /// connection, which Firecracker resets on snapshot restore, returning the restore instant.
    fn be_the_zygote() -> Instant {
        let mut host = connect();
        host.write_all(b"ready-to-snap\n").expect("telling the host");
        let mut rest = Vec::new();
        let _ = host.read_to_end(&mut rest);
        Instant::now()
    }

    fn connect() -> fs::File {
        use nix::sys::socket::{AddressFamily, SockFlag, SockType, VsockAddr, connect, socket};
        use std::os::fd::AsRawFd as _;
        let socket = socket(AddressFamily::Vsock, SockType::Stream, SockFlag::empty(), None)
            .expect("a vsock socket");
        connect(socket.as_raw_fd(), &VsockAddr::new(2, PORT)).expect("connecting to the host");
        fs::File::from(socket)
    }

    impl Test for TestCellsPerHost {
        fn in_guest(self: Box<Self>) {
            let mut probes = Probes::new();
            // Warm the boot/probe working set before readiness or zygote snapshot.
            probes.round(Duration::ZERO);
            let restored_at = self.zygote.then(be_the_zygote);
            let mut to_host = connect();
            let ready_ms = match restored_at {
                Some(at) => at.elapsed().as_millis() as u64,
                None => uptime_ms(),
            };
            writeln!(to_host, "ready uptime_ms={ready_ms}").expect("telling the host");
            let memory = |to_host: &mut fs::File| {
                writeln!(to_host, "memory {}", crate::measure::itself()).expect("telling the host")
            };
            memory(&mut to_host);
            let stop = Arc::new(AtomicBool::new(false));
            let told = std::thread::spawn({
                let (stop, from_host) = (stop.clone(), to_host.try_clone().unwrap());
                move || {
                    let mut said = String::new();
                    BufReader::new(from_host).read_line(&mut said).expect("hearing the host");
                    assert_eq!(said, "stop\n", "the host's word");
                    stop.store(true, Ordering::Relaxed);
                }
            });
            let mut due = Instant::now();
            for round in 1.. {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                due += Duration::from_secs(1);
                let now = Instant::now();
                if let Some(wait) = due.checked_duration_since(now) {
                    std::thread::sleep(wait);
                }
                let late = Instant::now().saturating_duration_since(due);
                if late >= Duration::from_secs(1) {
                    due = Instant::now();
                }
                let micros = probes.round(late);
                writeln!(to_host, "{}", probe_line(&micros)).expect("telling the host");
                if round % MEMORY_ROUNDS == 0 {
                    memory(&mut to_host);
                }
            }
            told.join().unwrap();
            println!("OK cell");
        }
    }
}
