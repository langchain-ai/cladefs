// Copyright The libkrun Authors.
// Copyright 2026 The cladefs Authors: changed for cladefs's guest tests.
// SPDX-License-Identifier: Apache-2.0

//! Common utilities used by multiple test

use anyhow::Context;
use std::fs;
use std::fs::create_dir;
use std::path::{Path, PathBuf};

use crate::{ShouldRun, TestSetup};

fn copy_guest_agent(dir: &Path) -> anyhow::Result<()> {
    let path = std::env::var_os("CLADEFS_GUEST_AGENT")
        .context("CLADEFS_GUEST_AGENT does not name the guest agent")?;

    let output_path = dir.join("guest-agent");
    fs::copy(path, output_path).context("Failed to copy executable into vm")?;
    Ok(())
}

/// Creates the root filesystem directory, if the runner didn't, and copies the guest agent into
/// it. Returns the path to the root directory.
pub fn setup_rootfs(test_setup: &TestSetup) -> anyhow::Result<PathBuf> {
    let root_dir = test_setup.tmp_dir.join("rootfs");
    if !root_dir.exists() {
        create_dir(&root_dir).context("Failed to create rootfs directory")?;
    }
    copy_guest_agent(&root_dir)?;
    Ok(root_dir)
}

/// Whether a test of cladefs's guest kernel's Fxfs runs: CLADEFS_FIRECRACKER names the VMM, and
/// CLADEFS_GUEST_KERNEL the kernel, and CLADEFSD the socket of the extent daemon that serves
/// the device's cell (as cladefs's scripts/test-e2e.sh has them).
pub fn cladefs_guest_should_run() -> ShouldRun {
    if !crate::vm::has_vmm() {
        return ShouldRun::No("CLADEFS_FIRECRACKER does not name cladefs's Firecracker");
    }
    if std::env::var_os("CLADEFS_GUEST_KERNEL").is_none() {
        return ShouldRun::No("CLADEFS_GUEST_KERNEL does not name a guest kernel");
    }
    if std::env::var_os("CLADEFSD").is_none() {
        return ShouldRun::No("CLADEFSD does not name the extent daemon's socket");
    }
    ShouldRun::Yes
}

/// cladefs: whether a test of Fxfs under the guest kernel's fault injection runs: on the debug
/// kernel alone, CLADEFS_GUEST_KERNEL_BUILD=debug, whose fault injection it uses (failslab,
/// fail_page_alloc), and where [`cladefs_guest_should_run`]'s do.
pub fn fault_injection_should_run() -> ShouldRun {
    if std::env::var("CLADEFS_GUEST_KERNEL_BUILD").as_deref() != Ok("debug") {
        return ShouldRun::No(
            "fault injection is the debug kernel's: CLADEFS_GUEST_KERNEL_BUILD=debug",
        );
    }
    cladefs_guest_should_run()
}

/// cladefs: how many times slower than a release one the guest kernel is, by its kind,
/// CLADEFS_GUEST_KERNEL_BUILD's, as scripts/lib/test-linux-host.sh built it (a release one if
/// unset): what a test's time limits scale by (TASK-168). The debug kernel's measured: its checks
/// of a second or more took 1.37 times the release kernel's at most (GCE r561, r562 against r560,
/// r563). The others' guessed, KASAN's from its outrunning the checks' 180 s where the release
/// kernel took 140 s or so (TASK-44.8).
pub fn guest_kernel_slowness() -> anyhow::Result<f64> {
    match std::env::var("CLADEFS_GUEST_KERNEL_BUILD").unwrap_or_default().as_str() {
        "" | "release" => Ok(1.0),
        "debug" | "rust-checks" | "coverage" => Ok(1.5),
        "kasan" => Ok(4.0),
        kind => anyhow::bail!(
            "CLADEFS_GUEST_KERNEL_BUILD is release, debug, kasan, coverage or rust-checks, not {kind:?}"
        ),
    }
}

/// cladefs: says in the repeat's log what the daemon named `name` the test spawned
/// ([`spawn_daemon`]) kept in its stats file, how long its commits waited to be made durable among
/// it: a passing repeat's directory, and the file in it, doesn't outlive the run (TASK-165.9).
pub fn say_daemon_stats(test_setup: &TestSetup, name: &str) {
    let path = test_setup.tmp_dir.join(format!("{name}-stats.txt"));
    match fs::read_to_string(&path) {
        Ok(kept) => kept.lines().for_each(|line| eprintln!("{name} stats: {line}")),
        Err(err) => eprintln!("{name} stats: reading {}: {err}", path.display()),
    }
    // And its cells' warnings, of flushes and framings past cladefsd's turn among them, in its
    // log, as the stats file, gone with a repeat's directory that passed.
    let log = test_setup.tmp_dir.join(format!("{name}.log"));
    let warned = fs::read_to_string(&log).unwrap_or_default();
    let warned = warned.lines().filter(|line| line.contains("WARN local_cell"));
    for line in warned.take(200) {
        eprintln!("{name} log: {line}");
    }
}

/// cladefs: the `daemon:` line of a daemon's stats file at `path`, its fields by name: what
/// fxfs-guest-shared-disk and fxfs-guest-sandboxes report and check of their daemons' writes.
pub fn daemon_stats(path: &Path) -> anyhow::Result<std::collections::BTreeMap<String, u64>> {
    let kept = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let line = kept.lines().find_map(|line| line.strip_prefix("daemon: "));
    Ok((line.context("no daemon line")?.split(' '))
        .filter_map(|field| {
            let (name, value) = field.split_once('=')?;
            Some((name.to_owned(), value.parse().ok()?))
        })
        .collect())
}

/// cladefs: what a process cost its host, as its kernel counts it, whatever the process says of
/// itself: what an A/B of LangSmith's pin and a candidate compares of their daemons, the pin's
/// daemon from before it counted its own writes and memory among them (TASK-330.4).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ProcessCosts {
    /// What its kernel wrote to disks for it (/proc/PID/io's `write_bytes`; macOS's
    /// `ri_diskio_byteswritten`).
    pub disk_written: u64,
    /// The most memory it held at once (/proc/PID/status's `VmHWM`; macOS's
    /// `ri_lifetime_max_phys_footprint`).
    pub peak_rss: u64,
    /// Its CPU time, its user and system time, in seconds (/proc/PID/stat's; macOS's).
    pub cpu_secs: f64,
}

impl ProcessCosts {
    /// The process `pid`'s, as it runs.
    #[cfg(target_os = "linux")]
    pub fn of(pid: u32) -> anyhow::Result<Self> {
        let read = |file: &str| {
            let path = format!("/proc/{pid}/{file}");
            fs::read_to_string(&path).with_context(|| format!("reading {path}"))
        };
        Self::parse(&read("io")?, &read("status")?, &read("stat")?, clock_ticks())
    }

    /// The process `pid`'s, as it runs: what macOS's kernel counts of it ([`usage`]).
    #[cfg(target_os = "macos")]
    #[allow(deprecated, reason = "libc's mach_timebase_info, which mach2 has too: the same call")]
    pub fn of(pid: u32) -> anyhow::Result<Self> {
        use nix::libc;
        let usage = usage(pid)?;
        // Its times are in Mach's absolute time units, of the timebase's fraction of a nanosecond.
        let mut timebase = libc::mach_timebase_info { numer: 0, denom: 0 };
        // SAFETY: Writes the timebase into `timebase`.
        let read = unsafe { libc::mach_timebase_info(&mut timebase) };
        anyhow::ensure!(read == 0, "the Mach timebase: {read}");
        let ticks = (usage.ri_user_time + usage.ri_system_time) as f64;
        Ok(Self {
            disk_written: usage.ri_diskio_byteswritten,
            peak_rss: usage.ri_lifetime_max_phys_footprint,
            cpu_secs: ticks * f64::from(timebase.numer) / f64::from(timebase.denom) / 1e9,
        })
    }

    /// From a process's /proc files, `io`, `status` and `stat`, and its kernel's clock ticks a
    /// second, `ticks`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "Linux's, and its test's"))]
    fn parse(io: &str, status: &str, stat: &str, ticks: f64) -> anyhow::Result<Self> {
        let field = |text: &str, name: &str| -> anyhow::Result<u64> {
            let line = text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':'));
            let value = line.with_context(|| format!("no {name}"))?.trim();
            Ok(value.trim_end_matches(" kB").trim().parse()?)
        };
        // Past the command's parentheses, which may hold spaces: state is the third field, utime
        // the fourteenth, stime the fifteenth.
        let after = &stat[stat.rfind(')').context("no command in stat")? + 2..];
        let fields: Vec<&str> = after.split(' ').collect();
        let ticked = |at: usize| -> anyhow::Result<f64> {
            Ok(fields.get(at - 3).context("a short stat")?.parse::<u64>()? as f64)
        };
        Ok(Self {
            disk_written: field(io, "write_bytes")?,
            peak_rss: field(status, "VmHWM")? << 10,
            cpu_secs: (ticked(14)? + ticked(15)?) / ticks,
        })
    }
}

/// cladefs: what macOS's kernel counts of process `pid` (`proc_pid_rusage`): its memory, resident
/// and its footprint, its disk's writes and its CPU time.
#[cfg(target_os = "macos")]
pub fn usage(pid: u32) -> anyhow::Result<nix::libc::rusage_info_v4> {
    use nix::libc;
    // SAFETY: Plain data, which the call writes.
    let mut usage: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: Writes the process's counts into `usage`, of the flavour's size.
    let read = unsafe {
        libc::proc_pid_rusage(pid as libc::c_int, libc::RUSAGE_INFO_V4, (&raw mut usage).cast())
    };
    anyhow::ensure!(read == 0, "process {pid}'s usage: {}", std::io::Error::last_os_error());
    Ok(usage)
}

#[cfg(target_os = "linux")]
fn clock_ticks() -> f64 {
    // SAFETY: sysconf reads a constant of the system's.
    (unsafe { nix::libc::sysconf(nix::libc::_SC_CLK_TCK) }) as f64
}

/// cladefs: the memory limit nearest this process in its cgroups (memory.max, its own cgroup's or
/// the nearest ancestor's that sets one), and what that cgroup holds now that reclaim can't take
/// back (memory.stat's anon and shmem: no swap takes them): what the kernel's OOM killer goes by.
/// None where no cgroup sets a limit.
pub fn cgroup_memory() -> Option<(u64, u64)> {
    let cgroup = fs::read_to_string("/proc/self/cgroup").ok()?;
    let mut dir = Path::new("/sys/fs/cgroup")
        .join(cgroup.lines().find_map(|line| line.strip_prefix("0::"))?.trim_start_matches('/'));
    loop {
        if let Ok(max) = fs::read_to_string(dir.join("memory.max")) {
            let stat = fs::read_to_string(dir.join("memory.stat")).ok()?;
            if let Some(held) = unreclaimable(&max, &stat) {
                return Some(held);
            }
        }
        // The root's, which sets none, is the last.
        if dir == Path::new("/sys/fs/cgroup") || !dir.pop() {
            return None;
        }
    }
}

/// A cgroup's limit, `max` (memory.max's, `max` for none), and what of it its `stat`
/// (memory.stat's) says reclaim can't take back: None for no limit.
fn unreclaimable(max: &str, stat: &str) -> Option<(u64, u64)> {
    let max = max.trim().parse().ok()?;
    let field = |name: &str| {
        let value = stat.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
        value.and_then(|value| value.trim().parse::<u64>().ok()).unwrap_or(0)
    };
    Some((max, field("anon") + field("shmem")))
}

/// cladefs: the memory process `pid` holds now (macOS's resident size, [`usage`]), 0 if it says
/// none, as Linux's.
#[cfg(target_os = "macos")]
pub fn resident(pid: u32) -> u64 {
    usage(pid).map_or(0, |usage| usage.ri_resident_size)
}

/// cladefs: the memory process `pid` holds now (/proc/PID/status's `VmRSS`), 0 if it says none.
#[cfg(target_os = "linux")]
pub fn resident(pid: u32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let kib = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    kib.and_then(|kib| kib.trim().trim_end_matches(" kB").trim().parse::<u64>().ok()).unwrap_or(0)
        << 10
}

/// cladefs: a case's measurements, in the fs bench's shape (test_fs_bench.rs), which
/// scripts/bench-ab.py compares two sides' rounds of (TASK-330.4): each a workload of one value
/// a run, its unit and whether higher is better; and the checks the case failed, how many of each
/// kind and what each said. [`Measured::save`] writes them to CLADEFS_BENCH_RESULTS, if set, as
/// `bench-CASE.json`.
#[derive(serde::Serialize)]
pub struct Measured {
    case: String,
    backend: String,
    host_os: &'static str,
    vmm: &'static str,
    iterations: usize,
    results: Vec<Measure>,
    failures: std::collections::BTreeMap<String, u32>,
    failed: Vec<String>,
}

#[derive(serde::Serialize)]
struct Measure {
    workload: String,
    unit: &'static str,
    higher_is_better: bool,
    values: Vec<f64>,
}

impl Measured {
    pub fn new(case: &str) -> Self {
        let vmm = if std::env::var_os("CLADEFS_FIRECRACKER")
            .and_then(|p| Path::new(&p).file_name().map(|n| n.to_string_lossy().into_owned()))
            .is_some_and(|name| name.contains("libmachine"))
            || cfg!(target_os = "macos")
        {
            "libmachine-firecracker"
        } else {
            "firecracker"
        };
        Self {
            case: case.to_owned(),
            backend: case.to_owned(),
            host_os: std::env::consts::OS,
            vmm,
            iterations: 1,
            results: Vec::new(),
            failures: Default::default(),
            failed: Vec::new(),
        }
    }

    /// Sets the number of measured iterations recorded in this report.
    pub fn set_iterations(&mut self, iterations: usize) {
        self.iterations = iterations;
    }

    /// Records `workload`'s `value`, in `unit`, lower better.
    pub fn lower(&mut self, workload: impl Into<String>, unit: &'static str, value: f64) {
        self.record(workload.into(), unit, false, vec![value]);
    }

    /// Records `workload`'s `value`, in `unit`, higher better.
    pub fn higher(&mut self, workload: impl Into<String>, unit: &'static str, value: f64) {
        self.record(workload.into(), unit, true, vec![value]);
    }

    /// Records all `values` for `workload`, in `unit`, higher better.
    pub fn higher_values(
        &mut self,
        workload: impl Into<String>,
        unit: &'static str,
        values: Vec<f64>,
    ) {
        self.record(workload.into(), unit, true, values);
    }

    fn record(
        &mut self,
        workload: String,
        unit: &'static str,
        higher_is_better: bool,
        values: Vec<f64>,
    ) {
        self.results.push(Measure { workload, unit, higher_is_better, values });
    }

    /// Records a check failed, of `kind`, saying `said`.
    pub fn failed(&mut self, kind: &str, said: impl Into<String>) {
        *self.failures.entry(kind.to_owned()).or_default() += 1;
        self.failed.push(said.into());
    }

    /// Whether a check failed.
    pub fn has_failed(&self) -> bool {
        !self.failed.is_empty()
    }

    /// Records a process's costs ([`ProcessCosts`]), each a workload named `name.` and the cost.
    pub fn costs(&mut self, name: &str, costs: ProcessCosts) {
        let (gib, mib) = ((1u64 << 30) as f64, (1u64 << 20) as f64);
        self.lower(format!("{name}.disk_written"), "GiB", costs.disk_written as f64 / gib);
        self.lower(format!("{name}.peak_rss"), "MiB", costs.peak_rss as f64 / mib);
        self.lower(format!("{name}.cpu"), "s", costs.cpu_secs);
    }

    /// Writes them to CLADEFS_BENCH_RESULTS, if set.
    pub fn save(&self) -> anyhow::Result<()> {
        let Some(dir) = std::env::var_os("CLADEFS_BENCH_RESULTS") else { return Ok(()) };
        let path = Path::new(&dir).join(format!("bench-{}.json", self.case));
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&path, json).with_context(|| format!("writing {}", path.display()))
    }
}

/// cladefs: fails unless the daemon named `name` the test spawned made half its cells' commits
/// durable within cladefsd's turn, 50 ms, at least, as its stats file says: doc-12's median
/// (`local_lag_within_50ms`, TASK-221).
pub fn check_durable_median(test_setup: &TestSetup, name: &str) -> anyhow::Result<()> {
    let path = test_setup.tmp_dir.join(format!("{name}-stats.txt"));
    let kept = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let daemon = kept.lines().find_map(|line| line.strip_prefix("daemon: "));
    let daemon = daemon.context("no daemon line")?;
    let field = |name: &str| -> anyhow::Result<u64> {
        let value = daemon.split(' ').find_map(|field| field.strip_prefix(name)?.strip_prefix('='));
        Ok(value.with_context(|| format!("no {name}"))?.parse()?)
    };
    let (count, within) = (field("local_lag_count")?, field("local_lag_within_50ms")?);
    anyhow::ensure!(
        2 * within >= count,
        "{within} of {count} commits durable within 50 ms: doc-12's median is 50 ms"
    );
    Ok(())
}

/// cladefs: the most bytes a DAX window has, the extent daemon's (`cladefsd::wire::MAX_WINDOW`):
/// what it keeps for a window grows with the pages it maps, which it bounds so (TASK-150.3).
pub const MAX_DAX_WINDOW: u64 = 64 << 30;

/// cladefs: a case's DAX window: as large as the data, the host's memory, or
/// `CLADEFS_DAX_WINDOW_MIB`'s if set ([`Window::Large`]); or a small window's, whose cases check it
/// fills ([`Window::Small`]), as fxfs-guest-checks-dax-small's, which a large one fails (TASK-227).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Large,
    Small(u64),
}

/// cladefs: the bytes of a case's DAX window `window` asks for ([`Window`]): the window is address
/// space, not memory, the daemon's pages it maps one copy whatever the windows' sizes, as
/// virtio-pmem maps a whole image; its guest makes struct pages for what it reaches alone
/// (TASK-92.8), and its VM process keeps changes for those pages alone (TASK-227).
pub fn dax_window(window: Window) -> anyhow::Result<u64> {
    let given = std::env::var("CLADEFS_DAX_WINDOW_MIB").ok();
    window_bytes(window, given.as_deref(), host_memory()?)
}

/// cladefs: [`dax_window`]'s bytes, of `window`, `given` CLADEFS_DAX_WINDOW_MIB's, and the host's
/// memory, `memory` bytes: a large window's `given`'s, or the host's memory, rounded down to a
/// window's 2 MiB, at most [`MAX_DAX_WINDOW`].
fn window_bytes(window: Window, given: Option<&str>, memory: u64) -> anyhow::Result<u64> {
    const ALIGNMENT: u64 = 2 << 20;
    match window {
        Window::Small(bytes) => Ok(bytes),
        Window::Large if let Some(mib) = given.filter(|mib| !mib.is_empty()) => {
            Ok(mib.parse::<u64>().context("CLADEFS_DAX_WINDOW_MIB")? << 20)
        }
        Window::Large => Ok((memory / ALIGNMENT * ALIGNMENT).min(MAX_DAX_WINDOW)),
    }
}

/// cladefs: the bytes of the host's memory: /proc/meminfo's MemTotal on Linux, `hw.memsize` on
/// macOS.
pub fn host_memory() -> anyhow::Result<u64> {
    #[cfg(target_os = "linux")]
    return mem_total(&fs::read_to_string("/proc/meminfo")?);
    #[cfg(target_os = "macos")]
    {
        let mut memory: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        // SAFETY: Reads a u64-sized sysctl into `memory`, of `len` bytes.
        let read = unsafe {
            nix::libc::sysctlbyname(
                c"hw.memsize".as_ptr(),
                (&raw mut memory).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        anyhow::ensure!(read == 0, "hw.memsize: {}", std::io::Error::last_os_error());
        Ok(memory)
    }
}

/// cladefs: the bytes of memory /proc/meminfo's text, `meminfo`, says the host has, its MemTotal.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "Linux's, and its test's"))]
fn mem_total(meminfo: &str) -> anyhow::Result<u64> {
    let line = (meminfo.lines().find(|line| line.starts_with("MemTotal:")))
        .context("/proc/meminfo has no MemTotal")?;
    let kib: u64 = (line.split_whitespace().nth(1)).context("MemTotal has no value")?.parse()?;
    Ok(kib << 10)
}

/// An extent daemon of the test's own, CLADEFSD_BIN, serving at `socket`, and its control API
/// beside it ([`control`]), once this returns, with `env` in its environment. Its memory is
/// `memory` bytes, fixed, if given: a case that tests the daemon at a known size passes one, and
/// says why. Otherwise it is CLADEFSD_MEMORY's, `env`'s or this process's, if set (an A/B's fixed
/// side, scripts/test-e2e.sh); otherwise governed, as production's daemon is (no MEMORY_BYTES:
/// `cladefsd::governor`, board 14529), and on a host that can't run governed the daemon refuses
/// to start, saying why (`cladefsd --doctor`), and so does the case: no case quietly tests another
/// mode than production's. It logs to `<name>.log` in the test's directory.
/// cladefs: it keeps what its cells read from their bucket in a part cache of its own,
/// `<name>-cache` in the test's directory, as production's daemon keeps it on the host's disk
/// (`CLADEFSD_PART_CACHE`, doc-7), unless `env` or this process says otherwise, empty for none: one
/// daemon at a time has a cache's directory (TASK-164.12). And it keeps what it did in
/// `<name>-stats.txt` beside its log, unless `env` names a file (`CLADEFSD_STATS`): what it
/// downloaded against what it read, which the run's summary says (scripts/guest_results.py,
/// TASK-165.12).
pub fn spawn_daemon(
    test_setup: &TestSetup,
    socket: &Path,
    name: &str,
    env: &[(&str, &std::ffi::OsStr)],
    memory: Option<u64>,
) -> anyhow::Result<std::process::Child> {
    spawn(test_setup, socket, name, env, memory.map_or(Memory::Production, Memory::Fixed))
}

/// cladefs: as [`spawn_daemon`], a daemon standing for one host of several a case runs on one
/// machine, governed as production's, within its host's memory, `host_memory` bytes: in a cgroup
/// of its own of that `memory.max` ([`crate::cgroups`]), as a production host's daemon governed
/// under its service's `MemoryMax` sizes itself to it (`governor::limit`), rather than take the
/// machine's free memory as its own, as each of several would (board 14529). CLADEFSD_MEMORY, if
/// set, fixes it as it fixes every daemon of a run (an A/B's fixed side). On macOS, which has no
/// cgroups, its memory is the host's, fixed: no Mac host stands for a production one.
pub fn spawn_host_daemon(
    test_setup: &TestSetup,
    socket: &Path,
    name: &str,
    env: &[(&str, &std::ffi::OsStr)],
    host_memory: u64,
) -> anyhow::Result<std::process::Child> {
    spawn(test_setup, socket, name, env, Memory::Host(host_memory))
}

/// cladefs: a daemon a case spawned ([`spawn_daemon`]), which the case stops: killed, reaped and
/// unregistered from the runner's cleanup ([`TestSetup::unregister_cleanup_pid`]) when stopped or
/// dropped, so that a PID reused later is never signalled.
pub struct ManagedDaemon<'a> {
    test_setup: &'a TestSetup,
    child: Option<std::process::Child>,
}

impl<'a> ManagedDaemon<'a> {
    pub fn new(test_setup: &'a TestSetup, child: std::process::Child) -> Self {
        Self { test_setup, child: Some(child) }
    }

    /// Its process's ID.
    pub fn id(&self) -> u32 {
        self.child.as_ref().expect("daemon still live").id()
    }

    /// Kills it, as a crash does, and reaps it: what dropping it does.
    pub fn stop(self) {
        drop(self);
    }

    /// Stops it as its host's service manager does (SIGTERM: it drains, doc-11), and waits for it
    /// to exit, which it must cleanly, or fails saying `context`.
    pub fn stop_and_wait(&mut self, context: &str) -> anyhow::Result<()> {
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
        let Some(mut child) = self.child.take() else { return };
        // A daemon already gone fails the kill, which leaves nothing to do; the wait reaps it
        // either way, and the runner's cleanup, should the unregistering fail, finds it gone.
        let _ = child.kill();
        let _ = child.wait();
        let _ = self.test_setup.unregister_cleanup_pid(child.id());
    }
}

/// What a test's daemon's memory is ([`spawn_daemon`]).
enum Memory {
    /// As production's: governed, unless CLADEFSD_MEMORY fixes it.
    Production,
    /// Fixed, at so many bytes, whatever CLADEFSD_MEMORY says.
    Fixed(u64),
    /// Governed within a host's memory of so many bytes, unless CLADEFSD_MEMORY fixes it.
    Host(u64),
}

fn spawn(
    test_setup: &TestSetup,
    socket: &Path,
    name: &str,
    env: &[(&str, &std::ffi::OsStr)],
    memory: Memory,
) -> anyhow::Result<std::process::Child> {
    use std::time::{Duration, Instant};

    let bin = std::env::var_os("CLADEFSD_BIN").context("CLADEFSD_BIN")?;
    let log = fs::File::create(test_setup.tmp_dir.join(format!("{name}.log")))?;
    let given = |var: &str| -> Option<std::ffi::OsString> {
        env.iter().rev().find(|(k, _)| *k == var).map(|(_, value)| value.to_os_string())
    };
    let given_nonempty = |var: &str| given(var).filter(|v| !v.is_empty());
    let given_str =
        |var: &str| -> Option<String> { given_nonempty(var).and_then(|v| v.into_string().ok()) };
    let lookup =
        |var: &str| -> Option<std::ffi::OsString> { given(var).or_else(|| std::env::var_os(var)) };
    let lookup_nonempty = |var: &str| lookup(var).filter(|v| !v.is_empty());
    let lookup_str =
        |var: &str| -> Option<String> { lookup_nonempty(var).and_then(|v| v.into_string().ok()) };

    let mut cfg = cladefs::config::Config::default();
    cfg.daemon.vm_socket = Some(socket.to_path_buf());
    cfg.daemon.control_socket = Some(socket.with_extension("control"));

    let bucket_url = lookup_str("CLADEFSD_BUCKET").unwrap_or_else(|| {
        let bucket = test_setup.tmp_dir.join(format!("{name}.bucket"));
        format!("file://{}/", bucket.display())
    });
    cfg.bucket.url = Some(bucket_url);
    cfg.daemon.token = Some(
        lookup_str("CLADEFSD_TOKEN")
            .map(|s| s.parse::<u64>().with_context(|| format!("CLADEFSD_TOKEN={s:?}")))
            .transpose()?
            .unwrap_or(1),
    );

    // Managed disk roots are exclusively locked per daemon (`disk.lock`), so never inherit the
    // run's shared daemon's `CLADEFSD_ROOTS` from the ambient environment (review #424, #2642).
    let roots: Vec<PathBuf> = match given_nonempty("CLADEFSD_ROOTS") {
        Some(raw) => std::env::split_paths(&raw).collect(),
        None => {
            let disk_root = disk_root_for(&test_setup.tmp_dir, name);
            fs::create_dir_all(&disk_root)?;
            vec![disk_root]
        }
    };
    cfg.disks = roots
        .iter()
        .cloned()
        .map(|path| cladefs::config::DiskEntryConfig {
            id: None,
            path,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: cladefs::config::PlacementSpec::ReadWrite,
            durable: false,
        })
        .collect();

    // Part cache: enabled by default unless explicitly cleared (`CLADEFSD_PART_CACHE=""`).
    // Part-cache shards always live under `<disk_root>/part-cache`; refuse a custom non-empty
    // per-daemon path rather than silently discarding it (review #424, #2643).
    let given_pc = given("CLADEFSD_PART_CACHE");
    if let Some(ref pc) = given_pc
        && !pc.is_empty()
    {
        let expected = (roots.len() == 1).then(|| roots[0].join("part-cache"));
        if expected.as_deref() != Some(Path::new(pc)) {
            anyhow::bail!(
                "CLADEFSD_PART_CACHE={pc:?} cannot point outside <disk_root>/part-cache; \
                 share the disk root via CLADEFSD_ROOTS instead"
            );
        }
    }
    let ours_pc = std::env::var_os("CLADEFSD_PART_CACHE");
    let explicit_empty_pc = given_pc.as_deref().is_some_and(|v| v.is_empty())
        || (given_pc.is_none() && ours_pc.as_deref().is_some_and(|v| v.is_empty()));
    cfg.disk.part_cache = !explicit_empty_pc;
    if let Some(raw) = lookup_str("CLADEFSD_PART_CACHE_BYTES") {
        cfg.disk.cache_cap = Some(
            cladefs::config::ByteSize::parse(&raw)
                .map_err(|e| anyhow::anyhow!("CLADEFSD_PART_CACHE_BYTES={raw:?}: {e}"))?,
        );
    }
    if let Some(raw) = lookup_str("CLADEFSD_DISK_HEADROOM") {
        cfg.disk.headroom = Some(
            cladefs::config::HeadroomSpec::parse(&raw)
                .map_err(|e| anyhow::anyhow!("CLADEFSD_DISK_HEADROOM={raw:?}: {e}"))?,
        );
    }
    if let Some(raw) = lookup_str("CLADEFSD_DISK_BYTES") {
        cfg.disk.cap = Some(
            cladefs::config::ByteSize::parse(&raw)
                .map_err(|e| anyhow::anyhow!("CLADEFSD_DISK_BYTES={raw:?}: {e}"))?,
        );
    }
    if let Some(ephemeral) = lookup_nonempty("CLADEFSD_EPHEMERAL") {
        cfg.disk.ephemeral_journal = Some(PathBuf::from(ephemeral));
    }

    let given_stats = env.iter().any(|(var, _)| *var == "CLADEFSD_STATS");
    if let Some(stats) = stats_file(given_stats, &test_setup.tmp_dir, name) {
        cfg.telemetry.stats_file = Some(stats);
    } else if let Some(stats) = given_nonempty("CLADEFSD_STATS") {
        cfg.telemetry.stats_file = Some(PathBuf::from(stats));
    }
    // Metrics listener addresses are per-daemon; never inherit the shared daemon's port.
    if let Some(metrics) = given_str("CLADEFSD_METRICS") {
        cfg.telemetry.metrics = Some(metrics);
    }
    if let Some(traces_dir) = lookup_nonempty("CLADEFSD_READ_TRACES") {
        cfg.telemetry.read_traces_dir = Some(PathBuf::from(traces_dir));
    }
    if let Some(upload_interval) = lookup_str("CLADEFSD_UPLOAD_INTERVAL") {
        cfg.bucket.upload_interval_secs = Some(upload_interval.parse()?);
    }
    if let Some(upload_mem) = lookup_str("CLADEFSD_UPLOAD_MEMORY") {
        cfg.bucket.upload_memory = Some(
            cladefs::config::ByteSize::parse(&upload_mem)
                .map_err(|e| anyhow::anyhow!("CLADEFSD_UPLOAD_MEMORY={upload_mem:?}: {e}"))?,
        );
    }
    if let Some(addr) = lookup_str("CLADEFSD_PEER_ADDRESS") {
        cfg.peers.address = Some(addr);
    }
    if given_str("CLADEFSD_PEER_LOOPBACK").as_deref() == Some("1") {
        let addr: std::net::SocketAddr =
            cfg.peers.address.as_deref().context("peer address")?.parse()?;
        anyhow::ensure!(addr.ip().is_loopback(), "test peers must bind loopback");
        cfg.peers.insecure_disable_mtls = true;
    }
    if let Some(peers) = lookup_str("CLADEFSD_PEERS") {
        cfg.peers.peers =
            peers.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
    }
    if let Some(tls) = lookup_nonempty("CLADEFSD_PEER_TLS") {
        cfg.peers.tls_dir = Some(PathBuf::from(tls));
    }
    if let Some(zstd) = lookup_str("CLADEFS_ZSTD_LEVEL") {
        cfg.bucket.zstd_level = Some(zstd.parse()?);
    }
    if let Some(threads) = lookup_str("CLADEFSD_PAGER_THREADS") {
        cfg.daemon.pager_threads = Some(threads.parse()?);
    }
    if let Some(threads) = lookup_str("CLADEFSD_BUCKET_THREADS") {
        cfg.bucket.threads = Some(threads.parse()?);
    }
    if let Some(kms) = lookup_str("CLADEFS_KMS") {
        cfg.kms.url = Some(kms);
    }
    if let Some(local) = lookup_str("CLADEFSD_KMS_LOCAL") {
        cfg.kms.allow_local = Some(local == "1");
    }
    if let Some(delegated) = lookup_str("CLADEFSD_VM_CGROUP_DELEGATED") {
        cfg.memory.vm_cgroup_delegated = Some(delegated == "1" || delegated == "true");
    }
    if let Some(headroom) = lookup_str("CLADEFSD_HEADROOM") {
        cfg.memory.headroom = Some(
            cladefs::config::ByteSize::parse(&headroom)
                .map_err(|e| anyhow::anyhow!("CLADEFSD_HEADROOM={headroom:?}: {e}"))?,
        );
    }
    if let Some(floor) =
        lookup_str("CLADEFSD_FLOOR").or_else(|| lookup_str("CLADEFSD_MEMORY_FLOOR"))
    {
        cfg.memory.floor = Some(
            cladefs::config::ByteSize::parse(&floor)
                .map_err(|e| anyhow::anyhow!("CLADEFSD_FLOOR={floor:?}: {e}"))?,
        );
    }
    if let Some((key, disk_private)) = lookup_str("CLADEFSD_DISK_PRIVATE_BYTES")
        .map(|v| ("CLADEFSD_DISK_PRIVATE_BYTES", v))
        .or_else(|| {
            lookup_str("CLADEFS_DISK_PRIVATE_BYTES").map(|v| ("CLADEFS_DISK_PRIVATE_BYTES", v))
        })
    {
        cfg.memory.disk_private_bytes = Some(
            cladefs::config::ByteSize::parse(&disk_private)
                .map_err(|e| anyhow::anyhow!("{key}={disk_private:?}: {e}"))?,
        );
    }

    let mut command = std::process::Command::new(bin);
    let fixed_by_run = || lookup_nonempty("CLADEFSD_MEMORY");
    match (memory, fixed_by_run()) {
        (Memory::Fixed(bytes), _) => {
            cfg.memory.bytes = Some(cladefs::config::ByteSize(bytes));
        }
        (Memory::Production, Some(raw)) => {
            let s = raw.to_string_lossy();
            cfg.memory.bytes = Some(
                cladefs::config::ByteSize::parse(&s)
                    .map_err(|e| anyhow::anyhow!("CLADEFSD_MEMORY={s:?}: {e}"))?,
            );
        }
        (Memory::Production, None) => {}
        // On Linux, always apply the simulated host's cgroup memory cap for `Memory::Host(bytes)`,
        // even when `CLADEFSD_MEMORY` fixes the daemon's slab cache size (review 884 #5196).
        #[cfg(target_os = "linux")]
        (Memory::Host(bytes), maybe_raw) => {
            if let Some(raw) = maybe_raw {
                let s = raw.to_string_lossy();
                cfg.memory.bytes = Some(
                    cladefs::config::ByteSize::parse(&s)
                        .map_err(|e| anyhow::anyhow!("CLADEFSD_MEMORY={s:?}: {e}"))?,
                );
            }
            crate::cgroups::Cgroup::new(name, Some(bytes))?.enter_on_exec(&mut command);
        }
        #[cfg(not(target_os = "linux"))]
        (Memory::Host(_), Some(raw)) => {
            let s = raw.to_string_lossy();
            cfg.memory.bytes = Some(
                cladefs::config::ByteSize::parse(&s)
                    .map_err(|e| anyhow::anyhow!("CLADEFSD_MEMORY={s:?}: {e}"))?,
            );
        }
        #[cfg(not(target_os = "linux"))]
        (Memory::Host(bytes), None) => {
            cfg.memory.bytes = Some(cladefs::config::ByteSize(bytes));
        }
    }
    let config_path = test_setup.tmp_dir.join(format!("{name}.toml"));
    fs::write(&config_path, cfg.to_toml_string().map_err(anyhow::Error::msg)?)?;
    command.args(["--config", config_path.to_str().context("config path utf-8")?]);
    // Forward remaining test/secret env vars (e.g. CLADEFS_BUCKET_LATENCY_MS, CLADEFS_MASTER_KEY,
    // AWS_*, FAILPOINTS).
    let mut daemon = command.envs(env.iter().copied()).stderr(log).spawn()?;
    let pid = daemon.id();
    let stop_on_err = |daemon: &mut std::process::Child| {
        let _ = daemon.kill();
        let _ = daemon.wait();
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = daemon.try_wait()? {
            return Err(anyhow::anyhow!("the daemon {name} exited early ({status})"));
        }
        // Wait for BOTH the VM socket and control socket before handing the VM socket to the
        // jail user (board 16725): even against older prebuilt daemons that bind the control
        // socket before the VM socket, polling control alone races ENOENT on `chown(socket)`.
        let vm_ready = match vm_socket_ready(socket) {
            Ok(ready) => ready,
            Err(err) => {
                stop_on_err(&mut daemon);
                return Err(anyhow::anyhow!("the daemon {name}: {err:#}"));
            }
        };
        match (vm_ready, control(socket)) {
            (true, Ok(_)) => {
                if let Err(err) = give_to_the_jail(socket) {
                    stop_on_err(&mut daemon);
                    return Err(err);
                }
                test_setup.register_cleanup_pid(pid);
                return Ok(daemon);
            }
            (_, _) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            (false, Ok(_)) => {
                stop_on_err(&mut daemon);
                return Err(anyhow::anyhow!(
                    "the daemon {name}: control socket answered, but VM socket {} never appeared",
                    socket.display()
                ));
            }
            (_, Err(err)) => {
                stop_on_err(&mut daemon);
                return Err(anyhow::anyhow!("the daemon {name}: {err:#}"));
            }
        }
    }
}

/// Whether `path` currently exists as a Unix domain socket (without following symlinks).
/// Returns `Ok(false)` while `path` is missing or not a socket; propagates other filesystem
/// inspection errors (such as `EACCES`, `ENOTDIR`, or `EIO`) immediately (review 880 #5128).
fn vm_socket_ready(path: &Path) -> anyhow::Result<bool> {
    use std::os::unix::fs::FileTypeExt as _;
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_socket()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("inspecting VM socket {}", path.display())),
    }
}

/// cladefs: the part cache a test's daemon `name` is given, in `dir`, the test's directory, as
/// production's daemon keeps one on the host's disk (`CLADEFSD_PART_CACHE`, doc-7), unless
/// `CLADEFSD_PART_CACHE` is said, `given` the daemon or `ours` this process, which it then takes as
/// it is, empty for none. Without one, a fork paged in what it inherited from the bucket a ranged
/// GET at a time: forked-dax 0.304 in the perf gate, 0.849 with it (TASK-164.12, GCE r790, r792).
#[cfg(test)]
fn part_cache(
    given: Option<&std::ffi::OsStr>,
    ours: Option<&std::ffi::OsStr>,
    dir: &Path,
    name: &str,
) -> Option<PathBuf> {
    (given.is_none() && ours.is_none()).then(|| dir.join(format!("{name}-cache")))
}

/// cladefs: the stats file a test's daemon `name` keeps what it did in, `<name>-stats.txt` in
/// `dir`, the test's directory, beside its log, unless `env` names one (`given`): what the run's
/// summary reads of each daemon, its downloads against its reads (scripts/guest_results.py,
/// TASK-165.12). Not this process's, which scripts/test-e2e.sh's own daemon alone has, its file the
/// run's.
fn stats_file(given: bool, dir: &Path, name: &str) -> Option<PathBuf> {
    (!given).then(|| dir.join(format!("{name}-stats.txt")))
}

/// Gives the extent daemon's socket at `socket`, its user's alone (TASK-155), to the user of the
/// jails Firecracker runs in, if it does: scripts/test-e2e.sh's CLADEFS_FIRECRACKER_JAIL. Each
/// jailed Firecracker here uses the default tenant's socket, as production's use a tenant's.
pub fn give_to_the_jail(socket: &Path) -> anyhow::Result<()> {
    let id = |name: &str| -> anyhow::Result<Option<u32>> {
        let Ok(value) = std::env::var(name) else { return Ok(None) };
        Ok(Some(value.parse().with_context(|| format!("{name} is not a number"))?))
    };
    if let (Some(uid), Some(gid)) = (id("CLADEFS_JAIL_UID")?, id("CLADEFS_JAIL_GID")?) {
        std::os::unix::fs::chown(socket, Some(uid), Some(gid))
            .with_context(|| format!("giving {} to the jail's user", socket.display()))?;
    }
    Ok(())
}

/// A client of the control API of the extent daemon whose VM socket is at `socket`: at its control
/// socket, beside it, `<socket>.control` for `<socket>.sock`, as cladefs's scripts/test-e2e.sh and
/// [`spawn_daemon`] place it.
pub fn control(socket: &Path) -> Result<cladefs::testing::Control, cladefs::Error> {
    cladefs::testing::Control::connect(socket.with_extension("control"))
}

/// The managed disk root [`spawn_daemon`] creates for daemon `name` under `dir`.
pub fn disk_root_for(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}-disk0"))
}

/// The first managed disk root configured for the run's shared extent daemon (`CLADEFSD_ROOTS`).
pub fn shared_disk_root() -> anyhow::Result<PathBuf> {
    let raw = std::env::var_os("CLADEFSD_ROOTS").context("CLADEFSD_ROOTS not set")?;
    std::env::split_paths(&raw)
        .find(|p| !p.as_os_str().is_empty())
        .context("CLADEFSD_ROOTS is empty")
}

/// The canonical on-disk directory a managed disk rooted at `disk_root` holds for `cell`.
pub fn cell_disk_path(disk_root: &Path, cell: cladefs::CellId) -> PathBuf {
    disk_root
        .join("cells")
        .join(base32_id::Padded(cell.tenant).to_string())
        .join(base32_id::Padded(cell.id).to_string())
}

/// cladefs: what a VM's memory backend persisted (board 14698): the memory cell, and the version
/// made of it, `/snapshot/create`'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedMemory {
    pub tenant: u64,
    pub cell: u64,
    pub version: u64,
    #[serde(default)]
    pub ephemeral: bool,
}

/// cladefs: a short path for VM `name`'s memory socket, as a socket's path is short: in the
/// temporary directory, which a jail binds.
pub fn memory_socket(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("cladefs-{}-{name}.mem", std::process::id()))
}

/// cladefs: a new memory cell of `capacity` bytes, the default tenant's, on the daemon at
/// `cladefsd`, served at `socket` as a booting VM's memory backend (board 14698): the cell.
pub fn serve_new_memory(
    cladefsd: &Path,
    capacity: u64,
    socket: &Path,
) -> anyhow::Result<cladefs::CellId> {
    serve_new_memory_kind(cladefsd, capacity, socket, false)
}

/// cladefs: a new ephemeral memory cell of `capacity` bytes, the default tenant's, on the daemon
/// at `cladefsd`, served at `socket` as a booting VM's memory backend: the cell.
pub fn serve_new_ephemeral_memory(
    cladefsd: &Path,
    capacity: u64,
    socket: &Path,
) -> anyhow::Result<cladefs::CellId> {
    serve_new_memory_kind(cladefsd, capacity, socket, true)
}

fn serve_new_memory_kind(
    cladefsd: &Path,
    capacity: u64,
    socket: &Path,
    ephemeral: bool,
) -> anyhow::Result<cladefs::CellId> {
    use cladefs::cladefsd::control::proto::{CellKind, CreateCellRequest};
    let control = control(cladefsd)?;
    let made = control.call(async |client| {
        let kind = CellKind::Memory.into();
        client
            .create_cell(CreateCellRequest { capacity, kind, ephemeral, ..Default::default() })
            .await
    })?;
    let cell = cladefs::CellId { tenant: made.tenant, id: made.cell };
    serve_memory(&control, cell, socket, &[])?;
    Ok(cell)
}

/// cladefs: serves an existing memory cell `cell` (for example, an ephemeral memory cell reopened
/// in place) on `cladefsd` at `socket`. Retries `EBUSY` briefly while a prior VM process that held
/// `cell` finishes closing.
pub fn serve_existing_memory(
    cladefsd: &Path,
    cell: cladefs::CellId,
    socket: &Path,
) -> anyhow::Result<()> {
    let control = control(cladefsd)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match serve_memory(&control, cell, socket, &[]) {
            Ok(()) => return Ok(()),
            Err(err)
                if err
                    .downcast_ref::<cladefs::Error>()
                    .is_some_and(|e| e.errno() == Some(cladefs::Errno::EBUSY))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
}

/// cladefs: a fork of the version `persisted` names, on the daemon at `cladefsd`, served at
/// `socket` as a restored VM's memory backend (board 14698): the fork.
pub fn serve_forked_memory(
    cladefsd: &Path,
    persisted: PersistedMemory,
    socket: &Path,
) -> anyhow::Result<cladefs::CellId> {
    serve_forked_memory_with_diffs(cladefsd, persisted, socket, &[])
}

/// cladefs: like [`serve_forked_memory`], forking the shared memory cell version into
/// `target_tenant` so a cross-tenant restored VM's pmem window matches its extent device's tenant.
pub fn serve_forked_memory_for_tenant(
    cladefsd: &Path,
    persisted: PersistedMemory,
    target_tenant: u64,
    socket: &Path,
) -> anyhow::Result<cladefs::CellId> {
    use cladefs::cladefsd::control::proto::ForkCellRequest;
    let control = control(cladefsd)?;
    let PersistedMemory { tenant, cell, version, .. } = persisted;
    let forked = control.call(async |client| {
        client
            .fork_cell(ForkCellRequest {
                version,
                tenant,
                cell,
                target_tenant: Some(target_tenant),
                ..Default::default()
            })
            .await
    })?;
    let fork = cladefs::CellId { tenant: forked.tenant, id: forked.cell };
    serve_memory(&control, fork, socket, &[])?;
    Ok(fork)
}

/// cladefs: a fork of the version `persisted` names, on the daemon at `cladefsd`, with sparse
/// Firecracker diff memory files `diff_files` overlaid oldest-to-newest before serving at `socket`.
pub fn serve_forked_memory_with_diffs(
    cladefsd: &Path,
    persisted: PersistedMemory,
    socket: &Path,
    diff_files: &[PathBuf],
) -> anyhow::Result<cladefs::CellId> {
    use cladefs::cladefsd::control::proto::ForkCellRequest;
    let control = control(cladefsd)?;
    let PersistedMemory { tenant, cell, version, .. } = persisted;
    let forked = control.call(async |client| {
        client.fork_cell(ForkCellRequest { version, tenant, cell, ..Default::default() }).await
    })?;
    let fork = cladefs::CellId { tenant: forked.tenant, id: forked.cell };
    serve_memory(&control, fork, socket, diff_files)?;
    Ok(fork)
}

/// cladefs: forks `persisted` into a new **ephemeral** memory cell on `cladefsd` and serves it at
/// `socket` as a restored VM's memory backend.
pub fn serve_ephemeral_forked_memory(
    cladefsd: &Path,
    persisted: PersistedMemory,
    socket: &Path,
) -> anyhow::Result<cladefs::CellId> {
    use cladefs::cladefsd::control::proto::ForkCellRequest;
    let control = control(cladefsd)?;
    let PersistedMemory { tenant, cell, version, .. } = persisted;
    #[allow(deprecated)]
    let forked = control.call(async |client| {
        client
            .fork_cell(ForkCellRequest {
                version,
                tenant,
                cell,
                ephemeral: true,
                ..Default::default()
            })
            .await
    })?;
    let fork = cladefs::CellId { tenant: forked.tenant, id: forked.cell };
    serve_memory(&control, fork, socket, &[])?;
    Ok(fork)
}

/// cladefs: serves `cell` as the memory of the VM process that connects to `socket`, given to the
/// jail's user if Firecracker runs in one (CLADEFS_JAIL_UID, CLADEFS_JAIL_GID).
fn serve_memory(
    control: &cladefs::testing::Control,
    cell: cladefs::CellId,
    socket: &Path,
    diff_files: &[PathBuf],
) -> anyhow::Result<()> {
    use cladefs::cladefsd::control::proto::ServeMemoryRequest;
    let (uid, gid) = crate::vm::jail_user()?.unzip();
    let socket = socket.to_str().context("a memory socket's path is UTF-8")?.to_owned();
    let diff_files: Vec<String> = diff_files
        .iter()
        .map(|p| p.to_str().context("a diff file's path is UTF-8").map(str::to_owned))
        .collect::<anyhow::Result<_>>()?;
    control.call(async |client| {
        let request = ServeMemoryRequest {
            tenant: cell.tenant,
            cell: cell.id,
            socket,
            uid,
            gid,
            diff_files,
            ..Default::default()
        };
        client.serve_memory(request).await
    })?;
    Ok(())
}

/// Creates a new disk cell of `capacity` bytes on the daemon at `cladefsd` (default tenant 0) and
/// returns its assigned [`cladefs::CellId`].
pub fn create_cell(cladefsd: &Path, capacity: u64) -> anyhow::Result<cladefs::CellId> {
    create_disk_cell(cladefsd, capacity)
}

/// Creates a new block-device disk cell (`CellKind::Disk`, `VIRTIO_EXTENT_F_DISK`) of `capacity`
/// bytes on the daemon at `cladefsd` (default tenant 0) and returns its assigned
/// [`cladefs::CellId`].
pub fn create_disk_cell(cladefsd: &Path, capacity: u64) -> anyhow::Result<cladefs::CellId> {
    create_cell_of(cladefsd, capacity, cladefs::cladefsd::control::proto::CellKind::Disk)
}

/// cladefs: creates a new SQLite cell (`CellKind::Sqlite`) of `capacity` bytes on the daemon at
/// `cladefsd` (default tenant 0), as a program on its host makes one to open through
/// `libsqlite_cladefs_ext.so`, and returns its assigned [`cladefs::CellId`].
pub fn create_sqlite_cell(cladefsd: &Path, capacity: u64) -> anyhow::Result<cladefs::CellId> {
    create_cell_of(cladefsd, capacity, cladefs::cladefsd::control::proto::CellKind::Sqlite)
}

/// A new cell of `kind` and `capacity` bytes on the daemon at `cladefsd`, of the default tenant.
fn create_cell_of(
    cladefsd: &Path,
    capacity: u64,
    kind: cladefs::cladefsd::control::proto::CellKind,
) -> anyhow::Result<cladefs::CellId> {
    use cladefs::cladefsd::control::proto::CreateCellRequest;
    let response = control(cladefsd)?.call(async |client| {
        client
            .create_cell(CreateCellRequest { capacity, kind: kind.into(), ..Default::default() })
            .await
    })?;
    Ok(cladefs::CellId { tenant: response.tenant, id: response.cell })
}

/// Creates a new standalone ephemeral block-device disk cell (`CellKind::Disk`, `ephemeral: true`)
/// of `capacity` bytes on the daemon at `cladefsd` (default tenant 0) and returns its assigned
/// [`cladefs::CellId`].
pub fn create_ephemeral_disk_cell(
    cladefsd: &Path,
    capacity: u64,
) -> anyhow::Result<cladefs::CellId> {
    use cladefs::cladefsd::control::proto::{CellKind, CreateCellRequest};
    #[allow(deprecated)]
    let response = control(cladefsd)?.call(async |client| {
        client
            .create_cell(CreateCellRequest {
                capacity,
                kind: CellKind::Disk.into(),
                ephemeral: true,
                ..Default::default()
            })
            .await
    })?;
    Ok(cladefs::CellId { tenant: response.tenant, id: response.cell })
}

/// Creates a new disk cell of `capacity` bytes on the shared `CLADEFSD` daemon, saves its cell ID
/// under `dir/<name>.cell`, and returns `(cell_id, canonical_on_disk_path)`.
pub fn create_shared_cell(
    dir: &Path,
    name: &str,
    capacity: u64,
) -> anyhow::Result<(cladefs::CellId, PathBuf)> {
    let cladefsd = PathBuf::from(std::env::var_os("CLADEFSD").context("CLADEFSD not set")?);
    let cell = create_cell(&cladefsd, capacity)?;
    save_cell_id(dir, name, cell)?;
    let path = cell_disk_path(&shared_disk_root()?, cell);
    Ok((cell, path))
}

/// Persists `cell` under `dir/<name>.cell` so `Test::check` can locate the cell on disk.
pub fn save_cell_id(dir: &Path, name: &str, cell: cladefs::CellId) -> anyhow::Result<()> {
    fs::write(dir.join(format!("{name}.cell")), cell.to_string())
        .with_context(|| format!("writing {name}.cell"))
}

/// Reads a cell ID previously persisted by [`save_cell_id`].
pub fn load_cell_id(dir: &Path, name: &str) -> anyhow::Result<cladefs::CellId> {
    let path = dir.join(format!("{name}.cell"));
    let text = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    text.trim().parse().map_err(|err: String| anyhow::anyhow!("{}: {err}", path.display()))
}

/// Locates the canonical on-disk path for a cell previously persisted via [`save_cell_id`] on the
/// run's shared `CLADEFSD` daemon, once the daemon has closed it ([`wait_closed`]): for a check to
/// read it, its VM process gone.
pub fn shared_cell_path(dir: &Path, name: &str) -> anyhow::Result<PathBuf> {
    let cell = load_cell_id(dir, name)?;
    let cladefsd = PathBuf::from(std::env::var_os("CLADEFSD").context("CLADEFSD not set")?);
    wait_closed(&cladefsd, cell)?;
    Ok(cell_disk_path(&shared_disk_root()?, cell))
}

/// cladefs: waits for the daemon at `cladefsd` to have closed `cell`, which a VM process had open,
/// as StatCell says: a cell its VM process let go of closes on the daemon's time, its commits,
/// returned to the guest once ordered, made durable as it closes, which takes seconds on a slow
/// disk. A daemon owns its cells' directories, which nothing else locks (board 14305): what reads
/// one behind its back waits so, or reads it as it was before its last commits (board 14456).
/// StatCell of a cell no VM process has open opens it, waiting for its close, and closes it again.
pub fn wait_closed(cladefsd: &Path, cell: cladefs::CellId) -> anyhow::Result<()> {
    use cladefs::cladefsd::control::proto::StatCellRequest;
    use std::time::{Duration, Instant};
    let control = control(cladefsd)?;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let stat = control.call(async |client| {
            client.stat_cell(StatCellRequest { tenant: cell.tenant, cell: cell.id }).await
        })?;
        if !stat.open {
            return Ok(());
        }
        anyhow::ensure!(Instant::now() < deadline, "the daemon still has cell {cell} open");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Copies the extent store at `from` to `to`, as [`copy_dir`] does, its directory taken in this
/// process: once no other process has it open, which the caller waits for ([`shared_cell_path`]).
/// Copied while the daemon held it, an upload's marker's `.new` file was renamed away between
/// listing it and copying it (TASK-129).
pub fn copy_cell_dir(from: &Path, to: &Path) -> anyhow::Result<()> {
    use local_cell::Dir;
    let dir =
        local_cell::HostDir::new(from).with_context(|| format!("opening {}", from.display()))?;
    dir.take().with_context(|| format!("taking {}", from.display()))?;
    let copied = copy_dir(from, to);
    dir.let_go();
    copied
}

/// Copies the directory `from` to `to`, which must not exist, with everything in it.
pub fn copy_dir(from: &Path, to: &Path) -> anyhow::Result<()> {
    create_dir(to).with_context(|| format!("creating {}", to.display()))?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)
                .with_context(|| format!("copying {}", entry.path().display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    /// TASK-330.4: a cgroup's limit and what reclaim can't take back of what it holds, its anon
    /// and shmem; none without a limit.
    #[test]
    fn a_cgroups_unreclaimable_memory_reads_from_its_files() {
        let stat = "anon 1000\nfile 9000\nkernel 5\nshmem 200\nfile_dirty 7\n";
        assert_eq!(unreclaimable("17179869184\n", stat), Some((17179869184, 1200)));
        assert_eq!(unreclaimable("max\n", stat), None);
    }

    /// TASK-330.4: a process's costs are its kernel's counts, its command's spaces and all.
    #[test]
    fn a_processs_costs_read_from_its_proc_files() {
        let io = "rchar: 10\nwchar: 20\nsyscr: 1\nsyscw: 2\nread_bytes: 4096\nwrite_bytes: 8192\n\
                  cancelled_write_bytes: 0\n";
        let status = "Name:\tcladefsd\nVmPeak:\t  900 kB\nVmHWM:\t    512 kB\nVmRSS:\t 400 kB\n";
        let stat = "42 (cladefsd) S 1 42 42 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 9 0";
        let costs = ProcessCosts::parse(io, status, stat, 100.0).unwrap();
        assert_eq!(costs, ProcessCosts { disk_written: 8192, peak_rss: 512 << 10, cpu_secs: 3.0 });
        assert_eq!(
            format!("{:#}", ProcessCosts::parse("rchar: 1\n", status, stat, 100.0).unwrap_err()),
            "no write_bytes"
        );
    }

    /// TASK-164.12: a test's daemon keeps a part cache of its own in the test's directory, as
    /// production's does, unless CLADEFSD_PART_CACHE is said, by the daemon's environment or this
    /// process's, which it takes as it is, empty for none.
    #[test]
    fn daemons_keep_a_part_cache_unless_told_otherwise() {
        let dir = Path::new("/tmp/case");
        let cache = |given: Option<&str>, ours: Option<&str>| {
            part_cache(given.map(OsStr::new), ours.map(OsStr::new), dir, "cladefsd")
        };
        assert_eq!(cache(None, None), Some(PathBuf::from("/tmp/case/cladefsd-cache")));
        assert_eq!(cache(Some(""), None), None);
        assert_eq!(cache(Some("/nvme/cache"), None), None);
        assert_eq!(cache(None, Some("")), None);
        assert_eq!(cache(None, Some("/nvme/cache")), None);
    }

    /// TASK-227: a case's DAX window is the host's memory, rounded down to 2 MiB, at most a
    /// window's 64 GiB, or CLADEFS_DAX_WINDOW_MIB's, unless it is a small window's, which stays so:
    /// fxfs-guest-checks-dax-small's window_filled failed in 64 GiB (GCE r886).
    #[test]
    fn windows_are_as_large_as_the_hosts_memory() {
        let host = |kib: u64| mem_total(&format!("MemTotal:       {kib} kB\nMemFree:  1 kB\n"));
        let (gib, mib) = (1 << 30, 1 << 20);
        let large = |kib| window_bytes(Window::Large, None, host(kib).unwrap()).unwrap();
        assert_eq!(large(32_853_144), 31 * gib + 338 * mib);
        assert_eq!(large(256 << 20), MAX_DAX_WINDOW);
        let small = Window::Small(64 * mib);
        assert_eq!(window_bytes(small, None, 32 * gib).unwrap(), 64 * mib);
        assert_eq!(window_bytes(small, Some("8192"), 32 * gib).unwrap(), 64 * mib);
        assert_eq!(window_bytes(Window::Large, Some("1024"), 32 * gib).unwrap(), gib);
        assert_eq!(window_bytes(Window::Large, Some(""), 4 * gib).unwrap(), 4 * gib);
        assert!(mem_total("MemFree: 1 kB\n").is_err());
    }

    /// TASK-165.12: a test's daemon keeps its stats beside its log, where the run's summary reads
    /// them, unless its environment names a file, as pgbench's daemons' does.
    #[test]
    fn daemons_keep_their_stats_beside_their_logs() {
        let dir = Path::new("/tmp/case");
        assert_eq!(
            stats_file(false, dir, "cladefsd"),
            Some(PathBuf::from("/tmp/case/cladefsd-stats.txt"))
        );
        assert_eq!(stats_file(true, dir, "cladefsd"), None);
    }

    #[test]
    fn vm_socket_ready_distinguishes_sockets_files_missing_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.sock");
        assert!(!vm_socket_ready(&missing).unwrap());

        let regular = dir.path().join("regular.sock");
        fs::write(&regular, b"not a socket").unwrap();
        assert!(!vm_socket_ready(&regular).unwrap());

        let not_a_dir = regular.join("child.sock");
        let err = vm_socket_ready(&not_a_dir).expect_err("ENOTDIR must propagate");
        assert!(format!("{err:#}").contains("inspecting VM socket"), "unexpected error: {err:#}");

        let sock = dir.path().join("live.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(vm_socket_ready(&sock).unwrap());
    }
}

/// Copies the image `from` to `to`, its holes kept: GNU cp's `--sparse=always` on Linux; on macOS a
/// clone of it (`cp -c`), which shares its blocks until either is written.
pub fn copy_sparse(from: &Path, to: &Path) -> anyhow::Result<()> {
    let sparse = if cfg!(target_os = "macos") { "-c" } else { "--sparse=always" };
    let status = std::process::Command::new("cp").arg(sparse).arg(from).arg(to).status()?;
    anyhow::ensure!(status.success(), "copying {} to {}: {status}", from.display(), to.display());
    Ok(())
}
