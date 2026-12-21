// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: FoundationDB's BUGGIFY (doc-24, TASK-685.12): code that may do something legal but
//! unusual, which the simulations have it do, to reach the states it leads to: a segment closed
//! early, an upload made before its interval, an upload of one part at a time. [`buggify!`] says
//! whether to, here.
//!
//! As FoundationDB has it, at two levels: a run of a simulation switches each site on or off once,
//! a quarter of them on (as `hash(seed, file, line)` says, so that a change elsewhere moves no
//! seed's sites), and an active site fires as often as its probability says, each time it is
//! asked, so that a run has a few sites misbehaving often rather than every one a little. A run
//! switches buggify on at all for four seeds in five ([`enable`]).
//!
//! Built normally, and in no simulation, it says no, a constant the compiler takes the site's
//! branch away with: production does what it always did.

/// Whether this site is to do its unusual thing now: in a simulation's run that switched buggify
/// on, if the run switched this site on, as often as `p` says (a quarter by default); never
/// otherwise.
#[macro_export]
macro_rules! buggify {
    () => {
        $crate::buggify!(0.25)
    };
    ($p:expr) => {
        $crate::buggify::fires(file!(), line!(), $p)
    };
}

/// Whether the site at `file:line` fires, as [`buggify!`] says: never, built normally.
#[cfg(not(any(test, feature = "testing", all(rewind_cov, target_os = "linux"))))]
#[inline(always)]
pub fn fires(_file: &'static str, _line: u32, _p: f64) -> bool {
    false
}

/// Whether the site at `file:line` fires, backed by RewindVM's `/dev/rewind-cov` BUGGIFY region
/// when built with `--config=rewind-sancov`.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn fires(file: &'static str, line: u32, p: f64) -> bool {
    rewind_cov_impl::buggify_at(file, line, p)
}

/// Whether the site at `file:line` fires, as [`buggify!`] says.
#[cfg(any(test, feature = "testing"))]
pub fn fires(file: &'static str, line: u32, p: f64) -> bool {
    RUN.with(|run| {
        let mut run = run.borrow_mut();
        let Some(run) = run.as_mut() else { return false };
        let seed = run.seed;
        let (on, asked, _fired) = run.sites.entry((file, line)).or_insert_with(|| {
            // One in four, as `hash(seed, file, line)` says.
            let enabled = mix(seed ^ mix(fnv(file) ^ u64::from(line))).is_multiple_of(4);
            (enabled, 0, 0)
        });
        *asked = asked.saturating_add(1);
        let enabled = *on;
        let hit = enabled && (run.next() as f64 / u64::MAX as f64) < p;
        if hit {
            let entry = run.sites.get_mut(&(file, line)).expect("inserted above");
            entry.2 = entry.2.saturating_add(1);
        }
        hit
    })
}

/// cladefs: a number below `bound` (at least 1), drawn from the run's own draws, as the seed says,
/// for a site that fired to say how much (how long to wait, board 14565): 0 outside a run that
/// switched buggify on. Built normally, 0, a constant.
#[cfg(not(any(test, feature = "testing", all(rewind_cov, target_os = "linux"))))]
#[inline(always)]
pub fn below(_bound: u64) -> u64 {
    0
}

/// Deterministic draw below `bound` backed by `/dev/rewind-cov`'s branch seed under `rewind-sancov`.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn below(bound: u64) -> u64 {
    rewind_cov_impl::below(bound)
}

/// cladefs: a number below `bound` (at least 1), drawn from the run's own draws, as the seed says,
/// for a site that fired to say how much (how long to wait, board 14565): 0 outside a run that
/// switched buggify on.
#[cfg(any(test, feature = "testing"))]
pub fn below(bound: u64) -> u64 {
    RUN.with(|run| run.borrow_mut().as_mut().map_or(0, |run| run.next() % bound.max(1)))
}

/// Counts a named coverage probe in `/dev/rewind-cov` (RewindVM) or in-process `fuzz_engine`
/// state feedback (MadSim/tests); zero-cost no-op in production builds.
#[cfg(not(any(test, feature = "testing", all(rewind_cov, target_os = "linux"))))]
#[inline(always)]
pub fn probe(_name: &str) {}

/// Counts a named coverage probe in `/dev/rewind-cov` (zero VM exits).
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn probe(name: &str) {
    rewind_cov_impl::probe(name);
}

/// Counts a named coverage probe for MadSim/test exploration feedback.
#[cfg(any(test, feature = "testing"))]
pub fn probe(name: &str) {
    PROBES.with(|p| {
        let mut p = p.borrow_mut();
        if let Some(count) = p.counts.get_mut(name) {
            *count = count.saturating_add(1);
        } else if p.counts.len() < 256 {
            p.counts.insert(name.to_owned(), 1);
        }
    });
}

/// Records the maximum `u64` value seen at a continuous progress probe (Antithesis
/// `guidance::maximize` / Falsum `MaxFrontier`); zero-cost no-op in production builds.
#[cfg(not(any(test, feature = "testing", all(rewind_cov, target_os = "linux"))))]
#[inline(always)]
pub fn probe_max(_name: &str, _value: u64) {}

/// Records the maximum `u64` value seen at a continuous progress probe in `/dev/rewind-cov`.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn probe_max(name: &str, value: u64) {
    rewind_cov_impl::probe_max(name, value);
}

/// Records the maximum `u64` value seen at a continuous progress probe for MadSim/test exploration.
#[cfg(any(test, feature = "testing"))]
pub fn probe_max(name: &str, value: u64) {
    if value == 0 {
        return;
    }
    PROBES.with(|p| {
        let mut p = p.borrow_mut();
        if let Some(peak) = p.max_values.get_mut(name) {
            if value > *peak {
                *peak = value;
            }
        } else if p.max_values.len() < 128 {
            p.max_values.insert(name.to_owned(), value);
        }
    });
}

/// Records an Antithesis-style `sometimes!(cond, id)` reachability goal; zero-cost no-op in
/// production builds.
#[cfg(not(any(test, feature = "testing", all(rewind_cov, target_os = "linux"))))]
#[inline(always)]
pub fn sometimes(_id: &'static str, _cond: bool) {}

/// Records an Antithesis-style `sometimes!(cond, id)` reachability goal under RewindVM.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn sometimes(id: &'static str, cond: bool) {
    if cond {
        rewind_cov_impl::probe(id);
    }
}

/// Records an Antithesis-style `sometimes!(cond, id)` reachability goal for MadSim/test fuzzing.
#[cfg(any(test, feature = "testing"))]
pub fn sometimes(id: &'static str, cond: bool) {
    PROBES.with(|p| {
        let mut p = p.borrow_mut();
        let entry = p.sometimes.entry(id).or_insert((false, false));
        entry.0 = true;
        if cond {
            entry.1 = true;
        }
    });
}

/// Reports a hard property violation to RewindVM's `/dev/rewind` device (and logs it).
#[cfg(not(all(rewind_cov, target_os = "linux")))]
#[inline(always)]
pub fn always_fail(_id: &str, _msg: &str) {}

/// Reports a hard property violation to RewindVM's `/dev/rewind` device so `rewind cluster explore`
/// immediately stops and minimizes the failing lineage.
#[cfg(all(rewind_cov, target_os = "linux"))]
pub fn always_fail(id: &str, msg: &str) {
    rewind_cov_impl::sdk_line("always fail", id, msg);
}

/// RewindVM-only named fault injection point (`--config=rewind-sancov` on Linux, outside tests).
/// Returns `false` as a compile-time constant in production and in unit/madsim tests so zero
/// existing tests are disturbed.
#[macro_export]
macro_rules! buggify_fault {
    ($name:expr) => {
        $crate::buggify::fires_named($name, 0.15)
    };
    ($name:expr, $p:expr) => {
        $crate::buggify::fires_named($name, $p)
    };
}

/// Whether the named RewindVM fault site `name` fires: never outside `--config=rewind-sancov` on
/// Linux, and never in unit/madsim tests.
#[cfg(not(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing")))))]
#[inline(always)]
pub fn fires_named(_name: &str, _p: f64) -> bool {
    false
}

/// Whether the named RewindVM fault site `name` fires, backed by `/dev/rewind-cov`'s site table
/// when built with `--config=rewind-sancov` on Linux outside tests.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn fires_named(name: &str, p: f64) -> bool {
    rewind_cov_impl::buggify_named(name, p)
}

/// Async scheduling perturbation seam active only under `--config=rewind-sancov` on Linux outside
/// tests; compiles to a zero-cost no-op in production and in unit/madsim tests.
#[cfg(not(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing")))))]
#[inline(always)]
pub async fn maybe_yield(_name: &'static str) {}

/// Async scheduling perturbation seam: yields the current Tokio task when RewindVM BUGGIFY
/// activates and fires `name`.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub async fn maybe_yield(name: &'static str) {
    if fires_named(name, 0.25) {
        tokio::task::yield_now().await;
    }
}

/// Synchronous scheduling perturbation seam active only under `--config=rewind-sancov` on Linux
/// outside tests; compiles to a zero-cost no-op in production and in unit/madsim tests.
#[cfg(not(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing")))))]
#[inline(always)]
pub fn maybe_yield_sync(_name: &'static str) {}

/// Synchronous scheduling perturbation seam: yields the current OS thread when RewindVM BUGGIFY
/// activates and fires `name`.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn maybe_yield_sync(name: &'static str) {
    if fires_named(name, 0.25) {
        std::thread::yield_now();
    }
}

/// Maximum `buggify::hold` duration under RewindVM (`--config=rewind-sancov` outside tests): long
/// enough to reorder concurrent requests and trigger races without causing 45-second wall timeouts.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
const REWIND_MAX_HOLD: std::time::Duration = std::time::Duration::from_millis(50);

/// cladefs: waits a while, up to `most` of the clock's time, as the run's draws say ([`below`]), for
/// a site that fired: a request held back, as a slow network or a paused process holds it, so that
/// what races it lands first. Nothing is sent, nor any lock held, while it waits, so a request its
/// caller drops meanwhile never lands. Built normally no site fires, and none waits; nor does one
/// on an executor with no clock, as local_cell::sim's, whose scheduler holds requests itself.
pub async fn hold(most: std::time::Duration) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    #[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
    let most = most.min(REWIND_MAX_HOLD);
    let millis = u64::try_from(most.as_millis()).unwrap_or(u64::MAX);
    tokio::time::sleep(std::time::Duration::from_millis(below(millis))).await;
}

/// cladefs: notes that the code did what none may, `what`, as FoundationDB's simulation fails a run
/// on any event of severity error (board 14565): a writer stopped finding what its cell needs gone
/// or corrupt, which no fault the simulations make may cause, only a rule of the protocol broken.
/// The simulation's checker reads them ([`violations`]). Built normally, nothing: production logs
/// what it found, as it always did.
#[cfg(not(any(test, feature = "testing", all(rewind_cov, target_os = "linux"))))]
#[inline(always)]
pub fn violated(_what: impl FnOnce() -> String) {}

/// Reports protocol violations straight to RewindVM's `/dev/rewind` under `--config=rewind-sancov`.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub fn violated(what: impl FnOnce() -> String) {
    let msg = what();
    log::error!("BUGGIFY VIOLATION: {msg}");
    rewind_cov_impl::sdk_line("unreachable", "cladefs_violated", &msg);
}

/// cladefs: notes that the code did what none may, `what`, as FoundationDB's simulation fails a run
/// on any event of severity error (board 14565), for the simulation's checker ([`violations`]).
#[cfg(any(test, feature = "testing"))]
pub fn violated(what: impl FnOnce() -> String) {
    VIOLATIONS.with(|violations| violations.borrow_mut().push(what()));
}

/// cladefs: what this thread's code did that none may since it was last asked ([`violated`]), in
/// the order it did them, taken.
#[cfg(any(test, feature = "testing"))]
pub fn violations() -> Vec<String> {
    VIOLATIONS.with(|violations| std::mem::take(&mut *violations.borrow_mut()))
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    // per thread: drained after each simulation step/run.
    static VIOLATIONS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    // per thread: drained into `fuzz_engine::StateTrace` after each simulation step/run.
    static PROBES: std::cell::RefCell<ProbeStore> = std::cell::RefCell::new(ProbeStore::default());
}

#[cfg(any(test, feature = "testing"))]
#[derive(Default)]
struct ProbeStore {
    counts: std::collections::BTreeMap<String, u64>,
    max_values: std::collections::BTreeMap<String, u64>,
    sometimes: std::collections::BTreeMap<&'static str, (bool, bool)>,
}

/// Drains all `probe`, `probe_max`, and `sometimes` observations recorded on this thread since
/// the last drain (for feeding into `fuzz_engine::StateTrace`).
#[cfg(any(test, feature = "testing"))]
pub fn drain_guidance() -> (Vec<(String, u64)>, Vec<(String, u64)>, Vec<(&'static str, bool, bool)>)
{
    PROBES.with(|p| {
        let mut p = p.borrow_mut();
        let counts = std::mem::take(&mut p.counts).into_iter().collect();
        let max_values = std::mem::take(&mut p.max_values).into_iter().collect();
        let sometimes = std::mem::take(&mut p.sometimes)
            .into_iter()
            .map(|(id, (r, pass))| (id, r, pass))
            .collect();
        (counts, max_values, sometimes)
    })
}

#[cfg(any(test, feature = "testing"))]
struct Run {
    seed: u64,
    /// The sites asked about: `(enabled_for_run, asked_count, fired_count)`.
    sites: std::collections::BTreeMap<(&'static str, u32), (bool, u64, u64)>,
    state: u64,
}

#[cfg(any(test, feature = "testing"))]
impl Run {
    /// The next of the run's draws: SplitMix64, from its seed.
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        mix(self.state)
    }
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    static RUN: std::cell::RefCell<Option<Run>> = const { std::cell::RefCell::new(None) };
}

/// Has this thread's simulation run of `seed` buggify, if the seed says so (four in five): its
/// sites switched on and fired as the seed says, whatever ran on the thread before. Whether it
/// did.
#[cfg(any(test, feature = "testing"))]
pub fn enable(seed: u64) -> bool {
    let on = !mix(seed ^ 0xb066_1f1e).is_multiple_of(5);
    RUN.with(|run| {
        let state = mix(seed ^ 0x5eed);
        *run.borrow_mut() = on.then(|| Run { seed, sites: Default::default(), state });
    });
    on
}

/// Has this thread's code buggify nothing, as built normally.
#[cfg(any(test, feature = "testing"))]
pub fn disable() {
    RUN.with(|run| *run.borrow_mut() = None);
}

/// The sites this thread's run has asked about so far, and whether it switched each on: what a
/// failing seed's description says.
#[cfg(any(test, feature = "testing"))]
pub fn sites() -> Vec<String> {
    RUN.with(|run| match &*run.borrow() {
        None => vec!["buggify off".to_owned()],
        Some(run) => (run.sites.iter())
            .map(|((file, line), (on, _, _))| {
                format!("{file}:{line} {}", if *on { "on" } else { "off" })
            })
            .collect(),
    })
}

/// Per-site `(asked, fired)` counts for the current thread's simulation run.
#[cfg(any(test, feature = "testing"))]
pub fn site_counts() -> Vec<((&'static str, u32), u64, u64)> {
    RUN.with(|run| match &*run.borrow() {
        None => Vec::new(),
        Some(run) => run
            .sites
            .iter()
            .map(|(&(file, line), &(_, asked, fired))| ((file, line), asked, fired))
            .collect(),
    })
}

/// SplitMix64's finalizer: a seed's bits spread over the whole word.
#[cfg(any(test, feature = "testing"))]
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// FNV-1a of `text`: a file's name as a number, the same on every host and build.
#[cfg(any(test, feature = "testing"))]
fn fnv(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(all(rewind_cov, target_os = "linux"))]
mod rewind_cov_impl {
    use std::ffi::{c_int, c_long, c_void};
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};

    const DEVICE: &str = "/dev/rewind-cov";
    const SDK_DEVICE: &str = "/dev/rewind";
    const SIZE: usize = 4 << 20;
    const CONTROL_LEN: usize = 0x28000;
    const MAGIC: u32 = u32::from_le_bytes(*b"RCOV");
    const VERSION: u32 = 3;
    const BUGGIFY_ENABLED: usize = 8;
    const BUGGIFY_ACTIVATE_PPM: usize = 12;
    const BUGGIFY_FIRE_PPM: usize = 16;
    const BUGGIFY_SEED: usize = 24;
    const NAMES_USED: usize = 32;
    const SITES_FULL: usize = 36;
    const NAMES_FULL: usize = 40;
    const SANCOV_MODULES: usize = 44;
    const SANCOV_PARTIAL: usize = 48;
    const SANCOV_LOST: usize = 56;
    const COUNTERS_USED: usize = 64;
    const MODULES_FULL: usize = 68;
    const NOW_NS: usize = 72;
    const EVENTS_USED: usize = 80;
    const MODULES_OFFSET: usize = 0x800;
    const MODULE_SIZE: usize = 32;
    const MODULES: usize = 64;
    const MOD_OFFSET: usize = 8;
    const MOD_LEN: usize = 12;
    const MOD_STATE: usize = 16;
    const MODULE_CLAIMING: u32 = 0;
    const MODULE_READY: u32 = 1;
    const MODULE_NO_ROOM: u32 = 2;
    const SITES_OFFSET: usize = 0x1000;
    const SITE_SIZE: usize = 32;
    const SITES: usize = 1024;
    const NAMES_OFFSET: usize = 0x9000;
    const NAMES_LEN: usize = 0x7000;
    const EVENTS_OFFSET: usize = 0x10000;
    const EVENT_SIZE: usize = 24;
    const EVENTS: u32 = 4096;
    const EV_HASH: usize = 0;
    const EV_TIME: usize = 8;
    const EV_BUCKET: usize = 16;
    const COUNTERS_OFFSET: usize = CONTROL_LEN;
    const COUNTERS_LEN: usize = SIZE - CONTROL_LEN;
    const SITE_NAME_OFF: usize = 8;
    const SITE_NAME_LEN: usize = 12;
    const SITE_KIND: usize = 14;
    const SITE_STATE: usize = 15;
    const SITE_CALLS: usize = 16;
    const SITE_HITS: usize = 24;
    const KIND_PROBE: u8 = 1;
    const KIND_BUGGIFY: u8 = 2;
    const KIND_MAX: u8 = 4;
    const MAX_HASH_SALT: u64 = 0x4d41_585f_5052_4f42;
    const STATE_UNDRAWN: u8 = 0;
    const STATE_INACTIVE: u8 = 1;
    const STATE_ACTIVE: u8 = 2;
    const NO_NAME: u32 = u32::MAX;

    const PROT_READ: c_int = 1;
    const PROT_WRITE: c_int = 2;
    const MAP_SHARED: c_int = 1;
    const MAP_FIXED: c_int = 0x10;
    const SC_PAGESIZE: c_int = 30;
    const SEEK_SET: i16 = 0;
    const F_WRLCK: i16 = 1;
    const F_UNLCK: i16 = 2;
    const F_SETLK: c_int = 6;
    const F_SETLKW: c_int = 7;

    #[repr(C)]
    struct Flock {
        l_type: i16,
        l_whence: i16,
        l_start: i64,
        l_len: i64,
        l_pid: i32,
    }

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            off: i64,
        ) -> *mut c_void;
        fn sysconf(name: c_int) -> c_long;
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    }

    #[derive(Clone, Copy)]
    struct Region(*mut u8);

    // SAFETY: `/dev/rewind-cov` is a process-lifetime shared mapping accessed solely via atomics.
    unsafe impl Send for Region {}
    // SAFETY: `/dev/rewind-cov` is a process-lifetime shared mapping accessed solely via atomics.
    unsafe impl Sync for Region {}

    impl Region {
        fn at<T>(self, off: usize) -> &'static T {
            // SAFETY: Every offset passed by this module is in bounds of `CONTROL_LEN` and aligned
            // for `T`, and the shared mapping remains live for the lifetime of the process.
            unsafe { &*self.0.add(off).cast::<T>() }
        }
        fn u32(self, off: usize) -> &'static AtomicU32 {
            self.at(off)
        }
        fn u64(self, off: usize) -> &'static AtomicU64 {
            self.at(off)
        }
        fn u8(self, off: usize) -> &'static AtomicU8 {
            self.at(off)
        }
    }

    /// Touch every 4 KiB page of `[ptr, ptr + len)` with a no-op atomic write (`fetch_or(0)`)
    /// before any read touches the mapping (board 16111).
    ///
    /// On Linux 7.2 aarch64 under HVF (`virtiofs dax=always`), reading an unfaulted
    /// `/dev/rewind-cov` page first installs a clean RO DAX PTE whose subsequent write traps into
    /// `fuse_dax_pfn_mkwrite` and livelocks. `madvise(MADV_POPULATE_WRITE)` aborts with `EFAULT`
    /// on page 0 because Linux GUP rejects struct-page-less `virtiofs` DAX BAR PFNs, leaving
    /// pages `1..` unfaulted. Direct atomic writes take hardware write-translation faults
    /// (`FAULT_FLAG_WRITE`) on every page and install writable DAX PTEs up front.
    ///
    /// # Safety
    /// `[ptr, ptr + len)` must be a valid readable and writable mapping.
    unsafe fn prefault_writable(ptr: *mut u8, len: usize) {
        let mut off = 0usize;
        while off < len {
            // SAFETY: Caller guarantees `[ptr, ptr + len)` is a valid RW mapping and `off < len`.
            unsafe { &*ptr.add(off).cast::<AtomicU8>() }.fetch_or(0, Ordering::Relaxed);
            off += 4096;
        }
    }

    fn map_region() -> Option<Region> {
        // RewindVM coverage device sits outside the simulation (real guest Linux `/dev/rewind-cov`);
        // when absent outside RewindVM, return None and disable coverage instrumentation cleanly.
        let file = std::fs::OpenOptions::new().read(true).write(true).open(DEVICE).ok()?;
        // SAFETY: Fresh shared mapping of `/dev/rewind-cov` with kernel-chosen address.
        let p = unsafe {
            mmap(
                std::ptr::null_mut(),
                CONTROL_LEN,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if p as isize == -1 {
            return None;
        }
        // SAFETY: `[p, p + CONTROL_LEN)` is the valid RW shared mapping just returned by `mmap`.
        unsafe { prefault_writable(p.cast(), CONTROL_LEN) };
        let r = Region(p.cast());
        (r.u32(0).load(Ordering::Acquire) == MAGIC && r.u32(4).load(Ordering::Acquire) == VERSION)
            .then_some(r)
    }

    fn region() -> Option<Region> {
        // One process-wide `/dev/rewind-cov` mapping per guest OS process (outside the simulation).
        static REGION: OnceLock<Option<Region>> = OnceLock::new();
        *REGION.get_or_init(map_region)
    }

    fn hash_bytes(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        if h == 0 { 1 } else { h }
    }

    fn draw(seed: u64, hash: u64, call: u64) -> u64 {
        let mut z = seed ^ hash ^ call.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bucket(count: u64) -> u8 {
        match count {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            4..=7 => 8,
            8..=15 => 16,
            16..=31 => 32,
            32..=127 => 64,
            _ => 128,
        }
    }

    fn log_event(r: Region, hash: u64, b: u8) {
        let i = r.u32(EVENTS_USED).fetch_add(1, Ordering::Relaxed);
        if i >= EVENTS {
            return;
        }
        let e = EVENTS_OFFSET + (i as usize) * EVENT_SIZE;
        let now = r.u64(NOW_NS).load(Ordering::Relaxed);
        r.u64(e + EV_TIME).store(now, Ordering::Relaxed);
        r.u8(e + EV_BUCKET).store(b, Ordering::Relaxed);
        r.u64(e + EV_HASH).store(hash, Ordering::Release);
    }

    fn store_name(r: Region, e: usize, name: &str) {
        let len = name.len().min(0xffff);
        let at = r.u32(NAMES_USED).fetch_add(len as u32, Ordering::Relaxed) as usize;
        let off = if at <= NAMES_LEN && len <= NAMES_LEN - at {
            for (i, b) in name.as_bytes()[..len].iter().enumerate() {
                r.u8(NAMES_OFFSET + at + i).store(*b, Ordering::Relaxed);
            }
            at as u32
        } else {
            r.u32(NAMES_FULL).fetch_add(1, Ordering::Relaxed);
            NO_NAME
        };
        let len16 = len as u16;
        r.u8(e + SITE_NAME_LEN).store(len16 as u8, Ordering::Relaxed);
        r.u8(e + SITE_NAME_LEN + 1).store((len16 >> 8) as u8, Ordering::Relaxed);
        r.u32(e + SITE_NAME_OFF).store(off, Ordering::Release);
    }

    fn find(r: Region, hash: u64, name: &str, kind: u8) -> Option<usize> {
        let start = (hash as usize) % SITES;
        for i in 0..SITES {
            let e = SITES_OFFSET + ((start + i) % SITES) * SITE_SIZE;
            let slot = r.u64(e);
            let mut h = slot.load(Ordering::Acquire);
            if h == 0 {
                match slot.compare_exchange(0, hash, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => store_name(r, e, name),
                    Err(now) => h = now,
                }
            }
            if h == 0 || h == hash {
                r.u8(e + SITE_KIND).fetch_or(kind, Ordering::Relaxed);
                return Some(e);
            }
        }
        r.u32(SITES_FULL).fetch_add(1, Ordering::Relaxed);
        None
    }

    pub fn probe(name: &str) {
        let Some(r) = region() else {
            return;
        };
        let hash = hash_bytes(name.as_bytes());
        let Some(e) = find(r, hash, name, KIND_PROBE) else {
            return;
        };
        let was = r.u64(e + SITE_HITS).fetch_add(1, Ordering::Relaxed);
        let b = bucket(was + 1);
        if b != bucket(was) {
            log_event(r, hash, b);
        }
    }

    pub fn probe_max(name: &str, value: u64) {
        let Some(r) = region() else {
            return;
        };
        let mut hash = hash_bytes(name.as_bytes()) ^ MAX_HASH_SALT;
        if hash == 0 {
            hash = 1;
        }
        let Some(e) = find(r, hash, name, KIND_MAX) else {
            return;
        };
        let hits = r.u64(e + SITE_HITS);
        let cur = hits.load(Ordering::Relaxed);
        if value > cur {
            let prev = hits.fetch_max(value, Ordering::Relaxed);
            if value > prev {
                let now = r.u64(NOW_NS).load(Ordering::Relaxed);
                r.u64(e + SITE_CALLS).store(now, Ordering::Relaxed);
                r.u8(e + SITE_STATE).store(1, Ordering::Release);
            }
        } else if cur == 0 {
            let state = r.u8(e + SITE_STATE);
            // Relaxed on CAS failure: the value is not inspected and another thread already marked it.
            if state.load(Ordering::Acquire) == 0
                && state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed).is_ok()
            {
                let now = r.u64(NOW_NS).load(Ordering::Relaxed);
                r.u64(e + SITE_CALLS).store(now, Ordering::Relaxed);
            }
        }
    }

    #[cfg(not(any(test, feature = "testing")))]
    fn buggify_with(r: Region, name: &str, p: f64) -> bool {
        let hash = hash_bytes(name.as_bytes());
        let Some(e) = find(r, hash, name, KIND_BUGGIFY) else {
            return false;
        };
        let seed = r.u64(BUGGIFY_SEED).load(Ordering::Relaxed);
        let state = r.u8(e + SITE_STATE);
        let mut s = state.load(Ordering::Acquire);
        if s == STATE_UNDRAWN {
            let activate = r.u32(BUGGIFY_ACTIVATE_PPM).load(Ordering::Relaxed);
            let drawn = if draw(seed, hash, 0) % 1_000_000 < u64::from(activate) {
                STATE_ACTIVE
            } else {
                STATE_INACTIVE
            };
            s = match state.compare_exchange(
                STATE_UNDRAWN,
                drawn,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => drawn,
                Err(now) => now,
            };
        }
        if s != STATE_ACTIVE {
            return false;
        }
        let call = r.u64(e + SITE_CALLS).fetch_add(1, Ordering::Relaxed) + 1;
        let ppm = if p >= 0.0 {
            (p.min(1.0) * 1_000_000.0 + 0.5) as u32
        } else {
            r.u32(BUGGIFY_FIRE_PPM).load(Ordering::Relaxed)
        };
        draw(seed, hash, call) % 1_000_000 < u64::from(ppm)
    }

    #[cfg(not(any(test, feature = "testing")))]
    pub fn buggify_at(file: &'static str, line: u32, p: f64) -> bool {
        let Some(r) = region() else {
            return false;
        };
        if r.u32(BUGGIFY_ENABLED).load(Ordering::Acquire) == 0 {
            return false;
        }
        let name = format!("{file}:{line}");
        buggify_with(r, &name, p)
    }

    #[cfg(not(any(test, feature = "testing")))]
    pub fn buggify_named(name: &str, p: f64) -> bool {
        let Some(r) = region() else {
            return false;
        };
        if r.u32(BUGGIFY_ENABLED).load(Ordering::Acquire) == 0 {
            return false;
        }
        buggify_with(r, name, p)
    }

    pub fn below(bound: u64) -> u64 {
        // Per-process monotonic draw counter for guest BUGGIFY draws (outside the simulation).
        static BELOW_CALL: AtomicU64 = AtomicU64::new(0);
        let Some(r) = region() else {
            return 0;
        };
        if r.u32(BUGGIFY_ENABLED).load(Ordering::Acquire) == 0 {
            return 0;
        }
        let seed = r.u64(BUGGIFY_SEED).load(Ordering::Relaxed);
        let call = BELOW_CALL.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        draw(seed, 0xb066_1f1e_0000_0001, call) % bound.max(1)
    }

    pub fn sdk_line(kind: &str, id: &str, msg: &str) {
        let clean = msg.replace(['\n', '\r'], " ");
        let line = format!("rewind-sdk 1 {kind} {id} {clean}\n");
        // RewindVM host channel `/dev/rewind` sits outside the simulation; ignore if absent.
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(SDK_DEVICE) {
            // Best-effort diagnostic write to `/dev/rewind` when running inside RewindVM.
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn parse_hex_at(bytes: &[u8], mut pos: usize) -> Option<(u64, usize)> {
        let start = pos;
        let mut v: u64 = 0;
        while pos < bytes.len() {
            let d = match bytes[pos] {
                b'0'..=b'9' => u64::from(bytes[pos] - b'0'),
                b'a'..=b'f' => u64::from(bytes[pos] - b'a' + 10),
                b'A'..=b'F' => u64::from(bytes[pos] - b'A' + 10),
                _ => break,
            };
            v = (v << 4) | d;
            pos += 1;
        }
        if pos == start { None } else { Some((v, pos)) }
    }

    fn skip_ws_required(bytes: &[u8], mut pos: usize) -> Option<usize> {
        let start = pos;
        while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
            pos += 1;
        }
        if pos == start { None } else { Some(pos) }
    }

    fn skip_token_required(bytes: &[u8], mut pos: usize) -> Option<usize> {
        let start = pos;
        while pos < bytes.len() && bytes[pos] != b' ' && bytes[pos] != b'\t' {
            pos += 1;
        }
        if pos == start { None } else { Some(pos) }
    }

    fn parse_maps_line(line: &str) -> Option<(u64, u64, u64, &str)> {
        let bytes = line.as_bytes();
        let (map_start, pos) = parse_hex_at(bytes, 0)?;
        if bytes.get(pos) != Some(&b'-') {
            return None;
        }
        let (map_end, pos) = parse_hex_at(bytes, pos + 1)?;
        let pos = skip_ws_required(bytes, pos)?;
        let pos = skip_token_required(bytes, pos)?;
        let pos = skip_ws_required(bytes, pos)?;
        let (map_off, pos) = parse_hex_at(bytes, pos)?;
        let pos = skip_ws_required(bytes, pos)?;
        let pos = skip_token_required(bytes, pos)?;
        let pos = skip_ws_required(bytes, pos)?;
        let mut pos = skip_token_required(bytes, pos)?;
        while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
            pos += 1;
        }
        Some((map_start, map_end, map_off, &line[pos..]))
    }

    fn resolve_dso_in_maps(maps: &str, addr: usize) -> Option<(&str, u64)> {
        let addr = addr as u64;
        let mut prev: Option<(u64, u64, u64, &str)> = None;
        for raw_line in maps.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let Some((map_start, map_end, map_off, path)) = parse_maps_line(line) else {
                prev = None;
                continue;
            };
            if addr >= map_start && addr < map_end {
                if path.starts_with('/') {
                    return Some((path, map_off.wrapping_add(addr - map_start)));
                }
                if path.is_empty()
                    && let Some((prev_start, prev_end, prev_off, prev_path)) = prev
                    && map_start == prev_end
                {
                    return Some((prev_path, prev_off.wrapping_add(addr - prev_start)));
                }
                return None;
            }
            if path.starts_with('/') {
                prev = Some((map_start, map_end, map_off, path));
            } else {
                prev = None;
            }
        }
        None
    }

    fn module_key(start_addr: usize, len: u64, n: u64) -> u64 {
        // Guest `/proc/self/*` inspection for SanCov module identity sits outside the simulation.
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
        let exe = std::fs::read_link("/proc/self/exe").unwrap_or_default();
        let key = match resolve_dso_in_maps(&maps, start_addr) {
            Some((dso_path, obj_off)) => draw(hash_bytes(dso_path.as_bytes()), len, obj_off),
            None => draw(hash_bytes(exe.as_os_str().as_encoded_bytes()), len, n),
        };
        if key == 0 { 1 } else { key }
    }

    fn module_lock(fd: c_int, l_type: i16) -> bool {
        let fl = Flock { l_type, l_whence: SEEK_SET, l_start: 1, l_len: 1, l_pid: 0 };
        let cmd = if l_type == F_UNLCK { F_SETLK } else { F_SETLKW };
        loop {
            // SAFETY: `fl` is a valid `struct flock` passed to POSIX `fcntl` on an open fd.
            let rc = unsafe { fcntl(fd, cmd, &fl) };
            if rc == 0 {
                return true;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return false;
            }
        }
    }

    fn finish_claim(r: Region, e: usize, len: u32) {
        let off = r.u32(COUNTERS_USED).fetch_add(len, Ordering::Relaxed);
        let fits =
            (off as usize) <= COUNTERS_LEN && (len as usize) <= COUNTERS_LEN - (off as usize);
        if !fits {
            r.u32(MODULES_FULL).fetch_add(1, Ordering::Relaxed);
        }
        r.u32(e + MOD_OFFSET).store(off, Ordering::Relaxed);
        r.u32(e + MOD_LEN).store(len, Ordering::Relaxed);
        r.u32(e + MOD_STATE)
            .store(if fits { MODULE_READY } else { MODULE_NO_ROOM }, Ordering::Release);
    }

    fn claim_module(r: Region, fd: c_int, key: u64, len: u32) -> Option<usize> {
        // Process-wide lock serializing `/dev/rewind-cov` module registration (outside the simulation).
        static MODULE_LOCK: Mutex<()> = Mutex::new(());
        let _guard = MODULE_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !module_lock(fd, F_WRLCK) {
            return None;
        }
        let mut found = None;
        for i in 0..MODULES {
            let e = MODULES_OFFSET + i * MODULE_SIZE;
            let slot = r.u64(e);
            let have = slot.load(Ordering::Acquire);
            if have == 0 {
                // Relaxed is sound: `module_lock` holds the exclusive byte-1 flock across processes
                // and `finish_claim` publishes `MOD_STATE` with Release before releasing the lock.
                slot.store(key, Ordering::Relaxed);
                finish_claim(r, e, len);
                found = Some(e);
                break;
            }
            if have == key {
                if r.u32(e + MOD_STATE).load(Ordering::Acquire) == MODULE_CLAIMING {
                    finish_claim(r, e, len);
                }
                found = Some(e);
                break;
            }
        }
        if found.is_none() {
            r.u32(MODULES_FULL).fetch_add(1, Ordering::Relaxed);
        }
        // Best-effort unlock of byte-1 advisory lock on `/dev/rewind-cov`.
        let _ = module_lock(fd, F_UNLCK);
        found
    }

    fn map_section(start: *mut u8, stop: *mut u8) {
        // Process-wide table of SanCov sections already mapped in this guest process (outside the simulation).
        static MAPPED: Mutex<Vec<usize>> = Mutex::new(Vec::new());
        if start >= stop {
            return;
        }
        // Allow harness helper processes (chaos agents, audit, CLI tools) to skip mapping their
        // own SanCov edge counters into `/dev/rewind-cov` while keeping probes and BUGGIFY
        // active via `region()`, so coverage guidance focuses purely on the SUT (`cladefsd`,
        // `cladefs-gc`) and avoids exhausting the `/dev/rewind-cov` counter arena.
        if std::env::var_os("CLADEFS_REWIND_NO_SANCOV").is_some_and(|v| v == "1") {
            return;
        }
        let Some(r) = region() else {
            return;
        };
        let n = {
            let mut mapped = MAPPED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if mapped.contains(&(start as usize)) || mapped.len() == MODULES {
                return;
            }
            mapped.push(start as usize);
            mapped.len() as u64 - 1
        };
        r.u32(SANCOV_MODULES).fetch_add(1, Ordering::Relaxed);
        // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
        let page = unsafe { sysconf(SC_PAGESIZE) } as usize;
        let (start, stop) = (start as usize, stop as usize);
        let first = start.next_multiple_of(page);
        let last = stop & !(page - 1);
        let mut lost = (stop - start) as u64;
        if first < last {
            lost = ((first - start) + (stop - last)) as u64;
            let len = (last - first) as u32;
            // RewindVM coverage device sits outside the simulation; if opening fails, counters stay
            // process-local and `SANCOV_LOST` records the unmapped bytes.
            let mapped =
                std::fs::OpenOptions::new().read(true).write(true).open(DEVICE).ok().is_some_and(
                    |file| {
                        let fd = file.as_raw_fd();
                        claim_module(r, fd, module_key(start, u64::from(len), n), len).is_some_and(
                            |e| {
                                if r.u32(e + MOD_STATE).load(Ordering::Acquire) != MODULE_READY
                                    || r.u32(e + MOD_LEN).load(Ordering::Relaxed) != len
                                {
                                    return false;
                                }
                                let off = r.u32(e + MOD_OFFSET).load(Ordering::Relaxed) as usize;
                                // SAFETY: `[first, last)` spans whole pages isolated by `rewind-cov.ld`
                                // holding only sanitizer counters, which we replace with `/dev/rewind-cov`.
                                let p = unsafe {
                                    mmap(
                                        first as *mut c_void,
                                        len as usize,
                                        PROT_READ | PROT_WRITE,
                                        MAP_SHARED | MAP_FIXED,
                                        fd,
                                        (COUNTERS_OFFSET + off) as i64,
                                    )
                                };
                                let ok = p as isize != -1;
                                if ok {
                                    // SAFETY: `[p, p + len)` is the valid RW mapping just created.
                                    unsafe { prefault_writable(p.cast(), len as usize) };
                                }
                                ok
                            },
                        )
                    },
                );
            if !mapped {
                lost = (stop - start) as u64;
            }
        }
        if lost > 0 {
            r.u32(SANCOV_PARTIAL).fetch_add(1, Ordering::Relaxed);
            r.u64(SANCOV_LOST).fetch_add(lost, Ordering::Relaxed);
        }
    }

    /// Compiler-invoked constructor registering the `__sancov_cntrs` 8-bit counter section.
    ///
    /// # Safety
    /// Called only by LLVM's `sancov` module constructor with `[start, stop)` delimiting the
    /// module's `__sancov_cntrs` section.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
        map_section(start, stop);
    }

    /// Compiler-invoked constructor registering the `__sancov_bools` section.
    ///
    /// # Safety
    /// Called only by LLVM's `sancov` module constructor with `[start, stop)` delimiting the
    /// module's `__sancov_bools` section.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __sanitizer_cov_bool_flag_init(start: *mut bool, stop: *mut bool) {
        map_section(start.cast(), stop.cast());
    }

    /// Compiler-invoked constructor for `__sancov_pcs` (kept in binary for offline naming).
    #[unsafe(no_mangle)]
    pub extern "C" fn __sanitizer_cov_pcs_init(_beg: *const usize, _end: *const usize) {}
}
