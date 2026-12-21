// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: each simulated host's disk, in memory, of `std::fs`'s calls (the crate's docs).
//!
//! A disk is a file system in memory ([`crate::mem`], the crash model the cells' own crash tests'
//! directories are too), from its root, `/`, a relative path taken from it: a host started again,
//! killed before, finds it as a crash left it ([`mem::Fs::crashed`]), corrupting what was written
//! since its files' last syncs, its locks of files gone. Its calls fail as the simulation's faults
//! say, besides ([`faults`]).

use crate::blocking::assert_may_block;
use crate::mem::{self, components, errno};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::watch;

/// The device every simulated disk is, as `stat` says.
const DEVICE: u64 = 0x5155;

/// Process-wide counts of simulated filesystem primitive calls performed by [`host_fs`](crate).
///
/// Each field counts simulated kernel-boundary primitives against `sim::Disk`:
/// - `reads`: `FileExt::read_at` (including `read_exact_at` / `Read::read`) and `read` (including
///   `read_to_string` and `copy`'s source read).
/// - `writes`: `FileExt::write_at` (including `write_all_at` / `Write::write`, `write`, and
///   `copy`'s destination write) and `punch_hole`.
/// - `syncs`: `File::sync_all` and `File::sync_data` (including the sync inside `sync_dir`).
/// - `meta`: `OpenOptions::open` (`File::open`/`create`/`create_new`, including the directory open
///   in `sync_dir` and file creation in `write`), `File::try_clone`, `File::set_len`,
///   `File::metadata` (including `allocated`, append-mode `Write`, and `Seek`), `data_ranges`,
///   `Flock::try_lock` / `Drop` (`flock`), `metadata` / `symlink_metadata` / `exists` / `is_dir` /
///   `is_file`, `create_dir` / `create_dir_all`, `remove_file` / `remove_dir` / `remove_dir_all`,
///   `rename`, `hard_link`, `read_dir` (which eagerly snapshots entries; subsequent `ReadDir::next`
///   and `DirEntry::{metadata,file_type}` reads are purely in-memory), and `canonicalize`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpCounts {
    pub reads: u64,
    pub writes: u64,
    pub syncs: u64,
    pub meta: u64,
}

impl OpCounts {
    /// Total simulated filesystem operations across all categories.
    pub fn total(self) -> u64 {
        self.reads + self.writes + self.syncs + self.meta
    }

    /// Operations performed since `before`.
    pub fn since(self, before: Self) -> Self {
        Self {
            reads: self.reads.saturating_sub(before.reads),
            writes: self.writes.saturating_sub(before.writes),
            syncs: self.syncs.saturating_sub(before.syncs),
            meta: self.meta.saturating_sub(before.meta),
        }
    }
}

// Process-wide telemetry counters of simulated disk operations (read by benchmarks only).
static OP_READS: AtomicU64 = AtomicU64::new(0);
// Process-wide telemetry counter.
static OP_WRITES: AtomicU64 = AtomicU64::new(0);
// Process-wide telemetry counter.
static OP_SYNCS: AtomicU64 = AtomicU64::new(0);
// Process-wide telemetry counter.
static OP_META: AtomicU64 = AtomicU64::new(0);

/// Returns cumulative process-wide counts of simulated filesystem operations.
pub fn op_counts() -> OpCounts {
    OpCounts {
        reads: OP_READS.load(Ordering::Relaxed),
        writes: OP_WRITES.load(Ordering::Relaxed),
        syncs: OP_SYNCS.load(Ordering::Relaxed),
        meta: OP_META.load(Ordering::Relaxed),
    }
}

/// A simulated host's disk (see the module's docs): its file system, and its locks of files.
struct Disk {
    fs: Mutex<mem::Fs>,
    locks: Mutex<Locks>,
}

struct Locks {
    /// The inodes locked ([`File::lock_exclusive`]), by the openings that hold them.
    held: BTreeMap<u64, u64>,
    /// The openings made, numbered.
    opened: u64,
}

impl Disk {
    fn new(fs: mem::Fs, opened: u64) -> Arc<Self> {
        let locks = Mutex::new(Locks { held: BTreeMap::new(), opened });
        Arc::new(Self { fs: Mutex::new(fs), locks })
    }
}

/// Simulation scope: the live madsim runtime ID (when inside a runtime) and OS thread ID, so
/// sequential runtimes on the same thread (e.g. `MADSIM_TEST_CHECK_DETERMINISM=1`) never share
/// simulated disks or fault configuration across runs.
type SimKey = (Option<u64>, std::thread::ThreadId);

/// A simulated host: its simulation scope and its node ID within that runtime.
type Host = (SimKey, Option<madsim::task::NodeId>);

fn current_sim() -> SimKey {
    (node_local::runtime_id(), std::thread::current().id())
}

fn sim_alive(sim: SimKey) -> bool {
    sim.0.is_none_or(node_local::is_runtime_live)
}

/// Every simulated host's disk, which outlives its kills within a runtime: paired with the node
/// generation (`node_local::generation()`) at which it was last used, so a host started again
/// after a kill or restart finds its disk crashed at its first call after.
static DISKS: Mutex<Vec<(Host, u64, Arc<Disk>)>> = Mutex::new(Vec::new());

/// The current host's disk: outside a simulation's node, its thread's.
fn disk() -> Arc<Disk> {
    let sim = current_sim();
    let node = sim.0.map(|_| madsim::plugin::node());
    let host = (sim, node);
    let generation = node_local::generation();
    let mut disks = DISKS.lock().unwrap();
    let found = disks.iter().position(|(of, _, _)| *of == host);
    match found {
        // A disk given ([`copy_disk`]): its node's own from its first call, as it was given.
        Some(at) if disks[at].1 == GIVEN => {
            disks[at].1 = generation;
            disks[at].2.clone()
        }
        Some(at) if disks[at].1 != generation => {
            let seed = match node {
                Some(_) => madsim::rand::random::<u64>(),
                None => 0,
            };
            let crashed = disks[at].2.fs.lock().unwrap().crashed(seed, true);
            let opened = disks[at].2.locks.lock().unwrap().opened;
            disks[at].1 = generation;
            disks[at].2 = Disk::new(crashed, opened);
            disks[at].2.clone()
        }
        Some(at) => disks[at].2.clone(),
        None => {
            // Prune disks belonging to dropped runtimes so repeated runtimes on one thread do not
            // accumulate stale disks.
            disks.retain(|((s, _), _, _)| sim_alive(*s));
            let disk = Disk::new(mem::Fs::new(), 0);
            disks.push((host, generation, disk.clone()));
            disk
        }
    }
}

/// cladefs: loses simulated `node`'s disk, as a host replaced is, its disk wiped or swapped (board
/// 14495): its next start finds an empty disk, nothing of what it held, synced or not. Call it once
/// the node is killed, before it starts again: a node running, a restart having started it again
/// since its kill, panics, as its disk taken from under it would give its daemon a disk made anew
/// beneath what it counted of the old one (board 16186; `node_local::kill` says whether it is down
/// still).
pub fn lose(node: madsim::task::NodeId) {
    assert!(
        madsim::runtime::Handle::current().is_exit(node),
        "losing the disk of node {node}, which runs: lose a node killed and down still"
    );
    let host = (current_sim(), Some(node));
    DISKS.lock().unwrap().retain(|(of, _, _)| *of != host);
    let mut lost = LOST.lock().unwrap();
    lost.retain(|((sim, _), _)| sim_alive(*sim));
    match lost.iter_mut().find(|(of, _)| *of == host) {
        Some((_, times)) => *times += 1,
        None => lost.push((host, 1)),
    }
}

/// How many times each simulated node's disk was lost ([`lose`]), by node: the simulation's whole,
/// as [`DISKS`] is, each node's its own entry.
static LOST: Mutex<Vec<(Host, u64)>> = Mutex::new(Vec::new());

/// cladefs: how many times simulated `node`'s disk was lost ([`lose`]): an oracle's way to tell a
/// host started again on its disk from one replaced (board 18522), what was made durable on it
/// kept by the one, lost by the other.
pub fn losses(node: madsim::task::NodeId) -> u64 {
    let host = (current_sim(), Some(node));
    let lost = LOST.lock().unwrap();
    lost.iter().find(|(of, _)| *of == host).map_or(0, |(_, times)| *times)
}

/// cladefs: gives simulated node `to`, a node not yet started, a copy of node `from`'s disk as a
/// kill of `from`'s process would leave it, this instant: everything written, synced or not, as
/// the host's kernel keeps a dead process's writes, and none of its locks (board 15001). `to`'s
/// first call finds it so, crashing nothing, and the two disks go their own ways from then on. A
/// shadow host booted on it opens what `from`'s daemon left on its disk, where `from` runs on.
pub fn copy_disk(from: madsim::task::NodeId, to: madsim::task::NodeId) {
    let simulation = current_sim();
    let mut disks = DISKS.lock().unwrap();
    let fs = match disks.iter().find(|(of, _, _)| *of == (simulation, Some(from))) {
        Some((_, _, disk)) => disk.fs.lock().unwrap().clone(),
        None => mem::Fs::new(),
    };
    disks.retain(|(of, _, _)| *of != (simulation, Some(to)));
    disks.push(((simulation, Some(to)), GIVEN, Disk::new(fs, 0)));
}

/// cladefs: what simulated node `node`'s disk holds this instant, as written, synced or not: each
/// file and directory by its path from the root (relative), with what `stat` says of it, in
/// order. What a test compares a disk with as it was before something worked on it (board 15001).
pub fn walk_disk(node: madsim::task::NodeId) -> BTreeMap<PathBuf, mem::Stat> {
    let host = (current_sim(), Some(node));
    let disks = DISKS.lock().unwrap();
    match disks.iter().find(|(of, _, _)| *of == host) {
        Some((_, _, disk)) => disk.fs.lock().unwrap().walk().into_iter().collect(),
        None => BTreeMap::new(),
    }
}

/// Releases all simulated disks, dead/slow/stalled mounts, latency profiles, and fault odds owned
/// by the current OS thread.
///
/// Call after a [`madsim::runtime::Runtime`] running on this thread has been dropped so repeated
/// simulations on fresh threads do not retain prior disks in process-wide tables.
pub fn clear_thread_state() {
    let thread = std::thread::current().id();
    DISKS.lock().unwrap().retain(|(((_, tid), _), _, _)| *tid != thread);
    LOST.lock().unwrap().retain(|(((_, tid), _), _)| *tid != thread);
    DEAD.lock().unwrap().retain(|(((_, tid), _), _)| *tid != thread);
    ODDS.lock().unwrap().retain(|((_, tid), _)| *tid != thread);
    {
        let mut lat = LATENCY.lock().unwrap();
        lat.retain(|((_, tid), _)| *tid != thread);
        LATENCY_COUNT.store(lat.len(), Ordering::Release);
    }
    {
        let mut slow = SLOW.lock().unwrap();
        slow.retain(|(((_, tid), _), _, _)| *tid != thread);
        SLOW_COUNT.store(slow.len(), Ordering::Release);
    }
    {
        let mut stalled = STALLED.lock().unwrap();
        stalled.retain(|(((_, tid), _), _, _, tx)| {
            if *tid == thread {
                let _ = tx.send(false);
                false
            } else {
                true
            }
        });
        STALLED_COUNT.store(stalled.len(), Ordering::Release);
    }
    {
        let mut cut = CRASH_CUT.lock().unwrap();
        cut.retain(|((_, tid), _)| *tid != thread);
        CRASH_CUT_COUNT.store(cut.iter().filter(|(_, s)| s.active).count(), Ordering::Release);
    }
}

/// The generation a disk [`copy_disk`] gave a node is at until its first call: none a node is ever at,
/// so that its first call takes it as its own, uncrashed.
const GIVEN: u64 = u64::MAX;

pub use crate::mem::Volume;

/// Detaches the directory `dir` (e.g. a CSI PVC / POSIX WAL volume) from killed simulated `node`,
/// applying `Fs::crashed(seed, true)` power-loss corruption to unsynced writes and removing `dir`
/// from `node`'s disk so `node` no longer holds the volume if restarted (board 16717).
pub fn detach_crashed_volume(node: madsim::task::NodeId, dir: &Path) -> Volume {
    assert!(
        madsim::runtime::Handle::current().is_exit(node),
        "detaching volume {} from node {node}, which runs: kill the node first",
        dir.display()
    );
    let host = (current_sim(), Some(node));
    let seed = madsim::rand::random::<u64>();
    let mut disks = DISKS.lock().unwrap();
    let Some(at) = disks.iter().position(|(of, _, _)| *of == host) else {
        return Volume::default();
    };
    let mut crashed = disks[at].2.fs.lock().unwrap().crashed(seed, true);
    let volume = crashed.extract_dir(dir);
    let opened = disks[at].2.locks.lock().unwrap().opened;
    // Update the node's surviving disk (without `dir`) so restarting `node` keeps its remaining
    // crashed JBOD without duplicating the detached PVC.
    disks[at].2 = Disk::new(crashed, opened);
    volume
}

/// Attaches a previously detached [`Volume`] durably at `dir` on stopped simulated `node` (e.g. a
/// replacement StatefulSet pod with an empty local JBOD; board 16717).
pub fn attach_volume(node: madsim::task::NodeId, dir: &Path, volume: &Volume) {
    assert!(
        madsim::runtime::Handle::current().is_exit(node),
        "attaching volume {} onto node {node}, which runs: kill the node first",
        dir.display()
    );
    let host = (current_sim(), Some(node));
    let mut disks = DISKS.lock().unwrap();
    if let Some(at) = disks.iter().position(|(of, _, _)| *of == host) {
        disks[at].2.fs.lock().unwrap().install_dir(dir, volume);
    } else {
        disks.retain(|((s, _), _, _)| sim_alive(*s));
        let mut fs = mem::Fs::new();
        fs.install_dir(dir, volume);
        disks.push((host, GIVEN, Disk::new(fs, 0)));
    }
}

/// Deterministic `(random_bytes, unix_ts_ms)` source for RFC 9562 UUIDv7 generation under madsim
/// (board 16717, review 899 #5303) scoped to the live simulation (`current_sim()`, pruning dropped
/// runtimes before matching so sequential simulations on the same OS thread never reuse an earlier
/// runtime's clock origin).
pub fn sim_uuid_v7_source() -> ([u8; 16], u64) {
    // Fixed deterministic epoch base (2026-01-01T00:00:00Z).
    const BASE_MS: u64 = 1_767_225_600_000;
    let mut bytes = [0u8; 16];
    if madsim::runtime::Handle::try_current().is_err() {
        return (bytes, BASE_MS);
    }
    let a = madsim::rand::random::<u64>().to_le_bytes();
    let b = madsim::rand::random::<u64>().to_le_bytes();
    bytes[0..8].copy_from_slice(&a);
    bytes[8..16].copy_from_slice(&b);

    let sim = current_sim();
    let now = madsim::time::Instant::now();
    static SIM_EPOCH_BASES: Mutex<Vec<(SimKey, madsim::time::Instant)>> = Mutex::new(Vec::new());
    let base = {
        let mut bases = SIM_EPOCH_BASES.lock().unwrap();
        bases.retain(|(key, _)| sim_alive(*key));
        if let Some((_, existing)) = bases.iter().find(|(key, _)| *key == sim) {
            *existing
        } else {
            bases.push((sim, now));
            now
        }
    };
    let elapsed_ms = now.saturating_duration_since(base).as_millis();
    let ts = BASE_MS.saturating_add(u64::try_from(elapsed_ms).unwrap_or(u64::MAX));
    (bytes, ts)
}

/// `work` on the current host's file system.
fn with<T>(work: impl FnOnce(&mut mem::Fs) -> io::Result<T>) -> io::Result<T> {
    let disk = disk();
    let mut fs = disk.fs.lock().unwrap();
    work(&mut fs)
}

/// cladefs: calls that change a simulated host's disk failing as the seed says, before they change
/// anything, as a disk's errors fail them (board 5654): so that the daemon's protocols of marker
/// files, renames and syncs are simulated failing partway with their host running on, as they are
/// crashing.
pub mod faults {
    /// How often a call that changes a host's disk fails: `fail` of them, as the seed draws it,
    /// with `EIO`, or, as often, a call adding data with `ENOSPC`; cladefs: and how often a read of
    /// a file's data does, `reads` of them, with `EIO`, as a drive's unreadable sector fails it
    /// (board 5748), and a `stat` of a path ([`super::metadata`]), so that what asks whether
    /// something is there meets the failure too (board 14722). Listing a directory never does.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct Odds {
        pub fail: f64,
        pub reads: f64,
    }

    impl Odds {
        /// None: every call as the disk has it.
        pub const NONE: Self = Self { fail: 0.0, reads: 0.0 };
    }

    /// cladefs: has the disk mounted at `dir` on simulated node `node` fail every call under it
    /// with `EIO` from now on, as a disk of a JBOD that died does, until [`revive_disk`]: so that
    /// what keeps a shard on each of several disks meets one going away while the others serve
    /// (board 15001). A file opened under it before fails too.
    pub fn kill_disk(node: madsim::task::NodeId, dir: &std::path::Path) {
        let host = (super::current_sim(), Some(node));
        let dir = super::components(dir);
        let mut dead = super::DEAD.lock().unwrap();
        dead.retain(|((s, _), _)| super::sim_alive(*s));
        if !dead.iter().any(|(of, at)| *of == host && *at == dir) {
            dead.push((host, dir));
        }
    }

    /// cladefs: has the disk at `dir` on `node` that [`kill_disk`] killed serve again, all it
    /// held as it was.
    pub fn revive_disk(node: madsim::task::NodeId, dir: &std::path::Path) {
        let host = (super::current_sim(), Some(node));
        let dir = super::components(dir);
        super::DEAD.lock().unwrap().retain(|(of, at)| !(*of == host && *at == dir));
    }

    /// Has the calls of every host's disk of this simulation fail from now on as `odds` says:
    /// [`Odds::NONE`] heals them.
    pub fn set(odds: Odds) {
        let simulation = super::current_sim();
        let mut all = super::ODDS.lock().unwrap();
        all.retain(|(of, _)| *of != simulation && super::sim_alive(*of));
        if odds != Odds::NONE {
            all.push((simulation, odds));
        }
    }

    /// Simulated per-operation disk latency bounds (in microseconds) for async disk scopes
    /// ([`crate::blocking_async`]).
    ///
    /// Each `(min_us, max_us)` pair draws uniformly from `min_us..=max_us` on `madsim::rand`
    /// when `max_us > 0` (exact `min_us` when `min_us == max_us`). With [`Latency::NONE`],
    /// `blocking_async` performs no sleeps or yields and draws nothing from `madsim::rand`,
    /// preserving exact seed replay for existing simulations.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Latency {
        /// Queueing delay before running a disk scope (`min..=max` µs).
        pub pre_us: (u64, u64),
        /// Yield once before running a disk scope even when `pre_us == (0, 0)`.
        pub pre_yield: bool,
        /// Latency per simulated read primitive (`min..=max` µs).
        pub read_us: (u64, u64),
        /// Latency per simulated write / punch primitive (`min..=max` µs).
        pub write_us: (u64, u64),
        /// Latency per simulated `sync_all` / `sync_data` primitive (`min..=max` µs).
        pub sync_us: (u64, u64),
        /// Latency per simulated metadata primitive (`min..=max` µs).
        pub meta_us: (u64, u64),
    }

    impl Latency {
        /// Zero simulated disk latency and zero extra yields (default).
        pub const NONE: Self = Self {
            pre_us: (0, 0),
            pre_yield: false,
            read_us: (0, 0),
            write_us: (0, 0),
            sync_us: (0, 0),
            meta_us: (0, 0),
        };

        /// Realistic local NVMe latency profile with pre-op yield so concurrent tasks interleave
        /// across disk I/O and slow fsyncs advance virtual time.
        pub const NVME: Self = Self {
            pre_us: (5, 25),
            pre_yield: true,
            read_us: (20, 80),
            write_us: (30, 120),
            sync_us: (150, 600),
            meta_us: (10, 40),
        };
    }

    /// Sets the simulation-wide baseline disk [`Latency`] for async disk scopes on this thread.
    /// Pass [`Latency::NONE`] to disable simulated latency.
    pub fn set_latency(latency: Latency) {
        for (name, (min, max)) in [
            ("pre_us", latency.pre_us),
            ("read_us", latency.read_us),
            ("write_us", latency.write_us),
            ("sync_us", latency.sync_us),
            ("meta_us", latency.meta_us),
        ] {
            assert!(min <= max, "host_fs::faults::Latency.{name} invalid range {min}..={max}");
        }
        let simulation = super::current_sim();
        let mut all = super::LATENCY.lock().unwrap();
        all.retain(|(of, _)| *of != simulation && super::sim_alive(*of));
        if latency != Latency::NONE {
            all.push((simulation, latency));
        }
        super::LATENCY_COUNT.store(all.len(), std::sync::atomic::Ordering::Release);
    }

    /// Injects `extra` virtual latency per simulated disk operation touching paths under `dir` on
    /// simulated node `node` (e.g. a degraded JBOD shard), until [`heal_slow_disk`].
    pub fn slow_disk(
        node: madsim::task::NodeId,
        dir: &std::path::Path,
        extra: std::time::Duration,
    ) {
        let host = (super::current_sim(), Some(node));
        let dir = super::components(dir);
        let mut slow = super::SLOW.lock().unwrap();
        slow.retain(|(of, at, _)| super::sim_alive(of.0) && !(*of == host && *at == dir));
        if !extra.is_zero() {
            slow.push((host, dir, extra));
        }
        super::SLOW_COUNT.store(slow.len(), std::sync::atomic::Ordering::Release);
    }

    /// Removes any [`slow_disk`] delay previously injected for `dir` on `node`.
    pub fn heal_slow_disk(node: madsim::task::NodeId, dir: &std::path::Path) {
        let host = (super::current_sim(), Some(node));
        let dir = super::components(dir);
        let mut slow = super::SLOW.lock().unwrap();
        slow.retain(|(of, at, _)| super::sim_alive(of.0) && !(*of == host && *at == dir));
        super::SLOW_COUNT.store(slow.len(), std::sync::atomic::Ordering::Release);
    }

    /// Stalls every async disk scope touching paths under `dir` on simulated node `node` (as a
    /// hung drive or frozen JBOD shard does) until [`unstall_disk`] is called or the task is
    /// cancelled/killed. Healthy mounts on the same host continue serving without stalling.
    pub fn stall_disk(node: madsim::task::NodeId, dir: &std::path::Path) {
        let host = (super::current_sim(), Some(node));
        let dir = super::components(dir);
        let mut stalled = super::STALLED.lock().unwrap();
        stalled.retain(|(of, _, _, tx)| {
            if !super::sim_alive(of.0) {
                let _ = tx.send(false);
                false
            } else {
                true
            }
        });
        if !stalled.iter().any(|(of, at, _, _)| *of == host && *at == dir) {
            let id = super::NEXT_STALL_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (tx, _rx) = tokio::sync::watch::channel(true);
            stalled.push((host, dir, id, tx));
        }
        super::STALLED_COUNT.store(stalled.len(), std::sync::atomic::Ordering::Release);
    }

    /// Releases a disk stalled with [`stall_disk`], waking all tasks waiting on `dir` on `node`.
    pub fn unstall_disk(node: madsim::task::NodeId, dir: &std::path::Path) {
        let host = (super::current_sim(), Some(node));
        let dir = super::components(dir);
        let mut stalled = super::STALLED.lock().unwrap();
        stalled.retain(|(of, at, _, tx)| {
            if !super::sim_alive(of.0) || (*of == host && *at == dir) {
                let _ = tx.send(false);
                false
            } else {
                true
            }
        });
        super::STALLED_COUNT.store(stalled.len(), std::sync::atomic::Ordering::Release);
    }

    /// Mid-syscall yield and crash-cut policy for `host_fs::aio` / [`crate::blocking_async`]
    /// scopes under MadSim (board 17174).
    ///
    /// When active, [`crate::sim::run_blocking_async`] probabilistically yields between individual
    /// `aio` syscalls and injects simulated node kills (`node_local::exit_and_restart()`) right
    /// after mutating or sync syscalls (`write`, `sync_data`, `rename`, `sync_dir`, `create`,
    /// `remove`, `set_len`, `punch_hole`) on the allowlisted `nodes`, exposing torn mid-protocol
    /// local disk states to crash recovery. With [`CrashCut::NONE`], zero RNG draws or extra yields
    /// occur.
    #[derive(Clone, Debug, PartialEq)]
    pub struct CrashCut {
        /// Simulated nodes eligible for mid-syscall kills (e.g. daemon host nodes; never runner
        /// node 0 or bucket/storage server nodes).
        pub nodes: Vec<madsim::task::NodeId>,
        /// Probability in `[0.0, 1.0]` of yielding (`tokio::task::yield_now`) before each
        /// `blocking_async` syscall on eligible nodes (or any node when `nodes` is empty and
        /// `crash_odds == 0.0`).
        pub yield_odds: f64,
        /// Probability in `[0.0, 1.0]` of crashing the current node via
        /// `node_local::exit_and_restart()` immediately after a mutating or sync syscall.
        pub crash_odds: f64,
        /// Maximum total mid-syscall crashes injected before disarming (prevents livelock).
        pub max_crashes: usize,
        /// Minimum simulated duration between consecutive mid-syscall crash cuts on the same node.
        pub cooldown: std::time::Duration,
    }

    impl CrashCut {
        /// Disabled: zero extra yields, zero mid-syscall kills, zero RNG draws.
        pub const NONE: Self = Self {
            nodes: Vec::new(),
            yield_odds: 0.0,
            crash_odds: 0.0,
            max_crashes: 0,
            cooldown: std::time::Duration::ZERO,
        };
    }

    /// Configures mid-syscall yield and crash-cut injection for the current simulation.
    ///
    /// Passing [`CrashCut::NONE`] disarms active injection while preserving [`crash_cut_hits`] and
    /// [`yield_cut_hits`] from the completed window so tests can assert hits after healing.
    /// Passing a non-`NONE` configuration resets the counters for the new window.
    pub fn set_crash_cut(cut: CrashCut) {
        assert!(
            (0.0..=1.0).contains(&cut.yield_odds),
            "host_fs::faults::CrashCut.yield_odds out of range: {}",
            cut.yield_odds
        );
        assert!(
            (0.0..=1.0).contains(&cut.crash_odds),
            "host_fs::faults::CrashCut.crash_odds out of range: {}",
            cut.crash_odds
        );
        let simulation = super::current_sim();
        let active = cut.yield_odds > 0.0
            || (cut.crash_odds > 0.0 && cut.max_crashes > 0 && !cut.nodes.is_empty());
        let mut all = super::CRASH_CUT.lock().unwrap();
        all.retain(|(of, _)| super::sim_alive(*of));
        if let Some((_, existing)) = all.iter_mut().find(|(of, _)| *of == simulation) {
            if active {
                *existing = super::CrashCutState::new(cut, true);
            } else {
                existing.active = false;
                existing.config = CrashCut::NONE;
            }
        } else if active {
            all.push((simulation, super::CrashCutState::new(cut, true)));
        }
        let count = all.iter().filter(|(_, s)| s.active).count();
        super::CRASH_CUT_COUNT.store(count, std::sync::atomic::Ordering::Release);
    }

    /// Number of mid-syscall node kills injected by [`set_crash_cut`] in the current simulation.
    pub fn crash_cut_hits() -> usize {
        let simulation = super::current_sim();
        super::CRASH_CUT
            .lock()
            .unwrap()
            .iter()
            .find(|(of, _)| *of == simulation)
            .map_or(0, |(_, s)| s.crashes)
    }

    /// Number of mid-syscall yields injected by [`set_crash_cut`] in the current simulation.
    pub fn yield_cut_hits() -> usize {
        let simulation = super::current_sim();
        super::CRASH_CUT
            .lock()
            .unwrap()
            .iter()
            .find(|(of, _)| *of == simulation)
            .map_or(0, |(_, s)| s.yields)
    }
}

struct CrashCutState {
    active: bool,
    config: faults::CrashCut,
    crashes: usize,
    yields: usize,
    last_crash_by_node: BTreeMap<madsim::task::NodeId, madsim::time::Instant>,
}

impl CrashCutState {
    fn new(config: faults::CrashCut, active: bool) -> Self {
        Self { active, config, crashes: 0, yields: 0, last_crash_by_node: BTreeMap::new() }
    }
}

// Per-simulation mid-syscall yield and crash-cut configurations keyed by SimKey.
static CRASH_CUT: Mutex<Vec<(SimKey, CrashCutState)>> = Mutex::new(Vec::new());
// Fast-path count of active crash-cut configurations.
static CRASH_CUT_COUNT: AtomicUsize = AtomicUsize::new(0);

// Per-simulation baseline disk latency profiles keyed by SimKey.
static LATENCY: Mutex<Vec<(SimKey, faults::Latency)>> = Mutex::new(Vec::new());
// Fast-path count of active latency profiles (0 avoids locking LATENCY on every async disk scope).
static LATENCY_COUNT: AtomicUsize = AtomicUsize::new(0);
// Per-mount slow-disk injections keyed by (Host, mount path components).
static SLOW: Mutex<Vec<(Host, Vec<OsString>, Duration)>> = Mutex::new(Vec::new());
// Fast-path count of active slow-disk mounts.
static SLOW_COUNT: AtomicUsize = AtomicUsize::new(0);
// Per-mount stalled-disk injections keyed by (Host, mount path components, unique stall id);
// watch value `true` means stalled, `false` releases all waiting async disk scopes.
static STALLED: Mutex<Vec<(Host, Vec<OsString>, u64, watch::Sender<bool>)>> =
    Mutex::new(Vec::new());
// Fast-path count of active stalled-disk mounts.
static STALLED_COUNT: AtomicUsize = AtomicUsize::new(0);
// Monotonic identifier for stalled-disk entries so scopes deduplicate receivers per mount.
static NEXT_STALL_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
enum OpKind {
    Read,
    Write,
    Sync,
    Meta,
    MutMeta,
}

#[derive(Default)]
struct ScopeActivity {
    reads: u64,
    writes: u64,
    syncs: u64,
    meta: u64,
    mutating: bool,
    extra_delay: Duration,
    stalled: Vec<(u64, watch::Receiver<bool>)>,
}

impl ScopeActivity {
    fn merge(&mut self, other: Self) {
        self.reads += other.reads;
        self.writes += other.writes;
        self.syncs += other.syncs;
        self.meta += other.meta;
        self.mutating |= other.mutating;
        self.extra_delay = self.extra_delay.saturating_add(other.extra_delay);
        for (id, rx) in other.stalled {
            if !self.stalled.iter().any(|(existing, _)| *existing == id) {
                self.stalled.push((id, rx));
            }
        }
    }
}

thread_local! {
    // Per simulation thread: tracks operations performed inside the currently executing synchronous
    // `may_block` phase of `run_blocking_async` (never held across `.await`).
    static ACTIVE_SCOPE: RefCell<Option<ScopeActivity>> = const { RefCell::new(None) };
}

struct ScopeGuard {
    previous: Option<ScopeActivity>,
    finished: bool,
}

impl ScopeGuard {
    fn enter() -> Self {
        let previous =
            ACTIVE_SCOPE.with(|slot| slot.borrow_mut().replace(ScopeActivity::default()));
        Self { previous, finished: false }
    }

    fn finish(mut self) -> ScopeActivity {
        self.finished = true;
        let current = ACTIVE_SCOPE
            .with(|slot| std::mem::replace(&mut *slot.borrow_mut(), self.previous.take()));
        current.unwrap_or_default()
    }
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let current = ACTIVE_SCOPE
            .with(|slot| std::mem::replace(&mut *slot.borrow_mut(), self.previous.take()));
        if let Some(child) = current {
            ACTIVE_SCOPE.with(|slot| {
                if let Some(parent) = slot.borrow_mut().as_mut() {
                    parent.merge(child);
                }
            });
        }
    }
}

#[inline]
fn sim_timing_active() -> bool {
    LATENCY_COUNT.load(Ordering::Acquire) != 0
        || SLOW_COUNT.load(Ordering::Acquire) != 0
        || STALLED_COUNT.load(Ordering::Acquire) != 0
        || CRASH_CUT_COUNT.load(Ordering::Acquire) != 0
}

fn check_mount_faults(scope: &mut ScopeActivity, at: &[OsString]) {
    if SLOW_COUNT.load(Ordering::Acquire) == 0 && STALLED_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    if madsim::runtime::Handle::try_current().is_err() {
        return;
    }
    let host = (current_sim(), Some(madsim::plugin::node()));
    if SLOW_COUNT.load(Ordering::Acquire) != 0 {
        let slow = SLOW.lock().unwrap();
        for (of, dir, extra) in slow.iter() {
            if *of == host && at.starts_with(dir) {
                scope.extra_delay = scope.extra_delay.saturating_add(*extra);
            }
        }
    }
    if STALLED_COUNT.load(Ordering::Acquire) != 0 {
        let stalled = STALLED.lock().unwrap();
        for (of, dir, id, tx) in stalled.iter() {
            if *of == host
                && at.starts_with(dir)
                && !scope.stalled.iter().any(|(existing, _)| *existing == *id)
            {
                scope.stalled.push((*id, tx.subscribe()));
            }
        }
    }
}

#[inline]
fn bump_global_op(kind: OpKind) {
    match kind {
        OpKind::Read => OP_READS.fetch_add(1, Ordering::Relaxed),
        OpKind::Write => OP_WRITES.fetch_add(1, Ordering::Relaxed),
        OpKind::Sync => OP_SYNCS.fetch_add(1, Ordering::Relaxed),
        OpKind::Meta | OpKind::MutMeta => OP_META.fetch_add(1, Ordering::Relaxed),
    };
}

#[inline]
fn bump_scope_op(scope: &mut ScopeActivity, kind: OpKind) {
    match kind {
        OpKind::Read => scope.reads += 1,
        OpKind::Write => {
            scope.writes += 1;
            scope.mutating = true;
        }
        OpKind::Sync => {
            scope.syncs += 1;
            scope.mutating = true;
        }
        OpKind::Meta => scope.meta += 1,
        OpKind::MutMeta => {
            scope.meta += 1;
            scope.mutating = true;
        }
    }
}

#[inline]
fn mark_scope_mutating() {
    if !sim_timing_active() {
        return;
    }
    ACTIVE_SCOPE.with(|slot| {
        if let Some(scope) = slot.borrow_mut().as_mut() {
            scope.mutating = true;
        }
    });
}

fn record_op_at(kind: OpKind, at: &[OsString]) {
    bump_global_op(kind);
    if !sim_timing_active() {
        return;
    }
    ACTIVE_SCOPE.with(|slot| {
        if let Some(scope) = slot.borrow_mut().as_mut() {
            bump_scope_op(scope, kind);
            check_mount_faults(scope, at);
        }
    });
}

fn record_op_path(kind: OpKind, path: &Path) {
    bump_global_op(kind);
    if !sim_timing_active() {
        return;
    }
    ACTIVE_SCOPE.with(|slot| {
        if let Some(scope) = slot.borrow_mut().as_mut() {
            bump_scope_op(scope, kind);
            if SLOW_COUNT.load(Ordering::Acquire) != 0 || STALLED_COUNT.load(Ordering::Acquire) != 0
            {
                let at = components(path);
                check_mount_faults(scope, &at);
            }
        }
    });
}

fn record_op_paths(kind: OpKind, from: &Path, to: &Path) {
    bump_global_op(kind);
    if !sim_timing_active() {
        return;
    }
    ACTIVE_SCOPE.with(|slot| {
        if let Some(scope) = slot.borrow_mut().as_mut() {
            bump_scope_op(scope, kind);
            if SLOW_COUNT.load(Ordering::Acquire) != 0 || STALLED_COUNT.load(Ordering::Acquire) != 0
            {
                let a = components(from);
                check_mount_faults(scope, &a);
                let b = components(to);
                check_mount_faults(scope, &b);
            }
        }
    });
}

fn current_latency() -> faults::Latency {
    if LATENCY_COUNT.load(Ordering::Acquire) == 0 {
        return faults::Latency::NONE;
    }
    let simulation = current_sim();
    LATENCY
        .lock()
        .unwrap()
        .iter()
        .find(|(of, _)| *of == simulation)
        .map_or(faults::Latency::NONE, |(_, lat)| *lat)
}

fn draw_us(range: (u64, u64)) -> u64 {
    use madsim::rand::Rng as _;
    let (min, max) = range;
    if max == 0 {
        return 0;
    }
    if min == max {
        return min;
    }
    madsim::rand::thread_rng().gen_range(min..=max)
}

fn compute_op_delay_us(count: u64, range: (u64, u64)) -> u64 {
    if count == 0 || range.1 == 0 {
        return 0;
    }
    if range.0 == range.1 {
        return count.saturating_mul(range.0);
    }
    let mut total = 0u64;
    for _ in 0..count {
        total = total.saturating_add(draw_us(range));
    }
    total
}

fn crash_cut_should_yield() -> bool {
    use madsim::rand::Rng as _;
    if CRASH_CUT_COUNT.load(Ordering::Acquire) == 0 || node_local::dying() {
        return false;
    }
    let simulation = current_sim();
    let node = madsim::plugin::node();
    let mut all = CRASH_CUT.lock().unwrap();
    let Some((_, state)) = all.iter_mut().find(|(of, s)| *of == simulation && s.active) else {
        return false;
    };
    if state.config.yield_odds <= 0.0 {
        return false;
    }
    if !state.config.nodes.is_empty() && !state.config.nodes.contains(&node) {
        return false;
    }
    if madsim::rand::thread_rng().gen_bool(state.config.yield_odds) {
        state.yields = state.yields.saturating_add(1);
        true
    } else {
        false
    }
}

fn crash_cut_should_kill(mutating: bool) -> bool {
    use madsim::rand::Rng as _;
    if !mutating || CRASH_CUT_COUNT.load(Ordering::Acquire) == 0 || node_local::dying() {
        return false;
    }
    let simulation = current_sim();
    let node = madsim::plugin::node();
    let now = madsim::time::Instant::now();
    let mut all = CRASH_CUT.lock().unwrap();
    let Some((_, state)) = all.iter_mut().find(|(of, s)| *of == simulation && s.active) else {
        return false;
    };
    if state.config.crash_odds <= 0.0
        || state.crashes >= state.config.max_crashes
        || !state.config.nodes.contains(&node)
    {
        return false;
    }
    if let Some(&last) = state.last_crash_by_node.get(&node)
        && now.saturating_duration_since(last) < state.config.cooldown
    {
        return false;
    }
    if !madsim::rand::thread_rng().gen_bool(state.config.crash_odds) {
        return false;
    }
    state.crashes = state.crashes.saturating_add(1);
    state.last_crash_by_node.insert(node, now);
    if state.crashes >= state.config.max_crashes && state.config.yield_odds <= 0.0 {
        state.active = false;
        let count = all.iter().filter(|(_, s)| s.active).count();
        CRASH_CUT_COUNT.store(count, Ordering::Release);
    }
    true
}

/// Runs `work` under [`crate::may_block`], simulating pre-op queueing yield/delay, per-op disk
/// latency, per-mount slow/stalled disk behavior, and mid-syscall crash cuts when configured in
/// [`faults`].
pub(crate) async fn run_blocking_async<T>(work: impl FnOnce() -> T) -> T {
    if !sim_timing_active() || madsim::runtime::Handle::try_current().is_err() {
        return crate::may_block(work);
    }
    if crash_cut_should_yield() {
        tokio::task::yield_now().await;
    }
    let latency = current_latency();
    if latency.pre_us.1 > 0 {
        let pre = draw_us(latency.pre_us);
        if pre > 0 {
            madsim::time::sleep(Duration::from_micros(pre)).await;
        }
    } else if latency.pre_yield {
        tokio::task::yield_now().await;
    }

    let (out, activity) = {
        let guard = ScopeGuard::enter();
        let out = crate::may_block(work);
        let activity = guard.finish();
        (out, activity)
    };

    if crash_cut_should_kill(activity.mutating) {
        log::info!(
            "host_fs: mid-syscall crash cut on node {} (writes={} syncs={} meta={})",
            madsim::plugin::node(),
            activity.writes,
            activity.syncs,
            activity.meta
        );
        node_local::exit_and_restart();
        std::future::pending::<()>().await;
    }

    for (_, mut rx) in activity.stalled {
        while *rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    let post_us = compute_op_delay_us(activity.reads, latency.read_us)
        .saturating_add(compute_op_delay_us(activity.writes, latency.write_us))
        .saturating_add(compute_op_delay_us(activity.syncs, latency.sync_us))
        .saturating_add(compute_op_delay_us(activity.meta, latency.meta_us));
    let total_delay = Duration::from_micros(post_us).saturating_add(activity.extra_delay);
    if !total_delay.is_zero() {
        madsim::time::sleep(total_delay).await;
    }
    out
}

/// cladefs: the disks dead ([`faults::kill_disk`]): by the host whose they are, at the components
/// of the directories they are mounted at.
static DEAD: Mutex<Vec<(Host, Vec<OsString>)>> = Mutex::new(Vec::new());

/// cladefs: fails a call on what is at the components `at` with `EIO` if a dead disk of the current
/// host holds it ([`faults::kill_disk`]).
fn dead(at: &[OsString]) -> io::Result<()> {
    let Ok(_) = madsim::runtime::Handle::try_current() else { return Ok(()) };
    let host = (current_sim(), Some(madsim::plugin::node()));
    let dead = DEAD.lock().unwrap();
    match dead.iter().find(|(of, dir)| *of == host && at.starts_with(dir)) {
        Some(_) => Err(errno(libc::EIO)),
        None => Ok(()),
    }
}

/// cladefs: [`dead`], of `path`.
fn dead_at(path: &Path) -> io::Result<()> {
    dead(&components(path))
}

/// The odds the disks' calls fail at ([`faults::set`]), of each simulation: by its runtime and
/// thread, so simulations sharing a process or thread don't share them.
static ODDS: Mutex<Vec<(SimKey, faults::Odds)>> = Mutex::new(Vec::new());

/// Fails `what`, a call changing a simulated host's disk, adding data if `adds`, as the odds say:
/// drawn only while they are above none, so that a seed's run with none draws as before; and
/// only on a host's node, the simulation's own calls never.
fn faulted(what: std::fmt::Arguments<'_>, adds: bool) -> io::Result<()> {
    use madsim::rand::Rng as _;
    let Some(fail) = drawn(|odds| odds.fail) else { return Ok(()) };
    let mut rng = madsim::rand::thread_rng();
    if !rng.gen_bool(fail.min(1.0)) {
        return Ok(());
    }
    let code = match adds && rng.gen_bool(0.5) {
        true => libc::ENOSPC,
        false => libc::EIO,
    };
    let error = errno(code);
    log::warn!("host_fs: {what}, failed as the seed says: {error}");
    Err(error)
}

/// cladefs: fails `what`, a read of a file's data on a simulated host's disk, as the odds of reads
/// failing say, with `EIO` (board 5748), drawn as [`faulted`] draws.
fn read_faulted(what: std::fmt::Arguments<'_>) -> io::Result<()> {
    use madsim::rand::Rng as _;
    let Some(reads) = drawn(|odds| odds.reads) else { return Ok(()) };
    if !madsim::rand::thread_rng().gen_bool(reads.min(1.0)) {
        return Ok(());
    }
    let error = errno(libc::EIO);
    log::warn!("host_fs: {what}, failed as the seed says: {error}");
    Err(error)
}

/// The odds `of` the simulation's faults say, if above none and on a host's node: the
/// simulation's own calls never fail.
fn drawn(of: impl Fn(&faults::Odds) -> f64) -> Option<f64> {
    let simulation = current_sim();
    let odds = ODDS.lock().unwrap().iter().find(|(at, _)| *at == simulation).map(|(_, odds)| *odds);
    let odds = odds.map(|odds| of(&odds)).filter(|odds| *odds > 0.0)?;
    madsim::runtime::Handle::try_current().is_ok().then_some(odds)
}

/// What a file of a disk is: a file, or a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileType {
    dir: bool,
}

impl FileType {
    pub fn is_dir(&self) -> bool {
        self.dir
    }

    pub fn is_file(&self) -> bool {
        !self.dir
    }

    pub fn is_symlink(&self) -> bool {
        false
    }
}

/// What `stat` says of a file of a disk.
#[derive(Clone, Debug)]
pub struct Metadata {
    kind: FileType,
    len: u64,
    inode: u64,
    allocated: u64,
    modified: SystemTime,
}

impl Metadata {
    fn of(stat: mem::Stat) -> Self {
        let mem::Stat { inode, dir, len, allocated, modified } = stat;
        Self { kind: FileType { dir }, len, inode, allocated, modified }
    }

    pub fn file_type(&self) -> FileType {
        self.kind
    }

    pub fn is_dir(&self) -> bool {
        self.kind.dir
    }

    pub fn is_file(&self) -> bool {
        !self.kind.dir
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn modified(&self) -> io::Result<SystemTime> {
        Ok(self.modified)
    }
}

/// An entry of a directory of a disk ([`read_dir`]).
#[derive(Debug)]
pub struct DirEntry {
    path: PathBuf,
    name: OsString,
    metadata: Metadata,
}

impl DirEntry {
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }

    pub fn file_name(&self) -> OsString {
        self.name.clone()
    }

    #[track_caller]
    pub fn file_type(&self) -> io::Result<FileType> {
        assert_may_block("DirEntry::file_type");
        Ok(self.metadata.kind)
    }

    #[track_caller]
    pub fn metadata(&self) -> io::Result<Metadata> {
        assert_may_block("DirEntry::metadata");
        Ok(self.metadata.clone())
    }
}

/// The entries of a directory of a disk, as they were when it was read.
#[derive(Debug)]
pub struct ReadDir(std::vec::IntoIter<DirEntry>);

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;

    #[track_caller]
    fn next(&mut self) -> Option<io::Result<DirEntry>> {
        assert_may_block("ReadDir::next");
        self.0.next().map(Ok)
    }
}

/// How a file of a disk is opened, as `std::fs::OpenOptions` says.
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
}

impl OpenOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn read(&mut self, read: bool) -> &mut Self {
        self.read = read;
        self
    }

    pub fn write(&mut self, write: bool) -> &mut Self {
        self.write = write;
        self
    }

    pub fn append(&mut self, append: bool) -> &mut Self {
        self.append = append;
        self.write |= append;
        self
    }

    pub fn truncate(&mut self, truncate: bool) -> &mut Self {
        self.truncate = truncate;
        self
    }

    pub fn create(&mut self, create: bool) -> &mut Self {
        self.create = create;
        self
    }

    pub fn create_new(&mut self, create_new: bool) -> &mut Self {
        self.create_new = create_new;
        self
    }

    #[track_caller]
    pub fn open(&self, path: impl AsRef<Path>) -> io::Result<File> {
        assert_may_block("OpenOptions::open");
        let path = path.as_ref();
        record_op_path(OpKind::Meta, path);
        dead_at(path)?;
        let disk = disk();
        let mut fs = disk.fs.lock().unwrap();
        let inode = match fs.lookup(path) {
            Ok(_) if self.create_new => return Err(errno(libc::EEXIST)),
            Ok(inode) => {
                let stat = fs.stat(inode)?;
                if self.write && stat.dir {
                    return Err(errno(libc::EISDIR));
                }
                if self.truncate && !stat.dir && stat.len > 0 {
                    faulted(format_args!("truncating {}", path.display()), false)?;
                    fs.set_len(inode, 0)?;
                    mark_scope_mutating();
                }
                inode
            }
            Err(err)
                if err.raw_os_error() == Some(libc::ENOENT) && (self.create || self.create_new) =>
            {
                fs.parent(path)?;
                faulted(format_args!("creating {}", path.display()), true)?;
                let inode = fs.create(path)?;
                mark_scope_mutating();
                inode
            }
            Err(err) => return Err(err),
        };
        drop(fs);
        let opening = {
            let mut locks = disk.locks.lock().unwrap();
            locks.opened += 1;
            locks.opened
        };
        let position = Arc::new(Mutex::new(0));
        let direct_align = Arc::new(AtomicU64::new(0));
        let at = Arc::new(components(path));
        Ok(File { disk, inode, opening, append: self.append, position, direct_align, at })
    }
}

/// An open file of a disk, or directory, as `std::fs::File` is.
#[derive(Debug)]
pub struct File {
    disk: Arc<Disk>,
    inode: u64,
    /// Its opening's number, which a lock it takes is held by.
    opening: u64,
    append: bool,
    /// Its offset, which its clones share, as a descriptor's `dup`s do.
    position: Arc<Mutex<u64>>,
    /// Direct-I/O alignment requirement in bytes (`0` when buffered), matching Linux `O_DIRECT`
    /// enforcement so simulations catch misaligned `read_at`/`write_at` calls (board 16703).
    direct_align: Arc<AtomicU64>,
    /// cladefs: the components of the path it was opened at, which a dead disk holding it fails
    /// its calls by ([`dead`]).
    at: Arc<Vec<OsString>>,
}

impl std::fmt::Debug for Disk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Disk")
    }
}

impl File {
    #[track_caller]
    pub fn open(path: impl AsRef<Path>) -> io::Result<File> {
        assert_may_block("File::open");
        OpenOptions::new().read(true).open(path)
    }

    #[track_caller]
    pub fn create(path: impl AsRef<Path>) -> io::Result<File> {
        assert_may_block("File::create");
        OpenOptions::new().write(true).create(true).truncate(true).open(path)
    }

    #[track_caller]
    pub fn create_new(path: impl AsRef<Path>) -> io::Result<File> {
        assert_may_block("File::create_new");
        OpenOptions::new().read(true).write(true).create_new(true).open(path)
    }

    pub fn options() -> OpenOptions {
        OpenOptions::new()
    }

    fn with<T>(&self, work: impl FnOnce(&mut mem::Fs) -> io::Result<T>) -> io::Result<T> {
        dead(&self.at)?;
        let mut fs = self.disk.fs.lock().unwrap();
        work(&mut fs)
    }

    #[track_caller]
    pub fn set_len(&self, len: u64) -> io::Result<()> {
        assert_may_block("File::set_len");
        record_op_at(OpKind::MutMeta, &self.at);
        self.with(|fs| {
            let adds = len > fs.data(self.inode)?.len() as u64;
            faulted(format_args!("setting inode {}'s length to {len}", self.inode), adds)?;
            fs.set_len(self.inode, len)
        })
    }

    /// Makes its bytes durable, or, of a directory, its entries.
    #[track_caller]
    pub fn sync_all(&self) -> io::Result<()> {
        assert_may_block("File::sync_all");
        record_op_at(OpKind::Sync, &self.at);
        self.with(|fs| {
            faulted(format_args!("syncing inode {}", self.inode), false)?;
            fs.sync(self.inode)
        })
    }

    #[track_caller]
    pub fn sync_data(&self) -> io::Result<()> {
        assert_may_block("File::sync_data");
        self.sync_all()
    }

    #[track_caller]
    pub fn metadata(&self) -> io::Result<Metadata> {
        assert_may_block("File::metadata");
        record_op_at(OpKind::Meta, &self.at);
        self.with(|fs| Ok(Metadata::of(fs.stat(self.inode)?)))
    }

    pub fn try_clone(&self) -> io::Result<File> {
        record_op_at(OpKind::Meta, &self.at);
        Ok(File {
            disk: self.disk.clone(),
            inode: self.inode,
            opening: self.opening,
            append: self.append,
            position: self.position.clone(),
            direct_align: self.direct_align.clone(),
            at: self.at.clone(),
        })
    }

    /// Marks this file descriptor as bypassing the host page cache (`O_DIRECT`), requiring every
    /// `FileExt::read_at` and `FileExt::write_at` call to keep offset, length, and buffer pointer
    /// aligned to `align` bytes (board 16703).
    pub fn set_direct_io(&self, align: u64) {
        self.direct_align.store(align, Ordering::Relaxed);
    }

    fn check_direct_alignment(
        &self,
        buf_ptr: usize,
        buf_len: usize,
        offset: u64,
    ) -> io::Result<()> {
        let align = self.direct_align.load(Ordering::Relaxed);
        if align == 0 {
            return Ok(());
        }
        if !offset.is_multiple_of(align)
            || !(buf_len as u64).is_multiple_of(align)
            || !buf_ptr.is_multiple_of(align as usize)
        {
            return Err(errno(libc::EINVAL));
        }
        Ok(())
    }

    /// Gives the `len` bytes at `offset` back to its disk, keeping its size: zeros after.
    pub(crate) fn punch(&self, offset: u64, len: u64) -> io::Result<()> {
        record_op_at(OpKind::Write, &self.at);
        self.with(|fs| {
            // Nothing to give back past its end: no call to fail.
            if offset >= fs.data(self.inode)?.len() as u64 {
                return Ok(());
            }
            faulted(format_args!("punching inode {} at {offset}", self.inode), false)?;
            fs.punch(self.inode, offset, len)
        })
    }

    /// The ranges below `size` that hold data: but for its holes, all of it.
    pub(crate) fn data_ranges(&self, size: u64) -> io::Result<Vec<std::ops::Range<u64>>> {
        record_op_at(OpKind::Meta, &self.at);
        self.with(|fs| fs.data_ranges(self.inode, size))
    }

    /// Locks it for its opening, its clones', as `flock` does: `WouldBlock` if another opening
    /// holds it.
    pub(crate) fn lock_exclusive(&self) -> io::Result<()> {
        record_op_at(OpKind::Meta, &self.at);
        let mut locks = self.disk.locks.lock().unwrap();
        match locks.held.get(&self.inode) {
            Some(holder) if *holder != self.opening => Err(errno(libc::EWOULDBLOCK)),
            _ => {
                locks.held.insert(self.inode, self.opening);
                Ok(())
            }
        }
    }

    pub(crate) fn unlock(&self) {
        record_op_at(OpKind::Meta, &self.at);
        let mut locks = self.disk.locks.lock().unwrap();
        if locks.held.get(&self.inode) == Some(&self.opening) {
            locks.held.remove(&self.inode);
        }
    }
}

impl Read for &File {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut position = self.position.lock().unwrap();
        let read = self.read_at(buf, *position)?;
        *position += read as u64;
        Ok(read)
    }
}

impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for &File {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut position = self.position.lock().unwrap();
        if self.append {
            *position = self.metadata()?.len();
        }
        let written = self.write_at(buf, *position)?;
        *position += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for File {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for &File {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let mut position = self.position.lock().unwrap();
        let len = self.metadata()?.len();
        let at = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::End(by) => len.checked_add_signed(by),
            SeekFrom::Current(by) => position.checked_add_signed(by),
        };
        *position = at.ok_or_else(|| errno(libc::EINVAL))?;
        Ok(*position)
    }
}

impl Seek for File {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        (&*self).seek(to)
    }
}

#[track_caller]
pub fn metadata(path: impl AsRef<Path>) -> io::Result<Metadata> {
    assert_may_block("metadata");
    let path = path.as_ref();
    record_op_path(OpKind::Meta, path);
    dead_at(path)?;
    read_faulted(format_args!("a stat of {}", path.display()))?;
    with(|fs| Ok(Metadata::of(fs.stat(fs.lookup(path)?)?)))
}

/// As [`metadata`]: a disk in memory has no symbolic links.
#[track_caller]
pub fn symlink_metadata(path: impl AsRef<Path>) -> io::Result<Metadata> {
    assert_may_block("symlink_metadata");
    metadata(path)
}

#[track_caller]
pub fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    assert_may_block("create_dir");
    let path = path.as_ref();
    record_op_path(OpKind::MutMeta, path);
    dead_at(path)?;
    with(|fs| {
        faulted(format_args!("making the directory {}", path.display()), true)?;
        fs.create_dir(path)
    })
}

#[track_caller]
pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    assert_may_block("create_dir_all");
    let path = path.as_ref();
    record_op_path(OpKind::MutMeta, path);
    dead_at(path)?;
    with(|fs| {
        let mut at = PathBuf::from("/");
        for name in components(path) {
            at.push(name);
            match fs.lookup(&at) {
                Ok(inode) if fs.stat(inode)?.dir => {}
                Ok(_) => return Err(errno(libc::EEXIST)),
                Err(_) => {
                    faulted(format_args!("making the directory {}", at.display()), true)?;
                    fs.create_dir(&at)?
                }
            }
        }
        Ok(())
    })
}

#[track_caller]
pub fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    assert_may_block("remove_file");
    let path = path.as_ref();
    record_op_path(OpKind::MutMeta, path);
    dead_at(path)?;
    with(|fs| {
        faulted(format_args!("removing {}", path.display()), false)?;
        fs.remove(path, false)
    })
}

#[track_caller]
pub fn remove_dir(path: impl AsRef<Path>) -> io::Result<()> {
    assert_may_block("remove_dir");
    let path = path.as_ref();
    record_op_path(OpKind::MutMeta, path);
    dead_at(path)?;
    with(|fs| {
        faulted(format_args!("removing the directory {}", path.display()), false)?;
        fs.remove(path, true)
    })
}

#[track_caller]
pub fn remove_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    assert_may_block("remove_dir_all");
    let path = path.as_ref();
    record_op_path(OpKind::MutMeta, path);
    dead_at(path)?;
    with(|fs| {
        faulted(format_args!("removing {} and all in it", path.display()), false)?;
        fs.remove_all(path)
    })
}

#[track_caller]
pub fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    assert_may_block("rename");
    let (from, to) = (from.as_ref(), to.as_ref());
    record_op_paths(OpKind::MutMeta, from, to);
    dead_at(from)?;
    dead_at(to)?;
    with(|fs| {
        faulted(format_args!("renaming {} to {}", from.display(), to.display()), false)?;
        fs.rename(from, to)
    })
}

#[track_caller]
pub fn hard_link(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    assert_may_block("hard_link");
    let (from, to) = (from.as_ref(), to.as_ref());
    record_op_paths(OpKind::MutMeta, from, to);
    dead_at(from)?;
    dead_at(to)?;
    with(|fs| {
        faulted(format_args!("linking {} at {}", from.display(), to.display()), true)?;
        fs.link(from, to)
    })
}

#[track_caller]
pub fn read(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    assert_may_block("read");
    let path = path.as_ref();
    record_op_path(OpKind::Read, path);
    dead_at(path)?;
    with(|fs| {
        read_faulted(format_args!("reading {}", path.display()))?;
        Ok(fs.data(fs.lookup(path)?)?.to_vec())
    })
}

#[track_caller]
pub fn read_to_string(path: impl AsRef<Path>) -> io::Result<String> {
    assert_may_block("read_to_string");
    String::from_utf8(read(path)?).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Writes `contents` to the file at `path`, made or cut first, as `std::fs::write` does: synced
/// not.
#[track_caller]
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    assert_may_block("write");
    let file = File::create(path)?;
    file.write_all_at(contents.as_ref(), 0)
}

#[track_caller]
pub fn copy(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<u64> {
    assert_may_block("copy");
    let contents = read(from)?;
    write(to, &contents)?;
    Ok(contents.len() as u64)
}

#[track_caller]
pub fn read_dir(path: impl AsRef<Path>) -> io::Result<ReadDir> {
    assert_may_block("read_dir");
    let path = path.as_ref();
    record_op_path(OpKind::Meta, path);
    dead_at(path)?;
    with(|fs| {
        let read = (fs.list(path)?.into_iter())
            .map(|(name, stat)| DirEntry {
                path: path.join(&name),
                metadata: Metadata::of(stat),
                name,
            })
            .collect::<Vec<_>>();
        Ok(ReadDir(read.into_iter()))
    })
}

/// `path`, absolute, `.` and `..` resolved, if something is there.
#[track_caller]
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    assert_may_block("canonicalize");
    let path = path.as_ref();
    record_op_path(OpKind::Meta, path);
    dead_at(path)?;
    with(|fs| fs.lookup(path).map(drop))?;
    Ok(std::iter::once(OsStr::new("/").to_owned()).chain(components(path)).collect())
}

/// `std::os::unix::fs::FileExt`'s calls, of a disk's files.
pub trait FileExt {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize>;
    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
}

impl FileExt for File {
    #[track_caller]
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        assert_may_block("FileExt::read_at");
        record_op_at(OpKind::Read, &self.at);
        self.check_direct_alignment(buf.as_ptr() as usize, buf.len(), offset)?;
        self.with(|fs| {
            let len = buf.len();
            read_faulted(format_args!("reading {len} bytes of inode {} at {offset}", self.inode))?;
            let data = fs.data(self.inode)?;
            let at = (offset as usize).min(data.len());
            let read = buf.len().min(data.len() - at);
            buf[..read].copy_from_slice(&data[at..at + read]);
            Ok(read)
        })
    }

    #[track_caller]
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        assert_may_block("FileExt::read_exact_at");
        match self.read_at(buf, offset)? {
            read if read == buf.len() => Ok(()),
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }

    #[track_caller]
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        assert_may_block("FileExt::write_at");
        record_op_at(OpKind::Write, &self.at);
        self.check_direct_alignment(buf.as_ptr() as usize, buf.len(), offset)?;
        self.with(|fs| {
            let len = buf.len();
            faulted(format_args!("writing {len} bytes of inode {} at {offset}", self.inode), true)?;
            fs.write(self.inode, offset, buf)?;
            Ok(buf.len())
        })
    }

    #[track_caller]
    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        assert_may_block("FileExt::write_all_at");
        self.write_at(buf, offset).map(drop)
    }
}

/// `std::os::unix::fs::MetadataExt`'s calls, of a disk's files: those cladefsd makes.
pub trait MetadataExt {
    fn dev(&self) -> u64;
    fn ino(&self) -> u64;
    /// Of 512 bytes.
    fn blocks(&self) -> u64;
}

impl MetadataExt for Metadata {
    fn dev(&self) -> u64 {
        DEVICE
    }

    fn ino(&self) -> u64 {
        self.inode
    }

    fn blocks(&self) -> u64 {
        self.allocated / 512
    }
}

/// `std::os::unix::fs::OpenOptionsExt`'s calls: a disk in memory takes no flags, and keeps no
/// modes.
pub trait OpenOptionsExt {
    fn custom_flags(&mut self, flags: i32) -> &mut Self;
    fn mode(&mut self, mode: u32) -> &mut Self;
}

impl OpenOptionsExt for OpenOptions {
    fn custom_flags(&mut self, _: i32) -> &mut Self {
        self
    }

    fn mode(&mut self, _: u32) -> &mut Self {
        self
    }
}
