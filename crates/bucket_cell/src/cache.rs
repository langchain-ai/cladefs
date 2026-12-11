// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A host's copies of objects of its bucket (doc-7, Reading: the NVMe cache; doc-14): of the
//! parts it fetched, and of whole objects it wrote, adopted once the bucket has them
//! ([`Cache::adopt`]). Each object's is a sparse file of its size, at its key, holding its tail,
//! which says where its parts are stored, and those of its parts kept, as stored, compressed or
//! not, at their offsets, the rest holes. Those read least recently are evicted, by punching holes,
//! an object's tail with its last part, so that they take no more than its limit: its budget, if it
//! has one, and what the disk governor leaves it of its filesystem ([`Cache::set_limit`], backlog
//! doc-22), which it gives back as the cells, or the host, need it. They are copies of what is in
//! the bucket, so none is data the bucket lacks. What it keeps, it counts on its filesystem's disk
//! ([`HostDisk::cache`]), its fills in flight too.
//!
//! The files are all the cache keeps: one opened finds what an earlier one kept in them
//! ([`Cache::open`]), so that a host's restart refetches nothing it had. Its index is rebuilt from
//! their tails alone, each checked against its CRCs, a file whose tail fails going whole; an
//! object's parts kept are those its file holds data for, not holes, none of them read: a restart
//! with hundreds of GiB cached reads their tails, not the parts behind them (board 14702). Some it
//! counts so are no parts: one a crash tore, one shorter than a block, whose punch freed nothing,
//! and, on APFS, which fills with zeros the holes near what is written, those never written. And
//! what it gives, it checks: a tail against its CRCs, a part against the one its tail gives,
//! dropping what fails. So whatever a crash left of a write, torn or lost, and whatever an
//! eviction left of a part, reads as not kept, never as other bytes, and is fetched again by its
//! reader. One cache at a time has a directory.

use crate::host_disk::HostDisk;
use crate::object;
use extent_frame::{Frame, Parts, TRAILER};
use host_fs::File;
use host_fs::FileExt as _;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

/// The number an object's tail is kept by, among its parts, which count from 0: its footer, table
/// and trailer, after its parts, which a fetcher of another of the host's cells reads here rather
/// than from the bucket (TASK-92.22), and without which none of its parts can be read.
const TAIL: u64 = u64::MAX;

/// Runtime health state of a JBOD part-cache shard, modelled on RustFS's
/// `RuntimeDriveHealthState` and JuiceFS's `dcState`: a failing disk stops receiving new bucket
/// fetches and is isolated while surviving disks keep serving, and background probes restore it
/// once I/O succeeds again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ShardHealth {
    /// Healthy and accepting reads, fills, and adoptions.
    Online = 0,
    /// Saw repeated I/O errors recently; excluded from new bucket fills while probed.
    Suspect = 1,
    /// Persistently failing I/O; skipped on reads and fills until probes succeed.
    Offline = 2,
    /// Probes succeeded after failure; verifying stability before returning to `Online`.
    Returning = 3,
}

impl ShardHealth {
    /// Metric value for `cladefsd_part_cache_shard_state`.
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Suspect,
            2 => Self::Offline,
            3 => Self::Returning,
            _ => Self::Online,
        }
    }
}

/// Errors within [`HEALTH_WINDOW`] that move an `Online` shard to `Suspect`.
const SUSPECT_ERRORS: u32 = 3;
/// Consecutive errors while `Suspect` (or time spent `Suspect`) that move a shard to `Offline`.
const OFFLINE_ERRORS: u32 = 10;
const OFFLINE_AFTER: Duration = Duration::from_secs(30 * 60);
/// Consecutive probe successes that promote `Offline` -> `Returning` -> `Online`.
const RETURNING_SUCCESSES: u32 = 3;
const HEALTH_WINDOW: Duration = Duration::from_secs(60);
/// Minimum interval between health probes on the same unhealthy shard so probes neither false-recover
/// in milliseconds nor burn through `OFFLINE_ERRORS` before `OFFLINE_AFTER`.
const PROBE_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct HealthInner {
    window_start: Instant,
    window_errors: u32,
    suspect_since: Option<Instant>,
    consecutive_errors: u32,
    probe_successes: u32,
    last_probe: Option<Instant>,
}

#[derive(Debug)]
struct ShardHealthState {
    state: AtomicU8,
    probe_in_flight: AtomicBool,
    inner: Mutex<HealthInner>,
}

impl ShardHealthState {
    fn new() -> Self {
        Self::with_state(ShardHealth::Online)
    }

    /// Starts offline from boot when a JBOD shard's disk is dead at daemon startup (board 15027).
    fn offline() -> Self {
        Self::with_state(ShardHealth::Offline)
    }

    fn with_state(initial: ShardHealth) -> Self {
        Self {
            state: AtomicU8::new(initial as u8),
            probe_in_flight: AtomicBool::new(false),
            inner: Mutex::new(HealthInner {
                window_start: Instant::now(),
                window_errors: 0,
                suspect_since: None,
                consecutive_errors: 0,
                probe_successes: 0,
                last_probe: None,
            }),
        }
    }

    fn get(&self) -> ShardHealth {
        ShardHealth::from_u8(self.state.load(Ordering::Acquire))
    }

    fn is_online(&self) -> bool {
        self.get() == ShardHealth::Online
    }

    fn is_offline(&self) -> bool {
        self.get() == ShardHealth::Offline
    }

    /// Reserves a rate-limited health probe slot for this shard if it is unhealthy and not already
    /// being probed.
    fn try_begin_probe(&self, now: Instant) -> bool {
        if self.is_online() {
            return false;
        }
        if self.probe_in_flight.swap(true, Ordering::AcqRel) {
            return false;
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.last_probe.is_some_and(|last| now.duration_since(last) < PROBE_INTERVAL) {
            self.probe_in_flight.store(false, Ordering::Release);
            return false;
        }
        inner.last_probe = Some(now);
        true
    }

    fn finish_probe(&self) {
        self.probe_in_flight.store(false, Ordering::Release);
    }

    fn on_io_success(&self) {
        if self.is_online() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.consecutive_errors = 0;
        let current = self.get();
        match current {
            ShardHealth::Online => {}
            ShardHealth::Suspect => {
                inner.probe_successes += 1;
                if inner.probe_successes >= RETURNING_SUCCESSES {
                    inner.probe_successes = 0;
                    inner.suspect_since = None;
                    inner.window_errors = 0;
                    self.state.store(ShardHealth::Online as u8, Ordering::Release);
                }
            }
            ShardHealth::Offline => {
                inner.probe_successes = 1;
                self.state.store(ShardHealth::Returning as u8, Ordering::Release);
            }
            ShardHealth::Returning => {
                inner.probe_successes += 1;
                if inner.probe_successes >= RETURNING_SUCCESSES {
                    inner.probe_successes = 0;
                    inner.suspect_since = None;
                    inner.window_errors = 0;
                    self.state.store(ShardHealth::Online as u8, Ordering::Release);
                }
            }
        }
    }

    fn on_io_error(&self, dir: &Path, err: &io::Error) {
        if !is_disk_io_error(err) {
            return;
        }
        self.record_error(dir, err);
    }

    /// Records any failure of an explicit health probe (including `InvalidData` read-back mismatch).
    fn on_probe_error(&self, dir: &Path, err: &io::Error) {
        self.record_error(dir, err);
    }

    fn record_error(&self, dir: &Path, err: &io::Error) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        if now.duration_since(inner.window_start) >= HEALTH_WINDOW {
            inner.window_start = now;
            inner.window_errors = 0;
        }
        inner.window_errors = inner.window_errors.saturating_add(1);
        inner.consecutive_errors = inner.consecutive_errors.saturating_add(1);
        inner.probe_successes = 0;
        let current = self.get();
        let next = match current {
            ShardHealth::Online if inner.window_errors >= SUSPECT_ERRORS => {
                inner.suspect_since = Some(now);
                ShardHealth::Suspect
            }
            ShardHealth::Suspect
                if inner.consecutive_errors >= OFFLINE_ERRORS
                    || inner
                        .suspect_since
                        .is_some_and(|s| now.duration_since(s) >= OFFLINE_AFTER) =>
            {
                ShardHealth::Offline
            }
            ShardHealth::Returning => ShardHealth::Offline,
            other => other,
        };
        if next != current {
            self.state.store(next as u8, Ordering::Release);
            log::error!(
                "cladefs: part cache shard {} health {current:?} -> {next:?} after I/O error: {err}",
                dir.display()
            );
        }
    }
}

/// Whether `err` indicates a failing storage device (rather than missing/corrupt entry).
pub(crate) fn is_disk_io_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EIO | libc::ENODEV | libc::ENXIO | libc::EROFS | libc::ESTALE)
    ) || matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::BrokenPipe)
}

/// Number of per-key lock stripes coordinating `Cache::adopt` and `Cache::settle_superseding`
/// across the full mark/drop/unmark lifecycle (review 354 #2082).
const MARKER_LOCK_STRIPES: usize = 64;

fn new_marker_locks() -> Box<[Mutex<()>; MARKER_LOCK_STRIPES]> {
    Box::new(std::array::from_fn(|_| Mutex::new(())))
}

/// The cache's lock is held only to change what it keeps, not across its files' I/O: a part's
/// write, or its eviction, is done outside it, the part busy meanwhile, and an object's file
/// removed, or replaced by one adopted, so too, the object's key removing; neither is kept or read
/// until done (TASK-92.21).
///
/// Supports JBOD across one or more independent [`Shard`]s (each on its own directory /
/// [`HostDisk`]): bucket fetches distribute across healthy shards by capacity-weighted rendezvous
/// hashing, while adoptions (`adopt`) route directly to the shard on the source file's filesystem
/// so `rename(2)` never crosses filesystems (`EXDEV`), and lookups check shard indices in memory.
#[derive(Debug)]
pub struct Cache {
    shards: Vec<Shard>,
    /// Total budget across all shards (`u64::MAX` when governed by disk headroom alone).
    total_budget: u64,
    /// Round-robin cursor for selecting a healthy shard's `versions` directory.
    versions_rr: AtomicUsize,
    /// Striped per-key locks held across `Cache::adopt`'s mark/rename/drop/settle sequence and
    /// `Cache::settle_superseding`'s check/unmark sequence so concurrent settlement cannot unlink
    /// a fresh adoption's marker before superseded peer copies are dropped (review 354 #2082).
    /// Lock order: `marker_locks[stripe]` -> `Shard::kept` -> `Shard::pending_forgets`.
    marker_locks: Box<[Mutex<()>; MARKER_LOCK_STRIPES]>,
}

/// Deferred and in-flight unlinks for a [`Shard`].
#[derive(Debug, Default)]
struct PendingForgets {
    /// Keys waiting for [`Shard::drain_superseded`] to unlink.
    queued: HashSet<String>,
    /// Keys currently being unlinked in [`Shard::drain_superseded`] (ref-counted for concurrent
    /// drains), kept visible to [`Shard::pending`] until durable unlink completes so concurrent
    /// recovery cannot clear a peer's superseding marker early (review 353 #2078).
    in_flight: HashMap<String, usize>,
    /// Subset of pending keys specifically superseded by a peer shard's newer [`Cache::adopt`]
    /// (as opposed to local eviction/CRC-forget `EIO` retries or local invalidation), so recovery
    /// knows this shard's own marker is obsolete without letting a local `Shard::evict` failure
    /// erase an authoritative marker (review 357 #2107).
    superseded_by_peer: HashSet<String>,
}

impl PendingForgets {
    fn insert(&mut self, key: String, superseded_by_peer: bool) {
        if superseded_by_peer {
            self.superseded_by_peer.insert(key.clone());
        }
        self.queued.insert(key);
    }

    fn contains(&self, key: &str) -> bool {
        self.queued.contains(key) || self.in_flight.contains_key(key)
    }

    fn is_superseded_by_peer(&self, key: &str) -> bool {
        self.superseded_by_peer.contains(key)
    }

    #[cfg(madsim)]
    fn is_empty(&self) -> bool {
        self.queued.is_empty() && self.in_flight.is_empty()
    }
}

fn decrement_refcount(map: &mut HashMap<String, usize>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        if *count <= 1 {
            map.remove(key);
        } else {
            *count -= 1;
        }
    }
}

/// One disk shard of a [`Cache`]: its own directory, [`HostDisk`], sparse files, in-memory LRU
/// index, persistent disk ID, and runtime health state.
#[derive(Debug)]
struct Shard {
    /// Host disk registry so an offline-at-boot shard can register its [`HostDisk`] when probed
    /// back online (board 15027).
    disks: crate::host_disk::Disks,
    /// Shard root directory (parent of `cladefs-parts/`, `cladefs-versions/`, `cladefs-superseding/`).
    root: PathBuf,
    files: Files,
    /// Persistent random non-zero ID stored in `<root>/.disk-id`, keeping rendezvous hashing
    /// stable even if configured paths are reordered (`0` until an offline-at-boot shard initializes).
    disk_id: AtomicU64,
    /// Whether this shard has completed one-time on-disk initialization (locking, `.disk-id`,
    /// wiping `cladefs-versions/`, walking `cladefs-parts/`). False only for a JBOD shard whose
    /// disk was dead at daemon boot (board 15027), until a health probe initializes it.
    initialized: AtomicBool,
    /// Whether a shard that booted offline has completed post-initialization superseding
    /// reconciliation before being exposed to reads (board 15150).
    reconciled: AtomicBool,
    /// Last sampled filesystem size in bytes, used as placement weight for heterogeneous JBOD.
    disk_size: AtomicU64,
    /// The most it keeps, its budget, if it has one.
    budget: AtomicU64,
    /// The most the disk governor leaves it ([`Shard::set_limit`]): `u64::MAX` until it says.
    governed: AtomicU64,
    kept: Mutex<Index>,
    /// Notified, under `kept`, as an object's tail being written settles, or is given up: what a
    /// part of it waits for rather than being dropped ([`Shard::tail_settled`], board 16982).
    settled: Condvar,
    /// cladefs: beside its files, on their filesystem, the cells at versions its host opens of its
    /// own ([`Cache::versions`], board 6589).
    versions: PathBuf,
    /// cladefs: beside its files, the keys of objects it adopted while other shards held earlier
    /// copies of them ([`SUPERSEDING`]): what makes those copies' removal outlive a restart.
    superseding: PathBuf,
    /// Runtime disk health state for JBOD failover.
    health: ShardHealthState,
    /// The keys of files dropped from the index whose unlinks are pending: superseded copies on an
    /// offline or failing shard (board 14755), or failed-write/corrupt removals that hit `EIO`
    /// (board 15049). Each stays `removing` in its index, so nothing is kept at its key here,
    /// until a drain unlinks it ([`Shard::drain_superseded`]). Stored with O(1) `HashSet` lookup
    /// (review 352 #2074) and in-flight drain tracking (review 353 #2078).
    pending_forgets: Mutex<PendingForgets>,
    /// Whether this shard may hold settled `superseding/` markers that could not be removed while
    /// it was offline or experiencing directory I/O errors; retried on governor passes even after
    /// the shard returns to `Online` (review 353 #2080).
    needs_marker_settle: AtomicBool,
    /// The directory, locked, so that no other cache opens it while this one has it (`None` while
    /// an offline-at-boot shard awaits initialization).
    lock: Mutex<Option<host_fs::Flock>>,
}

/// The cache's index: the objects it keeps parts of, and those parts by when they were last read.
#[derive(Debug)]
struct Index {
    objects: HashMap<String, Object>,
    /// The parts kept, by when they were last read.
    by_use: BTreeMap<u64, (String, u64)>,
    /// The objects whose files are being removed, or replaced by one adopted.
    removing: HashSet<String>,
    /// Keys currently owned by an in-flight `Evicted::Remove` inside [`Shard::evict`]:
    /// [`Shard::drain_superseded`] treats these as busy so it never unlinks or clears `removing` /
    /// `superseded` while the eviction still owns the path or its rollback payload (review 355
    /// #2089).
    evicting: HashSet<String>,
    /// Keys currently in `removing` that were superseded by another shard's adoption while an
    /// eviction was in flight: prevents failed-unlink rollback from restoring the stale copy and
    /// keeps `removing` held until durable removal drains (review 354 #2083).
    superseded: HashSet<String>,
    clock: u64,
    /// Monotonic invalidation epoch incremented on [`Shard::invalidate_all`] so a concurrent
    /// eviction rollback cannot restore a stale object after invalidation (review 353 #2077).
    epoch: u64,
    /// The bytes of the parts kept, and being written: as its disk counts them too
    /// ([`Index::take`], [`Index::give`]).
    bytes: u64,
    /// cladefs: its filesystem's disk, which counts what it keeps (doc-22).
    disk: Arc<HostDisk>,
}

/// An object the cache keeps some of, or is writing: in the cache's index while it keeps or
/// writes any of it. Its parts are kept only with its tail, and it is read only by it. It is
/// readable, its tail being written, or forgotten.
#[derive(Debug)]
struct Object {
    /// Where its parts are stored, as its tail says.
    parts: Parts,
    /// The parts kept, its tail among them once written ([`TAIL`]), and when each was last read,
    /// its tail after its parts: their places in `by_use`.
    kept: HashMap<u64, u64>,
    /// The parts being written, or punched.
    busy: HashMap<u64, Busy>,
    /// Dropped while parts of it were busy: nothing more of it is kept, and its file goes, with
    /// what they wrote, once they are done.
    forgotten: bool,
}

/// What is being done with a part busy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Busy {
    Writing,
    Punching,
}

impl Object {
    /// An object of parts stored as `parts` says, whose part `part` is being written.
    fn writing(parts: Parts, part: u64) -> Self {
        let busy = HashMap::from([(part, Busy::Writing)]);
        Self { parts, kept: HashMap::new(), busy, forgotten: false }
    }

    /// Where part `part`, or its tail, is in its file.
    fn place(&self, part: u64) -> Range<u64> {
        match part {
            TAIL => self.parts.frame.tail(),
            part => self.parts.stored[part as usize].range(),
        }
    }

    fn len(&self, part: u64) -> u64 {
        let place = self.place(part);
        place.end - place.start
    }

    /// Whether its tail is kept: whether it can be read.
    fn readable(&self) -> bool {
        self.kept.contains_key(&TAIL)
    }
}

/// What evicting a part leaves to do with its object's file, outside the cache's lock.
#[derive(Debug)]
enum Evicted {
    /// Punch the part's hole: where it is in the file.
    Punch { key: String, part: u64, place: Range<u64> },
    /// Remove the file of the object, whose last part it was. `rollback` is `Some((epoch, parts,
    /// kept))` when evicting a valid object for space, so if `remove_file` fails with `EIO` the
    /// object is restored to the index only if `Index::epoch` has not advanced due to a
    /// cold-recovery invalidation (board 15049, review 353 #2077).
    Remove { key: String, rollback: Option<(u64, Parts, Vec<u64>)> },
}

impl Index {
    fn new(disk: Arc<HostDisk>) -> Self {
        Self {
            objects: HashMap::new(),
            by_use: BTreeMap::new(),
            removing: HashSet::new(),
            evicting: HashSet::new(),
            superseded: HashSet::new(),
            clock: 0,
            epoch: 0,
            bytes: 0,
            disk,
        }
    }

    /// Counts `len` bytes more kept, or being written, here and on its disk.
    fn take(&mut self, len: u64) {
        self.bytes += len;
        self.disk.cache.add(len);
    }

    /// Counts `len` bytes fewer.
    fn give(&mut self, len: u64) {
        self.bytes -= len;
        self.disk.cache.sub(len);
    }

    /// Counts part `part` of the object at `key` read now, and its tail after it.
    fn touch(&mut self, key: &str, part: u64) {
        let parts: &[u64] = if part == TAIL { &[TAIL] } else { &[part, TAIL] };
        for &part in parts {
            let Some(used) =
                self.objects.get_mut(key).and_then(|object| object.kept.get_mut(&part))
            else {
                continue;
            };
            self.clock += 1;
            self.by_use.remove(used);
            *used = self.clock;
            self.by_use.insert(self.clock, (key.to_owned(), part));
        }
    }

    /// Keeps part `part` of the object at `key`, read now.
    fn keep(&mut self, key: &str, part: u64) {
        self.clock += 1;
        let object = self.objects.get_mut(key).expect("an object kept");
        object.kept.insert(part, self.clock);
        self.by_use.insert(self.clock, (key.to_owned(), part));
    }

    /// Keeps the object at `key` that `found` is, its parts read now, its tail after them.
    fn insert(&mut self, key: &str, found: Found) {
        let object = Object {
            parts: found.parts,
            kept: HashMap::new(),
            busy: HashMap::new(),
            forgotten: false,
        };
        self.objects.insert(key.to_owned(), object);
        for part in found.kept.into_iter().chain([TAIL]) {
            self.keep(key, part);
        }
    }

    /// Evicts what was read least recently, but tails whose objects keep or work on other parts,
    /// until `len` bytes more fit in `limit`; or nothing, if they can't be made to. Returns whether
    /// they fit, and what the evictions leave to do. Chosen first, evicted only if enough: a fill
    /// that can't fit evicted all it could, emptying the cache for nothing (TASK-443.8).
    fn make_room(&mut self, limit: u64, len: u64) -> (bool, Vec<Evicted>) {
        self.make_room_inner(limit, len, false)
    }

    /// Best-effort eviction toward `limit` when lowering the cache budget or governed limit:
    /// evicts all idle entries down to `limit` even when busy in-flight fills keep `self.bytes`
    /// above `limit` (board 5530).
    fn evict_toward(&mut self, limit: u64) -> Vec<Evicted> {
        self.make_room_inner(limit, 0, true).1
    }

    fn make_room_inner(&mut self, limit: u64, len: u64, best_effort: bool) -> (bool, Vec<Evicted>) {
        let (mut chosen, mut freed) = (Vec::new(), 0);
        // What each object keeps, as the evictions chosen leave it.
        let mut left: HashMap<&str, usize> = HashMap::new();
        for (&used, (key, part)) in &self.by_use {
            if self.bytes + len <= limit.saturating_add(freed) {
                break;
            }
            let object = &self.objects[key];
            let kept = left.entry(key).or_insert(object.kept.len());
            // A tail goes with its object's last part, and not while any part of it is busy.
            if *part == TAIL && (*kept > 1 || !object.busy.is_empty()) {
                continue;
            }
            *kept -= 1;
            freed += object.len(*part);
            chosen.push((key.clone(), *part));
            // If evicting this part leaves only a previously skipped idle TAIL (older in LRU
            // order than this part, e.g. after a part fill settled), take the TAIL too so a
            // single `set_limit(0)` / `make_room` pass reclaims the whole object (board 5530).
            if *part != TAIL
                && *kept == 1
                && object.busy.is_empty()
                && self.bytes + len > limit.saturating_add(freed)
                && let Some(&tail_used) = object.kept.get(&TAIL)
                && tail_used < used
            {
                *kept -= 1;
                freed += object.len(TAIL);
                chosen.push((key.clone(), TAIL));
            }
        }
        let fits = self.bytes + len <= limit.saturating_add(freed);
        if !fits && !best_effort {
            return (false, Vec::new());
        }
        // Objects whose tail was also chosen are unlinked whole in one step (preserving their full
        // state for rollback if unlink fails with EIO, board 15049) instead of punching parts first.
        let whole: HashSet<String> =
            chosen.iter().filter_map(|(key, part)| (*part == TAIL).then(|| key.clone())).collect();
        let mut evicted = Vec::new();
        for (key, part) in chosen {
            if whole.contains(&key) {
                if part == TAIL {
                    evicted.extend(self.evict_object(&key));
                }
            } else {
                evicted.extend(self.evict(&key, part));
            }
        }
        (fits, evicted)
    }

    /// Drops a whole, idle, valid object at `key` for space reclamation, keeping its `(epoch,
    /// Parts, kept)` on the returned [`Evicted::Remove`] so a failed unlink restores it only if
    /// the shard was not invalidated meanwhile (board 15049, review 353 #2077).
    fn evict_object(&mut self, key: &str) -> Option<Evicted> {
        let (parts, kept_parts) = self.take_idle_object(key)?;
        self.evicting.insert(key.to_owned());
        Some(Evicted::Remove {
            key: key.to_owned(),
            rollback: Some((self.epoch, parts, kept_parts)),
        })
    }

    /// Removes an idle object at `key` from `objects` and `by_use`, subtracts its bytes, marks it
    /// `removing`, and returns its `(Parts, kept_parts)` in original LRU order so callers can
    /// restore it deterministically on failure.
    fn take_idle_object(&mut self, key: &str) -> Option<(Parts, Vec<u64>)> {
        let object = self.objects.remove(key)?;
        debug_assert!(object.busy.is_empty(), "evicting busy object {key}");
        let mut kept_parts: Vec<(u64, u64)> = Vec::with_capacity(object.kept.len());
        let mut gone = 0;
        for (&part, &used) in &object.kept {
            self.by_use.remove(&used);
            gone += object.len(part);
            kept_parts.push((part, used));
        }
        kept_parts.sort_unstable_by_key(|&(_, used)| used);
        self.give(gone);
        self.removing.insert(key.to_owned());
        Some((object.parts, kept_parts.into_iter().map(|(part, _)| part).collect()))
    }

    /// Restores a valid object at `key` whose eviction unlink or replacing rename failed, so memory
    /// stays consistent with the file still on disk (board 15049).
    fn restore_object(&mut self, key: &str, parts: Parts, kept_parts: Vec<u64>) {
        self.removing.remove(key);
        let object = Object { parts, kept: HashMap::new(), busy: HashMap::new(), forgotten: false };
        let bytes: u64 = kept_parts.iter().map(|&part| object.len(part)).sum();
        self.objects.insert(key.to_owned(), object);
        self.take(bytes);
        // Non-tail parts first, then TAIL, so `used < object.kept[&TAIL]` holds.
        for &part in &kept_parts {
            if part != TAIL {
                self.keep(key, part);
            }
        }
        if kept_parts.contains(&TAIL) {
            self.keep(key, TAIL);
        }
    }

    /// Restores part `part` of `key` whose `punch_hole` failed with an I/O error: if the object is
    /// not forgotten, its blocks remain allocated on disk so the part is kept and accounted again;
    /// if the object was forgotten meanwhile, releases it for full removal (board 15049).
    fn restore_punched(&mut self, key: &str, part: u64) -> Option<Evicted> {
        let (forgotten, len) = {
            let object = self.objects.get_mut(key).expect("an object its busy parts keep");
            object.busy.remove(&part);
            (object.forgotten, object.len(part))
        };
        if forgotten {
            return self.release(key);
        }
        self.take(len);
        self.keep(key, part);
        self.touch(key, TAIL);
        None
    }

    /// Drops part `part` of the object at `key`, kept: its tail drops the object. Returns what that
    /// leaves to do with its file, the part, or its object, busy until done.
    fn evict(&mut self, key: &str, part: u64) -> Option<Evicted> {
        if part == TAIL {
            return self.forget(key);
        }
        let object = self.objects.get_mut(key).expect("an object kept");
        let used = object.kept.remove(&part).expect("a part kept");
        self.by_use.remove(&used);
        let place = object.place(part);
        object.busy.insert(part, Busy::Punching);
        self.give(place.end - place.start);
        Some(Evicted::Punch { key: key.to_owned(), part, place })
    }

    /// Drops what is kept of the object at `key`. Returns its file to remove via [`Shard::evict`],
    /// if none of it is busy: else the last part of it that is removes it once done.
    fn forget(&mut self, key: &str) -> Option<Evicted> {
        self.forget_inner(key, true)
    }

    /// Drops what is kept of the object at `key` for supersession / cold initialization where the
    /// caller handles durable unlinking directly (or defers it to `drain_superseded`) rather than
    /// passing an `Evicted::Remove` to [`Shard::evict`], so `evicting` is never permanently
    /// claimed (review 356 #2099). Returns whether the object was idle and ready to unlink.
    fn drop_for_supersede(&mut self, key: &str) -> bool {
        self.forget_inner(key, false).is_some()
    }

    fn forget_inner(&mut self, key: &str, for_evict: bool) -> Option<Evicted> {
        let object = self.objects.get_mut(key)?;
        object.forgotten = true;
        let mut gone = 0;
        for (part, used) in std::mem::take(&mut object.kept) {
            self.by_use.remove(&used);
            gone += object.len(part);
        }
        self.give(gone);
        self.release_inner(key, for_evict)
    }

    /// Part `part` of the object at `key`, which was being written, is written, if `written`: kept
    /// then, unless its object was forgotten meanwhile. Returns the object's file to remove, if
    /// that leaves it nothing.
    fn written(&mut self, key: &str, part: u64, written: bool) -> Option<Evicted> {
        let object = self.objects.get_mut(key).expect("an object its busy parts keep");
        let len = object.len(part);
        self.disk.cache_writing.sub(len);
        if written && !object.forgotten {
            object.busy.remove(&part);
            self.keep(key, part);
            self.touch(key, TAIL);
            return None;
        }
        self.give(len);
        self.freed(key, part)
    }

    /// Part `part` of the object at `key`, not kept, is busy no more. Returns the object's file to
    /// remove, if that leaves it nothing.
    fn freed(&mut self, key: &str, part: u64) -> Option<Evicted> {
        (self.objects.get_mut(key).expect("an object its busy parts keep").busy).remove(&part);
        self.release(key)
    }

    /// The file of the object at `key` to remove via [`Shard::evict`], if it keeps nothing and
    /// nothing of it is busy.
    fn release(&mut self, key: &str) -> Option<Evicted> {
        self.release_inner(key, true)
    }

    fn release_inner(&mut self, key: &str, for_evict: bool) -> Option<Evicted> {
        let object = &self.objects[key];
        if !object.kept.is_empty() || !object.busy.is_empty() {
            return None;
        }
        self.objects.remove(key);
        self.removing.insert(key.to_owned());
        if for_evict {
            self.evicting.insert(key.to_owned());
        }
        Some(Evicted::Remove { key: key.to_owned(), rollback: None })
    }
}

/// Where the cache keeps its files under the directory it is given.
const FILES: &str = "cladefs-parts";

/// cladefs: where, under the directory it is given, the cells at versions its host opens of its
/// own are ([`Cache::versions`]).
const VERSIONS: &str = "cladefs-versions";

/// cladefs: where, under the directory it is given, a shard marks each key it adopted an object at
/// while other shards held earlier copies of it, an empty file named for the key in hex, until
/// every such copy's file is gone. Their removal is put off on an offline disk, or fails; the
/// marker, written before the adoption, makes the next opening drop them rather than find them
/// again beside the adopted object (board 14755). A marker found makes every other shard's copy of
/// its key go: one left stale costs a refetch, never a superseded object served.
const SUPERSEDING: &str = "cladefs-superseding";

/// The name of the marker of `key` in [`SUPERSEDING`]: its bytes in hex, keys holding `/`.
fn marker_name(key: &str) -> String {
    key.bytes().map(|byte| format!("{byte:02x}")).collect()
}

/// The key a marker's name, [`marker_name`]'s, is of, if it is one: a name that isn't hex, nor a
/// key's UTF-8, is no marker's, which its caller removes.
fn marker_key(name: &str) -> Option<String> {
    if name.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(name.len() / 2);
    for at in (0..name.len()).step_by(2) {
        let Ok(byte) = u8::from_str_radix(name.get(at..at + 2)?, 16) else { return None };
        bytes.push(byte);
    }
    let Ok(key) = String::from_utf8(bytes) else { return None };
    Some(key)
}

/// The blocks of the filesystems the cache's files are on, as the parts in them are aligned to:
/// what punching a hole frees whole, and all macOS punches ([`punch`]).
#[cfg(target_os = "macos")]
const BLOCK: u64 = extent_frame::ALIGN;

/// Persistent disk-ID file stored at the root of each part-cache shard (beside `cladefs-parts/`
/// and `cladefs-versions/`), keeping rendezvous hashing stable across path reorderings.
const DISK_ID: &str = ".disk-id";

/// Probe file written/read/removed when probing a `Suspect`/`Offline`/`Returning` shard.
const PROBE_FILE: &str = ".health-probe";

/// Reads or creates a persistent non-zero random disk ID in `<root>/.disk-id`.
///
/// The part cache is rebuildable (`doc-28`), so a missing, torn/non-UTF-8, or invalid `.disk-id`
/// regenerates a fresh ID instead of failing daemon boot (board 12102), while real I/O errors
/// (such as `EIO` or `EACCES`) are still propagated.
fn load_or_create_disk_id(root: &Path) -> io::Result<u64> {
    let path = root.join(DISK_ID);
    match host_fs::read(&path) {
        Ok(bytes) => {
            if let Ok(text) = std::str::from_utf8(&bytes)
                && let Ok(id) = text.trim().parse::<u64>()
                && id != 0
            {
                return Ok(id);
            }
            log::warn!(
                "cladefs: corrupt part-cache disk id at {} ({} bytes); regenerating",
                path.display(),
                bytes.len()
            );
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    #[cfg(madsim)]
    let id = {
        // Deterministic per shard path under madsim so determinism checks replay identical JBOD
        // placement across runs without drawing from process-local `rand::thread_rng()`.
        let digest = Sha256::digest(root.to_string_lossy().as_bytes());
        u64::from_le_bytes(digest[..8].try_into().expect("sha256 has 32 bytes")) | 1
    };
    #[cfg(not(madsim))]
    let id = rand::random::<u64>() | 1;
    let tmp = root.join(".disk-id.new");
    let content = format!("{id}\n");
    {
        let file =
            host_fs::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
        file.write_all_at(content.as_bytes(), 0)?;
        file.sync_all()?;
    }
    host_fs::rename(&tmp, &path)?;
    host_fs::sync_dir(root)?;
    Ok(id)
}

/// Computes a weighted rendezvous score in `(0, +inf)` for `(disk_id, key)` with `weight >= 1`.
/// Using `-weight / ln(u)` for uniform `u in (0, 1)` picks shard `k` with exact probability
/// `weight_k / sum(weight)` and moves the minimal fraction of keys when shards are added/removed.
fn weighted_score(disk_id: u64, weight: u64, key: &str) -> f64 {
    let mut hasher = Sha256::new();
    hasher.update(disk_id.to_le_bytes());
    hasher.update((key.len() as u64).to_le_bytes());
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let h = u64::from_le_bytes(digest[..8].try_into().expect("sha256 has 32 bytes"));
    let u = ((h >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
    -(weight.max(1) as f64) / u.ln()
}

/// Apportions `total` proportionally to `weights`, assigning any remainder to the largest shards
/// so the sum equals `total` (unless `total == u64::MAX`, in which case every shard gets
/// `u64::MAX`).
fn apportion(total: u64, weights: &[u64]) -> Vec<u64> {
    let n = weights.len();
    if n == 0 {
        return Vec::new();
    }
    if total == u64::MAX {
        return vec![u64::MAX; n];
    }
    let sum: u128 = weights.iter().map(|&w| u128::from(w.max(1))).sum();
    let mut shares: Vec<u64> = weights
        .iter()
        .map(|&w| ((u128::from(total) * u128::from(w.max(1))) / sum) as u64)
        .collect();
    let mut rem = total.saturating_sub(shares.iter().copied().sum::<u64>());
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(weights[i]));
    for i in order {
        if rem == 0 {
            break;
        }
        shares[i] = shares[i].saturating_add(1);
        rem -= 1;
    }
    shares
}

impl Shard {
    fn open_on(host: &crate::Host, dir: &Path, budget: u64) -> io::Result<Self> {
        let versions = dir.join(VERSIONS);
        let superseding = dir.join(SUPERSEDING);
        let parts_dir = dir.join(FILES);
        host_fs::create_dir_all(&parts_dir)?;
        host_fs::create_dir_all(&superseding)?;
        let flock = lock(&parts_dir)?;
        let disk_id = load_or_create_disk_id(dir)?;
        // What an earlier cache's host left of its cells at versions, which it alone had: they
        // hold nothing of their own.
        match host_fs::remove_dir_all(&versions) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => host_fs::create_dir(&versions)?,
        }
        let files = Files::new_on(host, parts_dir)?;
        let disk = files.disk();
        let sample_size = disk.sample().map_or(1, |s| s.size.max(1));
        let mut found = Vec::new();
        files.walk(Path::new(""), &mut found)?;
        // By when each was written last: it was read then, if not since.
        found.sort_by_key(|(_, found)| found.modified);
        let mut kept = Index::new(disk);
        for (key, found) in found {
            kept.take(found.bytes());
            kept.insert(&key, found);
        }
        let shard = Self {
            disks: host.disks.clone(),
            root: dir.to_owned(),
            files,
            disk_id: AtomicU64::new(disk_id),
            initialized: AtomicBool::new(true),
            reconciled: AtomicBool::new(true),
            disk_size: AtomicU64::new(sample_size),
            budget: AtomicU64::new(budget),
            governed: AtomicU64::new(u64::MAX),
            kept: Mutex::new(kept),
            settled: Condvar::new(),
            versions,
            superseding,
            health: ShardHealthState::new(),
            pending_forgets: Mutex::new(PendingForgets::default()),
            needs_marker_settle: AtomicBool::new(false),
            lock: Mutex::new(Some(flock)),
        };
        shard.set_limit(u64::MAX)?;
        Ok(shard)
    }

    /// Creates an offline placeholder shard for a JBOD cache directory whose disk is dead at boot
    /// (board 15027). The shard serves no reads or fills until [`Shard::probe`] finds the disk
    /// healthy and runs [`Shard::initialize`].
    fn open_offline(disks: crate::host_disk::Disks, dir: &Path, budget: u64) -> Self {
        let versions = dir.join(VERSIONS);
        let superseding = dir.join(SUPERSEDING);
        let parts_dir = dir.join(FILES);
        let files = Files::offline(parts_dir);
        let kept = Index::new(files.disk());
        Self {
            disks,
            root: dir.to_owned(),
            files,
            disk_id: AtomicU64::new(0),
            initialized: AtomicBool::new(false),
            reconciled: AtomicBool::new(false),
            disk_size: AtomicU64::new(1),
            budget: AtomicU64::new(budget),
            governed: AtomicU64::new(u64::MAX),
            kept: Mutex::new(kept),
            settled: Condvar::new(),
            versions,
            superseding,
            health: ShardHealthState::offline(),
            pending_forgets: Mutex::new(PendingForgets::default()),
            needs_marker_settle: AtomicBool::new(false),
            lock: Mutex::new(None),
        }
    }

    fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }

    fn is_reconciled(&self) -> bool {
        self.reconciled.load(Ordering::SeqCst)
    }

    fn disk_id(&self) -> u64 {
        self.disk_id.load(Ordering::Relaxed)
    }

    /// Completes one-time on-disk initialization for a shard that booted offline (board 15027).
    /// Returns `Ok(true)` if this call initialized it, `Ok(false)` if already initialized.
    fn initialize(&self) -> io::Result<bool> {
        let mut lock_slot = self.lock.lock().unwrap();
        if self.is_initialized() {
            return Ok(false);
        }
        host_fs::create_dir_all(&self.files.dir)?;
        host_fs::create_dir_all(&self.superseding)?;
        let flock = lock(&self.files.dir)?;
        let disk_id = load_or_create_disk_id(&self.root)?;
        match host_fs::remove_dir_all(&self.versions) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => host_fs::create_dir(&self.versions)?,
        }
        bypassed(&self.files.dir)?;
        let disk = HostDisk::of_disks(&self.disks, &self.files.dir)?;
        let sample_size = disk.sample().map_or(1, |s| s.size.max(1));
        let mut found = Vec::new();
        self.files.walk(Path::new(""), &mut found)?;
        found.sort_by_key(|(_, found)| found.modified);
        // Snapshot `pending_forgets` and build the new `Index` off-lock with O(1) `HashSet`
        // lookups so healthy-shard adoptions never stall on a linear scan during recovery
        // (board 15150, review 352 #2074).
        let pending_snap: HashSet<String> = self.pending_forgets.lock().unwrap().queued.clone();
        let mut built = Index::new(disk.clone());
        for (key, found) in found {
            if pending_snap.contains(&key) {
                built.removing.insert(key);
            } else {
                built.take(found.bytes());
                built.insert(&key, found);
            }
        }
        self.files.set_disk(disk);
        self.disk_id.store(disk_id, Ordering::Relaxed);
        self.disk_size.store(sample_size, Ordering::Relaxed);
        *lock_slot = Some(flock);
        {
            // Keep lock order `kept -> pending_forgets`, apply any forgets queued after
            // `pending_snap`, and publish `initialized` while holding both locks so concurrent
            // `drop_superseded` calls either queue before this check or observe `initialized` and
            // forget directly from `kept`.
            let mut kept = self.kept.lock().unwrap();
            let pending = self.pending_forgets.lock().unwrap();
            *kept = built;
            for key in pending.queued.difference(&pending_snap) {
                kept.drop_for_supersede(key);
                kept.removing.insert(key.clone());
            }
            self.initialized.store(true, Ordering::Release);
        }
        log::info!(
            "cladefs: initialized previously offline part cache shard {}",
            self.root.display()
        );
        Ok(true)
    }

    fn set_budget(&self, budget: u64) -> io::Result<u64> {
        self.budget.store(budget, Ordering::Relaxed);
        let evicted = self.kept.lock().unwrap().evict_toward(self.capacity());
        self.evict(evicted)?;
        Ok(self.bytes())
    }

    fn set_limit(&self, bytes: u64) -> io::Result<u64> {
        self.governed.store(bytes, Ordering::SeqCst);
        let evicted = self.kept.lock().unwrap().evict_toward(self.capacity());
        self.evict(evicted)?;
        Ok(self.bytes())
    }

    fn weight(&self) -> u64 {
        let allowance = self.files.disk().allowance();
        if allowance < u64::MAX {
            allowance.max(1)
        } else {
            self.disk_size.load(Ordering::Relaxed).max(1)
        }
    }

    fn record_io<T>(&self, res: io::Result<T>) -> io::Result<T> {
        match &res {
            Ok(_) => self.health.on_io_success(),
            Err(err) => self.health.on_io_error(&self.files.dir, err),
        }
        res
    }

    /// Probes its disk, if it isn't online. Returns `Some(initialized_now)` when the probe finds
    /// the shard no longer offline (so that what was put off on it can be done, and a shard that
    /// booted offline runs post-initialization cleanup).
    fn probe(&self) -> Option<bool> {
        if self.health.is_online() {
            return None;
        }
        let path = self.root.join(PROBE_FILE);
        let res = (|| -> io::Result<bool> {
            host_fs::create_dir_all(&self.root)?;
            let block = crate::direct::DIRECT_BLOCK as usize;
            let mut wbuf = crate::direct::Buffer::new(block);
            wbuf.bytes_mut().fill(0x5a);
            {
                let file = host_fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&path)?;
                crate::direct::bypass(&file, &path)?;
                file.write_all_at(wbuf.bytes(), 0)?;
                file.sync_all()?;
            }
            let mut rbuf = crate::direct::Buffer::new(block);
            {
                let file = host_fs::File::open(&path)?;
                crate::direct::bypass(&file, &path)?;
                file.read_exact_at(rbuf.bytes_mut(), 0)?;
            }
            // Best-effort cleanup of the temporary probe file; probe outcome is decided by the
            // direct-I/O read-back check and logged on error below.
            if let Err(err) = host_fs::remove_file(&path) {
                log::warn!("cladefs: removing probe file {}: {err}", path.display());
            }
            if rbuf.bytes() != wbuf.bytes() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "probe mismatch"));
            }
            if !self.is_initialized() {
                return self.initialize();
            }
            Ok(!self.reconciled.load(Ordering::Acquire))
        })();
        match res {
            Ok(true) => {
                // Keep a freshly initialized / unreconciled shard `Offline` until
                // `Cache::on_shard_recovered` reconciles superseding markers and drains deferred
                // forgets so concurrent reads never observe stale copies (board 15150).
                Some(true)
            }
            Ok(false) => {
                self.health.on_io_success();
                (!self.health.is_offline()).then_some(false)
            }
            Err(err) => {
                self.health.on_probe_error(&self.files.dir, &err);
                log::warn!(
                    "cladefs: part cache shard {} health probe failed: {err}",
                    self.root.display()
                );
                None
            }
        }
    }

    fn queue_pending_forget(&self, key: &str) {
        self.pending_forgets.lock().unwrap().insert(key.to_owned(), false);
    }

    fn queue_pending_forget_inner(&self, key: &str, superseded_by_peer: bool) {
        self.pending_forgets.lock().unwrap().insert(key.to_owned(), superseded_by_peer);
    }

    /// Drops every currently indexed key on this shard and unlinks its file (queuing into
    /// `pending_forgets` if unlink fails), advancing `Index::epoch` so any concurrent eviction
    /// rollback cannot restore a stale entry after invalidation (review 352 #2071, review 353
    /// #2077).
    fn invalidate_all(&self) {
        let keys: Vec<String> = {
            let mut kept = self.kept.lock().unwrap();
            kept.epoch = kept.epoch.wrapping_add(1);
            kept.objects.keys().cloned().collect()
        };
        for key in keys {
            self.drop_superseded(&key, false);
        }
    }

    /// Drops its copy of the object at `key` during reconciliation or local invalidation: from its
    /// index at once, and its file now, unless `defer` (an offline disk's unlink never blocks a
    /// healthy disk's adoption). One put off, or whose unlink fails, or busy (its file goes once
    /// done), stays `removing` and pending until a drain ([`Shard::drain_superseded`]). Returns
    /// whether nothing of it is left to do.
    fn drop_superseded(&self, key: &str, defer: bool) -> bool {
        self.drop_superseded_inner(key, defer, false)
    }

    /// Drops its copy of the object at `key` because a peer shard just completed a newer
    /// [`Cache::adopt`], tagging any deferred/pending forget with `superseded_by_peer` so
    /// recovery knows this shard's own superseding marker is obsolete (review 357 #2107).
    fn drop_superseded_by_peer(&self, key: &str, defer: bool) -> bool {
        self.drop_superseded_inner(key, defer, true)
    }

    fn drop_superseded_inner(&self, key: &str, defer: bool, by_peer: bool) -> bool {
        if !self.is_initialized() {
            self.queue_pending_forget_inner(key, by_peer);
            // Re-check `initialized` after queuing in case `Shard::initialize` raced and finished
            // scanning `pending_forgets` before our push (board 15150).
            if !self.is_initialized() {
                return false;
            }
        }
        let (unlink, busy, in_flight_remove) = {
            let mut kept = self.kept.lock().unwrap();
            let unlink = kept.drop_for_supersede(key);
            let busy = kept.objects.contains_key(key);
            // If a whole-object eviction is already unlinking `key` (`removing` without `objects`),
            // mark it superseded so eviction rollback cannot resurrect the stale copy on `EIO` and
            // queue a durable drain so the peer's marker stays until durable unlink finishes
            // (review 354 #2083).
            let in_flight_remove = !unlink && !busy && kept.removing.contains(key);
            if in_flight_remove {
                kept.superseded.insert(key.to_owned());
            }
            (unlink, busy, in_flight_remove)
        };
        if unlink && !defer {
            match self.files.remove_durably(key) {
                Err(err) => {
                    self.health.on_io_error(&self.files.dir, &err);
                    log::warn!("cladefs: removing the superseded copy of {key}: {err}");
                }
                Ok(()) => {
                    let mut kept = self.kept.lock().unwrap();
                    kept.removing.remove(key);
                    kept.superseded.remove(key);
                    return true;
                }
            }
        } else if !unlink && !busy && !in_flight_remove {
            return true;
        }
        self.queue_pending_forget_inner(key, by_peer);
        false
    }

    /// Unlinks the files of the superseded copies pending ([`Shard::drop_superseded`]) that it can:
    /// those still busy, or whose unlink fails, stay pending. Keeps in-flight unlinks visible to
    /// [`Shard::pending`] until durable removal completes so concurrent recovery cannot clear a
    /// peer's superseding marker prematurely (review 353 #2078). Returns the keys of those gone.
    fn drain_superseded(&self) -> Vec<String> {
        if !self.is_initialized() {
            return Vec::new();
        }
        let batch = {
            let mut pending = self.pending_forgets.lock().unwrap();
            let batch = std::mem::take(&mut pending.queued);
            for key in &batch {
                *pending.in_flight.entry(key.clone()).or_default() += 1;
            }
            batch
        };
        let mut gone = Vec::new();
        for key in batch {
            let busy = {
                let mut kept = self.kept.lock().unwrap();
                // Busy: forgotten, its file goes once done (`Index::release`); kept anew; or owned
                // by an in-flight `Evicted::Remove` inside `Shard::evict` (review 355 #2089).
                // Either way its marker stays until a later drain, or the next opening.
                if kept.objects.contains_key(&key) || kept.evicting.contains(&key) {
                    true
                } else {
                    kept.removing.insert(key.clone());
                    false
                }
            };
            if busy {
                let mut pending = self.pending_forgets.lock().unwrap();
                pending.queued.insert(key.clone());
                decrement_refcount(&mut pending.in_flight, &key);
                continue;
            }
            match self.files.remove_durably(&key) {
                Err(err) => {
                    self.health.on_io_error(&self.files.dir, &err);
                    log::warn!("cladefs: removing the superseded copy of {key}: {err}");
                    let mut pending = self.pending_forgets.lock().unwrap();
                    pending.queued.insert(key.clone());
                    decrement_refcount(&mut pending.in_flight, &key);
                }
                Ok(()) => {
                    {
                        let mut kept = self.kept.lock().unwrap();
                        kept.removing.remove(&key);
                        kept.superseded.remove(&key);
                    }
                    let mut pending = self.pending_forgets.lock().unwrap();
                    decrement_refcount(&mut pending.in_flight, &key);
                    if !pending.contains(&key) {
                        pending.superseded_by_peer.remove(&key);
                    }
                    gone.push(key);
                }
            }
        }
        gone
    }

    /// Whether any unlink of `key` is pending here (superseded copy or local failed unlink).
    fn pending(&self, key: &str) -> bool {
        self.pending_forgets.lock().unwrap().contains(key)
    }

    /// Whether `key` is specifically pending deletion because a peer shard superseded this shard
    /// via [`Cache::adopt`] (review 357 #2107).
    fn is_superseded_by_peer(&self, key: &str) -> bool {
        self.pending_forgets.lock().unwrap().is_superseded_by_peer(key)
    }

    /// Marks, durably, that the object it is adopting at `key` supersedes other shards' copies.
    fn mark_superseding(&self, key: &str) -> io::Result<()> {
        let path = self.superseding.join(marker_name(key));
        let marked = (|| {
            let file = host_fs::OpenOptions::new().write(true).create(true).open(&path)?;
            file.sync_all()?;
            host_fs::sync_dir(&self.superseding)
        })();
        self.record_io(marked)
    }

    /// Removes its marker of `key`, if it has one: what a stale one costs is a refetch. On
    /// non-`NotFound` error, marks `needs_marker_settle` so a later governor pass retries it
    /// (review 353 #2080).
    fn unmark_superseding(&self, key: &str) {
        let path = self.superseding.join(marker_name(key));
        if let Err(err) = host_fs::remove_file(&path)
            && err.kind() != io::ErrorKind::NotFound
        {
            self.needs_marker_settle.store(true, Ordering::Release);
            log::warn!("cladefs: removing {}: {err}", path.display());
        }
    }

    /// Whether this shard still carries a superseding marker for `key` on disk; returns I/O errors
    /// rather than assuming presence (review 355 #2090, review 356 #2101).
    fn has_superseding_marker(&self, key: &str) -> io::Result<bool> {
        let path = self.superseding.join(marker_name(key));
        match host_fs::metadata(&path) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// The keys it marked superseding ([`Shard::mark_superseding`]), those of names no marker's
    /// removed.
    fn superseding(&self) -> io::Result<Vec<String>> {
        let mut keys = Vec::new();
        for entry in host_fs::read_dir(&self.superseding)? {
            let entry = entry?;
            match entry.file_name().to_str().and_then(marker_key) {
                Some(key) => keys.push(key),
                None => {
                    log::warn!("cladefs: removing {}: no marker", entry.path().display());
                    host_fs::remove_file(entry.path())?;
                }
            }
        }
        Ok(keys)
    }

    fn has_key(&self, key: &str) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects.contains_key(key)
    }

    /// Whether this shard holds `key`, is removing it, or booted offline and has not been walked
    /// yet (so its disk may hold an earlier copy of `key` that must be superseded on recovery).
    fn may_hold(&self, key: &str) -> bool {
        if !self.is_initialized() {
            return true;
        }
        let kept = self.kept.lock().unwrap();
        kept.objects.contains_key(key) || kept.removing.contains(key)
    }

    fn holds(&self, key: &str, part: u64) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects.get(key).is_some_and(|object| object.kept.contains_key(&part))
    }

    /// Whether both the object's tail (`readable()`) and `part` are kept in this shard's index,
    /// guaranteeing a local cache hit without touching disk or fetching the tail (board 15816).
    fn holds_readable_part(&self, key: &str, part: u64) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects
            .get(key)
            .is_some_and(|object| object.readable() && object.kept.contains_key(&part))
    }

    fn holds_any(&self, key: &str) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects.get(key).is_some_and(|object| !object.kept.is_empty())
    }

    fn holds_all(&self, key: &str) -> bool {
        let kept = self.kept.lock().unwrap();
        kept.objects.get(key).is_some_and(|object| {
            object.readable()
                && (0..object.parts.stored.len() as u64).all(|part| object.kept.contains_key(&part))
        })
    }

    fn tail(&self, key: &str) -> io::Result<Option<object::Tail>> {
        let (place, frame) = {
            let mut kept = self.kept.lock().unwrap();
            let Some(object) = kept.objects.get(key).filter(|object| object.readable()) else {
                return Ok(None);
            };
            let found = (object.place(TAIL), object.parts.frame);
            kept.touch(key, TAIL);
            found
        };
        let Some(bytes) = self.read(key, place)? else { return Ok(None) };
        match object::Tail::of(key, bytes) {
            Ok(tail) if tail.parts.frame == frame => Ok(Some(tail)),
            checked => {
                let failed =
                    checked.err().map_or("its frame changed".into(), |err| err.to_string());
                log::warn!("cladefs: the tail of {key} in the cache: {failed}");
                self.forget(key)?;
                Ok(None)
            }
        }
    }

    /// The stored bytes of part `part` of the object at `key` along with the `Stored` descriptor
    /// from the cache's tail whose CRC was verified.
    fn part_meta(
        &self,
        key: &str,
        part: u64,
    ) -> io::Result<Option<(extent_frame::Stored, Vec<u8>)>> {
        let stored = {
            let mut kept = self.kept.lock().unwrap();
            let Some(object) = kept.objects.get(key) else { return Ok(None) };
            let Some(&stored) = object.parts.stored.get(part as usize) else { return Ok(None) };
            if !object.kept.contains_key(&part) {
                return Ok(None);
            }
            kept.touch(key, part);
            stored
        };
        let Some(bytes) = self.read(key, stored.range())? else { return Ok(None) };
        if stored.check(&bytes).is_ok() {
            return Ok(Some((stored, bytes)));
        }
        // Zeros are where no part is, a hole its filesystem reads as data (APFS fills those near
        // a write): what an opening counts kept unread, not a part gone bad.
        match bytes.iter().all(|&byte| byte == 0) {
            true => log::debug!("cladefs: part {part} of {key} in the cache is zeros"),
            false => log::warn!("cladefs: part {part} of {key} in the cache failed its CRC"),
        }
        self.forget_part(key, part)?;
        Ok(None)
    }

    /// Reads part `part` of `key` into a reused direct-I/O bounce buffer, verifies the CRC from
    /// the cache's tail (forgetting the part if corrupt), and passes `(stored, bytes)` to `f` in
    /// place without allocating an intermediate `Vec<u8>` (board 2530 / TASK-567, review 492
    /// #3097).
    fn with_part<R>(
        &self,
        key: &str,
        part: u64,
        f: impl FnOnce(extent_frame::Stored, &mut [u8]) -> R,
    ) -> io::Result<Option<R>> {
        let stored = {
            let mut kept = self.kept.lock().unwrap();
            let Some(object) = kept.objects.get(key) else { return Ok(None) };
            let Some(&stored) = object.parts.stored.get(part as usize) else { return Ok(None) };
            if !object.kept.contains_key(&part) {
                return Ok(None);
            }
            kept.touch(key, part);
            stored
        };
        let mut callback = Some(f);
        let outcome = self.read_with(key, stored.range(), |bytes| {
            if stored.check(bytes).is_ok() {
                Ok((callback.take().unwrap())(stored, bytes))
            } else {
                Err(bytes.iter().all(|&byte| byte == 0))
            }
        })?;
        match outcome {
            Some(Ok(result)) => Ok(Some(result)),
            Some(Err(all_zeros)) => {
                match all_zeros {
                    true => log::debug!("cladefs: part {part} of {key} in the cache is zeros"),
                    false => {
                        log::warn!("cladefs: part {part} of {key} in the cache failed its CRC")
                    }
                }
                self.forget_part(key, part)?;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    fn read(&self, key: &str, place: Range<u64>) -> io::Result<Option<Vec<u8>>> {
        match self.files.read(key, place) {
            Ok(bytes) => {
                self.health.on_io_success();
                Ok(Some(bytes))
            }
            Err(err)
                if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof) =>
            {
                self.forget(key)?;
                Ok(None)
            }
            Err(err) => {
                self.health.on_io_error(&self.files.dir, &err);
                Err(err)
            }
        }
    }

    fn read_with<R>(
        &self,
        key: &str,
        place: Range<u64>,
        f: impl FnOnce(&mut [u8]) -> R,
    ) -> io::Result<Option<R>> {
        match self.files.read_with(key, place, f) {
            Ok(value) => {
                self.health.on_io_success();
                Ok(Some(value))
            }
            Err(err)
                if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof) =>
            {
                self.forget(key)?;
                Ok(None)
            }
            Err(err) => {
                self.health.on_io_error(&self.files.dir, &err);
                Err(err)
            }
        }
    }

    /// Keeps `tail` on this shard. Returns `Ok(true)` if kept (or already kept/busy), `Ok(false)`
    /// if `tail` did not fit this shard's capacity (allowing JBOD failover to another shard).
    fn keep_tail(&self, key: &str, tail: &object::Tail) -> io::Result<bool> {
        let len = tail.bytes.len() as u64;
        if len > self.capacity() {
            return Ok(false);
        }
        let mut kept = self.kept.lock().unwrap();
        if let Some(object) = kept.objects.get(key)
            && object.parts != tail.parts
            && object.busy.is_empty()
        {
            let gone = Vec::from_iter(kept.evict_object(key));
            drop(kept);
            self.evict(gone)?;
            kept = self.kept.lock().unwrap();
        }
        match kept.objects.get(key) {
            Some(object) if object.readable() && object.parts == tail.parts => {
                kept.touch(key, TAIL);
                return Ok(true);
            }
            // Being written, or forgotten; or another object, parts of it busy.
            Some(_) => return Ok(true),
            None if kept.removing.contains(key) => return Ok(true),
            None => {}
        }
        kept.objects.insert(key.to_owned(), Object::writing(tail.parts.clone(), TAIL));
        let (mut fits, mut evicted) = kept.make_room(self.capacity(), len);
        if fits {
            kept.take(len);
            // Publish `disk.cache` before re-checking both per-shard capacity AND aggregate
            // `disk.cache` across sibling shards sharing the same `HostDisk` (Dekker exclusion
            // with concurrent CAS and sibling-shard fills; review 571 #3674, review 578 #3721).
            std::sync::atomic::fence(Ordering::SeqCst);
            if kept.bytes > self.capacity()
                || kept.disk.cache.get() > kept.disk.spare_for_part_cache()
            {
                kept.give(len);
                fits = false;
            }
        }
        if fits {
            kept.disk.cache_writing.add(len);
        } else {
            evicted.extend(kept.freed(key, TAIL));
        }
        drop(kept);
        if !fits {
            self.settled.notify_all();
        }
        let evicting = self.evict(evicted);
        if !fits {
            evicting?;
            return Ok(false);
        }
        let frame = tail.parts.frame;
        let written = evicting
            .and_then(|()| self.files.create(key, frame.size()))
            .and_then(|()| self.files.write(key, frame.tail().start, &tail.bytes));
        self.record_io(self.settle(key, TAIL, written))?;
        Ok(true)
    }

    /// Keeps `bytes` as part `part` of `key`, returning `Ok(true)` iff the part was newly written
    /// and settled on disk, or `Ok(false)` if already present, busy, mismatched with the cached
    /// tail generation (checked in both debug and release builds, review 372 #2212/#2219), or
    /// unable to fit.
    fn keep_part(&self, key: &str, part: u64, bytes: &[u8]) -> io::Result<bool> {
        self.keep_part_inner(key, part, bytes, None, None)
    }

    /// Core implementation of [`Shard::keep_part`]:
    /// - When `tail` is `Some` and the cache evicted or forgot `key`'s tail (or never had room for
    ///   it while it stayed in fetcher RAM), re-keeps `tail` first before storing `part` (board
    ///   2528 / TASK-566).
    /// - When `verified` matches the cached tail's [`extent_frame::Stored`] entry, skips the
    ///   redundant CRC32 check because the caller already verified `bytes` against the exact same
    ///   `Stored` metadata (board 2530 / TASK-567).
    fn keep_part_inner(
        &self,
        key: &str,
        part: u64,
        bytes: &[u8],
        verified: Option<&extent_frame::Stored>,
        tail: Option<&object::Tail>,
    ) -> io::Result<bool> {
        let lookup = || {
            let kept = self.kept.lock().unwrap();
            match kept.objects.get(key) {
                Some(object) if object.readable() => {
                    (true, object.parts.stored.get(part as usize).copied())
                }
                _ => (false, None),
            }
        };
        // Its tail being written by another reader of it, which `keep_tail` leaves be: waited for,
        // rather than this part dropped, its bytes fetched for nothing (board 16982).
        let lookup_settled = || {
            self.tail_settled(key);
            lookup()
        };
        let stored = match lookup_settled() {
            (true, Some(stored)) => stored,
            (true, None) => return Ok(false),
            (false, _) => {
                let Some(tail) = tail else { return Ok(false) };
                if !self.keep_tail(key, tail)? {
                    return Ok(false);
                }
                match lookup_settled() {
                    (true, Some(stored)) => stored,
                    _ => return Ok(false),
                }
            }
        };
        let len_usize = usize::try_from(stored.len).unwrap_or(usize::MAX);
        if bytes.len() != len_usize {
            log::warn!(
                "cladefs: skipping part {part} of {key}: buffer len {} != cached tail stored len {}",
                bytes.len(),
                stored.len
            );
            return Ok(false);
        }
        let slice = bytes;
        if verified != Some(&stored) && stored.check(slice).is_err() {
            log::warn!(
                "cladefs: skipping part {part} of {key}: CRC/length mismatch with cached tail"
            );
            return Ok(false);
        }
        let len = stored.len;
        if len > self.capacity() {
            return Ok(false);
        }
        let (fits, evicted) = {
            let mut kept = self.kept.lock().unwrap();
            let Some(object) = kept.objects.get_mut(key) else { return Ok(false) };
            if !object.readable()
                || object.parts.stored.get(part as usize) != Some(&stored)
                || object.kept.contains_key(&part)
                || object.busy.contains_key(&part)
            {
                return Ok(false);
            }
            object.busy.insert(part, Busy::Writing);
            let (mut fits, mut evicted) = kept.make_room(self.capacity(), len);
            if fits {
                kept.take(len);
                std::sync::atomic::fence(Ordering::SeqCst);
                if kept.bytes > self.capacity()
                    || kept.disk.cache.get() > kept.disk.spare_for_part_cache()
                {
                    kept.give(len);
                    fits = false;
                }
            }
            if fits {
                kept.disk.cache_writing.add(len);
            } else {
                evicted.extend(kept.freed(key, part));
            }
            (fits, evicted)
        };
        let evicting = self.evict(evicted);
        if !fits {
            evicting?;
            return Ok(false);
        }
        let written = evicting.and_then(|()| self.files.write(key, stored.offset, slice));
        self.record_io(self.settle(key, part, written))?;
        Ok(true)
    }

    /// Waits while the object at `key`'s tail is being written: by another writer of it, whose
    /// write settles or is given up outside this one, which holds nothing meanwhile. Under madsim
    /// a tail's write runs whole within one blocking step, so this never waits there.
    fn tail_settled(&self, key: &str) {
        let kept = self.kept.lock().unwrap();
        let writing = |index: &mut Index| {
            index.objects.get(key).is_some_and(|object| {
                !object.readable() && matches!(object.busy.get(&TAIL), Some(Busy::Writing))
            })
        };
        drop(self.settled.wait_while(kept, writing).unwrap());
    }

    fn settle(&self, key: &str, part: u64, written: io::Result<()>) -> io::Result<()> {
        let gone = self.kept.lock().unwrap().written(key, part, written.is_ok());
        if part == TAIL {
            self.settled.notify_all();
        }
        if let Err(err) = self.evict(Vec::from_iter(gone)) {
            log::warn!("cladefs: removing {key} from the cache: {err}");
        }
        written
    }

    fn adopt(&self, key: &str, from: &Path) -> io::Result<bool> {
        let found = self.files.found(from, key)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: no object", from.display()))
        })?;
        let len = found.bytes();
        if len > self.capacity() {
            return Ok(false);
        }
        let (replaced, evicted) = {
            let mut kept = self.kept.lock().unwrap();
            let replaced = match kept.objects.get(key) {
                _ if kept.removing.contains(key) => return Ok(false),
                Some(object) if !object.busy.is_empty() => return Ok(false),
                // Its file goes with the rename, which replaces it; keep its state so a failed
                // eviction or rename restores it rather than dropping an object still on disk
                // (board 15049).
                Some(_) => kept.take_idle_object(key),
                None => {
                    kept.removing.insert(key.to_owned());
                    None
                }
            };
            let (mut fits, evicted) = kept.make_room(self.capacity(), len);
            if fits {
                kept.take(len);
                std::sync::atomic::fence(Ordering::SeqCst);
                if kept.bytes > self.capacity()
                    || kept.disk.cache.get() > kept.disk.spare_for_part_cache()
                {
                    kept.give(len);
                    fits = false;
                }
            }
            if !fits {
                if let Some((parts, kept_parts)) = replaced {
                    kept.restore_object(key, parts, kept_parts);
                } else {
                    kept.removing.remove(key);
                }
                drop(kept);
                self.evict(evicted)?;
                return Ok(false);
            }
            (replaced, evicted)
        };
        let evicting = self.evict(evicted);
        let renamed = evicting.and_then(|()| self.files.rename(from, key));
        let prune_failed = if renamed.is_err() && replaced.is_none() {
            self.files.prune_empty_parents(&self.files.path(key)).is_err()
        } else {
            false
        };
        let mut kept = self.kept.lock().unwrap();
        match renamed {
            Ok(()) => {
                kept.removing.remove(key);
                kept.insert(key, found);
                self.health.on_io_success();
                Ok(true)
            }
            Err(err) => {
                kept.give(len);
                if let Some((parts, kept_parts)) = replaced {
                    kept.restore_object(key, parts, kept_parts);
                } else if prune_failed {
                    drop(kept);
                    self.queue_pending_forget(key);
                } else {
                    kept.removing.remove(key);
                }
                self.health.on_io_error(&self.files.dir, &err);
                Err(err)
            }
        }
    }

    fn forget(&self, key: &str) -> io::Result<()> {
        let gone = self.kept.lock().unwrap().forget(key);
        self.evict(Vec::from_iter(gone))
    }

    fn forget_part(&self, key: &str, part: u64) -> io::Result<()> {
        let evicted = {
            let mut kept = self.kept.lock().unwrap();
            match kept.objects.get(key) {
                Some(object) if object.kept.contains_key(&part) => kept.evict(key, part),
                _ => return Ok(()),
            }
        };
        self.evict(Vec::from_iter(evicted))
    }

    fn capacity(&self) -> u64 {
        let base = self.budget.load(Ordering::Relaxed).min(self.governed.load(Ordering::SeqCst));
        let capped = match self.files.disk().cache_cap() {
            Some(cap) => base.min(cap),
            None => base,
        };
        capped.min(self.files.disk().spare_for_part_cache())
    }

    fn allows_fills(&self) -> bool {
        self.is_initialized() && !self.health.is_offline() && self.files.disk().accepts_writes()
    }

    fn bytes(&self) -> u64 {
        self.kept.lock().unwrap().bytes
    }

    fn evict(&self, evicted: Vec<Evicted>) -> io::Result<()> {
        let present = |done: io::Result<()>| match done {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            done => done,
        };
        let mut done = Ok(());
        let mut queue = std::collections::VecDeque::from(evicted);
        while let Some(next) = queue.pop_front() {
            match next {
                Evicted::Punch { key, part, place } => {
                    let res = present(self.files.punch(&key, place));
                    match res {
                        Ok(()) => {
                            let gone = self.kept.lock().unwrap().freed(&key, part);
                            queue.extend(gone);
                        }
                        Err(err) => {
                            self.health.on_io_error(&self.files.dir, &err);
                            done = done.and(Err(err));
                            let gone = self.kept.lock().unwrap().restore_punched(&key, part);
                            queue.extend(gone);
                        }
                    }
                }
                Evicted::Remove { key, rollback } => {
                    // Pin the parent directory inode BEFORE unlinking so concurrent directory
                    // pruning + recreation cannot redirect the subsequent fsync onto a replacement
                    // directory inode (review 394 #2397).
                    let res = self.files.open_parent_for_remove(&key).and_then(|pinned| {
                        present(self.files.remove_file(&key))?;
                        Ok(pinned)
                    });
                    match res {
                        Ok(pinned) => {
                            // Sync the pinned parent directory inode and surviving ancestors
                            // before clearing `kept.removing` so an ordinary eviction cannot
                            // appear gone to a peer `Cache::adopt` before its unlink is durable
                            // across power loss (board 15553, review 394 #2397).
                            if let Err(err) =
                                self.files.sync_removed_parent(&key, pinned).and_then(|()| {
                                    self.files.prune_empty_parents(&self.files.path(&key))
                                })
                            {
                                self.health.on_io_error(&self.files.dir, &err);
                                done = done.and(Err(err));
                                {
                                    let mut kept = self.kept.lock().unwrap();
                                    kept.evicting.remove(&key);
                                    kept.superseded.remove(&key);
                                }
                                self.queue_pending_forget(&key);
                            } else {
                                let mut kept = self.kept.lock().unwrap();
                                kept.evicting.remove(&key);
                                // If superseded while eviction was in flight, keep `removing`
                                // until `drain_superseded` performs durable removal (review 354
                                // #2083, review 355 #2089).
                                if !kept.superseded.remove(&key) {
                                    kept.removing.remove(&key);
                                }
                            }
                        }
                        Err(err) => {
                            self.health.on_io_error(&self.files.dir, &err);
                            done = done.and(Err(err));
                            if let Some((epoch, parts, kept_parts)) = rollback {
                                let mut kept = self.kept.lock().unwrap();
                                kept.evicting.remove(&key);
                                let was_superseded = kept.superseded.remove(&key);
                                if kept.epoch == epoch && !was_superseded {
                                    kept.restore_object(&key, parts, kept_parts);
                                } else {
                                    // Invalidated or superseded while eviction was in flight: do
                                    // not resurrect the stale entry; leave it `removing` and retry
                                    // unlink (review 353 #2077, review 354 #2083, review 355
                                    // #2089).
                                    drop(kept);
                                    self.queue_pending_forget(&key);
                                }
                            } else {
                                // Leave `key` in `kept.removing` and queue a retry so the file is
                                // unlinked once the disk recovers (board 15049).
                                {
                                    let mut kept = self.kept.lock().unwrap();
                                    kept.evicting.remove(&key);
                                    kept.superseded.remove(&key);
                                }
                                self.queue_pending_forget(&key);
                            }
                        }
                    }
                }
            }
        }
        done
    }
}

/// cladefs: what a shard kept, its files, stays on its disk, which another opening of it counts
/// anew.
impl Drop for Shard {
    fn drop(&mut self) {
        let kept = self.kept.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        let bytes = kept.bytes;
        kept.give(bytes);
    }
}

impl Cache {
    /// The cache in `dir` on the process's default host outside `madsim` ([`Cache::open_on`]).
    #[cfg(not(madsim))]
    pub fn open(dir: &Path, budget: u64) -> io::Result<Self> {
        Self::open_on(crate::Host::process(), dir, budget)
    }

    /// The JBOD cache across `dirs` on the process's default host outside `madsim`.
    #[cfg(not(madsim))]
    pub fn open_all(dirs: &[PathBuf], budget: u64) -> io::Result<Self> {
        Self::open_all_on(crate::Host::process(), dirs, budget)
    }

    /// The cache in `dir` on `host`, keeping at most `budget` bytes of objects (`u64::MAX`, none),
    /// and what the disk governor leaves it, once it says ([`Cache::set_limit`]): what an earlier
    /// one kept, read from its files, those that fail their checks removed, then evicted, those
    /// read least recently first, as far as `budget` needs; and its directory of cells at versions
    /// emptied ([`Cache::versions`]). Fails while another cache has the directory.
    pub fn open_on(host: &crate::Host, dir: &Path, budget: u64) -> io::Result<Self> {
        Self::open_all_on(host, &[dir.to_owned()], budget)
    }

    /// Opens a JBOD part cache across one or more directories `dirs` on `host`, keeping at most
    /// `budget` bytes of objects across all shards combined (`u64::MAX` for unlimited, governed
    /// per-filesystem by the disk governor). When `budget` is finite, it is apportioned across
    /// shards proportionally to each shard's filesystem size. Refuses an empty list or duplicate
    /// directories. When multiple directories are configured and a subset fail with a disk I/O
    /// error at startup, the failing shards start `Offline` so the host still boots in degraded
    /// JBOD mode and re-initializes them when probes succeed (board 15027); a single-directory
    /// cache or a JBOD cache where every directory fails still returns the error.
    pub fn open_all_on(host: &crate::Host, dirs: &[PathBuf], budget: u64) -> io::Result<Self> {
        if dirs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "part cache requires at least one directory",
            ));
        }
        let mut seen_raw = HashSet::new();
        let mut seen_dirs = HashSet::new();
        let mut seen_devs = HashSet::new();
        let mut shards = Vec::with_capacity(dirs.len());
        let mut first_io_err: Option<io::Error> = None;
        for dir in dirs {
            if !seen_raw.insert(dir.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{}: duplicate part cache directory", dir.display()),
                ));
            }
            let opened = (|| -> io::Result<(PathBuf, Shard)> {
                host_fs::create_dir_all(dir)?;
                let canonical = host_fs::canonicalize(dir)?;
                if !seen_dirs.insert(canonical.clone()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{}: duplicate part cache directory", dir.display()),
                    ));
                }
                let shard = Shard::open_on(host, dir, u64::MAX)?;
                Ok((canonical, shard))
            })();
            match opened {
                Ok((_, shard)) => {
                    if let Some(dev) = shard.files.disk().dev()
                        && !seen_devs.insert(dev)
                    {
                        log::warn!(
                            "cladefs: part cache directory {} shares filesystem {dev:#x} with another shard",
                            dir.display()
                        );
                    }
                    shards.push(shard);
                }
                Err(err) if dirs.len() > 1 && is_disk_io_error(&err) => {
                    log::error!(
                        "cladefs: part cache shard {} offline at startup ({err}); continuing in degraded JBOD mode",
                        dir.display()
                    );
                    first_io_err.get_or_insert(err);
                    shards.push(Shard::open_offline(host.disks.clone(), dir, u64::MAX));
                }
                Err(err) => return Err(err),
            }
        }
        let healthy: Vec<u64> = shards
            .iter()
            .filter(|s| s.is_initialized())
            .map(|s| s.disk_size.load(Ordering::Relaxed))
            .collect();
        if healthy.is_empty() {
            return Err(first_io_err
                .unwrap_or_else(|| io::Error::other("all part cache shards failed to open")));
        }
        // Apportion budgets giving offline shards the average healthy disk size so healthy shards
        // stay within their normal share and offline shards inherit the expected budget on return.
        let avg_healthy = (healthy.iter().map(|&w| u128::from(w.max(1))).sum::<u128>()
            / healthy.len() as u128)
            .max(1) as u64;
        let weights: Vec<u64> =
            shards
                .iter()
                .map(|s| {
                    if s.is_initialized() {
                        s.disk_size.load(Ordering::Relaxed)
                    } else {
                        avg_healthy
                    }
                })
                .collect();
        let budgets = apportion(budget, &weights);
        let cache = Self {
            shards,
            total_budget: budget,
            versions_rr: AtomicUsize::new(0),
            marker_locks: new_marker_locks(),
        };
        cache.drop_superseded_found()?;
        // If any shard booted offline, its `superseding/` directory could not be scanned at
        // startup; drop pre-boot cached objects on the online shards rather than risk serving
        // stale entries superseded while the offline shard was last healthy (review 352 #2071).
        if cache.shards.iter().any(|s| !s.is_initialized()) {
            for shard in cache.shards.iter().filter(|s| s.is_initialized()) {
                shard.invalidate_all();
            }
        }
        for (shard, shard_budget) in cache.shards.iter().zip(budgets) {
            if shard.is_initialized() {
                shard.set_budget(shard_budget)?;
            } else {
                shard.budget.store(shard_budget, Ordering::Relaxed);
            }
        }
        Ok(cache)
    }

    /// Drops the copies that adoptions superseded, as their shards' markers say, which an earlier
    /// cache put off or failed to remove: its restart finds their files, indexed anew, beside the
    /// adopted objects (board 14755).
    fn drop_superseded_found(&self) -> io::Result<()> {
        self.drop_superseded_found_including(None).map(|_| ())
    }

    /// Reconciles superseding markers across initialized non-offline shards (plus an optional
    /// newly initialized shard `include_offline` that is still held `Offline` until reconciliation
    /// completes; board 15150). Queues superseded keys onto uninitialized shards via `may_hold`,
    /// and returns every marker key processed so callers can settle markers once `include_offline`
    /// transitions out of `Offline` (review 352 #2073).
    fn drop_superseded_found_including(
        &self,
        include_offline: Option<usize>,
    ) -> io::Result<Vec<String>> {
        self.drop_superseded_found_including_with_hook(include_offline, |_| {})
    }

    fn drop_superseded_found_including_with_hook(
        &self,
        include_offline: Option<usize>,
        mut after_list: impl FnMut(usize),
    ) -> io::Result<Vec<String>> {
        let mut first_err: Option<io::Error> = None;
        let mut processed = Vec::new();
        for (at, shard) in self.shards.iter().enumerate() {
            if !shard.is_initialized() || (shard.health.is_offline() && include_offline != Some(at))
            {
                continue;
            }
            let keys = match shard.superseding() {
                Ok(keys) => keys,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    continue;
                }
            };
            after_list(at);
            for key in keys {
                let _marker_guard = self.marker_lock(&key).lock().unwrap();
                // Re-check under `marker_lock` that `shard` still carries this marker on disk and
                // was not superseded by a peer's newer adoption; surface metadata errors so
                // recovery retries rather than acting on an unverified marker (review 355 #2090,
                // review 356 #2100, #2101, review 357 #2107).
                match shard.has_superseding_marker(&key) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        continue;
                    }
                }
                // Only treat `shard`'s marker as obsolete when a peer's newer `Cache::adopt`
                // specifically superseded `shard` (`is_superseded_by_peer`), NEVER on an ordinary
                // local failed unlink from `Shard::evict` / `Shard::forget` (review 357 #2107).
                if shard.is_superseded_by_peer(&key) {
                    shard.unmark_superseding(&key);
                    continue;
                }
                let mut drop_self = false;
                let mut peer_err = false;
                for (other_at, other) in self.shards.iter().enumerate() {
                    if other_at == at {
                        continue;
                    }
                    let other_accessible = other.is_initialized()
                        && (!other.health.is_offline() || include_offline == Some(other_at));
                    if other_accessible && !other.is_superseded_by_peer(&key) {
                        match other.has_superseding_marker(&key) {
                            Ok(true) => {
                                // Both `shard` and `other` carry unresolved superseding markers
                                // for `key` (e.g., after a restart where two disks each adopted
                                // `key` while another disk was offline). Markers carry no
                                // ordering, so drop BOTH copies to force a safe cache miss rather
                                // than risk electing the older copy (review 357 #2106).
                                drop_self = true;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                if first_err.is_none() {
                                    first_err = Some(err);
                                }
                                peer_err = true;
                                continue;
                            }
                        }
                    }
                    if !other.may_hold(&key) {
                        continue;
                    }
                    let defer = other.health.is_offline() && include_offline != Some(other_at);
                    other.drop_superseded(&key, defer);
                }
                if drop_self && shard.may_hold(&key) {
                    shard.drop_superseded(&key, false);
                }
                if !peer_err {
                    self.settle_superseding_locked(&key);
                    processed.push(key);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(processed),
        }
    }

    fn marker_lock(&self, key: &str) -> &Mutex<()> {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in key.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        &self.marker_locks[(h as usize) % MARKER_LOCK_STRIPES]
    }

    /// Removes the markers of `key` ([`SUPERSEDING`]) once no shard has a copy it superseded
    /// pending, serialized with `Cache::adopt(key)` via `marker_lock(key)` across the full check
    /// and unlink so settlement cannot unlink a fresh adoption's marker (review 354 #2082).
    fn settle_superseding(&self, key: &str) {
        let _marker_guard = self.marker_lock(key).lock().unwrap();
        self.settle_superseding_locked(key);
    }

    /// Inner marker settlement; caller must hold `self.marker_lock(key)`.
    fn settle_superseding_locked(&self, key: &str) {
        if self
            .shards
            .iter()
            .any(|shard| shard.pending(key) || !shard.is_initialized() || !shard.is_reconciled())
        {
            return;
        }
        for shard in &self.shards {
            if !shard.is_initialized() {
                continue;
            }
            if shard.health.is_offline() {
                shard.needs_marker_settle.store(true, Ordering::Release);
            } else {
                shard.unmark_superseding(key);
            }
        }
    }

    /// Scans shard `at`'s `superseding/` directory and settles any markers whose superseded copies
    /// have already drained. Clears `needs_marker_settle` BEFORE scanning so any concurrent failed
    /// `unmark_superseding` or offline skip during or after the scan re-sets it and is never lost
    /// (review 353 #2080, review 354 #2085).
    fn settle_shard_markers(&self, at: usize) {
        self.settle_shard_markers_with_hook(at, || {});
    }

    fn settle_shard_markers_with_hook(&self, at: usize, after_list: impl FnOnce()) {
        self.shards[at].needs_marker_settle.store(false, Ordering::SeqCst);
        match self.shards[at].superseding() {
            Ok(keys) => {
                after_list();
                for key in keys {
                    self.settle_superseding(&key);
                }
            }
            Err(err) => {
                self.shards[at].needs_marker_settle.store(true, Ordering::Release);
                self.shards[at].health.on_io_error(&self.shards[at].files.dir, &err);
                log::warn!(
                    "cladefs: scanning superseding markers on shard {at} for settlement: {err}"
                );
            }
        }
    }

    /// Unlinks what was put off on shard `at` ([`Shard::drain_superseded`]), and settles the
    /// markers of what that leaves nothing pending of.
    fn drain(&self, at: usize) {
        for key in self.shards[at].drain_superseded() {
            self.settle_superseding(&key);
        }
    }

    /// Post-probe recovery hook: if `at` just completed cold initialization from an offline boot,
    /// reconciles superseding markers across shards, invalidates unverified cold-walked entries if
    /// any peer shard's markers could not be read (review 352 #2071), publishes `reconciled`
    /// before enforcing its budget/governed limit (review 354 #2084), drains deferred forgets,
    /// transitions shard `at` out of `Offline`, and settles processed markers (board 15150,
    /// review 352 #2073).
    fn on_shard_recovered(&self, at: usize, initialized_now: bool) {
        self.on_shard_recovered_with_hook(at, initialized_now, || {});
    }

    fn on_shard_recovered_with_hook(
        &self,
        at: usize,
        initialized_now: bool,
        after_budget: impl FnOnce(),
    ) {
        if initialized_now {
            let processed = match self.drop_superseded_found_including(Some(at)) {
                Ok(keys) => keys,
                Err(err) => {
                    log::warn!(
                        "cladefs: reconciling superseded copies after shard {at} recovery: {err}"
                    );
                    return;
                }
            };
            let any_peer_unscanned = self
                .shards
                .iter()
                .enumerate()
                .any(|(i, s)| i != at && (!s.is_initialized() || s.health.is_offline()));
            if any_peer_unscanned {
                self.shards[at].invalidate_all();
            }
            // Publish `reconciled = true` (`SeqCst`) BEFORE `set_budget` while shard `at` is still
            // `Offline`: paired with `SeqCst` `governed.store` -> `is_reconciled()` in
            // `set_limit` / `set_limit_on`, no concurrent limit update can slip past recovery's
            // budget pass (review 354 #2084).
            self.shards[at].reconciled.store(true, Ordering::SeqCst);
            let budget = self.shards[at].budget.load(Ordering::Relaxed);
            if let Err(err) = self.shards[at].set_budget(budget) {
                log::warn!("cladefs: applying budget after shard {at} recovery: {err}");
            }
            after_budget();
            self.drain(at);
            self.shards[at].health.on_io_success();
            for key in processed {
                self.settle_superseding(&key);
            }
            return;
        }
        self.drain(at);
        self.settle_shard_markers(at);
    }

    /// Ranks shard indices for `key` by weighted rendezvous score (highest first), skipping
    /// `Offline` shards (or non-`Online` shards when `online_only` is set).
    fn ranked_shards(&self, key: &str, online_only: bool) -> Vec<usize> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            let ok = s.is_initialized()
                && if online_only { s.health.is_online() } else { !s.health.is_offline() };
            return if ok { vec![0] } else { Vec::new() };
        }
        let mut scored: Vec<(usize, f64)> = self
            .shards
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.is_initialized()
                    && if online_only { s.health.is_online() } else { !s.health.is_offline() }
            })
            .map(|(i, s)| (i, weighted_score(s.disk_id(), s.weight(), key)))
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        scored.into_iter().map(|(i, _)| i).collect()
    }

    /// cladefs: keeps no more than `bytes` of objects across all shards combined, nor its budget,
    /// from now on, evicting what was read least recently down to that at once. Returns what it
    /// keeps then.
    pub fn set_limit(&self, bytes: u64) -> io::Result<u64> {
        if self.shards.len() == 1 {
            return self.shards[0].set_limit(bytes);
        }
        let weights: Vec<u64> =
            self.shards.iter().map(|s| s.disk_size.load(Ordering::Relaxed)).collect();
        let limits = apportion(bytes, &weights);
        let mut total = 0u64;
        for (shard, limit) in self.shards.iter().zip(limits) {
            // Store `governed` (`SeqCst`) BEFORE checking `is_reconciled()` (`SeqCst`), paired
            // with `on_shard_recovered` storing `reconciled = true` BEFORE `set_budget`, so
            // neither side can miss the handoff (review 353 #2077, review 354 #2084). For an
            // initialized shard still awaiting reconciliation (eviction deferred), return its
            // actual resident bytes retained now (review 355 #2091, review 356 #2102).
            shard.governed.store(limit, Ordering::SeqCst);
            if shard.is_initialized() {
                if shard.is_reconciled() {
                    total += shard.set_limit(limit)?;
                } else {
                    total += shard.bytes();
                }
            }
        }
        Ok(total)
    }

    /// cladefs: governs the part-cache shard(s) living on `disk`, setting their governed limit to
    /// `bytes` (what `disk`'s cells leave of its allowance, doc-22), capped by any per-disk
    /// `cache_cap`, and updating `disk_size` to the disk's effective capped capacity for weighted
    /// JBOD placement. Returns `Ok(None)` if no shard lives on `disk`.
    pub fn set_limit_on(
        &self,
        disk: &Arc<HostDisk>,
        bytes: u64,
        disk_size: u64,
    ) -> io::Result<Option<u64>> {
        let matching: Vec<&Shard> = self
            .shards
            .iter()
            .filter(|s| s.is_initialized() && Arc::ptr_eq(&s.files.disk(), disk))
            .collect();
        if matching.is_empty() {
            return Ok(None);
        }
        let capped_bytes = match disk.cache_cap() {
            Some(cap) => bytes.min(cap),
            None => bytes,
        };
        let effective_weight = match disk.cache_cap() {
            Some(cap) => disk.effective_capacity(disk_size).min(cap),
            None => disk.effective_capacity(disk_size),
        };
        let n = matching.len() as u64;
        let per = if capped_bytes == u64::MAX { u64::MAX } else { capped_bytes / n };
        let mut kept = 0u64;
        for shard in matching {
            if effective_weight > 0 {
                shard.disk_size.store(effective_weight, Ordering::Relaxed);
            }
            shard.governed.store(per, Ordering::SeqCst);
            if shard.is_reconciled() {
                kept += shard.set_limit(per)?;
            } else {
                kept += shard.bytes();
            }
        }
        Ok(Some(kept))
    }

    /// Re-probes any `Suspect`, `Offline`, or `Returning` shards so recovered disks rejoin
    /// automatically. Probes are rate-limited per shard and dispatched off the governor thread so
    /// a wedged drive never stalls governance of healthy disks.
    pub fn probe_unhealthy(self: &Arc<Self>) {
        struct ProbeGuard<'a>(&'a ShardHealthState);
        impl Drop for ProbeGuard<'_> {
            fn drop(&mut self) {
                self.0.finish_probe();
            }
        }

        let now = Instant::now();
        for idx in 0..self.shards.len() {
            // An online disk whose unlink of a superseded copy, failed removal, or marker
            // settlement failed: retried as it is governed (review 353 #2080).
            if self.shards[idx].health.is_online() {
                if !self.shards[idx].pending_forgets.lock().unwrap().queued.is_empty() {
                    host_fs::may_block(|| self.drain(idx));
                }
                if self.shards[idx].needs_marker_settle.load(Ordering::Acquire) {
                    host_fs::may_block(|| self.settle_shard_markers(idx));
                }
            }
            if !self.shards[idx].health.try_begin_probe(now) {
                continue;
            }
            #[cfg(not(madsim))]
            {
                let cache = Arc::clone(self);
                let spawned = std::thread::Builder::new()
                    .name(format!("cache shard probe {idx}"))
                    .spawn(move || {
                        let _guard = ProbeGuard(&cache.shards[idx].health);
                        if let Some(initialized_now) = cache.shards[idx].probe() {
                            cache.on_shard_recovered(idx, initialized_now);
                        }
                    });
                if let Err(err) = spawned {
                    self.shards[idx].health.finish_probe();
                    log::warn!("cladefs: spawning part cache shard {idx} probe thread: {err}");
                }
            }
            #[cfg(madsim)]
            {
                let _guard = ProbeGuard(&self.shards[idx].health);
                if let Some(initialized_now) = host_fs::may_block(|| self.shards[idx].probe()) {
                    host_fs::may_block(|| self.on_shard_recovered(idx, initialized_now));
                }
            }
        }
    }

    /// All shard root directories (and object directories) currently held open by this cache.
    pub fn shard_dirs(&self) -> Vec<PathBuf> {
        let mut out = Vec::with_capacity(self.shards.len() * 2);
        for shard in &self.shards {
            out.push(shard.root.clone());
            out.push(shard.files.dir.clone());
        }
        out
    }

    /// Runtime health state of each shard paired with its [`HostDisk`], for metrics.
    pub fn shard_states(&self) -> Vec<(Arc<HostDisk>, ShardHealth)> {
        self.shards.iter().map(|s| (s.files.disk(), s.health.get())).collect()
    }

    #[cfg(test)]
    pub(crate) fn path(&self, key: &str) -> PathBuf {
        for shard in &self.shards {
            if shard.has_key(key) {
                return shard.files.path(key);
            }
        }
        let idx = self.ranked_shards(key, false).into_iter().next().unwrap_or(0);
        self.shards[idx].files.path(key)
    }

    /// The first shard's directory where the cache keeps its objects.
    pub fn dir(&self) -> &Path {
        &self.shards[0].files.dir
    }

    /// All shard object directories.
    pub fn dirs(&self) -> Vec<&Path> {
        self.shards.iter().map(|s| s.files.dir.as_path()).collect()
    }

    /// Human-readable display of the cache's shard directories (`:`-separated when multiple).
    pub fn dirs_display(&self) -> String {
        self.shards.iter().map(|s| s.files.dir.display().to_string()).collect::<Vec<_>>().join(":")
    }

    /// cladefs: a directory, on the filesystem of one of the cache's healthy shards, for cells at
    /// versions the host opens of its own, to fork them (board 6589): as every cell the cache
    /// serves, they must sit on a shard's filesystem (TASK-359). Spread round-robin across healthy
    /// shards so temporary version dirs share JBOD IOPS.
    pub fn versions(&self) -> &Path {
        if self.shards.len() == 1 {
            return &self.shards[0].versions;
        }
        let start = self.versions_rr.fetch_add(1, Ordering::Relaxed) % self.shards.len();
        for offset in 0..self.shards.len() {
            let shard = &self.shards[(start + offset) % self.shards.len()];
            if shard.is_initialized() && shard.health.is_online() {
                return &shard.versions;
            }
        }
        for offset in 0..self.shards.len() {
            let shard = &self.shards[(start + offset) % self.shards.len()];
            if shard.is_initialized() {
                return &shard.versions;
            }
        }
        &self.shards[start].versions
    }

    /// The tail of the object at `key`, if it is kept on any shard, checked against its CRCs: one
    /// that fails is dropped, its object with it.
    pub fn tail(&self, key: &str) -> io::Result<Option<object::Tail>> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            if !s.is_initialized() || s.health.is_offline() {
                return Ok(None);
            }
            return s.tail(key);
        }
        let ranked = self.ranked_shards(key, false);
        let mut last_err = None;
        for idx in ranked {
            let shard = &self.shards[idx];
            if !shard.has_key(key) {
                continue;
            }
            match shard.tail(key) {
                Ok(Some(tail)) => return Ok(Some(tail)),
                Ok(None) => {}
                // Preserve non-disk errors over disk I/O errors so a failing secondary shard
                // cannot mask an unexpected error like `EISDIR` on another shard (review 319
                // #1854).
                Err(err) => {
                    if last_err.as_ref().is_none_or(is_disk_io_error) || !is_disk_io_error(&err) {
                        last_err = Some(err);
                    }
                }
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(None),
        }
    }

    /// Whether part `part` of the object at `key` is kept on any non-offline shard, as the cache's
    /// index has it: reading nothing of its file, nor counting it read, as [`Cache::part`] does.
    pub fn holds(&self, key: &str, part: u64) -> bool {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            return s.is_initialized() && !s.health.is_offline() && s.holds(key, part);
        }
        self.shards
            .iter()
            .any(|s| s.is_initialized() && !s.health.is_offline() && s.holds(key, part))
    }

    /// Whether both the object's tail and `part` are kept on any non-offline shard, guaranteeing a
    /// local part-cache read without fetching from the bucket or peers (board 15816).
    pub fn holds_readable_part(&self, key: &str, part: u64) -> bool {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            return s.is_initialized()
                && !s.health.is_offline()
                && s.holds_readable_part(key, part);
        }
        self.shards.iter().any(|s| {
            s.is_initialized() && !s.health.is_offline() && s.holds_readable_part(key, part)
        })
    }

    /// Whether any of its shards takes parts now: initialized, online, its disk taking writes.
    /// Until one does (as a host's cache comes up, or while its disk is offline), what is fetched
    /// only to be kept here is fetched for nothing (board 16982).
    pub fn fills(&self) -> bool {
        self.shards.iter().any(|shard| shard.allows_fills())
    }

    /// Whether the cache's index holds any stored part of the object at `key`, on any non-offline
    /// shard, without touching disk: what a whole-object GET would fetch again (board 16968).
    pub fn holds_any(&self, key: &str) -> bool {
        self.shards.iter().any(|s| s.is_initialized() && !s.health.is_offline() && s.holds_any(key))
    }

    /// Whether the cache's index holds the tail and every stored part of the object at `key`
    /// without touching disk (board 15561).
    pub fn holds_all(&self, key: &str) -> bool {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            return s.is_initialized() && !s.health.is_offline() && s.holds_all(key);
        }
        self.shards.iter().any(|s| s.is_initialized() && !s.health.is_offline() && s.holds_all(key))
    }

    /// The stored bytes of part `part` of the object at `key`, if it is kept, and they pass the CRC
    /// its tail, kept with it, gives: one that fails is dropped.
    pub fn part(&self, key: &str, part: u64) -> io::Result<Option<Vec<u8>>> {
        Ok(self.part_meta(key, part)?.map(|(_, bytes)| bytes))
    }

    /// Like [`Cache::part`], also returning the `Stored` metadata from the cache's tail whose CRC
    /// was verified so callers can confirm it matches their own tail before skipping CRC
    /// (review 492 #3096).
    pub fn part_meta(
        &self,
        key: &str,
        part: u64,
    ) -> io::Result<Option<(extent_frame::Stored, Vec<u8>)>> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            if !s.is_initialized() || s.health.is_offline() {
                return Ok(None);
            }
            return s.part_meta(key, part);
        }
        let ranked = self.ranked_shards(key, false);
        let mut last_err = None;
        for idx in ranked {
            let shard = &self.shards[idx];
            if !shard.has_key(key) {
                continue;
            }
            match shard.part_meta(key, part) {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => {}
                // Preserve non-disk errors over disk I/O errors so a failing secondary shard
                // cannot mask an unexpected error like `EISDIR` on another shard (review 319
                // #1854).
                Err(err) => {
                    if last_err.as_ref().is_none_or(is_disk_io_error) || !is_disk_io_error(&err) {
                        last_err = Some(err);
                    }
                }
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(None),
        }
    }

    /// Reads part `part` of `key` into a reused direct-I/O bounce buffer, verifies the CRC from
    /// the cache's tail, and invokes `f(stored, bytes)` in place without allocating an
    /// intermediate `Vec<u8>` (board 2530 / TASK-567, review 492 #3097).
    pub fn with_part<R>(
        &self,
        key: &str,
        part: u64,
        mut f: impl FnMut(extent_frame::Stored, &mut [u8]) -> R,
    ) -> io::Result<Option<R>> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            if !s.is_initialized() || s.health.is_offline() {
                return Ok(None);
            }
            return s.with_part(key, part, f);
        }
        let ranked = self.ranked_shards(key, false);
        let mut last_err = None;
        for idx in ranked {
            let shard = &self.shards[idx];
            if !shard.has_key(key) {
                continue;
            }
            match shard.with_part(key, part, &mut f) {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) => {}
                Err(err) => {
                    if last_err.as_ref().is_none_or(is_disk_io_error) || !is_disk_io_error(&err) {
                        last_err = Some(err);
                    }
                }
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(None),
        }
    }

    /// Drops part `part` of `key` from whichever shard holds it (e.g. after AEAD/GMAC
    /// authentication detects a corrupted/poisoned entry; review 473 #2983).
    pub fn forget_part(&self, key: &str, part: u64) -> io::Result<()> {
        let mut last_err = None;
        for shard in &self.shards {
            if !shard.is_initialized() || shard.health.is_offline() || !shard.has_key(key) {
                continue;
            }
            if let Err(err) = shard.forget_part(key, part) {
                last_err = Some(err);
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Keeps `tail`, the tail of the object at `key`, as read, evicting what was read least
    /// recently to make room. Across JBOD shards, tries healthy shards in weighted rendezvous
    /// order so a full or failing shard transparently fails over to the next healthy shard.
    pub fn keep_tail(&self, key: &str, tail: &object::Tail) -> io::Result<()> {
        if self.shards.len() == 1 {
            if !self.shards[0].allows_fills() {
                return Ok(());
            }
            self.shards[0].keep_tail(key, tail)?;
            return Ok(());
        }
        // If any writable non-offline shard already holds `key`, update/touch it in place rather
        // than duplicating across shards.
        for shard in &self.shards {
            if shard.allows_fills() && shard.has_key(key) {
                shard.keep_tail(key, tail)?;
                return Ok(());
            }
        }
        let mut ranked = self.ranked_shards(key, true);
        if ranked.is_empty() {
            ranked = self.ranked_shards(key, false);
        }
        let mut last_err = None;
        for idx in ranked {
            if !self.shards[idx].allows_fills() {
                continue;
            }
            match self.shards[idx].keep_tail(key, tail) {
                Ok(true) => return Ok(()),
                Ok(false) => continue,
                Err(err) => last_err = Some(err),
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Keeps `bytes`, the stored bytes of part `part` of the object at `key`, on the shard that
    /// holds its tail.
    pub fn keep_part(&self, key: &str, part: u64, bytes: &[u8]) -> io::Result<()> {
        self.keep_part_checked(key, part, bytes)?;
        Ok(())
    }

    /// Like [`Cache::keep_part`], returning `Ok(true)` only when the part was newly written and
    /// settled on disk (review 372 #2212/#2219).
    pub fn keep_part_checked(&self, key: &str, part: u64, bytes: &[u8]) -> io::Result<bool> {
        if self.shards.len() == 1 {
            if !self.shards[0].allows_fills() {
                return Ok(false);
            }
            return self.shards[0].keep_part(key, part, bytes);
        }
        for shard in &self.shards {
            if shard.allows_fills() && shard.has_key(key) {
                return shard.keep_part(key, part, bytes);
            }
        }
        Ok(false)
    }

    /// Keeps `bytes` (already CRC-checked against `verified`) as part `part` of `key`, re-keeping
    /// `tail` first if the cache dropped `key`'s tail while it stayed in fetcher memory (board
    /// 2528 / TASK-566, board 2530 / TASK-567).
    pub(crate) fn keep_part_verified(
        &self,
        key: &str,
        part: u64,
        bytes: &[u8],
        verified: &extent_frame::Stored,
        tail: &object::Tail,
    ) -> io::Result<bool> {
        if self.shards.len() == 1 {
            if !self.shards[0].allows_fills() {
                return Ok(false);
            }
            return self.shards[0].keep_part_inner(key, part, bytes, Some(verified), Some(tail));
        }
        for shard in &self.shards {
            if shard.allows_fills() && shard.has_key(key) {
                if shard.keep_part_inner(key, part, bytes, Some(verified), Some(tail))? {
                    return Ok(true);
                }
                // If `shard` still holds `key`, the part was already present/busy/didn't fit;
                // only fail over to `keep_tail` when `key` was evicted from `shard` concurrently.
                if shard.has_key(key) {
                    return Ok(false);
                }
            }
        }
        self.keep_tail(key, tail)?;
        for shard in &self.shards {
            if shard.allows_fills() && shard.has_key(key) {
                return shard.keep_part_inner(key, part, bytes, Some(verified), None);
            }
        }
        Ok(false)
    }

    /// Returns whether both the aggregate cache and the destination shard for `key` (or all
    /// writable shards when `key` is `None`) remain strictly below `max_pct`% of capacity even
    /// after adding `extra_bytes` of speculative hydration writes (review 372 #2216).
    pub fn has_headroom(&self, key: Option<&str>, max_pct: u64, extra_bytes: u64) -> bool {
        let cap = self.capacity();
        if cap == 0 {
            return false;
        }
        if self.bytes().saturating_add(extra_bytes).saturating_mul(100)
            >= cap.saturating_mul(max_pct)
        {
            return false;
        }
        if let Some(key) = key
            && self.shards.len() > 1
        {
            let target =
                self.shards.iter().find(|s| s.allows_fills() && s.has_key(key)).or_else(|| {
                    self.ranked_shards(key, true)
                        .into_iter()
                        .map(|idx| &self.shards[idx])
                        .find(|s| s.allows_fills())
                });
            let Some(shard) = target else {
                return false;
            };
            let sc = shard.capacity();
            if sc == 0
                || shard.bytes().saturating_add(extra_bytes).saturating_mul(100)
                    >= sc.saturating_mul(max_pct)
            {
                return false;
            }
        }
        true
    }

    /// Takes the object framed whole in the file at `from`, on one of the cache's filesystems, as
    /// the one at `key`, by renaming it onto the shard living on `from`'s filesystem (never
    /// crossing filesystems with `EXDEV`), evicting what was read least recently there to make
    /// room. If another shard held an earlier copy of `key`, it is forgotten there.
    pub fn adopt(&self, key: &str, from: &Path) -> io::Result<bool> {
        if self.shards.len() == 1 {
            let s = &self.shards[0];
            if !s.is_initialized() || s.health.is_offline() {
                return Ok(false);
            }
            return s.adopt(key, from);
        }
        use host_fs::MetadataExt as _;
        let from_dev = host_fs::metadata(from)?.dev();
        let mut candidates: Vec<usize> = self
            .shards
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.is_initialized()
                    && s.files.disk().dev() == Some(from_dev)
                    && !s.health.is_offline()
            })
            .map(|(i, _)| i)
            .collect();
        if candidates.is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        // When multiple shards share one filesystem (e.g. unit tests on one tempdir), pick by
        // weighted rendezvous score; on JBOD production hosts there is one shard per filesystem.
        candidates.sort_by(|&a, &b| {
            let sa = weighted_score(self.shards[a].disk_id(), self.shards[a].weight(), key);
            let sb = weighted_score(self.shards[b].disk_id(), self.shards[b].weight(), key);
            sb.total_cmp(&sa).then_with(|| a.cmp(&b))
        });
        let target = candidates[0];
        // The copies the adoption supersedes go durably: marked before it, so that a restart
        // before their files are gone drops them rather than finding them again (board 14755).
        // Hold `marker_lock(key)` across holder discovery, marking, rename, peer drops, and
        // settlement so concurrent `settle_superseding(key)` cannot unlink a fresh adoption's
        // marker before peer copies are dropped or queued (review 353 #2078, review 354 #2082).
        let _marker_guard = self.marker_lock(key).lock().unwrap();
        let holders: Vec<usize> = (0..self.shards.len())
            .filter(|&i| i != target && self.shards[i].may_hold(key))
            .collect();
        if !holders.is_empty() {
            self.shards[target].mark_superseding(key)?;
        }
        let result = self.shards[target].adopt(key, from);
        if matches!(result, Ok(true)) {
            self.shards[target].pending_forgets.lock().unwrap().superseded_by_peer.remove(key);
            for &i in &holders {
                // Never block a healthy disk's WAL adoption on an offline disk's unlink: put off
                // until the shard passes health probes.
                self.shards[i].drop_superseded_by_peer(key, self.shards[i].health.is_offline());
            }
            // Clear any obsolete superseding markers for `key` on online peers now that
            // `target`'s newer adoption (and marker, when holders existed) is durable, so
            // concurrent recovery cannot act on a peer's stale listing (review 355 #2090).
            for (i, shard) in self.shards.iter().enumerate() {
                if i != target && shard.is_initialized() && !shard.health.is_offline() {
                    shard.unmark_superseding(key);
                }
            }
        }
        if !holders.is_empty() {
            self.settle_superseding_locked(key);
        }
        result
    }

    /// Drops the object at `key`: one whose copy failed its CRCs.
    pub fn forget(&self, key: &str) -> io::Result<()> {
        let mut done = Ok(());
        for shard in &self.shards {
            if shard.has_key(key) {
                done = done.and(shard.forget(key));
            }
        }
        done
    }

    /// cladefs: the disk of the first initialized shard's filesystem (doc-22).
    pub fn disk(&self) -> Arc<HostDisk> {
        self.shards.iter().find(|s| s.is_initialized()).unwrap_or(&self.shards[0]).files.disk()
    }

    /// cladefs: all host disks backing this cache's initialized JBOD shards.
    pub fn disks(&self) -> Vec<Arc<HostDisk>> {
        self.shards.iter().filter(|s| s.is_initialized()).map(|s| s.files.disk()).collect()
    }

    /// Whether any initialized shard of this cache lives on the filesystem `dev` (`st_dev`),
    /// allowing zero-copy `rename(2)` adoption from cell directories on `dev`.
    pub fn has_disk(&self, dev: u64) -> bool {
        self.shards.iter().any(|s| s.is_initialized() && s.files.disk().dev() == Some(dev))
    }

    /// How many bytes the shard(s) on `disk` currently hold, or `None` if no initialized shard is
    /// on `disk`.
    pub fn bytes_on(&self, disk: &Arc<HostDisk>) -> Option<u64> {
        let mut found = false;
        let mut sum = 0u64;
        for shard in &self.shards {
            if shard.is_initialized() && Arc::ptr_eq(&shard.files.disk(), disk) {
                found = true;
                sum += shard.bytes();
            }
        }
        found.then_some(sum)
    }

    /// The most bytes of objects it keeps across all shards combined: its budget, or what the disk
    /// governor leaves them, the less.
    pub fn capacity(&self) -> u64 {
        let sum = self.shards.iter().fold(0u64, |acc, s| acc.saturating_add(s.capacity()));
        self.total_budget.min(sum)
    }

    /// How many bytes of objects are kept across all shards combined.
    pub fn bytes(&self) -> u64 {
        self.shards.iter().map(Shard::bytes).sum()
    }

    /// cladefs: what each shard keeps that an opening of its directory finds again (board 15001):
    /// `None` for a shard that booted offline and has not initialized yet, else its objects' keys
    /// with the parts of each it keeps (`TAIL` among them) and each part's byte range in its file;
    /// but no part being written or punched, nor an object forgotten or being removed, which no
    /// opening finds as kept. With the bytes they hold, none while any shard is uninitialized, has
    /// pending forgets, or has a part/object busy. Not where in their order of use each is, which
    /// an opening has from their files' times.
    #[cfg(madsim)]
    pub fn holdings(&self) -> Holdings {
        let mut busy = false;
        let shards = (self.shards.iter())
            .map(|shard| {
                if !shard.is_initialized() {
                    busy = true;
                    return None;
                }
                let kept = {
                    let index = shard.kept.lock().unwrap();
                    busy |= !index.removing.is_empty();
                    let mut out = BTreeMap::new();
                    for (key, object) in &index.objects {
                        busy |= object.forgotten || !object.busy.is_empty();
                        if object.forgotten || index.removing.contains(key) || !object.readable() {
                            continue;
                        }
                        let parts = object
                            .kept
                            .keys()
                            .copied()
                            .filter(|part| !object.busy.contains_key(part))
                            .map(|part| (part, object.place(part)))
                            .collect();
                        out.insert(key.clone(), parts);
                    }
                    out
                };
                busy |= !shard.pending_forgets.lock().unwrap().is_empty();
                Some(kept)
            })
            .collect();
        let bytes = (!busy).then(|| self.bytes());
        Holdings { shards, bytes }
    }
}

/// cladefs: what a cache keeps ([`Cache::holdings`]): of each shard, in order, `None` while booted
/// offline and uninitialized, else the parts of each object kept with their byte ranges, by its
/// key; and the bytes they hold, if no shard is uninitialized or busy.
#[cfg(madsim)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holdings {
    pub shards: Vec<Option<BTreeMap<String, BTreeMap<u64, Range<u64>>>>>,
    pub bytes: Option<u64>,
}

/// Locks the directory `dir`, as a cache that has it does: fails if another has. cladefs: a
/// process's lock, which its death lets go, a simulated host's too (`host_fs::Flock`).
fn lock(dir: &Path) -> io::Result<host_fs::Flock> {
    match host_fs::Flock::try_lock(File::open(dir)?) {
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            let held = format!("{}: another cache has it", dir.display());
            Err(io::Error::new(io::ErrorKind::WouldBlock, held))
        }
        locked => locked,
    }
}

/// An object a file of the cache holds: where its parts are stored, as its tail, checked against
/// its CRCs, says; those the file holds data for, not holes, unread, their CRCs checked as each is
/// read ([`Cache::part`]); and when it was written last.
#[derive(Debug)]
struct Found {
    parts: Parts,
    kept: Vec<u64>,
    modified: SystemTime,
}

impl Found {
    /// The bytes of its tail and of the parts it holds.
    fn bytes(&self) -> u64 {
        let tail = self.parts.frame.tail();
        let parts = self.kept.iter().map(|&part| self.parts.stored[part as usize].len);
        tail.end - tail.start + parts.sum::<u64>()
    }
}

/// cladefs: the file at `path`, opened to read, and to write if `write`, bypassing the host's page
/// cache ([`crate::direct::bypass`], TASK-433.4), or failing if its file system can't (TASK-433.6).
fn opened(path: &Path, write: bool) -> io::Result<File> {
    let file = File::options().read(true).write(write).open(path)?;
    // A directory where an object's file was is none, as a read of it would say, rather than
    // what bypassing the cache on it says (EPERM on macOS).
    if file.metadata()?.is_dir() {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    crate::direct::bypass(&file, path)?;
    Ok(file)
}

/// The ranges of `file`, of `size` bytes, that hold data, not holes, as `SEEK_DATA` and
/// `SEEK_HOLE` find them: all of it, on a filesystem that finds no holes.
fn data(file: &File, size: u64) -> io::Result<Vec<Range<u64>>> {
    host_fs::data_ranges(file, size)
}

/// cladefs: the filesystem `dir` is on, checked once, as the cache opens: that its files bypass
/// the host's page cache, or the cache fails to open, naming `dir` (TASK-433.6).
fn bypassed(dir: &Path) -> io::Result<()> {
    let path = dir.join(".bypass");
    let mut options = host_fs::OpenOptions::new();
    let file = options.create(true).truncate(true).read(true).write(true).open(&path)?;
    let bypassed = crate::direct::bypass(&file, dir);
    host_fs::remove_file(&path)?;
    bypassed
}

/// Whether `range` is within one of `data`, ranges in order.
fn holds(data: &[Range<u64>], range: Range<u64>) -> bool {
    let after = data.partition_point(|data| data.start <= range.start);
    after > 0 && data[after - 1].end >= range.end
}

/// What changes the cache makes to its files: each a step of [`Files`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// An object's file made, as long as it ever is not yet.
    Create,
    /// Made as long as its object.
    Resize,
    /// Bytes written to it.
    Write,
    Punch,
    Remove,
    /// A file adopted.
    Rename,
}

/// Number of per-key lock stripes serializing `O_DIRECT` block-level read-modify-write / `set_len`
/// and hole-punching against concurrent fills and reads on the same cached object file (board
/// 16703).
const FILE_IO_LOCK_STRIPES: usize = 64;

fn new_file_io_locks() -> Box<[RwLock<()>; FILE_IO_LOCK_STRIPES]> {
    Box::new(std::array::from_fn(|_| RwLock::new(())))
}

/// The cache's files, under its directory, each its object's at its key: every change the cache
/// makes to them is one of these, which the crash tests cut, as a crash would, at each.
#[derive(Debug)]
struct Files {
    dir: PathBuf,
    /// cladefs: its filesystem's disk (doc-22), replaced when an offline-at-boot shard initializes
    /// (board 15027).
    disk: Mutex<Arc<HostDisk>>,
    /// Serializes parent directory creation (`create_dir_all` + `open`/`rename`) against
    /// `prune_empty_parents` (`rmdir`) so concurrent fills and evictions under the same parent
    /// directory never race into `NotFound` (board 16449). Leaf lock: never acquire `Shard::kept`,
    /// `Files::disk`, or perform data/fsync I/O while held.
    parent_dirs: Mutex<()>,
    /// Per-key leaf locks serializing `direct::write_at` / `punch` (exclusive) against other
    /// writers and `direct::read_at` / `read_at_with` (shared) on the same cached object file
    /// (board 16703): compressed parts share 4 KiB `DIRECT_BLOCK`s and unaligned writes perform
    /// read-modify-write plus transient `i_size` extension before `set_len`. Leaf lock: never
    /// acquire `Shard::kept`, `Files::parent_dirs`, `Files::disk`, or `Cache::marker_locks` while
    /// held.
    io_locks: Box<[RwLock<()>; FILE_IO_LOCK_STRIPES]>,
    #[cfg(test)]
    cut: Option<std::sync::Arc<tests::Cut>>,
    /// The bytes read of its files, an opening's included.
    #[cfg(test)]
    bytes_read: AtomicU64,
    #[cfg(test)]
    fail_sync_parent: AtomicBool,
    #[cfg(test)]
    sync_parent_calls: AtomicUsize,
    #[cfg(test)]
    walk_sync_calls: AtomicUsize,
}

impl Files {
    fn new_on(host: &crate::Host, dir: PathBuf) -> io::Result<Self> {
        bypassed(&dir)?;
        Ok(Self {
            disk: Mutex::new(HostDisk::of_on(host, &dir)?),
            dir,
            parent_dirs: Mutex::new(()),
            io_locks: new_file_io_locks(),
            #[cfg(test)]
            cut: None,
            #[cfg(test)]
            bytes_read: AtomicU64::new(0),
            #[cfg(test)]
            fail_sync_parent: AtomicBool::new(false),
            #[cfg(test)]
            sync_parent_calls: AtomicUsize::new(0),
            #[cfg(test)]
            walk_sync_calls: AtomicUsize::new(0),
        })
    }

    /// Placeholder `Files` for a JBOD shard whose disk is offline at boot (board 15027).
    fn offline(dir: PathBuf) -> Self {
        Self {
            disk: Mutex::new(HostDisk::in_memory(crate::host_disk::Sample::default)),
            dir,
            parent_dirs: Mutex::new(()),
            io_locks: new_file_io_locks(),
            #[cfg(test)]
            cut: None,
            #[cfg(test)]
            bytes_read: AtomicU64::new(0),
            #[cfg(test)]
            fail_sync_parent: AtomicBool::new(false),
            #[cfg(test)]
            sync_parent_calls: AtomicUsize::new(0),
            #[cfg(test)]
            walk_sync_calls: AtomicUsize::new(0),
        }
    }

    fn io_lock(&self, key: &str) -> &RwLock<()> {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        &self.io_locks[(h as usize) % FILE_IO_LOCK_STRIPES]
    }

    fn disk(&self) -> Arc<HostDisk> {
        self.disk.lock().unwrap().clone()
    }

    fn set_disk(&self, disk: Arc<HostDisk>) {
        *self.disk.lock().unwrap() = disk;
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(key)
    }

    /// Removes empty parent directories of `path` up to (not including) `self.dir` so evicted or
    /// failed creates/renames do not leak empty directories until restart (board 15051). Continues
    /// climbing past `NotFound` (e.g. a partial `create_dir_all`), stops cleanly on non-empty
    /// directories, and returns `Err` only on a disk I/O error so callers can retry later.
    fn prune_empty_parents(&self, path: &Path) -> io::Result<()> {
        let _dirs = self.parent_dirs.lock().unwrap();
        self.prune_empty_parents_locked(path)
    }

    fn prune_empty_parents_locked(&self, path: &Path) -> io::Result<()> {
        let mut dir = path.parent();
        while let Some(parent) = dir {
            if parent == self.dir || !parent.starts_with(&self.dir) {
                break;
            }
            match host_fs::remove_dir(parent) {
                Ok(()) => dir = parent.parent(),
                Err(err) if err.kind() == io::ErrorKind::NotFound => dir = parent.parent(),
                Err(err) if is_disk_io_error(&err) => return Err(err),
                // Directory still holds another entry (ENOTEMPTY/EEXIST); stop climbing.
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// Finds the objects in the files under `rel`, removing files of none, and directories left
    /// empty, syncing every walked directory post-order so any unsynced unlink from before a
    /// daemon restart is durable before the shard omits that key from `may_hold` (review 394
    /// #2396). Returns whether there is any.
    fn walk(&self, rel: &Path, found: &mut Vec<(String, Found)>) -> io::Result<bool> {
        let mut any = false;
        let dir = self.dir.join(rel);
        for entry in host_fs::read_dir(&dir)? {
            let entry = entry?;
            let (rel, kind) = (rel.join(entry.file_name()), entry.file_type()?);
            let path = self.dir.join(&rel);
            if kind.is_dir() {
                if self.walk(&rel, found)? {
                    any = true;
                } else if let Err(err) = host_fs::remove_dir(&path)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    return Err(err);
                }
                continue;
            }
            let object = match rel.to_str() {
                Some(key) if kind.is_file() => match self.found(&path, key) {
                    Ok(object) => object.map(|object| (key.to_owned(), object)),
                    Err(err) => {
                        log::warn!("cladefs: reading {} in the cache: {err}", path.display());
                        None
                    }
                },
                _ => None,
            };
            match object {
                Some(object) => {
                    found.push(object);
                    any = true;
                }
                None => {
                    log::warn!("cladefs: removing {} from the cache: no object", path.display());
                    host_fs::remove_file(&path)?;
                }
            }
        }
        #[cfg(test)]
        self.walk_sync_calls.fetch_add(1, Ordering::Relaxed);
        host_fs::sync_dir(&dir)?;
        Ok(any)
    }

    /// The object at `key` the file at `path` holds, if its tail, at its end, passes its checks:
    /// its tail read, and where the file holds data, none of its parts.
    fn found(&self, path: &Path, key: &str) -> io::Result<Option<Found>> {
        let file = opened(path, false)?;
        let metadata = file.metadata()?;
        let size = metadata.len();
        let Some(at) = size.checked_sub(TRAILER) else { return Ok(None) };
        let mut trailer = vec![0; TRAILER as usize];
        self.read_exact(&file, &mut trailer, at)?;
        let Ok(frame) = Frame::of_trailer(&trailer) else { return Ok(None) };
        if frame.size() != size {
            return Ok(None);
        }
        let tail = frame.tail();
        let mut bytes = vec![0; (tail.end - tail.start) as usize];
        self.read_exact(&file, &mut bytes, tail.start)?;
        let Ok(tail) = object::Tail::of(key, bytes) else { return Ok(None) };
        let data = data(&file, size)?;
        let stored = (0..).zip(&tail.parts.stored);
        let kept = stored.filter(|(_, stored)| holds(&data, stored.range())).map(|(part, _)| part);
        let kept = kept.collect();
        Ok(Some(Found { parts: tail.parts, kept, modified: metadata.modified()? }))
    }

    /// Makes the file of the object at `key`, of `size` bytes, if there is none.
    fn create(&self, key: &str, size: u64) -> io::Result<()> {
        if !self.done(Change::Create) {
            return Ok(());
        }
        let path = self.path(key);
        let file = {
            let _dirs = self.parent_dirs.lock().unwrap();
            if let Some(parent) = path.parent()
                && let Err(err) = host_fs::create_dir_all(parent)
            {
                // Best-effort cleanup; `keep_tail`'s `settle` retries via `evict` if disk I/O fails.
                let _ = self.prune_empty_parents_locked(&path);
                return Err(err);
            }
            match host_fs::OpenOptions::new().create(true).write(true).truncate(false).open(&path) {
                Ok(file) => file,
                Err(err) => {
                    // Best-effort cleanup; `keep_tail`'s `settle` retries via `evict` if disk I/O fails.
                    let _ = self.prune_empty_parents_locked(&path);
                    return Err(err);
                }
            }
        };
        // Its file is the object's size from the first, so that what is not written to it is a
        // hole: some filesystems (APFS) fill what a write past the end skips.
        if file.metadata()?.len() < size && self.done(Change::Resize) {
            file.set_len(size)?;
        }
        Ok(())
    }

    /// Writes `bytes` at `offset` in the file of the object at `key`, bypassing the host's page
    /// cache ([`crate::direct`], TASK-433.4): the cache's copies are on its disk alone, what is
    /// held in memory the fetchers' to hold, within their budget.
    fn write(&self, key: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let _io = self.io_lock(key).write().unwrap();
        let file = opened(&self.path(key), true)?;
        for piece in self.pieces(Change::Write, offset..offset + bytes.len() as u64) {
            let from = (piece.start - offset) as usize..(piece.end - offset) as usize;
            let mut tail = crate::direct::Tail::default();
            crate::direct::write_at(&file, &mut tail, &bytes[from], piece.start)?;
        }
        Ok(())
    }

    /// Frees the blocks wholly within `place` in the file of the object at `key`, which reads
    /// zeros there after.
    fn punch(&self, key: &str, place: Range<u64>) -> io::Result<()> {
        let _io = self.io_lock(key).write().unwrap();
        let file = File::options().write(true).open(self.path(key))?;
        for piece in self.pieces(Change::Punch, place) {
            punch(&file, piece.start, piece.end - piece.start)?;
        }
        Ok(())
    }

    fn remove_file(&self, key: &str) -> io::Result<()> {
        match self.done(Change::Remove) {
            true => host_fs::remove_file(self.path(key)),
            false => Ok(()),
        }
    }

    /// Opens `key`'s parent directory before `unlink` so [`Files::sync_removed_parent`] fsyncs the
    /// exact directory inode that held `key` even if a concurrent prune + create replaces that
    /// path name (review 394 #2397). Returns `Ok(None)` if the parent directory is already absent.
    fn open_parent_for_remove(&self, key: &str) -> io::Result<Option<File>> {
        let path = self.path(key);
        let parent = path.parent().unwrap_or(&self.dir);
        match host_fs::File::open(parent) {
            Ok(file) => Ok(Some(file)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Syncs the pinned parent directory inode (if opened before unlink) AND every surviving
    /// ancestor directory up to `self.dir` inclusive so neither an unlink in a concurrently
    /// pruned-and-recreated directory nor an ancestor `rmdir` can remain unsynced across power
    /// loss before peers treat the shard as no longer holding `key` (board 15553, review 394
    /// #2397).
    fn sync_removed_parent(&self, key: &str, pinned_parent: Option<File>) -> io::Result<()> {
        #[cfg(test)]
        {
            self.sync_parent_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_sync_parent.load(Ordering::Relaxed) {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
        }
        let path = self.path(key);
        let parent = path.parent().unwrap_or(&self.dir);
        let mut dir = match pinned_parent {
            Some(file) => {
                // On filesystems where `fsync` on a concurrently `rmdir`'d subdirectory fd returns
                // `ENOENT`, ignore `NotFound` for subdirectories below `self.dir` and continue
                // syncing every surviving ancestor up to `self.dir` inclusive (board 16449).
                match file.sync_all() {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound && parent != self.dir => {}
                    Err(err) => return Err(err),
                }
                if parent == self.dir {
                    return Ok(());
                }
                match parent.parent() {
                    Some(ancestor) if ancestor.starts_with(&self.dir) => ancestor,
                    _ => &self.dir,
                }
            }
            None => parent,
        };
        loop {
            match host_fs::sync_dir(dir) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound && dir != self.dir => {}
                Err(err) => return Err(err),
            }
            if dir == self.dir {
                return Ok(());
            }
            dir = match dir.parent() {
                Some(ancestor) if ancestor.starts_with(&self.dir) => ancestor,
                _ => &self.dir,
            };
        }
    }

    /// cladefs: removes the file of the object at `key`, if there, durably: its directory synced,
    /// so that a marker settled after ([`SUPERSEDING`]) goes no sooner than it on another disk
    /// (Codex's review, hotbed review 212), then prunes any empty parent directories (board 15051).
    fn remove_durably(&self, key: &str) -> io::Result<()> {
        let pinned = self.open_parent_for_remove(key)?;
        match self.remove_file(key) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            removed => removed?,
        }
        self.sync_removed_parent(key, pinned)?;
        self.prune_empty_parents(&self.path(key))
    }

    /// Moves the file at `from` to be that of the object at `key`, replacing any there.
    fn rename(&self, from: &Path, key: &str) -> io::Result<()> {
        let path = self.path(key);
        let _dirs = self.parent_dirs.lock().unwrap();
        if let Some(parent) = path.parent() {
            host_fs::create_dir_all(parent)?;
        }
        if !self.done(Change::Rename) {
            return Ok(());
        }
        host_fs::rename(from, &path)
    }

    /// The bytes at `place` in the file of the object at `key`, read bypassing the host's page
    /// cache ([`Files::write`]).
    fn read(&self, key: &str, place: Range<u64>) -> io::Result<Vec<u8>> {
        let _io = self.io_lock(key).read().unwrap();
        let mut bytes = vec![0; (place.end - place.start) as usize];
        let file = opened(&self.path(key), false)?;
        self.read_exact(&file, &mut bytes, place.start)?;
        Ok(bytes)
    }

    fn read_with<R>(
        &self,
        key: &str,
        place: Range<u64>,
        f: impl FnOnce(&mut [u8]) -> R,
    ) -> io::Result<R> {
        let _io = self.io_lock(key).read().unwrap();
        let file = opened(&self.path(key), false)?;
        let len = (place.end - place.start) as usize;
        if place.start + len as u64 > file.metadata()?.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        #[cfg(test)]
        self.bytes_read.fetch_add(len as u64, Ordering::Relaxed);
        crate::direct::read_at_with(&file, place.start, len, f)
    }

    /// cladefs: reads all of `bytes` at `at` in `file`, as [`crate::direct::read_at`] does, failing
    /// as `read_exact_at` does if the file ends before them (`UnexpectedEof`): one that shrank
    /// behind the cache's back.
    fn read_exact(&self, file: &File, bytes: &mut [u8], at: u64) -> io::Result<()> {
        if at + bytes.len() as u64 > file.metadata()?.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        #[cfg(test)]
        self.bytes_read.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        crate::direct::read_at(file, bytes, at)
    }

    /// Whether `change`, which isn't a write, is made.
    #[cfg(not(test))]
    fn done(&self, _: Change) -> bool {
        true
    }

    /// The pieces of `range` that `change`, a write or a punch, changes.
    #[cfg(not(test))]
    fn pieces(&self, _: Change, range: Range<u64>) -> Vec<Range<u64>> {
        vec![range]
    }

    #[cfg(test)]
    fn done(&self, change: Change) -> bool {
        self.cut.as_ref().is_none_or(|cut| cut.done(change))
    }

    #[cfg(test)]
    fn pieces(&self, change: Change, range: Range<u64>) -> Vec<Range<u64>> {
        match &self.cut {
            Some(cut) => cut.pieces(change, range),
            None => vec![range],
        }
    }
}

/// Frees the blocks wholly within `len` bytes at `offset` of `file`, which reads zeros there after.
/// macOS punches whole blocks only, so a part's last partial block stays.
fn punch(file: &File, offset: u64, len: u64) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let len = len / BLOCK * BLOCK;
    host_fs::punch_hole(file, offset, len)
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    mod audit_tests;

    use super::*;
    use crate::layout::PART;
    use std::sync::Arc;

    const KEY: &str = "segments/0000000000001/0000000000002";
    const OTHER: &str = "segments/0000000000001/0000000000003";

    /// `len` bytes that don't compress, from a xorshift generator seeded by `seed`: their objects'
    /// parts are stored raw.
    fn noise(len: u64, seed: u64) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ seed;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    /// board 16982: a part kept while another writer of its object's tail is still writing it
    /// waits for that tail to settle and is kept, rather than dropped (the whole-object
    /// hydration of a taken cell, racing a reader's tail read of the same segment, kept 0 of 2
    /// parts, which the reads then fetched again).
    #[test]
    fn a_part_kept_while_its_tail_is_being_written_waits_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 1 << 30).unwrap());
        let object = Object::noise("a/segments/1/0", 2 * extent_frame::PART, 7);
        let shard = &cache.shards[0];
        // Another writer has begun its tail, as `Shard::keep_tail` does, and not settled it.
        let len = object.tail_len();
        {
            let mut kept = shard.kept.lock().unwrap();
            let writing = super::Object::writing(object.tail.parts.clone(), TAIL);
            kept.objects.insert(object.key.clone(), writing);
            kept.take(len);
            kept.disk.cache_writing.add(len);
        }
        let keeping = {
            let (cache, object) = (cache.clone(), object.clone());
            std::thread::spawn(move || {
                let stored = object.stored(1);
                cache.keep_part_verified(&object.key, 1, object.part(1), &stored, &object.tail)
            })
        };
        // Its part waits while the tail is being written (unbounded: it ends as the tail settles).
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!keeping.is_finished(), "the part waits for its tail");
        let frame = object.tail.parts.frame;
        let written = (shard.files.create(&object.key, frame.size()))
            .and_then(|()| shard.files.write(&object.key, frame.tail().start, &object.tail.bytes));
        shard.settle(&object.key, TAIL, written).unwrap();
        assert!(keeping.join().unwrap().unwrap(), "kept once its tail settled");
        assert!(cache.holds(&object.key, 1));
        assert_eq!(object.read(&cache, 1).as_deref(), Some(object.part(1)));
    }

    /// An object at its key, framed: its bytes and its tail.
    #[derive(Clone)]
    struct Object {
        key: String,
        bytes: Vec<u8>,
        tail: object::Tail,
    }

    impl Object {
        /// The object of `data` at `key`.
        fn new(key: &str, data: &[u8]) -> Self {
            let bytes = extent_frame::framed(
                data,
                b"footer",
                crate::testing::encrypting(crate::layout::test_cell(1)),
            );
            let start = Frame::of(&bytes).unwrap().tail().start as usize;
            let tail = object::Tail::of(key, bytes[start..].to_vec()).unwrap();
            Self { key: key.to_owned(), bytes, tail }
        }

        /// The object at `key` of `len` bytes of noise seeded by `seed`.
        fn noise(key: &str, len: u64, seed: u64) -> Self {
            Self::new(key, &noise(len, seed))
        }

        fn parts(&self) -> u64 {
            self.tail.parts.frame.parts()
        }

        fn stored(&self, part: u64) -> extent_frame::Stored {
            self.tail.parts.stored[part as usize]
        }

        /// Part `part`'s stored bytes.
        fn part(&self, part: u64) -> &[u8] {
            let range = self.stored(part).range();
            &self.bytes[range.start as usize..range.end as usize]
        }

        fn tail_len(&self) -> u64 {
            self.tail.bytes.len() as u64
        }

        /// The bytes of its tail and all its parts.
        fn len(&self) -> u64 {
            self.tail_len() + (0..self.parts()).map(|part| self.stored(part).len).sum::<u64>()
        }

        fn keep_tail(&self, cache: &Cache) {
            cache.keep_tail(&self.key, &self.tail).unwrap();
        }

        fn keep_part(&self, cache: &Cache, part: u64) {
            cache.keep_part(&self.key, part, self.part(part)).unwrap();
        }

        /// Keeps in `cache` what it finds there not: as a reader does, which fetches and keeps
        /// what it reads not.
        fn fetch(&self, cache: &Cache) {
            if cache.tail(&self.key).unwrap().is_none() {
                self.keep_tail(cache);
            }
            for part in 0..self.parts() {
                if self.read(cache, part).is_none() {
                    self.keep_part(cache, part);
                }
            }
        }

        /// Keeps its tail and all its parts in `cache`.
        fn keep(&self, cache: &Cache) {
            self.keep_tail(cache);
            for part in 0..self.parts() {
                self.keep_part(cache, part);
            }
        }

        /// Part `part`'s stored bytes, as `cache` keeps them.
        fn read(&self, cache: &Cache, part: u64) -> Option<Vec<u8>> {
            cache.part(&self.key, part).unwrap()
        }

        /// Which of its parts `cache` keeps, read back as stored: none without its tail.
        fn kept(&self, cache: &Cache) -> Vec<u64> {
            if cache.tail(&self.key).unwrap().is_none() {
                return Vec::new();
            }
            let parts = (0..self.parts()).filter(|&part| self.read(cache, part).is_some());
            parts.collect()
        }

        /// Writes it whole to a file in `dir`, as a cell's WAL would: its path.
        fn write_to(&self, dir: &Path) -> PathBuf {
            let path = dir.join(self.key.replace('/', "-"));
            host_fs::write(&path, &self.bytes).unwrap();
            path
        }
    }

    impl Index {
        /// Checks what the index says of itself: each object it holds keeps or writes something,
        /// keeps parts only with its tail, read after them; what it counts by use it keeps; and,
        /// with none busy, the bytes it counts are those it keeps.
        fn check(&self) {
            let (mut bytes, mut kept) = (0, 0);
            for (key, object) in &self.objects {
                assert!(!object.kept.is_empty() || !object.busy.is_empty(), "{key} holds nothing");
                assert!(object.kept.is_empty() || object.readable(), "{key} kept without its tail");
                assert!(!self.removing.contains(key), "{key} kept while removing");
                let writing = object.busy.get(&TAIL) == Some(&Busy::Writing);
                assert!(object.readable() || writing || object.forgotten, "{key} stuck");
                assert!(!object.forgotten || object.kept.is_empty(), "{key} kept forgotten");
                for (&part, &used) in &object.kept {
                    assert_eq!(self.by_use.get(&used), Some(&(key.clone(), part)));
                    assert!(part == TAIL || used < object.kept[&TAIL], "{key}'s tail read first");
                    bytes += object.len(part);
                }
                kept += object.kept.len();
            }
            assert_eq!(self.by_use.len(), kept);
            if self.objects.values().all(|object| object.busy.is_empty()) {
                assert_eq!(self.bytes, bytes);
            }
        }
    }

    impl Cache {
        /// Its index, checked across all shards.
        fn check(&self) {
            for shard in &self.shards {
                shard.kept.lock().unwrap().check();
            }
        }

        /// The keys of the objects it holds across all shards.
        fn keys(&self) -> Vec<String> {
            let mut keys = Vec::new();
            for shard in &self.shards {
                keys.extend(shard.kept.lock().unwrap().objects.keys().cloned());
            }
            keys.sort();
            keys
        }
    }

    /// Flips a bit of the byte at `at` in the file at `path`, as a torn write might.
    fn flip(path: &Path, at: u64) {
        let file = File::options().read(true).write(true).open(path).unwrap();
        let mut byte = [0];
        file.read_exact_at(&mut byte, at).unwrap();
        file.write_all_at(&[byte[0] ^ 1], at).unwrap();
    }

    /// The keys of the files under `dir`, a cache's.
    fn files(dir: &Path) -> Vec<String> {
        fn walk(dir: &Path, rel: &Path, keys: &mut Vec<String>) {
            for entry in host_fs::read_dir(dir.join(rel)).unwrap() {
                let rel = rel.join(entry.unwrap().file_name());
                match dir.join(&rel).is_dir() {
                    true => walk(dir, &rel, keys),
                    false => keys.push(rel.to_str().unwrap().to_owned()),
                }
            }
        }
        let mut keys = Vec::new();
        walk(&dir.join(FILES), Path::new(""), &mut keys);
        keys.sort();
        keys
    }

    /// A part whose bytes changed behind the cache's back, as a torn write leaves them, fails its
    /// CRC, reads as not kept, and is dropped; a tail so takes its object with it.
    #[test]
    fn parts_failing_their_crcs_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        let object = Object::noise(KEY, 2 * PART, 1);
        object.keep(&cache);
        flip(&cache.path(KEY), object.stored(1).offset + 7);
        assert_eq!(object.read(&cache, 1), None);
        assert_eq!(cache.bytes(), PART + object.tail_len());
        assert_eq!(object.kept(&cache), [0]);
        flip(&cache.path(KEY), object.tail.parts.frame.tail().start + 1);
        assert_eq!(cache.tail(KEY).unwrap(), None);
        assert_eq!((cache.bytes(), object.read(&cache, 0)), (0, None));
        assert!(!cache.path(KEY).exists());
        cache.check();
    }

    /// TASK-433.4: what the cache keeps is on its disk alone: none of an object's file, its tail
    /// and parts kept, read and kept again, is in the host's page cache, the cache's file system
    /// bypassing it.
    #[cfg(target_os = "linux")]
    #[test]
    fn kept_objects_hold_no_pages_in_the_page_cache() {
        use std::os::fd::AsRawFd as _;
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        let object = Object::noise(KEY, 2 * PART + 100, 1);
        object.keep(&cache);
        assert_eq!(object.read(&cache, 1).as_deref(), Some(object.part(1)));
        let file = File::open(cache.path(KEY)).unwrap();
        let len = file.metadata().unwrap().len() as usize;
        let page = 4096;
        // SAFETY: Maps the file, unread, to ask the kernel which of its pages it caches, and
        // unmaps it.
        let cached = unsafe {
            let addr = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            );
            assert_ne!(addr, libc::MAP_FAILED, "{}", io::Error::last_os_error());
            let mut pages = vec![0u8; len.div_ceil(page)];
            assert_eq!(libc::mincore(addr, len, pages.as_mut_ptr()), 0);
            libc::munmap(addr, len);
            pages.iter().filter(|page| **page & 1 == 1).count()
        };
        assert_eq!(cached, 0, "of {} pages", len.div_ceil(page));
    }

    /// TASK-433.6: a cache on a file system that can't bypass the host's page cache, as the
    /// failpoint makes every one, fails to open, naming its directory, and leaves no file of its
    /// probe there, rather than keep objects in the host's page cache, a memory no budget counts.
    #[test]
    fn a_cache_whose_file_system_cant_bypass_the_page_cache_fails_to_open() {
        let dir = tempfile::tempdir().unwrap();
        let scenario = fail::FailScenario::setup();
        fail::cfg("direct::bypass", "return").unwrap();
        let err = Cache::open(dir.path(), 8 * PART).err().unwrap();
        scenario.teardown();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        let refused = "its file system can't bypass the host's page cache (O_DIRECT, F_NOCACHE)";
        let prefix = format!("{}: {refused}", dir.path().join(FILES).display());
        assert!(err.to_string().starts_with(&prefix), "{err}");
        assert_eq!(files(dir.path()), Vec::<String>::new());
    }

    /// How a crash test cuts the change it crashes at, if a write or a punch: what of it is made.
    #[derive(Clone, Copy, Debug)]
    enum Tear {
        Nothing,
        FirstByte,
        Half,
        AllButLastByte,
        /// Every other block, by the file's, as writes back reordered leave them.
        OddBlocks,
    }

    const TEARS: [Tear; 5] =
        [Tear::Nothing, Tear::FirstByte, Tear::Half, Tear::AllButLastByte, Tear::OddBlocks];

    impl Tear {
        fn pieces(self, range: Range<u64>) -> Vec<Range<u64>> {
            const BLOCK: u64 = 4096;
            let Range { start, end } = range;
            let prefix = |len: u64| {
                let piece = start..start + len;
                vec![piece]
            };
            match self {
                Tear::Nothing => vec![],
                Tear::FirstByte => prefix(1.min(end - start)),
                Tear::Half => prefix((end - start) / 2),
                Tear::AllButLastByte => prefix((end - start).saturating_sub(1)),
                Tear::OddBlocks => (start / BLOCK..end.div_ceil(BLOCK))
                    .filter(|block| block % 2 == 1)
                    .map(|block| (block * BLOCK).max(start)..((block + 1) * BLOCK).min(end))
                    .collect(),
            }
        }
    }

    /// Where a crash test cuts the changes a cache makes to its files ([`Files`]), numbered as
    /// made: those before `at` made, but `lost`, a write or a punch a power cut lost while later
    /// ones landed, as nothing that syncs orders them; change `at` torn as `tear` says, if a write
    /// or a punch, else not made; none after it.
    #[derive(Debug)]
    pub(super) struct Cut {
        at: usize,
        tear: Tear,
        lost: Option<usize>,
        made: Mutex<Vec<Change>>,
    }

    impl Cut {
        fn new(at: usize, tear: Tear, lost: Option<usize>) -> Arc<Self> {
            Arc::new(Self { at, tear, lost, made: Mutex::default() })
        }

        /// Counts `change` made, or not: its number.
        fn next(&self, change: Change) -> usize {
            let mut made = self.made.lock().unwrap();
            made.push(change);
            made.len() - 1
        }

        pub(super) fn done(&self, change: Change) -> bool {
            let number = self.next(change);
            number < self.at && Some(number) != self.lost
        }

        pub(super) fn pieces(&self, change: Change, range: Range<u64>) -> Vec<Range<u64>> {
            let number = self.next(change);
            match number.cmp(&self.at) {
                std::cmp::Ordering::Less if Some(number) != self.lost => vec![range],
                std::cmp::Ordering::Equal => self.tear.pieces(range),
                _ => vec![],
            }
        }
    }

    /// The crash test's objects: one of two parts, its last short; one of a part shorter than a
    /// block; one of a third of a part; one whose part compresses; and one adopted, of two parts.
    fn crash_objects() -> [Object; 5] {
        // Framed once: each framing encrypts under a salt of its own (TASK-411.28), and the crash
        // test's workload and its checks must see the same bytes.
        static OBJECTS: std::sync::LazyLock<[Object; 5]> = std::sync::LazyLock::new(|| {
            let pattern: Vec<u8> = (0..300_000u32).map(|at| (at % 251) as u8).collect();
            [
                Object::noise(KEY, PART + 3000, 1),
                Object::noise(OTHER, 3000, 2),
                Object::noise("segments/0000000000001/0000000000004", 300_000, 3),
                Object::new("checkpoints/0000000000001/0000000000004", &pattern),
                Object::noise("segments/0000000000002/0000000000001", PART + 100, 4),
            ]
        });
        OBJECTS.clone()
    }

    /// The crash test's capacity: the first object, and a part's third, so that what it keeps
    /// evicts parts, tails and objects.
    const CRASH_CAPACITY: u64 = PART + 300_000;

    /// What the crash test does with a cache in `dir`, its changes cut by `cut`: keeps objects and
    /// reads them, evicting parts and objects to stay within its capacity, forgets one, and adopts
    /// another from a file in `wal`.
    fn crash_workload(dir: &Path, wal: &Path, cut: Arc<Cut>) {
        let [a, b, c, d, e] = crash_objects();
        let mut cache = Cache::open(dir, CRASH_CAPACITY).unwrap();
        cache.shards[0].files.cut = Some(cut);
        // A crash past a change makes none after it: what fails then is not the cache's.
        let keep = |object: &Object, parts: &[u64]| {
            let _ = cache.keep_tail(&object.key, &object.tail);
            for &part in parts {
                let _ = cache.keep_part(&object.key, part, object.part(part));
            }
        };
        keep(&a, &[0, 1]);
        keep(&b, &[0]);
        let _ = cache.part(&a.key, 0);
        // Evicts a's part 1, b, and a's part 0.
        keep(&c, &[0]);
        let _ = cache.forget(&a.key);
        keep(&d, &[0]);
        // Evicts c's part.
        let _ = cache.adopt(&e.key, &e.write_to(wal));
        keep(&b, &[0]);
        let _ = cache.tail(&e.key);
        let _ = cache.part(&e.key, 1);
    }

    /// Checks the cache in `dir` opened after a crash: its index whole, within its capacity; no
    /// file but its objects'; and everything it keeps read back as kept, or dropped. Then a reader
    /// of all keeps all anew, as in a cache never crashed, which one opened after it finds.
    fn check_after_crash(dir: &Path, crashed: &str) {
        let objects = crash_objects();
        let cache = Cache::open(dir, CRASH_CAPACITY).unwrap();
        cache.check();
        assert!(cache.bytes() <= CRASH_CAPACITY, "{crashed}: {} bytes", cache.bytes());
        assert_eq!(cache.keys(), files(dir), "{crashed}");
        let mut read = 0;
        for object in &objects {
            let Some(tail) = cache.tail(&object.key).unwrap() else { continue };
            assert_eq!(tail, object.tail, "{crashed}: {}", object.key);
            read += object.tail_len();
            for part in 0..object.parts() {
                let Some(bytes) = object.read(&cache, part) else { continue };
                assert_eq!(bytes, object.part(part), "{crashed}: part {part} of {}", object.key);
                read += object.stored(part).len;
            }
        }
        assert_eq!(cache.bytes(), read, "{crashed}");
        cache.check();
        drop(cache);

        let cache = Cache::open(dir, 8 * PART).unwrap();
        for object in &objects {
            object.fetch(&cache);
        }
        drop(cache);
        let cache = Cache::open(dir, 8 * PART).unwrap();
        for object in &objects {
            assert_eq!(object.kept(&cache), Vec::from_iter(0..object.parts()), "{crashed}");
        }
        assert_eq!(cache.bytes(), objects.iter().map(Object::len).sum::<u64>(), "{crashed}");
    }

    /// TASK-165.4: a crash at any change the cache makes to its files leaves nothing a cache
    /// opened after it reads back wrong: each change in turn the one cut, not made, or a write or
    /// a punch torn (its first byte, half, all but its last byte, every other block), the changes
    /// after it never made; and, as a power cut leaves them, each write or punch lost with those
    /// after it made, the next one or all. What a cache opened then keeps reads
    /// back as kept, or fails its check and is dropped; it holds no file but its objects', counts
    /// what it keeps, and keeps all anew.
    #[test]
    fn crashes_at_each_change_leave_nothing_read_back_wrong() {
        let changes = {
            let dir = tempfile::tempdir().unwrap();
            let cut = Cut::new(usize::MAX, Tear::Nothing, None);
            crash_workload(dir.path(), dir.path(), cut.clone());
            check_after_crash(dir.path(), "uncut");
            cut.made.lock().unwrap().clone()
        };
        // It makes each kind of change.
        for change in [Change::Create, Change::Resize, Change::Write, Change::Punch] {
            assert!(changes.contains(&change), "{change:?} in {changes:?}");
        }
        assert!(changes.contains(&Change::Remove) && changes.contains(&Change::Rename));
        let mut cuts = Vec::new();
        for (at, change) in changes.iter().enumerate() {
            match change {
                Change::Write | Change::Punch => cuts.extend(TEARS.map(|tear| (at, tear, None))),
                _ => cuts.push((at, Tear::Nothing, None)),
            }
        }
        for (lost, change) in changes.iter().enumerate() {
            if matches!(change, Change::Write | Change::Punch) {
                if lost + 2 < changes.len() {
                    cuts.push((lost + 2, Tear::Nothing, Some(lost)));
                }
                cuts.push((changes.len(), Tear::Nothing, Some(lost)));
            }
        }
        // Each in a directory of its own, a few at once.
        let threads = std::thread::available_parallelism().map_or(4, usize::from);
        let cuts = Mutex::new(cuts);
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    loop {
                        let Some((at, tear, lost)) = cuts.lock().unwrap().pop() else { break };
                        let crashed =
                            format!("cut at {at} of {changes:?}, {tear:?}, losing {lost:?}");
                        let dir = tempfile::tempdir().unwrap();
                        crash_workload(dir.path(), dir.path(), Cut::new(at, tear, lost));
                        check_after_crash(dir.path(), &crashed);
                    }
                });
            }
        });
    }

    #[test]
    fn jbod_refuses_duplicate_directories() {
        let dir = tempfile::tempdir().unwrap();
        let dirs = [dir.path().to_path_buf(), dir.path().to_path_buf()];
        let err = Cache::open_all(&dirs, 4 * PART).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
