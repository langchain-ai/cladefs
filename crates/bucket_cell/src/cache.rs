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
use std::sync::{Arc, Mutex, RwLock};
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

    #[cfg(any(madsim, test))]
    fn is_empty(&self) -> bool {
        self.queued.is_empty() && self.in_flight.is_empty()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.queued.len() + self.in_flight.len()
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
        let stored = match lookup() {
            (true, Some(stored)) => stored,
            (true, None) => return Ok(false),
            (false, _) => {
                let Some(tail) = tail else { return Ok(false) };
                if !self.keep_tail(key, tail)? {
                    return Ok(false);
                }
                match lookup() {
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

    fn settle(&self, key: &str, part: u64, written: io::Result<()>) -> io::Result<()> {
        let gone = self.kept.lock().unwrap().written(key, part, written.is_ok());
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

    /// Parts read least recently go first, by punching holes where they were, their object's tail
    /// after its last; an object's last part takes its file with it.
    #[test]
    fn keeps_parts_evicting_the_least_recently_read() {
        let dir = tempfile::tempdir().unwrap();
        let object = Object::noise(KEY, 6 * PART, 1);
        let cache = Cache::open(dir.path(), 3 * PART + object.tail_len()).unwrap();
        object.keep_tail(&cache);
        for part in 0..3 {
            object.keep_part(&cache, part);
        }
        assert_eq!(cache.bytes(), 3 * PART + object.tail_len());
        assert_eq!(object.read(&cache, 0).as_deref(), Some(object.part(0)));

        // Part 1 was read least recently.
        object.keep_part(&cache, 5);
        assert_eq!(object.read(&cache, 1), None);
        let mut hole = vec![1; PART as usize];
        File::open(cache.path(KEY)).unwrap().read_exact_at(&mut hole, PART).unwrap();
        assert_eq!(hole, vec![0; PART as usize]);
        assert_eq!(object.kept(&cache), [0, 2, 5]);

        // The tail goes last, with its object's file.
        let other = Object::noise(OTHER, 3 * PART, 2);
        other.keep(&cache);
        assert_eq!(object.kept(&cache), Vec::<u64>::new());
        assert!(!cache.path(KEY).exists());
        assert_eq!(other.kept(&cache), [0, 1, 2]);
        cache.check();
        cache.forget(OTHER).unwrap();
        assert!(!cache.path(OTHER).exists());
        assert_eq!((cache.bytes(), other.kept(&cache)), (0, vec![]));
        cache.check();
    }

    /// Evicted parts' blocks are freed, and parts never kept take none. (APFS frees what it
    /// punches, but fills with zeros the holes near what is written, under 16 MiB or so: parts
    /// never kept take blocks there, board 14705.)
    /// On any filesystem that frees what is punched: the file's data, as SEEK_DATA and SEEK_HOLE
    /// find it, not its blocks, which ZFS, a hotbed workspace's, counts compressed and once their
    /// transaction group syncs; read after a sync, and held to three parts' worth, as ZFS's holes
    /// are of its records, not 4 KiB blocks (board 7751).
    #[cfg(target_os = "linux")]
    #[test]
    fn evicted_parts_free_their_blocks() {
        use std::os::fd::AsRawFd as _;
        // The bytes of the object's file that are data, not holes, its writes and punches synced.
        let allocated = |cache: &Cache, key: &str| {
            let file = host_fs::File::open(cache.path(key)).unwrap();
            let fd = file.as_raw_fd();
            // SAFETY: Syncs the filesystem of a descriptor this closure holds open.
            assert_eq!(unsafe { libc::syncfs(fd) }, 0);
            let (mut at, mut data) = (0, 0);
            loop {
                // SAFETY: Seeks a descriptor this closure holds open.
                let start = unsafe { libc::lseek(fd, at, libc::SEEK_DATA) };
                if start < 0 {
                    // ENXIO: no data past `at`.
                    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ENXIO));
                    break data;
                }
                // SAFETY: As above.
                let end = unsafe { libc::lseek(fd, start, libc::SEEK_HOLE) };
                assert!(end > start);
                data += (end - start) as u64;
                at = end;
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let object = Object::noise(KEY, 64 * PART, 1);
        let cache = Cache::open(dir.path(), 3 * PART + object.tail_len()).unwrap();
        object.keep_tail(&cache);
        for part in 0..3 {
            object.keep_part(&cache, part);
        }
        // Three parts and the tail, which takes a block of the parts' last: none of the 61 others.
        let kept = allocated(&cache, KEY);
        assert!((3 * PART..4 * PART).contains(&kept), "{kept} bytes allocated for 3 parts");
        // A fourth evicts one of the three: its blocks freed.
        object.keep_part(&cache, 63);
        assert_eq!(allocated(&cache, KEY), kept);
    }

    /// TASK-539.6: a limit the disk governor sets evicts what was read least recently down to it
    /// at once, and keeps what would pass it from being kept; lifted, the cache keeps again. Its
    /// disk counts what it keeps, and stops counting it as it goes.
    #[test]
    fn a_governed_limit_evicts_down_to_it_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let object = Object::noise(KEY, 4 * PART, 1);
        let cache = Cache::open(dir.path(), u64::MAX).unwrap();
        let disk = cache.disk().clone();
        let counted = disk.cache.get() - cache.bytes();
        object.keep(&cache);
        assert_eq!((cache.bytes(), disk.cache.get() - counted), (object.len(), object.len()));
        object.read(&cache, 2);
        object.read(&cache, 3);
        let limit = 2 * PART + object.tail_len();
        assert_eq!(cache.set_limit(limit).unwrap(), limit);
        assert_eq!((object.kept(&cache), cache.capacity()), (vec![2, 3], limit));
        // Kept within it by evicting what was read least recently.
        object.keep_part(&cache, 0);
        assert_eq!((object.kept(&cache), cache.bytes()), (vec![0, 3], limit));
        cache.set_limit(0).unwrap();
        assert_eq!((cache.bytes(), cache.keys(), disk.cache.get() - counted), (0, vec![], 0));
        cache.set_limit(u64::MAX).unwrap();
        object.keep(&cache);
        assert_eq!(object.kept(&cache), [0, 1, 2, 3]);
        drop(cache);
        assert_eq!(disk.cache.get(), counted, "what a cache closed kept counts no more");
    }

    /// TASK-443.8: a fill that can't fit, whatever is evicted, evicts nothing: it emptied the cache
    /// for nothing, as one past a floor the filesystem's free space couldn't meet did. Here the
    /// object filled's own tail can't go while its part is written.
    #[test]
    fn fills_that_cant_fit_evict_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (small, large) = (Object::noise(OTHER, PART / 4, 2), Object::noise(KEY, PART, 1));
        let limit = PART + large.tail_len() - 1;
        let cache = Cache::open(dir.path(), limit).unwrap();
        small.keep(&cache);
        large.keep_tail(&cache);
        large.keep_part(&cache, 0);
        assert_eq!((small.kept(&cache), large.kept(&cache)), (vec![0], vec![]));
        assert_eq!(cache.bytes(), small.len() + large.tail_len());
    }

    /// A part is kept only with its object's tail, where the tail kept says it is stored, and is
    /// held by its object's key and its number (TASK-407).
    #[test]
    fn parts_are_kept_with_their_tails() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        let object = Object::noise(KEY, 2 * PART, 1);
        object.keep_part(&cache, 0);
        assert_eq!((cache.bytes(), cache.keys()), (0, Vec::<String>::new()));
        object.keep_tail(&cache);
        assert_eq!(cache.tail(KEY).unwrap(), Some(object.tail.clone()));
        assert!(!cache.holds(KEY, 0));
        object.keep_part(&cache, 0);
        assert_eq!(object.read(&cache, 0).as_deref(), Some(object.part(0)));
        assert_eq!(cache.bytes(), PART + object.tail_len());
        // What it holds: part 0 of the object, not part 1, nor any part of another key.
        assert!(cache.holds(KEY, 0));
        assert!(!cache.holds(KEY, 1));
        assert!(!cache.holds("segments/0000000000002/0000000000000", 0));
        cache.check();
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

    /// An object whose file went, or shrank, behind the cache's back reads as not kept, and is
    /// dropped; one whose file can't be read fails.
    #[test]
    fn parts_gone_read_as_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), 3 * PART).unwrap();
        let object = Object::noise(KEY, PART + 100, 1);
        object.keep(&cache);
        File::options().write(true).open(cache.path(KEY)).unwrap().set_len(PART).unwrap();
        assert_eq!((object.read(&cache, 1), cache.bytes()), (None, 0));
        object.keep(&cache);
        host_fs::remove_file(cache.path(KEY)).unwrap();
        assert_eq!((object.read(&cache, 1), cache.bytes()), (None, 0));
        object.keep(&cache);
        host_fs::remove_file(cache.path(KEY)).unwrap();
        host_fs::create_dir(cache.path(KEY)).unwrap();
        let err = cache.part(KEY, 1).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EISDIR), "{err}");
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

    /// A part larger than the cache isn't kept, and evicts nothing; one that fits beside its tail
    /// is, evicting what was read before; one kept already is kept once.
    #[test]
    fn keeps_parts_that_fit_once() {
        let dir = tempfile::tempdir().unwrap();
        let (object, other) = (Object::noise(KEY, 1000, 1), Object::noise(OTHER, PART + 100, 2));
        let capacity = 1000 + object.tail_len() + other.tail_len();
        let cache = Cache::open(dir.path(), capacity).unwrap();
        other.keep_tail(&cache);
        other.keep_part(&cache, 1);
        other.keep_part(&cache, 1);
        assert_eq!(cache.bytes(), 100 + other.tail_len());
        other.keep_part(&cache, 0);
        assert_eq!(other.kept(&cache), [1]);
        object.keep(&cache);
        assert_eq!(object.kept(&cache), [0]);
        assert_eq!(cache.tail(OTHER).unwrap(), Some(other.tail.clone()));
        assert_eq!(other.read(&cache, 1), None);
        assert_eq!(cache.bytes(), capacity);
        cache.check();
    }

    /// TASK-92.21: a part dropped whose object's file went meanwhile, as one does that another
    /// put's eviction of the object's last part removes outside the cache's lock, is dropped, its
    /// hole gone with the file; and so is the object's tail.
    #[test]
    fn parts_dropped_whose_files_went_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), 3 * PART).unwrap();
        let object = Object::noise(KEY, PART + 100, 1);
        object.keep(&cache);
        host_fs::remove_file(cache.path(KEY)).unwrap();
        cache.forget_part(KEY, 0).unwrap();
        assert_eq!(cache.bytes(), 100 + object.tail_len());
        cache.forget_part(KEY, TAIL).unwrap();
        assert_eq!((cache.bytes(), cache.keys()), (0, Vec::<String>::new()));
        cache.check();
    }

    /// TASK-92.21: keeps, reads and drops of a few objects' tails and parts, in threads at once,
    /// evicting one another's, keep the cache whole: none fails, and, once they are done, what the
    /// cache counts it keeps, each part kept read whole; and a cache opened after it finds the
    /// same.
    #[test]
    fn parts_kept_read_and_dropped_at_once_keep_the_cache_whole() {
        const OBJECTS: u64 = 3;
        const PARTS: u64 = 4;
        let dir = tempfile::tempdir().unwrap();
        let key = |object: u64| {
            format!("segments/0000000000001/{object}", object = base32_id::Padded(object))
        };
        let objects: Arc<Vec<_>> =
            Arc::new((0..OBJECTS).map(|at| Object::noise(&key(at), PARTS * PART, at)).collect());
        let cache = Arc::new(Cache::open(dir.path(), 6 * PART).unwrap());
        let threads: Vec<_> = (0..4u64)
            .map(|thread| {
                let (cache, objects) = (cache.clone(), objects.clone());
                std::thread::spawn(move || {
                    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ thread;
                    for _ in 0..500 {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        let object = &objects[(state % OBJECTS) as usize];
                        let part = state / OBJECTS % PARTS;
                        match state / (OBJECTS * PARTS) % 16 {
                            0..=5 => object.keep_part(&cache, part),
                            6..=7 => object.keep_tail(&cache),
                            8..=11 => drop(object.read(&cache, part)),
                            12 => drop(cache.tail(&object.key).unwrap()),
                            13..=14 => cache.forget_part(&object.key, part).unwrap(),
                            _ => cache.forget(&object.key).unwrap(),
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let read = |cache: &Cache| {
            cache.check();
            let mut kept = 0;
            for object in objects.iter() {
                let Some(tail) = cache.tail(&object.key).unwrap() else { continue };
                assert_eq!(tail, object.tail);
                kept += object.tail_len();
                for part in 0..PARTS {
                    if let Some(bytes) = object.read(cache, part) {
                        assert_eq!(bytes, object.part(part), "part {part} of {}", object.key);
                        kept += PART;
                    }
                }
            }
            assert_eq!(cache.bytes(), kept);
            assert_eq!(cache.keys(), files(dir.path()));
            kept
        };
        let kept = read(&cache);
        assert!(cache.shards[0].kept.lock().unwrap().removing.is_empty());
        drop(cache);
        assert_eq!(read(&Cache::open(dir.path(), 6 * PART).unwrap()), kept);
    }

    /// TASK-92.21: a benchmark of reads of a part kept while others are kept, each evicting one,
    /// in another thread: how long the reads took, the most and in all, which wait for the
    /// cache's lock. `cargo nextest run -p bucket_cell --run-ignored only
    /// bench_reads_while_parts_are_kept --no-capture`.
    #[test]
    #[ignore = "a benchmark (TASK-92.21): --run-ignored only, alone"]
    fn bench_reads_while_parts_are_kept() {
        const PUTS: u64 = 2048;
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 16 * PART).unwrap());
        let read = Object::noise(KEY, PART, 1);
        read.keep(&cache);
        let objects: Vec<_> = (0..PUTS / 8)
            .map(|at| {
                Object::noise(
                    &format!("segments/0000000000002/{at}", at = base32_id::Padded(at)),
                    8 * PART,
                    at,
                )
            })
            .collect();
        let keeping = {
            let cache = cache.clone();
            std::thread::spawn(move || {
                for number in 0..PUTS {
                    let object = &objects[(number / 8) as usize];
                    if number % 8 == 0 {
                        object.keep_tail(&cache);
                    }
                    object.keep_part(&cache, number % 8);
                }
            })
        };
        let (mut most, mut all, mut reads) =
            (std::time::Duration::ZERO, std::time::Duration::ZERO, 0);
        while !keeping.is_finished() {
            let started = std::time::Instant::now();
            assert_eq!(read.read(&cache, 0).as_deref(), Some(read.part(0)));
            let took = started.elapsed();
            (most, all, reads) = (most.max(took), all + took, reads + 1);
        }
        keeping.join().unwrap();
        println!("{reads} reads while {PUTS} parts were kept: at most {most:?}, {all:?} in all");
    }

    /// TASK-165.4: a cache keeps what an earlier one in its directory kept: its tails, and the
    /// parts it held, counted as they were, but not those it evicted, whose holes it finds.
    #[test]
    fn keeps_what_an_earlier_one_kept() {
        let dir = tempfile::tempdir().unwrap();
        let object = Object::noise(KEY, 4 * PART + 100, 1);
        let other = Object::noise(OTHER, 3000, 2);
        let capacity = 3 * PART + 100 + object.tail_len() + other.len();
        let cache = Cache::open(dir.path(), capacity).unwrap();
        object.keep_tail(&cache);
        for part in [0, 1, 2, 4] {
            object.keep_part(&cache, part);
        }
        object.read(&cache, 0);
        other.keep(&cache);
        // Part 1 goes for it.
        object.keep_part(&cache, 3);
        assert_eq!(object.kept(&cache), [0, 2, 3, 4]);
        let bytes = cache.bytes();
        drop(cache);

        let cache = Cache::open(dir.path(), capacity).unwrap();
        cache.check();
        assert_eq!(cache.bytes(), bytes);
        assert_eq!(object.kept(&cache), [0, 2, 3, 4]);
        assert_eq!(other.kept(&cache), [0]);
        assert_eq!(cache.tail(KEY).unwrap(), Some(object.tail.clone()));
        for part in [0, 2, 3, 4] {
            assert_eq!(object.read(&cache, part).as_deref(), Some(object.part(part)));
        }
        assert_eq!(cache.bytes(), bytes);
    }

    /// TASK-165.4: a cache opened drops the files an earlier one left that hold no object whose
    /// tail passes its checks, as a crash leaves one whose tail was being written, and anything
    /// else in its directory but objects' files; and directories left empty.
    #[test]
    fn earlier_files_failing_their_checks_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let objects: Vec<_> = (0..4)
            .map(|at| {
                Object::noise(
                    &format!("segments/0000000000001/{at}", at = base32_id::Padded(at)),
                    3000,
                    at,
                )
            })
            .collect();
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        for object in &objects {
            object.keep(&cache);
        }
        let path = |at: usize| cache.path(&objects[at].key);
        // A byte of its table flipped.
        flip(&path(0), objects[0].tail.parts.frame.table().start);
        // Cut short, longer, a stray file, a link, an empty directory.
        File::options().write(true).open(path(1)).unwrap().set_len(1000).unwrap();
        let longer = objects[2].bytes.len() as u64 + 8;
        File::options().write(true).open(path(2)).unwrap().set_len(longer).unwrap();
        let stray = cache.path("segments/stray");
        host_fs::write(&stray, b"stray").unwrap();
        std::os::unix::fs::symlink(path(3), cache.path("segments/link")).unwrap();
        host_fs::create_dir_all(cache.path("checkpoints/0000000000001")).unwrap();
        drop(cache);

        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        cache.check();
        assert_eq!(cache.keys(), [objects[3].key.clone()]);
        assert_eq!(files(dir.path()), [objects[3].key.clone()]);
        assert_eq!(cache.bytes(), objects[3].len());
        assert!(!cache.path("checkpoints").exists());
    }

    /// TASK-165.4: a part an earlier cache kept whose bytes changed since, as a write torn by a
    /// crash leaves them, is counted until read: then it fails its CRC, and is dropped.
    #[test]
    fn earlier_parts_failing_their_crcs_are_dropped_as_read() {
        let dir = tempfile::tempdir().unwrap();
        let object = Object::noise(KEY, 2 * PART, 1);
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        object.keep(&cache);
        drop(cache);
        flip(&dir.path().join(FILES).join(KEY), object.stored(1).offset + 100);

        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        assert_eq!(cache.bytes(), object.len());
        assert_eq!(object.read(&cache, 1), None);
        assert_eq!(cache.bytes(), object.len() - PART);
        assert_eq!(object.kept(&cache), [0]);
    }

    /// TASK-165.4: a cache opened with a smaller budget than an earlier one evicts what that one
    /// kept, by when each object was written last, until what is left fits; limited to nothing,
    /// it evicts all.
    #[test]
    fn budgets_and_limits_hold_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let (object, other) = (Object::noise(KEY, 2 * PART, 1), Object::noise(OTHER, PART, 2));
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        object.keep(&cache);
        other.keep(&cache);
        let (path, written) = (cache.path(OTHER), SystemTime::now());
        drop(cache);
        // The other written after it, as its file says.
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(written + std::time::Duration::from_secs(10)).unwrap();

        let capacity = PART + object.tail_len() + other.len();
        let cache = Cache::open(dir.path(), capacity).unwrap();
        cache.check();
        assert!(cache.bytes() <= capacity);
        assert_eq!((object.kept(&cache), other.kept(&cache)), (vec![1], vec![0]));
        drop(cache);

        let cache = Cache::open(dir.path(), capacity).unwrap();
        cache.set_limit(0).unwrap();
        assert_eq!((cache.bytes(), cache.keys(), files(dir.path())), (0, vec![], vec![]));
    }

    /// board 14702: a cache opened reads its files' tails, however many parts they keep, and none
    /// of the parts: a host's restart with hundreds of GiB cached reads none of them, each told by
    /// its CRC as it is first read instead. A part an earlier cache evicted, its hole found, is
    /// not counted; those whose bytes changed since, all the others here, are, until read.
    #[test]
    fn opening_reads_tails_not_parts() {
        let dir = tempfile::tempdir().unwrap();
        let objects: Vec<_> = (0..8)
            .map(|at| {
                let key = format!("segments/0000000000001/{at}", at = base32_id::Padded(at));
                Object::noise(&key, 4 * PART, at)
            })
            .collect();
        let cache = Cache::open(dir.path(), u64::MAX).unwrap();
        for object in &objects {
            object.keep(&cache);
            cache.forget_part(&object.key, 0).unwrap();
        }
        drop(cache);
        for object in &objects {
            for part in 1..object.parts() {
                flip(&dir.path().join(FILES).join(&object.key), object.stored(part).offset + 100);
            }
        }

        let cache = Cache::open(dir.path(), u64::MAX).unwrap();
        let tails = objects.iter().map(|object| TRAILER + object.tail_len()).sum::<u64>();
        assert_eq!(cache.shards[0].files.bytes_read.load(Ordering::Relaxed), tails);
        let counted = |object: &Object| {
            let parts = (1..object.parts()).map(|part| object.stored(part).len);
            object.tail_len() + parts.sum::<u64>()
        };
        assert_eq!(cache.bytes(), objects.iter().map(counted).sum::<u64>());
        for object in &objects {
            assert_eq!(object.kept(&cache), Vec::<u64>::new(), "{}", object.key);
        }
        let tails = objects.iter().map(Object::tail_len).sum::<u64>();
        assert_eq!(cache.bytes(), tails);
        cache.check();
    }

    /// board 14702: why a cache opened counts parts it doesn't read, which may be none: the
    /// filesystems it runs on find the holes a punch leaves, as of a part evicted, but APFS fills
    /// with zeros those near a write, of ranges never written.
    #[test]
    fn filesystems_find_punched_holes_but_apfs_fills_unwritten_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let mut options = host_fs::OpenOptions::new();
        let file = options.create(true).truncate(true).read(true).write(true).open(&path).unwrap();
        file.set_len(4 * PART).unwrap();
        file.write_all_at(&[1; PART as usize], PART).unwrap();
        file.write_all_at(&[1; PART as usize], 3 * PART).unwrap();
        punch(&file, 3 * PART, PART).unwrap();
        let data = data(&file, 4 * PART).unwrap();
        match cfg!(target_os = "macos") {
            true => assert_eq!(data, std::slice::from_ref(&(0..3 * PART))),
            false => assert_eq!(data, std::slice::from_ref(&(PART..2 * PART))),
        }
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

    /// TASK-165.4: one cache at a time has a directory; another may once it is dropped.
    #[test]
    fn one_cache_has_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), PART).unwrap();
        let err = Cache::open(dir.path(), PART).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{err}");
        drop(cache);
        Cache::open(dir.path(), PART).unwrap();
    }

    /// TASK-165.4: an object adopted from a file on the cache's filesystem, as a WAL segment
    /// acknowledged is, is moved in whole, and kept as fetched parts are: read back, evicted as
    /// they are, and kept by the cache opened next.
    #[test]
    fn adopts_whole_objects() {
        let dir = tempfile::tempdir().unwrap();
        let object = Object::noise(KEY, 2 * PART + 100, 1);
        let other = Object::noise(OTHER, PART, 2);
        let cache = Cache::open(dir.path(), object.len() + other.len() - PART).unwrap();
        let from = object.write_to(dir.path());
        assert!(cache.adopt(KEY, &from).unwrap());
        assert!(!from.exists());
        assert_eq!(cache.bytes(), object.len());
        assert_eq!(object.kept(&cache), [0, 1, 2]);
        object.read(&cache, 1);
        object.read(&cache, 2);
        // Part 0 was read least recently.
        other.keep(&cache);
        assert_eq!((object.kept(&cache), other.kept(&cache)), (vec![1, 2], vec![0]));
        cache.check();
        drop(cache);
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        assert_eq!((object.kept(&cache), other.kept(&cache)), (vec![1, 2], vec![0]));
    }

    /// TASK-165.4: an object adopted replaces what is kept at its key, and is counted once.
    #[test]
    fn adoptions_replace_what_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        let object = Object::noise(KEY, 2 * PART, 1);
        object.keep_tail(&cache);
        object.keep_part(&cache, 1);
        assert!(cache.adopt(KEY, &object.write_to(dir.path())).unwrap());
        assert_eq!((cache.bytes(), object.kept(&cache)), (object.len(), vec![0, 1]));
        cache.check();
    }

    /// TASK-165.4: an object that can't fit, past the budget or the governed limit, isn't adopted:
    /// its file is left where it was. One holding no object fails.
    #[test]
    fn adoptions_past_the_limit_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let object = Object::noise(KEY, 2 * PART, 1);
        let other = Object::noise(OTHER, 100, 2);
        let cache = Cache::open(dir.path(), object.len() - 1).unwrap();
        other.keep(&cache);
        let from = object.write_to(dir.path());
        assert!(!cache.adopt(KEY, &from).unwrap());
        assert_eq!((cache.bytes(), other.kept(&cache)), (other.len(), vec![0]));
        drop(cache);
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        cache.set_limit(0).unwrap();
        assert!(!cache.adopt(KEY, &from).unwrap());
        assert_eq!((host_fs::read(&from).unwrap(), cache.bytes()), (object.bytes.clone(), 0));
        assert_eq!(cache.keys(), Vec::<String>::new());

        drop(cache);
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        host_fs::write(&from, b"no object").unwrap();
        let err = cache.adopt(KEY, &from).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(from.exists());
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
    fn jbod_opens_multiple_shards_spreads_and_reopens() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let dirs = [dir1.path().to_path_buf(), dir2.path().to_path_buf()];
        let objects: Vec<Object> = (0..12)
            .map(|i| Object::noise(&format!("segments/0000000000001/{i:013}"), PART, i + 10))
            .collect();
        let cap = 32 * PART;
        let cache = Cache::open_all(&dirs, cap).unwrap();
        assert_eq!(cache.dirs().len(), 2);
        assert!(dir1.path().join(".disk-id").exists());
        assert!(dir2.path().join(".disk-id").exists());
        for obj in &objects {
            obj.keep(&cache);
        }
        cache.check();
        let s0 = cache.shards[0].bytes();
        let s1 = cache.shards[1].bytes();
        assert!(s0 > 0 && s1 > 0, "objects should spread across both shards: s0={s0}, s1={s1}");
        assert_eq!(cache.bytes(), s0 + s1);
        drop(cache);

        let reopened = Cache::open_all(&dirs, cap).unwrap();
        reopened.check();
        assert_eq!(reopened.bytes(), s0 + s1);
        for obj in &objects {
            assert_eq!(obj.read(&reopened, 0).as_deref(), Some(obj.part(0)));
        }
    }

    /// An object adopted onto one shard while another, offline, holds a superseded copy of its key
    /// forgets that copy in memory and puts its unlink off until the offline shard is probed back
    /// (`pending_forgets`). The cache opened next, after a restart, must not find that copy again:
    /// it is not the object at its key, and counting it besides the adopted one counts its key
    /// twice.
    #[test]
    fn superseded_copies_on_an_offline_shard_stay_forgotten_across_a_restart() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let wal = tempfile::tempdir().unwrap();
        let dirs = [dir1.path().to_path_buf(), dir2.path().to_path_buf()];
        let cache = Cache::open_all(&dirs, 8 * PART).unwrap();
        let eio = io::Error::from_raw_os_error(libc::EIO);
        let primary = cache.ranked_shards(OTHER, false)[0];
        let secondary = 1 - primary;
        let fail = |shard: usize| {
            for _ in 0..OFFLINE_ERRORS {
                cache.shards[shard].health.on_io_error(dirs[shard].as_path(), &eio);
            }
            assert!(cache.shards[shard].health.is_offline());
        };

        // The superseded copy is kept on `secondary`, `primary` offline then.
        fail(primary);
        let old = Object::noise(OTHER, PART, 3);
        old.keep(&cache);
        assert!(cache.shards[secondary].has_key(OTHER));
        for _ in 0..RETURNING_SUCCESSES {
            cache.shards[primary].health.on_io_success();
        }

        // Adopted onto `primary` with `secondary` offline: its unlink put off.
        fail(secondary);
        let new = Object::noise(OTHER, PART, 4);
        assert!(cache.adopt(OTHER, &new.write_to(wal.path())).unwrap());
        assert_eq!(cache.shards[secondary].pending_forgets.lock().unwrap().len(), 1);
        drop(cache);

        let reopened = Cache::open_all(&dirs, 8 * PART).unwrap();
        reopened.check();
        assert_eq!(
            (reopened.shards[secondary].has_key(OTHER), reopened.bytes()),
            (false, new.len()),
            "the superseded copy found again beside the adopted one"
        );
        // With the adopted copy dropped (a CRC failure), the superseded one is no answer.
        reopened.shards[primary].forget(OTHER).unwrap();
        assert_eq!(reopened.tail(OTHER).unwrap().map(|tail| tail.parts.frame), None);
    }

    #[test]
    fn jbod_refuses_duplicate_directories() {
        let dir = tempfile::tempdir().unwrap();
        let dirs = [dir.path().to_path_buf(), dir.path().to_path_buf()];
        let err = Cache::open_all(&dirs, 4 * PART).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn jbod_adopt_routes_and_forgets_superseded_copy() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let wal = tempfile::tempdir().unwrap();
        let dirs = [dir1.path().to_path_buf(), dir2.path().to_path_buf()];
        let cache = Cache::open_all(&dirs, 8 * PART).unwrap();
        let eio = io::Error::from_raw_os_error(libc::EIO);

        // Determine which shard weighted rendezvous prefers for KEY, mark it offline so `first`
        // lands on the OTHER shard, then bring it back online so `adopt` picks the primary shard
        // and genuinely exercises cross-shard forgetting of the superseded copy.
        let primary = cache.ranked_shards(KEY, false)[0];
        let secondary = 1 - primary;
        for _ in 0..OFFLINE_ERRORS {
            cache.shards[primary].health.on_io_error(dirs[primary].as_path(), &eio);
        }
        assert!(cache.shards[primary].health.is_offline());

        let first = Object::noise(KEY, PART, 1);
        first.keep(&cache);
        assert!(cache.shards[secondary].has_key(KEY));
        assert!(!cache.shards[primary].has_key(KEY));

        for _ in 0..RETURNING_SUCCESSES {
            cache.shards[primary].health.on_io_success();
        }
        assert!(cache.shards[primary].health.is_online());

        let second = Object::noise(KEY, PART, 2);
        let from = second.write_to(wal.path());
        assert!(cache.adopt(KEY, &from).unwrap());
        cache.check();
        assert!(cache.shards[primary].has_key(KEY));
        assert!(!cache.shards[secondary].has_key(KEY));
        assert_eq!(cache.shards[secondary].bytes(), 0);
        assert_eq!(cache.keys(), vec![KEY.to_owned()]);
        assert_eq!(second.read(&cache, 0).as_deref(), Some(second.part(0)));

        // Adopting onto primary while secondary is Offline must forget in memory without touching
        // disk, queuing the unlink until secondary recovers.
        for _ in 0..OFFLINE_ERRORS {
            cache.shards[primary].health.on_io_error(dirs[primary].as_path(), &eio);
        }
        let third = Object::noise(OTHER, PART, 3);
        third.keep(&cache);
        assert!(cache.shards[secondary].has_key(OTHER));
        for _ in 0..RETURNING_SUCCESSES {
            cache.shards[primary].health.on_io_success();
        }
        for _ in 0..OFFLINE_ERRORS {
            cache.shards[secondary].health.on_io_error(dirs[secondary].as_path(), &eio);
        }
        let fourth = Object::noise(OTHER, PART, 4);
        let from2 = fourth.write_to(wal.path());
        assert!(cache.adopt(OTHER, &from2).unwrap());
        assert!(cache.shards[primary].has_key(OTHER));
        assert!(!cache.shards[secondary].has_key(OTHER));
        assert_eq!(cache.shards[secondary].pending_forgets.lock().unwrap().len(), 1);
        assert_eq!(fourth.read(&cache, 0).as_deref(), Some(fourth.part(0)));
    }

    #[test]
    fn jbod_health_transitions_failover_and_recovery() {
        let state = ShardHealthState::new();
        let eio = io::Error::from_raw_os_error(libc::EIO);
        let dummy = Path::new("/tmp/shard");
        assert_eq!(state.get(), ShardHealth::Online);
        state.on_io_error(dummy, &eio);
        state.on_io_error(dummy, &eio);
        assert_eq!(state.get(), ShardHealth::Online);
        state.on_io_error(dummy, &eio);
        assert_eq!(state.get(), ShardHealth::Suspect);
        for _ in 0..7 {
            state.on_io_error(dummy, &eio);
        }
        assert_eq!(state.get(), ShardHealth::Offline);
        state.on_io_success();
        assert_eq!(state.get(), ShardHealth::Returning);
        // InvalidData probe mismatch during Returning must demote back to Offline and reset
        // probe_successes.
        let mismatch = io::Error::new(io::ErrorKind::InvalidData, "probe mismatch");
        state.on_probe_error(dummy, &mismatch);
        assert_eq!(state.get(), ShardHealth::Offline);
        state.on_io_success();
        assert_eq!(state.get(), ShardHealth::Returning);
        state.on_io_success();
        assert_eq!(state.get(), ShardHealth::Returning);
        state.on_io_success();
        assert_eq!(state.get(), ShardHealth::Online);

        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let dirs = [dir1.path().to_path_buf(), dir2.path().to_path_buf()];
        let cache = Cache::open_all(&dirs, 8 * PART).unwrap();
        for _ in 0..OFFLINE_ERRORS {
            cache.shards[0].health.on_io_error(dir1.path(), &eio);
        }
        assert!(cache.shards[0].health.is_offline());
        for i in 0..6u64 {
            let obj = Object::noise(&format!("segments/0000000000002/{i:013}"), PART, i + 100);
            obj.keep(&cache);
            assert_eq!(obj.read(&cache, 0).as_deref(), Some(obj.part(0)));
        }
        assert_eq!(cache.shards[0].bytes(), 0, "offline shard must not receive new fills");
        assert!(cache.shards[1].bytes() > 0, "healthy shard must absorb failover fills");
        cache.check();
    }

    #[test]
    fn jbod_corrupt_disk_id_regenerates_without_failing_open() {
        let dir = tempfile::tempdir().unwrap();
        let disk_id_path = dir.path().join(DISK_ID);

        // Torn / non-UTF-8 bytes after a crash must regenerate `.disk-id` instead of failing open
        // (board 12102).
        for corrupt in [b"\xff\xfe\x00\x80".as_slice(), b"0\n".as_slice(), b"garbage\n".as_slice()]
        {
            host_fs::write(&disk_id_path, corrupt).unwrap();
            let cache = Cache::open(dir.path(), 4 * PART).unwrap();
            let id = cache.shards[0].disk_id();
            assert_ne!(id, 0);
            assert_eq!(
                host_fs::read_to_string(&disk_id_path).unwrap().trim().parse::<u64>().unwrap(),
                id
            );
            drop(cache);
            let reopened = Cache::open(dir.path(), 4 * PART).unwrap();
            assert_eq!(reopened.shards[0].disk_id(), id, "regenerated disk id must persist");
        }

        // Real I/O errors (such as EISDIR) must still propagate rather than being masked.
        host_fs::remove_file(&disk_id_path).unwrap();
        host_fs::create_dir(&disk_id_path).unwrap();
        let err = match Cache::open(dir.path(), 4 * PART) {
            Ok(_) => panic!("opening cache with directory at .disk-id must fail"),
            Err(err) => err,
        };
        assert_eq!(err.raw_os_error(), Some(libc::EISDIR), "{err}");
    }

    /// Single-shard `Cache::tail`, `Cache::part`, `Cache::holds`, and `Cache::adopt` short-circuit
    /// directly to `self.shards[0]` without checking `ShardHealthState::is_offline()`. Once a
    /// single-shard disk transitions to `ShardHealth::Offline`, reads continue hitting the failed
    /// disk and returning I/O errors, which `Fetcher` surfaces as `Error::Read` instead of falling
    /// back to the bucket.
    #[test]
    fn single_shard_offline_cache_bypasses_health_and_breaks_reads() {
        use crate::fetch::{Budget, Fetcher, Limits, Memory, PartMemory, Priority};
        use crate::testing::{Direct, SimBucket};
        use futures::executor::block_on;

        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 4 * PART).unwrap());
        let bucket = Arc::new(Direct(SimBucket::new()));
        let cell = crate::layout::test_cell(1);
        let extent = storage_device::ExtentId::new(cell.id, 1);
        let data = noise(PART, 7);
        let (writer, origin) =
            block_on(crate::testing::versioned(&bucket, cell, vec![(extent, data.clone())]));
        let location = writer.state().extents.get(&extent).unwrap().clone();
        let seg_key = crate::testing::paths().segment(cell, origin.at, origin.epoch);

        // First read populates the single-shard part cache.
        let limits = Limits { requests: 16, bytes: 64 << 20 };
        let memory1 = Memory::with_parts(PartMemory::new(0));
        let _held1 = memory1.keys().hold(writer.keys().clone());
        let fetcher1 =
            Fetcher::new(bucket.clone(), Budget::new(limits), memory1, Some(cache.clone()));
        let got =
            block_on(fetcher1.read(extent, &location, 0, data.len() as u64, Priority::Demand))
                .unwrap();
        assert_eq!(got, data);
        assert!(cache.holds(&seg_key, 0), "segment part 0 should be cached before failure");

        // Mark the single shard Offline after repeated I/O errors and make its cached file unreadable.
        let eio = io::Error::from_raw_os_error(libc::EIO);
        for _ in 0..OFFLINE_ERRORS {
            cache.shards[0].health.on_io_error(dir.path(), &eio);
        }
        assert!(cache.shards[0].health.is_offline());
        let cached_path = cache.path(&seg_key);
        host_fs::remove_file(&cached_path).unwrap();
        host_fs::create_dir(&cached_path).unwrap();

        // Expected (matching multi-shard behavior): an Offline shard reports cache misses and
        // `Fetcher` falls back cleanly to the bucket.
        let holds = cache.holds(&seg_key, 0);
        let tail = cache.tail(&seg_key);
        let part = cache.part(&seg_key, 0);

        let memory2 = Memory::with_parts(PartMemory::new(0));
        let _held2 = memory2.keys().hold(writer.keys().clone());
        let fetcher2 = Fetcher::new(bucket, Budget::new(limits), memory2, Some(cache));
        let recovered =
            block_on(fetcher2.read(extent, &location, 0, data.len() as u64, Priority::Demand));
        assert!(
            !holds
                && matches!(tail, Ok(None))
                && matches!(part, Ok(None))
                && recovered.as_ref().is_ok_and(|got| got == &data),
            "expected offline single shard to miss and Fetcher to fall back to bucket; \
             observed holds={holds}, tail={tail:?}, part={part:?}, fetcher_read={recovered:?}"
        );
    }

    #[test]
    fn empty_parent_dirs_pruned_on_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), 4 * PART).unwrap();
        let first = Object::noise("cells/1/segments/0000000000001", PART, 1);
        let second = Object::noise("cells/1/segments/0000000000002", PART, 2);
        first.keep(&cache);
        second.keep(&cache);
        let parts_dir = cache.dir();
        let segments_dir = parts_dir.join("cells/1/segments");
        assert!(segments_dir.exists());

        // Forgetting one sibling leaves the shared parent directory intact.
        cache.forget(&first.key).unwrap();
        assert!(segments_dir.exists());

        // Forgetting the last sibling prunes empty parent directories up to (not including) `cladefs-parts`.
        cache.forget(&second.key).unwrap();
        assert!(!segments_dir.exists());
        assert!(!parts_dir.join("cells/1").exists());
        assert!(!parts_dir.join("cells").exists());
        assert!(parts_dir.exists());
        cache.check();
    }

    #[test]
    fn jbod_degraded_boot_recovery_serves_stale_superseded_object() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let wal = tempfile::tempdir().unwrap();
        let dirs = [dir1.path().to_path_buf(), dir2.path().to_path_buf()];
        let eio = io::Error::from_raw_os_error(libc::EIO);

        // 1. Populate shard 1 with an older object `old` at `OTHER`, then shut down cleanly.
        let old = Object::noise(OTHER, PART, 3);
        {
            let initial = Cache::open_all(&dirs, 8 * PART).unwrap();
            for _ in 0..OFFLINE_ERRORS {
                initial.shards[0].health.on_io_error(dirs[0].as_path(), &eio);
            }
            assert!(initial.shards[0].health.is_offline());
            old.keep(&initial);
            assert!(initial.shards[1].has_key(OTHER));
            assert!(!initial.shards[0].has_key(OTHER));
        }

        // 2. Reopen in degraded JBOD mode matching `Cache::open_all_on` when shard 1 fails with a
        // disk I/O error at startup: shard 0 is initialized/Online, shard 1 starts Offline and
        // uninitialized (`initialized == false`).
        let host = crate::host::Host::new();
        let shard0 = Shard::open_on(&host, &dirs[0], 4 * PART).unwrap();
        let shard1 = Shard::open_offline(host.disks.clone(), &dirs[1], 4 * PART);
        let cache = Cache {
            shards: vec![shard0, shard1],
            total_budget: 8 * PART,
            versions_rr: AtomicUsize::new(0),
            marker_locks: new_marker_locks(),
        };
        cache.drop_superseded_found().unwrap();
        assert!(cache.shards[0].is_initialized());
        assert!(!cache.shards[1].is_initialized());

        // 3. While shard 1 is offline/uninitialized, shard 0 adopts a newer object `new` at
        // `OTHER`: writes superseding marker on shard 0 and queues `OTHER` into shard 1's
        // `pending_forgets`.
        let new = Object::noise(OTHER, PART, 4);
        assert!(cache.adopt(OTHER, &new.write_to(wal.path())).unwrap());
        assert!(cache.shards[0].has_key(OTHER));
        assert!(cache.shards[1].pending(OTHER));

        // 4. Shard 0 subsequently transitions to Offline (disk failure / I/O errors), and then
        // shard 1 recovers via health probe + `on_shard_recovered`.
        for _ in 0..OFFLINE_ERRORS {
            cache.shards[0].health.on_io_error(dirs[0].as_path(), &eio);
        }
        assert!(cache.shards[0].health.is_offline());
        let initialized_now = cache.shards[1].probe().expect("shard 1 probe must succeed");
        assert!(initialized_now, "shard 1 should complete cold initialization");
        cache.on_shard_recovered(1, initialized_now);

        // 5. Expected: shard 1 must never index or serve the stale superseded `old` object (and
        // must drain `OTHER` from `pending_forgets`). Observed: `Shard::initialize` walks disk and
        // indexes `old` without applying `pending_forgets`, `drop_superseded_found` skips offline
        // shard 0, and `drain_superseded` skips `OTHER` because `kept.objects.contains_key(OTHER)`
        // is now true — silently serving stale `old` bytes forever!
        let served_tail = cache.tail(OTHER).unwrap();
        let served_part = cache.part(OTHER, 0).unwrap();
        assert!(
            served_tail.is_none()
                && served_part.is_none()
                && !cache.shards[1].has_key(OTHER)
                && !cache.shards[1].pending(OTHER),
            "recovered shard 1 served stale superseded data: has_key={}, pending={}, \
             tail_matches_old={}, part_matches_old={}",
            cache.shards[1].has_key(OTHER),
            cache.shards[1].pending(OTHER),
            served_tail.as_ref().is_some_and(|t| t.parts.frame == old.tail.parts.frame),
            served_part.as_deref() == Some(old.part(0)),
        );
    }

    /// Review 352 #2071 & #2073:
    /// - #2071: When shard B recovers from an offline boot while shard A (holding a superseding
    ///   marker for B's old copy) is still offline/uninitialized, B must invalidate its unverified
    ///   cold-walked entries instead of serving stale bytes.
    /// - #2073: When shard A subsequently recovers while all peers are online/reconciled, A's
    ///   superseding marker is settled after unlinking any stale peer copies so it does not linger
    ///   on disk.
    #[test]
    fn jbod_recovery_invalidates_unverified_cold_shard_and_settles_markers() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let dir_c = tempfile::tempdir().unwrap();
        let wal = tempfile::tempdir().unwrap();
        let dirs =
            [dir_a.path().to_path_buf(), dir_b.path().to_path_buf(), dir_c.path().to_path_buf()];
        let eio = io::Error::from_raw_os_error(libc::EIO);

        // 1. Populate shard B with old V1 while A and C are offline, then shut down.
        let old = Object::noise(OTHER, PART, 3);
        let new = Object::noise(OTHER, PART, 4);
        {
            let initial = Cache::open_all(&dirs, 12 * PART).unwrap();
            for idx in [0usize, 2usize] {
                for _ in 0..OFFLINE_ERRORS {
                    initial.shards[idx].health.on_io_error(dirs[idx].as_path(), &eio);
                }
            }
            old.keep(&initial);
            assert!(initial.shards[1].has_key(OTHER));
        }

        // 2. While B is offline, A adopts V2 (writing a durable superseding marker on A).
        {
            let host = crate::host::Host::new();
            let shard_a = Shard::open_on(&host, &dirs[0], 4 * PART).unwrap();
            let shard_b = Shard::open_offline(host.disks.clone(), &dirs[1], 4 * PART);
            let shard_c = Shard::open_offline(host.disks.clone(), &dirs[2], 4 * PART);
            let cache = Cache {
                shards: vec![shard_a, shard_b, shard_c],
                total_budget: 12 * PART,
                versions_rr: AtomicUsize::new(0),
                marker_locks: new_marker_locks(),
            };
            assert!(cache.adopt(OTHER, &new.write_to(wal.path())).unwrap());
            assert!(cache.shards[0].has_key(OTHER));
            assert!(!cache.shards[0].superseding().unwrap().is_empty());
        }

        // 3. Restart with only C online (A and B both start offline/uninitialized), then let B
        //    recover ahead of A (#2071). B must not serve stale V1 while A is unreadable.
        let host = crate::host::Host::new();
        let shard_a = Shard::open_offline(host.disks.clone(), &dirs[0], 4 * PART);
        let shard_b = Shard::open_offline(host.disks.clone(), &dirs[1], 4 * PART);
        let shard_c = Shard::open_on(&host, &dirs[2], 4 * PART).unwrap();
        let cache = Cache {
            shards: vec![shard_a, shard_b, shard_c],
            total_budget: 12 * PART,
            versions_rr: AtomicUsize::new(0),
            marker_locks: new_marker_locks(),
        };
        let init_b = cache.shards[1].probe().expect("shard B probe must succeed");
        assert!(init_b);
        cache.on_shard_recovered(1, init_b);
        assert!(
            cache.tail(OTHER).unwrap().is_none() && cache.part(OTHER, 0).unwrap().is_none(),
            "recovering shard B must not serve stale V1 while shard A's markers are offline"
        );

        // 4. Now let shard A recover while B and C are online (#2073): A's superseding marker must
        //    be settled once all shards are initialized and reconciled.
        let init_a = cache.shards[0].probe().expect("shard A probe must succeed");
        assert!(init_a);
        cache.on_shard_recovered(0, init_a);
        assert!(
            cache.shards[0].superseding().unwrap().is_empty(),
            "superseding marker on recovered shard A must be settled after full reconciliation"
        );
        assert_eq!(cache.part(OTHER, 0).unwrap().as_deref(), Some(new.part(0)));
    }

    /// Review 353 #2077: eviction rollback after `invalidate_all` must never resurrect an
    /// invalidated entry, and `Cache::set_limit` must defer eviction on an unreconciled shard.
    #[test]
    fn eviction_rollback_after_invalidation_does_not_resurrect_stale_object() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let dirs = [dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let cache = Cache::open_all(&dirs, 8 * PART).unwrap();
        let obj = Object::noise(OTHER, PART, 2);
        obj.keep(&cache);
        let holder = if cache.shards[0].has_key(OTHER) { 0 } else { 1 };
        assert!(cache.shards[holder].has_key(OTHER));

        // 1. An unreconciled shard ignores `set_limit` eviction until reconciliation completes.
        cache.shards[holder].reconciled.store(false, Ordering::Release);
        cache.set_limit(0).unwrap();
        assert!(
            cache.shards[holder].has_key(OTHER),
            "set_limit must not evict an unreconciled shard"
        );
        cache.shards[holder].reconciled.store(true, Ordering::Release);

        // 2. Simulate an in-flight eviction captured before `invalidate_all`, whose unlink then
        //    fails (`EISDIR` works even under root in sandboxes).
        let evicted = cache.shards[holder].kept.lock().unwrap().evict_object(OTHER).unwrap();
        cache.shards[holder].invalidate_all();
        let path = cache.shards[holder].files.path(OTHER);
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir(&path).unwrap();
        assert!(cache.shards[holder].evict(vec![evicted]).is_err());
        std::fs::remove_dir(&path).unwrap();

        assert!(
            !cache.shards[holder].has_key(OTHER),
            "eviction rollback after invalidation must not resurrect stale entry"
        );
        // Review 355 #2096: epoch-mismatch rollback must also queue durable retry.
        assert!(
            cache.shards[holder].pending(OTHER),
            "failed unlink after invalidation must stay queued in pending_forgets"
        );

        // 3. Review 354 #2083 & Review 355 #2089: per-key `drop_superseded` during an in-flight
        //    whole-object eviction must block failed-unlink rollback and keep `OTHER` queued as
        //    pending; a concurrent `drain_superseded` must NOT unlink or clear `removing` /
        //    `superseded` while the eviction still owns `OTHER`.
        let dir_c = tempfile::tempdir().unwrap();
        let dir_d = tempfile::tempdir().unwrap();
        let cache2 =
            Cache::open_all(&[dir_c.path().to_path_buf(), dir_d.path().to_path_buf()], 8 * PART)
                .unwrap();
        obj.keep(&cache2);
        let holder2 = if cache2.shards[0].has_key(OTHER) { 0 } else { 1 };
        let evicted2 = cache2.shards[holder2].kept.lock().unwrap().evict_object(OTHER).unwrap();
        assert!(
            cache2.shards[holder2].may_hold(OTHER),
            "in-flight eviction must report may_hold(OTHER) while key is removing"
        );
        assert!(
            !cache2.shards[holder2].drop_superseded(OTHER, false),
            "per-key drop_superseded during in-flight eviction must return false and queue pending"
        );
        assert!(cache2.shards[holder2].pending(OTHER));
        // #2089: drain while `evicting` still owns `OTHER` must defer without unlinking or
        // clearing `removing` / `superseded`.
        assert!(
            cache2.shards[holder2].drain_superseded().is_empty(),
            "drain_superseded must defer while eviction still owns key"
        );
        assert!(cache2.shards[holder2].kept.lock().unwrap().superseded.contains(OTHER));
        let path2 = cache2.shards[holder2].files.path(OTHER);
        assert!(path2.exists(), "drain must not unlink file while eviction still owns it");
        let _ = std::fs::remove_file(&path2);
        std::fs::create_dir(&path2).unwrap();
        assert!(cache2.shards[holder2].evict(vec![evicted2]).is_err());
        std::fs::remove_dir(&path2).unwrap();
        assert!(
            !cache2.shards[holder2].has_key(OTHER),
            "failed eviction rollback after per-key supersession must not resurrect stale object"
        );
        assert!(cache2.shards[holder2].pending(OTHER));
        // Now that eviction released ownership, `drain_superseded` completes durable cleanup.
        assert_eq!(cache2.shards[holder2].drain_superseded(), vec![OTHER.to_owned()]);
        assert!(!cache2.shards[holder2].kept.lock().unwrap().removing.contains(OTHER));

        // 4. Review 354 #2084, Review 355 #2091 & #2097, Review 356 #2102 & #2105:
        //    - #2102 & #2105 (Ordering A: limit-before-recovery): calling `set_limit(0)` while
        //      initialized & unreconciled reports the actual resident bytes retained now (matching
        //      `bytes()`), stores `governed = 0`, and `on_shard_recovered` enforces it before
        //      publishing the shard online.
        //    - #2084 & #2097 (Ordering B: limit-after-budget-pass): a `set_limit(0)` paused right
        //      AFTER recovery's `set_budget` pass observes `reconciled == true`, evicts the shard
        //      immediately, and returns 0.
        let dir_e = tempfile::tempdir().unwrap();
        let dir_f = tempfile::tempdir().unwrap();
        let cache3 =
            Cache::open_all(&[dir_e.path().to_path_buf(), dir_f.path().to_path_buf()], 8 * PART)
                .unwrap();
        obj.keep(&cache3);
        let holder3 = if cache3.shards[0].has_key(OTHER) { 0 } else { 1 };
        let resident3 = cache3.shards[holder3].bytes();
        assert!(resident3 > 0);
        cache3.shards[holder3].reconciled.store(false, Ordering::SeqCst);
        let reported_zero = cache3.set_limit(0).unwrap();
        assert_eq!(
            reported_zero, resident3,
            "#2102: deferred set_limit(0) must report actual resident bytes retained now"
        );
        assert!(cache3.shards[holder3].has_key(OTHER));
        cache3.on_shard_recovered(holder3, true);
        assert!(
            !cache3.shards[holder3].has_key(OTHER),
            "#2105: on_shard_recovered must enforce governed=0 stored before reconciliation"
        );

        let dir_g = tempfile::tempdir().unwrap();
        let dir_h = tempfile::tempdir().unwrap();
        let cache4 =
            Cache::open_all(&[dir_g.path().to_path_buf(), dir_h.path().to_path_buf()], 8 * PART)
                .unwrap();
        obj.keep(&cache4);
        let holder4 = if cache4.shards[0].has_key(OTHER) { 0 } else { 1 };
        let resident4 = cache4.shards[holder4].bytes();
        cache4.shards[holder4].reconciled.store(false, Ordering::SeqCst);
        assert_eq!(cache4.set_limit(u64::MAX).unwrap(), resident4);
        let mut limit_result = None;
        cache4.on_shard_recovered_with_hook(holder4, true, || {
            limit_result = Some(cache4.set_limit(0).unwrap());
        });
        assert_eq!(limit_result, Some(0));
        assert!(
            !cache4.shards[holder4].has_key(OTHER),
            "set_limit(0) after recovery budget pass must still evict before shard is published"
        );

        // 5. Review 356 #2099: deferred, direct, and failed unlinks through `drop_superseded`
        //    must NEVER claim `evicting`, so `drain_superseded` drains deferred/failed unlinks
        //    cleanly instead of requeuing forever.
        let dir_i = tempfile::tempdir().unwrap();
        let dir_j = tempfile::tempdir().unwrap();
        let cache5 =
            Cache::open_all(&[dir_i.path().to_path_buf(), dir_j.path().to_path_buf()], 8 * PART)
                .unwrap();
        obj.keep(&cache5);
        let holder5 = if cache5.shards[0].has_key(OTHER) { 0 } else { 1 };
        assert!(!cache5.shards[holder5].drop_superseded(OTHER, true));
        assert!(
            !cache5.shards[holder5].kept.lock().unwrap().evicting.contains(OTHER),
            "#2099: deferred drop_superseded must not leave key stuck in evicting"
        );
        assert_eq!(cache5.shards[holder5].drain_superseded(), vec![OTHER.to_owned()]);
        assert!(!cache5.shards[holder5].kept.lock().unwrap().removing.contains(OTHER));

        // Direct unlink via `drop_superseded(false)` also leaves `evicting` and `removing` clear.
        obj.keep(&cache5);
        let holder5b = if cache5.shards[0].has_key(OTHER) { 0 } else { 1 };
        assert!(cache5.shards[holder5b].drop_superseded(OTHER, false));
        assert!(!cache5.shards[holder5b].kept.lock().unwrap().evicting.contains(OTHER));
        assert!(!cache5.shards[holder5b].kept.lock().unwrap().removing.contains(OTHER));

        // 6. Review 357 #2111: direct unlink failure (`EISDIR`) inside `drop_superseded(false)`
        //    must keep `OTHER` pending and in `removing` (never `evicting`), and once repaired,
        //    `drain_superseded` clears `removing` and permits reuse.
        obj.keep(&cache5);
        let holder5c = if cache5.shards[0].has_key(OTHER) { 0 } else { 1 };
        let path5c = cache5.shards[holder5c].files.path(OTHER);
        std::fs::remove_file(&path5c).unwrap();
        std::fs::create_dir(&path5c).unwrap();
        assert!(
            !cache5.shards[holder5c].drop_superseded(OTHER, false),
            "#2111: failing remove_durably inside drop_superseded(false) must return false"
        );
        assert!(cache5.shards[holder5c].pending(OTHER));
        {
            let kept = cache5.shards[holder5c].kept.lock().unwrap();
            assert!(kept.removing.contains(OTHER));
            assert!(!kept.evicting.contains(OTHER));
        }
        std::fs::remove_dir(&path5c).unwrap();
        assert_eq!(cache5.shards[holder5c].drain_superseded(), vec![OTHER.to_owned()]);
        assert!(!cache5.shards[holder5c].pending(OTHER));
        assert!(!cache5.shards[holder5c].kept.lock().unwrap().removing.contains(OTHER));
        // Clear any degraded health from the injected EISDIR before verifying reuse.
        while !cache5.shards[holder5c].health.is_online() {
            cache5.shards[holder5c].health.on_io_success();
        }
        obj.keep(&cache5);
        assert!(
            cache5.part(OTHER, 0).unwrap().is_some(),
            "#2111: key must be reusable after direct-unlink retry drains"
        );

        // 7. Review 357 #2112: `set_limit_on` with a zero limit on an initialized unreconciled
        //    shard must report `Some(actual resident bytes)` and defer eviction until recovery
        //    applies `governed = 0`.
        let dir_k = tempfile::tempdir().unwrap();
        let dir_l = tempfile::tempdir().unwrap();
        let cache6 =
            Cache::open_all(&[dir_k.path().to_path_buf(), dir_l.path().to_path_buf()], 8 * PART)
                .unwrap();
        obj.keep(&cache6);
        let holder6 = if cache6.shards[0].has_key(OTHER) { 0 } else { 1 };
        let resident6 = cache6.shards[holder6].bytes();
        let disk6 = cache6.shards[holder6].files.disk();
        assert!(resident6 > 0);
        cache6.shards[holder6].reconciled.store(false, Ordering::SeqCst);
        let per_disk = cache6.set_limit_on(&disk6, 0, u64::MAX).unwrap();
        assert_eq!(
            per_disk,
            Some(resident6),
            "#2112: set_limit_on(0) before reconciliation must report actual resident bytes"
        );
        assert!(cache6.shards[holder6].has_key(OTHER));
        cache6.on_shard_recovered(holder6, true);
        assert!(
            !cache6.shards[holder6].has_key(OTHER),
            "#2112: on_shard_recovered must enforce governed=0 stored via set_limit_on"
        );
        assert_eq!(cache6.shards[holder6].bytes(), 0);
    }

    /// Review 353 #2078 & #2080, Review 354 #2082 & #2085, Review 355 #2090 & #2097:
    /// - #2078: `settle_superseding` must not clear markers while a peer's drain is in flight.
    /// - #2082: `settle_superseding` and `adopt` serialize on `marker_lock(key)` across the full
    ///   mark/drop/unmark lifecycle so settlement cannot unlink a fresh adoption's marker.
    /// - #2090: A newer adoption clears obsolete peer markers so recovery skips stale listings.
    /// - #2080, #2085 & #2097: `settle_shard_markers` clears `needs_marker_settle` BEFORE listing
    ///   `superseding/`, preserving concurrent failed-unmark retry requests for keys absent from
    ///   the listing, and `probe_unhealthy()` retries once online.
    #[test]
    fn marker_settlement_respects_in_flight_drain_adoption_and_retries_failed_scan() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let wal = tempfile::tempdir().unwrap();
        let dirs = [dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let cache = Arc::new(Cache::open_all(&dirs, 8 * PART).unwrap());
        cache.shards[0].mark_superseding(OTHER).unwrap();

        // #2078a: in-flight drain on shard 1 blocks marker settlement on shard 0.
        cache.shards[1].pending_forgets.lock().unwrap().in_flight.insert(OTHER.to_owned(), 1);
        cache.settle_superseding(OTHER);
        assert_eq!(cache.shards[0].superseding().unwrap(), vec![OTHER.to_owned()]);
        cache.shards[1].pending_forgets.lock().unwrap().in_flight.remove(OTHER);

        // #2082: holding `marker_lock(OTHER)` (as `Cache::adopt` does) prevents a concurrent
        // `settle_superseding(OTHER)` from unlinking the marker until the lock is released.
        {
            let guard = cache.marker_lock(OTHER).lock().unwrap();
            let cache2 = Arc::clone(&cache);
            let settler = std::thread::spawn(move || cache2.settle_superseding(OTHER));
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(
                cache.shards[0].superseding().unwrap(),
                vec![OTHER.to_owned()],
                "settlement must wait on marker_lock while adoption is in progress"
            );
            // Queue a pending forget before releasing the lock, as `adopt` does on peer holders.
            cache.shards[1].queue_pending_forget(OTHER);
            drop(guard);
            settler.join().unwrap();
            assert_eq!(
                cache.shards[0].superseding().unwrap(),
                vec![OTHER.to_owned()],
                "settlement unblocked after adopt queued pending_forget must keep marker"
            );
            cache.shards[1].pending_forgets.lock().unwrap().queued.remove(OTHER);
        }

        // #2090: adopting `OTHER` onto the winning shard clears an online peer's obsolete marker
        // even when a third shard is unreconciled, so `has_superseding_marker` is false on the
        // peer and recovery skips any stale listing.
        {
            let host = crate::host::Host::new();
            let s_fresh_a = tempfile::tempdir().unwrap();
            let s_fresh_b = tempfile::tempdir().unwrap();
            let s_fresh_c = tempfile::tempdir().unwrap();
            let sa = Shard::open_on(&host, s_fresh_a.path(), 4 * PART).unwrap();
            let sb = Shard::open_on(&host, s_fresh_b.path(), 4 * PART).unwrap();
            let sc = Shard::open_offline(host.disks.clone(), s_fresh_c.path(), 4 * PART);
            let jbod = Cache {
                shards: vec![sa, sb, sc],
                total_budget: 12 * PART,
                versions_rr: AtomicUsize::new(0),
                marker_locks: new_marker_locks(),
            };
            let v1 = Object::noise(OTHER, PART, 2);
            let v2 = Object::noise(OTHER, PART, 3);
            assert!(jbod.adopt(OTHER, &v1.write_to(wal.path())).unwrap());
            let winner = if jbod.shards[0].has_key(OTHER) { 0 } else { 1 };
            let peer = 1 - winner;
            // Plant an obsolete marker on `peer` and re-adopt `v2` on `winner`: `peer`'s obsolete
            // marker must be removed while `winner` keeps its copy and durable marker.
            jbod.shards[peer].mark_superseding(OTHER).unwrap();
            assert!(jbod.adopt(OTHER, &v2.write_to(wal.path())).unwrap());
            assert!(
                !jbod.shards[peer].has_superseding_marker(OTHER).unwrap(),
                "newer adoption on winner must clear obsolete marker on online peer"
            );
            assert!(jbod.shards[winner].has_key(OTHER));

            // Review 356 #2100: when offline shard `sc` recovers carrying an obsolete pre-boot
            // marker for `OTHER` while `sc` itself is pending deletion (from `winner`'s newer
            // adoption), recovery must clear `sc`'s obsolete marker and preserve `winner`'s copy.
            std::fs::create_dir_all(&jbod.shards[2].superseding).unwrap();
            jbod.shards[2].mark_superseding(OTHER).unwrap();
            let init_c = jbod.shards[2].probe().expect("shard C probe must succeed");
            assert!(init_c);
            jbod.on_shard_recovered(2, init_c);
            assert!(
                jbod.shards[winner].has_key(OTHER),
                "#2100: recovering shard C's obsolete marker must not drop winner's newer adoption"
            );
            assert!(!jbod.shards[2].has_superseding_marker(OTHER).unwrap());
        }

        // #2085 & #2097: simulate a failed `unmark_superseding` for a different key arriving
        // right AFTER `superseding()` lists the directory; `needs_marker_settle` must stay `true`
        // rather than being erased by the earlier scan.
        cache.shards[0].needs_marker_settle.store(true, Ordering::SeqCst);
        let extra_key = "concurrent-marker-key";
        let extra_marker = cache.shards[0].superseding.join(marker_name(extra_key));
        cache.settle_shard_markers_with_hook(0, || {
            // Plant a non-empty directory at `extra_marker` so `unmark_superseding` fails and
            // sets `needs_marker_settle = true` after `superseding()` already listed keys.
            std::fs::create_dir(&extra_marker).unwrap();
            cache.shards[0].unmark_superseding(extra_key);
        });
        std::fs::remove_dir(&extra_marker).unwrap();
        assert!(
            cache.shards[0].needs_marker_settle.load(Ordering::Acquire),
            "settle_shard_markers must not erase a newer retry request set after directory listing"
        );

        // #2080: warm recovery with a failing `superseding()` scan leaves `needs_marker_settle`
        // set so a later governor `probe_unhealthy()` pass clears the marker once healthy.
        cache.shards[0].mark_superseding(OTHER).unwrap();
        let sup_dir = cache.shards[0].superseding.clone();
        let sup_backup = dir_a.path().join("superseding-backup");
        std::fs::rename(&sup_dir, &sup_backup).unwrap();
        // Calling `on_shard_recovered(0, false)` fails `read_dir(sup_dir)` with ENOENT.
        cache.on_shard_recovered(0, false);
        assert!(cache.shards[0].needs_marker_settle.load(Ordering::Acquire));

        // Restore `superseding/` and ensure shard 0 is `Online` with empty `pending_forgets`.
        std::fs::rename(&sup_backup, &sup_dir).unwrap();
        while !cache.shards[0].health.is_online() {
            cache.shards[0].health.on_io_success();
        }
        assert!(cache.shards[0].pending_forgets.lock().unwrap().is_empty());

        cache.probe_unhealthy();
        assert!(
            cache.shards[0].superseding().unwrap().is_empty(),
            "governor pass must retry failed warm-recovery marker scan once online"
        );
        assert!(!cache.shards[0].needs_marker_settle.load(Ordering::Acquire));

        // Review 357 #2106 & Review 358 #2117: competing unresolved superseding markers on two
        // shards across restart must drop BOTH copies and miss on lookup in EITHER shard scan
        // order (both when both hold copies and when one marked peer holds no copy).
        for a_first in [true, false] {
            let d_a = tempfile::tempdir().unwrap();
            let d_b = tempfile::tempdir().unwrap();
            let v1 = Object::noise(OTHER, PART, 11);
            let v2 = Object::noise(OTHER, PART, 22);
            {
                let host = crate::host::Host::new();
                let sa = Shard::open_on(&host, d_a.path(), 4 * PART).unwrap();
                let sb = Shard::open_on(&host, d_b.path(), 4 * PART).unwrap();
                assert!(sa.adopt(OTHER, &v1.write_to(wal.path())).unwrap());
                sa.mark_superseding(OTHER).unwrap();
                assert!(sb.adopt(OTHER, &v2.write_to(wal.path())).unwrap());
                sb.mark_superseding(OTHER).unwrap();
            }
            let order = if a_first {
                [d_a.path().to_path_buf(), d_b.path().to_path_buf()]
            } else {
                [d_b.path().to_path_buf(), d_a.path().to_path_buf()]
            };
            let reopened = Cache::open_all(&order, 8 * PART).unwrap();
            assert!(
                !reopened.shards[0].has_key(OTHER) && !reopened.shards[1].has_key(OTHER),
                "#2106/#2117 (a_first={a_first}): competing markers must drop both shards' copies"
            );
            assert!(
                reopened.part(OTHER, 0).unwrap().is_none(),
                "#2106/#2117 (a_first={a_first}): lookup must miss after competing markers drop both copies"
            );
        }
        // Evicted-copy variant of #2106/#2117 in both scan orders: A holds v1+marker, B evicted
        // v2 leaving only its marker.
        for a_first in [true, false] {
            let d_a = tempfile::tempdir().unwrap();
            let d_b = tempfile::tempdir().unwrap();
            let v1 = Object::noise(OTHER, PART, 33);
            {
                let host = crate::host::Host::new();
                let sa = Shard::open_on(&host, d_a.path(), 4 * PART).unwrap();
                let sb = Shard::open_on(&host, d_b.path(), 4 * PART).unwrap();
                assert!(sa.adopt(OTHER, &v1.write_to(wal.path())).unwrap());
                sa.mark_superseding(OTHER).unwrap();
                sb.mark_superseding(OTHER).unwrap();
            }
            let order = if a_first {
                [d_a.path().to_path_buf(), d_b.path().to_path_buf()]
            } else {
                [d_b.path().to_path_buf(), d_a.path().to_path_buf()]
            };
            let reopened = Cache::open_all(&order, 8 * PART).unwrap();
            assert!(
                !reopened.shards[0].has_key(OTHER) && !reopened.shards[1].has_key(OTHER),
                "#2106/#2117 (copy-less, a_first={a_first}): competing marker on copy-less peer must drop A's v1"
            );
            assert!(
                reopened.part(OTHER, 0).unwrap().is_none(),
                "#2106/#2117 (copy-less, a_first={a_first}): lookup must miss"
            );
        }

        // Review 357 #2107: a local eviction/forget unlink failure on B (`Shard::evict` queuing
        // into `pending_forgets`) must NEVER erase B's authoritative superseding marker against
        // offline shard A's stale v1 when a third shard C recovers.
        {
            let d_a = tempfile::tempdir().unwrap();
            let d_b = tempfile::tempdir().unwrap();
            let d_c = tempfile::tempdir().unwrap();
            let v1 = Object::noise(OTHER, PART, 41);
            let v2 = Object::noise(OTHER, PART, 42);
            // Seed A with v1 before booting with A offline.
            {
                let host = crate::host::Host::new();
                let sa = Shard::open_on(&host, d_a.path(), 4 * PART).unwrap();
                assert!(sa.adopt(OTHER, &v1.write_to(wal.path())).unwrap());
            }
            {
                let host = crate::host::Host::new();
                let sa = Shard::open_offline(host.disks.clone(), d_a.path(), 4 * PART);
                let sb = Shard::open_on(&host, d_b.path(), 4 * PART).unwrap();
                let sc = Shard::open_offline(host.disks.clone(), d_c.path(), 4 * PART);
                let jbod = Cache {
                    shards: vec![sa, sb, sc],
                    total_budget: 12 * PART,
                    versions_rr: AtomicUsize::new(0),
                    marker_locks: new_marker_locks(),
                };
                // B adopts v2 while A (holding v1) and C are offline.
                assert!(jbod.adopt(OTHER, &v2.write_to(wal.path())).unwrap());
                assert!(jbod.shards[1].has_superseding_marker(OTHER).unwrap());
                assert!(jbod.shards[0].is_superseded_by_peer(OTHER));
                assert!(!jbod.shards[1].is_superseded_by_peer(OTHER));

                // Inject a local CRC-forget unlink failure (`EISDIR`) on B.
                let b_file = jbod.shards[1].files.path(OTHER);
                std::fs::remove_file(&b_file).unwrap();
                std::fs::create_dir(&b_file).unwrap();
                assert!(jbod.shards[1].forget(OTHER).is_err());
                assert!(jbod.shards[1].pending(OTHER));
                assert!(!jbod.shards[1].is_superseded_by_peer(OTHER));
                // Keep B healthy enough to be scanned during C's recovery.
                while !jbod.shards[1].health.is_online() {
                    jbod.shards[1].health.on_io_success();
                }

                // Recover shard C: must NOT erase B's authoritative marker!
                let init_c = jbod.shards[2].probe().expect("shard C probe must succeed");
                assert!(init_c);
                jbod.on_shard_recovered(2, init_c);
                assert!(
                    jbod.shards[1].has_superseding_marker(OTHER).unwrap(),
                    "#2107: local forget failure on B must not erase B's authoritative marker"
                );

                // Repair B's filesystem and drain B's local forget; marker must STILL stay
                // because A has not drained yet.
                std::fs::remove_dir(&b_file).unwrap();
                jbod.drain(1);
                assert!(
                    jbod.shards[1].has_superseding_marker(OTHER).unwrap(),
                    "#2107: B's marker must survive local drain while A is still offline"
                );
            }
            // Restart with A available before A drained: B's surviving marker drops A's v1.
            let reopened = Cache::open_all(
                &[d_a.path().to_path_buf(), d_b.path().to_path_buf(), d_c.path().to_path_buf()],
                12 * PART,
            )
            .unwrap();
            assert!(
                reopened.part(OTHER, 0).unwrap().is_none(),
                "#2107: restart must drop A's stale v1 using B's surviving marker"
            );
        }

        // Review 357 #2113: a metadata error (`ENOTDIR`) during `has_superseding_marker` after
        // marker enumeration must return `Err`, preserve the peer's copy, and allow recovery to
        // finish cleanly once the fault clears.
        {
            let d_a = tempfile::tempdir().unwrap();
            let d_b = tempfile::tempdir().unwrap();
            let v1 = Object::noise(OTHER, PART, 51);
            let c =
                Cache::open_all(&[d_a.path().to_path_buf(), d_b.path().to_path_buf()], 8 * PART)
                    .unwrap();
            assert!(c.shards[1].adopt(OTHER, &v1.write_to(wal.path())).unwrap());
            c.shards[0].mark_superseding(OTHER).unwrap();
            let sup0 = c.shards[0].superseding.clone();
            let sup0_bak = d_a.path().join("sup0-backup");
            let err = c.drop_superseded_found_including_with_hook(None, |at| {
                if at == 0 {
                    std::fs::rename(&sup0, &sup0_bak).unwrap();
                    std::fs::write(&sup0, b"not-a-dir").unwrap();
                }
            });
            assert!(
                err.is_err(),
                "#2113: metadata error on has_superseding_marker must be returned"
            );
            assert!(
                c.shards[1].has_key(OTHER),
                "#2113: peer copy must be preserved when marker verification errors"
            );
            std::fs::remove_file(&sup0).unwrap();
            std::fs::rename(&sup0_bak, &sup0).unwrap();
            c.drop_superseded_found_including(None)
                .expect("#2113: recovery must succeed once marker fault clears");
            assert!(!c.shards[1].has_key(OTHER));
            assert!(!c.shards[0].has_superseding_marker(OTHER).unwrap());
        }
    }

    /// Board 15553: ordinary eviction must sync the parent directory before clearing `removing`
    /// (`may_hold`); if `sync_parent` fails, `may_hold` stays true so a peer adoption writes a
    /// durable superseding marker and a power-loss resurrection of the evicted v1 copy is dropped
    /// on reopen.
    #[test]
    fn ordinary_eviction_syncs_parent_before_peer_adopt_can_skip_marker() {
        let wal = tempfile::tempdir().unwrap();
        let d_a = tempfile::tempdir().unwrap();
        let v1 = Object::noise(OTHER, PART, 61);
        let v2 = Object::noise(OTHER, PART, 62);
        let filler = Object::noise("versions/filler", PART, 63);
        let v1_bytes = v1.part(0).to_vec();
        let v2_bytes = v2.part(0).to_vec();
        // Exact budget for one object so adopting `filler` must evict `OTHER` whole (tail + part).
        let shard_budget = v1.len();

        // 1. Normal ordinary eviction calls `sync_parent` before clearing `removing`.
        {
            let host = crate::host::Host::new();
            let sa = Shard::open_on(&host, d_a.path(), shard_budget).unwrap();
            assert!(sa.adopt(OTHER, &v1.write_to(wal.path())).unwrap());
            let before = sa.files.sync_parent_calls.load(Ordering::Relaxed);
            // Adopting `filler` forces ordinary eviction of `OTHER`.
            assert!(sa.adopt("versions/filler", &filler.write_to(wal.path())).unwrap());
            let after = sa.files.sync_parent_calls.load(Ordering::Relaxed);
            assert!(
                after > before,
                "ordinary eviction must sync parent directory before clearing removing"
            );
            assert!(!sa.may_hold(OTHER), "durable ordinary eviction clears may_hold");
        }

        // 2. When `sync_parent` fails during ordinary eviction on shard A, `may_hold(OTHER)`
        //    must remain true so peer shard B writes a durable superseding marker on `adopt(v2)`
        //    and a simulated power-loss resurrection of v1 on shard A is dropped on reopen.
        let d_0 = tempfile::tempdir().unwrap();
        let d_1 = tempfile::tempdir().unwrap();
        let (evict_idx, resurrected, v1_disk_bytes) = {
            let host = crate::host::Host::new();
            let s0 = Shard::open_on(&host, d_0.path(), 4 * shard_budget).unwrap();
            let s1 = Shard::open_on(&host, d_1.path(), 4 * shard_budget).unwrap();
            let score0 = weighted_score(s0.disk_id(), s0.weight(), OTHER);
            let score1 = weighted_score(s1.disk_id(), s1.weight(), OTHER);
            let (adopt_idx, evict_idx) = if score0 >= score1 { (0, 1) } else { (1, 0) };
            let jbod = Cache {
                shards: vec![s0, s1],
                total_budget: 8 * shard_budget,
                versions_rr: AtomicUsize::new(0),
                marker_locks: new_marker_locks(),
            };
            jbod.shards[evict_idx].budget.store(shard_budget, Ordering::Relaxed);
            assert!(jbod.shards[evict_idx].adopt(OTHER, &v1.write_to(wal.path())).unwrap());
            let v1_path = jbod.shards[evict_idx].files.path(OTHER);
            let saved = std::fs::read(&v1_path).unwrap();

            // Inject parent-dir sync failure on `evict_idx` and trigger ordinary eviction of `OTHER`.
            jbod.shards[evict_idx].files.fail_sync_parent.store(true, Ordering::Relaxed);
            let err = jbod.shards[evict_idx]
                .adopt("versions/filler", &filler.write_to(wal.path()))
                .expect_err("ordinary eviction with failed sync_parent must return Err");
            assert_eq!(err.raw_os_error(), Some(libc::EIO));
            assert!(
                jbod.shards[evict_idx].may_hold(OTHER),
                "board 15553: failed parent sync during ordinary eviction must keep may_hold true"
            );
            assert!(jbod.shards[evict_idx].pending(OTHER));

            // Peer `adopt_idx` adopts v2 while `evict_idx`'s sync still fails so `adopt_idx` must
            // write a durable superseding marker.
            assert!(jbod.adopt(OTHER, &v2.write_to(wal.path())).unwrap());
            assert!(
                jbod.shards[adopt_idx].has_superseding_marker(OTHER).unwrap(),
                "board 15553: peer adopt must write durable superseding marker while peer unlink is unsynced"
            );
            (evict_idx, v1_path, saved)
        };

        // Simulate power loss on `evict_idx`: the unsynced unlink of v1 is lost so v1 reappears on
        // disk at its exact original cache path. Reopening the JBOD cache must drop stale v1 using
        // the peer's marker and serve v2.
        std::fs::create_dir_all(resurrected.parent().unwrap()).unwrap();
        std::fs::write(&resurrected, &v1_disk_bytes).unwrap();
        let reopened = Cache::open_all(
            &[d_0.path().to_path_buf(), d_1.path().to_path_buf()],
            8 * shard_budget,
        )
        .unwrap();
        let got =
            reopened.part(OTHER, 0).unwrap().expect("v2 must remain cached on adopting shard");
        assert_eq!(got.as_slice(), v2_bytes.as_slice(), "reopen must serve v2, not stale v1");
        assert_ne!(got.as_slice(), v1_bytes.as_slice());
        assert!(
            !reopened.shards[evict_idx].has_key(OTHER),
            "stale v1 on evicted shard must be dropped on reopen"
        );
        // Review 394 #2396: reopening walks and fsyncs every directory on the shard so any
        // unsynced unlink before a daemon restart becomes durable before peers omit the key.
        assert!(
            reopened.shards[evict_idx].files.walk_sync_calls.load(Ordering::Relaxed) >= 1,
            "review 394 #2396: Shard::open_on must sync walked directories"
        );

        // 3. Review 394 #2397: if a parent directory is pruned and recreated between `unlink` and
        //    `sync_removed_parent`, pinning the original parent fd before unlink ensures the old
        //    inode AND its surviving ancestors up to `files.dir` are synced.
        {
            let d_race = tempfile::tempdir().unwrap();
            let host = crate::host::Host::new();
            let shard = Shard::open_on(&host, d_race.path(), 4 * shard_budget).unwrap();
            assert!(shard.adopt(OTHER, &v1.write_to(wal.path())).unwrap());
            let obj_path = shard.files.path(OTHER);
            let parent_dir = obj_path.parent().unwrap().to_path_buf();
            let pinned = shard.files.open_parent_for_remove(OTHER).unwrap();
            assert!(pinned.is_some());
            shard.files.remove_file(OTHER).unwrap();
            // Simulate another thread pruning the now-empty parent dir and recreating a new dir
            // inode at the same path before `sync_removed_parent` runs.
            std::fs::remove_dir(&parent_dir).unwrap();
            std::fs::create_dir(&parent_dir).unwrap();
            shard
                .files
                .sync_removed_parent(OTHER, pinned)
                .expect("review 394 #2397: pinned parent fd + ancestor sync must succeed");
        }
    }

    /// Board 5530: `set_limit(0)` / `set_budget(0)` must evict all idle entries even when a part
    /// or tail fill is in flight (best-effort eviction), empty the cache once the fill settles,
    /// while a fill that cannot fit (`make_room` with `len > 0`) still leaves unrelated cached
    /// entries untouched.
    #[test]
    fn set_limit_evicts_idle_entries_while_part_or_tail_fill_is_in_flight() {
        let wal = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let host = crate::host::Host::new();
        let obj_a = Object::noise("cells/1/a", 2 * PART, 71);
        let obj_b = Object::noise("cells/1/b", PART, 72);
        let obj_c = Object::noise("cells/1/c", PART, 73);
        let shard = Shard::open_on(&host, dir.path(), 16 * PART).unwrap();

        // Populate A (with part 0 + tail), B, and C.
        assert!(shard.adopt("cells/1/a", &obj_a.write_to(wal.path())).unwrap());
        assert!(shard.adopt("cells/1/b", &obj_b.write_to(wal.path())).unwrap());
        assert!(shard.adopt("cells/1/c", &obj_c.write_to(wal.path())).unwrap());
        let a_tail_len = {
            let kept = shard.kept.lock().unwrap();
            kept.objects["cells/1/a"].len(TAIL)
        };

        // 1. Simulate a paused in-flight part fill for part 1 of A (charging PART and marking
        //    part 1 Busy::Writing while B and C are idle).
        {
            let mut kept = shard.kept.lock().unwrap();
            // Evict part 1 first so only part 0 + tail are kept, then mark part 1 writing.
            let _ = kept.evict("cells/1/a", 1);
            let a = kept.objects.get_mut("cells/1/a").unwrap();
            a.busy.insert(1, Busy::Writing);
            kept.take(PART);
        }
        // `set_limit(0)` must evict B, C, and A's idle part 0, leaving only A's busy part charge
        // and A's pinned tail.
        let left = shard.set_limit(0).unwrap();
        assert_eq!(
            left,
            PART + a_tail_len,
            "set_limit(0) must evict all idle entries even while a part fill is in flight"
        );
        assert!(!shard.has_key("cells/1/b"));
        assert!(!shard.has_key("cells/1/c"));
        assert!(shard.has_key("cells/1/a"));

        // 2. Once the paused part fill settles, the next `set_limit(0)` pass empties the cache.
        {
            let mut kept = shard.kept.lock().unwrap();
            let real_len = {
                let a = kept.objects.get_mut("cells/1/a").unwrap();
                a.busy.remove(&1);
                a.len(1)
            };
            kept.give(PART);
            kept.take(real_len);
            kept.keep("cells/1/a", 1);
        }
        assert_eq!(
            shard.set_limit(0).unwrap(),
            0,
            "after the fill settles, set_limit(0) must empty the cache"
        );

        // 3. Paused tail fill (unregistered bytes charged while tail is being written): `set_limit`
        //    still evicts all unrelated idle objects.
        shard.set_limit(16 * PART).unwrap();
        assert!(shard.adopt("cells/1/b", &obj_b.write_to(wal.path())).unwrap());
        assert!(shard.adopt("cells/1/c", &obj_c.write_to(wal.path())).unwrap());
        shard.kept.lock().unwrap().take(PART);
        assert_eq!(
            shard.set_limit(0).unwrap(),
            PART,
            "set_limit(0) must evict all idle objects while a tail fill is in flight"
        );
        assert!(!shard.has_key("cells/1/b"));
        assert!(!shard.has_key("cells/1/c"));
        shard.kept.lock().unwrap().give(PART);

        // 4. A fill that cannot fit (`make_room` with `len > budget`) still leaves unrelated
        //    cached entries in place (TASK-443.8).
        shard.set_limit(2 * PART).unwrap();
        assert!(shard.adopt("cells/1/b", &obj_b.write_to(wal.path())).unwrap());
        let (fits, evicted) = shard.kept.lock().unwrap().make_room(2 * PART, 3 * PART);
        assert!(!fits);
        assert!(evicted.is_empty());
        assert!(shard.has_key("cells/1/b"), "impossible fill must not evict unrelated entries");
    }

    /// Board 16703: concurrent `keep_part` writes on adjacent non-4 KiB-aligned parts sharing
    /// `DIRECT_BLOCK` boundaries (and the final part sharing the last 4 KiB block with `TAIL`)
    /// alongside concurrent `tail()` / `part_meta()` reads must never return `EINVAL`, clobber
    /// adjacent parts' boundary bytes, or leave the cached file over-length.
    #[cfg(not(madsim))]
    #[test]
    fn concurrent_adjacent_unaligned_keep_part_and_tail_reads() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 32 * PART).unwrap());

        // Build a 4-part compressible object whose stored parts and total size are not multiples
        // of DIRECT_BLOCK (4096), so adjacent parts share 4 KiB blocks and the last part shares
        // the final 4 KiB block with the tail.
        let make_obj = |extra_len: usize| {
            let mut payload = Vec::with_capacity((3 * PART) as usize + extra_len);
            for part in 0..4u64 {
                let chunk_len = if part < 3 { PART as usize } else { extra_len };
                for i in 0..chunk_len {
                    // Moderately compressible pattern so Zstd produces non-4096-aligned stored sizes.
                    let b = if i % 19 == 0 {
                        ((part.wrapping_mul(31) + (i as u64).wrapping_mul(17)) & 0xff) as u8
                    } else {
                        ((part + 1) * 3 + (i % 7) as u64) as u8
                    };
                    payload.push(b);
                }
            }
            Object::new("cells/1/unaligned-race", &payload)
        };
        let obj = Arc::new(
            (100_000..150_000)
                .step_by(1031)
                .map(make_obj)
                .find(|candidate| {
                    let size = candidate.tail.parts.frame.size();
                    let last_end = candidate.stored(candidate.parts() - 1).range().end;
                    size % crate::direct::DIRECT_BLOCK != 0
                        && last_end % crate::direct::DIRECT_BLOCK != 0
                        && last_end / crate::direct::DIRECT_BLOCK
                            == size / crate::direct::DIRECT_BLOCK
                })
                .expect("must find payload whose last part and tail share the final 4 KiB block"),
        );
        let frame_size = obj.tail.parts.frame.size();
        assert!(obj.parts() >= 4, "expected >= 4 parts, got {}", obj.parts());
        assert!(
            (0..obj.parts() - 1)
                .any(|p| obj.stored(p).range().end % crate::direct::DIRECT_BLOCK != 0),
            "test requires adjacent parts sharing a 4 KiB block"
        );

        for round in 0..16u32 {
            let key = format!("cells/1/unaligned-race-{round}");
            let round_tail = object::Tail::of(&key, obj.tail.bytes.clone()).unwrap();
            cache.keep_tail(&key, &round_tail).unwrap();

            let barrier = Arc::new(std::sync::Barrier::new(obj.parts() as usize + 2));
            let mut handles = Vec::new();
            for part in 0..obj.parts() {
                let cache = Arc::clone(&cache);
                let obj = Arc::clone(&obj);
                let key = key.clone();
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    cache.keep_part(&key, part, obj.part(part)).unwrap();
                }));
            }
            for _ in 0..2 {
                let cache = Arc::clone(&cache);
                let key = key.clone();
                let barrier = Arc::clone(&barrier);
                let want_frame = round_tail.parts.frame;
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..64 {
                        let got = cache.tail(&key).unwrap().expect("tail must stay readable");
                        assert_eq!(got.parts.frame, want_frame);
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }

            // Every part must pass CRC (none clobbered by concurrent RMW on a shared 4 KiB block)
            // and the file length must remain exact (never stuck at align_up(frame_size, 4096)).
            for part in 0..obj.parts() {
                let got = cache.part(&key, part).unwrap().unwrap_or_else(|| {
                    panic!(
                        "round {round} part {part} missing or CRC-corrupted after concurrent fill"
                    )
                });
                assert_eq!(got, obj.part(part));
            }
            let on_disk_len = host_fs::metadata(cache.path(&key)).unwrap().len();
            assert_eq!(on_disk_len, frame_size, "round {round} cached file size drifted");
        }
    }

    /// Board 16703 (deterministic RMW serialization proof): pause the first `keep_part` write
    /// inside `direct::write_at` right after `merge_from` and before `write_all_at`, then launch
    /// a second `keep_part` on an adjacent part sharing the same 4 KiB block. Without
    /// `Files::io_locks`, both writers enter `direct::write_at` concurrently and clobber each
    /// other's boundary bytes in the shared 4 KiB block (causing a CRC mismatch on readback).
    #[cfg(not(madsim))]
    #[test]
    fn adjacent_unaligned_keep_part_writes_serialize_on_shared_block() {
        use std::sync::Condvar;

        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 32 * PART).unwrap());
        let mut payload = Vec::with_capacity((2 * PART) as usize);
        for part in 0..2u64 {
            for i in 0..PART as usize {
                let b = if i % 19 == 0 {
                    ((part.wrapping_mul(31) + (i as u64).wrapping_mul(17)) & 0xff) as u8
                } else {
                    ((part + 1) * 3 + (i % 7) as u64) as u8
                };
                payload.push(b);
            }
        }
        let obj = Arc::new(Object::new("cells/1/rmw-serialize", &payload));
        assert_ne!(
            obj.stored(0).range().end % crate::direct::DIRECT_BLOCK,
            0,
            "part 0 and part 1 must share a 4 KiB block"
        );
        obj.keep_tail(&cache);

        let scenario = fail::FailScenario::setup();
        let state = Arc::new((Mutex::new((0usize, 0usize, false)), Condvar::new()));
        let state_cb = Arc::clone(&state);
        fail::cfg_callback("direct::write_at::after_merge", move || {
            let (lock, cv) = &*state_cb;
            let mut st = lock.lock().unwrap();
            st.0 += 1; // active writers inside direct::write_at
            st.1 = st.1.max(st.0); // max concurrent writers observed
            cv.notify_all();
            if !st.2 {
                // First writer pauses briefly so a concurrent writer would enter here if unlocked.
                let (mut st2, _) = cv
                    .wait_timeout_while(st, Duration::from_millis(80), |s| !s.2 && s.0 < 2)
                    .unwrap();
                st2.0 -= 1;
                st2.2 = true;
                cv.notify_all();
                return;
            }
            st.0 -= 1;
            cv.notify_all();
        })
        .unwrap();

        let c0 = Arc::clone(&cache);
        let o0 = Arc::clone(&obj);
        let t0 = std::thread::spawn(move || o0.keep_part(&c0, 0));

        // Wait until part 0 is paused inside `direct::write_at::after_merge`.
        {
            let (lock, cv) = &*state;
            let st = lock.lock().unwrap();
            drop(cv.wait_while(st, |s| s.1 == 0).unwrap());
        }

        // Launch part 1 while part 0 is paused between merge_from and write_all_at.
        let c1 = Arc::clone(&cache);
        let o1 = Arc::clone(&obj);
        let t1 = std::thread::spawn(move || o1.keep_part(&c1, 1));

        t0.join().unwrap();
        t1.join().unwrap();
        fail::remove("direct::write_at::after_merge");
        scenario.teardown();

        let max_concurrent = state.0.lock().unwrap().1;
        assert_eq!(
            max_concurrent, 1,
            "concurrent Files::write on the same key must serialize via Files::io_locks"
        );
        assert_eq!(obj.read(&cache, 0).as_deref(), Some(obj.part(0)));
        assert_eq!(obj.read(&cache, 1).as_deref(), Some(obj.part(1)));
        assert_eq!(
            host_fs::metadata(cache.path(&obj.key)).unwrap().len(),
            obj.tail.parts.frame.size()
        );
    }
}
