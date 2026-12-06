// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the cell's page cache (TASK-433): what holds the bytes its data files are written with
//! until they are on the host's disk, and for as long after as memory allows, in memory of the
//! process's own, which the extent daemon governs with the rest (`cladefs::cladefsd::memory`). Its
//! files bypass the host's page cache (`O_DIRECT`), so that no byte a cell holds is held twice,
//! in two memories each budgeted as if the other weren't there. It does what the host's did for
//! them, as Linux's does (mm/filemap.c, mm/page-writeback.c, fs/fs-writeback.c):
//!
//! - **A write lands in memory and returns** ([`Cached::write_at`]): its pages are dirty, and
//!   the disk takes them later, coalesced. Reads see them at once ([`Cached::read_at`]); a read of
//!   what the cache holds not goes to the file, and leaves nothing cached: what is read again, the
//!   readers' own caches hold (the extent cache), so that nothing is held twice here either.
//! - **Write-back** goes in the file's order, contiguous dirty pages one write of up to [`CHUNK`],
//!   from memory aligned to blocks, as iomap's ioends coalesce. One write-back of a file at a time
//!   (`I_SYNC`): a sync, the flusher and a writer writing back take turns, each waiting for the
//!   last to end, which carries what it covers ([`Shared::writeback`]). A page written while its
//!   write-back is in flight is dirty again, and written again after: writers never wait on
//!   write-back (no stable pages). The flusher ([`PageCache`]'s thread) writes back first what a
//!   writer asked it to begin ([`Cached::write_behind`], as `sync_file_range`'s
//!   `SYNC_FILE_RANGE_WRITE` begins it), then what has been dirty longer than [`Options::expire`],
//!   and the oldest first while more than [`Options::background`] is dirty. A cache with no flusher
//!   ([`PageCache::without_flusher`]), as a directory whose I/O is all its callers' has
//!   ([`crate::Dir::concurrent`]), has the writer that takes it past [`Options::background`] write
//!   back itself, as Linux's writers did before per-device flushers: what it writes, and when, is
//!   then a function of the writes alone.
//! - **Writers are throttled**, not refused, past [`Options::hard`] dirty: they wait for
//!   write-back, as `balance_dirty_pages` has them. cladefs: a file whose write-back is failing,
//!   as a full or broken disk fails it, holds its dirty pages, which no wait writes back: they
//!   are left out of what other files' writers wait on ([`PageCache::throttle_for`]), and the writers
//!   held at the bound of it, or of any file of its disk, get its failure, never another disk's
//!   (board 8553): so that what is stuck grows past the bound by a bound's worth a disk at most.
//! - **A sync** ([`Cached::sync`]) writes back what was dirty as it began, waits for every write of
//!   the file in flight, the flusher's too, then syncs the file: what it covers is a snapshot, so
//!   that a writer going on never keeps it from ending (`PAGECACHE_TAG_TOWRITE`). cladefs: a
//!   write-back that failed leaves its pages dirty, which the sync after it writes back again: the
//!   sync fails only if that does (TASK-539.12). Linux's reports it once, errseq's, as it drops the
//!   pages it failed to write; before TASK-539.12 this did too ([`Pages::failed`]), which failed a
//!   cell's flush, and the cell, for a moment of a full disk long gone.
//! - **Eviction** takes clean pages alone, of the files used least recently first
//!   ([`PageCache::evict_to`]), never writing any: what is dirty is the flusher's to write.
//! - **Files are ordered by their keys as they were once** ([`PageCache::files_by`]): when they
//!   were used, when they were dirtied, which other threads change as the cache goes through them,
//!   so that no comparison sees another's file changed since (TASK-493).
//! - **The flusher's work is the process's** ([`FLUSHER`]): every cell's files wait on it, so a
//!   panic on it, which no cell's halt contains, aborts the extent daemon as one holding a lock
//!   shared beyond one cell does ([`crate::shared`], TASK-149.24). Elsewhere, as in tests, its
//!   death is said ([`PageCache::flusher_died`]), and a writer it would have let go panics rather
//!   than wait for good.
//! - **A file removed** keeps its pages while it is open, as an unlinked inode does, and drops
//!   them with its last opening, the dirty ones unwritten (`truncate_inode_pages` at the last
//!   `iput`): a segment's raw file, framed and gone, never reaches the disk but what its syncs
//!   and the flusher took.
//!
//! Every directory a cell opens holds its data files in one ([`crate::CachedDir`]): the host's
//! ([`crate::HostDir`]) in the process's ([`shared`]), and one in memory ([`crate::MemDir`]) in a
//! small one of its own with no flusher, so that the cell's tests, its crash rounds and its
//! Shuttle schedules among them, run through it as the cell does on a host.

use crate::dir::File;
use crate::frames::{Frame, Frames};
#[cfg(not(madsim))]
use crate::shared::Holding;
use crate::sync::{Condvar, Mutex};
#[cfg(feature = "shuttle")]
use shuttle::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
#[cfg(not(feature = "shuttle"))]
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// The cache's page: what it holds, writes back and evicts. A cell's data files are written in
/// whole sectors of this size (TASK-411.8), so a write fills its pages whole but at a file's end.
pub const PAGE: u64 = 4096;

/// The most a write-back writes at once: contiguous dirty pages, one write.
pub const CHUNK: u64 = 1 << 20;

/// Spare slab cap for a page cache sized to `most` bytes: up to 32 slabs (64 MiB, enough to hold
/// a closed 32+ MiB segment across reuse without mmap/munmap page-fault churn) while keeping
/// tight-memory caches bounded (board 15436).
fn spare_slab_cap(most: u64) -> usize {
    let quarter = (most / 4) / crate::frames::SLAB as u64;
    quarter.clamp(crate::frames::SPARE_SLABS as u64, 32) as usize
}

/// What a [`PageCache`]'s flusher holds for its life, as a lock shared beyond one cell
/// ([`Holding::work`]): what the extent daemon's log names as it aborts for a panic on it.
pub const FLUSHER: &str = "page cache flusher";

/// When a [`PageCache`] writes back, and when it holds writers back.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Dirty bytes past which the flusher writes back, the oldest files' first, writers going on.
    pub background: u64,
    /// Dirty bytes past which a writer waits for write-back before it dirties more.
    pub hard: u64,
    /// How long a page stays dirty before the flusher writes it back, however few are dirty.
    pub expire: Duration,
    /// The most bytes the cache holds, clean ones evicted past it, unless a governor holds it to
    /// less ([`PageCache::evict_to`]).
    pub most: u64,
}

/// Bounds that hold the cache to what a process holds whatever its bucket's backlog (TASK-317):
/// the backlog is on the disk, what the cache holds a bounded window of it, the latest. What a
/// process with no governor goes by, and the least a governed one does ([`PageCache::size_to`]).
impl Default for Options {
    fn default() -> Self {
        Self {
            background: 32 << 20,
            hard: 128 << 20,
            expire: Duration::from_secs(1),
            most: 256 << 20,
        }
    }
}

/// What a [`PageCache`] holds, by state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Bytes of every page held.
    pub held: u64,
    /// Bytes of pages dirty: written, not yet on the disk.
    pub dirty: u64,
    /// Bytes of pages being written back.
    pub writing: u64,
    /// The most bytes held at once so far.
    pub peak: u64,
    /// The most bytes dirty at once so far.
    pub peak_dirty: u64,
    /// cladefs: the writers held back so far, past [`Options::hard`] dirty, waiting for write-back
    /// ([`PageCache::throttle_for`]): flush stalls (board 8565).
    pub stalls: u64,
    /// cladefs: how long those writers were held, their nanoseconds together.
    pub stalled_ns: u64,
    /// cladefs: bytes dirty of files whose write-back is failing, which no wait writes back
    /// (board 8553).
    pub stuck: u64,
}

/// Key identifying a per-disk flusher in [`PageCache`]: physical filesystems share one stable
/// flusher by `st_dev` (so recreating a [`HostDisk`] for the same mount never spawns extra
/// threads), while virtual/in-memory disks get their own flusher that exits once the disk drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum DiskKey {
    Default,
    Device(u64),
    Virtual(usize),
}

impl DiskKey {
    fn of(disk: Option<&Arc<bucket_cell::host_disk::HostDisk>>) -> Self {
        match disk {
            None => Self::Default,
            Some(d) => match d.dev() {
                Some(dev) => Self::Device(dev),
                None => Self::Virtual(Arc::as_ptr(d) as usize),
            },
        }
    }
}

/// Per-`HostDisk` flusher wakeup state, write-behind queue, and per-disk dirty/stuck page counts,
/// so each physical JBOD disk flushes and throttles independently without one slow or stalled disk
/// blocking write-back or exhausting the dirty-page budget for healthy disks (board 11939).
#[derive(Default)]
struct DiskFlusher {
    /// The ranges of files on this disk writers asked to be written back, waiting for none of it,
    /// in the order asked: this disk's flusher writes these back first ([`Cached::write_behind`]).
    begun: Mutex<VecDeque<(Weak<dyn Paged>, Range<u64>)>>,
    /// Wakes this disk's flusher.
    flush: Condvar,
    flushing: Mutex<bool>,
    /// Bytes currently dirty on this disk.
    dirty: AtomicU64,
    /// Of `dirty`, bytes held by files whose write-back is failing.
    stuck: AtomicU64,
    /// Live [`Shared`] files currently bound to this disk; `0 -> 1` and `1 -> 0` transitions
    /// maintain [`PageCache::active_disks`] so only disks with open files share the dirty budget.
    open_files: AtomicU64,
    /// Writers currently waiting in [`PageCache::throttle_for`] on this disk.
    #[cfg(test)]
    waiters: AtomicU64,
    /// Weak handle to the [`HostDisk`] for this flusher (used both to reap virtual flushers once
    /// dropped and to read any explicit per-disk `dirty_budget` override).
    disk: Option<Weak<bucket_cell::host_disk::HostDisk>>,
}

impl DiskFlusher {
    fn wake(&self) {
        *self.flushing.lock().unwrap() = true;
        self.flush.notify_one();
    }
}

/// A process's page cache: its files' pages, accounted together, written back by one flusher
/// thread per [`HostDisk`] (or by its writers if it has none), evicted together. One for the
/// process ([`shared`]), which the extent daemon governs.
pub struct PageCache {
    /// What it was made with: its expiry, and the least of its bounds ([`PageCache::size_to`]).
    options: Options,
    /// Its bounds as they are: [`Options::background`], [`Options::hard`] and [`Options::most`],
    /// raised from `options`' by a governor as memory allows ([`PageCache::size_to`]).
    background: AtomicU64,
    hard: AtomicU64,
    most: AtomicU64,
    /// Whether flusher threads write back for it; if not, its writers do.
    flusher: bool,
    /// Whether any of its flushers died, a panic unwinding it: nothing writes back for its disk
    /// since.
    flusher_died: AtomicBool,
    held: AtomicU64,
    peak: AtomicU64,
    dirty: AtomicU64,
    peak_dirty: AtomicU64,
    writing: AtomicU64,
    /// cladefs: [`Usage::stalls`] and [`Usage::stalled_ns`].
    stalls: AtomicU64,
    stalled_ns: AtomicU64,
    /// Each write's number, in order: what a sync covers, the writes before it.
    writes: AtomicU64,
    /// Each use's number, which says which files were used least recently.
    uses: AtomicU64,
    /// Monotonic per-cache file ID so `dirty_files` iterates and breaks ties deterministically
    /// without depending on heap pointer addresses or `HashMap` `RandomState` (board 14753).
    next_file_id: AtomicU64,
    /// Monotonic counter assigned when a file first becomes dirty (right alongside `Instant::now()`)
    /// so `dirty_files_by_age` orders files deterministically without inverting stalled writers
    /// (board 14753, review 449 #2870).
    dirty_order: AtomicU64,
    /// Its files, those gone pruned as they are walked, or as it doubles past what it held when
    /// last pruned ([`PageCache::track`]), as no flush pass walks it any more (review 162).
    files: Mutex<Vec<Weak<dyn Paged>>>,
    /// cladefs: how many files it held when last pruned.
    files_pruned: AtomicU64,
    /// cladefs: the files with dirty pages, keyed by monotonic file ID: what flush passes and
    /// writers' write-backs walk, rather than every file, so that what they cost is of what is
    /// dirty, not of every file open (board 13912: 4,096 idle cells' files cost the flushers 50
    /// ms a second of sorting), while iterating deterministically under Shuttle (board 14753).
    /// A file enters as its first page dirties and leaves once clean, both under its pages' lock,
    /// which is taken before this one.
    dirty_files: Mutex<BTreeMap<u64, Weak<dyn Paged>>>,
    /// Per-disk flushers, keyed by [`DiskKey`].
    flushers: Mutex<HashMap<DiskKey, Arc<DiskFlusher>>>,
    /// Number of disks (including [`DiskKey::Default`]) with at least one open file, used lock-free
    /// to divide `background` and `hard` into per-disk dirty budgets (board 11939).
    active_disks: AtomicU64,
    /// Wakes writers held back.
    drained: Condvar,
    /// What writers held back wait on `drained` with.
    holding: Mutex<()>,
    /// The bytes dirty of files whose write-back is failing ([`Pages::failing`]): what no wait
    /// of a writer's writes back until their disk takes them again (board 8553).
    stuck: AtomicU64,
    /// The disks with files whose write-back is failing, by their address: how many, and the
    /// last failure, which every writer of the disk held at the bound fails with. Taken after a
    /// file's pages' lock.
    failing_disks: Mutex<HashMap<usize, (usize, io::Error)>>,
    /// cladefs: what its pages are held in: frames of slabs of its own, those of pages gone
    /// holding the next (TASK-433.9).
    frames: Arc<Frames>,
}

/// The process's default host's page cache outside `madsim` ([`crate::Host::pages`]).
#[cfg(not(madsim))]
pub fn shared() -> &'static Arc<PageCache> {
    crate::Host::process().pages()
}

impl PageCache {
    /// A cache going by `options`, its default flusher started; additional per-[`HostDisk`]
    /// flusher threads are spawned lazily as files on distinct disks are opened. Not under
    /// Shuttle, whose schedules start no thread of their own: [`PageCache::without_flusher`].
    pub fn new(options: Options) -> Arc<Self> {
        #[cfg(not(madsim))]
        {
            let cache = Self::made(options, true);
            cache.ensure_flusher(DiskKey::Default, None, false);
            cache
        }
        // cladefs: under madsim, which runs one thread, no flusher to wait for: writers past the
        // background write back themselves, as without one; and a task, on the simulation's clock,
        // writes back what expires, a pass at a time (`flush_pass`, doc-24).
        #[cfg(madsim)]
        {
            let cache = Self::made(options, false);
            let ticking = Arc::downgrade(&cache);
            let interval = options.expire / 4;
            drop(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    let Some(cache) = ticking.upgrade() else { return };
                    host_fs::may_block(|| cache.flush_pass(Instant::now()));
                }
            }));
            cache
        }
    }

    /// A cache going by `options` with no flusher: the writer that takes it past
    /// [`Options::background`] dirty writes back, on its own thread, until it is under, and
    /// nothing expires.
    pub fn without_flusher(options: Options) -> Arc<Self> {
        Self::made(options, false)
    }

    fn made(options: Options, flusher: bool) -> Arc<Self> {
        let frames = Frames::new();
        frames.set_spare_cap(spare_slab_cap(options.most));
        Arc::new(Self {
            options,
            background: AtomicU64::new(options.background),
            hard: AtomicU64::new(options.hard),
            most: AtomicU64::new(options.most),
            flusher,
            flusher_died: AtomicBool::new(false),
            held: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            dirty: AtomicU64::new(0),
            peak_dirty: AtomicU64::new(0),
            writing: AtomicU64::new(0),
            stalls: AtomicU64::new(0),
            stalled_ns: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            uses: AtomicU64::new(0),
            next_file_id: AtomicU64::new(1),
            dirty_order: AtomicU64::new(0),
            files: Mutex::default(),
            files_pruned: AtomicU64::new(0),
            dirty_files: Mutex::default(),
            flushers: Mutex::default(),
            active_disks: AtomicU64::new(0),
            drained: Condvar::new(),
            holding: Mutex::new(()),
            stuck: AtomicU64::new(0),
            failing_disks: Mutex::default(),
            frames,
        })
    }

    /// Ensures a [`DiskFlusher`] exists for `disk_key` (spawning its flusher thread outside
    /// `madsim` when `self.flusher` is true) and returns it. When `bind_file` is true, increments
    /// `open_files` under the `flushers` lock and updates [`PageCache::active_disks`] on `0 -> 1`.
    fn ensure_flusher(
        self: &Arc<Self>,
        disk_key: DiskKey,
        disk: Option<&Arc<bucket_cell::host_disk::HostDisk>>,
        bind_file: bool,
    ) -> Arc<DiskFlusher> {
        let mut flushers = self.flushers.lock().unwrap();
        if let Some(existing) = flushers.get(&disk_key) {
            #[cfg(not(madsim))]
            let stale_virtual = matches!(disk_key, DiskKey::Virtual(_))
                && existing.disk.as_ref().is_some_and(|w| w.strong_count() == 0);
            #[cfg(madsim)]
            let stale_virtual = false;
            if !stale_virtual {
                let flusher = existing.clone();
                if bind_file && flusher.open_files.fetch_add(1, Ordering::AcqRel) == 0 {
                    self.active_disks.fetch_add(1, Ordering::AcqRel);
                }
                return flusher;
            }
            existing.wake();
        }
        let flusher = Arc::new(DiskFlusher {
            open_files: AtomicU64::new(u64::from(bind_file)),
            disk: disk.map(Arc::downgrade),
            ..DiskFlusher::default()
        });
        flushers.insert(disk_key, flusher.clone());
        if bind_file {
            self.active_disks.fetch_add(1, Ordering::AcqRel);
        }
        drop(flushers);
        #[cfg(not(madsim))]
        if self.flusher {
            let weak = Arc::downgrade(self);
            let name = match disk_key {
                DiskKey::Default => "store flusher".to_owned(),
                DiskKey::Device(dev) => format!("store flusher dev-{dev:x}"),
                DiskKey::Virtual(ptr) => format!("store flusher v-{ptr:x}"),
            };
            let thread_flusher = flusher.clone();
            std::thread::Builder::new()
                .name(name)
                .spawn(move || flush_disk_while(weak, disk_key, thread_flusher))
                .expect("starting the page cache's flusher");
        }
        flusher
    }

    /// What it holds.
    pub fn usage(&self) -> Usage {
        Usage {
            held: self.held.load(Ordering::Relaxed),
            dirty: self.dirty.load(Ordering::Relaxed),
            writing: self.writing.load(Ordering::Relaxed),
            peak: self.peak.load(Ordering::Relaxed),
            peak_dirty: self.peak_dirty.load(Ordering::Relaxed),
            stalls: self.stalls.load(Ordering::Relaxed),
            stalled_ns: self.stalled_ns.load(Ordering::Relaxed),
            stuck: self.stuck.load(Ordering::Relaxed),
        }
    }

    /// Whether its flusher died, a panic unwinding it, as one can only where a panic on it does not
    /// abort the process ([`FLUSHER`]): nothing writes back what its writers leave dirty since.
    pub fn flusher_died(&self) -> bool {
        self.flusher_died.load(Ordering::Relaxed)
    }

    /// What it goes by now: its bounds as a governor sized them, if one did.
    pub fn options(&self) -> Options {
        Options {
            background: self.background(),
            hard: self.hard(),
            most: self.most(),
            expire: self.options.expire,
        }
    }

    /// cladefs: sizes the cache to `room`, the bytes the process's governor leaves it, as Linux
    /// sizes its page cache to the memory free (TASK-433.8): clean page retention stays bounded by
    /// `room` even below `Options::default().most` (board 6001), while dirty thresholds
    /// (`background` and `hard`) keep their floors so write-back and throttling continue to work.
    pub fn size_to(&self, room: u64) {
        let floors = self.options;
        self.background.store((room / 10).max(floors.background), Ordering::Relaxed);
        self.hard.store((room / 5).max(floors.hard), Ordering::Relaxed);
        self.most.store(room, Ordering::Relaxed);
        self.frames.set_spare_cap(spare_slab_cap(room));
        self.drained();
    }

    fn background(&self) -> u64 {
        self.background.load(Ordering::Relaxed)
    }

    fn hard(&self) -> u64 {
        self.hard.load(Ordering::Relaxed)
    }

    /// Per-disk background flush threshold: honors an explicit per-disk `dirty_budget` on
    /// `flusher`'s [`HostDisk`] (half the dirty hard budget) or divides [`PageCache::background`]
    /// across active disks (board 11939).
    fn disk_background_for(&self, flusher: &DiskFlusher) -> u64 {
        if let Some(budget) =
            flusher.disk.as_ref().and_then(Weak::upgrade).and_then(|d| d.dirty_budget())
        {
            return (budget / 2).max(1);
        }
        self.disk_background()
    }

    /// Per-disk dirty hard ceiling: honors an explicit per-disk `dirty_budget` on `flusher`'s
    /// [`HostDisk`] or divides [`PageCache::hard`] across active disks (board 11939).
    fn disk_hard_for(&self, flusher: &DiskFlusher) -> u64 {
        if let Some(budget) =
            flusher.disk.as_ref().and_then(Weak::upgrade).and_then(|d| d.dirty_budget())
        {
            return budget;
        }
        self.disk_hard()
    }

    /// Per-disk background flush threshold: divides [`PageCache::background`] across active disks
    /// (board 11939).
    fn disk_background(&self) -> u64 {
        let disks = self.active_disks.load(Ordering::Acquire).max(1);
        self.background() / disks
    }

    /// Per-disk dirty hard ceiling: divides [`PageCache::hard`] across active disks so one slow or
    /// stalled disk cannot exhaust the dirty-page budget for writers on healthy disks (board 11939).
    fn disk_hard(&self) -> u64 {
        let disks = self.active_disks.load(Ordering::Acquire).max(1);
        self.hard() / disks
    }

    fn most(&self) -> u64 {
        self.most.load(Ordering::Relaxed)
    }

    /// The bytes it holds: what the extent daemon's governor counts as the process's.
    pub fn bytes(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    /// Evicts clean pages, of the files used least recently first, until it holds `target` bytes
    /// or nothing clean is left; and wakes the flusher if what it holds is still more, so that
    /// what is dirty becomes clean, and evictable. Returns the bytes it holds then.
    pub fn evict_to(&self, target: u64) -> u64 {
        let bytes = self.bytes();
        if bytes <= target {
            return bytes;
        }
        // Only scan open files when clean pages exist to evict; under low `most` (< `background`)
        // with only dirty pages resident, avoid scanning and waking the flusher on every write.
        if bytes > self.dirty.load(Ordering::Relaxed) {
            for file in self.files_by(|file| file.used()) {
                if self.bytes() <= target {
                    break;
                }
                file.evict_clean();
            }
        }
        if self.bytes() > target && self.dirty.load(Ordering::Relaxed) > self.background() {
            self.wake();
        }
        self.bytes()
    }

    /// Writes back every dirty page of every file, waiting for every write-back in flight: what
    /// a reader of the files behind the cells' backs needs first, as a test damaging one. A file
    /// failing leaves the others written; the first failure is returned, and each file's next sync
    /// writes it back again.
    pub fn write_back_all(&self) -> io::Result<()> {
        let mut failed = Ok(());
        for file in self.files().iter().filter_map(Weak::upgrade) {
            if let Err(err) = file.write_back_all() {
                failed = failed.and(Err(err));
            }
        }
        self.dirty_files.lock().unwrap().retain(|_, file| file.strong_count() > 0);
        failed
    }

    /// The files it holds pages of, those gone dropped: held weakly, so that a pass through them
    /// keeps open only the one it is at, each upgraded as the pass reaches it. One blocked on a
    /// file's write-back, as a stalled disk's flusher is, keeps no other file open: a file closed
    /// meanwhile, on any disk, goes with its last opening, its pages and its disk's share of the
    /// budget with it (board 13570).
    fn files(&self) -> Vec<Weak<dyn Paged>> {
        let mut files = self.files.lock().unwrap();
        files.retain(|file| file.strong_count() > 0);
        self.files_pruned.store(files.len() as u64, Ordering::Relaxed);
        files.clone()
    }

    /// The files it holds pages of ([`PageCache::files`]), ordered by `key`, each file's taken
    /// once, before any is compared: keys other threads change as it goes, its files' uses and
    /// writes, ordered as each comparison finds them, are no order, which a sort panics on
    /// (TASK-493). Each is upgraded as the caller reaches it, those gone by then passed over.
    fn files_by<K: Ord>(
        &self,
        key: impl Fn(&dyn Paged) -> K,
    ) -> impl Iterator<Item = Arc<dyn Paged>> {
        let mut keyed: Vec<(K, Weak<dyn Paged>)> = (self.files().into_iter())
            .filter_map(|file| Some((key(&*file.upgrade()?), file)))
            .collect();
        keyed.sort_by(|(one, _), (other, _)| one.cmp(other));
        keyed.into_iter().filter_map(|(_, file)| file.upgrade())
    }

    /// cladefs: the files with dirty pages, the longest dirty first, each file's age taken once
    /// (TASK-493); those found clean, or gone, leave its dirty set ([`PageCache::dirty_files`]).
    /// Held weakly, each upgraded as the caller reaches it, as [`PageCache::files`] are: a pass
    /// blocked on one file's write-back keeps no other open (board 13570).
    fn dirty_files_by_age(&self) -> impl Iterator<Item = Arc<dyn Paged>> {
        let listed: Vec<(u64, Weak<dyn Paged>)> = (self.dirty_files.lock().unwrap().iter())
            .map(|(&id, file)| (id, file.clone()))
            .collect();
        let mut dirty = Vec::with_capacity(listed.len());
        for (id, listed) in listed {
            let unlist = || {
                let mut files = self.dirty_files.lock().unwrap();
                if files.get(&id).is_some_and(|file| Weak::ptr_eq(file, &listed)) {
                    files.remove(&id);
                }
            };
            let Some(file) = listed.upgrade() else {
                unlist();
                continue;
            };
            if let Some(key) = file.dirtied_or_unlist(&unlist) {
                dirty.push((key, id, listed));
            }
        }
        dirty.sort_by_key(|(key, id, _)| (*key, *id));
        dirty.into_iter().filter_map(|(_, _, file)| file.upgrade())
    }

    /// Tracks `file`, one more of its files: dead `Weak` entries are pruned before the backing
    /// `Vec` would reallocate (or once twice as many accumulate since last prune) so closed files
    /// neither pin `Shared` allocations nor force sporadic 4 KiB `Vec` doublings (board 7078).
    /// If pruning leaves the `Vec` at least 75% full, reserve headroom once so steady-state
    /// transient opens near capacity keep O(1) amortized insertion instead of rescanning on every
    /// open (review 498 #3125).
    fn track(&self, file: Weak<dyn Paged>) {
        let mut files = self.files.lock().unwrap();
        let cap = files.capacity();
        if (cap > 0 && files.len() == cap)
            || files.len() as u64 >= 2 * self.files_pruned.load(Ordering::Relaxed) + 64
        {
            files.retain(|file| file.strong_count() > 0);
            self.files_pruned.store(files.len() as u64, Ordering::Relaxed);
            if cap > 0 && files.len() >= cap - cap / 4 {
                files.reserve(cap);
            }
        }
        files.push(file);
    }

    /// cladefs: lists `file` under `id` as one with dirty pages ([`PageCache::dirty_files`]):
    /// called as its first page dirties, holding its pages' lock.
    fn list_dirty(&self, id: u64, file: Weak<dyn Paged>) {
        self.dirty_files.lock().unwrap().insert(id, file);
    }

    fn next_file_id(&self) -> u64 {
        self.next_file_id.fetch_add(1, Ordering::Relaxed)
    }

    /// A use's number.
    fn used(&self) -> u64 {
        self.uses.fetch_add(1, Ordering::Relaxed)
    }

    /// Wakes all per-disk flushers, if it has any.
    fn wake(&self) {
        if !self.flusher {
            return;
        }
        let flushers: Vec<Arc<DiskFlusher>> =
            self.flushers.lock().unwrap().values().cloned().collect();
        for flusher in flushers {
            flusher.wake();
        }
    }

    /// Writes back, on the caller's thread, the files dirty the longest, a few chunks of each in
    /// turn, until no more than `dirty` bytes are dirty: a file whose write-back fails, which its
    /// next sync reports, is passed over, as the flusher passes it over (board 8553).
    fn write_back_to(&self, dirty: u64) {
        for file in self.dirty_files_by_age() {
            if self.dirty.load(Ordering::Relaxed) <= dirty {
                return;
            }
            if file.dirtied().is_none() {
                continue;
            }
            if let Err(err) = file.write_back(16 * CHUNK) {
                log::warn!("extent store: writing back a file's pages: {err}");
            }
        }
    }

    /// Holds a writer about to dirty pages back while more than its disk's share of
    /// [`Options::hard`] is dirty (or global [`Options::hard`] when called without a disk flusher),
    /// until write-back brings it under, its flusher woken. With no flusher, its writers keep it
    /// under [`Options::background`] as they go ([`PageCache::dirtied_on`]). Its flusher dead, it
    /// panics, as none would let it go.
    ///
    /// cladefs: what files whose write-back is failing hold dirty ([`PageCache::stuck`]) no wait
    /// writes back: a writer waits for the rest alone, and one of a failing file, or of a disk
    /// with one, which `failing` gives the failure of, held at the bound, fails with it. Per-disk
    /// dirty budgets (board 11939) further isolate a slow or blocked disk whose write-back has not
    /// yet returned an error so writers on healthy disks continue unthrottled.
    fn throttle_for(
        &self,
        flusher: Option<&DiskFlusher>,
        failing: impl Fn() -> Option<io::Error>,
    ) -> io::Result<()> {
        let current = || match flusher {
            Some(f) => (
                f.dirty.load(Ordering::Relaxed),
                f.stuck.load(Ordering::Relaxed),
                self.disk_hard_for(f),
            ),
            None => (
                self.dirty.load(Ordering::Relaxed),
                self.stuck.load(Ordering::Relaxed),
                self.hard(),
            ),
        };
        if !self.flusher {
            return Ok(());
        }
        let (dirty, _, limit) = current();
        if dirty <= limit {
            return Ok(());
        }
        // cladefs: when it began to wait, if it waited: a stall, counted with its time as it ends
        // (board 8565).
        let mut waited = None;
        let held = loop {
            assert!(
                !self.flusher_died(),
                "the page cache's flusher died: nothing writes back for a writer held at its bound"
            );
            // Not under `holding`: a file's pages' lock goes before it.
            if let Some(error) = failing() {
                break Err(error);
            }
            let holding = self.holding.lock().unwrap();
            let (dirty, stuck, limit) = current();
            let unstuck = dirty.saturating_sub(stuck);
            if dirty <= limit || unstuck <= limit {
                break Ok(());
            }
            match flusher {
                Some(f) => f.wake(),
                None => self.wake(),
            }
            waited.get_or_insert_with(std::time::Instant::now);
            #[cfg(test)]
            if let Some(f) = flusher {
                f.waiters.fetch_add(1, Ordering::Release);
            }
            // Woken as pages go clean, or go, and after each of the flusher's passes, whose
            // failures change what is stuck.
            let waited_guard = self.drained.wait(holding);
            #[cfg(test)]
            if let Some(f) = flusher {
                f.waiters.fetch_sub(1, Ordering::Release);
            }
            drop(waited_guard.unwrap());
        };
        if let Some(began) = waited {
            self.stalls.fetch_add(1, Ordering::Relaxed);
            self.stalled_ns.fetch_add(began.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
        held
    }

    #[cfg(test)]
    fn throttle(&self, failing: impl Fn() -> Option<io::Error>) -> io::Result<()> {
        self.throttle_for(None, failing)
    }

    /// Waits until `disks` disks have files open ([`PageCache::active_disks`]), as the drops of
    /// files say it ([`PageCache::drained`]): a file's last opening dropped, a flusher's pass at
    /// it may drop it a moment later, on the flusher's thread. Panics past a few seconds.
    #[cfg(test)]
    fn await_active_disks(&self, disks: u64) {
        let holding = self.holding.lock().unwrap();
        let (holding, waited) = (self.drained)
            .wait_timeout_while(holding, Duration::from_secs(5), |_| {
                self.active_disks.load(Ordering::Acquire) != disks
            })
            .unwrap();
        drop(holding);
        assert!(
            !waited.timed_out(),
            "active disks {}, awaiting {disks}",
            self.active_disks.load(Ordering::Acquire)
        );
    }

    /// Pages became clean, or went: writers held back may go on.
    fn drained(&self) {
        let _holding = self.holding.lock().unwrap();
        self.drained.notify_all();
    }

    /// Pages were dirtied on `flusher`: wakes `flusher` once its disk exceeds its background
    /// threshold (or writes back inline when there is no flusher), and evicts clean pages past
    /// [`Options::most`].
    fn dirtied_on(&self, flusher: Option<&DiskFlusher>) {
        if let Some(flusher) = flusher {
            if flusher.dirty.load(Ordering::Relaxed) > self.disk_background_for(flusher) {
                flusher.wake();
            }
        } else if self.dirty.load(Ordering::Relaxed) > self.background() {
            self.write_back_to(self.background());
        }
        if self.bytes() > self.most() {
            self.evict_to(self.most());
        }
    }
}

impl Drop for PageCache {
    fn drop(&mut self) {
        let flushers = self.flushers.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        for flusher in flushers.values() {
            flusher.wake();
        }
    }
}

impl DiskFlusher {
    /// Pops the next queued write-behind range, bounded to at most `CHUNK` (1 MiB) of aligned
    /// pages. Oversized entries are split in place so `writeback()` lock holds stay bounded, and
    /// contiguous small entries for the same file are coalesced up to one `CHUNK` write so a
    /// failed write cannot discard unattempted subsequent chunks (board 15436, reviews 299, 302).
    fn pop_begun(&self) -> Option<(Weak<dyn Paged>, Range<u64>)> {
        const MAX_PAGES: u64 = CHUNK / PAGE;
        let mut begun = self.begun.lock().unwrap();
        let (file, mut range) = begun.pop_front()?;
        let start_page = range.start / PAGE;
        let end_page = range.end.div_ceil(PAGE);
        if end_page.saturating_sub(start_page) > MAX_PAGES {
            let cut = start_page.saturating_add(MAX_PAGES).saturating_mul(PAGE).min(range.end);
            begun.push_front((file.clone(), cut..range.end));
            range.end = cut;
            return Some((file, range));
        }
        while let Some((peek_file, peek_range)) = begun.front() {
            let merged_pages = peek_range.end.div_ceil(PAGE).saturating_sub(start_page);
            if Weak::ptr_eq(&file, peek_file)
                && peek_range.start == range.end
                && merged_pages <= MAX_PAGES
            {
                range.end = peek_range.end;
                begun.pop_front();
            } else {
                break;
            }
        }
        Some((file, range))
    }
}

impl PageCache {
    /// A pass across all disks, as of `now` (used by `madsim` and unit tests).
    #[cfg(any(madsim, test))]
    fn flush_pass(&self, now: Instant) {
        let flushers: Vec<Arc<DiskFlusher>> =
            self.flushers.lock().unwrap().values().cloned().collect();
        for flusher in flushers {
            while let Some((file, range)) = flusher.pop_begun() {
                let Some(file) = file.upgrade() else { continue };
                if let Err(err) = file.write_range(range) {
                    log::warn!("extent store: writing back a range of a file's pages: {err}");
                }
            }
        }
        for file in self.dirty_files_by_age() {
            let Some(dirtied) = file.dirtied() else { continue };
            let over = self.dirty.load(Ordering::Relaxed) > self.background();
            if !over && now.duration_since(dirtied) < self.options.expire {
                continue;
            }
            if let Err(err) = file.write_back(16 * CHUNK) {
                log::warn!("extent store: writing back a file's pages: {err}");
            }
        }
        self.drained();
    }

    /// A pass of `disk_key`'s flusher, as of `now`: it writes back the ranges writers asked it to
    /// begin ([`Cached::write_behind`]), in the order asked; then what has been dirty longer than
    /// [`Options::expire`], and, while more than this disk's share of [`Options::background`] is
    /// dirty, the files on `disk_key` dirty the longest, 16 [`CHUNK`]s' worth of writes each in
    /// turn.
    #[cfg(not(madsim))]
    fn flush_pass_for(&self, disk_key: DiskKey, flusher: &DiskFlusher, now: Instant) {
        while let Some((file, range)) = flusher.pop_begun() {
            let Some(file) = file.upgrade() else { continue };
            if let Err(err) = file.write_range(range) {
                log::warn!("extent store: writing back a range of a file's pages: {err}");
            }
        }
        for file in self.dirty_files_by_age() {
            if file.disk_key() != disk_key {
                continue;
            }
            let Some(dirtied) = file.dirtied() else { continue };
            let over = flusher.dirty.load(Ordering::Relaxed) > self.disk_background_for(flusher);
            if !over && now.duration_since(dirtied) < self.options.expire {
                continue;
            }
            if let Err(err) = file.write_back(16 * CHUNK) {
                log::warn!("extent store: writing back a file's pages: {err}");
            }
        }
        self.drained();
    }
}

/// One per-`HostDisk` flusher: while the cache is there, a pass ([`PageCache::flush_pass_for`])
/// each time it is woken, or a quarter of [`Options::expire`] after the last. The process's work
/// for its life ([`FLUSHER`]); unwound by a panic, it says so ([`Dying`]).
#[cfg(not(madsim))]
fn flush_disk_while(cache: Weak<PageCache>, disk_key: DiskKey, flusher: Arc<DiskFlusher>) {
    let _work = Holding::work(FLUSHER);
    let _dying = Dying { cache: cache.clone() };
    loop {
        let Some(strong) = cache.upgrade() else { return };
        let interval = strong.options.expire / 4;
        drop(strong);
        {
            let woken = flusher.flushing.lock().unwrap();
            let (mut woken, _) =
                flusher.flush.wait_timeout_while(woken, interval, |woken| !*woken).unwrap();
            *woken = false;
        }
        let Some(strong) = cache.upgrade() else { return };
        strong.flush_pass_for(disk_key, &flusher, Instant::now());
        if matches!(disk_key, DiskKey::Virtual(_))
            && flusher.disk.as_ref().is_some_and(|w| w.strong_count() == 0)
            && flusher.open_files.load(Ordering::Acquire) == 0
            && flusher.dirty.load(Ordering::Relaxed) == 0
        {
            let mut flushers = strong.flushers.lock().unwrap();
            if flusher.open_files.load(Ordering::Acquire) == 0
                && flusher.begun.lock().unwrap().is_empty()
            {
                if flushers.get(&disk_key).is_some_and(|cur| Arc::ptr_eq(cur, &flusher)) {
                    flushers.remove(&disk_key);
                }
                return;
            }
        }
    }
}

/// A flusher's death, said as a panic unwinds it, where the panic did not abort the process: the
/// cache knows it ([`PageCache::flusher_died`]), the log says it, and writers held back, woken,
/// find it out ([`PageCache::throttle_for`]).
#[cfg(not(madsim))]
struct Dying {
    cache: Weak<PageCache>,
}

#[cfg(not(madsim))]
impl Drop for Dying {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        let Some(cache) = self.cache.upgrade() else { return };
        cache.flusher_died.store(true, Ordering::Relaxed);
        log::error!("extent store: the page cache's flusher died, a panic unwinding it (TASK-493)");
        cache.drained();
    }
}

/// Ordering key for [`PageCache::dirty_files_by_age`]: real cached files order by their monotonic
/// logical dirty write sequence (avoiding wall-clock `Instant` jitter/ties under Shuttle; board
/// 14753), while test mocks overriding `dirtied()` order by their reported `Instant`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DirtyKey {
    Order(u64),
    At(Instant),
}

trait Paged: Send + Sync {
    /// Which per-disk flusher owns this file ([`DiskKey::Default`] when not bound to a
    /// [`HostDisk`]).
    #[cfg(not(madsim))]
    fn disk_key(&self) -> DiskKey {
        DiskKey::Default
    }
    /// When it was used last ([`PageCache::used`]).
    fn used(&self) -> u64;
    /// When its oldest dirty page was dirtied, if it has one.
    fn dirtied(&self) -> Option<Instant>;
    /// cladefs: deterministic dirty ordering key; or, if it has no dirty page, none, having run
    /// `unlist` with no write dirtying it meanwhile ([`PageCache::dirty_files`]): under its pages'
    /// lock.
    fn dirtied_or_unlist(&self, unlist: &dyn Fn()) -> Option<DirtyKey> {
        let dirtied = self.dirtied();
        if dirtied.is_none() {
            unlist();
        }
        dirtied.map(DirtyKey::At)
    }
    /// Writes back up to `most` bytes of its dirty pages, in its order.
    fn write_back(&self, most: u64) -> io::Result<()>;
    /// Writes back its dirty pages in `range`.
    fn write_range(&self, range: Range<u64>) -> io::Result<()>;
    /// Drops its clean pages.
    fn evict_clean(&self);
    /// Writes back all its dirty pages, waiting for every write-back of it in flight.
    fn write_back_all(&self) -> io::Result<()>;
}

/// A page held.
struct Page {
    /// cladefs: a frame of its cache's (TASK-433.9).
    bytes: Frame,
    /// The number of the oldest write it holds that no write-back took yet, if it is dirty: what
    /// a sync goes by, so that a page written before a sync and again after it began is written
    /// back for it, as it is now.
    dirty: Option<u64>,
    /// The number of the last write to it.
    last: u64,
    /// Whether a write-back of it is in flight.
    writing: bool,
}

#[cfg(test)]
thread_local! { static WRITE_BACK_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

/// A file's pages, and what the cache knows of the file.
struct Pages {
    dirty_pages: u64,
    /// Conservative lower bound on the smallest page index with `dirty.is_some()` (`u64::MAX` when
    /// `dirty_pages == 0`, board 15436).
    first_dirty: u64,
    pages: BTreeMap<u64, Page>,
    /// The file's size: its own, or past it, what was written.
    size: u64,
    /// When the oldest of its dirty pages was dirtied, and the cache's logical write sequence at
    /// that moment (for deterministic ordering in `dirty_files_by_age`; board 14753).
    dirtied: Option<(Instant, u64)>,
    /// A write-back that failed, which the next sync reports, once.
    failed: Option<io::Error>,
    /// Whether its write-back is failing: the last failure, until a write-back succeeds. Its
    /// dirty pages are then counted stuck too ([`PageCache::stuck`]).
    failing: Option<io::Error>,
}

/// A file, `F`, through the page cache: what [`File`] it is to its cell. An opening of it: the
/// last to go writes back what of it is dirty ([`Shared::closed`]).
pub struct Cached<F: File> {
    shared: Arc<Shared<F>>,
}

/// What a file's openings share: one cache of its pages, however many times it is opened, and
/// whatever its name ([`crate::HostDir`]'s files, by path).
pub(crate) struct Shared<F: File> {
    id: u64,
    file: F,
    cache: Arc<PageCache>,
    /// cladefs: the host disk this file lives on, whose dirty count tracks its dirty pages
    /// (board 5995).
    disk: Option<Arc<bucket_cell::host_disk::HostDisk>>,
    /// Per-disk flusher and dirty/stuck counters for this file's [`DiskKey`] when the cache runs
    /// background flusher threads (`None` on inline caches without flushers; board 11939).
    flusher: Option<Arc<DiskFlusher>>,
    pages: RwLock<Pages>,
    /// Keeps the file's bytes stable while readers miss the cache. Write-back, punching and
    /// dropping dirty pages take it exclusively. Taken before the pages' lock: a cache hit, or a
    /// write needing no disk read, need not take it.
    backing: RwLock<()>,
    used: AtomicU64,
    /// Whether the file is at no name any more ([`Cached::unlink`]): its last opening drops its
    /// pages unwritten.
    unlinked: AtomicBool,
    /// Whether this file was ever inserted into `cache.dirty_files`, so [`Shared::drop`] removes
    /// its dead `Weak` immediately without touching the mutex for clean read-only files (board
    /// 7078).
    listed_dirty: AtomicBool,
    /// cladefs: how many openings ([`Cached`]) hold it, which the flusher's and the evictor's
    /// passing holds of it are not. The last to go writes its dirty pages back still holding it,
    /// so that an opening of its name meanwhile ([`WeakCached::upgrade`]) shares them, rather than
    /// find it gone and read the file under them, as it did when its going wrote them back: a
    /// segment's raw file reopened by name, its last holder a look ahead, read zeros where its
    /// blocks were (board 14235).
    openings: AtomicUsize,
    /// Simulated host incarnation that opened this cached file so a killed simulated host drops
    /// its cached handles without flushing dirty pages to disk during teardown (review 696 #4332).
    incarnation: node_local::Incarnation,
}

/// A file through the page cache that keeps it open no more ([`Cached::downgrade`]): what a
/// directory names its files' pages by, which go with the file's last opening.
pub(crate) struct WeakCached<F: File> {
    shared: Weak<Shared<F>>,
}

impl<F: File> Clone for WeakCached<F> {
    fn clone(&self) -> Self {
        Self { shared: self.shared.clone() }
    }
}

impl<F: File> WeakCached<F> {
    /// An opening of the file, if anything holds it still: its last opening going, writing its
    /// dirty pages back, too.
    pub fn upgrade(&self) -> Option<Cached<F>> {
        self.shared.upgrade().map(Cached::opening)
    }

    /// Whether anything holds the file still, without opening it.
    pub fn held(&self) -> bool {
        self.shared.strong_count() > 0
    }

    /// Whether `other` names the same file.
    pub fn same(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.shared, &other.shared)
    }

    /// The file is at no name any more: its openings read and write it on, and the last of them
    /// drops its pages, the dirty ones unwritten ([`crate::CachedDir`]'s `remove`). Opening
    /// nothing: an opening made here, gone as the file's last, would write it back, under the
    /// directory's lock (board 14235).
    pub fn unlink(&self) {
        if let Some(shared) = self.shared.upgrade() {
            shared.unlinked.store(true, Ordering::Relaxed);
        }
    }
}

impl<F: File> Clone for Cached<F> {
    fn clone(&self) -> Self {
        Self::opening(self.shared.clone())
    }
}

/// The last opening of a file to go writes its dirty pages back ([`Shared::closed`]).
impl<F: File> Drop for Cached<F> {
    fn drop(&mut self) {
        if self.shared.openings.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.shared.closed();
        }
    }
}

impl<F: File> Cached<F> {
    /// `file`, through `cache`.
    pub fn new(file: F, cache: &Arc<PageCache>) -> io::Result<Self> {
        Self::on_disk(file, cache, None)
    }

    /// `file`, through `cache`, charging dirty pages to `disk` if given (board 5995).
    pub fn on_disk(
        file: F,
        cache: &Arc<PageCache>,
        disk: Option<Arc<bucket_cell::host_disk::HostDisk>>,
    ) -> io::Result<Self> {
        let size = file.size()?;
        let flusher = if cache.flusher {
            let disk_key = DiskKey::of(disk.as_ref());
            Some(cache.ensure_flusher(disk_key, disk.as_ref(), true))
        } else {
            None
        };
        let shared = Arc::new(Shared {
            id: cache.next_file_id(),
            file,
            cache: cache.clone(),
            disk,
            flusher,
            pages: RwLock::new(Pages {
                dirty_pages: 0,
                first_dirty: u64::MAX,
                pages: BTreeMap::new(),
                size,
                dirtied: None,
                failed: None,
                failing: None,
            }),
            backing: RwLock::new(()),
            used: AtomicU64::new(cache.used()),
            unlinked: AtomicBool::new(false),
            listed_dirty: AtomicBool::new(false),
            openings: AtomicUsize::new(0),
            incarnation: node_local::Incarnation::now(),
        });
        let paged: Arc<dyn Paged> = shared.clone();
        cache.track(Arc::downgrade(&paged));
        Ok(Self::opening(shared))
    }

    /// An opening of `shared`, counted ([`Shared::openings`]).
    fn opening(shared: Arc<Shared<F>>) -> Self {
        // Relaxed, as an `Arc`'s clone is: what it opens is held already, by `shared`; the last
        // opening's going (AcqRel) orders the writes before it ahead of its writing back.
        shared.openings.fetch_add(1, Ordering::Relaxed);
        Self { shared }
    }

    /// The file under the cache.
    pub fn file(&self) -> &F {
        &self.shared.file
    }

    /// Writes back every dirty page: before the file is given to the host
    /// ([`crate::CachedDir`]'s `give`), which reads it around the cache.
    pub(crate) fn write_back_whole(&self) -> io::Result<()> {
        self.shared.flush(0..u64::MAX, None)
    }

    /// Drops every page, the dirty ones unwritten: the file is the host's now
    /// (given by [`crate::CachedDir`]'s `give`), or a test's to damage.
    pub(crate) fn cancel(&self) {
        self.shared.drop_pages(0..u64::MAX);
    }

    /// This, held no more: what a directory names it by.
    pub(crate) fn downgrade(&self) -> WeakCached<F> {
        WeakCached { shared: Arc::downgrade(&self.shared) }
    }
}

impl<F: File> Shared<F> {
    /// Counts `bytes` more of its pages dirty: stuck too while its write-back is `failing`, as
    /// its pages say under their lock.
    fn dirty_add(&self, bytes: u64, failing: bool) {
        if bytes == 0 {
            return;
        }
        let dirty = self.cache.dirty.fetch_add(bytes, Ordering::Relaxed) + bytes;
        self.cache.peak_dirty.fetch_max(dirty, Ordering::Relaxed);
        if let Some(flusher) = &self.flusher {
            flusher.dirty.fetch_add(bytes, Ordering::Relaxed);
        }
        if failing {
            self.cache.stuck.fetch_add(bytes, Ordering::Relaxed);
            if let Some(flusher) = &self.flusher {
                flusher.stuck.fetch_add(bytes, Ordering::Relaxed);
            }
        }
        if let Some(disk) = &self.disk {
            disk.dirty.add(bytes);
        }
    }

    /// Counts `bytes` of its pages dirty no more, as [`Shared::dirty_add`] counted them.
    fn dirty_sub(&self, bytes: u64, failing: bool) {
        if bytes == 0 {
            return;
        }
        if failing {
            self.cache.stuck.fetch_sub(bytes, Ordering::Relaxed);
            if let Some(flusher) = &self.flusher {
                flusher.stuck.fetch_sub(bytes, Ordering::Relaxed);
            }
        }
        self.cache.dirty.fetch_sub(bytes, Ordering::Relaxed);
        if let Some(flusher) = &self.flusher {
            flusher.dirty.fetch_sub(bytes, Ordering::Relaxed);
        }
        if let Some(disk) = &self.disk {
            disk.dirty.sub(bytes);
        }
    }

    /// Notes whether its write-back is failing, as one just did or did not, under its pages'
    /// lock: its dirty pages counted stuck from the first failure, and no more from a success;
    /// its disk failing while it is.
    fn note_failing(&self, pages: &mut Pages, failed: Option<&io::Error>) {
        let bytes = pages.dirty_pages * PAGE;
        match (failed, pages.failing.is_some()) {
            (Some(err), false) => {
                self.cache.stuck.fetch_add(bytes, Ordering::Relaxed);
                if let Some(flusher) = &self.flusher {
                    flusher.stuck.fetch_add(bytes, Ordering::Relaxed);
                }
                self.disk_failing(Some(err));
            }
            (Some(err), true) => self.disk_failing_again(err),
            (None, true) => {
                self.cache.stuck.fetch_sub(bytes, Ordering::Relaxed);
                if let Some(flusher) = &self.flusher {
                    flusher.stuck.fetch_sub(bytes, Ordering::Relaxed);
                }
                self.disk_failing(None);
            }
            (None, false) => {}
        }
        pages.failing = failed.map(copied);
    }

    /// Its disk has one more file failing, `failed`'s, or, given none, one fewer.
    fn disk_failing(&self, failed: Option<&io::Error>) {
        let Some(disk) = &self.disk else { return };
        let key = Arc::as_ptr(disk) as usize;
        let mut disks = self.cache.failing_disks.lock().unwrap();
        match failed {
            Some(err) => {
                let entry = disks.entry(key).or_insert_with(|| (0, copied(err)));
                *entry = (entry.0 + 1, copied(err));
            }
            None => {
                let entry = disks.get_mut(&key).expect("a disk with a file failing");
                entry.0 -= 1;
                if entry.0 == 0 {
                    disks.remove(&key);
                }
            }
        }
    }

    /// Its disk's failure is `failed` now, as its file failed again.
    fn disk_failing_again(&self, failed: &io::Error) {
        let Some(disk) = &self.disk else { return };
        let mut disks = self.cache.failing_disks.lock().unwrap();
        if let Some(entry) = disks.get_mut(&(Arc::as_ptr(disk) as usize)) {
            entry.1 = copied(failed);
        }
    }

    /// Its write-back's failure, if it is failing, or its disk's, if a file of it is: what its
    /// writers held at the cache's bound fail with ([`PageCache::throttle_for`]).
    fn failing(&self) -> Option<io::Error> {
        if let Some(err) = self.read_pages().failing.as_ref() {
            return Some(copied(err));
        }
        let disk = self.disk.as_ref()?;
        let disks = self.cache.failing_disks.lock().unwrap();
        disks.get(&(Arc::as_ptr(disk) as usize)).map(|(_, err)| copied(err))
    }

    /// Its write-back, taken: none other of it in flight.
    fn writeback(&self) -> RwLockWriteGuard<'_, ()> {
        self.backing.write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read_backing(&self) -> RwLockReadGuard<'_, ()> {
        self.backing.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Its pages, locked for writing, a use of it; as a panic left them, if one did ([`InFlight`]).
    fn lock(&self) -> RwLockWriteGuard<'_, Pages> {
        self.used.store(self.cache.used(), Ordering::Relaxed);
        self.pages()
    }

    /// Its pages, locked for reading, a use of it (board 15436).
    fn read_lock(&self) -> RwLockReadGuard<'_, Pages> {
        self.used.store(self.cache.used(), Ordering::Relaxed);
        self.read_pages()
    }

    /// Its pages, locked for writing, as the cache's eviction and flusher look at them, no use of
    /// it; as a panic left them, if one did: a lock a writer's panic poisoned panics no flusher
    /// after it.
    fn pages(&self) -> RwLockWriteGuard<'_, Pages> {
        self.pages.write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Its pages, locked for reading, no use of it.
    fn read_pages(&self) -> RwLockReadGuard<'_, Pages> {
        self.pages.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drops the pages in `range`, dirty or not, waiting for a write-back in flight to end.
    fn drop_pages(&self, range: Range<u64>) {
        let _writeback = self.writeback();
        let mut pages = self.lock();
        let first = range.start / PAGE;
        let last = range.end.div_ceil(PAGE);
        let doomed: Vec<u64> = pages.pages.range(first..last).map(|(&index, _)| index).collect();
        let mut dropped_dirty = 0u64;
        let mut removed = Vec::with_capacity(doomed.len());
        for index in doomed {
            let page = pages.pages.remove(&index).unwrap();
            self.cache.held.fetch_sub(PAGE, Ordering::Relaxed);
            if page.dirty.is_some() {
                pages.dirty_pages -= 1;
                dropped_dirty += 1;
            }
            removed.push(page.bytes);
        }
        self.dirty_sub(dropped_dirty * PAGE, pages.failing.is_some());
        if pages.dirty_pages == 0 {
            pages.dirtied = None;
            pages.first_dirty = u64::MAX;
            // Dropping the last dirty page leaves no stuck write-back on this file; clear
            // `pages.failing` and decrement `cache.failing_disks` immediately instead of leaving
            // the disk permanently marked failing until `Shared::drop` (board 11675).
            self.note_failing(&mut pages, None);
        }
        drop(pages);
        self.cache.frames.put_many(removed);
        self.cache.drained();
    }

    /// Returns whether any page in `range` is dirty (and covered by `through`) or currently being
    /// written back, without taking the exclusive [`Shared::writeback`] lock (board 15436).
    fn has_pending_in_range(&self, range: &Range<u64>, through: Option<u64>) -> bool {
        let pages = self.read_pages();
        if pages.dirty_pages == 0 {
            return false;
        }
        let first = (range.start / PAGE).max(pages.first_dirty);
        let last = range.end.div_ceil(PAGE);
        if first >= last {
            return false;
        }
        pages.pages.range(first..last).any(|(_, page)| {
            page.writing || page.dirty.is_some_and(|dirty| through.is_none_or(|t| dirty <= t))
        })
    }

    /// Writes back the dirty pages in `range`, those dirtied by writes numbered `through` or
    /// before if given; or, if `most` is given, up to `most` bytes of them. It waits for the
    /// write-back in flight first, if any. Pages are written in the file's order, contiguous dirty
    /// ones at once, up to [`CHUNK`] a write.
    fn flush(&self, range: Range<u64>, through: Option<u64>) -> io::Result<()> {
        let flushed = self.write_runs(range, through, None);
        // Clean pages just written back stay capped at `most` (board 6001).
        let most = self.cache.most();
        if self.cache.bytes() > most {
            self.cache.evict_to(most);
        }
        flushed
    }

    fn write_runs(
        &self,
        range: Range<u64>,
        through: Option<u64>,
        most: Option<u64>,
    ) -> io::Result<()> {
        if !self.has_pending_in_range(&range, through) {
            return Ok(());
        }
        let exclusive = self.writeback();
        self.write_locked_runs(range, through, most, &exclusive)
    }

    fn write_locked_runs(
        &self,
        range: Range<u64>,
        through: Option<u64>,
        mut most: Option<u64>,
        _exclusive: &RwLockWriteGuard<'_, ()>,
    ) -> io::Result<()> {
        let (mut first, last) = (range.start / PAGE, range.end.div_ceil(PAGE));
        let covers =
            |page: &Page| page.dirty.is_some_and(|dirty| through.is_none_or(|t| dirty <= t));
        let mut pages = self.lock();
        loop {
            if most.is_some_and(|most| most == 0) || pages.dirty_pages == 0 {
                return Ok(());
            }
            let scan_start = first.max(pages.first_dirty);
            if scan_start >= last {
                break;
            }
            let at_floor = through.is_none() && first <= pages.first_dirty;
            // The first run of pages it covers not in flight, contiguous, up to a chunk.
            let mut run: Vec<u64> = Vec::new();
            for (&index, page) in pages.pages.range(scan_start..last) {
                #[cfg(test)]
                WRITE_BACK_VISITS.set(WRITE_BACK_VISITS.get() + 1);
                let fits = run.last().is_none_or(|&before| index == before + 1)
                    && (run.len() as u64) * PAGE < CHUNK;
                match (covers(page), run.is_empty()) {
                    (true, true) => run.push(index),
                    (true, false) if fits => run.push(index),
                    (_, true) => {}
                    _ => break,
                }
            }
            if run.is_empty() {
                if at_floor {
                    pages.first_dirty = pages.first_dirty.max(last);
                }
                break;
            }
            if at_floor {
                pages.first_dirty = pages.first_dirty.max(run[0]);
            }
            let run_start = run[0];
            let run_last = run[run.len() - 1];
            first = run_last + 1;
            let start = run_start * PAGE;
            let end = ((run_last + 1) * PAGE).min(pages.size.max(start));
            // Assembled in memory aligned to blocks, which direct I/O writes as it is: whole
            // pages, but at the file's end (TASK-433.8).
            let mut buffer = bucket_cell::direct::Buffer::new(run.len() * PAGE as usize);
            let mut written = Vec::with_capacity(run.len());
            for ((&index, page), into) in pages
                .pages
                .range_mut(run_start..=run_last)
                .zip(buffer.bytes_mut().chunks_exact_mut(PAGE as usize))
            {
                page.writing = true;
                written.push((index, page.last));
                into.copy_from_slice(&page.bytes);
            }
            let bytes = &buffer.bytes()[..(end - start) as usize];
            let len = run.len() as u64 * PAGE;
            self.cache.writing.fetch_add(len, Ordering::Relaxed);
            drop(pages);
            let in_flight = InFlight { shared: self, run: &written, len, ended: false };
            let wrote = self.file.write_at(bytes, start);
            pages = in_flight.end();
            let mut cleaned = 0u64;
            if wrote.is_ok() {
                let mut wi = 0usize;
                for (&index, page) in pages.pages.range_mut(run_start..=run_last) {
                    while wi < written.len() && written[wi].0 < index {
                        wi += 1;
                    }
                    if wi >= written.len() || written[wi].0 != index {
                        continue;
                    }
                    let last = written[wi].1;
                    wi += 1;
                    if page.last == last {
                        page.dirty = None;
                        cleaned += 1;
                    } else {
                        // Written again while it was written back: what it holds since is the next
                        // write-back's.
                        page.dirty = Some(last + 1);
                    }
                }
                pages.dirty_pages -= cleaned;
            }
            self.dirty_sub(cleaned * PAGE, pages.failing.is_some());
            if pages.dirty_pages == 0 {
                pages.dirtied = None;
                pages.first_dirty = u64::MAX;
            } else if at_floor
                && wrote.is_ok()
                && cleaned == written.len() as u64
                && pages.first_dirty == run[0]
            {
                pages.first_dirty = first;
            }
            self.note_failing(&mut pages, wrote.as_ref().err());
            self.cache.drained();
            if let Err(err) = wrote {
                let kept = copied(&err);
                pages.failed.get_or_insert(kept);
                return Err(err);
            }
            if let Some(most) = &mut most {
                *most = most.saturating_sub(len);
            }
        }
        Ok(())
    }
}

/// `err`, again: an `io::Error` is no `Clone`. Preserves `raw_os_error()` when present so callers
/// classifying OS errors (`EIO`, `ENOSPC`, `EMFILE`, etc.) still see the underlying errno
/// (review 257 #1409).
fn copied(err: &io::Error) -> io::Error {
    match err.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::new(err.kind(), err.to_string()),
    }
}

/// A write-back in flight, of a run of a file's pages, by their indexes with the numbers of their
/// last writes: ended ([`InFlight::end`]) as its write returns, or, if a panic unwinds it, by its
/// drop, its pages left dirty, and in flight no more, and the failure kept for the next sync.
struct InFlight<'a, 'r, F: File> {
    shared: &'a Shared<F>,
    run: &'r [(u64, u64)],
    len: u64,
    ended: bool,
}

impl<'a, F: File> InFlight<'a, '_, F> {
    /// Its pages in flight no more, the file's lock held, for the caller to say what its write
    /// did.
    fn end(mut self) -> RwLockWriteGuard<'a, Pages> {
        self.ended = true;
        self.unmark()
    }

    fn unmark(&self) -> RwLockWriteGuard<'a, Pages> {
        let mut pages = self.shared.lock();
        self.shared.cache.writing.fetch_sub(self.len, Ordering::Relaxed);
        if let (Some(&(first, _)), Some(&(last, _))) = (self.run.first(), self.run.last()) {
            for (_, page) in pages.pages.range_mut(first..=last) {
                page.writing = false;
            }
        }
        pages
    }
}

impl<F: File> Drop for InFlight<'_, '_, F> {
    fn drop(&mut self) {
        if self.ended {
            return;
        }
        let mut pages = self.unmark();
        let interrupted = io::Error::new(io::ErrorKind::Interrupted, "a write-back panicked");
        pages.failed.get_or_insert(interrupted);
    }
}

impl<F: File> Shared<F> {
    /// Its last opening is going ([`Cached`]'s drop), holding it still: what of it is dirty is
    /// written back, as a file closed keeps what was written to it, unless it is at no name, its
    /// pages to go unwritten. An opening of it meanwhile shares them ([`Shared::openings`]).
    fn closed(&self) {
        fail::fail_point!("pages::closed");
        // Not as a panic unwinds: its pages' lock may be poisoned, and a second panic aborts.
        // Also skip writeback when the simulated host incarnation died so a killed host's field
        // drops never flush cached dirty pages into its crash image (review 696 #4332).
        // Dirty pages flushed on closing move off an async worker (board 10824).
        if !self.unlinked.load(Ordering::Relaxed)
            && !std::thread::panicking()
            && !self.incarnation.is_gone()
            && self.dirtied().is_some()
            && let Err(err) = crate::upload::blocking(|| self.flush(0..u64::MAX, None))
        {
            log::warn!("extent store: writing back a file closed: {err}");
        }
    }
}

/// A file nothing holds any more, its last opening having written back what of it was dirty
/// ([`Shared::closed`]): its pages go, counted out.
impl<F: File> Drop for Shared<F> {
    fn drop(&mut self) {
        let pages = self.pages.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dirty = pages.pages.values().filter(|page| page.dirty.is_some()).count() as u64;
        let failing = pages.failing.is_some();
        let removed = std::mem::take(&mut pages.pages);
        self.cache.held.fetch_sub(removed.len() as u64 * PAGE, Ordering::Relaxed);
        self.dirty_sub(dirty * PAGE, failing);
        self.cache.frames.put_many(removed.into_values().map(|page| page.bytes));
        // A file gone fails its disk no more.
        if failing {
            self.disk_failing(None);
        }
        if let Some(flusher) = &self.flusher
            && flusher.open_files.fetch_sub(1, Ordering::AcqRel) == 1
        {
            self.cache.active_disks.fetch_sub(1, Ordering::AcqRel);
        }
        if *self.listed_dirty.get_mut() {
            self.cache
                .dirty_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.id);
        }
        self.cache.drained();
    }
}

impl<F: File> Paged for Shared<F> {
    #[cfg(not(madsim))]
    fn disk_key(&self) -> DiskKey {
        DiskKey::of(self.disk.as_ref())
    }

    fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    fn dirtied(&self) -> Option<Instant> {
        self.read_pages().dirtied.map(|(at, _)| at)
    }

    fn dirtied_or_unlist(&self, unlist: &dyn Fn()) -> Option<DirtyKey> {
        let pages = self.read_pages();
        if pages.dirtied.is_none() {
            unlist();
        }
        pages.dirtied.map(|(_, order)| DirtyKey::Order(order))
    }

    fn write_back(&self, most: u64) -> io::Result<()> {
        let wrote = self.write_runs(0..u64::MAX, None, Some(most));
        let limit = self.cache.most();
        if self.cache.bytes() > limit {
            self.cache.evict_to(limit);
        }
        wrote
    }

    fn write_range(&self, range: Range<u64>) -> io::Result<()> {
        self.flush(range, None)
    }

    fn write_back_all(&self) -> io::Result<()> {
        self.flush(0..u64::MAX, None)
    }

    fn evict_clean(&self) {
        if {
            let pages = self.read_pages();
            pages.pages.len() as u64 <= pages.dirty_pages
        } {
            return;
        }
        let mut pages = self.pages();
        if pages.pages.len() as u64 <= pages.dirty_pages {
            return;
        }
        let clean: Vec<u64> = pages
            .pages
            .iter()
            .filter_map(|(&index, page)| (page.dirty.is_none() && !page.writing).then_some(index))
            .collect();
        if clean.is_empty() {
            return;
        }
        let mut evicted_frames = Vec::with_capacity(clean.len());
        for index in clean {
            if let Some(page) = pages.pages.remove(&index) {
                evicted_frames.push(page.bytes);
            }
        }
        let evicted = evicted_frames.len() as u64 * PAGE;
        self.cache.held.fetch_sub(evicted, Ordering::Relaxed);
        drop(pages);
        self.cache.frames.put_many(evicted_frames);
    }
}

impl<F: File> File for Cached<F> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let shared = &*self.shared;
        let mut backing = None;
        let mut pages = shared.read_lock();
        let end = offset + buf.len() as u64;
        // Fast path for page-aligned cache hits (all look-ahead and WAL CRC readbacks): single
        // range cursor under a shared read lock (board 15436).
        let mut at = offset;
        if !buf.is_empty()
            && offset.is_multiple_of(PAGE)
            && (buf.len() as u64).is_multiple_of(PAGE)
            && end <= pages.size
        {
            let first = offset / PAGE;
            let last = end / PAGE;
            let mut expected = first;
            for (&index, page) in pages.pages.range(first..last) {
                if index != expected {
                    break;
                }
                let to = ((index - first) * PAGE) as usize;
                buf[to..to + PAGE as usize].copy_from_slice(&page.bytes);
                expected += 1;
            }
            if expected == last {
                return Ok(());
            }
            at = expected * PAGE;
        }
        while at < end {
            let index = at / PAGE;
            let within = (at % PAGE) as usize;
            let take = ((PAGE - at % PAGE).min(end - at)) as usize;
            let to = (at - offset) as usize..(at - offset) as usize + take;
            match pages.pages.get(&index) {
                Some(page) => buf[to].copy_from_slice(&page.bytes[within..within + take]),
                None => {
                    if backing.is_none() {
                        drop(pages);
                        backing = Some(shared.read_backing());
                        pages = shared.read_lock();
                        // The cached prefix could have changed or been written back while waiting.
                        at = offset;
                        continue;
                    }
                    // The run of pages it holds not, read at once from the file.
                    let mut miss_end = at + take as u64;
                    while miss_end < end && !pages.pages.contains_key(&(miss_end / PAGE)) {
                        miss_end = ((miss_end / PAGE + 1) * PAGE).min(end);
                    }
                    let to = (at - offset) as usize..(miss_end - offset) as usize;
                    drop(pages);
                    shared.file.read_at(&mut buf[to], at)?;
                    pages = shared.read_lock();
                    at = miss_end;
                    continue;
                }
            }
            at += take as u64;
        }
        if backing.is_some() {
            // Write-back and dropping dirty pages waited for this read. A newly written page
            // is still cached, and any evicted clean page still agrees with the file.
            for (&index, page) in pages.pages.range(offset / PAGE..end.div_ceil(PAGE)) {
                let start = index * PAGE;
                let from = start.max(offset);
                let to = (start + PAGE).min(end);
                buf[(from - offset) as usize..(to - offset) as usize]
                    .copy_from_slice(&page.bytes[(from - start) as usize..(to - start) as usize]);
            }
        }
        // Past the end of what was written, as the file reads: zeros.
        let size = pages.size;
        if end > size {
            let from = size.saturating_sub(offset).min(buf.len() as u64) as usize;
            buf[from..].fill(0);
        }
        Ok(())
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        let shared = &*self.shared;
        if buf.is_empty() {
            return shared.failing().map_or(Ok(()), Err);
        }
        shared.cache.throttle_for(shared.flusher.as_deref(), || shared.failing())?;
        // Fast path for bounded page-aligned whole-page writes (<= CHUNK): reserve `held`/`peak`
        // before allocating and populating frames in one slab-lock batch outside `shared.pages` so
        // concurrent writers stay bounded and accounted (board 15436, reviews 299, 302).
        if !buf.is_empty()
            && buf.len() as u64 <= CHUNK
            && offset.is_multiple_of(PAGE)
            && (buf.len() as u64).is_multiple_of(PAGE)
        {
            struct StagedHeld<'a> {
                cache: &'a PageCache,
                bytes: u64,
            }
            impl Drop for StagedHeld<'_> {
                fn drop(&mut self) {
                    if self.bytes > 0 {
                        self.cache.held.fetch_sub(self.bytes, Ordering::Relaxed);
                    }
                }
            }
            let staged_bytes = buf.len() as u64;
            let held = shared.cache.held.fetch_add(staged_bytes, Ordering::Relaxed) + staged_bytes;
            shared.cache.peak.fetch_max(held, Ordering::Relaxed);
            let mut staged = StagedHeld { cache: &shared.cache, bytes: staged_bytes };
            let ready = shared.cache.frames.copied_many(buf);
            let first_index = offset / PAGE;
            let end = offset + buf.len() as u64;
            let mut replaced = Vec::new();
            let mut pages = shared.lock();
            let number = shared.cache.writes.fetch_add(1, Ordering::Relaxed) + 1;
            let mut dirtied = 0u64;
            for (i, frame) in ready.into_iter().enumerate() {
                let index = first_index + i as u64;
                let page = match pages.pages.entry(index) {
                    std::collections::btree_map::Entry::Occupied(page) => {
                        let page = page.into_mut();
                        replaced.push(std::mem::replace(&mut page.bytes, frame));
                        page
                    }
                    std::collections::btree_map::Entry::Vacant(vacant) => {
                        staged.bytes -= PAGE;
                        vacant.insert(Page { bytes: frame, dirty: None, last: 0, writing: false })
                    }
                };
                if page.dirty.is_none() {
                    dirtied += 1;
                    page.dirty = Some(number);
                }
                page.last = number;
            }
            pages.size = pages.size.max(end);
            pages.dirty_pages += dirtied;
            if dirtied > 0 {
                pages.first_dirty = pages.first_dirty.min(first_index);
            }
            if pages.dirtied.is_none() {
                let dirty_order = shared.cache.dirty_order.fetch_add(1, Ordering::Relaxed) + 1;
                pages.dirtied = Some((Instant::now(), dirty_order));
                shared.listed_dirty.store(true, Ordering::Relaxed);
                let paged: Arc<dyn Paged> = self.shared.clone();
                shared.cache.list_dirty(shared.id, Arc::downgrade(&paged));
            }
            shared.dirty_add(dirtied * PAGE, pages.failing.is_some());
            drop(pages);
            if !replaced.is_empty() {
                shared.cache.frames.put_many(replaced);
            }
            drop(staged);
            shared.cache.dirtied_on(shared.flusher.as_deref());
            return Ok(());
        }
        let mut backing = None;
        let mut pages = shared.lock();
        let mut end = offset + buf.len() as u64;
        let partial = [
            (offset % PAGE != 0).then_some(offset / PAGE),
            (end % PAGE != 0).then_some(end / PAGE),
        ];
        let mut loaded = Vec::new();
        let mut failed = None;
        // Only partial pages need the old bytes. Read them before applying the write, then
        // prefer bytes another writer has put in the cache while a read was in flight.
        while let Some(index) = partial.into_iter().flatten().find(|&index| {
            offset < end
                && index * PAGE < end.min(pages.size)
                && !pages.pages.contains_key(&index)
                && !loaded.iter().any(|(loaded, _)| *loaded == index)
        }) {
            drop(pages);
            if backing.is_none() {
                backing = Some(shared.read_backing());
                pages = shared.lock();
                continue;
            }
            let mut bytes = shared.cache.frames.zeroed();
            let read = shared.file.read_at(&mut bytes, index * PAGE);
            pages = shared.lock();
            match read {
                Ok(()) => loaded.push((index, bytes)),
                // The rest of the page can come from a concurrent writer.
                Err(_) if pages.pages.contains_key(&index) => {}
                Err(err) => {
                    end = offset.max(index * PAGE);
                    failed = Some(err);
                }
            }
        }
        let number = shared.cache.writes.fetch_add(1, Ordering::Relaxed) + 1;
        let mut at = offset;
        let (mut added, mut dirtied) = (0, 0);
        while at < end {
            let index = at / PAGE;
            let within = (at % PAGE) as usize;
            let take = ((PAGE - at % PAGE).min(end - at)) as usize;
            let written = &buf[(at - offset) as usize..(at - offset) as usize + take];
            let page = match pages.pages.entry(index) {
                std::collections::btree_map::Entry::Occupied(page) => {
                    let page = page.into_mut();
                    page.bytes[within..within + take].copy_from_slice(written);
                    page
                }
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    // cladefs: a frame filled whole, by the write, or by zeros, and what of the
                    // page the write leaves as the file holds it: never what a frame held before,
                    // another file's (TASK-433.9).
                    let bytes = if take == PAGE as usize {
                        shared.cache.frames.copied(written)
                    } else {
                        let mut bytes = loaded
                            .iter()
                            .position(|(loaded, _)| *loaded == index)
                            .map(|at| loaded.swap_remove(at).1)
                            .unwrap_or_else(|| shared.cache.frames.zeroed());
                        bytes[within..within + take].copy_from_slice(written);
                        bytes
                    };
                    added += 1;
                    vacant.insert(Page { bytes, dirty: None, last: 0, writing: false })
                }
            };
            if page.dirty.is_none() {
                dirtied += 1;
                page.dirty = Some(number);
            }
            page.last = number;
            at += take as u64;
        }
        // cladefs: what it wrote before a read failed counted as what it wrote whole is: the pages
        // it holds go uncounted no more, to be taken off the counts as they go (TASK-433.10).
        pages.size = pages.size.max(at);
        pages.dirty_pages += dirtied;
        if dirtied > 0 {
            pages.first_dirty = pages.first_dirty.min(offset / PAGE);
        }
        if at > offset && pages.dirtied.is_none() {
            let dirty_order = shared.cache.dirty_order.fetch_add(1, Ordering::Relaxed) + 1;
            pages.dirtied = Some((Instant::now(), dirty_order));
            shared.listed_dirty.store(true, Ordering::Relaxed);
            let paged: Arc<dyn Paged> = self.shared.clone();
            shared.cache.list_dirty(shared.id, Arc::downgrade(&paged));
        }
        let held = shared.cache.held.fetch_add(added * PAGE, Ordering::Relaxed) + added * PAGE;
        shared.cache.peak.fetch_max(held, Ordering::Relaxed);
        shared.dirty_add(dirtied * PAGE, pages.failing.is_some());
        drop(pages);
        drop(backing);
        shared.cache.dirtied_on(shared.flusher.as_deref());
        failed.map_or(Ok(()), Err)
    }

    /// The pages in the range written back, and the file told to write them back too, as one
    /// with a cache of its own does.
    fn write_back(&self, offset: u64, len: u64) -> io::Result<()> {
        self.shared.flush(offset..offset + len, None)?;
        self.shared.file.write_back(offset, len)
    }

    /// Has the flusher begin writing back the pages in the range, waiting for none of it, before
    /// anything else it writes back, as `sync_file_range`'s `SYNC_FILE_RANGE_WRITE` has the host's
    /// begin it: so that the writer's [`File::write_back`] of the range after, which waits, finds
    /// it written, or in flight, rather than write it all itself then (TASK-433.8). Until then
    /// this woke the flusher alone, which wrote nothing under [`Options::background`]: the writer
    /// then wrote back every range it waited for, a MiB at a time, cell-bench `burst`'s writes
    /// 2.3x slower and its commit 5x on the test host against the host's page cache. A failure is
    /// the file's next sync's. With no flusher, nothing: its writers write back as they go.
    fn write_behind(&self, offset: u64, len: u64) -> io::Result<()> {
        if let Some(flusher) = &self.shared.flusher {
            let paged: Arc<dyn Paged> = self.shared.clone();
            flusher.begun.lock().unwrap().push_back((Arc::downgrade(&paged), offset..offset + len));
            flusher.wake();
        }
        Ok(())
    }

    fn size(&self) -> io::Result<u64> {
        let size = self.shared.read_lock().size;
        Ok(size.max(self.shared.file.size()?))
    }

    fn sync(&self) -> io::Result<()> {
        let shared = &*self.shared;
        // What was written before it, a snapshot: writes after it are the next sync's.
        let through = shared.cache.writes.load(Ordering::Relaxed);
        shared.flush(0..u64::MAX, Some(through))?;
        // Written back whole since: what failed before is on the file now.
        shared.lock().failed = None;
        shared.file.sync()
    }

    /// cladefs: its pages in the range written back first, then let go, clean, so that none hides
    /// the hole (TASK-698.2).
    fn punch(&self, offset: u64, len: u64) -> io::Result<()> {
        let shared = &*self.shared;
        let range = offset..offset + len;
        let blocks = offset / PAGE..range.end.div_ceil(PAGE);
        let exclusive = shared.writeback();
        loop {
            shared.write_locked_runs(range.clone(), None, None, &exclusive)?;
            let mut pages = shared.lock();
            // If a write landed during write-back, write it back before giving the blocks back.
            // Keep the pages locked across the punch so a partial write sees the hole's zeros.
            if pages.pages.range(blocks.clone()).any(|(_, page)| page.dirty.is_some()) {
                continue;
            }
            shared.file.punch(offset, len)?;
            let gone: Vec<u64> = pages.pages.range(blocks).map(|(&index, _)| index).collect();
            let mut removed = Vec::with_capacity(gone.len());
            for index in &gone {
                if let Some(page) = pages.pages.remove(index) {
                    removed.push(page.bytes);
                }
            }
            shared.cache.held.fetch_sub(removed.len() as u64 * PAGE, Ordering::Relaxed);
            drop(pages);
            shared.cache.frames.put_many(removed);
            return Ok(());
        }
    }

    /// cladefs: its pages written back first, which the file takes once they are.
    fn allocated(&self) -> io::Result<u64> {
        self.shared.flush(0..u64::MAX, None)?;
        self.shared.file.allocated()
    }
}

#[cfg(test)]
mod tests {
    mod audit_tests;

    use super::*;
    use crate::dir::Dir as _;
    use crate::mem::MemDisk;

    fn cache(options: Options) -> Arc<PageCache> {
        PageCache::new(options)
    }

    fn pattern(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|at| seed.wrapping_add((at % 251) as u8)).collect()
    }

    /// cladefs: the frames of pages gone hold the next pages written, never what they held
    /// before, another file's (TASK-433.9).
    #[test]
    fn frames_of_pages_gone_hold_the_next_and_none_of_their_bytes() {
        let dir = MemDisk::new();
        let cache = cache(Options { expire: Duration::from_secs(3600), ..Options::default() });
        let gone = Cached::new(dir.create("gone", true).unwrap(), &cache).unwrap();
        gone.write_at(&pattern(5, 2 * PAGE as usize), 0).unwrap();
        gone.sync().unwrap();
        drop(gone);
        assert_eq!(cache.bytes(), 0);

        let next = Cached::new(dir.create("next", true).unwrap(), &cache).unwrap();
        next.write_at(&pattern(6, 10), 100).unwrap();
        let mut read = vec![0; PAGE as usize];
        next.read_at(&mut read, 0).unwrap();
        let mut model = vec![0; 100];
        model.extend(pattern(6, 10));
        model.resize(PAGE as usize, 0);
        assert_eq!(read, model, "zeros but what was written, in a frame that held another file's");
        assert_eq!(cache.bytes(), PAGE);
    }

    /// cladefs: a file whose reads fail, its writes and the rest as `F`'s.
    struct FailingReads<F>(F);

    impl<F: File> File for FailingReads<F> {
        fn read_at(&self, _buf: &mut [u8], _offset: u64) -> io::Result<()> {
            Err(io::Error::other("a read refused"))
        }

        fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
            self.0.write_at(buf, offset)
        }

        fn size(&self) -> io::Result<u64> {
            self.0.size()
        }

        fn sync(&self) -> io::Result<()> {
            self.0.sync()
        }
    }

    /// cladefs: a write whose read of what the file holds of a partial page fails counts the pages
    /// it held and dirtied before, which their going takes off the counts after, none wrapping
    /// (TASK-433.10).
    #[test]
    fn a_write_failing_its_read_counts_what_it_held() {
        let dir = MemDisk::new();
        let cache = cache(Options { expire: Duration::from_secs(3600), ..Options::default() });
        let raw = dir.create("f", true).unwrap();
        raw.write_at(&pattern(7, 3 * PAGE as usize), 0).unwrap();
        let file = Cached::new(FailingReads(raw), &cache).unwrap();
        // Two whole pages, then part of a third, which the file holds: its read fails.
        let err = file.write_at(&pattern(8, 2 * PAGE as usize + 10), 0).unwrap_err();
        assert_eq!(err.to_string(), "a read refused");
        assert_eq!(cache.usage().held, 2 * PAGE);
        assert_eq!(cache.usage().dirty, 2 * PAGE);
        file.sync().unwrap();
        assert_eq!(cache.usage().dirty, 0);
        assert_eq!(cache.evict_to(0), 0);
        assert_eq!(cache.usage().held, 0);
    }

    /// A write over part of a page keeps the rest as the file holds it; one past the end, zeros
    /// between.
    #[test]
    fn partial_pages_keep_what_the_file_holds() {
        let dir = MemDisk::new();
        let cache = cache(Options::default());
        let raw = dir.create("f", true).unwrap();
        raw.write_at(&pattern(2, 2 * PAGE as usize), 0).unwrap();
        let file = Cached::new(raw, &cache).unwrap();
        file.write_at(&pattern(3, 10), 100).unwrap();
        file.write_at(&pattern(4, 10), 3 * PAGE + 5).unwrap();
        let mut model = pattern(2, 2 * PAGE as usize);
        model.resize(3 * PAGE as usize + 15, 0);
        model[100..110].copy_from_slice(&pattern(3, 10));
        model[3 * PAGE as usize + 5..].copy_from_slice(&pattern(4, 10));
        let mut read = vec![0; model.len()];
        file.read_at(&mut read, 0).unwrap();
        assert_eq!(read, model);
        file.sync().unwrap();
        let mut under = vec![0; model.len()];
        file.file().read_at(&mut under, 0).unwrap();
        assert_eq!(under, model);
    }

    #[cfg(feature = "shuttle")]
    mod shuttle_tests {
        use super::*;

        #[test]
        fn a_cold_read_or_partial_write_rechecks_a_page_written_during_its_read() {
            use shuttle::sync::mpsc::{Receiver, Sender, channel};

            struct PausedRead<F> {
                file: F,
                pause: Mutex<Option<(Sender<()>, Receiver<()>)>>,
            }

            impl<F: File> File for PausedRead<F> {
                fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
                    self.file.read_at(buf, offset)?;
                    let pause = self.pause.lock().unwrap().take();
                    if let Some((started, resume)) = pause {
                        started.send(()).unwrap();
                        resume.recv().unwrap();
                    }
                    Ok(())
                }

                fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
                    self.file.write_at(buf, offset)
                }

                fn size(&self) -> io::Result<u64> {
                    self.file.size()
                }

                fn sync(&self) -> io::Result<()> {
                    self.file.sync()
                }
            }

            for partial in [false, true] {
                shuttle::check_random(
                    move || {
                        let dir = MemDisk::new();
                        let raw = dir.create("f", true).unwrap();
                        raw.write_at(&[1; PAGE as usize], 0).unwrap();
                        let (started, entered) = channel();
                        let (resume, resumed) = channel();
                        let backing =
                            PausedRead { file: raw, pause: Mutex::new(Some((started, resumed))) };
                        let file =
                            Cached::new(backing, &PageCache::without_flusher(Options::default()))
                                .unwrap();

                        let cold = file.clone();
                        let reader = shuttle::thread::spawn(move || {
                            if partial {
                                cold.write_at(&[3; 10], 100).unwrap();
                            } else {
                                let mut read = [0; PAGE as usize];
                                cold.read_at(&mut read, 0).unwrap();
                                assert_eq!(read, [2; PAGE as usize]);
                            }
                        });
                        entered.recv().unwrap();
                        file.write_at(&[2; PAGE as usize], 0).unwrap();
                        resume.send(()).unwrap();
                        reader.join().unwrap();

                        file.sync().unwrap();
                        let mut expected = [2; PAGE as usize];
                        if partial {
                            expected[100..110].fill(3);
                        }
                        let mut backed = [0; PAGE as usize];
                        file.file().read_at(&mut backed, 0).unwrap();
                        assert_eq!(backed, expected);
                    },
                    10,
                );
            }
        }
    }

    /// Pages dirtied go unwritten past a crash before a sync, as the host's page cache's did; a
    /// crash after the sync keeps them.
    #[test]
    fn writes_unsynced_are_lost_in_a_crash() {
        let dir = MemDisk::new();
        let cache = cache(Options { expire: Duration::from_secs(3600), ..Options::default() });
        let file = Cached::new(dir.create("f", true).unwrap(), &cache).unwrap();
        dir.sync_dir("").unwrap();
        file.write_at(&pattern(5, PAGE as usize), 0).unwrap();
        file.sync().unwrap();
        file.write_at(&pattern(6, PAGE as usize), PAGE).unwrap();
        let crashed = dir.crash(1);
        let mut read = vec![0; 2 * PAGE as usize];
        crashed.open("f", true).unwrap().read_at(&mut read, 0).unwrap();
        assert_eq!(&read[..PAGE as usize], &pattern(5, PAGE as usize)[..]);
        assert_eq!(&read[PAGE as usize..], &vec![0; PAGE as usize][..]);
    }

    /// The flusher writes back what has been dirty past the expiry, with no sync.
    #[test]
    fn the_flusher_writes_back_what_expires() {
        let dir = MemDisk::new();
        let cache = cache(Options { expire: Duration::from_millis(20), ..Options::default() });
        let file = Cached::new(dir.create("f", true).unwrap(), &cache).unwrap();
        file.write_at(&pattern(7, 2 * PAGE as usize), 0).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while cache.usage().dirty > 0 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(cache.usage().dirty, 0);
        let mut under = vec![0; 2 * PAGE as usize];
        file.file().read_at(&mut under, 0).unwrap();
        assert_eq!(under, pattern(7, 2 * PAGE as usize));
    }

    /// cladefs: a cache's dirty set holds the files with dirty pages alone, which passes walk
    /// (board 13912): of a thousand files open, those written are listed until written back, then
    /// none, and a file written again is listed again.
    #[test]
    fn passes_walk_only_the_files_with_dirty_pages() {
        let dir = MemDisk::new();
        let expire = Duration::from_secs(3600);
        let cache = PageCache::without_flusher(Options { expire, ..Options::default() });
        let files: Vec<_> = (0..1000)
            .map(|at| Cached::new(dir.create(&format!("f{at}"), true).unwrap(), &cache).unwrap())
            .collect();
        let listed = || cache.dirty_files.lock().unwrap().len();
        assert_eq!(listed(), 0);
        for file in &files[..10] {
            file.write_at(&pattern(1, PAGE as usize), 0).unwrap();
            file.write_at(&pattern(2, PAGE as usize), PAGE).unwrap();
        }
        assert_eq!((listed(), cache.dirty_files_by_age().count()), (10, 10));
        cache.flush_pass(Instant::now() + 2 * expire);
        assert_eq!(cache.usage().dirty, 0);
        assert_eq!((cache.dirty_files_by_age().count(), listed()), (0, 0));
        files[500].write_at(&pattern(3, PAGE as usize), 0).unwrap();
        assert_eq!(listed(), 1);
        drop(files);
        // Board 7078: dropping a dirtied file removes its weak entry from `dirty_files`
        // immediately rather than pinning `ArcInner<Shared>` until the next flusher pass.
        assert_eq!(listed(), 0);
        assert_eq!((cache.dirty_files_by_age().count(), listed()), (0, 0));
    }

    /// cladefs: a cache's list of files holds those gone no longer than until it doubles: a
    /// thousand files opened and closed, one at a time, leave no more than 66 (review 162: every
    /// one, for good, once flush passes walked the dirty files alone); and repeated open/close
    /// waves prune before `Vec::push` can reallocate so `files` capacity stays bounded (board
    /// 7078).
    #[test]
    fn files_gone_are_pruned_as_more_open() {
        let dir = MemDisk::new();
        let cache = PageCache::without_flusher(Options::default());
        for at in 0..1000 {
            drop(Cached::new(dir.create(&format!("f{at}"), true).unwrap(), &cache).unwrap());
        }
        assert!(cache.files.lock().unwrap().len() <= 66, "{}", cache.files.lock().unwrap().len());
        // Board 7078: repeated waves of 100 live files must not grow `files` capacity across
        // identical waves, even without calling `write_back_all()` between waves.
        let mut wave_cap = None;
        for round in 0..5 {
            let open: Vec<_> = (0..100)
                .map(|at| {
                    Cached::new(dir.create(&format!("w{round}-{at}"), true).unwrap(), &cache)
                        .unwrap()
                })
                .collect();
            drop(open);
            let cap = cache.files.lock().unwrap().capacity();
            if let Some(prev) = wave_cap {
                assert_eq!(
                    cap, prev,
                    "files Vec capacity grew across identical waves on round {round}"
                );
            } else {
                wave_cap = Some(cap);
            }
        }
        // Review 498 #3125: holding a Vec nearly full (e.g. 511 live with cap 512) and repeatedly
        // opening/closing a transient file without cache sweeps must grow capacity once to restore
        // headroom rather than rescanning all entries on every transient open.
        let full_cache = PageCache::without_flusher(Options::default());
        let held: Vec<_> = (0..511)
            .map(|at| {
                Cached::new(dir.create(&format!("held-{at}"), true).unwrap(), &full_cache).unwrap()
            })
            .collect();
        assert_eq!(full_cache.files.lock().unwrap().capacity(), 512);
        for at in 0..100 {
            drop(Cached::new(dir.create(&format!("tr-{at}"), true).unwrap(), &full_cache).unwrap());
        }
        let (len, cap) = {
            let files = full_cache.files.lock().unwrap();
            (files.len(), files.capacity())
        };
        assert!(cap >= 1024, "expected headroom reserve past 512, got cap={cap}");
        assert!(
            len > 512,
            "expected transient opens after headroom reserve to push without rescanning every open, got len={len}"
        );
        drop(held);
    }

    /// Sized to a governor's room, the cache's bounds are a tenth, a fifth and all of it, the first
    /// two none below what it was made with (TASK-433.8); sized down again, those two go back to
    /// them, and what it holds at most is the room, though below what it was made with (board
    /// 6001).
    #[test]
    fn caches_size_to_the_room_a_governor_leaves() {
        let cache = PageCache::without_flusher(Options::default());
        let made = Options::default();
        cache.size_to(4 << 30);
        let sized = cache.options();
        assert_eq!(
            (sized.background, sized.hard, sized.most, sized.expire),
            ((4 << 30) / 10, (4 << 30) / 5, 4 << 30, made.expire)
        );
        cache.size_to(64 << 20);
        let sized = cache.options();
        assert_eq!(
            (sized.background, sized.hard, sized.most),
            (made.background, made.hard, 64 << 20)
        );
    }

    /// A range written behind is written back by the flusher, ahead of any threshold or expiry,
    /// waiting for none of it: the rest of the file stays dirty (TASK-433.8).
    #[test]
    fn ranges_written_behind_are_written_back_by_the_flusher() {
        let dir = MemDisk::new();
        let cache = cache(Options { expire: Duration::from_secs(3600), ..Options::default() });
        let file = Cached::new(dir.create("f", true).unwrap(), &cache).unwrap();
        let data = pattern(9, 2 * PAGE as usize);
        file.write_at(&data, 0).unwrap();
        file.write_behind(0, PAGE).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while cache.usage().dirty > PAGE && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(cache.usage().dirty, PAGE);
        let mut under = vec![1; 2 * PAGE as usize];
        file.file().read_at(&mut under, 0).unwrap();
        assert_eq!(&under[..PAGE as usize], &data[..PAGE as usize]);
        assert_eq!(&under[PAGE as usize..], &vec![0; PAGE as usize][..], "the rest unwritten");
    }

    /// A file's pages dropped, the dirty ones unwritten, as a removed file's are.
    #[test]
    fn cancelled_pages_are_never_written() {
        let dir = MemDisk::new();
        let cache = cache(Options { expire: Duration::from_secs(3600), ..Options::default() });
        let file = Cached::new(dir.create("f", true).unwrap(), &cache).unwrap();
        file.write_at(&pattern(8, PAGE as usize), 0).unwrap();
        file.cancel();
        let usage = cache.usage();
        assert_eq!((usage.held, usage.dirty, usage.writing), (0, 0, 0));
        file.sync().unwrap();
        let mut under = vec![1; PAGE as usize];
        file.file().read_at(&mut under, 0).unwrap();
        assert_eq!(under, vec![0; PAGE as usize]);
    }

    /// Board 11675: when write-back fails on a disk-backed file and `Cached::cancel` drops its
    /// last dirty pages, `drop_pages` must clear `pages.failing` and decrement `failing_disks`
    /// back to 0 immediately rather than leaving the disk stuck failing until `Shared::drop`.
    #[test]
    fn cancel_clears_failing_disk_state() {
        struct FailingWriteFile;
        impl File for FailingWriteFile {
            fn read_at(&self, buf: &mut [u8], _offset: u64) -> io::Result<()> {
                buf.fill(0);
                Ok(())
            }
            fn write_at(&self, _buf: &[u8], _offset: u64) -> io::Result<()> {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
            fn size(&self) -> io::Result<u64> {
                Ok(0)
            }
            fn sync(&self) -> io::Result<()> {
                Ok(())
            }
        }

        let disk =
            bucket_cell::host_disk::HostDisk::in_memory(bucket_cell::host_disk::Sample::default);
        let cache = cache(Options { expire: Duration::from_secs(3600), ..Options::default() });
        let file = Cached::on_disk(FailingWriteFile, &cache, Some(disk)).unwrap();
        file.write_at(&pattern(9, PAGE as usize), 0).unwrap();
        assert!(file.write_back_whole().is_err(), "write-back must fail with EIO");
        assert_eq!(cache.failing_disks.lock().unwrap().len(), 1);
        assert!(file.shared.failing().is_some());
        assert_eq!(cache.stuck.load(Ordering::Relaxed), PAGE);

        file.cancel();
        assert!(
            cache.failing_disks.lock().unwrap().is_empty(),
            "cancel() must clear failing_disks while file is still open (board 11675)"
        );
        assert!(file.shared.failing().is_none());
        assert_eq!(cache.usage().dirty, 0);
        assert_eq!(cache.stuck.load(Ordering::Relaxed), 0);

        drop(file);
        assert!(cache.failing_disks.lock().unwrap().is_empty());
    }

    /// Writes from many threads, synced as they go, each read back as written, the file holding
    /// all of it once synced: writers going on while write-backs are in flight.
    #[test]
    fn concurrent_writes_and_syncs_keep_every_write() {
        let dir = MemDisk::new();
        let cache = cache(Options { background: 4 * PAGE, hard: 16 * PAGE, ..Options::default() });
        let file = Cached::new(dir.create("f", true).unwrap(), &cache).unwrap();
        std::thread::scope(|scope| {
            for thread in 0..4u64 {
                let file = file.clone();
                scope.spawn(move || {
                    for round in 0..50u64 {
                        let at = (thread * 50 + round) * PAGE;
                        let data = pattern((thread * 7 + round) as u8, PAGE as usize);
                        file.write_at(&data, at).unwrap();
                        if round % 10 == 0 {
                            file.sync().unwrap();
                        }
                    }
                });
            }
        });
        file.sync().unwrap();
        for thread in 0..4u64 {
            for round in 0..50u64 {
                let at = (thread * 50 + round) * PAGE;
                let mut under = vec![0; PAGE as usize];
                file.file().read_at(&mut under, at).unwrap();
                assert_eq!(under, pattern((thread * 7 + round) as u8, PAGE as usize), "at {at}");
            }
        }
        assert_eq!(cache.usage().dirty, 0);
    }

    /// A file whose keys change as they are read, as a file other threads use and write does
    /// while the cache orders its files: each read of either key, its own or another file's,
    /// changes every file's, to one that orders the files anew, as no file's use or write since
    /// can be ruled out (TASK-493). Counts what the cache asks of it.
    struct Shifting {
        reads: Arc<AtomicU64>,
        since: Instant,
        asked: AtomicU64,
    }

    impl Paged for Shifting {
        fn used(&self) -> u64 {
            self.read()
        }

        fn dirtied(&self) -> Option<Instant> {
            Some(self.since + Duration::from_nanos(self.read() >> 4))
        }

        fn write_back(&self, _most: u64) -> io::Result<()> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn write_range(&self, _range: Range<u64>) -> io::Result<()> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn evict_clean(&self) {
            self.asked.fetch_add(1, Ordering::Relaxed);
        }

        fn write_back_all(&self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Shifting {
        /// A key as of this read: the read's number, scrambled (splitmix64's finish).
        fn read(&self) -> u64 {
            let mut key = self.reads.fetch_add(1, Ordering::Relaxed);
            key = (key ^ (key >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            key = (key ^ (key >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            key ^ (key >> 31)
        }
    }

    /// `count` [`Shifting`] files, held by the caller, in `cache`.
    fn shifting(cache: &PageCache, count: usize) -> Vec<Arc<Shifting>> {
        let (reads, since) = (Arc::new(AtomicU64::new(0)), Instant::now());
        let files: Vec<Arc<Shifting>> = (0..count)
            .map(|_| {
                let file = Shifting { reads: reads.clone(), since, asked: AtomicU64::new(0) };
                Arc::new(file)
            })
            .collect();
        for file in &files {
            let paged: Arc<dyn Paged> = file.clone();
            cache.files.lock().unwrap().push(Arc::downgrade(&paged));
            cache.list_dirty(cache.next_file_id(), Arc::downgrade(&paged));
        }
        files
    }

    /// Each file asked once, as many times as the cache went through them.
    fn asked_each(files: &[Arc<Shifting>], times: u64) {
        for (at, file) in files.iter().enumerate() {
            assert_eq!(file.asked.load(Ordering::Relaxed), times, "file {at}");
        }
    }

    /// Eviction, writers' write-back and the flusher order the files by keys other threads change
    /// as they go: each by its key as it was once, not as each comparison finds it, which is no
    /// order at all, and a sort given none panics (Rust's "user-provided comparison function does
    /// not correctly implement a total order"), as the flusher did on the test host, dying
    /// (TASK-493).
    #[test]
    fn files_ordered_by_keys_changing_as_they_are_read() {
        for count in 0..=256 {
            let cache = PageCache::without_flusher(Options::default());
            let files = shifting(&cache, count);
            cache.held.store(u64::MAX / 2, Ordering::Relaxed);
            cache.evict_to(0);
            asked_each(&files, 1);
            cache.dirty.store(u64::MAX / 2, Ordering::Relaxed);
            cache.write_back_to(0);
            asked_each(&files, 2);
            cache.flush_pass(Instant::now());
            asked_each(&files, 3);
        }
    }

    /// A file whose pages panic the cache as it looks at them: a bug the flusher's pass runs into.
    struct Panicking;

    impl Paged for Panicking {
        fn used(&self) -> u64 {
            0
        }

        fn dirtied(&self) -> Option<Instant> {
            panic!("a bug in a file's pages, as a test's");
        }

        fn write_back(&self, _most: u64) -> io::Result<()> {
            Ok(())
        }

        fn write_range(&self, _range: Range<u64>) -> io::Result<()> {
            Ok(())
        }

        fn evict_clean(&self) {}

        fn write_back_all(&self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A cache whose flusher was woken to a [`Panicking`] file, and the file, which the caller
    /// holds.
    fn flusher_panicking() -> (Arc<PageCache>, Arc<dyn Paged>) {
        let cache = cache(Options { expire: Duration::from_secs(3600), ..Options::default() });
        let file: Arc<dyn Paged> = Arc::new(Panicking);
        cache.files.lock().unwrap().push(Arc::downgrade(&file));
        cache.list_dirty(cache.next_file_id(), Arc::downgrade(&file));
        cache.wake();
        (cache, file)
    }

    /// Whether `cache`'s flusher died within 10 s.
    fn died_within(cache: &PageCache) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cache.flusher_died() && Instant::now() < deadline {
            std::thread::yield_now();
        }
        cache.flusher_died()
    }

    /// A flusher a panic unwinds says it died, where nothing aborts the process: the cache knows
    /// it, and a writer held back at its bound panics, as nothing would write back for it, rather
    /// than wait for good, as it did, the flusher dead and none knowing (TASK-493).
    #[test]
    fn a_dead_flusher_is_known_and_holds_no_writer_for_good() {
        let (cache, _file) = flusher_panicking();
        assert!(died_within(&cache), "the flusher died unsaid");
        cache.dirty.store(cache.hard() + 1, Ordering::Relaxed);
        let held =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cache.throttle(|| None)))
                .unwrap_err();
        let said = (held.downcast_ref::<&str>().copied())
            .or_else(|| held.downcast_ref::<String>().map(String::as_str));
        assert_eq!(
            said,
            Some(
                "the page cache's flusher died: nothing writes back for a writer held at its bound"
            )
        );
        cache.dirty.store(0, Ordering::Relaxed);
    }

    /// cladefs: a writer held back past [`Options::hard`] dirty is a flush stall, counted with how
    /// long it waited, which the daemon's metrics say (board 8565); one let through, as under the
    /// bound, none. The writer here waits until the second look at its disk finds it failing.
    #[test]
    fn writers_held_back_are_stalls_counted_with_their_time() {
        let cache = cache(Options { background: PAGE, hard: 2 * PAGE, ..Options::default() });
        cache.throttle(|| None).unwrap();
        assert_eq!((cache.usage().stalls, cache.usage().stalled_ns), (0, 0), "none held");
        cache.dirty.store(cache.hard() + 1, Ordering::Relaxed);
        let looks = AtomicU64::new(0);
        std::thread::scope(|scope| {
            let held = scope.spawn(|| {
                let failing = || match looks.fetch_add(1, Ordering::Relaxed) {
                    0 => None,
                    _ => Some(io::Error::other("its disk failing")),
                };
                cache.throttle(failing)
            });
            // Woken again and again until it gives up, its second look.
            while !held.is_finished() {
                cache.drained();
                std::thread::yield_now();
            }
            assert_eq!(held.join().unwrap().unwrap_err().to_string(), "its disk failing");
        });
        let usage = cache.usage();
        assert_eq!(usage.stalls, 1);
        assert!(usage.stalled_ns > 0, "{usage:?}");
        cache.dirty.store(0, Ordering::Relaxed);
    }

    /// What [`child_flusher_panics`] does, if its parent sets it.
    const CHILD: &str = "EXTENT_STORE_PAGES_CHILD";

    /// Run by [`a_panic_on_the_flusher_aborts_the_daemon`], in a process of its own: aborting on
    /// panics holding what is shared beyond one cell, as the extent daemon does, its cache's
    /// flusher panicking; it says if the process lived on.
    #[test]
    #[ignore = "run by a_panic_on_the_flusher_aborts_the_daemon, in a process of its own"]
    fn child_flusher_panics() {
        if std::env::var(CHILD).is_err() {
            return;
        }
        crate::shared::abort_on_panics();
        let (cache, _file) = flusher_panicking();
        let died = died_within(&cache);
        println!("LIVED ON, the flusher dead: {died}");
    }

    /// A panic on the flusher aborts the extent daemon, which a panic holding a lock shared beyond
    /// one cell does (TASK-149.24), its log naming the flusher: every cell's files wait on it, and
    /// no cell's halt contains its death, which left the daemon going on with nothing writing back
    /// what was dirty but writers held at the bound (TASK-493).
    #[test]
    fn a_panic_on_the_flusher_aborts_the_daemon() {
        use std::os::unix::process::ExitStatusExt;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "pages::tests::child_flusher_panics", "--ignored", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said =
            String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.signal(), Some(libc::SIGABRT), "{said}");
        assert!(crate::shared::aborted_holding(&said, FLUSHER), "{said}");
        assert!(!said.contains("LIVED ON"), "{said}");
    }

    /// A file whose first write blocks until released, saying when it begins: a stalled disk.
    #[cfg(not(madsim))]
    struct BlockingFile {
        entered: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        wrote: AtomicU64,
    }

    #[cfg(not(madsim))]
    impl BlockingFile {
        /// The file, what says its first write began, and what releases it: a [`ReleaseGuard`]'s.
        fn new() -> (Self, std::sync::mpsc::Receiver<()>, std::sync::mpsc::SyncSender<()>) {
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
            let file = Self {
                entered: Mutex::new(Some(entered_tx)),
                release: Mutex::new(release_rx),
                wrote: AtomicU64::new(0),
            };
            (file, entered_rx, release_tx)
        }
    }

    #[cfg(not(madsim))]
    impl File for BlockingFile {
        fn read_at(&self, buf: &mut [u8], _offset: u64) -> io::Result<()> {
            buf.fill(0);
            Ok(())
        }
        fn write_at(&self, buf: &[u8], _offset: u64) -> io::Result<()> {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                tx.send(()).expect("the test waits for the write to begin");
            }
            // Released, or the test gone: either way the write goes on.
            let _ = self.release.lock().unwrap().recv();
            self.wrote.fetch_add(buf.len() as u64, Ordering::Relaxed);
            Ok(())
        }
        fn size(&self) -> io::Result<u64> {
            Ok(0)
        }
        fn sync(&self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Releases a [`BlockingFile`] once, when told or dropped: declared after the file's opening,
    /// a panic releases the write before the opening's drop waits for it.
    #[cfg(not(madsim))]
    struct ReleaseGuard(Option<std::sync::mpsc::SyncSender<()>>);

    #[cfg(not(madsim))]
    impl ReleaseGuard {
        fn release(&mut self) {
            if let Some(tx) = self.0.take() {
                // The write may have ended already, its receiver gone with its file.
                let _ = tx.send(());
            }
        }
    }

    #[cfg(not(madsim))]
    impl Drop for ReleaseGuard {
        fn drop(&mut self) {
            self.release();
        }
    }

    /// A file that counts what is written to it.
    #[cfg(not(madsim))]
    struct CountingFile {
        wrote: Arc<AtomicU64>,
    }

    #[cfg(not(madsim))]
    impl File for CountingFile {
        fn read_at(&self, buf: &mut [u8], _offset: u64) -> io::Result<()> {
            buf.fill(0);
            Ok(())
        }
        fn write_at(&self, buf: &[u8], _offset: u64) -> io::Result<()> {
            self.wrote.fetch_add(buf.len() as u64, Ordering::Relaxed);
            Ok(())
        }
        fn size(&self) -> io::Result<u64> {
            Ok(0)
        }
        fn sync(&self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A flusher's pass blocked on its own disk's write-back keeps no other disk's file open: a
    /// file closed meanwhile goes with its last opening, there and then, its pages and its disk's
    /// share of the budget with it (board 13570). Before, the pass held every file it had yet to
    /// reach until it ended, a stalled disk pinning other disks' closed files.
    #[cfg(not(madsim))]
    #[test]
    fn stalled_pass_keeps_no_other_file_open() {
        let disk_a =
            bucket_cell::host_disk::HostDisk::in_memory(bucket_cell::host_disk::Sample::default);
        let disk_b =
            bucket_cell::host_disk::HostDisk::in_memory(bucket_cell::host_disk::Sample::default);
        // Each of the two disks' background share is two pages.
        let cache = cache(Options {
            background: 4 * PAGE,
            hard: 1 << 30,
            expire: Duration::from_secs(3600),
            ..Options::default()
        });
        let (blocking, entered, release) = BlockingFile::new();
        let file_a = Cached::on_disk(blocking, &cache, Some(disk_a)).unwrap();
        let mut release = ReleaseGuard(Some(release));
        let file_b = Cached::on_disk(
            CountingFile { wrote: Arc::new(AtomicU64::new(0)) },
            &cache,
            Some(disk_b),
        )
        .unwrap();
        let b = Arc::downgrade(&file_b.shared);
        assert_eq!(cache.active_disks.load(Ordering::Acquire), 2);
        // Dirtied after `file_a`, `file_b` comes after it in a pass, which goes oldest first. Each
        // under its disk's share: no flusher is woken, disk B's never.
        file_a.write_at(&[1; PAGE as usize], 0).unwrap();
        file_b.write_at(&[2; PAGE as usize], 0).unwrap();
        // Past disk A's share: its flusher's pass goes through the cache's files, and blocks
        // writing back `file_a`'s, `file_b` still to come.
        file_a.write_at(&[1; 2 * PAGE as usize], PAGE).unwrap();
        entered.recv_timeout(Duration::from_secs(5)).expect("disk A's flusher writes back");
        // Written back as it closes, on this thread, disk A's stall no matter.
        drop(file_b);
        assert_eq!(b.strong_count(), 0, "disk A's stalled pass holds disk B's closed file");
        assert_eq!(cache.active_disks.load(Ordering::Acquire), 1);
        release.release();
        drop(file_a);
        cache.await_active_disks(0);
    }

    /// Two distinct `HostDisk`s get independent flusher threads: a blocked write on disk A must not
    /// stall write-back on disk B.
    #[cfg(not(madsim))]
    #[test]
    fn two_disks_flush_concurrently() {
        use std::sync::mpsc;

        let disk_a =
            bucket_cell::host_disk::HostDisk::in_memory(bucket_cell::host_disk::Sample::default);
        let disk_b =
            bucket_cell::host_disk::HostDisk::in_memory(bucket_cell::host_disk::Sample::default);
        assert!(!Arc::ptr_eq(&disk_a, &disk_b));

        let cache = cache(Options {
            background: PAGE,
            hard: 2 * PAGE,
            expire: Duration::from_secs(3600),
            ..Options::default()
        });
        let (blocking, entered_rx, release_tx) = BlockingFile::new();
        let file_a = Cached::on_disk(blocking, &cache, Some(disk_a.clone())).unwrap();
        // Declared after `file_a` so any early panic releases disk A's gate before `file_a` drops.
        let mut release_guard = ReleaseGuard(Some(release_tx));
        let file_a2 = Cached::on_disk(
            CountingFile { wrote: Arc::new(AtomicU64::new(0)) },
            &cache,
            Some(disk_a),
        )
        .unwrap();
        let flusher_a = file_a2.shared.flusher.clone().unwrap();
        let wrote_b = Arc::new(AtomicU64::new(0));
        let file_b =
            Cached::on_disk(CountingFile { wrote: wrote_b.clone() }, &cache, Some(disk_b)).unwrap();
        assert_eq!(cache.active_disks.load(Ordering::Acquire), 2);

        // Dirty 3 * PAGE on disk A (> global `hard = 2 * PAGE` and > per-disk `disk_hard = PAGE`)
        // in one write and block disk A's flusher inside `write_at`.
        file_a.write_at(&vec![1u8; (3 * PAGE) as usize], 0).unwrap();
        file_a.write_behind(0, 3 * PAGE).unwrap();
        // Wait until disk A's flusher is blocked inside write_at.
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            cache.usage().dirty > cache.hard(),
            "disk A must exceed global hard while blocked in flight"
        );

        // Foreground writes on healthy disk B must still complete and flush via disk B's flusher
        // without hanging on disk A's stalled write-back (board 11939). Run them on a worker so a
        // regression fails the timeout instead of deadlocking the test thread.
        let (b_done_tx, b_done_rx) = mpsc::sync_channel(1);
        let b_thread = std::thread::spawn(move || {
            for i in 0..4u64 {
                file_b.write_at(&vec![2u8; PAGE as usize], i * PAGE).unwrap();
                file_b.write_behind(i * PAGE, PAGE).unwrap();
            }
            let _ = b_done_tx.send(());
            file_b
        });
        b_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("disk B foreground writes must not hang while disk A is blocked past hard");
        let file_b = b_thread.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while wrote_b.load(Ordering::Relaxed) < 4 * PAGE && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            wrote_b.load(Ordering::Relaxed),
            4 * PAGE,
            "disk B flusher must finish while disk A is blocked past hard"
        );

        // Meanwhile, a second writer on stalled disk A must enter throttle_for's wait on disk A and
        // record its own stall once disk A drains.
        let stalls_before_a2 = cache.usage().stalls;
        let a2_done = Arc::new(AtomicBool::new(false));
        let a2_done_bg = a2_done.clone();
        let a2_thread = std::thread::spawn(move || {
            file_a2.write_at(&vec![3u8; PAGE as usize], 0).unwrap();
            a2_done_bg.store(true, Ordering::Release);
            file_a2
        });
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while flusher_a.waiters.load(Ordering::Acquire) == 0
            && !a2_done.load(Ordering::Acquire)
            && Instant::now() < wait_deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            flusher_a.waiters.load(Ordering::Acquire) >= 1 && !a2_done.load(Ordering::Acquire),
            "writer on stalled disk A must be waiting inside throttle_for before disk A drains"
        );
        release_guard.release();
        let file_a2 = a2_thread.join().unwrap();
        assert!(
            cache.usage().stalls > stalls_before_a2,
            "stalled disk A writer must record a stall of its own"
        );

        // Dropping all files on disk B returns its budget share, and opening a Default file
        // alongside disk A counts both toward active_disks. A flusher's pass may hold a file it is
        // at a moment past its last opening's drop, the file then going on the flusher's thread
        // (board 13570): each count after a drop is awaited, as the file's drop says it.
        drop(file_b);
        cache.await_active_disks(1);
        let file_default =
            Cached::new(CountingFile { wrote: Arc::new(AtomicU64::new(0)) }, &cache).unwrap();
        assert_eq!(cache.active_disks.load(Ordering::Acquire), 2);
        assert_eq!(cache.disk_hard(), PAGE);
        drop(file_default);
        cache.await_active_disks(1);
        assert_eq!(cache.disk_hard(), 2 * PAGE);
        drop(file_a2);
        drop(file_a);
        cache.await_active_disks(0);

        // Inline caches without flushers must not register virtual disks in `flushers`.
        let inline = PageCache::without_flusher(Options::default());
        for _ in 0..4 {
            let d = bucket_cell::host_disk::HostDisk::in_memory(
                bucket_cell::host_disk::Sample::default,
            );
            let f = Cached::on_disk(
                CountingFile { wrote: Arc::new(AtomicU64::new(0)) },
                &inline,
                Some(d),
            )
            .unwrap();
            drop(f);
        }
        assert!(
            inline.flushers.lock().unwrap().is_empty(),
            "inline caches must not retain virtual disk registrations"
        );

        // Repeated HostDisk creation/drop on the same filesystem reuses one Device flusher entry
        // rather than leaking a new flusher thread each time. Device flushers alone: disk A's and
        // B's virtual ones go on their own threads, now or later, as their disks went.
        let dir = tempfile::tempdir().unwrap();
        let devices = || {
            let flushers = cache.flushers.lock().unwrap();
            flushers.keys().filter(|key| matches!(key, DiskKey::Device(_))).count()
        };
        let before = devices();
        for _ in 0..8 {
            let host = bucket_cell::Host::new();
            let disk = bucket_cell::host_disk::HostDisk::of_on(&host, dir.path()).unwrap();
            let f = Cached::on_disk(
                CountingFile { wrote: Arc::new(AtomicU64::new(0)) },
                &cache,
                Some(disk),
            )
            .unwrap();
            drop(f);
        }
        assert_eq!(
            devices(),
            before + 1,
            "recreating HostDisk on the same st_dev must reuse one flusher"
        );
    }

    #[cfg(not(madsim))]
    #[test]
    fn clean_range_write_back_does_not_block_on_other_range_writeback() {
        use std::sync::mpsc;

        struct GateFile {
            inner: crate::mem::MemDiskFile,
            gate_offset: u64,
            entered: Mutex<Option<mpsc::Sender<()>>>,
            release: Mutex<Option<mpsc::Receiver<()>>>,
        }

        impl File for GateFile {
            fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
                self.inner.read_at(buf, offset)
            }
            fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
                if offset == self.gate_offset {
                    if let Some(tx) = self.entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.release.lock().unwrap().take() {
                        let _ = rx.recv();
                    }
                }
                self.inner.write_at(buf, offset)
            }
            fn size(&self) -> io::Result<u64> {
                self.inner.size()
            }
            fn sync(&self) -> io::Result<()> {
                self.inner.sync()
            }
        }

        let disk = MemDisk::new();
        let inner = disk.create("gated", true).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let cache = PageCache::without_flusher(Options::default());
        let file = Arc::new(
            Cached::new(
                GateFile {
                    inner,
                    gate_offset: 4 * PAGE,
                    entered: Mutex::new(Some(entered_tx)),
                    release: Mutex::new(Some(release_rx)),
                },
                &cache,
            )
            .unwrap(),
        );
        // Write and flush pages 0..2 so they are clean and `first_dirty` advances past them.
        file.write_at(&pattern(1, 2 * PAGE as usize), 0).unwrap();
        file.write_back(0, 2 * PAGE).unwrap();
        // Dirty page 4 and start a write-back that blocks inside the underlying file.
        file.write_at(&pattern(2, PAGE as usize), 4 * PAGE).unwrap();
        let writer = Arc::clone(&file);
        let handle = std::thread::spawn(move || writer.write_back(4 * PAGE, PAGE).unwrap());
        entered_rx.recv_timeout(Duration::from_secs(5)).expect("write-back entered gate");

        // Waiting for the already-clean range 0..2*PAGE must return immediately without waiting for
        // the exclusive `writeback()` lock held by page 4's write-back.
        let (done_tx, done_rx) = mpsc::channel();
        let clean_waiter = Arc::clone(&file);
        let clean_handle = std::thread::spawn(move || {
            clean_waiter.write_back(0, 2 * PAGE).unwrap();
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("clean-range write_back must not block on unrelated active write-back");
        clean_handle.join().unwrap();

        let _ = release_tx.send(());
        handle.join().unwrap();
    }

    #[test]
    fn first_dirty_tracks_redirty_and_out_of_order_writes() {
        let disk = MemDisk::new();
        let cache = PageCache::without_flusher(Options::default());
        let file = Cached::new(disk.create("floor", true).unwrap(), &cache).unwrap();

        // Dirty pages 0..4, flush 0..2 -> first_dirty advances to 2.
        file.write_at(&pattern(10, 4 * PAGE as usize), 0).unwrap();
        file.write_back(0, 2 * PAGE).unwrap();
        assert_eq!(file.shared.pages().first_dirty, 2);

        // Redirty page 0 -> first_dirty drops back to 0.
        file.write_at(&pattern(20, PAGE as usize), 0).unwrap();
        assert_eq!(file.shared.pages().first_dirty, 0);

        // Sync flushes both page 0 and pages 2..4 -> first_dirty resets to u64::MAX.
        file.sync().unwrap();
        assert_eq!(file.shared.pages().first_dirty, u64::MAX);
        assert_eq!(cache.usage().dirty, 0);

        // Verify all bytes landed on the backing file.
        let mut out = vec![0u8; 4 * PAGE as usize];
        file.file().read_at(&mut out, 0).unwrap();
        assert_eq!(&out[..PAGE as usize], &pattern(20, PAGE as usize)[..]);
        assert_eq!(&out[PAGE as usize..], &pattern(10, 4 * PAGE as usize)[PAGE as usize..]);
    }

    #[test]
    fn pop_begun_bounds_oversized_entries_and_coalesces_up_to_chunk() {
        let disk = MemDisk::new();
        let cache = PageCache::without_flusher(Options::default());
        let file = Cached::new(disk.create("flusher_bound", true).unwrap(), &cache).unwrap();
        let paged: Arc<dyn Paged> = file.shared.clone();
        let flusher = DiskFlusher::default();
        {
            let mut begun = flusher.begun.lock().unwrap();
            // Oversized 2.5 * CHUNK entry must split into CHUNK-sized slices.
            begun.push_back((Arc::downgrade(&paged), 0..2 * CHUNK + CHUNK / 2));
            // Adjacent 256 KiB entries must coalesce up to CHUNK, leaving the excess queued.
            let base = 4 * CHUNK;
            for i in 0..6u64 {
                begun.push_back((
                    Arc::downgrade(&paged),
                    base + i * (CHUNK / 4)..base + (i + 1) * (CHUNK / 4),
                ));
            }
        }
        assert_eq!(flusher.pop_begun().map(|(_, r)| r), Some(0..CHUNK));
        assert_eq!(flusher.pop_begun().map(|(_, r)| r), Some(CHUNK..2 * CHUNK));
        assert_eq!(flusher.pop_begun().map(|(_, r)| r), Some(2 * CHUNK..2 * CHUNK + CHUNK / 2));
        assert_eq!(flusher.pop_begun().map(|(_, r)| r), Some(4 * CHUNK..5 * CHUNK));
        assert_eq!(flusher.pop_begun().map(|(_, r)| r), Some(5 * CHUNK..5 * CHUNK + CHUNK / 2));
        assert!(flusher.pop_begun().is_none());
    }

    #[test]
    fn flush_pass_writes_expired_file_behind_unexpired_lower_order_file() {
        let disk = MemDisk::new();
        let expire = Duration::from_secs(10);
        let cache = PageCache::without_flusher(Options { expire, ..Options::default() });
        let fresh = Cached::new(disk.create("fresh", true).unwrap(), &cache).unwrap();
        let expired = Cached::new(disk.create("expired", true).unwrap(), &cache).unwrap();

        fresh.write_at(&pattern(1, PAGE as usize), 0).unwrap();
        expired.write_at(&pattern(2, PAGE as usize), 0).unwrap();

        // Simulate `fresh` holding a lower logical dirty order than `expired` while having a
        // newer `Instant` (review 449 #2870): `flush_pass` must still write back `expired`.
        let now = Instant::now() + expire + Duration::from_secs(1);
        fresh.shared.pages().dirtied = Some((now, 1));
        expired.shared.pages().dirtied = Some((now - expire - Duration::from_millis(1), 2));

        cache.flush_pass(now);

        assert_eq!(
            expired.shared.pages().dirty_pages,
            0,
            "expired file must be written back even when a lower-order file is unexpired"
        );
        assert_eq!(
            fresh.shared.pages().dirty_pages,
            1,
            "unexpired file below background threshold remains dirty"
        );
    }

    #[test]
    fn aligned_and_unaligned_writes_share_dirty_order() {
        let disk = MemDisk::new();
        let cache = PageCache::without_flusher(Options::default());
        let scratch = Cached::new(disk.create("scratch", true).unwrap(), &cache).unwrap();
        let aligned_first =
            Cached::new(disk.create("aligned_first", true).unwrap(), &cache).unwrap();
        let unaligned_second =
            Cached::new(disk.create("unaligned_second", true).unwrap(), &cache).unwrap();

        // Advance `cache.writes` far past `cache.dirty_order` via repeated overwrites on `scratch`,
        // then sync `scratch` clean.
        for i in 0..50u8 {
            scratch.write_at(&pattern(i, PAGE as usize), 0).unwrap();
        }
        scratch.sync().unwrap();

        // First dirty `aligned_first` through the page-aligned fast path, then dirty
        // `unaligned_second` through the general unaligned path (review 454 #2905).
        aligned_first.write_at(&pattern(1, PAGE as usize), 0).unwrap();
        unaligned_second.write_at(&[9u8; 7], 3).unwrap();

        let first_order = aligned_first.shared.pages().dirtied.unwrap().1;
        let second_order = unaligned_second.shared.pages().dirtied.unwrap().1;
        assert!(
            first_order < second_order,
            "aligned write dirty_order ({first_order}) must precede later unaligned write ({second_order})"
        );

        let ordered: Vec<_> = cache.dirty_files_by_age().collect();
        assert_eq!(ordered.len(), 2);
        assert!(
            Arc::ptr_eq(&ordered[0], &(aligned_first.shared.clone() as Arc<dyn Paged>)),
            "older aligned-dirtied file must flush before newer unaligned-dirtied file"
        );
    }
}
