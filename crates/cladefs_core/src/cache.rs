// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The process's cache of sealed extents (`crate::extents`), in part slabs of physical memory
//! (`crate::slabs`, doc-26).
//!
//! A sealed extent is cached once, keyed by its ID and the arena its parts are of, which every cell
//! and window in the process shares: a table of its parts ([`CachedExtent`]), each read in from a
//! cell that holds the extent as it is first read or mapped, a part (`extent_frame::PART`) at a
//! time, into a slab of its own (or a run of a small slab's pages, for a part shorter), on the
//! pager's threads, and evicted, its extents asked for longest ago first, as memory runs out
//! (`slabs::relieve_with`) or the daemon is asked to give memory back. Windows map its pages
//! read-only: one copy of each page, whichever cell or fork maps it, as an extent never changes
//! once sealed, its ID its cell's to write once, which the cell keeps to (TASK-79.6).
//!
//! A part's slot owns its slab while it is present. An eviction moves the slab out of the slot
//! into an [`Eviction`] of its own, leaving a token behind that holds no memory, unmaps it from
//! each window on the extent's window set, then alone frees it: so no eviction frees a slab
//! another holds, whose unmaps that other has yet to send (TASK-560, board 2516; spec rule
//! ownTokens). Freed, a slab staged to VM processes waits in quarantine for them
//! (`slabs::quarantine_with`, TASK-79.9). An extent's windows are a set, each window on it once
//! however often it maps the extent (TASK-602, board 2600; spec rule registerOnce).
//!
//! An extent the default arena holds is that one copy for a tenant's cell too, as every VM
//! process may read the default arena; and one a tenant's arena holds that a cell reads into the
//! default arena, as a public base's extent its publisher's cell had read, moves there: its parts
//! copied from slab to slab in the kernel, rather than paged in again, and evicted from the
//! tenant's (TASK-234).

use crate::bucket::Followed;
use crate::dax::{Origin, Present, Source, Window};
use crate::error::{Errno, Result};
use crate::open_cell::PublicReach;
use crate::pages::{ArenaId, page_size};
use crate::slabs::{self, PartSlab, PhysLocation};
use crate::stats::{self, Counter};
use bucket_cell::trace;
use futures::future::BoxFuture;
use local_cell::shared::SharedLock;
use local_cell::{HostDir, LocalCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use storage_device::ExtentId;
use storage_device::NoExtent;

/// Ordering key for a resident cached extent in [`EvictionIndex`] (board 12315): unmapped extents
/// before mapped (`CachedExtent::eviction_order`), then least-recently-used (`CachedExtent::used`),
/// tie-broken by each `CachedExtent`'s unique `eviction_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EvictionKey {
    mapped: bool,
    used: u64,
    id: u64,
}

struct EvictionEntry {
    key: EvictionKey,
    arena: ArenaId,
    /// Held weakly so [`ExtentCache::entries`] and [`let_go_least_used`] still observe
    /// `Arc::strong_count == 1` for idle cached extents.
    extent: Weak<CachedExtent>,
}

/// Ordered index of resident (`present > 0`) cached extents for O(log N) relief eviction
/// (board 12315). Protected by a pure leaf lock (`ExtentCache::eviction`) that never acquires any
/// other lock and never drops an `Arc<CachedExtent>` while held.
///
/// `CachedExtent::used()` stays lock-free (two relaxed atomics); `pop_next` lazily re-keys an
/// extent if its `used` timestamp advanced since it was indexed (bounded to at most one re-key per
/// extent per pop via the entry `cutoff` clock).
#[derive(Default)]
struct EvictionIndex {
    global: BTreeSet<EvictionKey>,
    by_arena: HashMap<ArenaId, BTreeSet<EvictionKey>>,
    entries: HashMap<u64, EvictionEntry>,
}

impl EvictionIndex {
    fn upsert(
        &mut self,
        id: u64,
        arena: ArenaId,
        mapped: bool,
        used: u64,
        extent: Weak<CachedExtent>,
    ) {
        let key = EvictionKey { mapped, used, id };
        if let Some(old) = self.entries.get_mut(&id) {
            if old.key == key && old.arena == arena {
                old.extent = extent;
                return;
            }
            self.global.remove(&old.key);
            if let Some(set) = self.by_arena.get_mut(&old.arena) {
                set.remove(&old.key);
                if set.is_empty() {
                    self.by_arena.remove(&old.arena);
                }
            }
            old.key = key;
            old.arena = arena;
            old.extent = extent;
        } else {
            self.entries.insert(id, EvictionEntry { key, arena, extent });
        }
        self.global.insert(key);
        self.by_arena.entry(arena).or_default().insert(key);
    }

    fn set_mapped(&mut self, id: u64, mapped: bool, used: u64) {
        let Some(entry) = self.entries.get_mut(&id) else { return };
        let key = EvictionKey { mapped, used, id };
        if entry.key == key {
            return;
        }
        self.global.remove(&entry.key);
        if let Some(set) = self.by_arena.get_mut(&entry.arena) {
            set.remove(&entry.key);
            set.insert(key);
        }
        entry.key = key;
        self.global.insert(key);
    }

    fn remove(&mut self, id: u64) {
        let Some(entry) = self.entries.remove(&id) else { return };
        self.global.remove(&entry.key);
        if let Some(set) = self.by_arena.get_mut(&entry.arena) {
            set.remove(&entry.key);
            if set.is_empty() {
                self.by_arena.remove(&entry.arena);
            }
        }
    }

    /// Pops the next eviction candidate in `(mapped, used)` order for `arena` (or any arena when
    /// `None`). Any upgraded `Arc<CachedExtent>` that is discarded (already evicted or lazily
    /// re-keyed) is pushed to `deferred_drops` so the caller drops it *after* releasing the
    /// index lock, preserving leaf-lock ordering and preventing `CachedExtent::drop` recursion.
    fn pop_next(
        &mut self,
        arena: Option<ArenaId>,
        idle_only: bool,
        cutoff: u64,
        deferred_drops: &mut Vec<Arc<CachedExtent>>,
    ) -> Option<Arc<CachedExtent>> {
        loop {
            let key = match arena {
                Some(arena) => *self.by_arena.get(&arena)?.first()?,
                None => *self.global.first()?,
            };
            if idle_only && key.mapped {
                return None;
            }
            let Some(entry) = self.entries.get(&key.id) else {
                self.global.remove(&key);
                if let Some(arena) = arena
                    && let Some(set) = self.by_arena.get_mut(&arena)
                {
                    set.remove(&key);
                    if set.is_empty() {
                        self.by_arena.remove(&arena);
                    }
                }
                continue;
            };
            let entry_arena = entry.arena;
            let Some(extent) = entry.extent.upgrade() else {
                self.remove(key.id);
                continue;
            };
            // Relaxed: a hint; an extent that becomes resident again registers anew.
            if extent.present.load(Ordering::Relaxed) == 0 {
                self.remove(key.id);
                deferred_drops.push(extent);
                continue;
            }
            let actual_mapped = extent.mapped.load(Ordering::Relaxed);
            let actual_used = extent.used.load(Ordering::Relaxed);
            let needs_rekey = (!key.mapped && actual_mapped)
                || (actual_mapped == key.mapped && actual_used > key.used && key.used < cutoff);
            if needs_rekey {
                let new_key = EvictionKey { mapped: actual_mapped, used: actual_used, id: key.id };
                self.global.remove(&key);
                if let Some(set) = self.by_arena.get_mut(&entry_arena) {
                    set.remove(&key);
                    set.insert(new_key);
                }
                self.global.insert(new_key);
                if let Some(entry) = self.entries.get_mut(&key.id) {
                    entry.key = new_key;
                }
                deferred_drops.push(extent);
                continue;
            }
            self.remove(key.id);
            return Some(extent);
        }
    }
}

/// Indexed table of cached extents by `(ArenaId, ExtentId)`, paired with a secondary index of
/// non-default (tenant) arenas currently holding each `ExtentId` so public-hit checks are O(1)
/// and public promotion visits only arenas that actually hold a copy (board 14750, hotbed review
/// 409 #2505).
#[derive(Default)]
struct ExtentsIndex {
    entries: HashMap<(ArenaId, ExtentId), Cached>,
    /// For every `ExtentId` currently cached in at least one non-default (tenant) arena, the exact
    /// set of tenant arenas holding it. Always kept in sync with `entries`.
    tenant_copies: HashMap<ExtentId, BTreeSet<ArenaId>>,
}

impl ExtentsIndex {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn contains_key(&self, key: &(ArenaId, ExtentId)) -> bool {
        self.entries.contains_key(key)
    }

    fn get(&self, key: &(ArenaId, ExtentId)) -> Option<&Cached> {
        self.entries.get(key)
    }

    fn get_mut(&mut self, key: &(ArenaId, ExtentId)) -> Option<&mut Cached> {
        self.entries.get_mut(key)
    }

    fn iter(&self) -> std::collections::hash_map::Iter<'_, (ArenaId, ExtentId), Cached> {
        self.entries.iter()
    }

    fn values(&self) -> std::collections::hash_map::Values<'_, (ArenaId, ExtentId), Cached> {
        self.entries.values()
    }

    #[cfg(test)]
    fn keys(&self) -> std::collections::hash_map::Keys<'_, (ArenaId, ExtentId), Cached> {
        self.entries.keys()
    }

    fn insert(&mut self, key: (ArenaId, ExtentId), value: Cached) -> Option<Cached> {
        let prev = self.entries.insert(key, value);
        if key.0 != ArenaId::DEFAULT && prev.is_none() {
            self.tenant_copies.entry(key.1).or_default().insert(key.0);
        }
        prev
    }

    fn remove(&mut self, key: &(ArenaId, ExtentId)) -> Option<Cached> {
        let removed = self.entries.remove(key)?;
        if key.0 != ArenaId::DEFAULT
            && let Some(arenas) = self.tenant_copies.get_mut(&key.1)
        {
            arenas.remove(&key.0);
            if arenas.is_empty() {
                self.tenant_copies.remove(&key.1);
            }
        }
        Some(removed)
    }

    /// Removes and returns every entry belonging to `arena`.
    fn remove_arena(&mut self, arena: ArenaId) -> Vec<Cached> {
        let mut removed = Vec::new();
        for ((of, extent), cached) in self.entries.extract_if(|(of, _), _| *of == arena) {
            if of != ArenaId::DEFAULT
                && let Some(arenas) = self.tenant_copies.get_mut(&extent)
            {
                arenas.remove(&of);
                if arenas.is_empty() {
                    self.tenant_copies.remove(&extent);
                }
            }
            removed.push(cached);
        }
        removed
    }

    /// O(1) check for whether any non-default (tenant) arena currently holds `extent`.
    fn has_tenant_copies(&self, extent: ExtentId) -> bool {
        self.tenant_copies.contains_key(&extent)
    }

    /// Removes and returns all non-default (tenant) arena copies of `extent` in O(copies).
    fn take_tenant_copies(&mut self, extent: ExtentId) -> Vec<Cached> {
        let Some(arenas) = self.tenant_copies.remove(&extent) else {
            return Vec::new();
        };
        arenas.into_iter().filter_map(|arena| self.entries.remove(&(arena, extent))).collect()
    }
}

/// Explicit per-host cache of sealed extents (see the module docs, board 10962): its pager's
/// threads, which read their pages from the cells, and the extents, by arena and ID.
pub struct ExtentCache {
    /// Physical memory slabs this cache allocates parts in.
    slabs: Arc<slabs::HostSlabs>,
    /// Worker thread count chosen for this host's `cladefs pager` runtime at construction time
    /// Worker thread count for this host's `cladefs pager` runtime (board 15560, board 15645).
    pager_threads: AtomicUsize,
    /// Dedicated pager runtime (`"cladefs pager"`, `pager_threads` workers), kept separate from
    /// `cladefsd::Daemon`'s consolidated runtime for DAX page-in latency isolation (board 10774):
    /// page-ins execute synchronous disk reads, zstd decompression, and `slab.write` directly on
    /// pager workers and size `buffers` to `pager_threads`. Lazily initialized on first page-in;
    /// under Shuttle, never initialized (`spawn_page_in` uses Shuttle's tasks).
    #[cfg_attr(feature = "shuttle", allow(dead_code))]
    pager: OnceLock<tokio::runtime::Runtime>,
    /// By the arena their pages are of (TASK-43), and their IDs, with a secondary index of
    /// non-default arena copies per extent. Every tenant's, which a panic holding aborts the
    /// daemon (`local_cell::shared`, TASK-149.24); as do the others here.
    extents: SharedLock<Mutex<ExtentsIndex>>,
    /// Ordered index of resident extents (`present > 0`) for O(log N) relief eviction without
    /// scanning or locking every cached extent (board 12315). Pure leaf lock.
    eviction: SharedLock<Mutex<EvictionIndex>>,
    /// Monotonic unique ID per `CachedExtent` instance in [`Self::eviction`].
    next_eviction_id: AtomicU64,
    /// The cache's clock, which counts the extents asked for.
    clock: AtomicU64,
    /// Monotonic milliseconds advanced by the memory governor using real wall-clock `Instant`
    /// deltas (`advance_ms`). Used to classify recently governor-evicted parts that fault back in
    /// within [`REFAULT_WINDOW_MS`] as refaults.
    clock_ms: AtomicU64,
    /// Governor-evicted parts that faulted back into memory within [`REFAULT_WINDOW_MS`]
    /// (thrashing signal for the memory governor; excludes tenant-cap relief and harvest evictions
    /// so a single tenant cannot poison host-wide thrashing).
    refaults: AtomicU64,
    /// Round-robin cursor for budgeted background `cachestat(2)` cold-part scans.
    #[cfg_attr(any(not(target_os = "linux"), madsim), allow(dead_code))]
    cold_cursor: AtomicUsize,
    /// Monotonic counter bumped whenever a part becomes present or a window unmaps an extent, so
    /// sustained `IdleOnly` governor ticks can skip redundant full-cache scans when nothing
    /// became idle since the last zero-yield pass.
    idle_change_seq: AtomicU64,
    /// The number of extents past which the cache next lets go of those over its bound: the bound,
    /// or, if its last pass couldn't get below it, as the windows' mappings hold the extents they
    /// map, an eighth of the bound more than it left (TASK-109.2). Each lookup past the bound
    /// sorted every extent cached, under the cache's lock, and let go of none: an 8 GiB window,
    /// mapping more than the bound, never full, so never reclaiming, made each MAP 3-6 ms.
    trim_at: AtomicUsize,
    /// The most extents the cache keeps (TASK-104): each its table of pages, and the cells it reads
    /// through, which an extent nothing maps and whose pages were evicted keeps still. Under
    /// pgbench, small extents by the hundred thousand, the tables of extents never asked for again
    /// would be most of what the cache holds. Past this, those asked for longest ago that nothing
    /// else holds (no window maps them) go, down to seven eighths of it; one asked for again is
    /// read anew from its cell. Tests lower it.
    most_cached: AtomicUsize,
    /// cladefs: whether the cap on every arena's memory together is the memory governor's, the
    /// host's memory, not a limit the control API set: what a page-in finding no page waits out
    /// rather than fails (board 5662). Set as the cap is (`cladefsd::memory`); a daemon not
    /// governed has none.
    total_is_the_hosts: std::sync::atomic::AtomicBool,
    /// Ensures arena relief is registered at most once per host.
    relief_started: std::sync::Once,
    /// Shared zero page in this host's default arena for DAX windows to map.
    zeros: OnceLock<Arc<Zeros>>,
    /// Live DAX windows on this host, held weakly so relief can evict their composed host pages
    /// when a tenant arena or the host is under memory pressure.
    windows: SharedLock<Mutex<Vec<Weak<crate::dax::Window>>>>,
}

impl ExtentCache {
    pub fn new(slabs: Arc<slabs::HostSlabs>) -> Arc<Self> {
        let pager_threads = pager_threads();
        buffers::note_pager_threads(pager_threads);
        Arc::new(Self {
            slabs,
            pager_threads: AtomicUsize::new(pager_threads),
            pager: OnceLock::new(),
            extents: SharedLock::new("extent cache", Mutex::default()),
            eviction: SharedLock::new("extent cache eviction", Mutex::default()),
            next_eviction_id: AtomicU64::new(1),
            clock: AtomicU64::new(0),
            clock_ms: AtomicU64::new(1),
            refaults: AtomicU64::new(0),
            cold_cursor: AtomicUsize::new(0),
            idle_change_seq: AtomicU64::new(0),
            trim_at: AtomicUsize::new(0),
            most_cached: AtomicUsize::new(1 << 16),
            total_is_the_hosts: std::sync::atomic::AtomicBool::new(false),
            relief_started: std::sync::Once::new(),
            zeros: OnceLock::new(),
            windows: SharedLock::new("extent cache windows", Mutex::default()),
        })
    }

    /// Registers a DAX window weakly so arena relief can evict its composed host pages.
    pub fn register_window(&self, window: &Arc<crate::dax::Window>) {
        let mut windows = self.windows.with(Mutex::lock);
        windows.retain(|w| w.strong_count() > 0);
        windows.push(Arc::downgrade(window));
    }

    /// Allocates one host page in `arena` for a composed DAX page, retrying with backoff while
    /// the host's total cap is governed and memory may still return (board 5662, board 11703)
    /// rather than failing a DAX fault with `ENOMEM` and aborting the VM process.
    pub async fn alloc_composed(&self, arena: ArenaId) -> crate::Result<PartSlab> {
        alloc_with_retry(&self.slabs, || self.total_is_the_hosts.load(Ordering::Relaxed), arena, 1)
            .await
            .map_err(|_| crate::Errno::ENOMEM)
    }

    /// cladefs: returns the [`crate::CellId`]s of all extents currently cached (including recently
    /// closed stores whose cached extents may still hold plaintext), used by `cladefsd::events`
    /// reconciliation after an event-tail gap (board 11665).
    pub fn cached_cells(&self) -> Vec<crate::CellId> {
        let extents = self.extents.with(Mutex::lock);
        let mut cells = Vec::new();
        for cached in extents.values() {
            let holders = cached.holders.0.with(Mutex::lock);
            for holder in holders.list.iter() {
                if holder.swap_hold.is_some() && !holder.is_open() {
                    continue;
                }
                cells.push(holder.cell);
            }
        }
        cells
    }

    fn live_windows(&self) -> Vec<Arc<crate::dax::Window>> {
        let mut windows = self.windows.with(Mutex::lock);
        windows.retain(|w| w.strong_count() > 0);
        windows.iter().filter_map(Weak::upgrade).collect()
    }

    /// Configures the worker thread count for this host's `cladefs pager` runtime (from TOML
    /// `[daemon].pager_threads`, clamped to `1..=64`). Must be called before the pager runtime
    /// starts.
    pub fn set_pager_threads(&self, threads: usize) {
        let clamped = threads.clamp(1, 64);
        self.pager_threads.store(clamped, Ordering::Relaxed);
        buffers::note_pager_threads(clamped);
    }

    /// Worker thread count chosen for this host's `cladefs pager` runtime (board 15560).
    pub fn pager_threads(&self) -> usize {
        self.pager_threads.load(Ordering::Relaxed)
    }

    #[cfg(not(feature = "shuttle"))]
    fn pager(&self) -> &tokio::runtime::Runtime {
        self.pager.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(self.pager_threads())
                .thread_name("cladefs pager")
                // cladefs: for page-ins waiting for memory (`CachedExtent::read_pages`, board 5662).
                .enable_all()
                .build()
                .expect("the extent cache's pager")
        })
    }

    #[cfg(test)]
    pub fn most_cached(&self) -> &AtomicUsize {
        &self.most_cached
    }
}

#[cfg(all(not(madsim), not(feature = "shuttle")))]
impl Drop for ExtentCache {
    fn drop(&mut self) {
        // Dropping an `ExtentCache` inside a Tokio runtime (for example via an isolated `Host` or
        // embedded `Daemon`, board 15907 / review 503 #3187) must not panic in `Runtime::drop`;
        // outside a runtime, keep blocking shutdown.
        if tokio::runtime::Handle::try_current().is_ok()
            && let Some(pager) = self.pager.take()
        {
            pager.shutdown_background();
        }
    }
}

/// A sealed extent cached.
pub struct Cached {
    extent: Arc<CachedExtent>,
    /// The cells it is read through (TASK-79.7).
    holders: Arc<Holders>,
}

/// The cells a cached extent's pages are read from (TASK-79.7): each that asked for it, as forks
/// of a base share it, held weakly, so that the cache keeps none open, nor its files and disk
/// space, once it closes. A page-in reads through the first open still that holds the extent, or
/// keeps it, freed, for its uploader: a cell that frees an extent its siblings map, or closes,
/// leaves them reading it through theirs. Each holds the same data by its ID, which its cell
/// writes once (TASK-79.6).
/// Upper bound on distinct closed-cell [`Holder`] entries retained per cached extent so shared
/// extents accessed by many short-lived forks cannot grow metadata unboundedly (review 288
/// finding 1657). Once exceeded, `closed_overflow` triggers conservative eviction on any
/// subsequent `forget` once no live holders remain.
const MAX_CLOSED_HOLDERS: usize = 64;

#[derive(Default)]
struct HoldersState {
    list: Vec<Holder>,
    closed_overflow: bool,
}

struct Holders(SharedLock<Mutex<HoldersState>>);

impl Default for Holders {
    fn default() -> Self {
        Self(SharedLock::new("cached extent holders", Mutex::default()))
    }
}

/// A cell a cached extent's pages are read from, and its object storage, which holds them if the
/// cell holds them without their data.
/// What holds an extent in [`ExtentCache`]: either an open local cell or a pure in-memory
/// read-only bucket snapshot (board 16957).
#[derive(Clone)]
pub(crate) enum ExtentHolder {
    Local(Arc<LocalCell<HostDir>>),
    Snapshot(Arc<crate::read_only::BucketSnapshot>),
}

impl ExtentHolder {
    fn cell_id(&self) -> crate::CellId {
        match self {
            Self::Local(local) => local.description().cell,
            Self::Snapshot(snap) => snap.cell_id(),
        }
    }

    fn downgrade(&self) -> WeakHolder {
        match self {
            Self::Local(local) => WeakHolder::Local(Arc::downgrade(local)),
            Self::Snapshot(snap) => WeakHolder::Snapshot(Arc::downgrade(snap)),
        }
    }

    fn ptr_key(&self) -> (u8, usize) {
        match self {
            Self::Local(local) => (1, Arc::as_ptr(local) as usize),
            Self::Snapshot(snap) => (2, Arc::as_ptr(snap) as usize),
        }
    }

    fn place(&self, extent: ExtentId) -> anyhow::Result<Option<local_cell::Place>> {
        match self {
            Self::Local(local) => local.place(extent),
            Self::Snapshot(snap) => snap.place(extent),
        }
    }

    fn has_extent(&self, extent: ExtentId) -> bool {
        match self {
            Self::Local(local) => local.extent(extent).is_ok_and(|held| held.is_some()),
            Self::Snapshot(snap) => snap.has_extent(extent),
        }
    }

    fn read_local(&self, id: ExtentId, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
        match self {
            Self::Local(local) => read_local(local, id, offset, buf),
            Self::Snapshot(snap) => snap.read_local(id, offset, buf),
        }
    }
}

#[derive(Clone)]
enum WeakHolder {
    None,
    Local(Weak<LocalCell<HostDir>>),
    Snapshot(Weak<crate::read_only::BucketSnapshot>),
}

impl WeakHolder {
    fn strong_count(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Local(w) => w.strong_count(),
            Self::Snapshot(w) => w.strong_count(),
        }
    }

    fn upgrade(&self) -> Option<ExtentHolder> {
        match self {
            Self::None => None,
            Self::Local(w) => w.upgrade().map(ExtentHolder::Local),
            Self::Snapshot(w) => w.upgrade().map(ExtentHolder::Snapshot),
        }
    }

    fn ptr_key(&self) -> (u8, usize) {
        match self {
            Self::None => (0, 0),
            Self::Local(w) => (1, w.as_ptr() as usize),
            Self::Snapshot(w) => (2, w.as_ptr() as usize),
        }
    }

    fn matches_local(&self, local: &Arc<LocalCell<HostDir>>) -> bool {
        matches!(self, Self::Local(w) if std::ptr::eq(w.as_ptr(), Arc::as_ptr(local)))
    }
}

#[derive(Clone)]
struct Holder {
    /// Its cell ID, kept so `Holders::forget` still identifies and evicts extents cached by a
    /// store that has since closed (TASK-601, board 2598, board 2704).
    cell: crate::CellId,
    local: WeakHolder,
    fetcher: Option<Weak<crate::bucket::HostFetcher>>,
    /// Live hold registered while a handler temporarily closes its `LocalCell` during a live
    /// promotion swap so an unrelated cell's `forget` cannot revoke an extent still placed by this
    /// cell, while a `forget` matching `cell` still removes and revokes it (review 300 #1751).
    swap_hold: Option<Weak<()>>,
}

impl Holder {
    fn is_open(&self) -> bool {
        self.local.strong_count() > 0
            || self.swap_hold.as_ref().is_some_and(|hold| hold.strong_count() > 0)
    }
}

/// Active hold keeping a paused handler's cell registered as an open holder on its placed
/// [`CachedExtent`]s across a live promotion swap ([`ExtentCache::hold_for_swap`], review 300
/// finding 1751).
pub struct SwapHold {
    token: Option<Arc<()>>,
    holders: Vec<Weak<Holders>>,
}

impl Drop for SwapHold {
    fn drop(&mut self) {
        drop(self.token.take());
        for holders in &self.holders {
            if let Some(holders) = holders.upgrade() {
                holders.drop_dead_swap_holds();
            }
        }
    }
}

/// A [`Holder`] open still.
type OpenHolder = (ExtentHolder, Option<Arc<crate::bucket::HostFetcher>>);

impl Holders {
    /// Adds `source`, reading through `fetcher`, unless it is there, letting go of closed entries
    /// for the same cell while preserving up to [`MAX_CLOSED_HOLDERS`] closed holders of other
    /// cells so later shreds still find and revoke this cached extent (board 15155, review 288
    /// finding 1657).
    fn add(&self, source: &ExtentHolder, fetcher: Option<&Arc<crate::bucket::HostFetcher>>) {
        let cell = source.cell_id();
        let source_key = source.ptr_key();
        let mut state = self.0.with(Mutex::lock);
        state.list.retain(|holder| {
            if holder.swap_hold.is_some() {
                // Keep all live swap holds (including for `cell` itself: `handle_swap` acquires a
                // `SwapHold` before closing its `LocalCell`, so a concurrent `add` must not wipe
                // the live token before `LocalCell` drops; hotbed review 409 #2502).
                holder.is_open()
            } else {
                holder.is_open() || holder.cell != cell
            }
        });
        let closed = state.list.iter().filter(|h| !h.is_open()).count();
        if closed > MAX_CLOSED_HOLDERS {
            let mut to_drop = closed - MAX_CLOSED_HOLDERS;
            state.list.retain(|holder| {
                if to_drop > 0 && !holder.is_open() {
                    to_drop -= 1;
                    return false;
                }
                true
            });
            state.closed_overflow = true;
        }
        if !state.list.iter().any(|holder| holder.local.ptr_key() == source_key) {
            let (local, fetcher) = (source.downgrade(), fetcher.map(Arc::downgrade));
            state.list.push(Holder { cell, local, fetcher, swap_hold: None });
        }
    }

    fn add_swap_hold(&self, cell: crate::CellId, token: &Arc<()>) {
        let mut state = self.0.with(Mutex::lock);
        state.list.retain(|holder| holder.swap_hold.is_none() || holder.is_open());
        state.list.push(Holder {
            cell,
            local: WeakHolder::None,
            fetcher: None,
            swap_hold: Some(Arc::downgrade(token)),
        });
    }

    fn drop_dead_swap_holds(&self) {
        let mut state = self.0.with(Mutex::lock);
        state.list.retain(|holder| holder.swap_hold.is_none() || holder.is_open());
    }

    /// Adopts all open holders, active swap holds, closed-holder history, and `closed_overflow`
    /// from `others` in O(|self| + sum(|other|)) time using hash indexes while preserving read
    /// order, distinct live swap tokens (even alongside a live `LocalCell` for the same cell), and
    /// bounded closed-holder history (hotbed review 408 #2497, review 409 #2502, review 410 #2518).
    fn adopt_all(&self, others: &[&Holders]) {
        let mut incoming_lists = Vec::with_capacity(others.len());
        let mut incoming_overflow = false;
        let mut incoming_count = 0usize;
        for other in others {
            let state = other.0.with(Mutex::lock);
            incoming_overflow |= state.closed_overflow;
            incoming_count += state.list.len();
            incoming_lists.push(state.list.clone());
        }
        let mut state = self.0.with(Mutex::lock);
        state.closed_overflow |= incoming_overflow;
        let total = state.list.len() + incoming_count;
        // Classify each holder once (single `strong_count()` read) so a cell closing mid-adoption
        // cannot be skipped from both `merged` and `closed_buf` (hotbed review 414 #2553).
        let mut retained_live_local_cells: HashSet<crate::CellId> = HashSet::new();
        let mut seen_locals: HashSet<(u8, usize)> = HashSet::new();
        let mut seen_swaps: HashSet<(crate::CellId, usize)> = HashSet::new();
        let mut seen_closed_cells: HashSet<crate::CellId> = HashSet::new();
        let mut merged: Vec<Holder> = Vec::with_capacity(total);
        let mut closed_buf: Vec<Holder> = Vec::new();
        let existing = std::mem::take(&mut state.list);
        for holder in existing.into_iter().chain(incoming_lists.into_iter().flatten()) {
            if let Some(swap) = &holder.swap_hold {
                if swap.strong_count() == 0 {
                    continue;
                }
                if seen_swaps.insert((holder.cell, swap.as_ptr() as usize)) {
                    merged.push(holder);
                }
            } else if holder.local.strong_count() > 0 {
                retained_live_local_cells.insert(holder.cell);
                if seen_locals.insert(holder.local.ptr_key()) {
                    merged.push(holder);
                }
            } else if seen_closed_cells.insert(holder.cell) {
                closed_buf.push(holder);
            }
        }
        closed_buf.retain(|holder| !retained_live_local_cells.contains(&holder.cell));
        if closed_buf.len() > MAX_CLOSED_HOLDERS {
            let skip = closed_buf.len() - MAX_CLOSED_HOLDERS;
            merged.extend(closed_buf.into_iter().skip(skip));
            state.closed_overflow = true;
        } else {
            merged.extend(closed_buf);
        }
        state.list = merged;
    }

    /// Those open still, in the order they asked, with their object storage.
    fn open(&self) -> Vec<OpenHolder> {
        let state = self.0.with(Mutex::lock);
        (state.list.iter())
            .filter_map(|holder| {
                Some((holder.local.upgrade()?, holder.fetcher.as_ref().and_then(Weak::upgrade)))
            })
            .collect()
    }

    /// cladefs: lets go of those whose cells `scope` says are of it, open or closed: no page-in
    /// reads through them again, and closed stores' cached extents are still evicted on forget
    /// (TASK-411.7, TASK-601, board 2598, board 2704). Closed holders outside `scope` are kept so
    /// an unrelated forget never hides another cell's cached plaintext from a subsequent shred
    /// (board 15155). If the closed-holder history previously overflowed [`MAX_CLOSED_HOLDERS`] and
    /// no open holder remains, conservatively reports a match so the idle extent is evicted
    /// (review 288 finding 1657). Returns whether it let go of one of `scope`.
    fn forget(&self, scope: &dyn Fn(crate::CellId) -> bool) -> bool {
        let mut forgot = false;
        let mut state = self.0.with(Mutex::lock);
        state.list.retain(|holder| {
            // Drop dead swap holds before matching `scope` so an expired adopted swap hold never
            // acts as a closed holder (hotbed review 408 #2497).
            if holder.swap_hold.is_some() && !holder.is_open() {
                return false;
            }
            if scope(holder.cell) {
                forgot = true;
                return false;
            }
            true
        });
        if !forgot && state.closed_overflow && !state.list.iter().any(Holder::is_open) {
            state.closed_overflow = false;
            forgot = true;
        }
        forgot
    }

    /// Returns `true` and clears `closed_overflow` if this extent previously overflowed
    /// [`MAX_CLOSED_HOLDERS`] and has no remaining open holders (review 290 finding 1667).
    fn take_idle_overflow(&self) -> bool {
        let mut state = self.0.with(Mutex::lock);
        if state.closed_overflow && !state.list.iter().any(Holder::is_open) {
            state.closed_overflow = false;
            return true;
        }
        false
    }

    /// Whether `cell` is the sole holder of this extent (no other cell open or closed, no live
    /// promotion `SwapHold`, and no live `LocalCell` other than `closing_local`), so evicting the
    /// extent on ephemeral close or cell deletion cannot affect any other cell or active promotion
    /// swap (board 15816).
    fn sole_closing_or_closed_holder(
        &self,
        cell: crate::CellId,
        closing_local: Option<&Arc<LocalCell<HostDir>>>,
    ) -> bool {
        let state = self.0.with(Mutex::lock);
        if state.closed_overflow {
            return false;
        }
        let mut matched = false;
        for holder in &state.list {
            if let Some(swap) = &holder.swap_hold {
                if swap.strong_count() > 0 {
                    return false;
                }
                continue;
            }
            if holder.cell != cell {
                return false;
            }
            if holder.local.strong_count() > 0 {
                let is_closing =
                    closing_local.is_some_and(|local| holder.local.matches_local(local));
                if !is_closing {
                    return false;
                }
            }
            matched = true;
        }
        matched
    }

    /// Whether one is open still.
    fn any_open(&self) -> bool {
        self.0.with(Mutex::lock).list.iter().any(Holder::is_open)
    }

    /// Whether one open still, but `local`, holds `extent` (including another cell paused under a
    /// live promotion [`SwapHold`], review 303 finding 1774).
    fn another_holds(&self, local: &Arc<LocalCell<HostDir>>, extent: ExtentId) -> bool {
        let cell = local.description().cell;
        let local_key = (1u8, Arc::as_ptr(local) as usize);
        let has_other_swap_hold = self.0.with(Mutex::lock).list.iter().any(|holder| {
            holder.cell != cell
                && holder.swap_hold.as_ref().is_some_and(|hold| hold.strong_count() > 0)
        });
        has_other_swap_hold
            || (self.open().into_iter())
                .filter(|(holder, _)| holder.ptr_key() != local_key)
                .any(|(holder, _)| holder.has_extent(extent))
    }
}

/// Minimum / small-host thread count for the extent cache's pager runtime (<= 12 cores).
/// Larger hosts scale up to 24 workers via [`pager_threads`] (board 15560).
pub const PAGER_THREADS: usize = 6;

/// Maximum automatic worker thread count for [`pager_threads`] (board 15560).
const PAGER_THREADS_MAX: usize = 24;

/// Computes the pager runtime worker count from host CPU count and an optional
/// `CLADEFSD_PAGER_THREADS` override (board 15560).
///
/// Preserves [`PAGER_THREADS`] (`6`) on small hosts (<= 12 cores) so small-host RSS and buffer
/// budgets stay unchanged, and scales as `cpus / 2` up to 24 workers on larger multi-core hosts.
pub fn pager_threads_for(cpus: usize, env_override: Option<&str>) -> usize {
    if let Some(raw) = env_override {
        match raw.trim().parse::<usize>() {
            Ok(n) if n >= 1 => return n.clamp(1, 32),
            _ => {
                log::warn!(
                    "cladefs: ignoring invalid CLADEFSD_PAGER_THREADS={raw:?} (expected integer 1..=32)"
                );
            }
        }
    }
    (cpus / 2).clamp(PAGER_THREADS, PAGER_THREADS_MAX)
}

/// Default worker thread count chosen for the `cladefs pager` Tokio runtime on this host
/// (board 15560, board 15645). Override via TOML `[daemon].pager_threads` (`ExtentCache::set_pager_threads`).
pub fn pager_threads() -> usize {
    let cpus =
        std::thread::available_parallelism().map_or(PAGER_THREADS, std::num::NonZeroUsize::get);
    pager_threads_for(cpus, None)
}

/// cladefs: how long a page-in that found no page, the host's memory full, waits before it tries
/// again, at first, then twice as long each time, [`RETRY_MOST`] at most: the memory governor's
/// look, after which its cap may have changed (board 5662).
const RETRY_FIRST: std::time::Duration = std::time::Duration::from_millis(1);
const RETRY_MOST: std::time::Duration = std::time::Duration::from_millis(100);

/// How many parts after those a reader reading on asks for are read ahead of its requests.
pub const PARTS_AHEAD: u64 = 2;

/// How many milliseconds after a governor-driven mapped eviction a page-in of that same part
/// counts as a refault: 30 seconds.
pub const REFAULT_WINDOW_MS: u64 = 30_000;

/// Which cached extents an eviction pass may reclaim.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvictScope {
    /// Only unmapped (`!mapped`) extents: reclaims memory with zero VM TLB shootdowns or DAX fault
    /// storms on live windows.
    IdleOnly,
    /// Unmapped extents first, then mapped extents (LRU) and composed window pages, for relief
    /// or per-tenant limits (does NOT feed host-wide governor thrashing).
    All,
    /// Unmapped extents first, then mapped extents (LRU) and composed window pages, driven by the
    /// host memory governor's `Mapped` shrink (evicted parts feed `refaults()` for thrash backoff).
    GovernorMapped,
}

impl ExtentCache {
    /// Advances the cache's wall-clock millisecond counter used for refault recency.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.clock_ms.fetch_add(delta_ms, Ordering::Relaxed).saturating_add(delta_ms)
    }

    /// Total governor-evicted part refaults observed within [`REFAULT_WINDOW_MS`] of eviction.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn refaults(&self) -> u64 {
        self.refaults.load(Ordering::Relaxed)
    }

    /// Monotonic counter bumped whenever a cached part becomes present or a window unmaps an
    /// extent (used by `IdleOnly` governance to avoid rescanning when no idle extents can exist).
    pub fn idle_change_seq(&self) -> u64 {
        self.idle_change_seq.load(Ordering::Relaxed)
    }

    /// Evicts the pages of the cached extents of `arena`, or of every arena, those no window maps
    /// first, then those used longest ago (`CachedExtent::eviction_order`), until `enough` says, of
    /// the bytes evicted so far, that they are, or none is left to evict: memory an arena past its
    /// cap, or the arenas past the total's, give back (TASK-50.3). Returns the bytes it evicted.
    /// Evicted pages are read in again as they are touched.
    ///
    /// cladefs: in a span of its own, `cache.relief` (`bucket_cell::trace`, TASK-258).
    pub fn evict_least_used(&self, arena: Option<ArenaId>, enough: impl FnMut(u64) -> bool) -> u64 {
        self.evict_with_scope(arena, EvictScope::All, enough)
    }

    /// Evicts cached extents of `arena` (or every arena) restricted to `scope` until `enough`
    /// returns true or no eligible extent remains. Returns the bytes evicted.
    pub fn evict_with_scope(
        &self,
        arena: Option<ArenaId>,
        scope: EvictScope,
        enough: impl FnMut(u64) -> bool,
    ) -> u64 {
        let span = trace::Span::start("cache.relief");
        if let Some(arena) = arena {
            span.set_count(trace::ARENA, u64::from(arena.0));
        }
        let (evicted, extents) = self.evict_in_order(arena, scope, enough);
        span.set_count(trace::BYTES, evicted);
        span.set_count(trace::EXTENTS, extents);
        evicted
    }

    fn eviction_upsert(
        &self,
        id: u64,
        arena: ArenaId,
        mapped: bool,
        used: u64,
        extent: Weak<CachedExtent>,
    ) {
        self.eviction.with(Mutex::lock).upsert(id, arena, mapped, used, extent);
    }

    fn eviction_set_mapped(&self, id: u64, mapped: bool, used: u64) {
        self.eviction.with(Mutex::lock).set_mapped(id, mapped, used);
    }

    fn eviction_remove(&self, id: u64) {
        self.eviction.with(Mutex::lock).remove(id);
    }

    fn pop_eviction_candidate(
        &self,
        arena: Option<ArenaId>,
        idle_only: bool,
    ) -> Option<Arc<CachedExtent>> {
        let cutoff = self.clock.load(Ordering::Relaxed);
        let mut deferred_drops = Vec::new();
        let candidate = {
            let mut index = self.eviction.with(Mutex::lock);
            index.pop_next(arena, idle_only, cutoff, &mut deferred_drops)
        };
        drop(deferred_drops);
        candidate
    }

    /// Evicts as [`ExtentCache::evict_with_scope`] says: returns the bytes it evicted, and of how
    /// many extents. Pops resident candidates in O(log N) from [`Self::eviction`] instead of
    /// cloning, locking, and sorting every cached extent (board 12315).
    fn evict_in_order(
        &self,
        arena: Option<ArenaId>,
        scope: EvictScope,
        mut enough: impl FnMut(u64) -> bool,
    ) -> (u64, u64) {
        let idle_only = scope == EvictScope::IdleOnly;
        let by_governor = scope == EvictScope::GovernorMapped;
        let (mut evicted, mut extents) = (0, 0);
        while !enough(evicted) {
            let Some(extent) = self.pop_eviction_candidate(arena, idle_only) else {
                break;
            };
            let bytes = extent.evict_with_cause(by_governor);
            evicted += bytes;
            extents += u64::from(bytes > 0);
        }
        if scope != EvictScope::IdleOnly && !enough(evicted) {
            for window in self.live_windows() {
                if enough(evicted) {
                    break;
                }
                let base = evicted;
                evicted += window.evict_composed(arena, |added| enough(base + added));
            }
        }
        (evicted, extents)
    }

    /// Budgeted round-robin background scan that harvests individual cached parts Linux MGLRU has
    /// completely paged out to swap and marked cold (`cached == 0 && evicted > 0 &&
    /// recently_evicted == 0`) on two consecutive scans. Calls `cachestat(2)` outside any extent
    /// lock so DAX faults are never blocked, inspects at most `scan_budget` extents per call, and
    /// does not count harvested parts toward governor refault thrashing.
    #[cfg_attr(any(not(target_os = "linux"), madsim), allow(dead_code))]
    pub fn evict_kernel_cold(&self, scan_budget: usize, max_bytes: u64) -> u64 {
        if scan_budget == 0 || max_bytes == 0 {
            return 0;
        }
        let all: Vec<Arc<CachedExtent>> = {
            let extents = self.extents.with(Mutex::lock);
            extents
                .values()
                // Relaxed: a scan's hint; eviction checks each part under its table's lock.
                .filter(|cached| cached.extent.present.load(Ordering::Relaxed) > 0)
                .map(|cached| cached.extent.clone())
                .collect()
        };
        if all.is_empty() {
            return 0;
        }
        let n = all.len();
        let take = scan_budget.min(n);
        let start = self.cold_cursor.fetch_add(take, Ordering::Relaxed) % n;
        let mut harvested = 0u64;
        for i in 0..take {
            if harvested >= max_bytes {
                break;
            }
            let extent = &all[(start + i) % n];
            harvested += extent.evict_kernel_cold(max_bytes.saturating_sub(harvested));
        }
        harvested
    }

    /// Gives, once, the relief of arenas under pressure (TASK-50.3) its evictor, which frees parts
    /// of cached extents (`HostSlabs::relieve_with`): before a cell of any arena opens, whose
    /// allocations may wait for it.
    pub fn relieve_pressure(self: &Arc<Self>) {
        self.relief_started.call_once(|| {
            let weak = Arc::downgrade(self);
            let relieved = self.slabs.relieve_with(move |arena, bytes| {
                weak.upgrade()
                    .map_or(0, |cache| cache.evict_least_used(arena, |evicted| evicted >= bytes))
            });
            match relieved {
                Err(err) if cfg!(madsim) && err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    log::error!("cladefs: starting the thread that frees capped memory: {err}")
                }
                Ok(()) => {}
            }
        });
    }

    /// Lets go of the extents cached in `arena`: a tenant's, which nothing holds now
    /// (`crate::pages::Arena`, TASK-43.4). Their pages are freed as the last holders of the
    /// extents, page-ins in flight, let them go.
    pub fn evict_arena(&self, arena: ArenaId) {
        let evicted: Vec<Cached> = {
            let mut extents = self.extents.with(Mutex::lock);
            extents.remove_arena(arena)
        };
        drop(evicted);
        for window in self.live_windows() {
            window.evict_composed(Some(arena), |_| false);
        }
    }

    /// cladefs: forgets the cells whose cells `scope` says are of it, as their host does as it is
    /// told their tenant's KEK is revoked or destroyed, or their cell shredded (doc-16, Shredding;
    /// TASK-411.7). Returns the bytes of pages it evicted, and of how many extents.
    pub fn forget(&self, scope: impl Fn(crate::CellId) -> bool) -> (u64, u64) {
        let gone: Vec<Cached> = {
            let mut extents = self.extents.with(Mutex::lock);
            let doomed: Vec<(ArenaId, ExtentId)> = (extents.iter())
                .filter(|(_, cached)| cached.holders.forget(&scope) && !cached.holders.any_open())
                .map(|(key, _)| *key)
                .collect();
            doomed.iter().filter_map(|key| extents.remove(key)).collect()
        };
        let evicted = gone.iter().map(|cached| cached.extent.revoke()).sum();
        // Also punch any full slabs already parked in `ArenaState::spares` by an earlier normal
        // eviction before this forget/shred ran (board 15087, review 288 finding 1656).
        let _ = self.slabs.release_all_spares();
        (evicted, gone.len() as u64)
    }

    /// Evicts and punches cached extents owned by `cell` (`extent.cell == cell.id`) whose sole
    /// holder is `cell` (excluding shared base extents, extents with other holders, or extents
    /// protected by a live promotion `SwapHold`; board 15816). Called when an ephemeral cell
    /// closes or any cell is deleted so closed forks' private writes do not linger in
    /// `cladefsd_memory_bytes`.
    pub fn evict_owned_cell(
        &self,
        cell: crate::CellId,
        closing_local: Option<&Arc<LocalCell<HostDir>>>,
    ) -> (u64, u64) {
        let gone: Vec<Cached> = {
            let mut extents = self.extents.with(Mutex::lock);
            let doomed: Vec<(ArenaId, ExtentId)> = (extents.iter())
                .filter(|((_, extent), cached)| {
                    extent.cell == cell.id
                        && cached.holders.sole_closing_or_closed_holder(cell, closing_local)
                })
                .map(|(key, _)| *key)
                .collect();
            doomed.iter().filter_map(|key| extents.remove(key)).collect()
        };
        if gone.is_empty() {
            return (0, 0);
        }
        let mut evicted = 0u64;
        for cached in &gone {
            // Board 15861: use `retire_owned()` instead of cryptographic `revoke()` so any part
            // still pinned by a live or exit-fenced `Filling::Eager` VM (`place_pinned`, board
            // 15421) stays intact in the arena memfd until `unplace_pinned`, when it is
            // immediately evicted and punched.
            evicted += cached.extent.retire_owned();
        }
        (evicted, gone.len() as u64)
    }

    /// Reads `offset..offset + data.len()` from an already-resident cached extent in `arena` (or
    /// the default arena) without inserting an extent entry or allocating any slabs on a miss
    /// (board 15816). Returns `Ok(true)` if served from resident slabs, `Ok(false)` on miss.
    pub fn try_read_present(
        &self,
        arena: ArenaId,
        extent: ExtentId,
        offset: u64,
        data: &mut [u8],
    ) -> Result<bool> {
        let cached = {
            let extents = self.extents.with(Mutex::lock);
            extents
                .get(&(arena, extent))
                .or_else(|| {
                    (arena != ArenaId::DEFAULT)
                        .then(|| extents.get(&(ArenaId::DEFAULT, extent)))
                        .flatten()
                })
                .map(|entry| entry.extent.clone())
        };
        let Some(cached) = cached else {
            return Ok(false);
        };
        cached.try_read_present(offset, data)
    }

    /// cladefs: conservatively evicts idle cached extents whose closed-holder history overflowed
    /// [`MAX_CLOSED_HOLDERS`] and drains arena spare slabs on events-tail gaps so neither a
    /// discarded closed holder nor a trimmed extent's parked spare slab can survive a missed shred
    /// (review 290 #1667, review 291 #1682).
    pub fn forget_closed_overflow(&self) -> (u64, u64) {
        let gone: Vec<Cached> = {
            let mut extents = self.extents.with(Mutex::lock);
            let doomed: Vec<(ArenaId, ExtentId)> = (extents.iter())
                .filter(|(_, cached)| cached.holders.take_idle_overflow())
                .map(|(key, _)| *key)
                .collect();
            doomed.iter().filter_map(|key| extents.remove(key)).collect()
        };
        let evicted = gone.iter().map(|cached| cached.extent.revoke()).sum();
        let _ = self.slabs.release_all_spares();
        (evicted, gone.len() as u64)
    }

    /// cladefs: registers a temporary open-holder token for `cell` on every live cache entry
    /// matching `placed` by identity (`Arc::ptr_eq`), protecting those entries against an unrelated
    /// cell's `forget()` while `cell`'s `LocalCell` is briefly closed during a live promotion swap
    /// while still allowing a `forget()` matching `cell` to remove and revoke them (review 300
    /// finding 1751).
    pub fn hold_for_swap(&self, cell: crate::CellId, placed: &[Arc<CachedExtent>]) -> SwapHold {
        let token = Arc::new(());
        let mut held = Vec::new();
        let candidates: Vec<&Arc<CachedExtent>> =
            placed.iter().filter(|cached| !cached.is_revoked()).collect();
        let extents = self.extents.with(Mutex::lock);
        for cached in candidates {
            // Follow `promoted_to` if `cached` was promoted from a tenant arena to the default
            // arena so swap holds still attach to the live indexed entry (hotbed review 408
            // #2497).
            let current = cached.current();
            if let Some(entry) = extents.get(&(current.arena, current.extent))
                && Arc::ptr_eq(&entry.extent, &current)
            {
                entry.holders.add_swap_hold(cell, &token);
                held.push(Arc::downgrade(&entry.holders));
            }
        }
        SwapHold { token: Some(token), holders: held }
    }

    /// The sealed `extent`, of `len` bytes, in this cache, of `cached_in`'s arena, cached from
    /// `local` if it isn't.
    pub async fn cached(
        self: &Arc<Self>,
        local: &Arc<LocalCell<HostDir>>,
        cached_in: CachedIn,
        fetcher: Option<Arc<crate::bucket::HostFetcher>>,
        extent: ExtentId,
        len: u64,
    ) -> Result<Arc<CachedExtent>> {
        self.cached_holder(&ExtentHolder::Local(Arc::clone(local)), cached_in, fetcher, extent, len)
            .await
    }

    /// The sealed `extent`, of `len` bytes, in this cache, of `cached_in`'s arena, cached from a
    /// pure in-memory read-only [`crate::read_only::BucketSnapshot`] (board 16957).
    pub(crate) async fn cached_snapshot(
        self: &Arc<Self>,
        snapshot: &Arc<crate::read_only::BucketSnapshot>,
        cached_in: CachedIn,
        fetcher: Option<Arc<crate::bucket::HostFetcher>>,
        extent: ExtentId,
        len: u64,
    ) -> Result<Arc<CachedExtent>> {
        self.cached_holder(
            &ExtentHolder::Snapshot(Arc::clone(snapshot)),
            cached_in,
            fetcher,
            extent,
            len,
        )
        .await
    }

    async fn cached_holder(
        self: &Arc<Self>,
        source: &ExtentHolder,
        cached_in: CachedIn,
        fetcher: Option<Arc<crate::bucket::HostFetcher>>,
        extent: ExtentId,
        len: u64,
    ) -> Result<Arc<CachedExtent>> {
        let (found, moved) = self.cache_now(source, cached_in, fetcher, extent, len);
        if !moved.is_empty() {
            // What of it any promoted tenant arena holds, moved before the caller maps it, so that
            // its MAP maps those pages: moved as asked for, each was a fault of the guest's, and
            // the first sandbox's cold read of the Linux tree took 13.7 s, paging nothing in,
            // 4,422 faults, against the next sandbox's 5.7 s and none (GCE r991). Collect EVERY
            // destination part overlapping any resident source part so differing part phases
            // between tenant and default copies migrate the full range before eviction (board
            // 14750, hotbed review 414 #2556).
            let mut dst_pages: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
            for from in &moved {
                for src_range in from.present_page_ranges() {
                    for dst_part in found.parts_of(src_range) {
                        dst_pages.insert(found.part_pages(dst_part).start);
                    }
                }
            }
            for page in &dst_pages {
                if let Err(errno) = found.clone().bring_in(*page).await {
                    log::warn!("cladefs: moving {:?}'s page {page}: {errno:?}", found.extent);
                }
            }
            // Evict each resident source part from `moved` once every overlapping destination part
            // in `found` is `Present` (covers both pre-existing `found` parts and straddling part
            // phases; hotbed review 408 #2495/#2498, review 410 #2519/#2520, review 414 #2556).
            for from in &moved {
                for src_range in from.present_page_ranges() {
                    if found.all_parts_present(src_range.clone()) {
                        from.evict_pages(src_range);
                    }
                }
                if from.present.load(Ordering::SeqCst) == 0 {
                    found.release_promoted_resident(from.eviction_id);
                }
            }
        }
        Ok(found)
    }

    /// cladefs: the cache's part of [`ExtentCache::cached`], under its lock, which holds no await.
    fn cache_now(
        self: &Arc<Self>,
        source: &ExtentHolder,
        cached_in: CachedIn,
        fetcher: Option<Arc<crate::bucket::HostFetcher>>,
        extent: ExtentId,
        len: u64,
    ) -> (Arc<CachedExtent>, Vec<Arc<CachedExtent>>) {
        self.cache_now_inner(source, cached_in, fetcher, extent, len, true)
            .expect("cache_now_inner with allow_promote=true never returns None")
    }

    /// Atomic single-lock implementation of [`Self::cache_now`] and [`Self::cached_for_lookahead`]:
    /// when `allow_promote` is `false`, returns `None` under the `self.extents` lock if inserting
    /// `CachedIn::Public` would need to promote an existing tenant copy (review 389 finding 2358).
    fn cache_now_inner(
        self: &Arc<Self>,
        source: &ExtentHolder,
        cached_in: CachedIn,
        fetcher: Option<Arc<crate::bucket::HostFetcher>>,
        extent: ExtentId,
        len: u64,
        allow_promote: bool,
    ) -> Option<(Arc<CachedExtent>, Vec<Arc<CachedExtent>>)> {
        let mut extents = self.extents.with(Mutex::lock);
        let key = held_key(&extents, cached_in.arena(), extent);
        let mut moved = Vec::new();
        let mut promoted_others = Vec::new();
        if let CachedIn::Public(reach) = &cached_in {
            // Every tenant arena's copy of this extent moves to the default arena even when a
            // default-arena entry already existed from an arena-less private fork (TASK-234,
            // board 14750, hotbed review 408 #2495, review 409 #2505 — O(1) hit check).
            assert_eq!(reach.extent(), extent, "a tenant's copy moved for another extent");
            if !allow_promote {
                if extents.has_tenant_copies(extent) {
                    return None;
                }
            } else {
                promoted_others = extents.take_tenant_copies(extent);
            }
        }
        if !extents.contains_key(&key) {
            let holders = Arc::new(Holders::default());
            let stored = StoredExtent::new(holders.clone(), source, extent);
            let new = Arc::new(CachedExtent::new_on(self, key.0, extent, Box::new(stored), len));
            extents.insert(key, Cached { extent: new, holders });
        }
        let cached = extents.get_mut(&key).expect("cached");
        if !promoted_others.is_empty() {
            let other_holders: Vec<&Holders> =
                promoted_others.iter().map(|other| other.holders.as_ref()).collect();
            cached.holders.adopt_all(&other_holders);
            for other in promoted_others {
                let _ = other.extent.promoted_to.set(Arc::downgrade(&cached.extent));
                moved.push(other.extent);
            }
            cached.extent.attach_promoted(&moved);
        }
        cached.extent.used();
        cached.holders.add(source, fetcher.as_ref());
        let found = cached.extent.clone();
        let most = self.most_cached.load(Ordering::Relaxed);
        let gone = (extents.len() > most.max(self.trim_at.load(Ordering::Relaxed))).then(|| {
            let started = std::time::Instant::now();
            let gone = let_go_least_used(&mut extents, most);
            self.trim_at.store(extents.len() + most / 8, Ordering::Relaxed);
            stats::count_since(Counter::CacheTrims, Counter::CacheTrimNs, started);
            gone
        });
        drop(extents);
        // Freed past the cache's lock. Mark trimmed idle extents' slabs as `listed` before
        // dropping so a concurrent trim racing with an events-gap spare sweep cannot park
        // unpunched slabs in arena spares, without revoking or evicting any live promoted
        // tenant source still pinned by a VM (review 293 #1704, review 294 #1713).
        if let Some(gone) = gone {
            for cached in &gone {
                cached.extent.mark_slabs_for_punch();
            }
            drop(gone);
        }
        for from in &moved {
            // Every promoted tenant's windows map it from here from now on, and nothing of the
            // old copy: a fault on it would read it in again. Past the cache's lock, which no
            // window's is taken under (board 14750).
            let (from_source, to_source): (Arc<dyn Source>, Arc<dyn Source>) =
                (from.clone(), found.clone());
            for window in from.windows() {
                window.rebind(&from_source, to_source.clone());
            }
        }
        Some((found, moved))
    }

    #[cfg(all(any(test, feature = "testing"), target_os = "linux"))]
    pub fn insert_for_test(&self, arena: ArenaId, extent: ExtentId, cached: Arc<CachedExtent>) {
        self.extents
            .with(Mutex::lock)
            .insert((arena, extent), Cached { extent: cached, holders: Arc::default() });
    }

    #[cfg(test)]
    pub fn find(&self, arena: ArenaId, extent: ExtentId) -> Option<Arc<CachedExtent>> {
        let extents = self.extents.with(Mutex::lock);
        extents.get(&(arena, extent)).map(|cached| cached.extent.clone())
    }

    /// Non-blocking fast path of [`ExtentCache::cached`]: returns `Some(extent)` when `extent` is
    /// already cached at its target key (registering `local` and `fetcher` as holders and marking
    /// it used), or `None` when it is absent (so creating or promoting it can run asynchronously;
    /// board 15558, review 380 finding 2297).
    pub fn try_cached_sync(
        self: &Arc<Self>,
        local: &Arc<LocalCell<HostDir>>,
        cached_in: CachedIn,
        fetcher: Option<Arc<crate::bucket::HostFetcher>>,
        extent: ExtentId,
    ) -> Option<Arc<CachedExtent>> {
        let mut extents = self.extents.with(Mutex::lock);
        if matches!(cached_in, CachedIn::Public(_)) && extents.has_tenant_copies(extent) {
            // Even if a default-arena entry already exists from an arena-less private fork,
            // force the async promotion path whenever any tenant arena still holds `extent`
            // (hotbed review 408 #2495, review 409 #2505 — O(1) lookup).
            return None;
        }
        let key = held_key(&extents, cached_in.arena(), extent);
        let cached = extents.get_mut(&key)?;
        cached.extent.used();
        cached.holders.add(&ExtentHolder::Local(Arc::clone(local)), fetcher.as_ref());
        Some(cached.extent.clone())
    }

    /// Speculative lookahead lookup/insert: atomically returns `Some(extent)` without ever
    /// triggering an unbudgeted tenant-to-public promotion copy (`from.present_parts()` bring-ins;
    /// review 387 #2335, review 389 #2358). Returns `None` if inserting `CachedIn::Public` would
    /// require promoting an existing tenant copy.
    pub fn cached_for_lookahead(
        self: &Arc<Self>,
        local: &Arc<LocalCell<HostDir>>,
        cached_in: CachedIn,
        fetcher: Option<Arc<crate::bucket::HostFetcher>>,
        extent: ExtentId,
        len: u64,
    ) -> Option<Arc<CachedExtent>> {
        self.cache_now_inner(
            &ExtentHolder::Local(Arc::clone(local)),
            cached_in,
            fetcher,
            extent,
            len,
            false,
        )
        .map(|(found, _)| found)
    }

    /// Lets go of the cached `extent` of `arena`, which `local` frees, unless another cell that
    /// asked for it holds it still: retired then ([`Source::is_retired`]), before the caller maps
    /// zeros over the windows' mappings of it, so that no `MAP` in flight installs it after.
    pub fn freed(
        &self,
        local: &Arc<LocalCell<HostDir>>,
        arena: ArenaId,
        extent: ExtentId,
    ) -> Option<Arc<CachedExtent>> {
        let (key, cached, holders) = {
            let extents = self.extents.with(Mutex::lock);
            let key = held_key(&extents, arena, extent);
            let (cached, holders) =
                extents.get(&key).map(|cached| (cached.extent.clone(), cached.holders.clone()))?;
            (key, cached, holders)
        };
        if !holders.another_holds(local, extent) {
            let mut extents = self.extents.with(Mutex::lock);
            // Asked again under the cache's lock, which another cell asking for it takes to
            // become a holder (`cache_now`): one that did meanwhile maps it, which retiring it
            // would have map zeros (Codex's review, hotbed review 212).
            let same = extents.get(&key).is_some_and(|now| Arc::ptr_eq(&now.extent, &cached))
                && !holders.another_holds(local, extent);
            let removed = same.then(|| extents.remove(&key));
            if same {
                cached.retired.store(true, Ordering::Release);
            }
            drop(extents);
            drop(removed);
        }
        Some(cached)
    }

    /// The extents cached, as of now: a pass over them, under the cache's lock.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn entries(&self) -> Entries {
        let extents = self.extents.with(Mutex::lock);
        let idle = extents.values().filter(|cached| cached.extent.is_trim_idle()).count();
        Entries { pinned: (extents.len() - idle) as u64, idle: idle as u64 }
    }

    #[cfg(test)]
    pub fn keys(&self) -> Vec<(ArenaId, ExtentId)> {
        self.extents.with(Mutex::lock).keys().copied().collect()
    }

    /// cladefs: says whether the cap on every arena's memory together is the host's
    /// (`ExtentCache::total_is_the_hosts`).
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "the daemon, Linux's alone, sets it")
    )]
    pub fn set_total_is_the_hosts(&self, is: bool) {
        self.total_is_the_hosts.store(is, Ordering::Relaxed);
    }

    /// Zeros, for windows on this host to map ([`Zeros`]): made once per host.
    pub fn zeros(&self) -> Result<Arc<dyn Source>> {
        if let Some(zeros) = self.zeros.get() {
            return Ok(zeros.clone());
        }
        let page =
            self.slabs.alloc(ArenaId::DEFAULT, 1, slabs::Wait::Yes).map_err(|_| Errno::ENOMEM)?;
        page.write(0, &vec![0; page_size() as usize]).map_err(|err| {
            log::error!("cladefs: writing the zeros windows map: {err}");
            Errno::ENOMEM
        })?;
        Ok(self.zeros.get_or_init(|| Arc::new(Zeros(page))).clone())
    }
}

/// Evicts the pages of the cached extents of `arena`, or of every arena, on the process's default
/// host.
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub fn evict_least_used(arena: Option<ArenaId>, enough: impl FnMut(u64) -> bool) -> u64 {
    crate::Host::process().cache().evict_least_used(arena, enough)
}

/// Which arena an extent's pages are of, and whether a tenant's copy of it may move to the default
/// arena: only an extent reachable from a published generation may (TASK-234), as every VM process
/// maps the default arena, and a tenant's pages there would be every tenant's to read.
pub enum CachedIn {
    /// Of `arena`: a tenant's, or the default for a cell of none, which takes no other arena's
    /// copy.
    Arena(ArenaId),
    /// Of the default arena, reachable from a published generation, as its cell found: a
    /// tenant's copy of it moves there.
    Public(PublicReach),
}

impl CachedIn {
    fn arena(&self) -> ArenaId {
        match self {
            CachedIn::Arena(arena) => *arena,
            CachedIn::Public(_) => ArenaId::DEFAULT,
        }
    }
}

/// The sealed `extent`, of `len` bytes, in the process's default cache.
#[cfg(test)]
pub async fn cached(
    local: &Arc<LocalCell<HostDir>>,
    cached_in: CachedIn,
    fetcher: Option<Arc<crate::bucket::HostFetcher>>,
    extent: ExtentId,
    len: u64,
) -> Result<Arc<CachedExtent>> {
    crate::Host::process().cache().cached(local, cached_in, fetcher, extent, len).await
}

/// The key `extent` of `arena` is cached by: the default arena's, if it holds it, as every VM
/// process may read it, a tenant's too: one copy (TASK-234).
fn held_key(extents: &ExtentsIndex, arena: ArenaId, extent: ExtentId) -> (ArenaId, ExtentId) {
    let public = (ArenaId::DEFAULT, extent);
    if arena != ArenaId::DEFAULT && extents.contains_key(&public) {
        public
    } else {
        (arena, extent)
    }
}

/// The cached `extent` of `arena`, if it is cached.
#[cfg(test)]
pub fn find(arena: ArenaId, extent: ExtentId) -> Option<Arc<CachedExtent>> {
    crate::Host::process().cache().find(arena, extent)
}

/// The extents cached: how many something but the cache holds (`pinned`), as a window's mapping, a
/// read or a page-in does, which it keeps however many it holds, and how many nothing else does
/// (`idle`), which it lets go of past its bound (TASK-104), the extent daemon's gauges
/// (`crate::cladefsd::metrics`, TASK-131.6).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entries {
    pub pinned: u64,
    pub idle: u64,
}

/// The extents cached, by arena and ID.
#[cfg(test)]
pub fn keys() -> Vec<(ArenaId, ExtentId)> {
    crate::Host::process().cache().keys()
}

/// Takes out of the cache `extents` those asked for longest ago that nothing else holds, down to
/// seven eighths of `most`, and returns them, for the caller to let go of past the cache's lock
/// (TASK-104).
fn let_go_least_used(extents: &mut ExtentsIndex, most: usize) -> Vec<Cached> {
    // Those no cell open reads first, which none asks for but to cache them anew. Keep a public
    // wrapper indexed while its `Promoted::from` tenant source still has external owners so later
    // `forget()` calls can still reach and revoke it (review 295 finding 1720).
    let mut idle: Vec<((bool, u64), (ArenaId, ExtentId))> = (extents.iter())
        .filter(|(_, cached)| cached.extent.is_trim_idle())
        .map(|(key, cached)| {
            let open = cached.holders.any_open();
            ((open, cached.extent.used.load(Ordering::Relaxed)), *key)
        })
        .collect();
    idle.sort_unstable_by_key(|(order, _)| *order);
    let excess = extents.len().saturating_sub(most - most / 8);
    idle.into_iter().take(excess).filter_map(|(_, key)| extents.remove(&key)).collect()
}

/// cladefs: allocates a run of `pages` pages of `arena` on `slabs`, waiting for relief off async
/// workers when in Tokio and retrying with bounded backoff while the host's governed total cap is
/// full and room may still return (board 5662, board 11703).
async fn alloc_with_retry(
    slabs: &Arc<slabs::HostSlabs>,
    total_is_the_hosts: impl Fn() -> bool,
    arena: ArenaId,
    pages: u64,
) -> Result<PartSlab, slabs::NoMemory> {
    let asked = (slabs.clone(), arena, pages);
    let alloc = |(slabs, arena, pages): &(Arc<slabs::HostSlabs>, ArenaId, u64), wait| {
        slabs.alloc(*arena, *pages, wait)
    };
    with_memory(slabs, total_is_the_hosts, arena, asked, alloc).await.0
}

/// cladefs: populates `slab`, placed, of `arena` (board 14629), as [`alloc_with_retry`]
/// allocates: what it came to, and the slab.
async fn populate_with_retry(
    slabs: &Arc<slabs::HostSlabs>,
    total_is_the_hosts: impl Fn() -> bool,
    arena: ArenaId,
    slab: PartSlab,
) -> (Result<(), slabs::NoMemory>, PartSlab) {
    with_memory(slabs, total_is_the_hosts, arena, slab, |slab, wait| slab.populate(wait)).await
}

/// cladefs: what an allocation of `arena`'s memory goes through: `attempt` on `held`, without
/// waiting; then waiting for relief, off async workers when in Tokio; and again with bounded
/// backoff while the host's governed total cap is full and room may still return (board 5662,
/// board 11703). What it came to, and `held` back.
async fn with_memory<H: Send + 'static, T: Send + 'static>(
    slabs: &Arc<slabs::HostSlabs>,
    total_is_the_hosts: impl Fn() -> bool,
    arena: ArenaId,
    // Moved into a blocking task and back, but where it waits on the thread it is on.
    #[cfg_attr(any(madsim, feature = "shuttle"), allow(unused_mut))] mut held: H,
    attempt: fn(&H, slabs::Wait) -> Result<T, slabs::NoMemory>,
) -> (Result<T, slabs::NoMemory>, H) {
    let mut pause = RETRY_FIRST;
    loop {
        let tried = match attempt(&held, slabs::Wait::No) {
            Ok(done) => Ok(done),
            Err(slabs::NoMemory) => {
                #[cfg(all(not(madsim), not(feature = "shuttle")))]
                {
                    if tokio::runtime::Handle::try_current().is_ok() {
                        let (tried, back) = tokio::task::spawn_blocking(move || {
                            (attempt(&held, slabs::Wait::Yes), held)
                        })
                        .await
                        .expect("a slab allocation panicked");
                        held = back;
                        tried
                    } else {
                        attempt(&held, slabs::Wait::Yes)
                    }
                }
                #[cfg(any(madsim, feature = "shuttle"))]
                {
                    attempt(&held, slabs::Wait::Yes)
                }
            }
        };
        match tried {
            Ok(done) => return (Ok(done), held),
            Err(slabs::NoMemory) if slabs.room_may_come(arena) && total_is_the_hosts() => {
                waiting_for_memory();
                #[cfg(not(feature = "shuttle"))]
                {
                    if tokio::runtime::Handle::try_current().is_ok() {
                        tokio::time::sleep(pause).await;
                    } else {
                        std::thread::sleep(pause);
                    }
                }
                #[cfg(feature = "shuttle")]
                {
                    let _ = pause;
                    shuttle::thread::yield_now();
                }
                pause = (pause * 2).min(RETRY_MOST);
            }
            Err(slabs::NoMemory) => return (Err(slabs::NoMemory), held),
        }
    }
}

#[cfg(test)]
pub fn set_total_is_the_hosts(is: bool) {
    crate::Host::process().cache().set_total_is_the_hosts(is);
}

/// cladefs: how many times page-ins waited for memory ([`waiting_for_memory`]).
// The process's count, every simulated host's together, as a process's metrics are.
static WAITS_FOR_MEMORY: AtomicU64 = AtomicU64::new(0);

/// cladefs: says a page-in waits for memory, the host's full and relief having found nothing to
/// free: at most once every 10 s, with how many waits since, as a full host makes many (board 5662).
fn waiting_for_memory() {
    // When the process last said its page-ins wait: one warning for every host, at most every 10 s.
    static SAID_AT: AtomicU64 = AtomicU64::new(0);
    let waited = WAITS_FOR_MEMORY.fetch_add(1, Ordering::Relaxed) + 1;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let said = SAID_AT.load(Ordering::Relaxed);
    if now >= said + 10
        && SAID_AT.compare_exchange(said, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        log::warn!("cladefs: page-ins wait for memory, the host's full: {waited} waits so far");
    }
}

/// A page-in found no memory of its arena to read into.
#[derive(Debug, thiserror::Error)]
#[error("no memory to read into")]
struct NoPages;

/// The errno a page-in that failed with `error` fails its readers with: `ENOENT` for an extent
/// the cell doesn't hold, `ENOMEM` for want of memory, `EACCES` for revoked keys, `EIO` for the
/// rest.
fn read_errno(error: &anyhow::Error) -> Errno {
    if error.downcast_ref::<NoExtent>().is_some() {
        Errno::ENOENT
    } else if error.downcast_ref::<NoPages>().is_some() {
        Errno::ENOMEM
    } else if let Some(&errno) = error.downcast_ref::<Errno>() {
        errno
    } else {
        Errno::EIO
    }
}

/// Runs `page_in` on `cache`'s pager threads: under Shuttle, as a task of the test's run, which
/// its scheduler interleaves with the test's threads.
fn spawn_page_in(
    cache: &Weak<ExtentCache>,
    page_in: impl std::future::Future<Output = ()> + Send + 'static,
) {
    #[cfg(feature = "shuttle")]
    {
        let _ = cache;
        drop(shuttle::future::spawn(page_in));
    }
    #[cfg(not(feature = "shuttle"))]
    if let Some(cache) = cache.upgrade() {
        drop(cache.pager().spawn(page_in));
    }
}

/// What a cached extent's parts are read from: its contents.
pub trait Contents: Send + Sync {
    /// Reads its bytes at `offset` into `buf`: a future, which a read that waits, as a fetch from
    /// object storage does, holds no thread while it waits on.
    fn read<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>>;

    /// Fills `slab` with its `len` bytes at `offset`, and zeros past them: read into a buffer
    /// ([`Contents::read`]), and written into the slab, as the daemon maps no slab (doc-26).
    fn fill<'a>(
        &'a self,
        offset: u64,
        len: u64,
        slab: &'a PartSlab,
    ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
        Box::pin(async move {
            let mut buffer = buffers::Buffer::take(slab.len() as usize);
            let (data, past) = buffer.split_at_mut(len as usize);
            past.fill(0);
            self.read(offset, data).await?;
            slab.write(0, &buffer)?;
            Ok(())
        })
    }

    /// Where, in the extent, its parts of `extent_frame::PART` bytes begin: an offset within the
    /// first, in whole pages. A part is decompressed whole, so reading less of it costs nearly as
    /// much.
    fn phase(&self) -> u64 {
        0
    }

    /// Whether the bytes in `range` of this extent are already held readable in the host's local
    /// part cache (requiring zero remote bucket or peer GETs to read; board 15816).
    fn range_in_local_part_cache(&self, _range: Range<u64>) -> bool {
        false
    }

    /// Fills `slab` strictly from local storage / local `PartCache` with zero remote bucket or
    /// peer GETs and without triggering `Fetcher::read_ahead` (board 15816, review 461 #2938).
    /// Returns `Ok(true)` if filled, or `Ok(false)` on a local cache miss (e.g. concurrent
    /// eviction), allowing the caller to cancel the speculative page-in cleanly.
    fn fill_local_cached<'a>(
        &'a self,
        offset: u64,
        len: u64,
        slab: &'a PartSlab,
    ) -> BoxFuture<'a, std::result::Result<bool, anyhow::Error>> {
        Box::pin(async move {
            if !self.range_in_local_part_cache(offset..offset.saturating_add(len)) {
                return Ok(false);
            }
            self.fill(offset, len, slab).await?;
            Ok(true)
        })
    }
}

/// The buffers page-ins read parts into before writing them into their slabs: a few kept, the
/// pager's threads' worth, as a part's (1 MiB) is the size the C library's allocator maps and
/// unmaps each of on its own (`cladefsd::memory::MMAP_THRESHOLD`). Those past them are freed as
/// they are given back. A page-in holds one only as its thread reads a part from a cell, and copies
/// one in memory (`cladefsd::process::PAGE_INS`).
mod buffers {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // The process's pool of spare buffers: what it holds is no host's.
    static KEPT_BUFFERS: Mutex<Vec<Box<[u8]>>> = Mutex::new(Vec::new());
    // High-water cap for spare buffers across hosts initialized in this process (review 372
    // finding 2231): updated on `ExtentCache::new` so `Buffer::drop` stays lock-free on env vars.
    static MAX_KEPT: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn note_pager_threads(threads: usize) {
        MAX_KEPT.fetch_max(threads, Ordering::Relaxed);
    }

    fn kept_cap() -> usize {
        match MAX_KEPT.load(Ordering::Relaxed) {
            0 => super::PAGER_THREADS,
            n => n,
        }
    }

    /// A buffer of a part at most, given back as it is dropped.
    pub(super) struct Buffer {
        bytes: Option<Box<[u8]>>,
        len: usize,
    }

    impl Buffer {
        /// A buffer of `len` bytes, a slab's at most, its bytes whatever they were.
        pub(super) fn take(len: usize) -> Self {
            let kept = KEPT_BUFFERS.lock().unwrap().pop();
            let bytes = kept.unwrap_or_else(|| vec![0; crate::slabs::SLAB as usize].into());
            assert!(len <= bytes.len(), "a buffer of {len} bytes, past a slab's");
            Self { bytes: Some(bytes), len }
        }
    }

    impl std::ops::Deref for Buffer {
        type Target = [u8];

        fn deref(&self) -> &[u8] {
            &self.bytes.as_ref().expect("a buffer until dropped")[..self.len]
        }
    }

    impl std::ops::DerefMut for Buffer {
        fn deref_mut(&mut self) -> &mut [u8] {
            &mut self.bytes.as_mut().expect("a buffer until dropped")[..self.len]
        }
    }

    impl Drop for Buffer {
        fn drop(&mut self) {
            let mut kept = KEPT_BUFFERS.lock().unwrap();
            if kept.len() < kept_cap() {
                kept.extend(self.bytes.take());
            }
        }
    }
}

/// A sealed extent's contents, in the cells that hold it, or in object storage, if one holds it
/// without its data.
struct StoredExtent {
    /// The cells it is read through (TASK-79.7).
    holders: Arc<Holders>,
    extent: ExtentId,
    /// Where the parts of the object its data is in begin in it: its offset in the object, in
    /// whole pages, which page-ins are.
    phase: u64,
}

impl StoredExtent {
    /// `extent`, read through `holders`, laid out as `source` holds it.
    fn new(holders: Arc<Holders>, source: &ExtentHolder, extent: ExtentId) -> Self {
        // Its offset in the data of the object it is in: a segment's, its own file's, or the one
        // object storage holds it in.
        let offset = match source.place(extent) {
            Ok(Some(local_cell::Place::Run { offset, .. })) => offset,
            Ok(Some(local_cell::Place::Bucket(location))) => location.offset,
            _ => 0,
        };
        let phase = offset % extent_frame::PART / page_size() * page_size();
        Self { holders, extent, phase }
    }
}

/// Where a stored extent's bytes were found ([`StoredExtent::look`]).
enum Found {
    /// Read from a cell of the host's.
    Read,
    /// In object storage, which the fetch fetches: zero-copy part slices, as many bytes as there
    /// are (board 15886).
    Fetch(BoxFuture<'static, std::result::Result<bucket_cell::fetch::ReadChunks, anyhow::Error>>),
}

impl StoredExtent {
    /// Reads its bytes at `offset` into `buf` from the first of the cells that asked for it that
    /// holds it still (TASK-79.7), which doesn't wait for long, on the pager's thread; or finds them
    /// in object storage, to fetch, which the page-in waits for holding no thread.
    fn look(&self, offset: u64, buf: &mut [u8]) -> std::result::Result<Found, anyhow::Error> {
        stats::add(Counter::PageIns, 1);
        let id = self.extent;
        let mut failed = anyhow::Error::new(NoExtent(id));
        for (source, fetcher) in self.holders.open() {
            match local_cell::upload::blocking(|| source.read_local(id, offset, buf)) {
                Ok(()) => {
                    stats::add(Counter::PageInBytes, buf.len() as u64);
                    return Ok(Found::Read);
                }
                Err(ref error)
                    if let Some(data) = error.downcast_ref::<local_cell::BucketData>()
                        && let Some(fetcher) = fetcher =>
                {
                    let (source, location) = (source.downgrade(), data.location.clone());
                    let len = buf.len() as u64;
                    let fetched = fetched_holder(source, fetcher, id, location, offset, len);
                    return Ok(Found::Fetch(Box::pin(fetched)));
                }
                Err(error) => failed = error,
            }
        }
        Err(failed)
    }
}

impl Contents for StoredExtent {
    fn read<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
        Box::pin(async move {
            if let Found::Fetch(fetched) = self.look(offset, buf)? {
                let data = fetched.await?;
                let copied = data.copy_into(buf);
                buf[copied..].fill(0);
            }
            Ok(())
        })
    }

    /// Read from a cell into a buffer, and written; or fetched, and what is fetched written, the
    /// buffer given back while the fetch waits, so that page-ins hold buffers only as their
    /// threads read (`process::PAGE_INS`).
    fn fill<'a>(
        &'a self,
        offset: u64,
        len: u64,
        slab: &'a PartSlab,
    ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
        Box::pin(async move {
            let mut buffer = buffers::Buffer::take(slab.len() as usize);
            let (data, past) = buffer.split_at_mut(len as usize);
            past.fill(0);
            match self.look(offset, data)? {
                Found::Read => {
                    slab.write(0, &buffer)?;
                }
                Found::Fetch(fetched) => {
                    drop(buffer);
                    let data = fetched.await?;
                    let mut pos = 0u64;
                    for slice in data.slices() {
                        slab.write(pos, slice)?;
                        pos += slice.len() as u64;
                    }
                    slab.zero(pos)?;
                }
            }
            Ok(())
        })
    }

    fn phase(&self) -> u64 {
        self.phase
    }

    fn range_in_local_part_cache(&self, range: Range<u64>) -> bool {
        if range.start >= range.end {
            return false;
        }
        for (local, fetcher) in self.holders.open() {
            let Some(fetcher) = fetcher else { continue };
            let Some(cache) = fetcher.cache() else { continue };
            if let Ok(Some(local_cell::Place::Bucket(location))) = local.place(self.extent) {
                let Some(start) = location.offset.checked_add(range.start) else {
                    return false;
                };
                let Some(end) = location.offset.checked_add(range.end) else {
                    return false;
                };
                let first_part = start / extent_frame::PART;
                let last_part = (end - 1) / extent_frame::PART;
                return (first_part..=last_part)
                    .all(|part| cache.holds_readable_part(&location.key, part));
            }
        }
        false
    }

    fn fill_local_cached<'a>(
        &'a self,
        offset: u64,
        len: u64,
        slab: &'a PartSlab,
    ) -> BoxFuture<'a, std::result::Result<bool, anyhow::Error>> {
        Box::pin(async move {
            let id = self.extent;
            for (local, fetcher) in self.holders.open() {
                let Some(fetcher) = fetcher else { continue };
                if let Ok(Some(local_cell::Place::Bucket(location))) = local.place(id) {
                    let Some(data) =
                        fetcher.read_local_cached_chunks(id, location, offset, len).await?
                    else {
                        return Ok(false);
                    };
                    stats::add(Counter::PageInBytes, data.len() as u64);
                    let mut pos = 0u64;
                    for slice in data.slices() {
                        slab.write(pos, slice)?;
                        pos += slice.len() as u64;
                    }
                    slab.zero(pos)?;
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }
}

/// cladefs: reads `buf.len()` bytes at `offset` in `id`, as `local` holds it: an extent freed
/// since it was mapped, which its uploader keeps, reads as kept. One `local` holds
/// in the bucket fails with [`local_cell::BucketData`], saying where.
fn read_local(
    local: &LocalCell<HostDir>,
    id: ExtentId,
    offset: u64,
    buf: &mut [u8],
) -> anyhow::Result<()> {
    match local.read(id, offset, buf) {
        Err(error) if error.downcast_ref::<NoExtent>().is_some() => {
            local.read_kept(id, offset, buf)
        }
        read => read,
    }
}

/// cladefs: fetches `len` bytes at `offset` in `id`, which `local` held at `location` in the
/// bucket, through `fetcher`: as many as it holds; or reads them where `local` holds it now,
/// relocated meanwhile (`HostFetcher::read_following`, doc-27). The cell held weakly, as the cache
/// holds its cells, and looked at only if the fetch finds its object gone: the cache keeps none
/// open, nor its files, once it closes.
pub async fn fetched(
    local: Weak<LocalCell<HostDir>>,
    fetcher: Arc<crate::bucket::HostFetcher>,
    id: ExtentId,
    location: extent_frame::segment::Location,
    offset: u64,
    len: u64,
) -> anyhow::Result<bucket_cell::fetch::ReadChunks> {
    fetched_holder(WeakHolder::Local(local), fetcher, id, location, offset, len).await
}

async fn fetched_holder(
    source: WeakHolder,
    fetcher: Arc<crate::bucket::HostFetcher>,
    id: ExtentId,
    location: extent_frame::segment::Location,
    offset: u64,
    len: u64,
) -> anyhow::Result<bucket_cell::fetch::ReadChunks> {
    let again = || {
        let source = source.upgrade().ok_or_else(|| {
            anyhow::Error::new(NoExtent(id)).context("its cell closed as it was fetched")
        })?;
        let mut here = vec![0; len as usize];
        source.read_local(id, offset, &mut here).map(|()| here)
    };
    match fetcher.read_following_chunks(id, location, (offset, len), again).await? {
        Followed::Fetched(data) => {
            stats::add(Counter::FetchedBytes, data.len() as u64);
            Ok(data)
        }
        Followed::Here(here) => {
            stats::add(Counter::PageInBytes, here.len() as u64);
            Ok(bucket_cell::fetch::ReadChunks::from_vec(here))
        }
    }
}

/// Promoted tenant copies attached to a default-arena [`CachedExtent`], indexed by each tenant
/// copy's unique `eviction_id` (TASK-234, board 14750, hotbed review 408 #2495/#2498/#2499,
/// review 410 #2519/#2520):
/// - `resident`: strong refs ONLY for tenant copies that currently hold at least one resident part
///   (`present > 0`), so `fill()` skips empty copies in O(1) and `evict_pages_with_cause()`
///   releases each emptied source by `eviction_id` in O(1).
/// - `tracked`: weak links to every still-live promoted tenant copy for trim-idle, punch-marking,
///   and revocation; `CachedExtent::drop` removes its own entry in O(1) so dead `Weak` allocations
///   never accumulate on long-lived public extents.
#[derive(Default)]
struct PromotedSources {
    resident: HashMap<u64, Arc<CachedExtent>>,
    tracked: HashMap<u64, Weak<CachedExtent>>,
}

/// cladefs: where a page-in read its part from, which it says once it has, before its pages are
/// in: none if from the host's cells alone, which go to no fetcher ([`trace::sourced`],
/// TASK-672.2).
type Landed = OnceLock<Option<trace::Source>>;

/// What an eviction leaves in its part's slot: its number, which holds no memory, the slab being
/// its eviction's ([`Eviction`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EvictionToken(u64);

impl EvictionToken {
    /// A token no other eviction has.
    fn new() -> Self {
        // Numbers the process gives out: unique among simulated hosts too, all it asks.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// Intra-extent read-ahead policy for [`CachedExtent::bring_in_inner`] (board 15703, board 15816).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadAhead {
    /// Never trigger intra-extent `PARTS_AHEAD`.
    None,
    /// Read ahead up to [`PARTS_AHEAD`] consecutive following parts ONLY when already held
    /// readable in the host's local part cache (zero remote bucket/peer GETs).
    LocalCacheOnly,
    /// Sequential continuation reads ahead [`PARTS_AHEAD`] from any source; first touch at part 0
    /// reads ahead only consecutive following parts already held readable in the local part cache.
    Full,
}

/// A part of a cached extent.
enum PartSlot {
    /// Never paged in yet.
    Absent,
    /// Evicted at the given `ExtentCache::clock_ms`; faulting a governor-evicted part back in
    /// within [`REFAULT_WINDOW_MS`] records a refault for the memory governor.
    Evicted { at_ms: u64, by_governor: bool },
    /// Being read in, which [`CachedExtent::changed`] tells of the end of.
    Filling,
    /// In memory: its slab, the slot's.
    Present(PartSlab),
    /// Being evicted, by the eviction holding the token, which holds the slab: unmapped from the
    /// windows that map it, then freed.
    Evicting(EvictionToken),
    /// Its read in failed, as the next waiting for it are told; asked for again, it is read in
    /// anew.
    Failed(Errno),
}

/// A part's slab, taken out of its slot by an eviction, the eviction's alone, which frees it once
/// it has unmapped it from the windows ([`CachedExtent::evict_pages`]).
struct Eviction {
    part: usize,
    slab: PartSlab,
    token: EvictionToken,
}

/// The runs evictions of an extent's parts hold: what a window's pages of them are found by.
struct Evicted {
    arena: ArenaId,
    /// The runs, by their offsets in the arena's object: start to end.
    runs: std::collections::BTreeMap<u64, u64>,
}

impl Evicted {
    fn new(arena: ArenaId, evictions: &[Eviction]) -> Self {
        let runs = (evictions.iter())
            .map(|eviction| {
                let at = eviction.slab.location().offset;
                (at, at + eviction.slab.len())
            })
            .collect();
        Self { arena, runs }
    }

    /// Whether the page at `at` is of a run evicted.
    fn contains(&self, at: PhysLocation) -> bool {
        at.arena == self.arena
            && (self.runs.range(..=at.offset).next_back()).is_some_and(|(_, end)| at.offset < *end)
    }
}

/// A cached extent's parts, and the windows that map them, under its lock.
struct Parts {
    slots: Vec<PartSlot>,
    /// Consecutive cold `cachestat(2)` observations per part; reset on install/eviction/activity.
    cold_strikes: Vec<u8>,
    /// The windows that map it, each once, by its identity ([`window_identity`]).
    windows: HashMap<usize, Weak<Window>>,
    /// The part after the last a page-in asked for: where a reader reading on asks next. Starts
    /// `None` so a first scattered touch on part 0 does not unconditionally trigger `PARTS_AHEAD`
    /// before sequential continuation is observed (board 15703).
    next: Option<usize>,
    /// cladefs: set by [`CachedExtent::revoke`] when `cache::forget` drops this extent: any
    /// in-flight `Filling` page-in discards its slab instead of publishing it, and every waiter
    /// fails with `EACCES` (TASK-630, board 2658, board 5544, board 2704).
    revoked: bool,
    /// cladefs: set by [`CachedExtent::retire_owned`] when [`ExtentCache::evict_owned_cell`]
    /// removes a closing or deleted cell's sole-owned extent (board 15816, board 15861). Unlike
    /// `revoked` (cryptographic shred), parts with `pins > 0` remain intact in the arena memfd
    /// while a `Filling::Eager` VM is exit-fenced (board 15421), and are immediately evicted and
    /// punched once their final pin drops in `unplace_pinned`.
    evict_on_unpin: bool,
    /// cladefs: per part, how many lists place it ([`CachedExtent::place`], board 14629): while
    /// any does, it is paged in at one place, its home, kept as it is evicted.
    placements: Vec<u32>,
    /// cladefs: per part, how many of its placements pin it ([`CachedExtent::place_pinned`],
    /// board 15017): while any does, nothing evicts it.
    pins: Vec<u32>,
    /// cladefs: how many parts are currently `Present` with `pins[part] == 0`. An extent is in
    /// `cache.eviction` iff `evictable > 0` (review 242 finding 1264).
    evictable: usize,
    /// cladefs: per part placed, its home while its slot holds no slab: placed, holding no memory
    /// (`slabs::HostSlabs::place`), or depopulated as it was evicted. A page-in takes it, filling
    /// it where it is; a part present holds its home in its slot.
    homes: Vec<Option<PartSlab>>,
}

/// cladefs: where a part of a cached extent is paged in ([`CachedExtent::place`], board 14629):
/// its pages of the extent, and where the first of them is in its arena's object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub pages: Range<u64>,
    pub at: PhysLocation,
}

/// The part page `page` of an extent is in: of an object's parts (`extent_frame::PART`), which a
/// sealed extent's data is stored and fetched in, its first shortened by the extent's `phase`
/// ([`Contents::phase`]).
fn part_index(page: u64, phase: u64) -> usize {
    ((page * page_size() + phase) / extent_frame::PART) as usize
}

/// The identity of `window`, the same for each of its handles: what an extent's window set keys it
/// by.
fn window_identity(window: &Window) -> usize {
    window as *const Window as usize
}

/// A sealed extent in the cache: a table of its parts. See the module docs.
pub struct CachedExtent {
    cache: Weak<ExtentCache>,
    slabs: Arc<slabs::HostSlabs>,
    eviction_id: u64,
    arena: ArenaId,
    extent: ExtentId,
    contents: Box<dyn Contents>,
    len: u64,
    parts: SharedLock<Mutex<Parts>>,
    /// How many of its parts are in memory, which relief asks of every extent cached (TASK-92.33).
    present: AtomicUsize,
    /// Whether any live window currently maps this extent, updated under `parts` so
    /// [`EvictionIndex::pop_next`] can verify mapped status without taking `parts` (board 12315).
    mapped: AtomicBool,
    /// When it was last asked for or faulted on, by `ExtentCache::clock`: those longest ago are
    /// evicted first (TASK-50.3, TASK-92.32).
    used: AtomicU64,
    /// Notified as parts come in, fail to, or go.
    changed: event_listener::Event,
    /// cladefs: freed, and let go of by the cache for good ([`ExtentCache::freed`]): no window maps
    /// it any more ([`Source::is_retired`], board 14723).
    retired: AtomicBool,
    /// Tenant-arena copies promoted into this default-arena extent (board 14750, hotbed review
    /// 408 #2495, #2498, #2499; review 410 #2519, #2520).
    promoted_from: SharedLock<Mutex<PromotedSources>>,
    /// If this tenant-arena extent was promoted into the default arena, points weakly to the live
    /// default-arena [`CachedExtent`] so pending `MAP`s, `hold_for_swap`, and live-swap resume
    /// resolve the current source atomically without forming an `Arc` cycle with
    /// [`Self::promoted_from`] (hotbed review 408 #2496, #2497; review 409 #2503).
    promoted_to: OnceLock<Weak<CachedExtent>>,
}

// SAFETY: Every field of `CachedExtent` is `Send + Sync`, verified exhaustively by
// `_assert_cached_extent_fields_send_sync` below. Declaring `Send`/`Sync` explicitly breaks the
// direct `CachedExtent -> OnceLock<Weak<CachedExtent>> -> CachedExtent` auto-trait cycle that
// otherwise overflows rustc's recursion limit and causes huge compile-time slowdowns across all
// downstream crates.
unsafe impl Send for CachedExtent {}
// SAFETY: See `unsafe impl Send for CachedExtent`.
unsafe impl Sync for CachedExtent {}

const _: () = {
    fn assert_send_sync<T: Send + Sync>(_: &T) {}
    #[allow(dead_code)]
    fn _assert_cached_extent_fields_send_sync(c: &CachedExtent) {
        let CachedExtent {
            cache,
            slabs,
            eviction_id,
            arena,
            extent,
            contents,
            len,
            parts,
            present,
            mapped,
            used,
            changed,
            retired,
            promoted_from,
            promoted_to,
        } = c;
        assert_send_sync(cache);
        assert_send_sync(slabs);
        assert_send_sync(eviction_id);
        assert_send_sync(arena);
        assert_send_sync(extent);
        assert_send_sync(contents);
        assert_send_sync(len);
        assert_send_sync(parts);
        assert_send_sync(present);
        assert_send_sync(mapped);
        assert_send_sync(used);
        assert_send_sync(changed);
        assert_send_sync(retired);
        assert_send_sync(promoted_from);
        assert_send_sync(promoted_to);
    }
};

impl Drop for CachedExtent {
    fn drop(&mut self) {
        if let Some(cache) = self.cache.upgrade() {
            cache.eviction_remove(self.eviction_id);
        }
        // Unregister our weak link from the promoted default-arena extent in O(1) so dead `Weak`
        // allocations never linger on a long-lived public extent (hotbed review 410 #2520).
        if let Some(promoted) = self.promoted_to() {
            promoted.untrack_promoted(self.eviction_id);
        }
    }
}

impl CachedExtent {
    /// `extent`, of `len` bytes, read from `contents` into slabs of `arena` on `cache`.
    pub fn new_on(
        cache: &Arc<ExtentCache>,
        arena: ArenaId,
        extent: ExtentId,
        contents: Box<dyn Contents>,
        len: u64,
    ) -> Self {
        let phase = contents.phase();
        let pages = len.div_ceil(page_size());
        let count = pages.checked_sub(1).map_or(0, |last| part_index(last, phase) + 1);
        let slots = std::iter::repeat_with(|| PartSlot::Absent).take(count).collect();
        // Require sequential continuation before intra-extent `PARTS_AHEAD` fires (board 15703).
        let parts = Parts {
            slots,
            cold_strikes: vec![0u8; count],
            windows: HashMap::new(),
            next: None,
            revoked: false,
            evict_on_unpin: false,
            placements: vec![0; count],
            pins: vec![0; count],
            evictable: 0,
            homes: std::iter::repeat_with(|| None).take(count).collect(),
        };
        let eviction_id = cache.next_eviction_id.fetch_add(1, Ordering::Relaxed);
        Self {
            cache: Arc::downgrade(cache),
            slabs: cache.slabs.clone(),
            eviction_id,
            arena,
            extent,
            contents,
            len,
            parts: SharedLock::new("cached extent parts", Mutex::new(parts)),
            present: AtomicUsize::new(0),
            mapped: AtomicBool::new(false),
            used: AtomicU64::new(0),
            changed: event_listener::Event::new(),
            retired: AtomicBool::new(false),
            promoted_from: SharedLock::new(
                "promoted extent sources",
                Mutex::new(PromotedSources::default()),
            ),
            promoted_to: OnceLock::new(),
        }
    }

    #[cfg(test)]
    pub fn new(arena: ArenaId, extent: ExtentId, contents: Box<dyn Contents>, len: u64) -> Self {
        Self::new_on(crate::Host::process().cache(), arena, extent, contents, len)
    }

    /// Returns the default-arena [`CachedExtent`] this tenant copy was promoted to, if it is still
    /// live (hotbed review 408 #2496, #2497; review 409 #2503).
    pub fn promoted_to(&self) -> Option<Arc<Self>> {
        self.promoted_to.get().and_then(Weak::upgrade)
    }

    /// Returns the current [`CachedExtent`]: the promoted default-arena copy if this tenant copy
    /// was promoted and the target is still live, otherwise `self` (hotbed review 408 #2496,
    /// #2497; review 409 #2503).
    pub fn current(self: &Arc<Self>) -> Arc<Self> {
        self.promoted_to().unwrap_or_else(|| Arc::clone(self))
    }

    /// Attaches promoted tenant copies to this default-arena extent in O(k), holding strong
    /// references ONLY for copies that currently have resident parts (`present > 0`) while keeping
    /// weak links indexed by `eviction_id` (hotbed review 408 #2495, #2498, #2499; review 409
    /// #2503; review 410 #2519, #2520).
    fn attach_promoted(&self, sources: &[Arc<Self>]) {
        let mut promoted = self.promoted_from.with(Mutex::lock);
        for other in sources {
            promoted.tracked.insert(other.eviction_id, Arc::downgrade(other));
            if other.present.load(Ordering::SeqCst) > 0 {
                promoted.resident.insert(other.eviction_id, Arc::clone(other));
            }
        }
    }

    /// Registers a promoted tenant source whose `present` count just transitioned `0 -> 1` (e.g.
    /// from an in-flight `read_part` finishing after promotion) into `promoted_from.resident` so
    /// subsequent public fills can copy from it and evict it (hotbed review 414 #2555).
    fn register_promoted_resident(&self, source: &Arc<Self>) {
        let mut promoted = self.promoted_from.with(Mutex::lock);
        if source.present.load(Ordering::SeqCst) > 0 {
            promoted.tracked.entry(source.eviction_id).or_insert_with(|| Arc::downgrade(source));
            promoted.resident.insert(source.eviction_id, Arc::clone(source));
        }
    }

    /// Releases the strong reference for promoted tenant source `eviction_id` in O(1) once it no
    /// longer holds any resident parts, dropping the `Arc` outside `self.promoted_from` (hotbed
    /// review 410 #2519).
    fn release_promoted_resident(&self, eviction_id: u64) {
        let dropped = {
            let mut promoted = self.promoted_from.with(Mutex::lock);
            match promoted.resident.get(&eviction_id) {
                Some(arc) if arc.present.load(Ordering::SeqCst) == 0 => {
                    promoted.resident.remove(&eviction_id)
                }
                _ => None,
            }
        };
        drop(dropped);
    }

    /// Removes the weak tracking entry for promoted tenant source `eviction_id` in O(1) when that
    /// tenant source is dropped (hotbed review 410 #2520).
    fn untrack_promoted(&self, eviction_id: u64) {
        self.promoted_from.with(Mutex::lock).tracked.remove(&eviction_id);
    }

    /// `(resident_count, tracked_count)` of promoted tenant sources currently attached to this
    /// extent (for tests verifying O(1) release and zero leaked weak entries).
    #[cfg(test)]
    pub fn promoted_counts(&self) -> (usize, usize) {
        let promoted = self.promoted_from.with(Mutex::lock);
        (promoted.resident.len(), promoted.tracked.len())
    }

    /// Whether every part of `self` overlapping `pages` is currently `PartSlot::Present` (used to
    /// ensure straddling tenant parts are only evicted once every overlapping default part has
    /// been migrated; hotbed review 414 #2556).
    fn all_parts_present(&self, pages: Range<u64>) -> bool {
        let parts = self.parts.with(Mutex::lock);
        self.parts_of(pages).all(|part| matches!(parts.slots.get(part), Some(PartSlot::Present(_))))
    }

    /// The extent this cached entry holds.
    pub fn extent(&self) -> ExtentId {
        self.extent
    }

    /// The arena holding this cached entry's slabs.
    pub fn arena(&self) -> ArenaId {
        self.arena
    }

    /// Whether this cached entry has been revoked by [`ExtentCache::forget`].
    pub fn is_revoked(&self) -> bool {
        self.parts.with(Mutex::lock).revoked
    }

    /// Notes that it is in use now: asked for, or faulted on, as a guest keeping its mapping asks
    /// for it only once (TASK-92.32).
    fn used(&self) {
        if let Some(cache) = self.cache.upgrade() {
            self.used.store(cache.clock.fetch_add(1, Ordering::Relaxed) + 1, Ordering::Relaxed);
        }
    }

    /// When relief evicts it, those first that sort first: whether a window maps it, as what
    /// guests keep mapped they may use without a sign, and an eviction takes from all of them,
    /// then when it was last used. `None` with nothing in memory to evict.
    #[cfg(test)]
    pub fn eviction_order(&self) -> Option<(bool, u64)> {
        // Relaxed: tests' view, read when nothing else runs.
        if self.present.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let parts = self.parts.with(Mutex::lock);
        let mapped = parts.windows.values().any(|window| window.strong_count() > 0);
        Some((mapped, self.used.load(Ordering::Relaxed)))
    }

    /// Evicts individual present parts whose backing slabs Linux MGLRU has completely paged out to
    /// swap and marked cold (`cached_pages == 0 && evicted_pages > 0 && recently_evicted_pages ==
    /// 0`) on two consecutive scans. All `cachestat(2)` syscalls execute outside `self.parts` so
    /// DAX faults are never blocked.
    #[cfg_attr(any(not(target_os = "linux"), madsim), allow(dead_code))]
    fn evict_kernel_cold(&self, max_bytes: u64) -> u64 {
        // Relaxed: a hint; a stale zero skips one scan, the next sees it.
        if self.present.load(Ordering::Relaxed) == 0 || max_bytes == 0 {
            return 0;
        }
        let handles: Vec<(usize, std::sync::Arc<std::os::fd::OwnedFd>, u64, u64)> = {
            let parts = self.parts.with(Mutex::lock);
            parts
                .slots
                .iter()
                .enumerate()
                .filter_map(|(part, slot)| {
                    if parts.pins[part] > 0 {
                        return None;
                    }
                    let PartSlot::Present(slab) = slot else { return None };
                    let (fd, off, len) = slab.residency_handle();
                    Some((part, fd, off, len))
                })
                .collect()
        };
        if handles.is_empty() {
            return 0;
        }
        let mut results = Vec::with_capacity(handles.len());
        for (part, fd, off, len) in handles {
            let Some(res) = crate::slabs::cachestat_range(&fd, off, len) else {
                return 0;
            };
            let is_cold =
                res.cached_pages == 0 && res.evicted_pages > 0 && res.recently_evicted_pages == 0;
            results.push((part, off, len, is_cold));
        }
        let cold_parts: Vec<usize> = {
            let mut parts = self.parts.with(Mutex::lock);
            let mut ready = Vec::new();
            for (part, off, len, is_cold) in results {
                let Some(PartSlot::Present(slab)) = parts.slots.get(part) else {
                    continue;
                };
                // Ignore stale samples if this slot was evicted and refilled while unlocked.
                if !slab.same_range(off, len) {
                    continue;
                }
                if is_cold {
                    parts.cold_strikes[part] = parts.cold_strikes[part].saturating_add(1);
                    if parts.cold_strikes[part] >= 2 {
                        parts.cold_strikes[part] = 0;
                        ready.push(part);
                    }
                } else {
                    parts.cold_strikes[part] = 0;
                }
            }
            ready
        };
        let mut harvested = 0u64;
        for part in cold_parts {
            if harvested >= max_bytes {
                break;
            }
            harvested += self.evict_pages_with_cause(self.part_pages(part), false);
        }
        harvested
    }

    /// How many pages it is.
    fn pages(&self) -> u64 {
        self.len.div_ceil(page_size())
    }

    /// The part `page` is in ([`part_index`]).
    fn part_of(&self, page: u64) -> usize {
        part_index(page, self.contents.phase())
    }

    /// The pages of its part `part`.
    fn part_pages(&self, part: usize) -> Range<u64> {
        let (ps, phase, part) = (page_size(), self.contents.phase(), part as u64);
        let start = (part * extent_frame::PART).saturating_sub(phase) / ps;
        let end = ((part + 1) * extent_frame::PART - phase).div_ceil(ps).min(self.pages());
        start..end
    }

    /// The parts holding its pages `pages`.
    fn parts_of(&self, pages: Range<u64>) -> Range<usize> {
        let end = pages.end.min(self.pages());
        match pages.start < end {
            true => self.part_of(pages.start)..self.part_of(end - 1) + 1,
            false => 0..0,
        }
    }

    /// How many of its pages are in memory.
    #[cfg(any(test, feature = "testing"))]
    pub fn held(&self) -> u64 {
        let parts = self.parts.with(Mutex::lock);
        let present = parts.slots.iter().map(|slot| match slot {
            PartSlot::Present(slab) => slab.pages(),
            _ => 0,
        });
        present.sum()
    }

    /// How many windows its window set holds, those gone included until it next lets go of them.
    #[cfg(test)]
    pub fn windows_held(&self) -> usize {
        self.parts.with(Mutex::lock).windows.len()
    }

    /// Reads its bytes at `offset` into `data`, reading in its parts that aren't in memory, as a
    /// read of the extent that maps nothing does, awaiting them, holding no thread (doc-24, step
    /// 5). Past its end, zeros. cladefs: a part in memory is read from its slab as it is found,
    /// allocating nothing; one not, brought in first (`Source::bring_in`, a future boxed),
    /// TASK-453.
    pub async fn read(self: &Arc<Self>, offset: u64, data: &mut [u8]) -> Result<()> {
        let ps = page_size();
        let held = self.len.saturating_sub(offset).min(data.len() as u64) as usize;
        let (bytes, zeros) = data.split_at_mut(held);
        zeros.fill(0);
        let mut done = 0;
        while done < bytes.len() {
            let at = offset + done as u64;
            let page = at / ps;
            {
                let parts = self.parts.with(Mutex::lock);
                if parts.revoked {
                    return Err(Errno::EACCES);
                }
                let part = self.part_of(page);
                if let Some(PartSlot::Present(slab)) = parts.slots.get(part) {
                    let within = at - self.part_pages(part).start * ps;
                    let len = ((slab.len() - within) as usize).min(bytes.len() - done);
                    if let Err(err) = slab.read(within, &mut bytes[done..done + len]) {
                        log::error!("cladefs: reading {:?} from its slab: {err}", self.extent);
                        return Err(Errno::EIO);
                    }
                    done += len;
                    continue;
                }
            }
            // Read in, then read, unless evicted meanwhile: read in again.
            self.clone().bring_in(page).await?;
        }
        Ok(())
    }

    /// Marks its parts `parts` filling, as far as they aren't in memory or being read in, and
    /// returns those it marked, to read in; under its lock.
    fn mark_filling(table: &mut Parts, parts: impl IntoIterator<Item = usize>) -> Vec<usize> {
        (parts.into_iter())
            .filter(|&part| {
                let slot = &mut table.slots[part];
                let wanted = matches!(
                    slot,
                    PartSlot::Absent | PartSlot::Evicted { .. } | PartSlot::Failed(_)
                );
                if wanted {
                    *slot = PartSlot::Filling;
                }
                wanted
            })
            .collect()
    }

    /// cladefs: reads the parts of it holding its `len` bytes at `offset` into memory, ahead of
    /// any reader, as page-ins read them: those neither in memory nor being read in. Not as a
    /// reader reading on: what a page-in reads ahead of one it reads nothing of. How many parts it
    /// read in, once none of them is being read in any more. What a fork reads ahead of its guest
    /// of what its version's evidence predicts (`crate::evidence`, board 6225).
    pub async fn read_ahead(self: &Arc<Self>, offset: u64, len: u64) -> u64 {
        self.used();
        let ps = page_size();
        let pages = offset / ps..offset.saturating_add(len).div_ceil(ps);
        let parts = {
            let mut table = self.parts.with(Mutex::lock);
            Self::mark_filling(&mut table, self.parts_of(pages))
        };
        // Read in by the pager, as a page-in is, so that the reader's going leaves none of them
        // filling, which a fault would wait on for good.
        for &part in &parts {
            let span = self.page_in_span(part);
            spawn_page_in(&self.cache, self.clone().read_part(part, span, None, false));
        }
        loop {
            let listener = {
                let table = self.parts.with(Mutex::lock);
                let filling = |part: &usize| matches!(table.slots[*part], PartSlot::Filling);
                if !parts.iter().any(filling) {
                    return parts
                        .iter()
                        .filter(|&&part| matches!(table.slots[part], PartSlot::Present(_)))
                        .count() as u64;
                }
                // Listened for under the lock, which what changes a part takes.
                self.changed.listen()
            };
            listener.await;
        }
    }

    /// Non-filling read from already-resident slabs: copies `offset..offset + data.len()` (filling
    /// past-EOF with zeros) and returns `Ok(true)` if every covering part is currently
    /// `PartSlot::Present`, or `Ok(false)` if any part is not resident without initiating any
    /// storage I/O or read-ahead (review 389 finding 2357).
    pub fn try_read_present(&self, offset: u64, data: &mut [u8]) -> Result<bool> {
        let ps = page_size();
        let held = self.len.saturating_sub(offset).min(data.len() as u64) as usize;
        let (bytes, zeros) = data.split_at_mut(held);
        let parts = self.parts.with(Mutex::lock);
        if parts.revoked {
            return Err(Errno::EACCES);
        }
        let mut done = 0;
        while done < bytes.len() {
            let at = offset + done as u64;
            let page = at / ps;
            let part = self.part_of(page);
            let Some(PartSlot::Present(slab)) = parts.slots.get(part) else {
                return Ok(false);
            };
            let within = at - self.part_pages(part).start * ps;
            let len = ((slab.len() - within) as usize).min(bytes.len() - done);
            if let Err(err) = slab.read(within, &mut bytes[done..done + len]) {
                log::error!("cladefs: reading {:?} from its slab: {err}", self.extent);
                return Err(Errno::EIO);
            }
            done += len;
        }
        zeros.fill(0);
        Ok(true)
    }

    /// Phase-aware, budget-capped variant of [`CachedExtent::read_ahead`] (board 15559, review 387
    /// #2334/#2336, review 389 #2359/#2361, review 393 #2375): atomically deducts each unpopulated
    /// part's slot from `budget_parts` and actual slab size from `budget_bytes` under `self.parts`
    /// lock as it transitions the slot to `PartSlot::Filling`, holds `credit` inside each
    /// dispatched pager task until `read_part` completes, and awaits BOTH newly admitted AND
    /// already-`Filling` slots in the range. Returns `(newly_filled_parts, fully_warmed)` where
    /// `fully_warmed` is `true` only if every part covering `offset..offset + len` was admitted
    /// within budget and is `PartSlot::Present` at completion (never `true` if an already-filling
    /// part failed or a previously present part was evicted while awaiting).
    pub async fn read_ahead_budgeted(
        self: &Arc<Self>,
        offset: u64,
        len: u64,
        budget_bytes: &mut u64,
        budget_parts: &mut usize,
        credit: Option<Arc<dyn std::any::Any + Send + Sync>>,
    ) -> (u64, bool) {
        let clamped = self.len.saturating_sub(offset).min(len);
        if clamped == 0 {
            return (0, true);
        }
        self.used();
        let ps = page_size();
        let pages = offset / ps..offset.saturating_add(clamped).div_ceil(ps);
        let range_parts: Vec<usize> = self.parts_of(pages).collect();
        let (admitted, wait_parts, fully_admitted) = {
            let mut table = self.parts.with(Mutex::lock);
            if table.revoked {
                return (0, false);
            }
            let mut admitted = Vec::new();
            let mut wait_parts = Vec::new();
            let mut full = true;
            for &part in &range_parts {
                let slot = &mut table.slots[part];
                match slot {
                    PartSlot::Present(_) => continue,
                    PartSlot::Filling => {
                        wait_parts.push(part);
                        continue;
                    }
                    PartSlot::Evicting(_) => {
                        full = false;
                        break;
                    }
                    PartSlot::Absent | PartSlot::Evicted { .. } | PartSlot::Failed(_) => {}
                }
                let p = self.part_pages(part);
                let part_bytes = (p.end - p.start) * ps;
                if *budget_parts == 0 || part_bytes > *budget_bytes {
                    full = false;
                    break;
                }
                *budget_parts -= 1;
                *budget_bytes -= part_bytes;
                *slot = PartSlot::Filling;
                admitted.push(part);
                wait_parts.push(part);
            }
            (admitted, wait_parts, full)
        };
        for &part in &admitted {
            let span = self.page_in_span(part);
            let hold = credit.clone();
            let this = self.clone();
            spawn_page_in(&self.cache, async move {
                let _hold = hold;
                this.read_part(part, span, None, false).await;
            });
        }
        if wait_parts.is_empty() {
            return (0, fully_admitted);
        }
        loop {
            let listener = {
                let table = self.parts.with(Mutex::lock);
                let filling = |part: &usize| matches!(table.slots[*part], PartSlot::Filling);
                if !wait_parts.iter().any(filling) {
                    let newly_filled = admitted
                        .iter()
                        .filter(|&&part| matches!(table.slots[part], PartSlot::Present(_)))
                        .count() as u64;
                    let all_present = !table.revoked
                        && range_parts
                            .iter()
                            .all(|&part| matches!(table.slots[part], PartSlot::Present(_)));
                    return (newly_filled, fully_admitted && all_present);
                }
                self.changed.listen()
            };
            listener.await;
        }
    }

    /// Exact bytes that [`CachedExtent::read_ahead`] would fill across currently unpopulated parts
    /// spanning `offset..offset + len` (0 for parts already `Present` or `Filling`), using each
    /// part's actual slab size (board 15559, review 380 finding 2301).
    pub fn pending_part_bytes(&self, offset: u64, len: u64) -> u64 {
        let clamped = self.len.saturating_sub(offset).min(len);
        if clamped == 0 {
            return 0;
        }
        let ps = page_size();
        let pages = offset / ps..offset.saturating_add(clamped).div_ceil(ps);
        let table = self.parts.with(Mutex::lock);
        self.parts_of(pages)
            .filter(|&part| {
                matches!(
                    table.slots[part],
                    PartSlot::Absent | PartSlot::Evicted { .. } | PartSlot::Failed(_)
                )
            })
            .map(|part| {
                let p = self.part_pages(part);
                (p.end - p.start) * ps
            })
            .sum()
    }

    /// cladefs: brings the parts holding `len` bytes at `offset` into memory in parallel through
    /// the pager pool, returning an error if the extent is revoked or any part fails to read
    /// (board 11681). Used by `MAP_MANY` with `MAP_MANY_WARM` so lazy memory-cell node maps warm
    /// the daemon's cache directly without copying plaintext across IPC.
    pub async fn warm(self: &Arc<Self>, offset: u64, len: u64) -> Result<()> {
        let clamped = self.len.saturating_sub(offset).min(len);
        if clamped == 0 {
            return Ok(());
        }
        self.used();
        let ps = page_size();
        let pages = offset / ps..offset.saturating_add(clamped).div_ceil(ps);
        let want: Vec<usize> = self.parts_of(pages).collect();
        let to_fill = {
            let mut table = self.parts.with(Mutex::lock);
            if table.revoked {
                return Err(Errno::EACCES);
            }
            Self::mark_filling(&mut table, want.iter().copied())
        };
        for &part in &to_fill {
            let span = self.page_in_span(part);
            spawn_page_in(&self.cache, self.clone().read_part(part, span, None, false));
        }
        loop {
            let mut retry_fill = Vec::new();
            let listener = {
                let mut table = self.parts.with(Mutex::lock);
                if table.revoked {
                    return Err(Errno::EACCES);
                }
                // Re-admit any part whose speculative local-only read-ahead missed the local part
                // cache and reset `Filling -> Absent` (board 15816, review 462 #2948) as a real
                // demand fill so `warm` never reports success for an absent part.
                let absent: Vec<usize> = want
                    .iter()
                    .copied()
                    .filter(|&part| matches!(table.slots[part], PartSlot::Absent))
                    .collect();
                if !absent.is_empty() {
                    retry_fill = Self::mark_filling(&mut table, absent);
                }
                if retry_fill.is_empty()
                    && !want.iter().any(|&part| matches!(table.slots[part], PartSlot::Filling))
                {
                    for &part in &want {
                        if let PartSlot::Failed(errno) = table.slots[part] {
                            return Err(errno);
                        }
                    }
                    return Ok(());
                }
                self.changed.listen()
            };
            for part in retry_fill {
                let span = self.page_in_span(part);
                spawn_page_in(&self.cache, self.clone().read_part(part, span, None, false));
            }
            listener.await;
        }
    }

    /// Copies its `len` bytes at `offset`, and zeros past them, into `slab`, if its parts they are
    /// of are all in memory: whether they were (TASK-234). A part laid out as `slab` is copied from
    /// its slab in the kernel; others are read from their slabs into a buffer, and written.
    fn copy_into(
        &self,
        offset: u64,
        len: u64,
        slab: &PartSlab,
    ) -> std::result::Result<bool, anyhow::Error> {
        let ps = page_size();
        let parts = self.parts.with(Mutex::lock);
        let pages = offset / ps..(offset + slab.len()).div_ceil(ps);
        let mut present = Vec::new();
        for part in self.parts_of(pages.clone()) {
            let PartSlot::Present(from) = &parts.slots[part] else { return Ok(false) };
            present.push((self.part_pages(part), from));
        }
        if let [(from_pages, from)] = &present[..]
            && *from_pages == pages
            && from.len() == slab.len()
        {
            slab.copy_from(from)?;
            return Ok(true);
        }
        let mut buffer = buffers::Buffer::take(slab.len() as usize);
        buffer.fill(0);
        for (from_pages, from) in present {
            let start = from_pages.start.max(pages.start);
            let end = from_pages.end.min(pages.end);
            let within = (start - from_pages.start) * ps;
            let into = ((start - pages.start) * ps) as usize;
            let bytes = ((end - start) * ps) as usize;
            from.read(within, &mut buffer[into..into + bytes])?;
        }
        buffer[len as usize..].fill(0);
        slab.write(0, &buffer)?;
        Ok(true)
    }

    /// The windows that map it.
    fn windows(&self) -> Vec<Arc<Window>> {
        let parts = self.parts.with(Mutex::lock);
        parts.windows.values().filter_map(Weak::upgrade).collect()
    }

    /// The page ranges of its parts currently in memory (TASK-234, hotbed review 414 #2556).
    fn present_page_ranges(&self) -> Vec<Range<u64>> {
        let parts = self.parts.with(Mutex::lock);
        (parts.slots.iter().enumerate())
            .filter(|(_, slot)| matches!(slot, PartSlot::Present(_)))
            .map(|(part, _)| self.part_pages(part))
            .collect()
    }

    /// Evicts only those parts of `self` whose entire page range is contained within `pages`,
    /// avoiding premature eviction of a straddling source part when tenant and default part phases
    /// differ (hotbed review 414 #2556).
    fn evict_parts_within(&self, pages: Range<u64>) -> u64 {
        let mut evicted = 0;
        for part in self.parts_of(pages.clone()) {
            let part_range = self.part_pages(part);
            if part_range.start >= pages.start && part_range.end <= pages.end {
                evicted += self.evict_pages(part_range);
            }
        }
        evicted
    }

    /// Evicts its parts in memory: unmaps them from the windows that map them, then frees their
    /// slabs, those staged to VM processes into quarantine (`slabs::quarantine_with`). Returns the
    /// bytes it evicted.
    pub fn evict(&self) -> u64 {
        self.evict_pages_with_cause(0..u64::MAX, false)
    }

    fn evict_with_cause(&self, by_governor: bool) -> u64 {
        self.evict_pages_with_cause(0..u64::MAX, by_governor)
    }

    /// Whether this cached extent (and any promoted tenant sources) has no external owners and may
    /// be removed by cache trimming (review 295 finding 1720, review 408 #2499 — O(N)).
    fn is_trim_idle(self: &Arc<Self>) -> bool {
        if Arc::strong_count(self) != 1 {
            return false;
        }
        let promoted = self.promoted_from.with(Mutex::lock);
        promoted.tracked.iter().all(|(id, weak)| {
            let expected = usize::from(promoted.resident.contains_key(id));
            weak.strong_count() <= expected
        })
    }

    /// cladefs: marks every slab currently held by this extent (and any promoted tenant source)
    /// as `listed` so it is punched on eventual release rather than parked in arena spares,
    /// without revoking the extent or disrupting live pinned VM mappings (review 294 finding 1713,
    /// review 408 #2499 — O(N)).
    fn mark_slabs_for_punch(&self) {
        {
            let parts = self.parts.with(Mutex::lock);
            for slot in &parts.slots {
                if let PartSlot::Present(slab) = slot {
                    slab.list();
                }
            }
            for slab in parts.homes.iter().flatten() {
                slab.list();
            }
        }
        let targets: Vec<Arc<Self>> = {
            let promoted = self.promoted_from.with(Mutex::lock);
            promoted
                .tracked
                .iter()
                .filter_map(|(id, weak)| {
                    promoted.resident.get(id).cloned().or_else(|| weak.upgrade())
                })
                .collect()
        };
        for from in targets {
            from.mark_slabs_for_punch();
        }
    }

    /// cladefs: retires a closing/deleted cell's sole-owned extent (`ExtentCache::evict_owned_cell`,
    /// board 15816, board 15861): marks all slabs `listed` so they are punched on drop rather than
    /// parked in arena spares, immediately evicts and punches all unpinned (`pins == 0`) parts and
    /// homes, and defers evicting/punching any pinned (`pins > 0`) part until `unplace_pinned` so
    /// an out-of-process `Filling::Eager` VM fenced by `fence_eager_pinned_until_exit` (board
    /// 15421) never observes zeroed/reused arena pages while still alive.
    pub fn retire_owned(&self) -> u64 {
        let homes: Vec<PartSlab> = {
            let mut parts = self.parts.with(Mutex::lock);
            parts.evict_on_unpin = true;
            for slot in &parts.slots {
                if let PartSlot::Present(slab) = slot {
                    slab.list();
                }
            }
            let parts = &mut *parts;
            parts
                .homes
                .iter_mut()
                .zip(&parts.pins)
                .filter_map(|(home, &pins)| {
                    if let Some(slab) = home.as_ref() {
                        slab.list();
                    }
                    (pins == 0).then(|| home.take()).flatten()
                })
                .collect()
        };
        drop(homes);
        let promoted_targets: Vec<Arc<Self>> = {
            let promoted = self.promoted_from.with(Mutex::lock);
            promoted
                .tracked
                .iter()
                .filter_map(|(id, weak)| {
                    promoted.resident.get(id).cloned().or_else(|| weak.upgrade())
                })
                .collect()
        };
        let promoted_evicted: u64 =
            promoted_targets.into_iter().map(|from| from.retire_owned()).sum();
        self.evict() + promoted_evicted
    }

    /// cladefs: permanently revokes this cached extent on `cache::forget`, evicting all present
    /// pages, unmapping any composed DAX pages derived from this extent even if its parts were
    /// already evicted, and ensuring any in-flight `Filling` page-in drops its slab without
    /// installing it (TASK-630, board 2658, board 5544, board 2704; review 102 finding 351).
    pub fn revoke(&self) -> u64 {
        let (windows, homes, pinned_scrubs) = {
            let mut parts = self.parts.with(Mutex::lock);
            let parts = &mut *parts;
            parts.revoked = true;
            // Keep already-depopulated homes for pinned parts (board 15260): live eager VMs still
            // map those arena offsets directly, so freeing their slab slots before `unplace_pinned`
            // would allow subsequent allocations to reuse the offsets and leak plaintext. If a
            // retained pinned home is still populated (e.g. a prior non-revoked depopulate failed
            // to punch), schedule revoked depopulation outside the lock (review 291 finding 1677).
            let mut pinned_scrubs = Vec::new();
            let homes: Vec<PartSlab> = parts
                .homes
                .iter_mut()
                .zip(&parts.pins)
                .filter_map(|(home, &pins)| {
                    if let Some(slab) = home.as_ref() {
                        // Force punch on drop instead of parking in arena spares (board 15087).
                        slab.list();
                        if pins > 0
                            && let Some(scrub) = slab.prepare_revoked_depopulate()
                        {
                            pinned_scrubs.push(scrub);
                        }
                    }
                    (pins == 0).then(|| home.take()).flatten()
                })
                .collect();
            parts.windows.retain(|_, window| window.strong_count() > 0);
            (
                parts.windows.values().filter_map(Weak::upgrade).collect::<Vec<_>>(),
                homes,
                pinned_scrubs,
            )
        };
        drop(homes);
        for scrub in pinned_scrubs {
            scrub.run();
        }
        self.changed.notify(usize::MAX);
        // Revoke any promoted tenant sources (board 15177, board 14750, review 408 #2499 — O(N))
        // outside the `parts` and `promoted_from` locks so unmigrated plaintext in tenant arenas
        // is evicted and punched.
        let taken = {
            let mut promoted = self.promoted_from.with(Mutex::lock);
            std::mem::take(&mut *promoted)
        };
        let mut resident = taken.resident;
        let mut promoted_targets: Vec<Arc<Self>> = taken
            .tracked
            .into_iter()
            .filter_map(|(id, weak)| resident.remove(&id).or_else(|| weak.upgrade()))
            .collect();
        promoted_targets.extend(resident.into_values());
        let promoted_evicted: u64 = promoted_targets.into_iter().map(|from| from.revoke()).sum();
        let evicted = self.evict() + promoted_evicted;
        let identity = self as *const Self as *const () as usize;
        for window in windows {
            window.unmap_pages_of(identity, &|_| true);
        }
        evicted
    }

    /// Evicts its parts in memory holding its pages `pages`, as [`CachedExtent::evict`] evicts
    /// them all, each its own (spec rule ownTokens): their slabs moved out of their slots into
    /// evictions of this call's, tokens left in their place; unmapped from each window on its
    /// window set; their slots then absent, and their slabs freed, by this call alone. A part
    /// another eviction is evicting is that one's: this one leaves it.
    fn evict_pages(&self, pages: Range<u64>) -> u64 {
        self.evict_pages_with_cause(pages, false)
    }

    fn evict_pages_with_cause(&self, pages: Range<u64>, by_governor: bool) -> u64 {
        let (evictions, windows) = {
            let mut parts = self.parts.with(Mutex::lock);
            let mut evictions = Vec::new();
            for part in self.parts_of(pages) {
                // One pinned stays in memory, where its lists' VM process maps it with nothing
                // to fault it in again (board 15017); revocation still evicts it.
                if parts.pins[part] > 0 && !parts.revoked {
                    continue;
                }
                let slot = &mut parts.slots[part];
                if !matches!(slot, PartSlot::Present(_)) {
                    continue;
                }
                let token = EvictionToken::new();
                let PartSlot::Present(slab) = std::mem::replace(slot, PartSlot::Evicting(token))
                else {
                    unreachable!("a part present")
                };
                parts.cold_strikes[part] = 0;
                self.present.fetch_sub(1, Ordering::SeqCst);
                if parts.pins[part] == 0 {
                    parts.evictable -= 1;
                }
                evictions.push(Eviction { part, slab, token });
            }
            parts.windows.retain(|_, window| window.strong_count() > 0);
            let mapped = !parts.windows.is_empty();
            let was_mapped = self.mapped.swap(mapped, Ordering::Relaxed);
            if !evictions.is_empty() && parts.evictable == 0 {
                if let Some(cache) = self.cache.upgrade() {
                    cache.eviction_remove(self.eviction_id);
                }
            } else if was_mapped != mapped && parts.evictable > 0 {
                if let Some(cache) = self.cache.upgrade() {
                    cache.eviction_set_mapped(
                        self.eviction_id,
                        mapped,
                        self.used.load(Ordering::Relaxed),
                    );
                }
            }
            (evictions, parts.windows.values().filter_map(Weak::upgrade).collect::<Vec<_>>())
        };
        if evictions.is_empty() {
            return 0;
        }
        let evicted = Evicted::new(self.arena, &evictions);
        let identity = self as *const Self as *const () as usize;
        for window in windows {
            window.unmap_pages_of(identity, &|at| evicted.contains(at));
        }
        let bytes = evictions.iter().map(|eviction| eviction.slab.len()).sum();
        let evictions = {
            let at_ms =
                self.cache.upgrade().map_or(1, |cache| cache.clock_ms.load(Ordering::Relaxed));
            // cladefs: a part lists place keeps its slab as its home (board 14629), punched out
            // while its slot still says it is being evicted, so that neither a page-in nor a
            // placement takes it before its punch; and past the extent's lock, as the slabs are
            // called nowhere under it. One staged to a VM process, which may map it shared until
            // it has made what took it away, waits for that in quarantine, as any: a refill goes
            // elsewhere, and the lists' handler copies; and, listed ([`PartSlab::list`]), it is
            // punched as it comes out, which takes it out of the lists' VMs too.
            // Decide per eviction whether to depopulate and/or keep the slab as a home:
            // - Unstaged placed parts (not revoked) or unstaged revoked pinned parts: depopulate
            //   (punching plaintext immediately) and retain as a home.
            // - Staged parts that are NOT revoked: never depopulate or keep as a home (they go
            //   through quarantine on drop; any newly-arrived pin waiting in `home_of` will
            //   allocate a fresh unstaged home once `Evicting` completes; review 281 finding 1607).
            // - Staged parts that ARE revoked AND pinned: schedule post-quarantine depopulation via
            //   `depopulate_after_quarantine()` while keeping the `PartSlab` in `homes` so plaintext
            //   is punched as soon as staged VMs acknowledge unmap yet the pinned eager VM's arena
            //   offset stays reserved until `unplace_pinned` drops `pins` to 0 (board 15260,
            //   review 283 finding 1632).
            let homing: Vec<(bool, bool, bool)> = {
                let parts = self.parts.with(Mutex::lock);
                (evictions.iter())
                    .map(|eviction| {
                        if parts.revoked || parts.evict_on_unpin {
                            // Revoked and closed-cell-retired slabs must always be punched on drop,
                            // never parked unpunched in `ArenaState::spares` (board 15087, 15861).
                            eviction.slab.list();
                        }
                        let staged = eviction.slab.is_staged();
                        let depopulate_non_revoked = !staged
                            && parts.placements[eviction.part] > 0
                            && !parts.revoked
                            && !parts.evict_on_unpin;
                        let depopulate_revoked_pinned =
                            parts.revoked && parts.pins[eviction.part] > 0;
                        let keep_home = depopulate_non_revoked || depopulate_revoked_pinned;
                        (depopulate_non_revoked, depopulate_revoked_pinned, keep_home)
                    })
                    .collect()
            };
            for (eviction, &(depopulate_non_revoked, depopulate_revoked_pinned, _)) in
                evictions.iter().zip(&homing)
            {
                if depopulate_non_revoked {
                    eviction.slab.depopulate();
                } else if depopulate_revoked_pinned {
                    eviction.slab.depopulate_after_quarantine();
                }
            }
            let mut parts = self.parts.with(Mutex::lock);
            let mut freed = Vec::with_capacity(evictions.len());
            let mut late_revoked_scrubs = Vec::new();
            for (eviction, &(_, depopulate_revoked_pinned, keep_home)) in
                evictions.into_iter().zip(&homing)
            {
                if parts.revoked || parts.evict_on_unpin {
                    eviction.slab.list();
                }
                let slot = &mut parts.slots[eviction.part];
                assert!(
                    matches!(slot, PartSlot::Evicting(token) if *token == eviction.token),
                    "part {} of {:?} changed under its eviction",
                    eviction.part,
                    self.extent
                );
                *slot = PartSlot::Evicted { at_ms, by_governor };
                // Placed by none since, or revoked and unpinned: freed after all, punched already.
                let still = ((parts.placements[eviction.part] > 0 && !parts.revoked)
                    || parts.pins[eviction.part] > 0)
                    && parts.homes[eviction.part].is_none();
                if keep_home && still {
                    if parts.revoked
                        && !depopulate_revoked_pinned
                        && let Some(scrub) = eviction.slab.prepare_revoked_depopulate()
                    {
                        late_revoked_scrubs.push(scrub);
                    }
                    parts.homes[eviction.part] = Some(eviction.slab);
                } else {
                    freed.push(eviction);
                }
            }
            drop(parts);
            for scrub in late_revoked_scrubs {
                scrub.run();
            }
            freed
        };
        self.changed.notify(usize::MAX);
        // Freed past the extent's lock, each into quarantine if it was staged.
        drop(evictions);
        // Once a promoted tenant copy's last resident part (e.g. a previously pinned page) is
        // evicted, immediately release its own `resident` slot on the default entry in O(1) so the
        // tenant copy is reclaimed without waiting for cache trimming or scanning sibling sources
        // (hotbed review 409 #2503, review 410 #2519).
        if self.present.load(Ordering::SeqCst) == 0
            && let Some(promoted) = self.promoted_to()
        {
            promoted.release_promoted_resident(self.eviction_id);
        }
        bytes
    }

    /// cladefs: the span of a page-in of its part `part`, `cache.page_in` (`bucket_cell::trace`,
    /// TASK-258): its reads, from the cell or the bucket, its children.
    fn page_in_span(&self, part: usize) -> trace::Span {
        let pages = self.part_pages(part);
        let span = trace::Span::start("cache.page_in");
        span.set_with(trace::CELL, || base32_id::Short(self.extent.cell).to_string());
        span.set_count(trace::EXTENT, self.extent.sequence);
        span.set_count(trace::ARENA, u64::from(self.arena.0));
        span.set_count(trace::BYTES, (pages.end - pages.start) * page_size());
        span
    }

    /// Reads in its part `part`, which a page-in marked filling, into a slab of its arena, and
    /// puts it in its slot: `span` the page-in's, the parent of its reads (TASK-258). cladefs: says
    /// where it read it from on `span`, `local` if from the host's cells alone, and tells
    /// `landed`, if a bring-in waits to hear it, before the part is in; `span` ended before those
    /// waiting for it are told, so that their spans end after it (TASK-672.2).
    async fn read_part(
        self: Arc<Self>,
        part: usize,
        span: trace::Span,
        landed: Option<Arc<Landed>>,
        local_only: bool,
    ) {
        let (read, source) = span.around(trace::sourced(self.fill(part, local_only))).await;
        span.set(trace::SOURCE, source.map_or("local", trace::Source::name));
        if let Some(landed) = landed {
            landed.set(source).expect("a page-in lands once");
        }
        let entered = span.enter();
        let mut revoked_pinned_slab: Option<PartSlab> = None;
        let mut revoked_drop_slab: Option<PartSlab> = None;
        let mut became_resident = false;
        let mut table = self.parts.with(Mutex::lock);
        let revoked = table.revoked;
        let evict_on_unpin = table.evict_on_unpin;
        let pinned = table.pins[part] > 0;
        let has_home = table.homes[part].is_some();
        let slot = &mut table.slots[part];
        assert!(matches!(slot, PartSlot::Filling), "part {part} of {:?} not filling", self.extent);
        if revoked {
            // Forgotten while this page-in was in flight: punch and drop any filled slab rather
            // than publishing plaintext or parking it in arena spares (TASK-630, board 5544,
            // board 2704, board 15087). If a live eager VM still holds a pin on this part,
            // depopulate and reserve its home until unpinned so its arena offset cannot be reused
            // while mapped (board 15260).
            if let Ok(Some(slab)) = read {
                slab.list();
                if pinned && !has_home {
                    revoked_pinned_slab = Some(slab);
                } else {
                    revoked_drop_slab = Some(slab);
                }
            }
            *slot = PartSlot::Failed(Errno::EACCES);
        } else if evict_on_unpin && !pinned {
            // Owned cell closed/deleted while this unpinned fill was in flight: punch and drop the
            // filled slab immediately instead of leaking it past `evict_owned_cell` (board 15861).
            if let Ok(Some(slab)) = read {
                slab.list();
                revoked_drop_slab = Some(slab);
            }
            *slot = PartSlot::Absent;
        } else {
            match read {
                Ok(Some(slab)) => {
                    if pinned || evict_on_unpin {
                        // A pinned part's arena offset is directly mapped by an eager VM process:
                        // mark it listed so freeing it always punches it instead of keeping it as
                        // an unpunched spare (board 15086, board 15861).
                        slab.list();
                    }
                    *slot = PartSlot::Present(slab);
                    let upgraded = self.cache.upgrade();
                    if let Some(cache) = &upgraded {
                        cache.idle_change_seq.fetch_add(1, Ordering::Relaxed);
                    }
                    became_resident = self.present.fetch_add(1, Ordering::SeqCst) == 0;
                    if table.pins[part] == 0 {
                        table.evictable += 1;
                        if table.evictable == 1 {
                            table.windows.retain(|_, window| window.strong_count() > 0);
                            let mapped = !table.windows.is_empty();
                            self.mapped.store(mapped, Ordering::Relaxed);
                            if let Some(cache) = upgraded {
                                cache.eviction_upsert(
                                    self.eviction_id,
                                    self.arena,
                                    mapped,
                                    self.used.load(Ordering::Relaxed),
                                    Arc::downgrade(&self),
                                );
                            }
                        }
                    }
                }
                Ok(None) => {
                    // Speculative local-only read-ahead missed the local part cache (e.g.
                    // concurrently evicted after the probe): cancel cleanly without remote GETs
                    // or logging an error. Any demand waiter wakes and retries normally (board
                    // 15816, review 461 #2938).
                    *slot = PartSlot::Absent;
                }
                Err(error) => {
                    // What the read failed with, not its errno alone, which said nothing of why
                    // (TASK-217).
                    let errno = read_errno(&error);
                    let at = self.part_pages(part).start * page_size();
                    log::error!(
                        "cladefs: reading {:?} at {at:#x}: {errno:?}: {error:#}",
                        self.extent
                    );
                    *slot = PartSlot::Failed(errno);
                }
            }
        }
        drop(table);
        if became_resident && let Some(promoted) = self.promoted_to() {
            promoted.register_promoted_resident(&self);
        }
        drop(revoked_drop_slab);
        if let Some(slab) = revoked_pinned_slab {
            self.home_again(part, slab, true);
        }
        drop(entered);
        drop(span);
        self.changed.notify(usize::MAX);
    }

    /// Its part `part`, read in: a slab of its arena, a part's long, filled with its bytes, zeros
    /// past its end.
    async fn fill(
        &self,
        part: usize,
        local_only: bool,
    ) -> std::result::Result<Option<PartSlab>, anyhow::Error> {
        let pages = self.part_pages(part);
        let total_is_the_hosts = || {
            self.cache
                .upgrade()
                .is_some_and(|cache| cache.total_is_the_hosts.load(Ordering::Relaxed))
        };
        // cladefs: a part placed is paged in at its home, populated (board 14629). Never take a
        // home once revoked so a deferred scrub on a revoked pinned home cannot race with refill
        // (review 291 finding 1677).
        let home = {
            let mut parts = self.parts.with(Mutex::lock);
            if parts.revoked {
                return Err(anyhow::anyhow!("extent revoked"));
            }
            parts.homes[part].take()
        };
        // cladefs: with no memory for it, relief having found none to free, the host's memory
        // full, it waits for some rather than fail the guest's fault, which killed its VM (board
        // 5662), the governor telling the VM manager by refusing cells
        // (`cladefsd::governor::full`). At its arena's own cap, or past a limit the control API
        // set, it fails, as before.
        let slab = match home {
            Some(home) => {
                let (populated, home) =
                    populate_with_retry(&self.slabs, total_is_the_hosts, self.arena, home).await;
                if populated.is_err() {
                    self.home_again(part, home, false);
                    return Err(anyhow::Error::new(NoPages));
                }
                home
            }
            None => alloc_with_retry(
                &self.slabs,
                total_is_the_hosts,
                self.arena,
                pages.end - pages.start,
            )
            .await
            .map_err(|_| anyhow::Error::new(NoPages))?,
        };
        let offset = pages.start * page_size();
        // What of it the extent holds; past it, zeros.
        let len = self.len.saturating_sub(offset).min(slab.len());
        let froms: Vec<Arc<Self>> = {
            let promoted = self.promoted_from.with(Mutex::lock);
            if promoted.resident.is_empty() {
                Vec::new()
            } else {
                promoted.resident.values().cloned().collect()
            }
        };
        let mut copied = false;
        for from in &froms {
            match from.copy_into(offset, len, &slab) {
                Ok(true) => {
                    copied = true;
                    break;
                }
                Ok(false) => {}
                Err(err) => {
                    self.home_again(part, slab, false);
                    return Err(err);
                }
            }
        }
        if !copied {
            if local_only {
                match self.contents.fill_local_cached(offset, len, &slab).await {
                    Ok(true) => {}
                    Ok(false) => {
                        self.home_again(part, slab, false);
                        return Ok(None);
                    }
                    Err(err) => {
                        self.home_again(part, slab, false);
                        return Err(err);
                    }
                }
            } else if let Err(err) = self.contents.fill(offset, len, &slab).await {
                self.home_again(part, slab, false);
                return Err(err);
            }
        }
        if !froms.is_empty() {
            for from in &froms {
                from.evict_parts_within(pages.clone());
            }
        }
        Ok(Some(slab))
    }

    /// cladefs: `slab`, of part `part`, a page-in having failed (or completed after revocation),
    /// made its home again, depopulated, if lists still place the part and it isn't revoked, or
    /// if pinned; else freed (board 14629, board 15260, review 291 finding 1677).
    fn home_again(&self, part: usize, slab: PartSlab, revoked: bool) {
        // Punched past the extent's lock, which no one else sees it by yet. Only revoked extents
        // enqueue deferred scrub retries so an unrevoked placed home can never be punched after
        // a later refill (review 291 finding 1677).
        if revoked {
            slab.depopulate_after_quarantine();
        } else {
            slab.depopulate();
        }
        let (freed, late_scrub) = {
            let mut table = self.parts.with(Mutex::lock);
            let keep = (table.placements[part] > 0 && !table.revoked) || table.pins[part] > 0;
            if keep && table.homes[part].is_none() {
                let late_scrub = if table.revoked && !revoked {
                    slab.list();
                    slab.prepare_revoked_depopulate()
                } else {
                    None
                };
                table.homes[part] = Some(slab);
                (None, late_scrub)
            } else {
                if table.revoked {
                    slab.list();
                }
                (Some(slab), None)
            }
        };
        drop(freed);
        if let Some(scrub) = late_scrub {
            scrub.run();
        }
    }

    /// cladefs: places the parts holding its pages `pages` (board 14629), for a list naming where
    /// they are paged in, as cladefsd's memory backend lists them: each part paged in, when it
    /// is, at one place while any list places it, its home, which an eviction keeps (punched, its
    /// memory the host's again) and a page-in fills again. Where each is: a part present, its
    /// slab's; one not, its home, placed now if it had none, holding no memory until paged in.
    /// Each call to be matched by an [`CachedExtent::unplace`] of the same pages.
    pub async fn place(self: &Arc<Self>, pages: Range<u64>) -> Result<Vec<Placement>> {
        self.place_parts(pages, false).await
    }

    /// cladefs: shared cancellation-safe implementation of [`CachedExtent::place`] and
    /// [`CachedExtent::place_pinned`] (board 15135, board 15274, board 15086). When `pin` is
    /// true, increments `pins` atomically under the `parts` lock alongside `placements` so no
    /// already-present staged slab can be evicted while awaiting later parts, and marks every
    /// resolved slab listed so freeing it always punches it out of the arena.
    async fn place_parts(self: &Arc<Self>, pages: Range<u64>, pin: bool) -> Result<Vec<Placement>> {
        struct Guard<'a> {
            extent: &'a Arc<CachedExtent>,
            parts: Range<usize>,
            pin: bool,
            armed: bool,
        }
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.extent.unpin_and_unplace_parts(self.parts.clone(), self.pin);
                }
            }
        }

        let parts = self.parts_of(pages);
        {
            let mut table = self.parts.with(Mutex::lock);
            if table.revoked {
                return Err(Errno::EACCES);
            }
            let was_evictable = table.evictable;
            for part in parts.clone() {
                table.placements[part] += 1;
                if pin {
                    if table.pins[part] == 0 && matches!(table.slots[part], PartSlot::Present(_)) {
                        table.evictable -= 1;
                    }
                    table.pins[part] += 1;
                }
            }
            if pin
                && was_evictable > 0
                && table.evictable == 0
                && let Some(cache) = self.cache.upgrade()
            {
                cache.eviction_remove(self.eviction_id);
            }
        }
        let mut guard = Guard { extent: self, parts: parts.clone(), pin, armed: true };
        let mut placed = Vec::with_capacity(parts.len());
        for part in parts {
            let at = self.home_of(part, pin).await?;
            placed.push(Placement { pages: self.part_pages(part), at });
        }
        guard.armed = false;
        Ok(placed)
    }

    /// cladefs: where part `part`, which a list places, is paged in: its slab's place, present;
    /// its home's, placed if it had none, past the extent's lock, as the slabs are called nowhere
    /// under it; once it is no longer being read in or evicted.
    async fn home_of(&self, part: usize, pin: bool) -> Result<PhysLocation> {
        let mut placed: Option<PartSlab> = None;
        loop {
            let listener = {
                let mut table = self.parts.with(Mutex::lock);
                if table.revoked {
                    return Err(Errno::EACCES);
                }
                match &table.slots[part] {
                    PartSlot::Present(slab) => {
                        if pin {
                            slab.list();
                        }
                        return Ok(slab.location());
                    }
                    PartSlot::Filling | PartSlot::Evicting(_) => {}
                    PartSlot::Absent | PartSlot::Evicted { .. } | PartSlot::Failed(_) => {
                        if table.homes[part].is_none()
                            && let Some(home) = placed.take()
                        {
                            table.homes[part] = Some(home);
                        }
                        if let Some(home) = &table.homes[part] {
                            if pin {
                                home.list();
                            }
                            let at = home.location();
                            drop(table);
                            // One placed while another took its place first: freed.
                            drop(placed);
                            return Ok(at);
                        }
                        drop(table);
                        let pages = self.part_pages(part);
                        let home = self.slabs.place(self.arena, pages.end - pages.start);
                        placed = Some(home.map_err(|_| Errno::ENOMEM)?);
                        continue;
                    }
                }
                // Listened for under the lock, which what changes the part takes.
                self.changed.listen()
            };
            listener.await;
        }
    }

    /// cladefs: [`CachedExtent::place`], and pins its parts as well, so that nothing evicts them
    /// while it is placed, once paged in (board 15017): for a list to a VM process with no
    /// userfaultfd, which maps them with nothing to fault them in again. Each call to be matched by
    /// an [`CachedExtent::unplace_pinned`] of the same pages.
    pub async fn place_pinned(self: &Arc<Self>, pages: Range<u64>) -> Result<Vec<Placement>> {
        self.place_parts(pages, true).await
    }

    /// cladefs: non-blocking fast path of [`CachedExtent::place`]: places `pages` only when every
    /// part covering `pages` is already `PartSlot::Present(_)`, returning `Ok(None)` without
    /// waiting on `Filling`/`Evicting` or allocating homes otherwise (board 15558, review 380
    /// finding 2297). Each `Ok(Some(_))` must be matched by [`CachedExtent::unplace`].
    pub fn try_place_if_present(
        self: &Arc<Self>,
        pages: Range<u64>,
    ) -> Result<Option<Vec<Placement>>> {
        let parts = self.parts_of(pages);
        let mut table = self.parts.with(Mutex::lock);
        if table.revoked {
            return Err(Errno::EACCES);
        }
        if !parts.clone().all(|part| matches!(table.slots[part], PartSlot::Present(_))) {
            return Ok(None);
        }
        let mut placed = Vec::with_capacity(parts.len());
        for part in parts {
            table.placements[part] += 1;
            let PartSlot::Present(slab) = &table.slots[part] else {
                unreachable!("verified present under parts lock");
            };
            placed.push(Placement { pages: self.part_pages(part), at: slab.location() });
        }
        Ok(Some(placed))
    }

    /// cladefs: ends a [`CachedExtent::place_pinned`] of its pages `pages`: unpinned, then
    /// unplaced ([`CachedExtent::unplace`]). Restores the extent in the eviction index whenever
    /// its evictable part count rises from zero.
    pub fn unplace_pinned(self: &Arc<Self>, pages: Range<u64>) {
        self.unpin_and_unplace_parts(self.parts_of(pages), true);
    }

    fn unpin_and_unplace_parts(self: &Arc<Self>, parts: Range<usize>, pin: bool) {
        if !pin {
            self.unplace_parts(parts);
            return;
        }
        let (freed, evict_retired): (Vec<PartSlab>, bool) = {
            let mut table = self.parts.with(Mutex::lock);
            let was_evictable = table.evictable;
            let mut freed = Vec::new();
            let mut evict_retired = false;
            for part in parts {
                let pins = &mut table.pins[part];
                *pins = pins.checked_sub(1).expect("a part unpinned, not pinned");
                if *pins == 0 && matches!(table.slots[part], PartSlot::Present(_)) {
                    table.evictable += 1;
                    if table.evict_on_unpin {
                        evict_retired = true;
                    }
                }
                let placements = &mut table.placements[part];
                *placements = placements.checked_sub(1).expect("a part unplaced, not placed");
                // Free the reserved home when unplaced completely, or when a revoked/retired extent
                // loses its last eager-VM pin (board 15260, board 15861).
                if (*placements == 0
                    || ((table.revoked || table.evict_on_unpin) && table.pins[part] == 0))
                    && let Some(home) = table.homes[part].take()
                {
                    freed.push(home);
                }
            }
            if was_evictable == 0
                && table.evictable > 0
                && !table.revoked
                && !table.evict_on_unpin
                && let Some(cache) = self.cache.upgrade()
            {
                table.windows.retain(|_, window| window.strong_count() > 0);
                let mapped = !table.windows.is_empty();
                self.mapped.store(mapped, Ordering::Relaxed);
                cache.eviction_upsert(
                    self.eviction_id,
                    self.arena,
                    mapped,
                    self.used.load(Ordering::Relaxed),
                    Arc::downgrade(self),
                );
            }
            (freed, evict_retired)
        };
        // Freed past the extent's lock.
        drop(freed);
        if evict_retired {
            let _ = self.evict();
        }
    }

    /// cladefs: ends a [`CachedExtent::place`] of its pages `pages` (board 14629): a part no list
    /// places any more frees its home, if its slot holds none; one present stays in memory, as
    /// any part paged in does, evicted from then on as one placed by none.
    pub fn unplace(&self, pages: Range<u64>) {
        self.unplace_parts(self.parts_of(pages));
    }

    fn unplace_parts(&self, parts: Range<usize>) {
        let freed: Vec<PartSlab> = {
            let mut table = self.parts.with(Mutex::lock);
            (parts.filter_map(|part| {
                let placements = &mut table.placements[part];
                *placements = placements.checked_sub(1).expect("a part unplaced, not placed");
                (*placements == 0 && table.pins[part] == 0)
                    .then(|| table.homes[part].take())
                    .flatten()
            }))
            .collect()
        };
        // Freed past the extent's lock.
        drop(freed);
    }

    /// Counts consecutive parts immediately following `part` (up to [`PARTS_AHEAD`]) that are
    /// already held readable in the local part cache, called outside `self.parts` lock (board
    /// 15816).
    fn local_cached_ahead(&self, part: usize, count: usize) -> usize {
        let ps = page_size();
        let max_end = (part + 1 + PARTS_AHEAD as usize).min(count);
        let mut ahead = 0;
        for next_part in (part + 1)..max_end {
            let pages = self.part_pages(next_part);
            let start = pages.start * ps;
            let end = (pages.end * ps).min(self.len);
            if start < end && self.contents.range_in_local_part_cache(start..end) {
                ahead += 1;
            } else {
                break;
            }
        }
        ahead
    }

    /// Marks the part of `page`, and those after it a reader reading on asks for next (or up to
    /// `local_ahead` consecutive parts already held in the local part cache on first touch /
    /// sequential read; board 15703, board 15816), filling, as far as they aren't in memory or
    /// being read in, and returns them, to read in; under its lock.
    fn parts_to_read(
        &self,
        table: &mut Parts,
        page: u64,
        read_ahead: ReadAhead,
        local_ahead: usize,
    ) -> (Vec<usize>, bool) {
        let count = table.slots.len();
        let part = self.part_of(page);
        let sequential = table.next == Some(part);
        let at_start = part == 0;
        let (ahead, local_only_ahead) = match read_ahead {
            ReadAhead::None => (0, false),
            ReadAhead::Full if sequential => (PARTS_AHEAD as usize, false),
            ReadAhead::Full if at_start => (local_ahead, true),
            ReadAhead::LocalCacheOnly if sequential || at_start => (local_ahead, true),
            ReadAhead::Full | ReadAhead::LocalCacheOnly => (0, false),
        };
        let parts = part..(part + 1 + ahead).min(count);
        table.next = Some(parts.end);
        (Self::mark_filling(table, parts), local_only_ahead)
    }

    /// Pages in only the part containing `page` without triggering intra-extent `PARTS_AHEAD`,
    /// used when read-ahead is explicitly suppressed (board 15703).
    pub fn bring_in_exact(self: Arc<Self>, page: u64) -> BoxFuture<'static, Result<bool>> {
        self.bring_in_inner(page, ReadAhead::None)
    }

    /// Pages in the part containing `page`, additionally reading ahead up to [`PARTS_AHEAD`]
    /// consecutive following parts ONLY when they are already held readable in the local part
    /// cache (zero remote bucket/peer amplification; board 15816).
    pub fn bring_in_local_ahead(self: Arc<Self>, page: u64) -> BoxFuture<'static, Result<bool>> {
        self.bring_in_inner(page, ReadAhead::LocalCacheOnly)
    }

    fn bring_in_inner(
        self: Arc<Self>,
        page: u64,
        read_ahead: ReadAhead,
    ) -> BoxFuture<'static, Result<bool>> {
        Box::pin(async move {
            self.used();
            let mut waited = false;
            // cladefs: where the page-in it started of its page's part read from, if it started
            // one (TASK-672.2).
            let mut landing: Option<Arc<Landed>> = None;
            let mut probed_local_ahead: Option<usize> = None;
            loop {
                let mut reading = Vec::new();
                let mut local_only_ahead = false;
                let mut probe_local: Option<(usize, usize)> = None;
                let listener = {
                    let mut table = self.parts.with(Mutex::lock);
                    if table.revoked {
                        return Err(Errno::EACCES);
                    }
                    let count = table.slots.len();
                    let part = (page < self.pages()).then(|| self.part_of(page));
                    let slot = part.map(|p| &table.slots[p]);
                    let should_probe_local = |p: usize, next: Option<usize>| -> bool {
                        if probed_local_ahead.is_some() || p + 1 >= count {
                            return false;
                        }
                        match read_ahead {
                            ReadAhead::None => false,
                            ReadAhead::Full => p == 0 && next != Some(0),
                            ReadAhead::LocalCacheOnly => next == Some(p) || p == 0,
                        }
                    };
                    let done = match slot {
                        None => Some(Err(Errno::ENOENT)),
                        Some(PartSlot::Present(_)) => Some(Ok(waited)),
                        Some(PartSlot::Failed(errno)) if waited => Some(Err(*errno)),
                        Some(PartSlot::Filling | PartSlot::Evicting(_)) => None,
                        Some(PartSlot::Evicted { at_ms, by_governor }) => {
                            let p = part.expect("checked slot");
                            if should_probe_local(p, table.next) {
                                probe_local = Some((p, count));
                                None
                            } else {
                                let (at_ms, by_governor) = (*at_ms, *by_governor);
                                if by_governor && let Some(cache) = self.cache.upgrade() {
                                    let now = cache.clock_ms.load(Ordering::Relaxed);
                                    if now.saturating_sub(at_ms) <= REFAULT_WINDOW_MS {
                                        cache.refaults.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                (reading, local_only_ahead) = self.parts_to_read(
                                    &mut table,
                                    page,
                                    read_ahead,
                                    probed_local_ahead.unwrap_or(0),
                                );
                                None
                            }
                        }
                        Some(PartSlot::Absent | PartSlot::Failed(_)) => {
                            let p = part.expect("checked slot");
                            if should_probe_local(p, table.next) {
                                probe_local = Some((p, count));
                                None
                            } else {
                                (reading, local_only_ahead) = self.parts_to_read(
                                    &mut table,
                                    page,
                                    read_ahead,
                                    probed_local_ahead.unwrap_or(0),
                                );
                                None
                            }
                        }
                    };
                    if let Some(done) = done {
                        drop(table);
                        // cladefs: what waited for the bucket, with the stack that did: this
                        // future's, polled by every future awaiting it, up to its task's, as the
                        // page-in, a task of its own, has none of theirs (TASK-672.2).
                        let landed = landing.as_ref().and_then(|landed| landed.get().copied());
                        if landed == Some(Some(trace::Source::Bucket)) {
                            trace::record_backtrace();
                        }
                        return done;
                    }
                    if probe_local.is_some() {
                        drop(table);
                        None
                    } else {
                        // Listened for under the lock, which what changes the part takes.
                        Some(self.changed.listen())
                    }
                };
                if let Some((p, count)) = probe_local {
                    probed_local_ahead = Some(self.local_cached_ahead(p, count));
                    continue;
                }
                // Started past the lock, which a page-in takes as it ends.
                let wanted = self.part_of(page);
                for part in reading {
                    // cladefs: a child of what faulted, or read, on the page; for the guest
                    // request that wants it first, if any, which its reads of object storage log
                    // (TASK-260).
                    let span = self.page_in_span(part);
                    let landed = (part == wanted).then(|| landing.insert(Arc::default()).clone());
                    let local_only = part != wanted && local_only_ahead;
                    let read = self.clone().read_part(part, span, landed, local_only);
                    spawn_page_in(
                        &self.cache,
                        crate::request::within(crate::request::current(), read),
                    );
                }
                listener.expect("listened when not probing").await;
                waited = true;
            }
        })
    }
}

impl Source for CachedExtent {
    fn is_revoked(&self) -> bool {
        self.parts.with(Mutex::lock).revoked
    }

    fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    fn each_present(&self, pages: Range<u64>, found: &mut dyn FnMut(Present<'_>)) {
        let (ps, table) = (page_size(), self.parts.with(Mutex::lock));
        if table.revoked {
            return;
        }
        for part in self.parts_of(pages.clone()) {
            let PartSlot::Present(slab) = &table.slots[part] else { continue };
            let part_pages = self.part_pages(part);
            let (start, end) = (part_pages.start.max(pages.start), part_pages.end.min(pages.end));
            let at = PhysLocation {
                arena: slab.arena(),
                offset: slab.location().offset + (start - part_pages.start) * ps,
            };
            found(Present { page: start, count: end - start, at, slab: Some(slab) });
        }
    }

    fn bring_in(self: Arc<Self>, page: u64) -> BoxFuture<'static, Result<bool>> {
        self.bring_in_inner(page, ReadAhead::Full)
    }

    /// The rest of its part, which a page-in reads whole.
    fn brought_in_with(&self, page: u64) -> u64 {
        self.part_pages(self.part_of(page)).end.saturating_sub(page).max(1)
    }

    /// `window` is on its window set from now on, once however often it is told (spec rule
    /// registerOnce, TASK-602).
    fn mapped(&self, window: &Arc<Window>) {
        let mut table = self.parts.with(Mutex::lock);
        table.windows.insert(window_identity(window), Arc::downgrade(window));
        // Relaxed: `present` changes under the table's lock, held here.
        if !self.mapped.swap(true, Ordering::Relaxed)
            && self.present.load(Ordering::Relaxed) > 0
            && let Some(cache) = self.cache.upgrade()
        {
            cache.eviction_set_mapped(self.eviction_id, true, self.used.load(Ordering::Relaxed));
        }
    }

    fn unmapped(&self, window: &Window) {
        let mut table = self.parts.with(Mutex::lock);
        table.windows.remove(&window_identity(window));
        table.windows.retain(|_, window| window.strong_count() > 0);
        let mapped = !table.windows.is_empty();
        let flipped = self.mapped.swap(mapped, Ordering::Relaxed) != mapped;
        if let Some(cache) = self.cache.upgrade() {
            cache.idle_change_seq.fetch_add(1, Ordering::Relaxed);
            // Relaxed: `present` changes under the table's lock, held here.
            if flipped && self.present.load(Ordering::Relaxed) > 0 {
                cache.eviction_set_mapped(
                    self.eviction_id,
                    mapped,
                    self.used.load(Ordering::Relaxed),
                );
            }
        }
    }

    fn origin(&self) -> Origin {
        Origin::Extent(self.extent)
    }
}

/// Zeros, which windows map read-only where nothing else is to be read: one page of them, of the
/// default arena, which every VM process maps, wherever they are mapped. Never freed, it is staged
/// to none.
struct Zeros(PartSlab);

impl Source for Zeros {
    fn each_present(&self, pages: Range<u64>, found: &mut dyn FnMut(Present<'_>)) {
        for page in pages {
            found(Present { page, count: 1, at: self.0.location(), slab: None });
        }
    }

    fn bring_in(self: Arc<Self>, _page: u64) -> BoxFuture<'static, Result<bool>> {
        Box::pin(std::future::ready(Ok(false)))
    }

    fn origin(&self) -> Origin {
        Origin::Zeros
    }
}

/// cladefs: board 5662: page-ins of a host whose memory is full.
/// cladefs: parts placed by lists (board 14629): paged in at their homes, kept through
/// evictions, punched; freed once no list places them.
#[cfg(all(test, not(madsim), not(feature = "shuttle")))]
mod placement {
    use super::*;

    /// Contents whose every byte of part `n` is `n + 1`.
    struct ByPart;

    impl Contents for ByPart {
        fn read<'a>(
            &'a self,
            offset: u64,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
            Box::pin(async move {
                for (at, byte) in buf.iter_mut().enumerate() {
                    *byte = ((offset + at as u64) / extent_frame::PART + 1) as u8;
                }
                Ok(())
            })
        }
    }

    /// An extent of two parts read from [`ByPart`], cached in an arena of its own.
    fn two_parts() -> (ArenaId, Arc<CachedExtent>) {
        let arena = slabs::create_arena().unwrap();
        let extent = ExtentId { cell: 14629, sequence: u64::from(arena.0) };
        let len = 2 * extent_frame::PART;
        let cached = Arc::new(CachedExtent::new(arena, extent, Box::new(ByPart), len));
        (arena, cached)
    }

    /// Where its page `page` is, present.
    fn present_at(cached: &CachedExtent, page: u64) -> Option<PhysLocation> {
        let mut at = None;
        cached.each_present(page..page + 1, &mut |present| at = Some(present.at));
        at
    }

    /// A part placed is paged in at its home, which holds no memory until then; evicted, its
    /// home is kept, punched, and placed again it is there; paged in again, it is there with its
    /// bytes. Its pages count as its arena's while present alone.
    #[test]
    fn placed_parts_page_in_at_their_homes_through_evictions() {
        let (arena, cached) = two_parts();
        let pages = cached.pages();
        let part_pages = extent_frame::PART / page_size();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let placed = cached.place(0..pages).await.unwrap();
            assert_eq!(placed.len(), 2);
            assert_eq!(placed[0].pages, 0..part_pages);
            assert_eq!(placed[1].pages, part_pages..pages);
            assert_eq!(slabs::arena_bytes(arena), 0, "homes placed hold no memory");

            // The second part first, which no reader reads ahead of.
            assert_eq!(cached.clone().bring_in(part_pages).await, Ok(true));
            assert_eq!(present_at(&cached, part_pages), Some(placed[1].at), "at its home");
            assert_eq!(slabs::arena_bytes(arena), extent_frame::PART);

            assert_eq!(cached.evict(), extent_frame::PART);
            assert_eq!(slabs::arena_bytes(arena), 0, "evicted, punched");
            assert_eq!(slabs::is_free(placed[1].at), Some(false), "its home kept");
            assert_eq!(cached.place(0..pages).await.unwrap(), placed, "placed again, there");

            assert_eq!(cached.clone().bring_in(0).await, Ok(true));
            assert_eq!(present_at(&cached, 0), Some(placed[0].at));
            let mut byte = [0u8];
            cached.read(0, &mut byte).await.unwrap();
            assert_eq!(byte, [1], "its bytes, at its home");
            assert_eq!(cached.clone().bring_in(part_pages).await, Ok(true));
            assert_eq!(present_at(&cached, part_pages), Some(placed[1].at), "refilled there");
            cached.read(extent_frame::PART, &mut byte).await.unwrap();
            assert_eq!(byte, [2]);
            assert_eq!(cached.evict(), 2 * extent_frame::PART);

            // Unplaced by both lists: the parts' homes freed.
            cached.unplace(0..pages);
            cached.unplace(0..pages);
            assert_eq!(slabs::is_free(placed[0].at), Some(true));
            assert_eq!(slabs::is_free(placed[1].at), Some(true));
        });
    }

    #[test]
    fn cancelled_place_future_must_not_leak_placements_or_pin_homes() {
        use std::task::{Context, Poll};

        let (_, cached) = two_parts();
        let pages = cached.pages();
        // Hold part 1 in `Filling` so `place(0..pages)` allocates `homes[0]` and then suspends
        // awaiting `home_of(1)`.
        {
            let mut table = cached.parts.with(Mutex::lock);
            table.slots[1] = PartSlot::Filling;
        }

        let mut fut = Box::pin(cached.place(0..pages));
        let waker = futures::task::noop_waker_ref();
        let mut cx = Context::from_waker(waker);
        assert!(
            matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
            "expected place() to suspend while part 1 is Filling"
        );
        // Cancel the future while suspended.
        drop(fut);

        let (placements, home0) = {
            let mut table = cached.parts.with(Mutex::lock);
            table.slots[1] = PartSlot::Absent;
            (table.placements.clone(), table.homes[0].as_ref().map(PartSlab::location))
        };
        cached.changed.notify(usize::MAX);

        assert_eq!(
            placements,
            vec![0, 0],
            "cancelling CachedExtent::place leaked placements refcounts: {placements:?}"
        );
        assert!(
            home0.is_none(),
            "cancelling CachedExtent::place permanently pinned part 0's slab home: {home0:?}"
        );
    }

    /// `CachedExtent::place_pinned` awaits `self.place(pages)` and only increments `table.pins`
    /// afterward. On a multi-part extent where part 0 is already `Present` and staged to a VM
    /// while part 1 is `Filling`, `place()` records part 0's slab location and yields without
    /// pinning part 0. Eviction (`evict_least_used`) then frees part 0's staged slab (since
    /// `pins[0] == 0` and `is_staged() == true`, clearing `homes[0]`), and `place_pinned` returns
    /// the dead/freed `Placement` location to non-UFFD `list_extent` callers.
    #[test]
    fn place_pinned_must_not_return_evicted_staged_slab() {
        use std::sync::atomic::AtomicBool;
        use std::task::{Context, Poll};

        struct GatedPart1 {
            started: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
            released: Arc<AtomicBool>,
        }

        impl Contents for GatedPart1 {
            fn read<'a>(
                &'a self,
                offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                let started = Arc::clone(&self.started);
                let release = Arc::clone(&self.release);
                let released = Arc::clone(&self.released);
                Box::pin(async move {
                    if offset >= extent_frame::PART && !released.load(Ordering::Acquire) {
                        started.notify_one();
                        while !released.load(Ordering::Acquire) {
                            release.notified().await;
                        }
                    }
                    for (at, byte) in buf.iter_mut().enumerate() {
                        *byte = ((offset + at as u64) / extent_frame::PART + 1) as u8;
                    }
                    Ok(())
                })
            }
        }

        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let released = Arc::new(AtomicBool::new(false));
        let arena = slabs::create_arena().unwrap();
        let extent = ExtentId { cell: 14629, sequence: u64::from(arena.0) };
        let len = 2 * extent_frame::PART;
        let cached = Arc::new(CachedExtent::new(
            arena,
            extent,
            Box::new(GatedPart1 {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
                released: Arc::clone(&released),
            }),
            len,
        ));
        let pages = cached.pages();
        let part_pages = extent_frame::PART / page_size();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            // Fill part 0; also start filling part 1 and wait until part 1 is genuinely Filling.
            let wait_part1 = started.notified();
            assert_eq!(cached.clone().bring_in(0).await, Ok(true));
            let mut fill_part1 = Box::pin(cached.clone().bring_in(part_pages));
            let waker = futures::task::noop_waker_ref();
            let mut cx = Context::from_waker(waker);
            let _ = fill_part1.as_mut().poll(&mut cx);
            wait_part1.await;

            // Stage part 0 to a live VM process (as a DAX/UFFD fault does).
            let vm = slabs::VmProcessId::connected();
            {
                let table = cached.parts.with(Mutex::lock);
                let PartSlot::Present(slab) = &table.slots[0] else {
                    panic!("part 0 must be present");
                };
                slab.stage_to(vm);
            }

            // Start place_pinned(0..pages): records part 0's slab location and suspends on part 1.
            let mut fut = Box::pin(cached.place_pinned(0..pages));
            assert!(
                matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
                "expected place_pinned() to suspend while part 1 is Filling"
            );

            // Relief attempts to evict part 0 while place_pinned is suspended; because part 0 was
            // pinned atomically under the parts lock before yielding, it must not be evicted.
            let evicted = evict_least_used(Some(arena), |_| false);
            assert_eq!(evicted, 0, "pinned staged part 0 must not be evicted");

            // Release part 1 so place_pinned completes.
            released.store(true, Ordering::Release);
            release.notify_one();
            assert_eq!(fill_part1.await, Ok(true));

            let placed = fut.await.expect("place_pinned should succeed");
            // Part 0 was supposed to stay pinned at `placed[0].at`; instead it was evicted and
            // freed (reloading it allocates a different slab, or it is no longer present there).
            let present_before_reload = present_at(&cached, 0);
            assert_eq!(
                present_before_reload,
                Some(placed[0].at),
                "place_pinned returned freed/evicted slab {:?} (present={:?}, is_free={:?})",
                placed[0].at,
                present_before_reload,
                slabs::is_free(placed[0].at)
            );

            cached.unplace_pinned(0..pages);
            vm.gone();
        });
    }

    /// A part placed while present is placed where it is; a revoked extent places nothing, and
    /// gives up the homes it had.
    #[test]
    fn present_parts_place_where_they_are_and_revoked_extents_none() {
        let (_, cached) = two_parts();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            assert_eq!(cached.clone().bring_in(0).await, Ok(true));
            let at = present_at(&cached, 0).unwrap();
            let placed = cached.place(0..1).await.unwrap();
            assert_eq!(placed[0].at, at);
            let other = cached.place(cached.pages() - 1..cached.pages()).await.unwrap();
            cached.revoke();
            assert_eq!(slabs::is_free(other[0].at), Some(true), "its home freed");
            assert_eq!(cached.place(0..1).await, Err(Errno::EACCES));
        });
    }

    /// A part a list places whose slab was staged to a VM process since gone, evicted, keeps its
    /// slab as its home: the VM process gone maps nothing of it (its quarantine frees it at once),
    /// so nothing stands in the way of punching it there. Given up, the part is paged in elsewhere
    /// while the list places it, and the list's VM copies its pages from then on rather than share.
    #[test]
    fn placed_parts_staged_to_vm_processes_gone_keep_their_homes() {
        let (_, cached) = two_parts();
        let part_pages = extent_frame::PART / page_size();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let placed = cached.place(0..part_pages).await.unwrap();
            assert_eq!(cached.clone().bring_in(0).await, Ok(true));
            assert_eq!(present_at(&cached, 0), Some(placed[0].at));
            // Mapped by a window of a VM process, as a window's fault stages it, which then goes.
            let vm = slabs::VmProcessId::connected();
            {
                let parts = cached.parts.with(Mutex::lock);
                let PartSlot::Present(slab) = &parts.slots[0] else { panic!("part 0 present") };
                slab.stage_to(vm);
            }
            vm.gone();
            assert_eq!(cached.evict_pages(0..part_pages), extent_frame::PART);
            let home = cached.parts.with(Mutex::lock).homes[0].as_ref().map(PartSlab::location);
            assert_eq!(home, Some(placed[0].at), "its home given up");

            // While a connected VM process still holds a staged slab, eviction must still give up
            // the home so the slab waits in quarantine rather than being punched under the live VM
            // (board 14819 AC #1).
            assert_eq!(cached.clone().bring_in(0).await, Ok(true));
            let live_vm = slabs::VmProcessId::connected();
            {
                let parts = cached.parts.with(Mutex::lock);
                let PartSlot::Present(slab) = &parts.slots[0] else { panic!("part 0 present") };
                slab.stage_to(live_vm);
            }
            assert_eq!(cached.evict_pages(0..part_pages), extent_frame::PART);
            let home_while_live =
                cached.parts.with(Mutex::lock).homes[0].as_ref().map(PartSlab::location);
            assert_eq!(home_while_live, None, "live staged slab must go to quarantine");
            live_vm.gone();
            cached.unplace(0..part_pages);
        });
    }

    /// Pinning part 0 of a two-part extent keeps part 0 resident across cache relief without
    /// hiding part 1 when part 1 is evicted and faulted back in (review 242 finding 1264).
    #[test]
    fn pinned_part_does_not_hide_reloaded_unpinned_part_from_relief() {
        let (arena, cached) = two_parts();
        let part_pages = extent_frame::PART / page_size();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let _ = cached.place_pinned(0..part_pages).await.unwrap();
            // Load part 1 before part 0 so part 0's read-ahead cannot race `bring_in(part_pages)`.
            assert_eq!(cached.clone().bring_in(part_pages).await, Ok(true));
            assert_eq!(cached.clone().bring_in(0).await, Ok(true));
            assert!(present_at(&cached, 0).is_some());
            assert!(present_at(&cached, part_pages).is_some());

            // Relief evicts unpinned part 1 while keeping pinned part 0.
            let evicted = evict_least_used(Some(arena), |_| false);
            assert_eq!(evicted, extent_frame::PART);
            assert!(present_at(&cached, 0).is_some(), "pinned part 0 evicted");
            assert!(present_at(&cached, part_pages).is_none(), "unpinned part 1 stayed");

            // Reloading unpinned part 1 while part 0 stays pinned must make part 1 evictable again.
            assert_eq!(cached.clone().bring_in(part_pages).await, Ok(true));
            assert!(present_at(&cached, part_pages).is_some());
            let evicted_again = evict_least_used(Some(arena), |_| false);
            assert_eq!(evicted_again, extent_frame::PART);
            assert!(present_at(&cached, 0).is_some(), "pinned part 0 evicted on second pass");
            assert!(
                present_at(&cached, part_pages).is_none(),
                "reloaded part 1 hidden from relief"
            );

            // Unpinning part 0 makes part 0 evictable as well.
            cached.unplace_pinned(0..part_pages);
            assert_eq!(evict_least_used(Some(arena), |_| false), extent_frame::PART);
            assert!(present_at(&cached, 0).is_none());
        });
    }

    /// Reproducer: `CachedExtent::revoke()` (invoked by `ExtentCache::forget` on `ShredCell`,
    /// `ShredTenant`, and `ForgetTenantKeys`) drops present full-slab `PartSlab`s without forcing
    /// them to be punched. Because `Held::drop` passes `may_spare = !listed`, any unlisted full
    /// slab returns to `ArenaState::spares` unpunched and unzeroed, leaving the shredded cell's
    /// plaintext bytes readable in the tenant's arena memfd.
    #[cfg(target_os = "linux")]
    #[test]
    fn revoked_full_slab_extent_must_be_punched_not_left_in_arena_spares() {
        use std::os::unix::fs::FileExt as _;

        let (arena, cached) = two_parts();
        let ps = page_size() as usize;
        let part_pages = extent_frame::PART / page_size();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            // Bring in part 1 (last part: no read-ahead into another part).
            assert_eq!(cached.clone().bring_in(part_pages).await, Ok(true));
            let loc = present_at(&cached, part_pages).expect("part 1 present in arena");
            assert_eq!(slabs::arena_bytes(arena), extent_frame::PART);

            // Cryptographically shred / forget keys for this extent.
            let evicted = cached.revoke();
            assert_eq!(evicted, extent_frame::PART);

            // Inspect the arena memfd directly at `loc.offset` (as any VM process of this tenant
            // holding the arena memfd can).
            let fd = slabs::arena_fd(arena).expect("arena memfd");
            let file = std::fs::File::from(fd.try_clone().unwrap());
            let mut page = vec![0u8; ps];
            file.read_exact_at(&mut page, loc.offset).unwrap();

            assert_eq!(
                slabs::arena_bytes(arena),
                0,
                "revoked full-slab extent stayed populated as an unpunched spare in arena"
            );
            assert!(
                page.iter().all(|&b| b == 0),
                "shredded plaintext bytes (first byte {:#04x}) survived unpunched in the arena \
                 memfd after CachedExtent::revoke()",
                page[0]
            );
        });
    }

    /// Board 15861: `CachedExtent::retire_owned()` (invoked by `ExtentCache::evict_owned_cell` on
    /// ephemeral cell close / cell delete) must NOT punch slabs that still have `pins > 0`
    /// (`place_pinned` held by a live or exit-fenced `Filling::Eager` VM; board 15421), and must
    /// immediately evict and punch those slabs once `unplace_pinned` drops the final pin (board
    /// 15816).
    #[cfg(target_os = "linux")]
    #[test]
    fn retire_owned_preserves_pinned_eager_slab_until_unplace_then_punches() {
        use std::os::unix::fs::FileExt as _;

        let (arena, cached) = two_parts();
        let ps = page_size() as usize;
        let part_pages = extent_frame::PART / page_size();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            // Pin part 0 (eager VM mapping) and also bring in unpinned part 1.
            let _ = cached.place_pinned(0..part_pages).await.unwrap();
            assert_eq!(cached.clone().bring_in(part_pages).await, Ok(true));
            assert_eq!(cached.clone().bring_in(0).await, Ok(true));
            let loc0 = present_at(&cached, 0).expect("part 0 present");
            let loc1 = present_at(&cached, part_pages).expect("part 1 present");
            assert_eq!(slabs::arena_bytes(arena), 2 * extent_frame::PART);

            let fd = slabs::arena_fd(arena).expect("arena memfd");
            let file = std::fs::File::from(fd.try_clone().unwrap());
            let mut before0 = vec![0u8; ps];
            file.read_exact_at(&mut before0, loc0.offset).unwrap();
            assert!(before0.iter().any(|&b| b != 0), "part 0 should hold non-zero data");

            // Retire the owned extent while part 0 is still pinned (as happens when Vm::drop
            // spawns `fence_eager_pinned_until_exit` and then closes the ephemeral OpenCell).
            let evicted_now = cached.retire_owned();
            assert_eq!(
                evicted_now,
                extent_frame::PART,
                "unpinned part 1 should be evicted immediately while pinned part 0 stays"
            );
            assert_eq!(present_at(&cached, 0), Some(loc0), "pinned part 0 must remain resident");
            assert!(present_at(&cached, part_pages).is_none(), "unpinned part 1 must be evicted");
            assert_eq!(slabs::arena_bytes(arena), extent_frame::PART);

            let mut after_retire0 = vec![0u8; ps];
            file.read_exact_at(&mut after_retire0, loc0.offset).unwrap();
            assert_eq!(
                after_retire0, before0,
                "board 15861: retire_owned punched pinned eager-VM arena page out from under live VM"
            );
            let mut after_retire1 = vec![0u8; ps];
            file.read_exact_at(&mut after_retire1, loc1.offset).unwrap();
            assert!(after_retire1.iter().all(|&b| b == 0), "unpinned part 1 must be punched");

            // Now simulate `fence_eager_pinned_until_exit` dropping `Placed` after the VM exits.
            cached.unplace_pinned(0..part_pages);
            assert!(
                present_at(&cached, 0).is_none(),
                "part 0 must be evicted immediately on final unplace_pinned"
            );
            assert_eq!(
                slabs::arena_bytes(arena),
                0,
                "pinned part 0 must be punched and reclaimed on final unplace_pinned"
            );
            let mut after_unpin0 = vec![0u8; ps];
            file.read_exact_at(&mut after_unpin0, loc0.offset).unwrap();
            assert!(
                after_unpin0.iter().all(|&b| b == 0),
                "pinned part 0 must be punched (not parked in spares) after unplace_pinned"
            );
        });
    }

    /// Review 288 finding 1656: normal eviction before `ExtentCache::forget` can park a populated
    /// full slab in `ArenaState::spares`; `forget` must punch prior spares too so old bytes do not
    /// survive in the arena memfd after cell/tenant shred.
    #[cfg(target_os = "linux")]
    #[test]
    fn evicted_spare_slab_must_be_punched_on_cache_forget() {
        use std::os::unix::fs::FileExt as _;

        let (arena, cached) = two_parts();
        let ps = page_size() as usize;
        let part_pages = extent_frame::PART / page_size();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            assert_eq!(cached.clone().bring_in(part_pages).await, Ok(true));
            let loc = present_at(&cached, part_pages).expect("part 1 present in arena");
            // Normal eviction parks the unlisted full slab as an arena spare.
            assert_eq!(cached.evict(), extent_frame::PART);
            assert_eq!(slabs::arena_bytes(arena), extent_frame::PART);

            // Subsequent forget must punch already-parked spares.
            let _ = crate::Host::process().cache().forget(|_| false);

            let fd = slabs::arena_fd(arena).expect("arena memfd");
            let file = std::fs::File::from(fd.try_clone().unwrap());
            let mut page = vec![0u8; ps];
            file.read_exact_at(&mut page, loc.offset).unwrap();
            assert_eq!(slabs::arena_bytes(arena), 0, "spare slab remained populated after forget");
            assert!(
                page.iter().all(|&b| b == 0),
                "prior spare slab plaintext (first byte {:#04x}) survived after forget",
                page[0]
            );
        });
    }

    /// Review 380 finding 2305: `read_ahead` returns the count of newly-initiated parts that
    /// actually reached `PartSlot::Present` (0 when already present, and 0 when storage fails).
    #[test]
    fn read_ahead_counts_only_newly_present_parts() {
        struct OkFill(u8);
        impl Contents for OkFill {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                Box::pin(async move {
                    buf.fill(self.0);
                    Ok(())
                })
            }
        }
        struct Failing;
        impl Contents for Failing {
            fn read<'a>(
                &'a self,
                _offset: u64,
                _buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                Box::pin(async { Err(anyhow::anyhow!("injected read_ahead failure")) })
            }
        }

        let ps = page_size();
        let arena = slabs::create_arena().unwrap();
        let ok_ext = Arc::new(CachedExtent::new(
            arena,
            ExtentId { cell: 9001, sequence: 1 },
            Box::new(OkFill(0x5Au8)),
            extent_frame::PART,
        ));
        let fail_ext = Arc::new(CachedExtent::new(
            arena,
            ExtentId { cell: 9001, sequence: 2 },
            Box::new(Failing),
            extent_frame::PART,
        ));
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            assert_eq!(ok_ext.pending_part_bytes(0, ps), extent_frame::PART);
            assert_eq!(ok_ext.read_ahead(0, ps).await, 1);
            // Already resident: second read_ahead must return 0 and pending_part_bytes must be 0.
            assert_eq!(ok_ext.pending_part_bytes(0, ps), 0);
            assert_eq!(ok_ext.read_ahead(0, ps).await, 0);
            // Storage failure: read_ahead must return 0 (never count Failed parts as warmed).
            assert_eq!(fail_ext.read_ahead(0, ps).await, 0);
        });
    }

    /// Board 15703: first touch of part 0 on a fresh multi-part extent reads only part 0 instead
    /// of unconditionally firing `PARTS_AHEAD`; sequential continuation into part 1 ramps to
    /// `PARTS_AHEAD`, whereas `bring_in_exact` never triggers intra-extent `PARTS_AHEAD`.
    #[test]
    fn parts_ahead_waits_for_sequential_and_bring_in_exact_suppresses_it() {
        struct Counting(Arc<AtomicUsize>);
        impl Contents for Counting {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                Box::pin(async move {
                    self.0.fetch_add(1, Ordering::Relaxed);
                    buf.fill(0x33);
                    Ok(())
                })
            }
        }

        let ps = page_size();
        let part_pages = extent_frame::PART / ps;
        let len = 4 * extent_frame::PART;
        let arena = slabs::create_arena().unwrap();
        let reads_seq = Arc::new(AtomicUsize::new(0));
        let seq_ext = Arc::new(CachedExtent::new(
            arena,
            ExtentId { cell: 9002, sequence: 1 },
            Box::new(Counting(Arc::clone(&reads_seq))),
            len,
        ));
        let reads_exact = Arc::new(AtomicUsize::new(0));
        let exact_ext = Arc::new(CachedExtent::new(
            arena,
            ExtentId { cell: 9002, sequence: 2 },
            Box::new(Counting(Arc::clone(&reads_exact))),
            len,
        ));
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            // First touch of part 0: only part 0 is read (no premature PARTS_AHEAD).
            assert_eq!(seq_ext.clone().bring_in(0).await, Ok(true));
            tokio::task::yield_now().await;
            assert_eq!(reads_seq.load(Ordering::Relaxed), 1);
            assert!(present_at(&seq_ext, part_pages).is_none());

            // Sequential continuation into part 1: reads part 1 + PARTS_AHEAD (parts 2 and 3).
            assert_eq!(seq_ext.clone().bring_in(part_pages).await, Ok(true));
            for _ in 0..50 {
                if reads_seq.load(Ordering::Relaxed) >= 4 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            assert_eq!(reads_seq.load(Ordering::Relaxed), 4);

            // `bring_in_exact` on parts 0 and 1 never triggers PARTS_AHEAD into parts 2 or 3.
            assert_eq!(exact_ext.clone().bring_in_exact(0).await, Ok(true));
            assert_eq!(exact_ext.clone().bring_in_exact(part_pages).await, Ok(true));
            tokio::task::yield_now().await;
            assert_eq!(reads_exact.load(Ordering::Relaxed), 2);
            assert!(present_at(&exact_ext, 2 * part_pages).is_none());
        });
    }

    /// Board 15816: when following parts of an extent are already held readable in the local part
    /// cache (`Contents::range_in_local_part_cache`), first touch of part 0 re-enables
    /// `PARTS_AHEAD` for both `bring_in` and `bring_in_local_ahead` (eliminating serial local
    /// part-cache reads), while `bring_in_local_ahead` still does zero read-ahead for uncached
    /// parts and `bring_in_exact` always suppresses read-ahead.
    #[test]
    fn parts_ahead_runs_on_first_touch_when_in_local_part_cache_only() {
        struct LocalCacheAware {
            reads: Arc<AtomicUsize>,
            cached_parts: Vec<usize>,
        }
        impl Contents for LocalCacheAware {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                Box::pin(async move {
                    self.reads.fetch_add(1, Ordering::Relaxed);
                    buf.fill(0x55);
                    Ok(())
                })
            }

            fn range_in_local_part_cache(&self, range: Range<u64>) -> bool {
                if range.start >= range.end {
                    return false;
                }
                let first = (range.start / extent_frame::PART) as usize;
                let last = ((range.end - 1) / extent_frame::PART) as usize;
                (first..=last).all(|p| self.cached_parts.contains(&p))
            }
        }

        let ps = page_size();
        let part_pages = extent_frame::PART / ps;
        let len = 4 * extent_frame::PART;
        let arena = slabs::create_arena().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

        // 1. All 4 parts in local part cache: `bring_in_local_ahead(0)` reads part 0 + PARTS_AHEAD
        //    (parts 1 and 2) on first touch, without pulling part 3.
        let reads_warm = Arc::new(AtomicUsize::new(0));
        let warm_ext = Arc::new(CachedExtent::new(
            arena,
            ExtentId { cell: 9010, sequence: 1 },
            Box::new(LocalCacheAware {
                reads: Arc::clone(&reads_warm),
                cached_parts: vec![0, 1, 2, 3],
            }),
            len,
        ));
        runtime.block_on(async {
            assert_eq!(warm_ext.clone().bring_in_local_ahead(0).await, Ok(true));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while (present_at(&warm_ext, part_pages).is_none()
                || present_at(&warm_ext, 2 * part_pages).is_none())
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(present_at(&warm_ext, part_pages).is_some(), "part 1 not read ahead");
            assert!(present_at(&warm_ext, 2 * part_pages).is_some(), "part 2 not read ahead");
            assert!(present_at(&warm_ext, 3 * part_pages).is_none(), "part 3 past PARTS_AHEAD");
            assert_eq!(reads_warm.load(Ordering::Relaxed), 3);
        });

        // 2. Partial local cache (only part 1 cached, part 2 uncached): first touch of part 0 via
        //    `bring_in(0)` reads part 0 + cached part 1 only, stopping before uncached part 2.
        let reads_partial = Arc::new(AtomicUsize::new(0));
        let partial_ext = Arc::new(CachedExtent::new(
            arena,
            ExtentId { cell: 9010, sequence: 2 },
            Box::new(LocalCacheAware {
                reads: Arc::clone(&reads_partial),
                cached_parts: vec![0, 1],
            }),
            len,
        ));
        runtime.block_on(async {
            assert_eq!(partial_ext.clone().bring_in(0).await, Ok(true));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while present_at(&partial_ext, part_pages).is_none()
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
            assert!(present_at(&partial_ext, part_pages).is_some(), "cached part 1 not read ahead");
            assert!(
                present_at(&partial_ext, 2 * part_pages).is_none(),
                "uncached part 2 must not be read ahead on first touch"
            );
            assert_eq!(reads_partial.load(Ordering::Relaxed), 2);
        });

        // 3. Cold (no parts in local part cache): `bring_in_local_ahead` on parts 0 and 1 triggers
        //    zero read-ahead into parts 2 or 3 (preserving zero WAN amplification).
        let reads_cold = Arc::new(AtomicUsize::new(0));
        let cold_ext = Arc::new(CachedExtent::new(
            arena,
            ExtentId { cell: 9010, sequence: 3 },
            Box::new(LocalCacheAware { reads: Arc::clone(&reads_cold), cached_parts: vec![] }),
            len,
        ));
        runtime.block_on(async {
            assert_eq!(cold_ext.clone().bring_in_local_ahead(0).await, Ok(true));
            assert_eq!(cold_ext.clone().bring_in_local_ahead(part_pages).await, Ok(true));
            std::thread::sleep(std::time::Duration::from_millis(30));
            assert!(present_at(&cold_ext, 2 * part_pages).is_none());
            assert!(present_at(&cold_ext, 3 * part_pages).is_none());
            assert_eq!(reads_cold.load(Ordering::Relaxed), 2);
        });

        // 4. Even when all parts are in local part cache, `bring_in_exact` suppresses read-ahead.
        let reads_exact = Arc::new(AtomicUsize::new(0));
        let exact_ext = Arc::new(CachedExtent::new(
            arena,
            ExtentId { cell: 9010, sequence: 4 },
            Box::new(LocalCacheAware {
                reads: Arc::clone(&reads_exact),
                cached_parts: vec![0, 1, 2, 3],
            }),
            len,
        ));
        runtime.block_on(async {
            assert_eq!(exact_ext.clone().bring_in_exact(0).await, Ok(true));
            std::thread::sleep(std::time::Duration::from_millis(30));
            assert!(present_at(&exact_ext, part_pages).is_none());
            assert_eq!(reads_exact.load(Ordering::Relaxed), 1);
        });
    }
}

#[cfg(test)]
mod full_host {
    use super::*;

    /// Contents read once a gate opens: what page-ins in flight wait on, holding their pages.
    struct Gated(tokio::sync::watch::Receiver<bool>);

    impl Contents for Gated {
        fn read<'a>(
            &'a self,
            _offset: u64,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
            Box::pin(async move {
                self.0.clone().wait_for(|open| *open).await?;
                buf.fill(0x56);
                Ok(())
            })
        }
    }

    /// The extents of `count` parts each a page-in reads from `gate`, cached in the default arena.
    fn gated(count: u64, gate: &tokio::sync::watch::Receiver<bool>) -> Vec<Arc<CachedExtent>> {
        (0..count)
            .map(|sequence| {
                let extent = ExtentId { cell: 5662, sequence };
                let contents = Box::new(Gated(gate.clone()));
                let len = extent_frame::PART;
                let cached = Arc::new(CachedExtent::new(ArenaId::DEFAULT, extent, contents, len));
                let entry = Cached { extent: cached.clone(), holders: Arc::default() };
                crate::Host::process()
                    .cache()
                    .extents
                    .with(Mutex::lock)
                    .insert((ArenaId::DEFAULT, extent), entry);
                cached
            })
            .collect()
    }

    /// The process's memory, if no other test made it first, its arenas capped at `count` slabs:
    /// the parts that many hold.
    fn capped(count: u64) -> u64 {
        let _ = slabs::configure(16 * slabs::SLAB);
        crate::Host::process().cache().relieve_pressure();
        slabs::set_total_cap(Some(count * slabs::SLAB));
        count * slabs::SLAB / extent_frame::PART
    }

    /// Page-ins finding no page, the host's memory full and what holds it in flight, wait for it
    /// off the pager's threads, more of them than it has: those in flight then end, and relief
    /// gives their pages to those waiting, every page-in ending. Blocked on its threads, they
    /// waited for pages those in flight, never polled, never let go of: every fault on the host
    /// stalled (the review of 024c3be89).
    #[test]
    fn page_ins_waiting_for_memory_leave_the_pager_to_those_in_flight() {
        let held = capped(2);
        set_total_is_the_hosts(true);
        let (open, gate) = tokio::sync::watch::channel(false);
        let pager_n = pager_threads() as u64;
        let extents = gated(held + pager_n + 2, &gate);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let waits = WAITS_FOR_MEMORY.load(Ordering::Relaxed);
            let page_ins: Vec<_> =
                extents.iter().map(|extent| tokio::spawn(extent.clone().bring_in(0))).collect();
            // Once more page-ins wait for memory than the pager has threads.
            while WAITS_FOR_MEMORY.load(Ordering::Relaxed) < waits + pager_n {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            open.send(true).unwrap();
            for page_in in page_ins {
                let ended = tokio::time::timeout(std::time::Duration::from_secs(30), page_in);
                assert_eq!(ended.await.expect("a page-in stalled").unwrap(), Ok(true));
            }
        });
        slabs::set_total_cap(None);
    }

    /// Past a limit the control API set on every arena's memory, not the host's, page-ins finding
    /// no page fail with ENOMEM, as before board 5662, rather than wait.
    #[test]
    fn page_ins_past_a_limit_set_fail_rather_than_wait() {
        let held = capped(2);
        set_total_is_the_hosts(false);
        let (open, gate) = tokio::sync::watch::channel(false);
        let extents = gated(held + 3, &gate);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let mut page_ins: Vec<_> =
                extents.iter().map(|extent| tokio::spawn(extent.clone().bring_in(0))).collect();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            while page_ins.iter().filter(|page_in| page_in.is_finished()).count() < 3 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the page-ins past the limit waited"
                );
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            let (failed, in_flight): (Vec<_>, Vec<_>) =
                page_ins.drain(..).partition(|page_in| page_in.is_finished());
            for page_in in failed {
                assert_eq!(page_in.await.unwrap(), Err(Errno::ENOMEM));
            }
            assert_eq!(in_flight.len() as u64, held);
            open.send(true).unwrap();
            for page_in in in_flight {
                assert_eq!(page_in.await.unwrap(), Ok(true));
            }
        });
        slabs::set_total_cap(None);
    }

    /// TASK-630 (board 2658) & board 5544: `cache::forget` while a part page-in is in `Filling`
    /// revokes the extent so the in-flight page-in fails with `EACCES`, drops its slab, and leaves
    #[test]
    fn pager_threads_scale_with_cpus_and_override() {
        // Small hosts (<= 12 cores) keep PAGER_THREADS = 6 so idle RSS and buffer budgets stay
        // unchanged; larger hosts scale as cpus/2 up to 24 (board 15560).
        assert_eq!(pager_threads_for(1, None), 6);
        assert_eq!(pager_threads_for(4, None), 6);
        assert_eq!(pager_threads_for(8, None), 6);
        assert_eq!(pager_threads_for(12, None), 6);
        assert_eq!(pager_threads_for(16, None), 8);
        assert_eq!(pager_threads_for(32, None), 16);
        assert_eq!(pager_threads_for(48, None), 24);
        assert_eq!(pager_threads_for(64, None), 24);
        assert_eq!(pager_threads_for(128, None), 24);
        // Env override respected and clamped to 1..=32; invalid values fall back.
        assert_eq!(pager_threads_for(64, Some("12")), 12);
        assert_eq!(pager_threads_for(4, Some("100")), 32);
        assert_eq!(pager_threads_for(32, Some("0")), 16);
        assert_eq!(pager_threads_for(32, Some("bogus")), 16);
    }

    /// Board 15907 / review 503 #3187: dropping an `ExtentCache` whose pager runtime has been
    /// initialized inside an async Tokio runtime must shut down in the background rather than
    /// panicking in `tokio::runtime::Runtime::drop`.
    #[cfg(all(not(madsim), not(feature = "shuttle")))]
    #[tokio::test(flavor = "multi_thread")]
    async fn dropping_extent_cache_with_initialized_pager_inside_tokio_does_not_panic() {
        let cache = ExtentCache::new(slabs::HostSlabs::new());
        let _ = cache.pager();
        drop(cache);
    }

    /// zero bytes held in the extent cache.
    #[test]
    fn forget_revokes_in_flight_page_in_and_releases_slab() {
        let cell = crate::CellId { tenant: 77, id: 5544 };
        let extent = ExtentId { cell: cell.id, sequence: 1 };
        let (open, gate) = tokio::sync::watch::channel(false);
        let cached = Arc::new(CachedExtent::new(
            ArenaId::DEFAULT,
            extent,
            Box::new(Gated(gate)),
            extent_frame::PART,
        ));
        let entry = Cached { extent: cached.clone(), holders: Arc::default() };
        entry.holders.0.with(Mutex::lock).list.push(Holder {
            cell,
            local: WeakHolder::None,
            fetcher: None,
            swap_hold: None,
        });
        let cache = crate::Host::process().cache();
        cache.extents.with(Mutex::lock).insert((ArenaId::DEFAULT, extent), entry);

        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let filling = tokio::spawn(cached.clone().bring_in(0));
            // Wait until the part enters `Filling`.
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let is_filling = {
                    let parts = cached.parts.with(Mutex::lock);
                    matches!(parts.slots[0], PartSlot::Filling)
                };
                if is_filling {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline, "page-in never entered Filling");
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            assert_eq!(cache.forget(|c| c == cell), (0, 1));
            open.send(true).unwrap();
            assert_eq!(filling.await.unwrap(), Err(Errno::EACCES));
            assert_eq!(cached.held(), 0);
            assert!(
                !keys().contains(&(ArenaId::DEFAULT, extent)),
                "forgotten extent remained in cache"
            );
        });
    }

    /// Review 102 finding 351: at a 1-slab tenant arena cap (`slabs::SLAB`), when a single full
    /// phase-0 part (`extent_frame::PART == SLAB`) fills the arena as the only eviction candidate,
    /// faulting a composed sub-page mapping must preserve the copied bytes across relief so
    /// self-eviction of the source part completes instead of livelocking; and a subsequent
    /// `cache::forget` / `CachedExtent::revoke` must still unmap that composed page even though
    /// the source part was already evicted.
    #[test]
    fn composed_fault_under_one_slab_cap_does_not_self_evict_livelock() {
        struct Byte(u8);
        impl Contents for Byte {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                buf.fill(self.0);
                Box::pin(std::future::ready(Ok(())))
            }
        }

        let ps = page_size();
        let unit = ps / 4;
        let host = crate::Host::process();
        let cache = host.cache();
        cache.relieve_pressure();
        let tenant = crate::pages::Arena::new_on(host).unwrap();
        let tenant_id = tenant.id();
        host.slabs().set_arena_cap(tenant_id, Some(slabs::SLAB));

        let cell = crate::CellId { tenant: u64::from(tenant_id.0), id: 102_351 };
        let extent = ExtentId { cell: cell.id, sequence: 1 };
        let cached = Arc::new(CachedExtent::new_on(
            cache,
            tenant_id,
            extent,
            Box::new(Byte(0x6d)),
            extent_frame::PART,
        ));
        let entry = Cached { extent: cached.clone(), holders: Arc::default() };
        entry.holders.0.with(Mutex::lock).list.push(Holder {
            cell,
            local: WeakHolder::None,
            fetcher: None,
            swap_hold: None,
        });
        cache.extents.with(Mutex::lock).insert((tenant_id, extent), entry);

        let source: Arc<dyn Source> = cached.clone();
        let (mut dax, window) =
            crate::dax::Dax::with_stage_and_unit_on(host, tenant_id, 2 * ps, unit, None, false)
                .unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            // Bring the full 1-slab part into memory so the tenant arena is 100% full.
            cached.clone().bring_in(0).await.unwrap();
            assert_eq!(host.slabs().arena_bytes_in_use(tenant_id), slabs::SLAB);

            // Map 1 logical sub-page so the host page requires composition (1-page PartSlab).
            dax.map(0, &source, 0, unit);
            let resolved = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                window.fault(0, crate::Access::Read),
            )
            .await
            .expect("composed fault livelocked under 1-slab tenant cap");
            assert_eq!(resolved, Ok(()));
            // SAFETY: Host page 0 was just faulted into `window`'s host memory.
            assert_eq!(unsafe { *window.host_base() }, 0x6d);
            // Source part was evicted to make room for the 1-page composed slab.
            assert_eq!(cached.held(), 0);

            // Revoking the extent via `cache::forget` must unmap the composed page even though
            // `cached` currently has no resident parts.
            assert_eq!(cache.forget(|c| c == cell), (0, 1));
            assert_eq!(
                window.fault(0, crate::Access::Read).await,
                Err(Errno::EACCES),
                "revoked composed page remained mapped or re-installed plaintext"
            );
        });
        host.slabs().set_arena_cap(tenant_id, None);
        drop((dax, window, source, cached, tenant));
    }

    /// EvictScope::IdleOnly evicts unmapped extents while preserving mapped extents untouched;
    /// EvictScope::All evicts mapped extents without triggering host-wide thrashing;
    /// EvictScope::GovernorMapped evicts mapped extents and counts refaults within
    /// `REFAULT_WINDOW_MS`.
    #[test]
    fn idle_only_eviction_preserves_mapped_extents_and_tracks_refaults() {
        struct Fill(u8);
        impl Contents for Fill {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                buf.fill(self.0);
                Box::pin(std::future::ready(Ok(())))
            }
        }

        let host = crate::Host::new();
        let cache = host.cache();
        let mapped_id = ExtentId { cell: 9001, sequence: 1 };
        let idle_id = ExtentId { cell: 9001, sequence: 2 };
        let mapped = Arc::new(CachedExtent::new_on(
            cache,
            ArenaId::DEFAULT,
            mapped_id,
            Box::new(Fill(0xaa)),
            extent_frame::PART,
        ));
        let idle = Arc::new(CachedExtent::new_on(
            cache,
            ArenaId::DEFAULT,
            idle_id,
            Box::new(Fill(0xbb)),
            extent_frame::PART,
        ));
        {
            let mut extents = cache.extents.with(Mutex::lock);
            extents.insert(
                (ArenaId::DEFAULT, mapped_id),
                Cached { extent: mapped.clone(), holders: Arc::default() },
            );
            extents.insert(
                (ArenaId::DEFAULT, idle_id),
                Cached { extent: idle.clone(), holders: Arc::default() },
            );
        }

        let (mut dax, window) =
            crate::dax::Dax::new_on(&host, ArenaId::DEFAULT, extent_frame::PART, None).unwrap();
        let source: Arc<dyn Source> = mapped.clone();
        dax.map(0, &source, 0, extent_frame::PART);

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            // Cold first-time page-ins must not count as refaults.
            mapped.clone().bring_in(0).await.unwrap();
            idle.clone().bring_in(0).await.unwrap();
            assert_eq!(cache.refaults(), 0);
            assert!(mapped.held() > 0 && idle.held() > 0);

            // IdleOnly evicts only the unmapped extent and leaves the mapped extent intact.
            let evicted_idle = cache.evict_with_scope(None, EvictScope::IdleOnly, |_| false);
            assert_eq!(evicted_idle, extent_frame::PART);
            assert_eq!(idle.held(), 0);
            assert!(mapped.held() > 0, "IdleOnly must not evict mapped extents");

            // EvictScope::All (tenant-cap / relief) must NOT trigger governor refault thrashing.
            let evicted_relief = cache.evict_with_scope(None, EvictScope::All, |_| false);
            assert_eq!(evicted_relief, extent_frame::PART);
            assert_eq!(mapped.held(), 0);
            mapped.clone().bring_in(0).await.unwrap();
            assert_eq!(
                cache.refaults(),
                0,
                "non-governor relief eviction must not trigger host-wide thrashing"
            );

            // EvictScope::GovernorMapped evicts the mapped extent; bringing it back within
            // REFAULT_WINDOW_MS records a governor refault.
            let evicted_mapped =
                cache.evict_with_scope(None, EvictScope::GovernorMapped, |_| false);
            assert_eq!(evicted_mapped, extent_frame::PART);
            assert_eq!(mapped.held(), 0);
            mapped.clone().bring_in(0).await.unwrap();
            assert_eq!(cache.refaults(), 1, "re-faulting a governor-evicted part must count");

            // Evict again, advance past REFAULT_WINDOW_MS, then fault back in: not a refault.
            assert_eq!(
                cache.evict_with_scope(None, EvictScope::GovernorMapped, |_| false),
                extent_frame::PART
            );
            cache.advance_ms(REFAULT_WINDOW_MS + 1);
            mapped.clone().bring_in(0).await.unwrap();
            assert_eq!(cache.refaults(), 1, "re-fault past REFAULT_WINDOW_MS must not count");
        });
        drop((dax, window, source, mapped, idle));
    }

    /// Board 12315: `EvictionIndex` preserves exact `(mapped, used)` eviction order across
    /// multiple arenas, lock-free `used()` re-touches (lazy re-keying), partial evictions, and
    /// `Window::drop` demoting extents from mapped to unmapped.
    #[test]
    fn eviction_index_preserves_order_across_arenas_reuses_and_dropped_windows() {
        struct Fill(u8);
        impl Contents for Fill {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                buf.fill(self.0);
                Box::pin(std::future::ready(Ok(())))
            }
        }

        let ps = page_size();
        let host = crate::Host::new();
        let cache = host.cache();
        let arena_a = host.slabs().create_arena().unwrap();
        let arena_b = host.slabs().create_arena().unwrap();

        let make = |arena: ArenaId, seq: u64| {
            let id = ExtentId { cell: 12315, sequence: seq };
            let extent =
                Arc::new(CachedExtent::new_on(cache, arena, id, Box::new(Fill(seq as u8)), ps));
            cache
                .extents
                .with(Mutex::lock)
                .insert((arena, id), Cached { extent: extent.clone(), holders: Arc::default() });
            extent
        };

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            // Create 6 extents in arena_a and 4 in arena_b, bringing them in order.
            let mut a: Vec<Arc<CachedExtent>> = Vec::new();
            for seq in 1..=6 {
                let ext = make(arena_a, seq);
                ext.clone().bring_in(0).await.unwrap();
                a.push(ext);
            }
            let mut b: Vec<Arc<CachedExtent>> = Vec::new();
            for seq in 101..=104 {
                let ext = make(arena_b, seq);
                ext.clone().bring_in(0).await.unwrap();
                b.push(ext);
            }

            // Map a[0], a[1], b[0] in window_keep, and a[2] in window_drop.
            let (mut dax_keep, win_keep) =
                crate::dax::Dax::with_stage_and_unit_on(&host, arena_a, 4 * ps, ps, None, false)
                    .unwrap();
            let (mut dax_drop, win_drop) =
                crate::dax::Dax::with_stage_and_unit_on(&host, arena_a, 2 * ps, ps, None, false)
                    .unwrap();
            let s_a0: Arc<dyn Source> = a[0].clone();
            let s_a1: Arc<dyn Source> = a[1].clone();
            let s_a2: Arc<dyn Source> = a[2].clone();
            let s_b0: Arc<dyn Source> = b[0].clone();
            dax_keep.map(0, &s_a0, 0, ps);
            dax_keep.map(ps, &s_a1, 0, ps);
            dax_keep.map(2 * ps, &s_b0, 0, ps);
            dax_drop.map(0, &s_a2, 0, ps);

            // Drop `window_drop` without explicit unmap: `Window::drop` must demote `a[2]` back to
            // unmapped so it sorts ahead of mapped extents.
            drop((dax_drop, win_drop));
            assert_eq!(a[2].eviction_order().map(|(m, _)| m), Some(false));

            // Re-touch oldest unmapped `a[3]` and `a[2]` via lock-free `used()` so `a[4]` becomes
            // the oldest unmapped in arena_a, and re-touch `a[0]` so `a[1]` is older mapped.
            a[3].used();
            a[2].used();
            a[0].used();

            // Verify arena-scoped eviction on arena_a follows exact `eviction_order()` oracle:
            // unmapped: a[4], a[5], a[3], a[2]; then mapped: a[1], a[0].
            let expected_a = [4usize, 5, 3, 2, 1, 0];
            for idx in expected_a {
                let oracle_min = a
                    .iter()
                    .enumerate()
                    .filter_map(|(i, e)| Some((e.eviction_order()?, i)))
                    .min_by_key(|(order, _)| *order)
                    .map(|(_, i)| i);
                assert_eq!(oracle_min, Some(idx));
                let evicted = cache.evict_least_used(Some(arena_a), |bytes| bytes >= ps);
                assert_eq!(evicted, ps);
                assert_eq!(a[idx].held(), 0, "expected a[{idx}] to be evicted next");
                // arena_b must be untouched by arena_a-scoped eviction.
                assert!(b.iter().all(|e| e.held() > 0), "arena_b evicted during arena_a relief");
            }
            assert_eq!(cache.evict_least_used(Some(arena_a), |_| false), 0);

            // Re-bring a[0] (mapped) and touch b[1] (unmapped) so global eviction evicts
            // unmapped b[2], b[3], b[1] first, then mapped b[0], a[0].
            a[0].clone().bring_in(0).await.unwrap();
            b[1].used();
            let all: Vec<(&str, &Arc<CachedExtent>)> =
                vec![("b2", &b[2]), ("b3", &b[3]), ("b1", &b[1]), ("b0", &b[0]), ("a0", &a[0])];
            for (name, ext) in all {
                let evicted = cache.evict_least_used(None, |bytes| bytes >= ps);
                assert_eq!(evicted, ps);
                assert_eq!(ext.held(), 0, "expected {name} to be evicted next globally");
            }
            assert_eq!(cache.evict_least_used(None, |_| false), 0);
            drop((dax_keep, win_keep));
        });
    }

    /// Board 12315: microbenchmark of `ExtentCache::evict_least_used` scaling at high extent
    /// counts (run on Linux via `hotbed run --bench -- cargo test --release -p cladefs --lib
    /// cache::full_host::bench_evict_least_used_scaling -- --ignored --nocapture`).
    #[test]
    #[ignore = "benchmark run explicitly via hotbed run --bench"]
    fn bench_evict_least_used_scaling() {
        struct Zero;
        impl Contents for Zero {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                buf.fill(0);
                Box::pin(std::future::ready(Ok(())))
            }
        }

        let ps = page_size();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        for total_extents in [2_000usize, 10_000, 50_000] {
            let host = crate::Host::new();
            let cache = host.cache();
            let arenas: Vec<_> = (0..8).map(|_| host.slabs().create_arena().unwrap()).collect();
            let resident_count = (total_extents / 2).min(10_000);
            let mut extents = Vec::with_capacity(total_extents);
            for i in 0..total_extents {
                let arena = arenas[i % arenas.len()];
                let id = ExtentId { cell: 99, sequence: i as u64 + 1 };
                let ext = Arc::new(CachedExtent::new_on(cache, arena, id, Box::new(Zero), ps));
                cache
                    .extents
                    .with(Mutex::lock)
                    .insert((arena, id), Cached { extent: ext.clone(), holders: Arc::default() });
                extents.push(ext);
            }
            runtime.block_on(async {
                for ext in &extents[..resident_count] {
                    ext.clone().bring_in(0).await.unwrap();
                }
            });
            // Touch every 5th resident extent to exercise lazy re-keying too.
            for ext in extents[..resident_count].iter().step_by(5) {
                ext.used();
            }
            let passes = 200u64;
            let per_pass = 4 * ps;
            let started = std::time::Instant::now();
            let mut total_evicted = 0u64;
            for _ in 0..passes {
                total_evicted += cache.evict_least_used(None, |bytes| bytes >= per_pass);
            }
            let elapsed = started.elapsed();
            let us_per_pass = elapsed.as_secs_f64() * 1e6 / passes as f64;
            println!(
                "total_extents={total_extents} resident={resident_count} passes={passes} \
                 evicted_bytes={total_evicted} total_ms={:.2} us_per_pass={us_per_pass:.2}",
                elapsed.as_secs_f64() * 1e3
            );
            assert_eq!(total_evicted, passes * per_pass);
            // Clean up before next iteration.
            cache.evict_least_used(None, |_| false);
        }
    }

    /// Review 300 finding 1751: a live promotion `SwapHold` keeps a paused cell's placed extent
    /// alive across an unrelated closed cell's `forget()`, while a `forget()` matching the paused
    /// cell itself still removes the swap hold and revokes the extent immediately.
    #[test]
    fn swap_hold_protects_against_unrelated_forget_but_allows_own_cell_shred() {
        struct Zero;
        impl Contents for Zero {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                buf.fill(0);
                Box::pin(std::future::ready(Ok(())))
            }
        }

        let host = crate::Host::process();
        let cache = host.cache();
        let ps = page_size();
        let cell_a = crate::CellId { tenant: 1, id: 300_1751_1 };
        let cell_b = crate::CellId { tenant: 1, id: 300_1751_2 };
        let extent_id = ExtentId { cell: cell_a.id, sequence: 1 };
        let holders = Arc::new(Holders::default());
        let cached =
            Arc::new(CachedExtent::new_on(cache, ArenaId::DEFAULT, extent_id, Box::new(Zero), ps));
        cache.extents.with(Mutex::lock).insert(
            (ArenaId::DEFAULT, extent_id),
            Cached { extent: cached.clone(), holders: holders.clone() },
        );

        // Simulate closed holder for another cell (`cell_b`) plus an active SwapHold for `cell_a`.
        holders.0.with(Mutex::lock).list.push(Holder {
            cell: cell_b,
            local: WeakHolder::None,
            fetcher: None,
            swap_hold: None,
        });
        let swap_hold = cache.hold_for_swap(cell_a, std::slice::from_ref(&cached));

        // Forgetting unrelated closed `cell_b` must NOT revoke while `cell_a` holds its SwapHold.
        let (_, forgotten) = cache.forget(|c| c == cell_b);
        assert_eq!(forgotten, 0, "unrelated cell forget must not revoke swap-held extent");
        assert!(!cached.is_revoked());
        assert!(cache.find(ArenaId::DEFAULT, extent_id).is_some_and(|e| Arc::ptr_eq(&e, &cached)));

        // Forgetting `cell_a` itself MUST remove its SwapHold and revoke the extent immediately.
        let (_, forgotten) = cache.forget(|c| c == cell_a);
        assert_eq!(forgotten, 1, "forgetting the swap-held cell itself must revoke the extent");
        assert!(cached.is_revoked());
        assert!(cache.find(ArenaId::DEFAULT, extent_id).is_none());

        drop(swap_hold);
    }

    /// Review 303 finding 1774: a sibling cell calling `ExtentCache::freed` while another cell
    /// holds a live promotion `SwapHold` on the shared extent must not retire or remove it.
    #[test]
    fn swap_hold_blocks_sibling_freed_retirement() {
        struct Zero;
        impl Contents for Zero {
            fn read<'a>(
                &'a self,
                _offset: u64,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
                buf.fill(0);
                Box::pin(std::future::ready(Ok(())))
            }
        }

        let host = crate::Host::process();
        let cache = host.cache();
        let ps = page_size();
        let dir = tempfile::tempdir().unwrap();
        let cell_a = crate::CellId { tenant: 1, id: 303_1774_1 };
        let cell_b = crate::CellId { tenant: 1, id: 303_1774_2 };
        let host_dir = local_cell::HostDir::new(dir.path()).unwrap();
        let desc = local_cell::Description { block_size: 4096, capacity: 1 << 20, cell: cell_b };
        local_cell::LocalCell::make(&host_dir, desc, None, None).unwrap();
        let state = bucket_cell::State::new(cell_b);
        let chain = extent_frame::segment::Chain::new(cell_b, 0, 0, 0);
        let taken = bucket_cell::TakenCell::of(Default::default(), &state, chain);
        let keys = bucket_cell::keys::Ring::writing_under(
            cell_b,
            extent_frame::Secret::from_bytes(&[0x7e; 32]),
        );
        let opening = local_cell::Opening {
            state,
            layer: None,
            taken: Some(taken),
            cache: None,
            keys,
            held: None,
        };
        let store = local_cell::LocalCell::recover_unmade(host_dir)
            .unwrap()
            .open(local_cell::Options::default(), opening)
            .unwrap();
        let local_b = Arc::new(store);
        let extent_id = ExtentId { cell: cell_a.id, sequence: 77 };

        let holders = Arc::new(Holders::default());
        holders.add(&ExtentHolder::Local(local_b.clone()), None);
        let cached =
            Arc::new(CachedExtent::new_on(cache, ArenaId::DEFAULT, extent_id, Box::new(Zero), ps));
        cache
            .extents
            .with(Mutex::lock)
            .insert((ArenaId::DEFAULT, extent_id), Cached { extent: cached.clone(), holders });

        let swap_hold = cache.hold_for_swap(cell_a, std::slice::from_ref(&cached));

        // Sibling `local_b` freeing the shared extent must keep it live while `cell_a` holds
        // `SwapHold`.
        let _ = cache.freed(&local_b, ArenaId::DEFAULT, extent_id);
        assert!(
            !cached.is_retired(),
            "sibling freed() must not retire an extent with another cell's live SwapHold"
        );
        assert!(cache.find(ArenaId::DEFAULT, extent_id).is_some_and(|e| Arc::ptr_eq(&e, &cached)));

        // Once `SwapHold` drops (and no other cell holds the extent), `freed` retires and removes
        // it normally.
        drop(swap_hold);
        let _ = cache.freed(&local_b, ArenaId::DEFAULT, extent_id);
        assert!(cached.is_retired());
        assert!(cache.find(ArenaId::DEFAULT, extent_id).is_none());
    }
}

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests {
    //! The extent cache and its slabs under Shuttle (awslabs/shuttle): evictions of one extent's
    //! parts on threads of their own, racing a page-in and a map, against a window whose second
    //! stage records what it maps, and a quarantine that checks, as each slab is freed, that the
    //! stage maps none of its pages (TASK-560, board 2516; spec rule ownTokens).

    use super::*;
    use crate::Access;
    use crate::dax::{Dax, SecondStage};
    use crate::shuttle_testing::{config, runs};
    use crate::slabs::VmProcessId;
    use shuttle::scheduler::{PctScheduler, RandomScheduler};
    use shuttle::{Runner, future, thread};
    use std::collections::BTreeMap;

    /// An extent's contents, each part's bytes its number and one.
    struct Numbered;

    impl Contents for Numbered {
        fn read<'a>(
            &'a self,
            offset: u64,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
            buf.fill((offset / extent_frame::PART) as u8 + 1);
            Box::pin(std::future::ready(Ok(())))
        }
    }

    /// The VM process of [`Recording`].
    const VM: VmProcessId = VmProcessId(1);

    /// A second stage that makes each change as it is made, as a VM process would once it made
    /// them in order, and records the pages it maps: a slab the window staged here, freed, waits
    /// in quarantine for nothing, so that what frees it while a page of it is mapped here is
    /// caught as it frees it.
    #[derive(Default)]
    struct Recording(shuttle::sync::Mutex<BTreeMap<u64, PhysLocation>>);

    impl SecondStage for Recording {
        fn map(&self, offset: u64, phys: PhysLocation, len: u64) {
            let mut pages = self.0.lock().unwrap();
            for at in (0..len).step_by(page_size() as usize) {
                let page = PhysLocation { offset: phys.offset + at, ..phys };
                assert!(pages.insert(offset + at, page).is_none(), "mapped over {offset:#x}");
            }
        }

        fn unmap(&self, offset: u64, len: u64, _: crate::dax::Private) {
            let mut pages = self.0.lock().unwrap();
            for at in (offset..offset + len).step_by(page_size() as usize) {
                assert!(pages.remove(&at).is_some(), "unmapped {at:#x}, not mapped");
            }
        }

        fn vm_process(&self) -> Option<VmProcessId> {
            Some(VM)
        }
    }

    /// The stage of the schedule running, which the quarantine checks the slabs freed against.
    static STAGE: std::sync::Mutex<Option<Arc<Recording>>> = std::sync::Mutex::new(None);

    /// The quarantine of [`evictions_race_page_ins_and_maps`]: each slab freed, the stage maps none
    /// of its pages, or a VM process would keep reading memory freed, punched or another's.
    fn checking_quarantine() -> crate::slabs::QuarantineForTest {
        crate::slabs::quarantine_for_test(|freed| {
            assert_eq!(freed.staged(), [VM]);
            let stage = STAGE.lock().unwrap().clone().expect("a schedule's stage");
            let pages = stage.0.lock().unwrap();
            let still: Vec<_> = pages.iter().filter(|(_, at)| freed.contains(**at)).collect();
            assert!(still.is_empty(), "a second stage maps a freed run: {still:x?}");
        })
    }

    /// TASK-560 (board 2516): an extent of three parts, two in memory and mapped, evicted a part
    /// each by two threads at once, as relief and a promotion's copy do, while a third faults the
    /// third part in and a fourth MAPs the extent over its own range: no slab is freed while the
    /// window's stage maps a page of it. Each eviction frees its own part's slab alone, after it
    /// has unmapped it; the reaping of every evicting part by whichever eviction came last freed
    /// the other's before its unmaps were sent.
    fn evictions_race_page_ins_and_maps() {
        let (ps, part) = (page_size(), extent_frame::PART);
        let stage = Arc::new(Recording::default());
        *STAGE.lock().unwrap() = Some(stage.clone());
        let extent = ExtentId { cell: 0, sequence: 560 };
        let cached =
            Arc::new(CachedExtent::new(ArenaId::DEFAULT, extent, Box::new(Numbered), 3 * part));
        let source: Arc<dyn Source> = cached.clone();
        let (mut dax, window) = Dax::new(3 * part, Some(stage.clone())).unwrap();
        dax.map(0, &source, 0, 3 * part);
        for at in [0, part] {
            future::block_on(window.fault(at, Access::Read)).unwrap();
        }
        let evictors: Vec<_> = [0, part / ps]
            .into_iter()
            .map(|first| {
                let cached = cached.clone();
                thread::spawn(move || cached.evict_pages(first..first + part / ps))
            })
            .collect();
        let faulting = window.clone();
        let fault = thread::spawn(move || {
            future::block_on(faulting.fault(2 * part, Access::Read)).unwrap();
            future::block_on(faulting.fault(0, Access::Read)).unwrap();
        });
        let remapped = source.clone();
        let map = thread::spawn(move || {
            dax.map(part, &remapped, part, part);
            dax
        });
        for evictor in evictors {
            evictor.join().unwrap();
        }
        fault.join().unwrap();
        let mut dax = map.join().unwrap();
        assert_eq!(cached.windows_held(), 1);
        dax.unmap(0, 3 * part);
        cached.evict();
        drop((dax, window));
        STAGE.lock().unwrap().take();
    }

    /// board 14629: an extent of two parts, placed by a list, its parts paged in and evicted on
    /// threads of their own while a second list places it and ends: each part stays where the
    /// first list placed it, as long as that list places it, its bytes there whenever present.
    /// An eviction's punch made after its home was published, or a home freed by the second
    /// list's end, would move a part or fill its place with another's bytes.
    fn placements_race_evictions_and_page_ins() {
        let part = extent_frame::PART;
        let ps = page_size();
        let extent = ExtentId { cell: 0, sequence: 14629 };
        let cached =
            Arc::new(CachedExtent::new(ArenaId::DEFAULT, extent, Box::new(Numbered), 2 * part));
        let pages = cached.pages();
        let first = future::block_on(cached.place(0..pages)).unwrap();
        let workers: Vec<_> = (0..2u64)
            .map(|which| {
                let cached = cached.clone();
                thread::spawn(move || {
                    let page = which * part / ps;
                    future::block_on(cached.clone().bring_in(page)).unwrap();
                    cached.evict_pages(page..page + part / ps);
                    future::block_on(cached.clone().bring_in(page)).unwrap();
                })
            })
            .collect();
        let second = {
            let cached = cached.clone();
            thread::spawn(move || {
                let placed = future::block_on(cached.place(0..pages)).unwrap();
                cached.unplace(0..pages);
                placed
            })
        };
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(second.join().unwrap(), first, "placed again elsewhere");
        for (n, placement) in first.iter().enumerate() {
            let mut at = None;
            cached.each_present(placement.pages.clone(), &mut |present| at = Some(present.at));
            assert_eq!(at, Some(placement.at), "part {n} moved");
            let mut byte = [0u8];
            future::block_on(cached.read(n as u64 * part, &mut byte)).unwrap();
            assert_eq!(byte, [n as u8 + 1], "part {n}'s bytes");
        }
        cached.unplace(0..pages);
        cached.evict();
    }

    #[test]
    fn placements_race_evictions_and_page_ins_in_any_order() {
        Runner::new(RandomScheduler::new(runs(100)), config())
            .run(placements_race_evictions_and_page_ins);
        Runner::new(PctScheduler::new(3, runs(100)), config())
            .run(placements_race_evictions_and_page_ins);
    }

    #[test]
    fn evictions_race_page_ins_and_maps_in_any_order() {
        let _quarantine = checking_quarantine();
        Runner::new(RandomScheduler::new(runs(100)), config())
            .run(evictions_race_page_ins_and_maps);
        Runner::new(PctScheduler::new(3, runs(100)), config())
            .run(evictions_race_page_ins_and_maps);
    }

    /// A tenant's extent promoted to the default arena (TASK-234, `ExtentCache::cache_now`)
    /// rebinds each window mapping the tenant's copy to the promoted one (`Window::rebind`), which
    /// registers the window with the new source (`to.mapped(self)`) only after it lets the
    /// window's lock go. A fault in that gap maps the new source's part, and an eviction of the
    /// new source in it unmaps nothing from the window it doesn't know of yet: no slab is freed
    /// while the second stage maps it all the same, as the window's PTEs hold their slabs.
    fn rebinds_race_faults_and_evictions() {
        let part = extent_frame::PART;
        let stage = Arc::new(Recording::default());
        *STAGE.lock().unwrap() = Some(stage.clone());
        let new = |sequence| {
            let extent = ExtentId { cell: 0, sequence };
            Arc::new(CachedExtent::new(ArenaId::DEFAULT, extent, Box::new(Numbered), part))
        };
        let (from, to) = (new(1), new(2));
        let from_source: Arc<dyn Source> = from.clone();
        let to_source: Arc<dyn Source> = to.clone();
        let (mut dax, window) = Dax::new(part, Some(stage.clone())).unwrap();
        dax.map(0, &from_source, 0, part);
        future::block_on(window.fault(0, Access::Read)).unwrap();
        // As `ExtentCache::cache_now` rebinds them: each window the old source knows of.
        let rebinding = from.windows();
        assert_eq!(rebinding.len(), 1);
        let rebind = thread::spawn(move || {
            for window in rebinding {
                window.rebind(&from_source, to_source.clone());
            }
        });
        let faulting = window.clone();
        let fault = thread::spawn(move || {
            future::block_on(faulting.fault(0, Access::Read)).unwrap();
        });
        let evicting = to.clone();
        let evict = thread::spawn(move || evicting.evict());
        rebind.join().unwrap();
        fault.join().unwrap();
        evict.join().unwrap();
        assert_eq!((from.windows_held(), to.windows_held()), (0, 1));
        dax.unmap(0, part);
        to.evict();
        from.evict();
        drop((dax, window));
        STAGE.lock().unwrap().take();
    }

    #[test]
    fn rebinds_race_faults_and_evictions_in_any_order() {
        let _quarantine = checking_quarantine();
        Runner::new(RandomScheduler::new(runs(200)), config())
            .run(rebinds_race_faults_and_evictions);
        Runner::new(PctScheduler::new(3, runs(200)), config())
            .run(rebinds_race_faults_and_evictions);
    }

    /// Board 12315: concurrent `ExtentCache::evict_least_used` racing page-ins, window
    /// map/unmap, and lock-free `used()` touches must never deadlock, never free a slab still
    /// mapped in the second stage, and never lose a resident extent from `EvictionIndex`.
    fn evict_least_used_races_page_ins_maps_and_touches() {
        let part = extent_frame::PART;
        let stage = Arc::new(Recording::default());
        *STAGE.lock().unwrap() = Some(stage.clone());
        let cache = crate::Host::process().cache();
        let extents: Vec<Arc<CachedExtent>> = (0..3u64)
            .map(|seq| {
                let id = ExtentId { cell: 12315, sequence: seq + 1 };
                Arc::new(CachedExtent::new(ArenaId::DEFAULT, id, Box::new(Numbered), 2 * part))
            })
            .collect();
        let (mut dax, window) = Dax::new(6 * part, Some(stage.clone())).unwrap();
        for (i, ext) in extents.iter().enumerate() {
            let source: Arc<dyn Source> = ext.clone();
            dax.map(i as u64 * 2 * part, &source, 0, 2 * part);
        }
        // Fault part 0 of extents 0 and 1 so EvictionIndex is populated before racing.
        future::block_on(window.fault(0, Access::Read)).unwrap();
        future::block_on(window.fault(2 * part, Access::Read)).unwrap();

        let evictor = thread::spawn(move || {
            let cache = crate::Host::process().cache();
            cache.evict_least_used(Some(ArenaId::DEFAULT), |bytes| bytes >= part);
            cache.evict_least_used(None, |bytes| bytes >= part);
        });
        let faulting = window.clone();
        let faulter = thread::spawn(move || {
            // `part` races with `dax.unmap(0, 2 * part)` on `mapper`, so `ENOENT` is valid if
            // unmap wins first; `3 * part` and `4 * part` remain mapped throughout.
            match future::block_on(faulting.fault(part, Access::Read)) {
                Ok(()) | Err(crate::Errno::ENOENT) => {}
                Err(err) => panic!("unexpected fault error at part: {err}"),
            }
            future::block_on(faulting.fault(3 * part, Access::Read)).unwrap();
            future::block_on(faulting.fault(4 * part, Access::Read)).unwrap();
        });
        let touch_exts = extents.clone();
        let toucher = thread::spawn(move || {
            for ext in &touch_exts {
                ext.used();
                thread::yield_now();
            }
        });
        let ext2: Arc<dyn Source> = extents[2].clone();
        let mapper = thread::spawn(move || {
            dax.unmap(0, 2 * part);
            dax.map(4 * part, &ext2, 0, 2 * part);
            dax
        });

        evictor.join().unwrap();
        faulter.join().unwrap();
        toucher.join().unwrap();
        let mut dax = mapper.join().unwrap();

        // Drain everything via `evict_least_used`: no resident part may be lost from EvictionIndex.
        cache.evict_least_used(None, |_| false);
        for (i, ext) in extents.iter().enumerate() {
            assert_eq!(ext.held(), 0, "extent {i} still held pages after full evict_least_used");
        }
        dax.unmap(0, 6 * part);
        drop((dax, window, extents));
        STAGE.lock().unwrap().take();
    }

    #[test]
    fn evict_least_used_races_page_ins_maps_and_touches_in_any_order() {
        let _quarantine = checking_quarantine();
        Runner::new(RandomScheduler::new(runs(100)), config())
            .run(evict_least_used_races_page_ins_maps_and_touches);
        Runner::new(PctScheduler::new(3, runs(100)), config())
            .run(evict_least_used_races_page_ins_maps_and_touches);
    }
}
