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
use extent_device::ExtentId;
use extent_device::NoExtent;
use futures::future::BoxFuture;
use local_cell::shared::SharedLock;
use local_cell::{HostDir, LocalCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

mod contents;
mod holders;
mod index;
mod memory;

pub use contents::*;
pub use holders::*;
use index::*;
pub use memory::*;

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

/// How many parts after those a reader reading on asks for are read ahead of its requests.
pub const PARTS_AHEAD: u64 = 2;

/// How many milliseconds after a governor-driven mapped eviction a page-in of that same part
/// counts as a refault: 30 seconds.
pub const REFAULT_WINDOW_MS: u64 = 30_000;

/// Which cached extents an eviction pass may reclaim.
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
    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.clock_ms.fetch_add(delta_ms, Ordering::Relaxed).saturating_add(delta_ms)
    }

    /// Total governor-evicted part refaults observed within [`REFAULT_WINDOW_MS`] of eviction.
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
        // Reclaim what is free now. No caller needs the reclaimed count.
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
                // Once initialized, keep the first registration.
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
        self.try_cached_holder(
            &ExtentHolder::Local(local.clone()),
            cached_in,
            fetcher.as_ref(),
            extent,
        )
    }

    pub(crate) fn try_cached_holder(
        &self,
        holder: &ExtentHolder,
        cached_in: CachedIn,
        fetcher: Option<&Arc<crate::bucket::HostFetcher>>,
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
        cached.holders.add(holder, fetcher);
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
    pub fn entries(&self) -> Entries {
        let extents = self.extents.with(Mutex::lock);
        let idle = extents.values().filter(|cached| cached.extent.is_trim_idle()).count();
        Entries { pinned: (extents.len() - idle) as u64, idle: idle as u64 }
    }

    /// cladefs: says whether the cap on every arena's memory together is the host's
    /// (`ExtentCache::total_is_the_hosts`).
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

/// The cached `extent` of `arena`, if it is cached.
#[cfg(test)]
pub fn find(arena: ArenaId, extent: ExtentId) -> Option<Arc<CachedExtent>> {
    crate::Host::process().cache().find(arena, extent)
}

/// The extents cached: how many something but the cache holds (`pinned`), as a window's mapping, a
/// read or a page-in does, which it keeps however many it holds, and how many nothing else does
/// (`idle`), which it lets go of past its bound (TASK-104), the extent daemon's gauges
/// (`crate::cladefsd::metrics`, TASK-131.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entries {
    pub pinned: u64,
    pub idle: u64,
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

/// Whether a pager [`CachedExtent::read_part`] fill serves a guest demand request or speculative
/// read-ahead (board 19043).
#[derive(Clone, Copy, PartialEq, Eq)]
enum FillKind {
    /// Guest fault, explicit read, or `warm()`.
    Demand,
    /// Evidence/disk prefetch (`read_ahead`, `read_ahead_budgeted`) or intra-extent read-ahead
    /// (`part != wanted`). A `NoExtent` miss means the initiating cell freed the extent after
    /// prefetch began: log at `debug` and reset the slot to `Absent` so any waiting demand fault
    /// retries cleanly instead of inheriting `ENOENT`.
    Speculative,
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
            spawn_page_in(
                &self.cache,
                self.clone().read_part(part, span, None, false, FillKind::Speculative),
            );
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
                this.read_part(part, span, None, false, FillKind::Speculative).await;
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
            spawn_page_in(
                &self.cache,
                self.clone().read_part(part, span, None, false, FillKind::Demand),
            );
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
                spawn_page_in(
                    &self.cache,
                    self.clone().read_part(part, span, None, false, FillKind::Demand),
                );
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
        kind: FillKind,
    ) {
        // Retry boundedly if a `NoExtent` miss raced with a sibling cell registering as a new
        // holder of this extent (board 19043).
        const MAX_HOLDER_CHANGE_RETRIES: usize = 4;
        let mut retries = 0usize;
        let (read, source, checked_gen) = loop {
            let checked_gen = self.contents.holders_generation();
            let (read, source) = span.around(trace::sourced(self.fill(part, local_only))).await;
            if let Err(ref error) = read
                && error.downcast_ref::<NoExtent>().is_some()
                && self.contents.holders_generation() != checked_gen
                && retries < MAX_HOLDER_CHANGE_RETRIES
            {
                retries += 1;
                continue;
            }
            break (read, source, checked_gen);
        };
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
                    let is_no_extent = error.downcast_ref::<NoExtent>().is_some();
                    let holder_joined =
                        is_no_extent && self.contents.holders_generation() != checked_gen;
                    if is_no_extent && (kind == FillKind::Speculative || holder_joined) {
                        // A speculative read-ahead whose initiating fork freed the extent after
                        // prefetch began, or a fill that raced a sibling holder registering in
                        // `Holders`, must neither spam ERROR alerts nor poison waiting demand
                        // faults with `ENOENT`: reset to `Absent` so any waiter retries cleanly
                        // through its own holder (board 19043).
                        log::debug!(
                            "cladefs: speculative/raced page-in of {:?} at {at:#x} missed: \
                             {errno:?}: {error:#}",
                            self.extent
                        );
                        *slot = PartSlot::Absent;
                    } else {
                        log::error!(
                            "cladefs: reading {:?} at {at:#x}: {errno:?}: {error:#}",
                            self.extent
                        );
                        *slot = PartSlot::Failed(errno);
                    }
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
            // Reclaim what is free now. No caller needs the reclaimed count.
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
                    let kind =
                        if part == wanted { FillKind::Demand } else { FillKind::Speculative };
                    let read = self.clone().read_part(part, span, landed, local_only, kind);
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
    fn each_present(&self, _pages: Range<u64>, _found: &mut dyn FnMut(Present<'_>)) {
        // Zeros is backed by a single physical zero page repeated virtually across an arbitrary
        // window span (up to MAX_WINDOW). Enumerating per-page callbacks here would amplify a
        // single 48-byte MAP of zeros into up to 134M StagedRuns and STAGE_MAPs (board 19254).
        // Zero pages are resolved on demand in `Window::resolve` via `repeated_page()`.
    }

    fn repeated_page(&self) -> Option<PhysLocation> {
        Some(self.0.location())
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
        dax.map(0, &source, 0, 3 * part).unwrap();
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
            dax.map(part, &remapped, part, part).unwrap();
            dax
        });
        for evictor in evictors {
            evictor.join().unwrap();
        }
        fault.join().unwrap();
        let mut dax = map.join().unwrap();
        assert_eq!(cached.windows_held(), 1);
        dax.unmap(0, 3 * part).unwrap();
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
        dax.map(0, &from_source, 0, part).unwrap();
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
        dax.unmap(0, part).unwrap();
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
            dax.map(i as u64 * 2 * part, &source, 0, 2 * part).unwrap();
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
            dax.unmap(0, 2 * part).unwrap();
            dax.map(4 * part, &ext2, 0, 2 * part).unwrap();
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
        dax.unmap(0, 6 * part).unwrap();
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

    /// Mock [`Contents`] for Shuttle: fails with `NoExtent` until a sibling holder registers
    /// (bumping `generation`), then serves `0x33` (board 19043). Uses `std::sync::atomic::AtomicU64`
    /// (matching `Holders`, which is loaded under `std::sync::Mutex`) plus an explicit yield inside
    /// `read()` so Shuttle explores preemptions around the `NoExtent` vs. registration race.
    struct HolderJoinsContents {
        extent: ExtentId,
        generation: Arc<AtomicU64>,
    }

    impl Contents for HolderJoinsContents {
        fn read<'a>(
            &'a self,
            _offset: u64,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
            Box::pin(async move {
                let g = self.generation.load(Ordering::Acquire);
                thread::yield_now();
                if g == 0 {
                    return Err(anyhow::Error::new(NoExtent(self.extent)));
                }
                buf.fill(0x33);
                Ok(())
            })
        }

        fn holders_generation(&self) -> u64 {
            self.generation.load(Ordering::Acquire)
        }
    }

    /// Board 19043: under any interleaving of a speculative `read_ahead` (or demand fill from a
    /// holder that freed the extent) against a sibling holder registering and calling
    /// `bring_in_exact` or `warm`, the sibling must never observe `Errno::ENOENT`.
    fn sibling_holder_never_gets_enoent_from_raced_fill() {
        let part = extent_frame::PART;
        let extent = ExtentId { cell: 19043, sequence: 99 };
        let generation = Arc::new(AtomicU64::new(0));
        let contents = HolderJoinsContents { extent, generation: generation.clone() };
        let cached =
            Arc::new(CachedExtent::new(ArenaId::DEFAULT, extent, Box::new(contents), part));

        let ra_cached = cached.clone();
        let ra = thread::spawn(move || {
            future::block_on(ra_cached.read_ahead(0, part));
        });
        let demand_a_cached = cached.clone();
        let demand_a = thread::spawn(move || {
            // Fork A's demand fault may legitimately see `ENOENT` if it finishes before Fork B
            // registers, or succeed once Fork B registers.
            let res = future::block_on(demand_a_cached.bring_in_exact(0));
            assert!(matches!(res, Ok(_) | Err(Errno::ENOENT)), "unexpected error: {res:?}");
        });
        let sibling_cached = cached.clone();
        let sibling_gen = generation.clone();
        let sibling = thread::spawn(move || {
            // Register sibling holder BEFORE calling `bring_in_exact` / `warm` (matching
            // `ExtentCache::cached` calling `Holders::add` before returning `CachedExtent`).
            sibling_gen.fetch_add(1, Ordering::Release);
            thread::yield_now();
            future::block_on(sibling_cached.clone().bring_in_exact(0))
                .expect("sibling holder must never get ENOENT");
            future::block_on(sibling_cached.warm(0, part))
                .expect("sibling warm must never get ENOENT");
        });

        ra.join().unwrap();
        demand_a.join().unwrap();
        sibling.join().unwrap();
        let mut out = [0u8; 16];
        future::block_on(cached.read(0, &mut out)).unwrap();
        assert_eq!(out, [0x33; 16]);
        cached.evict();
    }

    #[test]
    fn sibling_holder_never_gets_enoent_from_raced_fill_in_any_order() {
        Runner::new(RandomScheduler::new(runs(200)), config())
            .run(sibling_holder_never_gets_enoent_from_raced_fill);
        Runner::new(PctScheduler::new(3, runs(200)), config())
            .run(sibling_holder_never_gets_enoent_from_raced_fill);
    }
}

#[cfg(all(test, not(feature = "shuttle")))]
mod tests {
    use super::*;
    use tokio::sync::Notify;

    /// Mock [`Contents`] whose first read pauses until released and then fails with `NoExtent`,
    /// while subsequent reads succeed with `fill_byte`.
    struct FailFirstNoExtent {
        extent: ExtentId,
        fill_byte: u8,
        calls: AtomicUsize,
        started: Arc<Notify>,
        release: Arc<Notify>,
        generation: Arc<AtomicU64>,
    }

    impl Contents for FailFirstNoExtent {
        fn read<'a>(
            &'a self,
            _offset: u64,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
            Box::pin(async move {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    self.started.notify_one();
                    self.release.notified().await;
                    return Err(anyhow::Error::new(NoExtent(self.extent)));
                }
                buf.fill(self.fill_byte);
                Ok(())
            })
        }

        fn holders_generation(&self) -> u64 {
            self.generation.load(Ordering::Acquire)
        }
    }

    /// Mock [`Contents`] that always returns `NoExtent`.
    struct AlwaysNoExtent(ExtentId);

    impl Contents for AlwaysNoExtent {
        fn read<'a>(
            &'a self,
            _offset: u64,
            _buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
            let extent = self.0;
            Box::pin(async move { Err(anyhow::Error::new(NoExtent(extent))) })
        }
    }

    /// Board 19043: a speculative `read_ahead` whose holder freed the extent (`NoExtent`) leaves
    /// the slot `Absent` (not `PartSlot::Failed(ENOENT)`), while a demand fault with no holder
    /// still returns `ENOENT`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_ahead_no_extent_leaves_slot_absent_while_demand_returns_enoent() {
        let part = extent_frame::PART;
        let extent = ExtentId { cell: 19043, sequence: 0 };
        let cached = Arc::new(CachedExtent::new(
            ArenaId::DEFAULT,
            extent,
            Box::new(AlwaysNoExtent(extent)),
            part,
        ));
        assert_eq!(cached.read_ahead(0, part).await, 0);
        {
            let table = cached.parts.with(Mutex::lock);
            assert!(
                matches!(table.slots[0], PartSlot::Absent),
                "speculative read_ahead NoExtent must reset slot to Absent"
            );
        }
        assert_eq!(
            cached.clone().bring_in_exact(0).await,
            Err(Errno::ENOENT),
            "demand fault with no valid holder must still return ENOENT"
        );
        cached.evict();
    }

    /// Board 19043: a speculative `read_ahead` whose holder freed the extent (`NoExtent`) must
    /// reset the slot to `Absent` rather than poisoning it with `PartSlot::Failed(ENOENT)`, so a
    /// sibling demand fault waiting on the same `Filling` slot retries and reads the extent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_ahead_no_extent_resets_slot_and_demand_waiter_retries() {
        let part = extent_frame::PART;
        let extent = ExtentId { cell: 19043, sequence: 1 };
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let contents = FailFirstNoExtent {
            extent,
            fill_byte: 0x42,
            calls: AtomicUsize::new(0),
            started: started.clone(),
            release: release.clone(),
            generation: Arc::new(AtomicU64::new(0)),
        };
        let cached =
            Arc::new(CachedExtent::new(ArenaId::DEFAULT, extent, Box::new(contents), part));

        let ra = tokio::spawn({
            let cached = cached.clone();
            async move { cached.read_ahead(0, part).await }
        });
        started.notified().await;

        // A sibling demand fault arrives while `read_ahead`'s fill is in flight (`PartSlot::Filling`)
        // and deterministically registers its listener before `release`.
        let mut waiter = Box::pin(cached.clone().bring_in_exact(0));
        assert!(
            futures::poll!(waiter.as_mut()).is_pending(),
            "demand waiter must register on Filling slot before release"
        );
        release.notify_one();

        assert!(ra.await.unwrap() <= 1);
        assert_eq!(
            waiter.await,
            Ok(true),
            "demand waiter must retry and succeed instead of inheriting ENOENT from read_ahead"
        );
        let mut out = [0u8; 16];
        cached.read(0, &mut out).await.unwrap();
        assert_eq!(out, [0x42; 16]);
        cached.evict();
    }

    /// Board 19043: `warm()` waiting on a speculative `read_ahead` that hits `NoExtent` must
    /// also retry instead of returning `ENOENT`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warm_waiting_on_read_ahead_no_extent_retries() {
        let part = extent_frame::PART;
        let extent = ExtentId { cell: 19043, sequence: 2 };
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let contents = FailFirstNoExtent {
            extent,
            fill_byte: 0x55,
            calls: AtomicUsize::new(0),
            started: started.clone(),
            release: release.clone(),
            generation: Arc::new(AtomicU64::new(0)),
        };
        let cached =
            Arc::new(CachedExtent::new(ArenaId::DEFAULT, extent, Box::new(contents), part));

        let ra = tokio::spawn({
            let cached = cached.clone();
            async move { cached.read_ahead(0, part).await }
        });
        started.notified().await;

        let mut warmer = Box::pin(cached.warm(0, part));
        assert!(
            futures::poll!(warmer.as_mut()).is_pending(),
            "warm() must register on Filling slot before release"
        );
        release.notify_one();

        assert!(ra.await.unwrap() <= 1);
        assert_eq!(
            warmer.await,
            Ok(()),
            "warm() must retry and succeed instead of inheriting ENOENT from read_ahead"
        );
        cached.evict();
    }

    /// Board 19043: even for a non-speculative demand fill, if a sibling holder registers in
    /// `Holders` (advancing `holders_generation`) while the first fill misses with `NoExtent`,
    /// the fill retries and a waiting sibling demand fault succeeds instead of getting `ENOENT`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn demand_waiter_retries_when_sibling_holder_joins_during_no_extent_fill() {
        let part = extent_frame::PART;
        let extent = ExtentId { cell: 19043, sequence: 3 };
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let generation = Arc::new(AtomicU64::new(0));
        let contents = FailFirstNoExtent {
            extent,
            fill_byte: 0x77,
            calls: AtomicUsize::new(0),
            started: started.clone(),
            release: release.clone(),
            generation: generation.clone(),
        };
        let cached =
            Arc::new(CachedExtent::new(ArenaId::DEFAULT, extent, Box::new(contents), part));

        let first = tokio::spawn({
            let cached = cached.clone();
            async move { cached.bring_in_exact(0).await }
        });
        started.notified().await;

        // Sibling registers as a holder (bumping `generation`) and faults on the same part.
        generation.fetch_add(1, Ordering::Release);
        let mut sibling = Box::pin(cached.clone().bring_in_exact(0));
        assert!(
            futures::poll!(sibling.as_mut()).is_pending(),
            "sibling waiter must register on Filling slot before release"
        );
        release.notify_one();

        assert_eq!(first.await.unwrap(), Ok(true));
        assert_eq!(
            sibling.await,
            Ok(true),
            "sibling demand waiter must succeed after registering as a new holder"
        );
        let mut out = [0u8; 16];
        cached.read(0, &mut out).await.unwrap();
        assert_eq!(out, [0x77; 16]);
        cached.evict();
    }
}
