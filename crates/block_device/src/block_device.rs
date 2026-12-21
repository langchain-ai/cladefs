// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A block device on an extent device: one array of bytes, read and written at offsets, its
//! blocks discarded, resized, and flushed, each flush one commit of the extent device. What a
//! SQLite cell holds (its database, sqlite_cladefs) and a memory cell (a VM's memory, TASK-456).
//!
//! **Flushes.** A flush ([`BlockDevice::flush`]) writes the plan's extents, then the root, naming
//! the tree as the flush leaves it, committed with the extent device's `commit_root`, a durable
//! barrier. So a crash leaves the contents as of a flush. A flush that fails before its root
//! leaves the contents as they were, the extents it wrote freed; one that fails committing the
//! root fails the block device, which may or may not hold it, until it is opened again.
//!
//! **Freeing.** What a flush leaves unreferenced is freed once a root naming it as dying is
//! durable, so that the next opening frees it if a crash came between: [`DYING_KEPT`] of them at a
//! time, a request for many rather than one a flush, the roots naming them meanwhile. A root holds
//! few (the extent daemon's is 4 KiB at most): more, as a flush that compacts, shrinks or discards
//! much leaves, are listed in an extent of their own, written with the flush, which the root
//! names, and which is freed a flush later. The root also says where minting goes on: the extents
//! past it a crash left, written for a flush whose root it lost, are freed by the next opening, as
//! Fxfs's allocator frees its orphans.
//!
//! **The window.** A block device opened with a window ([`BlockDevice::open_mapped`]) maps its
//! contents into it from offset 0, as far as the window goes: what reads and fetches reach, as
//! the last flush has it (`window`), as they first reach it (TASK-440); and maps again what
//! flushes changed, a batch at a time ([`REMAP_BATCH`]), or as pages are fetched: reads of what
//! they changed go to the extent device meanwhile. Reads of the rest copy from the window, and
//! fetches ([`BlockDevice::fetch`]) read it in place, as SQLite's memory-mapped reads do. While
//! pages fetched are held, nothing is mapped again, as SQLite's own unix VFS remaps nothing while
//! pages are out. A map that fails leaves what it was for unmapped, read from the extent device
//! until the next read or fetch reaching it maps it again. The window is never
//! given up on for good (board 8549).
//!
//! **Opening** reads the root alone: the tree is read as it is used (`pages`, TASK-440).
//!
//! I/O to the extent device blocks the calling thread ([`futures::executor::block_on`]), as
//! SQLite's calls do: a block device is not to be called from a thread whose executor the extent
//! device needs.

use crate::format::{self, DYING_KEPT, JournalEntry, MAX_LISTED, MAX_ROOT_BYTES, Root, TreeRoot};
use crate::pages::{Failure, MAX_CACHED_NODES, Pages, Plan, REMAP_BATCH};
use crate::window::{Extents, Run, Window};
use anyhow::{Context as _, Error, bail, ensure};
use extent_device::{Device, DeviceHolder, ExtentId, MAX_ROOT};
use futures::executor::block_on;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::ops::{Deref, DerefMut, Range};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};

/// The most sequence numbers an opening frees from either end of what a crash may have left
/// (Fxfs's `MAX_ORPHANS_SOUGHT`).
const MAX_ORPHANS_SOUGHT: u64 = 1 << 16;

/// Maximum sequence-number span a single uncommitted staged batch may advance past the durable
/// root's `minted` watermark so every staged extent remains within [`orphans`]'s recovery scan
/// (review 265 finding 1460).
const MAX_STAGED_SPAN: u64 = MAX_ORPHANS_SOUGHT * 2;

/// The most extents freed in one request.
const FREES_AT_ONCE: usize = 4096;

// Every root a flush writes fits an extent device's.
const _: () = assert!(MAX_ROOT_BYTES <= MAX_ROOT);

/// The error of using a block device whose flush failed as it committed its root: whether the
/// extent device holds that flush, its next opening finds.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the block device failed: {0}")]
pub struct Failed(pub String);

/// Cooperative cancellation of an uncommitted [`BlockDevice::discard_cancellable`] or
/// [`BlockDevice::flush_cancellable`] before any root commit was written (board 18707).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("block device operation cancelled")]
pub struct Cancelled;

/// How a block device lays out what it writes.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// The most blocks an extent holds: a flush writing more writes several.
    pub max_extent_blocks: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self { max_extent_blocks: 1024 }
    }
}

/// Changes written to extents on the extent device without committing a new root yet
/// ([`BlockDevice::stage`]), published together by the next [`BlockDevice::flush`] or rolled back
/// by [`BlockDevice::abort_staged`] (board 15220).
struct Staged {
    /// The last committed, sealed tree + delta journal before the first `stage()` in this batch:
    /// served to `runs*` / `warm_tree*` / `resolve_extents_async` so concurrent DAX mappers never
    /// observe uncommitted open staged extents (board 16700), and restored directly on
    /// `abort_staged()`.
    committed: Pages,
    /// The `mint` watermark of the durable root before the first `stage()` in this batch, used to
    /// cap staged sequence advancement within `MAX_STAGED_SPAN` so crash recovery never skips
    /// staged orphans (review 265 finding 1460).
    base_minted: u64,
    /// Extents minted and written during this staged batch (never referenced by `committed`).
    extents: BTreeSet<ExtentId>,
    /// Extents from `committed` (or staged extents whose immediate free failed) left unreferenced
    /// by staged writes, freed only after the final root commit.
    dead: Vec<ExtentId>,
}

/// Cumulative phase timings of [`BlockDevice::flush`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushStats {
    pub flushes: u64,
    pub journal_flushes: u64,
    pub sparse_chunks: u64,
    pub plan_sparse_ns: u64,
    pub plan_rest_ns: u64,
    pub write_commit_ns: u64,
    pub free_ns: u64,
    pub apply_ns: u64,
}

impl FlushStats {
    /// Returns the non-negative delta from `earlier` to `self`.
    pub fn saturating_sub(self, earlier: Self) -> Self {
        Self {
            flushes: self.flushes.saturating_sub(earlier.flushes),
            journal_flushes: self.journal_flushes.saturating_sub(earlier.journal_flushes),
            sparse_chunks: self.sparse_chunks.saturating_sub(earlier.sparse_chunks),
            plan_sparse_ns: self.plan_sparse_ns.saturating_sub(earlier.plan_sparse_ns),
            plan_rest_ns: self.plan_rest_ns.saturating_sub(earlier.plan_rest_ns),
            write_commit_ns: self.write_commit_ns.saturating_sub(earlier.write_commit_ns),
            free_ns: self.free_ns.saturating_sub(earlier.free_ns),
            apply_ns: self.apply_ns.saturating_sub(earlier.apply_ns),
        }
    }
}

/// What a block device holds, under its async mutex.
struct Inner {
    pages: Pages,
    /// The sequence number the next extent minted gets.
    mint: u64,
    /// Superseded dying-list metadata extents whose immediate free failed on a mapped device,
    /// kept separate from `dying` so subsequent commits retry freeing them independently of
    /// outstanding `fetch()` pointers (review 308 finding 1803).
    dying_lists: Vec<ExtentId>,
    /// The extent listing the dying extents the last root holds too many of to name itself, which
    /// the next opening reads: dying once a root that names it not is durable, as the next
    /// flush's (TASK-540).
    list: Option<ExtentId>,
    /// Multi-chunk changes written to extents ahead of a single atomic root commit.
    staged: Option<Staged>,
    failed: Option<String>,
    /// How many pages are held, fetched ([`BlockDevice::fetch`]).
    fetches: u32,
    /// Coalesced sorted non-overlapping chunk ranges whose logical `mapped` bits were cleared
    /// after a failed `remap()` AND whose fallback `window.unmap()` also failed, so old extents
    /// may still be physically mapped in the window and must not be freed until either a
    /// subsequent remap or unmap succeeds (review 306 finding 1786, review 308 #1801, #1802).
    stale_phys: Vec<Range<u64>>,
    flush_stats: FlushStats,
    /// Configured sparse-extent compaction denominator, restored across `abort_staged` rollbacks
    /// (review 299).
    sparse_denom: u64,
    /// Maximum cached radix-tree nodes retained in `pages`, restored across `abort_staged`.
    max_cached_nodes: usize,
    /// Optional daemon-scoped memory tracker attached to `pages` and preserved across
    /// `stage`/`abort_staged`.
    memory: Option<Arc<crate::MemoryTracker>>,
}

impl Inner {
    /// The last committed, sealed view of the tree and delta journal: `staged.committed` while a
    /// multi-chunk `stage()` batch is open, otherwise `self.pages`.
    fn committed_pages(&self) -> &Pages {
        self.staged.as_ref().map_or(&self.pages, |staged| &staged.committed)
    }

    /// Mutable counterpart to [`Self::committed_pages`].
    fn committed_pages_mut(&mut self) -> &mut Pages {
        self.staged.as_mut().map_or(&mut self.pages, |staged| &mut staged.committed)
    }
}

/// Fast-only bookkeeping for unlocked `runs_async*` snapshots and deferred dying-extent reclamation
/// (never held across any I/O; lock ordering is always `inner` before `reclaim`, never reverse;
/// review 389 findings 2352, 2353, 2366).
#[derive(Default)]
struct ReclaimState {
    /// Number of active unlocked `runs_async*` snapshots / [`PinnedRuns`] leases currently
    /// reading committed tree nodes or extents without holding `self.inner`: defers freeing
    /// `dying`/staged extents until zero.
    active_runs: u32,
    /// Extents left unreferenced whose frees failed, or have not been made yet.
    dying: Vec<ExtentId>,
    /// Monotonic batch ID for in-flight async frees so completion and cancellation remove a batch
    /// in O(log B) instead of scanning element-by-element (review 389 finding 2366).
    next_free_batch: u64,
    /// Dying-extent batches currently being freed asynchronously by an exiting final snapshot:
    /// kept visible to `commit_root` so a concurrent `flush()` never omits them from a durable
    /// root before their free completes (review 387 finding 2328).
    freeing_batches: BTreeMap<u64, Vec<ExtentId>>,
    /// Mirrors `inner.list.is_some()` for lock-free threshold checks on snapshot exit.
    list_present: bool,
    /// Mirrors `inner.failed.is_some()` so snapshot exit never frees after an uncertain root commit.
    failed: bool,
    /// Cumulative nanoseconds spent in async dying-extent reclamation.
    async_free_ns: u64,
}

/// Inserts `range` into a sorted, non-overlapping coalesced range list (review 308 finding 1802).
fn insert_coalesced(ranges: &mut Vec<Range<u64>>, mut range: Range<u64>) {
    if range.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(ranges.len() + 1);
    let mut inserted = false;
    for existing in ranges.drain(..) {
        if existing.end < range.start {
            out.push(existing);
        } else if range.end < existing.start {
            if !inserted {
                out.push(range.clone());
                inserted = true;
            }
            out.push(existing);
        } else {
            range.start = range.start.min(existing.start);
            range.end = range.end.max(existing.end);
        }
    }
    if !inserted {
        out.push(range);
    }
    *ranges = out;
}

/// Removes `cut` from a sorted, non-overlapping coalesced range list (review 308 finding 1801).
fn remove_coalesced(ranges: &mut Vec<Range<u64>>, cut: Range<u64>) {
    if cut.is_empty() || ranges.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(ranges.len());
    for existing in ranges.drain(..) {
        if existing.end <= cut.start || existing.start >= cut.end {
            out.push(existing);
        } else {
            if existing.start < cut.start {
                out.push(existing.start..cut.start);
            }
            if existing.end > cut.end {
                out.push(cut.end..existing.end);
            }
        }
    }
    *ranges = out;
}

/// Safe hybrid sync/async mutex (zero `unsafe`, zero `futures::executor::block_on` re-entry):
/// synchronous callers (`size`, `check`, `flush`, `read`, `write`) wait via `std::sync::Condvar`
/// so they never panic inside a running `futures::executor::block_on` or `LocalPool`, while async
/// callers (`runs_async*`) register a `Waker` and yield cleanly without blocking runtime worker
/// threads and remain 100% cancel-safe on `Drop` (review 389 #2352, review 393 #2378).
struct HybridState<T> {
    value: Option<T>,
    next_waiter: u64,
    waiters: Vec<(u64, Waker)>,
}

struct HybridMutex<T> {
    state: Mutex<HybridState<T>>,
    cv: Condvar,
}

impl<T> HybridMutex<T> {
    fn new(value: T) -> Self {
        Self {
            state: Mutex::new(HybridState {
                value: Some(value),
                next_waiter: 1,
                waiters: Vec::new(),
            }),
            cv: Condvar::new(),
        }
    }

    fn try_lock(&self) -> Option<HybridGuard<'_, T>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.value.take().map(|value| HybridGuard { mutex: self, value: Some(value) })
    }

    fn lock_sync(&self) -> HybridGuard<'_, T> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(value) = state.value.take() {
                return HybridGuard { mutex: self, value: Some(value) };
            }
            state = self.cv.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn lock_async(&self) -> HybridLockFuture<'_, T> {
        HybridLockFuture { mutex: self, waiter_id: None }
    }
}

struct HybridGuard<'a, T> {
    mutex: &'a HybridMutex<T>,
    value: Option<T>,
}

impl<T> Deref for HybridGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.value.as_ref().expect("HybridGuard holds value until Drop")
    }
}

impl<T> DerefMut for HybridGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value.as_mut().expect("HybridGuard holds value until Drop")
    }
}

impl<T> Drop for HybridGuard<'_, T> {
    fn drop(&mut self) {
        let wakers = {
            let mut state = self.mutex.state.lock().unwrap_or_else(|e| e.into_inner());
            state.value = self.value.take();
            std::mem::take(&mut state.waiters)
        };
        for (_, waker) in wakers {
            waker.wake();
        }
        self.mutex.cv.notify_all();
    }
}

struct HybridLockFuture<'a, T> {
    mutex: &'a HybridMutex<T>,
    waiter_id: Option<u64>,
}

impl<'a, T> Future for HybridLockFuture<'a, T> {
    type Output = HybridGuard<'a, T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let mut state = self.mutex.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(value) = state.value.take() {
            if let Some(id) = self.waiter_id.take() {
                state.waiters.retain(|(wid, _)| *wid != id);
            }
            return Poll::Ready(HybridGuard { mutex: self.mutex, value: Some(value) });
        }
        match self.waiter_id {
            Some(id) => {
                if let Some((_, waker)) = state.waiters.iter_mut().find(|(wid, _)| *wid == id) {
                    waker.clone_from(cx.waker());
                } else {
                    state.waiters.push((id, cx.waker().clone()));
                }
            }
            None => {
                let id = state.next_waiter;
                state.next_waiter = state.next_waiter.wrapping_add(1).max(1);
                state.waiters.push((id, cx.waker().clone()));
                self.waiter_id = Some(id);
            }
        }
        Poll::Pending
    }
}

impl<T> Drop for HybridLockFuture<'_, T> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let mut state = self.mutex.state.lock().unwrap_or_else(|e| e.into_inner());
            state.waiters.retain(|(wid, _)| *wid != id);
        }
    }
}

/// A block device on an extent device. See the module docs.
pub struct BlockDevice {
    /// Dropped before the window, as [`Window`] promises its windows.
    device: DeviceHolder,
    options: Options,
    /// When `true`, opened over the committed root only without running orphan recovery or
    /// permitting mutations (review 300 finding 1752).
    read_only: bool,
    /// Hybrid sync/async mutex so `runs_async*` callers yield without blocking runtime threads
    /// while sync callers (`size`, `check`, `flush`, `read`) never re-enter `block_on`
    /// (review 389 #2352, review 393 #2378).
    inner: HybridMutex<Inner>,
    /// Never-held-across-I/O lock guarding `active_runs`, `dying`, and `freeing_batches`.
    reclaim: Mutex<ReclaimState>,
    /// Never-reused monotonic epoch incremented on every tree apply, stage, rollback, or terminal
    /// root-commit failure, readable lock-free so callers can validate snapshot freshness
    /// (review 387 #2327, review 389 #2355, review 393 #2382).
    tree_epoch: AtomicU64,
    /// Mirrors `inner.failed.is_some()` lock-free so async completions observe uncertain root
    /// commit failures before publishing prepared results (review 393 finding 2382).
    failed: AtomicBool,
    /// The window, if any, and the bytes of it the contents are mapped into: whole blocks.
    window: Option<(Box<dyn Window>, u64)>,
    /// How many times pages were fetched to read in place.
    fetched: AtomicU64,
}

/// Lease keeping `ReclaimState::active_runs > 0` while a caller opens, maps, or reads extents
/// returned by [`BlockDevice::runs_async_pinned`] or [`BlockDevice::try_runs_cached_pinned`],
/// preventing concurrent flushes from freeing those extents mid-read (review 389 #2353, review 393
/// #2373, #2377, #2381). Dropping releases the lease in O(1) without blocking demand workers on
/// reclamation; callers trigger [`BlockDevice::reclaim_deferred_dying`] off the critical path when
/// [`BlockDevice::has_deferred_dying`] is `true`.
pub struct PinnedRuns {
    _pin: ActiveRunsGuard<Arc<BlockDevice>>,
}

struct ActiveRunsGuard<T: Deref<Target = BlockDevice>>(T);

impl<T: Deref<Target = BlockDevice>> Drop for ActiveRunsGuard<T> {
    fn drop(&mut self) {
        let mut reclaim = self.0.reclaim();
        reclaim.active_runs = reclaim.active_runs.saturating_sub(1);
    }
}

#[derive(Default)]
struct Carried {
    dying: Vec<ExtentId>,
    lists: Vec<ExtentId>,
    named: Option<ExtentId>,
}

impl Carried {
    fn restore(self, device: &BlockDevice, inner: &mut Inner, failed: Vec<ExtentId>) {
        {
            let mut reclaim = device.reclaim();
            reclaim.dying.extend(self.dying);
            reclaim.dying.extend(failed);
        }
        (inner.dying_lists, inner.list) = (self.lists, self.named);
    }
}

fn mint_extent(cell: u64, next: &mut u64) -> Result<ExtentId, Error> {
    let seq = *next;
    *next =
        seq.checked_add(1).filter(|&n| n < u64::MAX).context("extent sequence space exhausted")?;
    Ok(ExtentId::new(cell, seq))
}

fn whole_blocks(offset: u64, len: u64, block_size: u64, action: &str) -> Result<(), Error> {
    if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
        bail!("{action} {len} bytes at {offset}, not whole blocks of {block_size}");
    }
    Ok(())
}

fn run_chunks(offset: u64, len: u64, block_size: u64, action: &str) -> Result<Range<u64>, Error> {
    whole_blocks(offset, len, block_size, action)?;
    let Some(end) = offset.checked_add(len) else {
        bail!("{action} {len} bytes at {offset}, past u64::MAX");
    };
    Ok(offset / block_size..end / block_size)
}

fn byte_runs<T>(runs: Vec<(Range<u64>, T)>, block_size: u64) -> Vec<(Range<u64>, T)> {
    runs.into_iter()
        .map(|(chunks, contents)| (chunks.start * block_size..chunks.end * block_size, contents))
        .collect()
}

/// Frees `extents` on `device`, a request at most per [`FREES_AT_ONCE`]: those it failed to free.
async fn free(device: &dyn Device, extents: &[ExtentId]) -> Vec<ExtentId> {
    let mut failed = Vec::new();
    for batch in extents.chunks(FREES_AT_ONCE) {
        for (extent, result) in batch.iter().zip(device.free_extents(batch).await) {
            if let Err(error) = result {
                log::warn!("block_device: freeing {extent:?}: {error:#}");
                failed.push(*extent);
            }
        }
    }
    failed
}

/// Payload written alongside a `Root` commit in [`BlockDevice::commit_root_inner`].
enum CommitPayload<'a> {
    Tree { plan: &'a Plan, capacity: Option<u64>, preserve_journal: bool },
    Journal { plan: &'a crate::pages::JournalPlan },
}

/// The sequence numbers between `minted` and `next` a crash may have left extents at: all of them,
/// or the first and last [`MAX_ORPHANS_SOUGHT`], as minting starts past a floor that may be far
/// past `minted`.
fn orphans(minted: u64, next: u64) -> impl Iterator<Item = u64> {
    let first = minted..minted.saturating_add(MAX_ORPHANS_SOUGHT).min(next.max(minted));
    let last = next.saturating_sub(MAX_ORPHANS_SOUGHT).max(first.end)..next;
    first.chain(last)
}

impl BlockDevice {
    /// The block device on `device`, made, of no bytes, if the device's root is empty.
    pub fn open(device: DeviceHolder, options: Options) -> Result<Arc<Self>, Error> {
        assert!(options.max_extent_blocks > 0, "extents of no blocks");
        let (inner, reclaim) = block_on(Self::recover(&**device))?;
        Ok(Self::made(device, options, false, inner, reclaim, None))
    }

    /// Async variant of [`BlockDevice::open`] that never blocks the calling thread (required for
    /// single-threaded `wasm32` / JS Promise executors; board 15939).
    pub async fn open_async(device: DeviceHolder, options: Options) -> Result<Arc<Self>, Error> {
        assert!(options.max_extent_blocks > 0, "extents of no blocks");
        let (inner, reclaim) = Self::recover(&**device).await?;
        Ok(Self::made(device, options, false, inner, reclaim, None))
    }

    /// Opens a read-only view of the last committed root on `device` without creating a root,
    /// running orphan/dying extent recovery, or flushing the underlying device. Safe to open
    /// concurrently with an active writer that has staged uncommitted extents via
    /// [`BlockDevice::stage`] (review 300 finding 1752).
    pub fn open_read_only(device: DeviceHolder, options: Options) -> Result<Arc<Self>, Error> {
        assert!(options.max_extent_blocks > 0, "extents of no blocks");
        let inner = block_on(Self::open_committed(&**device))?;
        Ok(Self::made(device, options, true, inner, ReclaimState::default(), None))
    }

    /// Async variant of [`BlockDevice::open_read_only`] (board 15939).
    pub async fn open_read_only_async(
        device: DeviceHolder,
        options: Options,
    ) -> Result<Arc<Self>, Error> {
        assert!(options.max_extent_blocks > 0, "extents of no blocks");
        let inner = Self::open_committed(&**device).await?;
        Ok(Self::made(device, options, true, inner, ReclaimState::default(), None))
    }

    fn made(
        device: DeviceHolder,
        options: Options,
        read_only: bool,
        inner: Inner,
        reclaim: ReclaimState,
        window: Option<(Box<dyn Window>, u64)>,
    ) -> Arc<Self> {
        let fetched = AtomicU64::new(0);
        let inner = HybridMutex::new(inner);
        let reclaim = Mutex::new(reclaim);
        let tree_epoch = AtomicU64::new(1);
        let failed = AtomicBool::new(false);
        Arc::new(Self {
            device,
            options,
            read_only,
            inner,
            reclaim,
            tree_epoch,
            failed,
            window,
            fetched,
        })
    }

    /// The block device on `device`, as [`BlockDevice::open`] opens it, its contents mapped into
    /// `window` from offset 0, as far as the window's whole blocks go. Failing, it drops `device`
    /// before `window`, as [`Window`] promises.
    pub fn open_mapped(
        device: DeviceHolder,
        window: Box<dyn Window>,
        options: Options,
    ) -> Result<Arc<Self>, Error> {
        assert!(options.max_extent_blocks > 0, "extents of no blocks");
        let block_size = device.block_size() as u64;
        let (base, size) = window.memory();
        let bytes = size / block_size * block_size;
        let recovered = match (base.as_ptr() as u64).is_multiple_of(block_size) && bytes > 0 {
            true => block_on(Self::recover(&**device)),
            false => {
                Err(anyhow::anyhow!("a window of {size} bytes at {base:?} holds no aligned block"))
            }
        };
        let (mut inner, reclaim) = match recovered {
            Ok(pair) => pair,
            Err(error) => {
                drop(device);
                drop(window);
                return Err(error);
            }
        };
        inner.pages.set_region(Some((base, bytes)));
        Ok(Self::made(device, options, false, inner, reclaim, Some((window, bytes))))
    }

    /// Opens a read-only view of the last committed root on `device` mapped into `window` from
    /// offset 0, without creating a root, running orphan/dying extent recovery, or flushing the
    /// underlying device (board 16957). Failing, it drops `device` before `window`, as [`Window`]
    /// promises.
    pub fn open_mapped_read_only(
        device: DeviceHolder,
        window: Box<dyn Window>,
        options: Options,
    ) -> Result<Arc<Self>, Error> {
        assert!(options.max_extent_blocks > 0, "extents of no blocks");
        let block_size = device.block_size() as u64;
        let (base, size) = window.memory();
        let bytes = size / block_size * block_size;
        let opened = match (base.as_ptr() as u64).is_multiple_of(block_size) && bytes > 0 {
            true => block_on(Self::open_committed(&**device)),
            false => {
                Err(anyhow::anyhow!("a window of {size} bytes at {base:?} holds no aligned block"))
            }
        };
        let mut inner = match opened {
            Ok(inner) => inner,
            Err(error) => {
                drop(device);
                drop(window);
                return Err(error);
            }
        };
        inner.pages.set_region(Some((base, bytes)));
        Ok(Self::made(device, options, true, inner, ReclaimState::default(), Some((window, bytes))))
    }

    /// Opens the last committed root on `device` for reading without mutating `device` or freeing
    /// any dying/orphan extents.
    async fn open_committed(device: &dyn Device) -> Result<Inner, Error> {
        let block_size = device.block_size() as usize;
        format::check_block_size(block_size)?;
        let root = Root::decode(&device.root().await.context("reading the root")?)?;
        let pages = match root {
            Some(root) => {
                Pages::open(block_size, &root.tree, &root.journal).context("opening the tree")?
            }
            None => Pages::new(block_size),
        };
        Ok(Inner {
            pages,
            mint: 0,
            dying_lists: Vec::new(),
            list: None,
            staged: None,
            failed: None,
            fetches: 0,
            stale_phys: Vec::new(),
            flush_stats: FlushStats::default(),
            sparse_denom: 2,
            max_cached_nodes: MAX_CACHED_NODES,
            memory: None,
        })
    }

    /// What `device` holds, its root's dying extents and what a crash left freed, and the root
    /// made if it was empty.
    async fn recover(device: &dyn Device) -> Result<(Inner, ReclaimState), Error> {
        if let Some(storage) = device.storage_version() {
            formats::gates::check_writable_storage(storage)?;
        }
        let block_size = device.block_size() as usize;
        format::check_block_size(block_size)?;
        let decoded = Root::decode(&device.root().await.context("reading the root")?)?;
        let next = device.next_sequence().await?;
        let floor = device.sequence_floor().await?;
        let mut inner = Inner {
            pages: Pages::new(block_size),
            mint: next.max(floor),
            dying_lists: Vec::new(),
            list: None,
            staged: None,
            failed: None,
            fetches: 0,
            stale_phys: Vec::new(),
            flush_stats: FlushStats::default(),
            sparse_denom: 2,
            max_cached_nodes: MAX_CACHED_NODES,
            memory: None,
        };
        let mut reclaim = ReclaimState::default();
        let Some(root) = decoded else {
            let made = Root { minted: inner.mint, ..Root::default() };
            let encoded = made.encode_checked()?;
            device.commit_root(&encoded).await.context("making the block device")?;
            return Ok((inner, reclaim));
        };
        inner.mint = inner.mint.max(root.minted);
        ensure!(inner.mint < u64::MAX, "extent sequence space exhausted");
        let cell = device.cell();
        for entry in &root.journal {
            if entry.extent.cell == cell {
                ensure!(
                    entry.extent.sequence < root.minted,
                    "corrupt root: delta-journal extent {:?} is at or past minted {}",
                    entry.extent,
                    root.minted
                );
            }
        }
        inner.pages =
            Pages::open(block_size, &root.tree, &root.journal).context("opening the tree")?;
        let orphan_extents: Vec<ExtentId> = match device.live_extents_since(root.minted).await? {
            Some(live) => {
                ensure!(
                    live.iter().all(|e| e.cell == cell && e.sequence >= root.minted),
                    "live_extents_since returned an extent outside cell {cell} or below minted {}",
                    root.minted
                );
                live
            }
            None => {
                orphans(root.minted, next).map(|sequence| ExtentId::new(cell, sequence)).collect()
            }
        };
        let mut freeing: Vec<_> = root.dying.iter().copied().chain(orphan_extents).collect();
        if let Some((list, count)) = root.dying_list {
            let len = format::list_len(count, block_size).context("the dying extents' list")?;
            let mut buffer = device.allocate_buffer(len).await;
            device
                .read(list, 0, buffer.as_mut())
                .await
                .context("reading the dying extents' list")?;
            freeing.extend(format::decode_list(buffer.as_slice(), count)?);
        }
        for entry in &root.journal {
            ensure!(
                !freeing.contains(&entry.extent),
                "corrupt root: delta-journal extent {:?} appears in dying/orphan set",
                entry.extent
            );
        }
        if !freeing.is_empty() {
            reclaim.dying = free(device, &freeing).await;
            // Sealed before anything is written past them.
            device.flush().await.context("sealing the frees of what a crash left")?;
        }
        inner.list = root.dying_list.map(|(list, _)| list);
        reclaim.list_present = inner.list.is_some();
        Ok((inner, reclaim))
    }

    /// Closes the extent device: every flush is durable already, and the extent device may keep
    /// them elsewhere too, as an image uploads them to its bucket, which closing it waits for.
    /// What was written since the last flush is lost.
    pub fn close(&self) -> Result<(), Error> {
        if self.read_only {
            return Ok(());
        }
        let mut inner = self.lock()?;
        self.close_preflight(&inner)?;
        block_on(self.close_free_staged_async(&mut inner))?;
        if self.window.is_some() {
            self.refresh(&mut inner);
        }
        block_on(self.close_finish_async(&mut inner))
    }

    /// Async variant of [`BlockDevice::close`]. Refuses mapped devices because
    /// synchronous [`Window::map`] callbacks cannot run inside an async executor (review 514 #3282).
    #[cfg(madsim)]
    pub async fn close_async(&self) -> Result<(), Error> {
        ensure!(
            self.window.is_none(),
            "async block_device operations do not support synchronous mapped windows"
        );
        if self.read_only {
            return Ok(());
        }
        let mut inner = self.lock_async().await?;
        self.close_preflight(&inner)?;
        self.close_free_staged_async(&mut inner).await?;
        self.close_finish_async(&mut inner).await
    }

    fn close_preflight(&self, inner: &Inner) -> Result<(), Error> {
        // Refuse closing while fetched pointers or unlocked `runs_async` snapshots remain live so
        // we never free extents or close the device behind active readers (review 306 finding 1785,
        // review 387 finding 2326).
        ensure!(
            inner.fetches == 0,
            "closing block device while {} fetched page(s) remain held",
            inner.fetches
        );
        {
            let reclaim = self.reclaim();
            ensure!(
                reclaim.active_runs == 0 && reclaim.freeing_batches.is_empty(),
                "closing block device while {} active runs snapshot(s) remain held",
                reclaim.active_runs
            );
        }
        if inner.pages.changed() || inner.staged.is_some() {
            log::warn!("block_device: closed with changes not flushed, which are lost");
        }
        Ok(())
    }

    async fn close_free_staged_async(&self, inner: &mut Inner) -> Result<(), Error> {
        if let Some(mut staged) = inner.staged.take() {
            let extents: Vec<_> = staged.extents.iter().copied().collect();
            if !extents.is_empty() {
                let failed = free(&**self.device, &extents).await;
                if !failed.is_empty() {
                    staged.extents = failed.into_iter().collect();
                    let count = staged.extents.len();
                    inner.staged = Some(staged);
                    bail!("closing block device with {count} staged extents that failed to free");
                }
            }
        }
        Ok(())
    }

    async fn close_finish_async(&self, inner: &mut Inner) -> Result<(), Error> {
        // Superseded dying-list metadata extents are never mapped in the window, so always try to
        // free any remaining ones on close.
        let dying_lists = std::mem::take(&mut inner.dying_lists);
        if !dying_lists.is_empty() {
            inner.dying_lists = free(&**self.device, &dying_lists).await;
        }
        // What waits to be freed, which the last root names, so that a crash before the extent
        // device's closing seals the frees frees them again; not the list it names, which the
        // next opening reads. If physical window unmapping still failed, leave `reclaim.dying` for
        // recovery on reopen rather than freeing extents still physically mapped (review 306 #1786).
        if self.window.is_none() || (inner.pages.stale_chunks() == 0 && inner.stale_phys.is_empty())
        {
            let dying = {
                let mut reclaim = self.reclaim();
                if reclaim.active_runs == 0 {
                    std::mem::take(&mut reclaim.dying)
                } else {
                    Vec::new()
                }
            };
            if !dying.is_empty() {
                let failed = free(&**self.device, &dying).await;
                if !failed.is_empty() {
                    self.reclaim().dying.extend(failed);
                }
            }
        }
        self.device.close().await.context("closing the device")
    }

    /// The extent device.
    pub fn device(&self) -> &DeviceHolder {
        &self.device
    }

    /// The bytes of a block, which discards and runs are whole ones of.
    pub fn block_size(&self) -> u64 {
        self.device.block_size() as u64
    }

    /// Current monotonic committed-tree epoch (lock-free; incremented on every apply, stage,
    /// rollback, or terminal root-commit failure so async callers can validate snapshot freshness
    /// without blocking on `self.inner`; review 389 #2355, review 393 #2382).
    pub fn tree_epoch(&self) -> u64 {
        self.tree_epoch.load(Ordering::Acquire)
    }

    /// Returns `true` if a root commit failed with uncertain durability (lock-free; review 393
    /// finding 2382).
    pub fn is_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    fn check_window_live(&self, inner: &mut Inner) -> Result<(), Error> {
        if self.window.as_ref().is_some_and(|(w, _)| w.is_lost()) {
            let reason = "the window's backing daemon was lost".to_owned();
            inner.failed = Some(reason.clone());
            bail!(Failed(reason));
        }
        Ok(())
    }

    fn lock(&self) -> Result<HybridGuard<'_, Inner>, Error> {
        let mut inner = self.inner.lock_sync();
        if let Some(failed) = &inner.failed {
            bail!(Failed(failed.clone()));
        }
        self.check_window_live(&mut inner)?;
        Ok(inner)
    }

    async fn lock_async(&self) -> Result<HybridGuard<'_, Inner>, Error> {
        let mut inner = self.inner.lock_async().await;
        if let Some(failed) = &inner.failed {
            bail!(Failed(failed.clone()));
        }
        self.check_window_live(&mut inner)?;
        Ok(inner)
    }

    /// The extents it holds, in order: those its last flush references, the tree read whole for
    /// it, and those it has yet to free.
    pub fn extents(&self) -> Result<Vec<ExtentId>, Error> {
        let inner = self.lock()?;
        let mut extents: Vec<_> = {
            let reclaim = self.reclaim();
            reclaim
                .dying
                .iter()
                .chain(reclaim.freeing_batches.values().flat_map(|batch| batch.iter()))
                .chain(&inner.dying_lists)
                .chain(&inner.list)
                .copied()
                .collect()
        };
        extents.extend(block_on(inner.pages.extents(&**self.device))?);
        extents.sort();
        Ok(extents)
    }

    /// Maps `changed`, ranges of chunks, into the window as the last flush has them. A failure
    /// leaves them unmapped, read from the extent device until a read or fetch reaching them maps
    /// them again. The failure is logged and the window stays open for pages already fetched
    /// (TASK-553, board 8549).
    fn remap(&self, inner: &mut Inner, changed: impl IntoIterator<Item = Range<u64>>) {
        let Some((window, bytes)) = self.window.as_ref() else { return };
        let block_size = self.block_size();
        let mapped = bytes / block_size;
        let changed: Vec<_> = changed
            .into_iter()
            .map(|range| range.start.min(mapped)..range.end.min(mapped))
            .collect();
        let (mut runs, mut unmapped, mut marked) = (Vec::new(), Vec::new(), Vec::new());
        let device = &**self.device;
        let made = changed.iter().try_for_each(|range| {
            for (chunks, contents) in block_on(inner.pages.runs(device, range.clone()))? {
                let (at, len) =
                    (chunks.start * block_size, (chunks.end - chunks.start) * block_size);
                match contents {
                    Some(contents) => runs.push(Run { at, len, contents }),
                    None => unmapped.push((at, len)),
                }
                marked.push((chunks, contents.is_some()));
            }
            Ok::<_, Error>(())
        });
        let made = made
            .and_then(|()| window.map(device, &runs))
            .and_then(|()| unmapped.iter().try_for_each(|(at, len)| window.unmap(*at, *len)));
        match made {
            Ok(()) => {
                // Any range just remapped/unmapped cleanly now holds fresh physical mappings, so
                // remove it from `stale_phys` lest a later `refresh()` unmap the replacement
                // mapping (review 308 finding 1801).
                for range in &changed {
                    remove_coalesced(&mut inner.stale_phys, range.clone());
                }
                inner.pages.mark_mapped(marked);
            }
            Err(error) => {
                log::error!(
                    "block_device: mapping the window, read from the device until mapped again: \
                     {error:#}"
                );
                // What it was for, and what it mapped of it before it failed, read from the
                // device: attempt to unmap the stale ranges physically, and coalesce any range
                // whose physical unmap also fails into `inner.stale_phys` so dying extents are not
                // freed while still physically mapped and repeated failures stay bounded
                // (review 306 finding 1786, review 308 finding 1802).
                for range in &changed {
                    if range.is_empty() {
                        continue;
                    }
                    let (at, len) =
                        (range.start * block_size, (range.end - range.start) * block_size);
                    if window.unmap(at, len).is_err() {
                        insert_coalesced(&mut inner.stale_phys, range.clone());
                    } else {
                        remove_coalesced(&mut inner.stale_phys, range.clone());
                    }
                }
                inner.pages.mark_mapped(changed.into_iter().map(|range| (range, false)));
            }
        }
    }

    /// Maps the chunks flushes changed since the window last mapped them, as the last has them:
    /// unless pages are held, fetched, which read as they were until given back, as SQLite's own
    /// unix VFS remaps nothing while pages are out.
    fn refresh(&self, inner: &mut Inner) {
        let Some((window, _)) = self.window.as_ref() else { return };
        if inner.fetches > 0 {
            return;
        }
        if !inner.stale_phys.is_empty() {
            let block_size = self.block_size();
            let pending = std::mem::take(&mut inner.stale_phys);
            let mut unmapped_ok = Vec::new();
            for range in pending {
                if range.is_empty() {
                    continue;
                }
                let (at, len) = (range.start * block_size, (range.end - range.start) * block_size);
                if window.unmap(at, len).is_err() {
                    // `pending` is already sorted and non-overlapping, so appending preserves
                    // ordering and coalescing in O(N) time (review 310 finding 1811).
                    inner.stale_phys.push(range);
                } else {
                    unmapped_ok.push((range, false));
                }
            }
            if !unmapped_ok.is_empty() {
                inner.pages.mark_mapped(unmapped_ok);
            }
        }
        if inner.pages.stale_chunks() > 0 {
            let stale = inner.pages.take_stale();
            self.remap(inner, stale);
        }
    }

    /// Maps what the window doesn't yet of the chunks `len` bytes at `offset` reach, as the last
    /// flush has them.
    fn map_reached(&self, inner: &mut Inner, offset: u64, len: u64) {
        if self.window.is_none() || len == 0 {
            return;
        }
        let block_size = self.block_size();
        let unmapped =
            inner.pages.unmapped(offset / block_size..(offset + len).div_ceil(block_size));
        if !unmapped.is_empty() {
            self.remap(inner, unmapped);
        }
    }

    /// Where the `len` bytes at `offset` are in the window, if it maps them as they read: to read
    /// in place until given back ([`BlockDevice::unfetch`]).
    pub fn fetch(&self, offset: u64, len: u64) -> Result<Option<*const u8>, Error> {
        let mut inner = self.lock()?;
        let inner = &mut *inner;
        if self.window.is_none() {
            return Ok(None);
        }
        self.refresh(inner);
        self.map_reached(inner, offset, len);
        self.check_window_live(inner)?;
        let fetched = block_on(inner.pages.fetch(&**self.device, offset, len))?;
        inner.fetches += fetched.is_some() as u32;
        self.fetched.fetch_add(fetched.is_some() as u64, Ordering::Relaxed);
        Ok(fetched)
    }

    /// Whether its contents are mapped into a window ([`BlockDevice::open_mapped`]), which reads
    /// in place ([`BlockDevice::fetch`]) need.
    pub fn is_mapped(&self) -> bool {
        self.window.is_some()
    }

    /// Whether the block device was opened strictly read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// How many times pages were fetched to read in place ([`BlockDevice::fetch`]).
    pub fn fetched(&self) -> u64 {
        self.fetched.load(Ordering::Relaxed)
    }

    /// Gives back a page fetched ([`BlockDevice::fetch`]).
    pub fn unfetch(&self) {
        let mut inner = self.inner.lock_sync();
        inner.fetches = inner.fetches.checked_sub(1).expect("a page fetched");
        // Once the last fetched pointer is released on a mapped device, refresh any stale window
        // chunks and free deferred dying extents that were held back while `fetches > 0`
        // (board 15081).
        let ready = {
            let reclaim = self.reclaim();
            reclaim.list_present || reclaim.dying.len() >= DYING_KEPT
        };
        if inner.fetches == 0 && self.window.is_some() && inner.failed.is_none() && ready {
            self.refresh(&mut inner);
            self.maybe_free_dying(&mut inner);
        }
    }

    /// Reads into `buf` from `offset`, as far as the contents go: how many bytes it read.
    ///
    /// For unmapped devices (`self.window.is_none()`), copies any dirty/recent/journal-cached
    /// chunks under a brief lock, pins `active_runs` so concurrent flushes cannot free referenced
    /// extents, releases `self.inner`, and runs radix loading and multi-extent device reads
    /// concurrently without holding the mutex (board 16872).
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        if self.window.is_none() {
            return block_on(self.read_unlocked_async(offset, buf, false));
        }
        let mut inner = self.lock()?;
        let inner = &mut *inner;
        self.map_reached(inner, offset, buf.len() as u64);
        self.check_window_live(inner)?;
        block_on(inner.pages.read(&**self.device, offset, buf))
    }

    /// Async variant of [`BlockDevice::read`] for non-blocking executors (`wasm`, board 15939).
    /// Refuses mapped devices because synchronous [`Window::map`] callbacks cannot run inside an
    /// async executor (review 514 #3282).
    pub async fn read_async(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        ensure!(
            self.window.is_none(),
            "async block_device operations do not support synchronous mapped windows"
        );
        self.read_unlocked_async(offset, buf, false).await
    }

    /// Like [`BlockDevice::read`], reading leaf data extents via [`Device::read_no_fill`] so cold
    /// verification reads (e.g. `reclaim_disk_private`) do not allocate `ExtentCache` slabs on a
    /// miss (board 15816).
    pub fn read_no_fill(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        if self.window.is_none() {
            return block_on(self.read_unlocked_async(offset, buf, true));
        }
        let mut inner = self.lock()?;
        let inner = &mut *inner;
        self.map_reached(inner, offset, buf.len() as u64);
        self.check_window_live(inner)?;
        block_on(inner.pages.read_no_fill(&**self.device, offset, buf))
    }

    async fn read_unlocked_async(
        &self,
        offset: u64,
        buf: &mut [u8],
        no_fill: bool,
    ) -> Result<usize, Error> {
        let (total_len, unresolved, runs, _guard) = {
            let mut inner = self.lock_async().await?;
            // When a `stage()` batch is open, `inner.pages` holds the staged (uncommitted) tree
            // rather than `committed_pages()`; pass epoch 0 so `try_merge_loaded` never merges
            // staged tree nodes into `staged.committed`.
            let epoch =
                if inner.staged.is_some() { 0 } else { self.tree_epoch.load(Ordering::Acquire) };
            let plan = inner.pages.plan_unlocked_read(offset, buf, epoch);
            let Some(runs) = plan.runs else {
                return Ok(plan.total_len);
            };
            (plan.total_len, plan.unresolved, runs, self.pin())
        };
        let span = unresolved[0].index..unresolved[unresolved.len() - 1].index + 1;
        let runs = match runs {
            Ok(runs) => runs,
            Err(snapshot) => {
                let (runs, loaded, _) = snapshot
                    .runs_checked_with(&**self.device, span, no_fill, || true)
                    .await?
                    .expect("unconditional runs_checked_with never cancels");
                self.try_merge_loaded(loaded);
                runs
            }
        };
        let pieces =
            crate::pages::build_extent_pieces_from_runs(self.block_size(), buf, &unresolved, &runs);
        crate::pages::read_extent_pieces(&**self.device, no_fill, buf, pieces).await?;
        Ok(total_len)
    }

    /// Writes `data` at `offset`, growing the contents if it ends past them.
    pub fn write(&self, offset: u64, data: &[u8]) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let mut inner = self.lock()?;
        block_on(inner.pages.write(&**self.device, offset, data))
    }

    /// Async variant of [`BlockDevice::write`] for non-blocking executors (`wasm32`, board 15939).
    pub async fn write_async(&self, offset: u64, data: &[u8]) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let mut inner = self.lock_async().await?;
        inner.pages.write(&**self.device, offset, data).await
    }

    /// The bytes of the contents one node of the tree names: what [`BlockDevice::runs`] of them
    /// reads one node for, and the blocks around it maps, once the nodes above it are read.
    pub fn node_bytes(&self) -> u64 {
        let block_size = self.device.block_size() as usize;
        (format::fanout(block_size) * block_size) as u64
    }

    /// What the contents hold of the `len` bytes at `offset`, whole blocks, as of the last flush:
    /// runs of bytes, each blocks of one extent from an offset in it, zeros (holes), or nothing
    /// (past the end), the tree read as far as they need. For what maps the contents into memory
    /// of its own, as a VM's memory window does (TASK-456.3), not through the block device's
    /// window.
    pub fn runs(&self, offset: u64, len: u64) -> Result<Extents, Error> {
        block_on(self.runs_async(offset, len))
    }

    /// Non-blocking fast path of [`BlockDevice::runs`]: uses `try_lock` so it never blocks behind
    /// concurrent cold device I/O (review 387 finding 2329), returning `Ok(Some(extents))` only
    /// when `self.inner` is immediately available and every radix-tree node needed for
    /// `offset..offset + len` is already cached in memory, or `Ok(None)` otherwise.
    pub fn try_runs_cached(&self, offset: u64, len: u64) -> Result<Option<Extents>, Error> {
        let block_size = self.block_size();
        let chunks = run_chunks(offset, len, block_size, "the runs of")?;
        let Some(mut inner) = self.inner.try_lock() else {
            return Ok(None);
        };
        if let Some(failed) = &inner.failed {
            bail!(Failed(failed.clone()));
        }
        let Some(runs) = inner.committed_pages_mut().try_runs_cached(chunks) else {
            return Ok(None);
        };
        Ok(Some(byte_runs(runs, block_size)))
    }

    /// Synchronous pinned variant of [`BlockDevice::runs`]: returns `(extents, tree_epoch, lease)`
    /// holding `active_runs += 1` so concurrent flushes cannot free any returned extent while the
    /// caller opens and places it (review 395 finding 2400).
    pub fn runs_pinned(
        self: &Arc<Self>,
        offset: u64,
        len: u64,
    ) -> Result<(Extents, u64, PinnedRuns), Error> {
        let block_size = self.block_size();
        let chunks = run_chunks(offset, len, block_size, "the runs of")?;
        let (cached_or_snapshot, epoch, lease) = {
            let mut inner = self.lock()?;
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            let lease = self.pin_owned();
            if let Some(runs) = inner.committed_pages_mut().try_runs_cached(chunks.clone()) {
                (Ok(runs), epoch, lease)
            } else {
                let snapshot = inner.committed_pages().snapshot_tree_for(chunks.clone(), epoch);
                (Err(snapshot), epoch, lease)
            }
        };
        let runs = match cached_or_snapshot {
            Ok(runs) => runs,
            Err(snapshot) => {
                let (runs, loaded, _) =
                    block_on(snapshot.runs_checked(&**self.device, chunks, || true))?
                        .expect("unconditional runs_checked never cancels");
                self.try_merge_loaded(loaded);
                runs
            }
        };
        let extents = byte_runs(runs, block_size);
        Ok((extents, epoch, lease))
    }

    /// Non-blocking pinned variant of [`BlockDevice::try_runs_cached`]: returns `Ok(Some((extents,
    /// tree_epoch, lease)))` holding `active_runs += 1` so concurrent flushes cannot free any
    /// returned extent before the caller opens, maps, and installs it (review 393 #2381, review
    /// 395 #2399).
    pub fn try_runs_cached_pinned(
        self: &Arc<Self>,
        offset: u64,
        len: u64,
    ) -> Result<Option<(Extents, u64, PinnedRuns)>, Error> {
        let block_size = self.block_size();
        let chunks = run_chunks(offset, len, block_size, "the runs of")?;
        let Some(mut inner) = self.inner.try_lock() else {
            return Ok(None);
        };
        if let Some(failed) = &inner.failed {
            bail!(Failed(failed.clone()));
        }
        let Some(runs) = inner.committed_pages_mut().try_runs_cached(chunks) else {
            return Ok(None);
        };
        let epoch = self.tree_epoch.load(Ordering::Acquire);
        let lease = self.pin_owned();
        let extents = byte_runs(runs, block_size);
        Ok(Some((extents, epoch, lease)))
    }

    /// Acquires a [`PinnedRuns`] lease without scanning runs, deferring reclamation of dying
    /// extents (`maybe_free_dying*`) until the lease is dropped (board 16110).
    pub fn pin_runs(self: &Arc<Self>) -> PinnedRuns {
        let _reclaim = self.acquire_run();
        PinnedRuns { _pin: ActiveRunsGuard(Arc::clone(self)) }
    }

    // Lookup callers release the reclaim lock before cloning, while pin_runs
    // keeps the lock until the owned pin is constructed.
    fn pin_owned(self: &Arc<Self>) -> PinnedRuns {
        drop(self.acquire_run());
        PinnedRuns { _pin: ActiveRunsGuard(Arc::clone(self)) }
    }

    fn acquire_run(&self) -> std::sync::MutexGuard<'_, ReclaimState> {
        let mut reclaim = self.reclaim();
        reclaim.active_runs = reclaim.active_runs.saturating_add(1);
        reclaim
    }

    fn pin(&self) -> ActiveRunsGuard<&Self> {
        drop(self.acquire_run());
        ActiveRunsGuard(self)
    }

    fn reclaim(&self) -> std::sync::MutexGuard<'_, ReclaimState> {
        self.reclaim.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns a snapshot of `reclaim.dying` when the batch has reached the reclamation threshold
    /// (ignoring `active_runs` so a caller holding a [`PinnedRuns`] lease can remap any mapped
    /// window ranges of those extents before dropping the lease and calling
    /// [`Self::reclaim_deferred_dying`]; board 16110). Returns an empty vector when below
    /// threshold, failed, or backed by an attached `Window`.
    pub fn ready_dying_extents(&self) -> Vec<ExtentId> {
        if self.window.is_some() {
            return Vec::new();
        }
        let reclaim = self.reclaim();
        if reclaim.failed
            || reclaim.dying.is_empty()
            || (!reclaim.list_present && reclaim.dying.len() < DYING_KEPT)
        {
            return Vec::new();
        }
        reclaim.dying.clone()
    }

    /// Returns a snapshot of every currently queued `reclaim.dying` extent regardless of the
    /// `DYING_KEPT` batch threshold (ignoring `active_runs` so a caller holding a [`PinnedRuns`]
    /// lease can privatize live mapped pages of every dying extent before releasing the lease,
    /// closing any race with a concurrent [`Self::reclaim_deferred_dying`] loop).
    pub fn dying_extents(&self) -> Vec<ExtentId> {
        if self.window.is_some() {
            return Vec::new();
        }
        let reclaim = self.reclaim();
        if reclaim.failed || reclaim.dying.is_empty() {
            return Vec::new();
        }
        reclaim.dying.clone()
    }

    /// Returns `true` when deferred dying extents are ready to reclaim off the demand critical
    /// path (`active_runs == 0` and dying count reached the free threshold; review 393 #2377).
    pub fn has_deferred_dying(&self) -> bool {
        if self.window.is_some() {
            return false;
        }
        let reclaim = self.reclaim();
        reclaim.active_runs == 0
            && !reclaim.failed
            && !reclaim.dying.is_empty()
            && (reclaim.list_present || reclaim.dying.len() >= DYING_KEPT)
    }

    /// Reclaims deferred dying extents in bounded 256-extent chunks while checking `cancel`
    /// between chunks, using O(log B) `freeing_batches` tracking so concurrent `commit_root`
    /// always includes in-flight batches and cancellation restores un-freed extents cleanly.
    /// Intended for background blocking threads off the latency-sensitive demand fault path
    /// (review 387 #2328, review 389 #2366, review 393 #2377).
    pub fn reclaim_deferred_dying(&self, cancel: &AtomicBool) {
        const CHUNK: usize = 256;
        if self.window.is_some() {
            return;
        }
        struct FreeingGuard<'a> {
            blocks: &'a BlockDevice,
            batch_id: u64,
            armed: bool,
        }
        impl Drop for FreeingGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let mut reclaim = self.blocks.reclaim();
                    if let Some(batch) = reclaim.freeing_batches.remove(&self.batch_id) {
                        reclaim.dying.extend(batch);
                    }
                }
            }
        }
        loop {
            if cancel.load(Ordering::Acquire) {
                return;
            }
            let next_batch = {
                let mut reclaim = self.reclaim();
                if reclaim.active_runs > 0 || reclaim.failed || reclaim.dying.is_empty() {
                    return;
                }
                let take_n = reclaim.dying.len().min(CHUNK);
                let split_at = reclaim.dying.len() - take_n;
                let batch = reclaim.dying.split_off(split_at);
                let batch_id = reclaim.next_free_batch;
                reclaim.next_free_batch = reclaim.next_free_batch.wrapping_add(1);
                reclaim.freeing_batches.insert(batch_id, batch.clone());
                (batch_id, batch)
            };
            let (batch_id, batch) = next_batch;
            let mut free_guard = FreeingGuard { blocks: self, batch_id, armed: true };
            let t_free = crate::Timer::start();
            let failed = block_on(free(&**self.device, &batch));
            let free_ns = t_free.elapsed_ns();
            let had_failure = !failed.is_empty();
            {
                let mut reclaim = self.reclaim();
                reclaim.freeing_batches.remove(&batch_id);
                reclaim.dying.extend(failed);
                reclaim.async_free_ns = reclaim.async_free_ns.saturating_add(free_ns);
                free_guard.armed = false;
            }
            if had_failure {
                return;
            }
        }
    }

    /// Merges tree nodes loaded by an unlocked snapshot back into `self.inner` if `self.inner` is
    /// uncontended and `self.tree_epoch` has not changed (never blocks a runtime thread behind a
    /// slow concurrent flush; review 387 #2327, review 389 #2352).
    fn try_merge_loaded(&self, loaded: crate::pages::LoadedNodes) {
        if loaded.is_empty() {
            return;
        }
        if let Some(mut inner) = self.inner.try_lock()
            && inner.failed.is_none()
            && self.tree_epoch.load(Ordering::Acquire) == loaded.epoch
        {
            inner.committed_pages_mut().merge_loaded_nodes(loaded);
        }
    }

    /// Async, unlocked variant of [`BlockDevice::runs`]: awaits `self.inner` without blocking
    /// runtime threads, snapshots the committed tree root, and releases `self.inner` before
    /// reading missing radix-tree nodes (board 15559, review 380 #2297/#2300, review 387
    /// #2326–2328, review 389 #2352, review 393 #2377).
    pub async fn runs_async(&self, offset: u64, len: u64) -> Result<Extents, Error> {
        Ok(self
            .runs_async_checked(offset, len, || true)
            .await?
            .expect("unconditional runs_async_checked never cancels")
            .0)
    }

    /// Variant of [`BlockDevice::runs_async`] that also returns the snapshot's `tree_epoch` and an
    /// owned [`PinnedRuns`] lease keeping `active_runs > 0` (even on cached-tree hits) until the
    /// caller finishes opening/reading/mapping the returned extents, so concurrent flushes cannot
    /// reclaim them mid-read (review 389 #2352/#2353/#2355, review 393 #2373/#2377).
    pub async fn runs_async_pinned(
        self: &Arc<Self>,
        offset: u64,
        len: u64,
    ) -> Result<(Extents, u64, PinnedRuns), Error> {
        let block_size = self.block_size();
        let chunks = run_chunks(offset, len, block_size, "the runs of")?;
        let (cached_or_snapshot, epoch, lease) = {
            let mut inner = self.lock_async().await?;
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            let lease = self.pin_owned();
            if let Some(runs) = inner.committed_pages_mut().try_runs_cached(chunks.clone()) {
                (Ok(runs), epoch, lease)
            } else {
                let snapshot = inner.committed_pages().snapshot_tree_for(chunks.clone(), epoch);
                (Err(snapshot), epoch, lease)
            }
        };
        let runs = match cached_or_snapshot {
            Ok(runs) => runs,
            Err(snapshot) => {
                let (runs, loaded, _) = snapshot
                    .runs_checked(&**self.device, chunks, || true)
                    .await?
                    .expect("unconditional runs_checked never cancels");
                self.try_merge_loaded(loaded);
                runs
            }
        };
        let extents = byte_runs(runs, block_size);
        Ok((extents, epoch, lease))
    }

    async fn pinned_root(
        &self,
    ) -> Result<(crate::pages::TreeSnapshot, ActiveRunsGuard<&Self>), Error> {
        let inner = self.lock_async().await?;
        let epoch = self.tree_epoch.load(Ordering::Acquire);
        Ok((inner.committed_pages().snapshot_tree_root(epoch), self.pin()))
    }

    /// A cache hit needs no pin. On a miss, pin under the same lock as the snapshot
    /// and keep it through the merge and conversion to byte ranges.
    async fn lookup_runs<T, Fut>(
        &self,
        offset: u64,
        len: u64,
        cached: T,
        load: impl FnOnce(crate::pages::TreeSnapshot, Range<u64>) -> Fut,
    ) -> Result<Option<(Extents, T)>, Error>
    where
        Fut: Future<Output = Result<Option<(Extents, crate::pages::LoadedNodes, T)>, Error>>,
    {
        let block_size = self.block_size();
        let chunks = run_chunks(offset, len, block_size, "the runs of")?;
        let (snapshot, _guard) = {
            let mut inner = self.lock_async().await?;
            if let Some(runs) = inner.committed_pages_mut().try_runs_cached(chunks.clone()) {
                return Ok(Some((byte_runs(runs, block_size), cached)));
            }
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            (inner.committed_pages().snapshot_tree_for(chunks.clone(), epoch), self.pin())
        };
        let Some((runs, loaded, extra)) = load(snapshot, chunks).await? else {
            return Ok(None);
        };
        self.try_merge_loaded(loaded);
        Ok(Some((byte_runs(runs, block_size), extra)))
    }

    /// Variant of [`BlockDevice::runs_async`] that checks `should_continue` before each radix-tree
    /// level read and returns `Ok(None)` if aborted early, or `Ok(Some((extents, tree_blocks_read)))`.
    pub async fn runs_async_checked(
        &self,
        offset: u64,
        len: u64,
        should_continue: impl FnMut() -> bool,
    ) -> Result<Option<(Extents, usize)>, Error> {
        self.lookup_runs(offset, len, 0, move |snapshot, chunks| {
            snapshot.runs_checked(&**self.device, chunks, should_continue)
        })
        .await
    }

    /// Variant of [`BlockDevice::runs_async`] that delegates each cold radix-tree node-block read
    /// to `read_node(extent, offset, block_size)` so speculative callers (lookahead) can enforce
    /// the exact same byte/part budget, credit guards, halt checks, and no-promotion policy on
    /// metadata as on data (review 389 finding 2357).
    pub async fn runs_async_with<F, Fut>(
        &self,
        offset: u64,
        len: u64,
        read_node: F,
    ) -> Result<Option<Extents>, Error>
    where
        F: FnMut(ExtentId, u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Option<Box<[u8]>>, Error>>,
    {
        let result = self
            .lookup_runs(offset, len, (), |snapshot, chunks| async move {
                Ok(snapshot
                    .runs_with(chunks, read_node)
                    .await?
                    .map(|(runs, loaded)| (runs, loaded, ())))
            })
            .await?;
        Ok(result.map(|(runs, ())| runs))
    }

    /// Non-blocking radix-tree metadata pre-warmer (board 15654): snapshots the committed tree
    /// root, releases `self.inner`, and walks non-hole tree nodes up to `max_leaves` (capped at
    /// `MAX_CACHED_NODES / 2`) using `read_node(extent, offset, block_size)`. Callers return
    /// `Ok(None)` when a block is not already resident in memory so warming triggers zero I/O,
    /// and any loaded nodes are merged back only if `tree_epoch` is unchanged.
    pub async fn warm_tree_async_with<F, Fut>(
        &self,
        max_leaves: usize,
        should_continue: impl FnMut() -> bool,
        read_node: F,
    ) -> Result<usize, Error>
    where
        F: FnMut(ExtentId, u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Option<Box<[u8]>>, Error>>,
    {
        let cap = max_leaves.min(crate::pages::MAX_CACHED_NODES / 2);
        if cap == 0 {
            return Ok(0);
        }
        let (snapshot, _guard) = self.pinned_root().await?;
        let (loaded, count) = snapshot.warm_with(cap, should_continue, read_node).await?;
        self.try_merge_loaded(loaded);
        Ok(count)
    }

    /// Parallel BFS variant of [`BlockDevice::warm_tree_async_with`] that reads missing radix-tree
    /// nodes directly from `self.device` concurrently per level up to `READS_IN_FLIGHT`, bounded
    /// by `max_leaves` (capped at `MAX_CACHED_NODES / 2`), and merges loaded nodes back if the
    /// tree epoch has not changed (board 16874).
    pub async fn warm_tree_async(
        &self,
        max_leaves: usize,
        should_continue: impl Fn() -> bool,
    ) -> Result<usize, Error> {
        let cap = max_leaves.min(crate::pages::MAX_CACHED_NODES / 2);
        if cap == 0 || !should_continue() {
            return Ok(0);
        }
        let (snapshot, _guard) = self.pinned_root().await?;
        let (loaded, count) = snapshot.warm_device(&**self.device, cap, should_continue).await?;
        self.try_merge_loaded(loaded);
        Ok(count)
    }

    /// Resolves logical byte ranges (`byte_ranges`, in boot order) to their current backing
    /// `(ExtentId, byte_offset, byte_len)` runs without holding `self.inner` across I/O, loading
    /// any missing radix-tree nodes along those paths in parallel per level and merging them back
    /// into the tree cache if the epoch has not changed.
    pub async fn resolve_extents_async(
        &self,
        byte_ranges: &[(u64, u64)],
        should_continue: impl Fn() -> bool,
    ) -> Result<Vec<(ExtentId, u64, u64)>, Error> {
        if byte_ranges.is_empty() || !should_continue() {
            return Ok(Vec::new());
        }
        let block_size = self.block_size();
        let chunk_ranges: Vec<Range<u64>> = byte_ranges
            .iter()
            .filter_map(|&(offset, len)| {
                if len == 0 {
                    return None;
                }
                let end = offset.saturating_add(len);
                let start_block = offset / block_size;
                let end_block = end.saturating_add(block_size - 1) / block_size;
                (start_block < end_block).then_some(start_block..end_block)
            })
            .collect();
        if chunk_ranges.is_empty() {
            return Ok(Vec::new());
        }
        let (snapshot, _guard) = self.pinned_root().await?;
        let cap = crate::pages::MAX_CACHED_NODES / 2;
        let (resolved, loaded) =
            snapshot.resolve_ranges(&**self.device, &chunk_ranges, cap, should_continue).await?;
        self.try_merge_loaded(loaded);
        Ok(resolved)
    }

    /// Coarse populated/hole summary of `offset..offset + len` (whole blocks), reading at most
    /// the radix tree's single top node (zero reads for an empty image; board 15224).
    ///
    /// Every `(range, false)` entry is guaranteed to be all holes.
    pub fn populated_ranges(
        &self,
        offset: u64,
        len: u64,
    ) -> Result<Vec<(Range<u64>, bool)>, Error> {
        let block_size = self.block_size();
        let chunks = run_chunks(offset, len, block_size, "the populated ranges of")?;
        let mut inner = self.lock()?;
        let ranges = block_on(inner.pages.populated_ranges(&**self.device, chunks))?;
        Ok(byte_runs(ranges, block_size))
    }

    /// Discards the `len` bytes at `offset`, whole blocks: they read as zeros, and the next flush
    /// stores nothing for them (TASK-456.2).
    pub fn discard(&self, offset: u64, len: u64) -> Result<(), Error> {
        self.discard_inner(offset, len, None)
    }

    /// Like [`BlockDevice::discard`], returning [`Cancelled`] before mutating in-memory state if
    /// `cancel` is set while walking cold radix-tree nodes (board 18707).
    pub fn discard_cancellable(
        &self,
        offset: u64,
        len: u64,
        cancel: &AtomicBool,
    ) -> Result<(), Error> {
        self.discard_inner(offset, len, Some(cancel))
    }

    fn discard_inner(
        &self,
        offset: u64,
        len: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let block_size = self.block_size();
        whole_blocks(offset, len, block_size, "discarding")?;
        let mut inner = self.lock()?;
        // Synchronous discard still computes the end after locking (board 17923).
        let chunks = offset / block_size..(offset + len) / block_size;
        block_on(inner.pages.discard_cancellable(&**self.device, chunks, cancel))
    }

    /// Zeroes whole aligned blocks at `offset..offset + len` without allocating space for blocks
    /// that are already sparse holes, while writing zero pages to already-allocated blocks so
    /// small zero overwrites stay on the v3 delta journal instead of forcing a full radix-tree
    /// checkpoint (review 1031 #5658).
    pub fn write_zeros_preserving_holes(&self, offset: u64, len: u64) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let block_size = self.block_size();
        whole_blocks(offset, len, block_size, "zeroing")?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("zero range {offset} + {len} overflows u64"))?;
        let mut inner = self.lock()?;
        let chunks = offset / block_size..end / block_size;
        block_on(inner.pages.write_zeros_preserving_holes(&**self.device, chunks))
    }

    /// Async variant of [`BlockDevice::discard`] (board 15939).
    pub async fn discard_async(&self, offset: u64, len: u64) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let block_size = self.block_size();
        whole_blocks(offset, len, block_size, "discarding")?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("discard range {offset} + {len} overflows u64"))?;
        let mut inner = self.lock_async().await?;
        let chunks = offset / block_size..end / block_size;
        inner.pages.discard(&**self.device, chunks).await
    }

    /// Zeroes `len` bytes at `offset` asynchronously, punching whole aligned blocks as sparse
    /// holes (storing nothing on flush) and writing zeros to any partial leading/trailing blocks,
    /// growing the contents if `offset + len` extends past `size` (board 15939).
    pub async fn write_zeroes_async(&self, offset: u64, len: u64) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        if len == 0 {
            return Ok(());
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("write_zeroes range {offset} + {len} overflows u64"))?;
        let block_size = self.block_size();
        let mut inner = self.lock_async().await?;
        if end > inner.pages.size() {
            inner.pages.resize(&**self.device, end).await?;
        }
        let first_full = offset.next_multiple_of(block_size);
        let last_full = (end / block_size) * block_size;
        if first_full < last_full {
            if offset < first_full {
                let zeros = vec![0u8; (first_full - offset) as usize];
                inner.pages.write(&**self.device, offset, &zeros).await?;
            }
            let chunks = first_full / block_size..last_full / block_size;
            inner.pages.discard(&**self.device, chunks).await?;
            if last_full < end {
                let zeros = vec![0u8; (end - last_full) as usize];
                inner.pages.write(&**self.device, last_full, &zeros).await?;
            }
        } else {
            let zeros = vec![0u8; len as usize];
            inner.pages.write(&**self.device, offset, &zeros).await?;
        }
        Ok(())
    }

    /// Makes the contents `size` bytes: what was past it, if they were longer, is gone, and reads
    /// as zeros if they grow again.
    pub fn resize(&self, size: u64) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let mut inner = self.lock()?;
        block_on(inner.pages.resize(&**self.device, size))
    }

    /// Async variant of [`BlockDevice::resize`].
    #[cfg(madsim)]
    pub async fn resize_async(&self, size: u64) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let mut inner = self.lock_async().await?;
        inner.pages.resize(&**self.device, size).await
    }

    /// The contents' bytes, as written.
    pub fn size(&self) -> Result<u64, Error> {
        Ok(self.lock()?.pages.size())
    }

    /// Whether `self`'s committed image is a pure size growth of `source`'s committed image:
    /// `self.size() > source.size() > 0`, every byte in `0..source.size()` matches `source`, and
    /// every byte in `source.size()..self.size()` is zero (board 14805, review 421 #2619, review
    /// 423 #2629).
    pub fn is_grown_from(
        &self,
        source: &BlockDevice,
        prune_equal_refs: bool,
    ) -> Result<bool, Error> {
        if std::ptr::eq(self, source) {
            return Ok(false);
        }
        let dst = self.lock()?;
        let src = source.lock()?;
        block_on(dst.pages.is_grown_from(
            &**self.device,
            &src.pages,
            &**source.device,
            prune_equal_refs,
        ))
    }

    /// Cumulative timing breakdown of [`BlockDevice::flush`] calls.
    pub fn flush_stats(&self) -> FlushStats {
        let mut stats = self.inner.lock_sync().flush_stats;
        let async_free_ns = self.reclaim().async_free_ns;
        stats.free_ns = stats.free_ns.saturating_add(async_free_ns);
        stats
    }

    /// Sets the sparse-extent compaction denominator: an extent is scheduled for compaction on the
    /// next commit when `live * denom < blocks` (default 2 = < 50% live; F_DISK raises this to 8 =
    /// < 12.5% live to cut compaction read-back churn, board 15418).
    pub fn set_sparse_denom(&self, denom: u64) {
        let mut inner = self.inner.lock_sync();
        let denom = denom.max(2);
        inner.sparse_denom = denom;
        inner.pages.set_sparse_denom(denom);
        if let Some(staged) = &mut inner.staged {
            staged.committed.set_sparse_denom(denom);
        }
    }

    /// Bounds the number of committed radix-tree nodes cached in memory for this device.
    /// Useful for read-mostly/forked VM memory cells that fault each leaf node once into a
    /// Firecracker VMA and would otherwise duplicate megabytes of immutable base snapshot tree
    /// nodes across hundreds of sibling VMs.
    pub fn set_max_cached_nodes(&self, max_nodes: usize) {
        let mut inner = self.inner.lock_sync();
        inner.max_cached_nodes = max_nodes;
        inner.pages.set_max_nodes(max_nodes);
        if let Some(staged) = &mut inner.staged {
            staged.committed.set_max_nodes(max_nodes);
        }
    }

    /// Attaches a daemon-scoped [`crate::MemoryTracker`] so this device's `dirty_buf`,
    /// `plan_data`, and `plan_owners` heap allocations are counted by the memory governor and
    /// proactively shrunk under memory pressure.
    pub fn attach_memory_tracker(self: &Arc<Self>, tracker: Arc<crate::MemoryTracker>) {
        tracker.register(self);
        let mut inner = self.inner.lock_sync();
        inner.pages.set_memory_tracker(Some(Arc::clone(&tracker)));
        if let Some(staged) = &mut inner.staged {
            staged.committed.set_memory_tracker(Some(Arc::clone(&tracker)));
        }
        inner.memory = Some(tracker);
    }

    /// Releases idle reusable heap buffers (`plan_data`, `plan_owners`, and when clean `dirty_buf`)
    /// back to the allocator without blocking behind an active I/O flush.
    pub fn shrink_idle_buffers(&self) {
        let Some(mut inner) = self.inner.try_lock() else {
            return;
        };
        inner.pages.shrink_idle_buffers();
        if let Some(staged) = &mut inner.staged {
            staged.committed.shrink_idle_buffers();
        }
    }

    /// Writes uncommitted changes to extents on the extent device without committing a new root,
    /// bounding dirty in-memory state across multi-chunk operations while keeping a single atomic
    /// commit boundary at the next [`BlockDevice::flush`] (board 15220).
    ///
    /// Call [`BlockDevice::abort_staged`] on error before [`BlockDevice::flush`] to free staged
    /// extents and restore the in-memory view to the last committed root; on a crash before
    /// `flush()`, reopening leaves the previously committed root intact and frees staged extents as
    /// orphans.
    pub fn stage(&self) -> Result<(), Error> {
        block_on(self.stage_async())
    }

    /// Async variant of [`BlockDevice::stage`] for chunked atomic commits (review 514 #3288).
    pub async fn stage_async(&self) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        ensure!(self.window.is_none(), "cannot stage changes on a mapped block device");
        let mut inner = self.lock_async().await?;
        let inner = &mut *inner;
        if !inner.pages.changed() {
            return Ok(());
        }
        let device = &**self.device;
        let base_minted = inner.staged.as_ref().map_or(inner.mint, |staged| staged.base_minted);
        let mut new_committed = if inner.staged.is_none() {
            let base_root = inner.pages.root();
            let base_journal = inner.pages.journal();
            let mut committed =
                Pages::open(device.block_size() as usize, &base_root, &base_journal)
                    .context("snapshotting committed tree before staging")?;
            committed.set_sparse_denom(inner.sparse_denom);
            committed.set_max_nodes(inner.max_cached_nodes);
            committed.set_memory_tracker(inner.memory.clone());
            Some(committed)
        } else {
            None
        };
        let (cell, mut next) = (device.cell(), inner.mint);
        let mint = || mint_extent(cell, &mut next);
        let plan = inner.pages.plan(device, mint, self.options.max_extent_blocks).await?;
        if !device.supports_exact_orphan_scan() {
            ensure!(
                next.saturating_sub(base_minted) <= MAX_STAGED_SPAN,
                "staged batch exceeds orphan-recovery span of {MAX_STAGED_SPAN} extents"
            );
        }
        // What it minted is spent, whatever came of it.
        inner.mint = next;
        if let Err(error) = plan.write(device, None).await {
            let error = match error {
                Failure::Writing(err) | Failure::Committing(err) => err,
            };
            let wrote: Vec<_> = plan.extents().collect();
            let failed = free(device, &wrote).await;
            if let Some(staged) = &mut inner.staged {
                staged.extents.extend(failed.iter().copied());
            }
            if !failed.is_empty() {
                self.reclaim().dying.extend(failed);
            }
            return Err(error.context("staging the block device"));
        }
        let staged = inner.staged.get_or_insert_with(|| Staged {
            committed: new_committed.take().expect("initialized when staged was None"),
            base_minted,
            extents: BTreeSet::new(),
            dead: Vec::new(),
        });
        staged.extents.extend(plan.extents());
        // Extents minted during this staged batch were never referenced by `staged.committed`
        // and can be freed as soon as a later stage replaces them — unless an unlocked `runs_async`
        // or `read_unlocked_async` snapshot may still be traversing them, in which case defer them
        // until `flush()` or `abort_staged()` (review 387 finding 2326).
        let active_runs = self.reclaim().active_runs;
        let mut free_now = Vec::new();
        for extent in &plan.dead {
            if active_runs == 0 && staged.extents.remove(extent) {
                free_now.push(*extent);
            } else {
                staged.dead.push(*extent);
            }
        }
        if !free_now.is_empty() {
            let failed = free(device, &free_now).await;
            staged.extents.extend(failed.iter().copied());
            staged.dead.extend(failed);
        }
        inner.pages.apply(plan);
        // Do not bump `tree_epoch`: `committed_pages()` (served to `runs*`, `warm_tree*`, and
        // `resolve_extents_async`) stays pinned to `staged.committed` until `flush()` commits and
        // seals the staged extents (board 16700).
        Ok(())
    }

    /// Discards uncommitted writes and staged batches ([`BlockDevice::stage`]), freeing extents
    /// written by staged batches and restoring the in-memory view to the last committed root
    /// (board 15220). Refused if a root commit already failed with uncertain durability.
    pub fn abort_staged(&self) -> Result<(), Error> {
        block_on(self.abort_staged_async())
    }

    /// Async variant of [`BlockDevice::abort_staged`] (review 514 #3261, #3288).
    pub async fn abort_staged_async(&self) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        ensure!(self.window.is_none(), "cannot abort staged changes on a mapped block device");
        let mut inner = self.lock_async().await?;
        let inner = &mut *inner;
        let device = &**self.device;
        let block_size = device.block_size() as usize;
        if let Some(staged) = inner.staged.take() {
            let extents: Vec<_> = staged.extents.into_iter().collect();
            if !extents.is_empty() {
                let active_runs = self.reclaim().active_runs;
                if active_runs > 0 {
                    // Defer freeing while an unlocked `runs_async` snapshot may still be reading
                    // staged tree nodes (review 387 finding 2326).
                    self.reclaim().dying.extend(extents);
                } else {
                    let failed = free(device, &extents).await;
                    if !failed.is_empty() {
                        self.reclaim().dying.extend(failed);
                    }
                    // Best-effort flush of staged-extent frees; unreferenced extents stay reclaimable by GC.
                    let _ = device.flush().await;
                }
            }
            inner.pages = staged.committed;
            inner.pages.set_sparse_denom(inner.sparse_denom);
            inner.pages.set_max_nodes(inner.max_cached_nodes);
            inner.pages.set_memory_tracker(inner.memory.clone());
            self.tree_epoch.fetch_add(1, Ordering::Release);
        } else if inner.pages.changed() {
            let base_root = inner.pages.root();
            let base_journal = inner.pages.journal();
            inner.pages = Pages::open(block_size, &base_root, &base_journal)
                .context("restoring the committed tree after aborting uncommitted changes")?;
            inner.pages.set_sparse_denom(inner.sparse_denom);
            inner.pages.set_max_nodes(inner.max_cached_nodes);
            inner.pages.set_memory_tracker(inner.memory.clone());
            self.tree_epoch.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    /// Commits what changed since the last flush (including any batches written via
    /// [`BlockDevice::stage`]), durably, under a single root commit: nothing if nothing did.
    pub fn flush(&self) -> Result<(), Error> {
        self.flush_inner_sync(None, None, None)
    }

    /// Like [`BlockDevice::flush`], returning [`Cancelled`] before committing the new root if
    /// `cancel` becomes true while planning (e.g. an unacknowledged synchronous commit whose VM
    /// process exited; board 18707). Callers should roll back uncommitted changes via
    /// [`BlockDevice::abort_staged`].
    pub fn flush_cancellable(&self, cancel: &AtomicBool) -> Result<(), Error> {
        self.flush_inner_sync(None, None, Some(cancel))
    }

    /// Like [`BlockDevice::flush`], invoking `on_durable` as soon as the underlying extent device
    /// satisfies its configured commit barrier for the new root (WAL-durable on `Fsync::Wal`,
    /// ordered and within upload lag on `Fsync::Ordered`, while `self.inner` is still locked),
    /// before local writeback, in-memory tree/journal apply, and dying-extent reclamation finish
    /// (review 1031 #5660).
    pub fn flush_with_post_commit(
        &self,
        on_durable: impl FnOnce() + extent_device::DeviceSend,
    ) -> Result<(), Error> {
        let mut on_durable = Some(on_durable);
        let mut cb = || {
            if let Some(f) = on_durable.take() {
                f();
            }
        };
        self.flush_inner_sync(None, Some(&mut cb), None)
    }

    /// Async variant of [`BlockDevice::flush`] for non-blocking executors (`wasm32`, board 15939).
    pub async fn flush_async(&self) -> Result<(), Error> {
        self.flush_inner_async(None).await
    }

    /// Like [`BlockDevice::flush`], atomically committing a new cell `capacity` alongside the new
    /// block-device root in the same extent-store commit (board 15661, hotbed review 429 #2689).
    pub fn flush_with_capacity(&self, capacity: u64) -> Result<(), Error> {
        self.flush_inner_sync(Some(capacity), None, None)
    }

    fn flush_inner_sync(
        &self,
        capacity: Option<u64>,
        on_durable: Option<extent_device::DurableCallback<'_>>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let mut inner = self.lock()?;
        let inner = &mut *inner;
        if !block_on(self.flush_commit_async(inner, capacity, on_durable, cancel))? {
            return Ok(());
        }
        // Run `window.map` outside `block_on` so sync `Window` implementations that call
        // `block_on` (such as `testing::TestWindow`) never re-enter `LocalPool`.
        if self.flush_needs_refresh(inner) {
            self.refresh(inner);
        }
        self.maybe_free_dying(inner);
        Ok(())
    }

    async fn flush_inner_async(&self, capacity: Option<u64>) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        ensure!(
            self.window.is_none(),
            "async block_device operations do not support synchronous mapped windows"
        );
        let mut inner = self.lock_async().await?;
        let inner = &mut *inner;
        if !self.flush_commit_async(inner, capacity, None, None).await? {
            return Ok(());
        }
        self.maybe_free_dying_async(inner).await;
        Ok(())
    }

    fn flush_needs_refresh(&self, inner: &Inner) -> bool {
        let dying_ready = {
            let reclaim = self.reclaim();
            reclaim.list_present || reclaim.dying.len() >= DYING_KEPT
        };
        inner.pages.stale_chunks() >= REMAP_BATCH
            || (self.window.is_some()
                && inner.fetches == 0
                && dying_ready
                && (inner.pages.stale_chunks() > 0 || !inner.stale_phys.is_empty()))
    }

    async fn flush_commit_async(
        &self,
        inner: &mut Inner,
        capacity: Option<u64>,
        mut on_durable: Option<extent_device::DurableCallback<'_>>,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool, Error> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Cancelled.into());
        }
        // Reclaim any dying batch deferred while earlier `runs_async` snapshots were active
        // before returning early on a clean flush or checking `MAX_LISTED` (review 387 #2328).
        self.maybe_free_dying_async(inner).await;
        let changed = inner.pages.changed();
        if !changed && inner.staged.is_none() && capacity.is_none() {
            if let Some(cb) = on_durable.take() {
                cb();
            }
            return Ok(false);
        }
        let device = &**self.device;
        let t_plan = crate::Timer::start();
        let mut applied_journal = false;
        if !changed && inner.staged.is_none() {
            // Capacity-only commit on an otherwise clean device: preserve both the committed
            // radix tree and any committed delta journal without writing new extents (review 452
            // #2892).
            let empty = inner.pages.empty_plan();
            inner.flush_stats.flushes += 1;
            self.commit_root_inner_async(
                inner,
                &[],
                CommitPayload::Tree { plan: &empty, capacity, preserve_journal: true },
                None,
            )
            .await
            .context("flushing the block device")?;
            if let Some(cb) = on_durable.take() {
                cb();
            }
            applied_journal = true;
        } else if changed && inner.staged.is_none() && capacity.is_none() {
            let (cell, mut next) = (device.cell(), inner.mint);
            let mint = || mint_extent(cell, &mut next);
            let jplan = inner.pages.plan_journal(mint, self.options.max_extent_blocks);
            inner.mint = next;
            if let Some(jplan) = jplan? {
                let plan_ns = t_plan.elapsed_ns();
                inner.flush_stats.flushes += 1;
                inner.flush_stats.journal_flushes += 1;
                inner.flush_stats.plan_rest_ns += plan_ns;
                self.commit_journal_root_async(inner, &jplan, on_durable.take())
                    .await
                    .context("flushing the block device")?;
                let t_apply = crate::Timer::start();
                inner.pages.apply_journal(jplan);
                self.tree_epoch.fetch_add(1, Ordering::Release);
                inner.flush_stats.apply_ns += t_apply.elapsed_ns();
                applied_journal = true;
            }
        }
        if !applied_journal {
            let mut plan = if changed || !inner.pages.journal_entries().is_empty() {
                let (cell, mut next) = (device.cell(), inner.mint);
                let mint = || mint_extent(cell, &mut next);
                let plan = inner
                    .pages
                    .plan_cancellable(device, mint, self.options.max_extent_blocks, cancel)
                    .await;
                // What it minted is spent, whatever came of it.
                inner.mint = next;
                plan?
            } else {
                inner.pages.empty_plan()
            };
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(Cancelled.into());
            }
            let plan_ns = t_plan.elapsed_ns();
            inner.flush_stats.flushes += 1;
            inner.flush_stats.sparse_chunks += plan.sparse_chunks;
            inner.flush_stats.plan_sparse_ns += plan.plan_sparse_ns;
            inner.flush_stats.plan_rest_ns += plan_ns.saturating_sub(plan.plan_sparse_ns);
            let staged = inner.staged.take();
            if let Some(staged) = &staged {
                plan.dead.extend(staged.dead.iter().copied());
            }
            if let Err(err) = self
                .commit_root_async(inner, &plan, capacity, on_durable.take())
                .await
                .context("flushing the block device")
            {
                inner.staged = staged;
                return Err(err);
            }
            if changed || !inner.pages.journal_entries().is_empty() {
                let t_apply = crate::Timer::start();
                inner.pages.apply(plan);
                self.tree_epoch.fetch_add(1, Ordering::Release);
                inner.flush_stats.apply_ns += t_apply.elapsed_ns();
            } else if staged.is_some() {
                // `committed_pages()` just transitioned from `staged.committed` to the newly
                // sealed `inner.pages`; bump `tree_epoch` so concurrent readers refresh.
                self.tree_epoch.fetch_add(1, Ordering::Release);
            }
        }
        // Reclaim superseded dying-list metadata extents (never mapped in DAX window) and dying
        // data extents AFTER the committed page tree / journal has been installed in memory so
        // cancellation during reclamation can never leave the in-memory tree behind the durable
        // root (review 306 #1787, review 522 #3348).
        if self.window.is_some() && !inner.dying_lists.is_empty() {
            let lists_to_free = std::mem::take(&mut inner.dying_lists);
            let t_free = crate::Timer::start();
            inner.dying_lists = free(&**self.device, &lists_to_free).await;
            inner.flush_stats.free_ns += t_free.elapsed_ns();
        }
        self.maybe_free_dying_async(inner).await;
        Ok(true)
    }

    /// Frees `reclaim.dying` once a full batch (or dying list) has accumulated, provided no DAX
    /// window can still map those extents or hold active `fetch()` pointers or unlocked
    /// `runs_async*` snapshots into them (board 15081, review 306 #1786, review 389 #2352/#2353).
    fn maybe_free_dying(&self, inner: &mut Inner) {
        block_on(self.maybe_free_dying_async(inner));
    }

    async fn maybe_free_dying_async(&self, inner: &mut Inner) {
        if inner.failed.is_some() {
            return;
        }
        if self.window.is_some()
            && (inner.fetches > 0 || inner.pages.stale_chunks() > 0 || !inner.stale_phys.is_empty())
        {
            return;
        }
        let dying = {
            let mut reclaim = self.reclaim();
            if reclaim.failed
                || reclaim.dying.is_empty()
                || reclaim.active_runs > 0
                || (!reclaim.list_present && reclaim.dying.len() < DYING_KEPT)
            {
                return;
            }
            std::mem::take(&mut reclaim.dying)
        };
        let t_free = crate::Timer::start();
        let failed = free(&**self.device, &dying).await;
        inner.flush_stats.free_ns += t_free.elapsed_ns();
        if !failed.is_empty() {
            self.reclaim().dying.extend(failed);
        }
    }

    /// Commits the root naming `plan`'s tree: the plan's extents written first, the last write
    /// carrying the root; and the plan's dead among the dying, freed once a batch of them waits
    /// ([`DYING_KEPT`]), their root durable. A failure before the root changes nothing, but that
    /// what it wrote is freed; one committing it fails the block device.
    async fn commit_root_async(
        &self,
        inner: &mut Inner,
        plan: &Plan,
        capacity: Option<u64>,
        on_durable: Option<extent_device::DurableCallback<'_>>,
    ) -> Result<(), Error> {
        self.commit_root_inner_async(
            inner,
            &plan.dead,
            CommitPayload::Tree { plan, capacity, preserve_journal: false },
            on_durable,
        )
        .await
    }

    /// Commits a v3 root carrying `jplan`'s delta-journal extent and updated journal list.
    async fn commit_journal_root_async(
        &self,
        inner: &mut Inner,
        jplan: &crate::pages::JournalPlan,
        on_durable: Option<extent_device::DurableCallback<'_>>,
    ) -> Result<(), Error> {
        self.commit_root_inner_async(
            inner,
            &jplan.dead,
            CommitPayload::Journal { plan: jplan },
            on_durable,
        )
        .await
    }

    async fn commit_root_inner_async(
        &self,
        inner: &mut Inner,
        plan_dead: &[ExtentId],
        payload: CommitPayload<'_>,
        on_durable: Option<extent_device::DurableCallback<'_>>,
    ) -> Result<(), Error> {
        let device = &**self.device;
        // The last root's list among them: the root this commits names it not.
        let (carried, in_flight_freeing) = {
            let mut reclaim = self.reclaim();
            let carried = std::mem::take(&mut reclaim.dying);
            let freeing: Vec<_> =
                reclaim.freeing_batches.values().flat_map(|b| b.iter().copied()).collect();
            (carried, freeing)
        };
        let carried = Carried {
            dying: carried,
            lists: std::mem::take(&mut inner.dying_lists),
            named: inner.list.take(),
        };
        let next_dying: Vec<_> = carried
            .dying
            .iter()
            .copied()
            .chain(carried.lists.iter().copied())
            .chain(carried.named)
            .chain(plan_dead.iter().copied())
            .collect();
        let root_dying: Vec<_> =
            next_dying.iter().copied().chain(in_flight_freeing.iter().copied()).collect();
        // More than a list holds, which no root read back may name (board 8549): nothing written.
        if root_dying.len() as u64 > MAX_LISTED {
            carried.restore(self, inner, Vec::new());
            bail!("{} extents dying, past the {MAX_LISTED} a list holds", root_dying.len());
        }
        // Too many dying extents for the root, listed in an extent of their own, written with it.
        let mut list = None;
        let (dying_slice, dying_list): (&[ExtentId], Option<(ExtentId, u64)>) = if root_dying.len()
            > DYING_KEPT
        {
            let Some(next_mint) = inner.mint.checked_add(1).filter(|&n| n < u64::MAX) else {
                // Restore pending reclamation state before failing on sequence exhaustion
                // (review 310 finding 1813, review 452 finding 2889).
                carried.restore(self, inner, Vec::new());
                bail!("extent sequence space exhausted");
            };
            let extent = ExtentId::new(device.cell(), inner.mint);
            inner.mint = next_mint;
            list = Some((extent, format::encode_list(&root_dying, device.block_size() as usize)));
            (&[], Some((extent, root_dying.len() as u64)))
        } else {
            (&root_dying, None)
        };
        let encoded = {
            let (tree, journal, skip_mask, extra_journal): (
                &TreeRoot,
                &[JournalEntry],
                u64,
                Option<&JournalEntry>,
            ) = match payload {
                CommitPayload::Tree { plan, preserve_journal: false, .. } => {
                    (&plan.root, &[], 0, None)
                }
                CommitPayload::Tree { preserve_journal: true, .. } => {
                    (inner.pages.committed_root(), inner.pages.journal_entries(), 0, None)
                }
                CommitPayload::Journal { plan } => (
                    inner.pages.committed_root(),
                    inner.pages.journal_entries(),
                    plan.cancelled_mask,
                    Some(&plan.entry),
                ),
            };
            match Root::encode_parts(
                inner.mint,
                dying_slice,
                dying_list,
                tree,
                journal,
                skip_mask,
                extra_journal,
            ) {
                Ok(encoded) => encoded,
                Err(error) => {
                    carried.restore(self, inner, Vec::new());
                    return Err(error);
                }
            }
        };
        let t_write = crate::Timer::start();
        // Cancellation guard (review 514 #3281): if an async `flush_async()` future is dropped
        // mid-commit, mark the block device failed and restore pending reclamation state so a
        // later operation never observes stale in-memory pages or leaked dying extents.
        struct CommitCancelGuard<'a> {
            device: &'a BlockDevice,
            inner: Option<&'a mut Inner>,
            carried: Carried,
            armed: bool,
        }
        impl Drop for CommitCancelGuard<'_> {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                if let Some(inner) = self.inner.as_mut() {
                    inner.failed =
                        Some("block device flush cancelled while root commit was in flight".into());
                    inner.dying_lists.extend(std::mem::take(&mut self.carried.lists));
                    if let Some(ext) = self.carried.named.take() {
                        inner.dying_lists.push(ext);
                    }
                }
                self.device.failed.store(true, Ordering::Release);
                self.device.tree_epoch.fetch_add(1, Ordering::Release);
                {
                    let mut reclaim = self.device.reclaim();
                    reclaim.failed = true;
                    reclaim.dying.extend(std::mem::take(&mut self.carried.dying));
                }
            }
        }
        let mut guard =
            CommitCancelGuard { device: self, inner: Some(inner), carried, armed: true };
        let written = async {
            if let Some((extent, bytes)) = &list {
                let listed = device
                    .write_slices_with_opts(
                        *extent,
                        0,
                        &[bytes.as_slice()],
                        extent_device::WriteOptions::default(),
                    )
                    .await;
                listed.context("writing the dying extents' list").map_err(Failure::Writing)?;
            }
            match payload {
                CommitPayload::Tree { plan, capacity, .. } => {
                    plan.write_with_capacity_and_cb(device, Some(&encoded), capacity, on_durable)
                        .await
                }
                CommitPayload::Journal { plan } => {
                    let dirty_buf =
                        guard.inner.as_deref().expect("commit guard inner").pages.dirty_buf();
                    plan.write(device, dirty_buf, &encoded, on_durable).await
                }
            }
        }
        .await;
        guard.armed = false;
        let carried = std::mem::take(&mut guard.carried);
        let inner = guard.inner.take().expect("commit guard inner");
        inner.flush_stats.write_commit_ns += t_write.elapsed_ns();
        match written {
            Ok(()) => {}
            Err(Failure::Writing(error)) => {
                // Nothing names what it wrote: freed, or, failing that, dying.
                let mut wrote: Vec<_> = list.iter().map(|(extent, _)| *extent).collect();
                match payload {
                    CommitPayload::Tree { plan, .. } => wrote.extend(plan.extents()),
                    CommitPayload::Journal { plan } => wrote.push(plan.extent),
                }
                let failed = free(device, &wrote).await;
                carried.restore(self, inner, failed);
                return Err(error);
            }
            Err(Failure::Committing(error)) => {
                let error = error.context("committing the block device's root");
                inner.failed = Some(format!("{error:#}"));
                self.failed.store(true, Ordering::Release);
                self.tree_epoch.fetch_add(1, Ordering::Release);
                self.reclaim().failed = true;
                return Err(error);
            }
        }
        inner.list = list.map(|(extent, _)| extent);
        // Install dying list metadata synchronously with zero `.await` points after `written`
        // succeeds so the caller immediately installs the committed page tree before yielding to
        // reclamation (review 522 #3348).
        if self.window.is_none() {
            let mut reclaim = self.reclaim();
            reclaim.list_present = inner.list.is_some();
            reclaim.dying.extend(next_dying);
        } else {
            inner.dying_lists.extend(carried.lists);
            inner.dying_lists.extend(carried.named);
            let mut reclaim = self.reclaim();
            reclaim.list_present = inner.list.is_some();
            reclaim.dying.extend(carried.dying);
            reclaim.dying.extend(plan_dead.iter().copied());
        }
        Ok(())
    }

    /// Fails unless the block device is usable: what its users see as an error of their own.
    pub fn check(&self) -> Result<(), Error> {
        self.lock().map(drop)
    }
}

impl std::fmt::Debug for BlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut dbg = f.debug_struct("BlockDevice");
        match self.inner.try_lock() {
            Some(inner) => dbg
                .field("size", &inner.pages.size())
                .field("mint", &inner.mint)
                .field("failed", &inner.failed),
            None => dbg.field("state", &"<locked>"),
        }
        .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use extent_device::fake_device::{FakeDevice, Op, RoundTrips};
    use formats::gates::{GateError, OLDEST_WRITABLE_STORAGE};
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn writable_open_refuses_below_write_floor_without_committing_root() {
        let below = OLDEST_WRITABLE_STORAGE - 1;
        let flushes = Arc::new(AtomicUsize::new(0));
        let flushes_cb = flushes.clone();
        let mut dev = FakeDevice::new(64, 4096).calm().with_storage_version(below);
        dev.set_op_callback(move |op| {
            if matches!(op, Op::Flush | Op::Write) {
                flushes_cb.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        });
        let err = BlockDevice::open(DeviceHolder::new(dev), Options::default())
            .expect_err("writable open below write floor must refuse");
        assert!(
            matches!(
                err.downcast_ref::<GateError>(),
                Some(GateError::BelowWriteFloor { gated, floor })
                    if *gated == below && *floor == OLDEST_WRITABLE_STORAGE
            ),
            "expected BelowWriteFloor({below}), got {err:#}"
        );
        assert_eq!(
            flushes.load(Ordering::SeqCst),
            0,
            "refused open must not call commit_root or write anything"
        );

        let ro_dev = FakeDevice::new(64, 4096).calm().with_storage_version(below);
        BlockDevice::open_read_only(DeviceHolder::new(ro_dev), Options::default())
            .expect("read-only open below write floor must still succeed");

        let old_dev = FakeDevice::new(64, 4096).calm().with_storage_version(3);
        let old_err = BlockDevice::open(DeviceHolder::new(old_dev), Options::default())
            .expect_err("writable open below OLDEST_STORAGE must refuse");
        assert!(
            matches!(
                old_err.downcast_ref::<GateError>(),
                Some(GateError::IncompatibleGate { knob: "storage", gated: 3, .. })
            ),
            "expected IncompatibleGate(3), got {old_err:#}"
        );
    }

    #[test]
    fn cold_full_extent_discard_skips_owner_reads() {
        const BS: usize = 4096;
        const EXTENTS: usize = 30;
        const BLOCKS_PER_EXTENT: usize = 16;
        let options = Options { max_extent_blocks: BLOCKS_PER_EXTENT as u32 };
        let trips = Arc::new(RoundTrips::default());
        let holder =
            DeviceHolder::new(FakeDevice::new(1 << 16, BS as u32).with_round_trips(trips.clone()));
        let bd = BlockDevice::open(holder, options).unwrap();
        let mut data = vec![0u8; BLOCKS_PER_EXTENT * BS];
        for i in 0..EXTENTS {
            data.fill((i as u8).wrapping_add(1));
            bd.write((i * BLOCKS_PER_EXTENT * BS) as u64, &data).unwrap();
            bd.flush().unwrap();
        }
        let next = bd.device().take_when_dropped();
        drop(bd);

        // Reopen fresh so `live_counts` and `owners` are empty (just like a cold VM boot).
        let bd = BlockDevice::open(block_on(next), options).unwrap();
        bd.discard(0, (EXTENTS * BLOCKS_PER_EXTENT * BS) as u64).unwrap();
        let reads_before_flush = trips.reads.count();
        bd.flush().unwrap();
        let flush_reads = trips.reads.count() - reads_before_flush;
        // 30 whole extents discarded: flush only needs to read tree nodes (<= 6), never the 30
        // owner trailers from storage.
        assert!(
            flush_reads <= 10,
            "cold full-extent discard flush issued {flush_reads} reads (expected <= 10, \
             skipping owner trailers for 100%-released extents)"
        );
        // Verify data reads back as zeros and all discarded extents were freed.
        let mut verify = vec![0xffu8; BLOCKS_PER_EXTENT * BS];
        assert_eq!(bd.read(0, &mut verify).unwrap(), verify.len());
        assert!(verify.iter().all(|&b| b == 0));
    }

    #[test]
    fn trim_keeping_preserves_non_keep_cache_during_large_rebuilt_scan() {
        const BS: usize = 4096;
        const FANOUT: usize = 170; // 4096-byte radix node fanout
        const DISCARD_LEAVES: usize = 40;
        const SURVIVE_LEAVES: usize = 12;
        const MAX_CACHED: usize = 16;
        const CHUNKS_PER_COMMIT: usize = 50; // 40 * 50 = 2000 <= 12 * 170 = 2040 distinct chunks
        let options = Options { max_extent_blocks: 64 };
        let trips = Arc::new(RoundTrips::default());
        let holder =
            DeviceHolder::new(FakeDevice::new(1 << 19, BS as u32).with_round_trips(trips.clone()));
        let bd = BlockDevice::open(holder, options).unwrap();
        let total_chunks = (DISCARD_LEAVES + SURVIVE_LEAVES) * FANOUT;
        bd.resize((total_chunks * BS) as u64).unwrap();
        // Write 40 commits, each placing 1 chunk in a distinct discarded leaf and 50 disjoint
        // chunks striped across all 12 surviving leaves. That produces 40 extents spanning both
        // discarded and surviving leaves, 2000 surviving owner checks (~4 SURVIVOR_LOOKUP_BATCH
        // flushes), and `keep` (`rebuilt`) >= 40 > MAX_CACHED (16) while all 12 surviving leaves
        // fit inside MAX_CACHED (16).
        let mut page = vec![0u8; BS];
        let mut next_surv = 0usize;
        for i in 0..DISCARD_LEAVES {
            page.fill((i as u8).wrapping_add(1));
            bd.write((i * FANOUT * BS) as u64, &page).unwrap();
            for _ in 0..CHUNKS_PER_COMMIT {
                let leaf = next_surv % SURVIVE_LEAVES;
                let slot = next_surv / SURVIVE_LEAVES;
                let surv_chunk = (DISCARD_LEAVES + leaf) * FANOUT + slot;
                bd.write((surv_chunk * BS) as u64, &page).unwrap();
                next_surv += 1;
            }
            bd.flush().unwrap();
        }
        // Force any trailing delta-journal entries into the radix tree before reopening cold.
        bd.discard(((DISCARD_LEAVES * FANOUT - 1) * BS) as u64, BS as u64).unwrap();
        bd.flush().unwrap();
        let next = bd.device().take_when_dropped();
        drop(bd);

        let bd = BlockDevice::open(block_on(next), options).unwrap();
        bd.set_max_cached_nodes(MAX_CACHED);
        bd.discard(0, (DISCARD_LEAVES * FANOUT * BS) as u64).unwrap();
        let reads_before_flush = trips.reads.count();
        bd.flush().unwrap();
        let flush_reads = trips.reads.count() - reads_before_flush;
        // Expected reads during flush:
        // - <= 40 discard leaves + top node (collect_changes)
        // - <= 40 owner trailers (1 per partially-surviving extent)
        // - <= 12 surviving leaves (loaded ONCE and kept in the 16-node non-keep cache!)
        // Total <= 94. With `trim_keeping` wiping non-keep nodes to 0 every 512 checks, those 12
        // surviving leaves are re-read ~4x (~130+ reads).
        assert!(
            flush_reads <= 98,
            "trim_keeping thrashed surviving leaf cache during scan_liveness: {flush_reads} reads"
        );
    }

    #[test]
    fn cancelled_discard_and_flush_abort_cleanly() {
        use extent_device::fake_device::Op;

        const BS: usize = 4096;
        // 512 blocks > fanout (170) so the radix tree has height >= 2 and cold walks issue
        // multiple reads across levels.
        const BLOCKS: usize = 512;
        let options = Options { max_extent_blocks: 32 };
        let cancel = Arc::new(AtomicBool::new(false));
        let arm_on_read = Arc::new(AtomicBool::new(false));
        let reads_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut fake = FakeDevice::new(1 << 20, BS as u32);
        {
            let cancel = cancel.clone();
            let arm_on_read = arm_on_read.clone();
            let reads_seen = reads_seen.clone();
            fake.set_op_callback(move |op| {
                if matches!(op, Op::Read) && arm_on_read.load(Ordering::Acquire) {
                    reads_seen.fetch_add(1, Ordering::AcqRel);
                    cancel.store(true, Ordering::Release);
                }
                Ok(())
            });
        }
        let holder = DeviceHolder::new(fake);
        let next = holder.take_when_dropped();
        let bd = BlockDevice::open(holder, options).unwrap();
        let data = vec![0x5au8; BLOCKS * BS];
        bd.write(0, &data).unwrap();
        bd.flush().unwrap();
        drop(bd);

        // Reopen cold so discard and flush must read radix-tree nodes and owner trailers from storage.
        let holder = block_on(next);
        let bd = BlockDevice::open(holder, options).unwrap();

        // 1. Mid-operation cancellation during small discard (<= 64 chunks -> load_chunks_cancellable).
        cancel.store(false, Ordering::Release);
        reads_seen.store(0, Ordering::Release);
        arm_on_read.store(true, Ordering::Release);
        let err = bd.discard_cancellable(0, (8 * BS) as u64, &cancel).unwrap_err();
        assert!(err.is::<Cancelled>(), "expected Cancelled on small discard, got {err:#}");
        assert!(reads_seen.load(Ordering::Acquire) > 0, "should cancel mid-read, not at entry");

        // 2. Mid-operation cancellation during large discard (> 64 chunks -> visit_cancellable).
        let next = bd.device().take_when_dropped();
        drop(bd);
        let holder = block_on(next);
        let bd = BlockDevice::open(holder, options).unwrap();
        cancel.store(false, Ordering::Release);
        reads_seen.store(0, Ordering::Release);
        arm_on_read.store(true, Ordering::Release);
        let err = bd.discard_cancellable(0, (BLOCKS * BS) as u64, &cancel).unwrap_err();
        assert!(err.is::<Cancelled>(), "expected Cancelled on large discard, got {err:#}");
        assert!(reads_seen.load(Ordering::Acquire) > 0, "should cancel mid-visit, not at entry");

        // 3. Stage a write + discard, then cancel mid-flush during cold owner/tree reads.
        arm_on_read.store(false, Ordering::Release);
        cancel.store(false, Ordering::Release);
        bd.write(0, &vec![0xa5u8; 8 * BS]).unwrap();
        bd.discard((16 * BS) as u64, (16 * BS) as u64).unwrap();
        reads_seen.store(0, Ordering::Release);
        arm_on_read.store(true, Ordering::Release);
        let err = bd.flush_cancellable(&cancel).unwrap_err();
        assert!(err.is::<Cancelled>(), "expected Cancelled on mid-flush, got {err:#}");
        assert!(reads_seen.load(Ordering::Acquire) > 0, "should cancel mid-plan, not at entry");
        arm_on_read.store(false, Ordering::Release);
        bd.abort_staged().unwrap();

        let mut got = vec![0u8; BLOCKS * BS];
        assert_eq!(bd.read(0, &mut got).unwrap(), got.len());
        assert_eq!(got, data, "cancelled flush must leave last committed root intact");
    }

    #[test]
    fn memory_tracker_counts_dirty_and_plan_buffers_and_evicts_retained_capacity() {
        const BS: usize = 4096;
        const WRITE_LEN: usize = 2 << 20;
        let tracker = Arc::new(crate::MemoryTracker::new());
        let releases = Arc::new(AtomicUsize::new(0));
        let releases_cb = Arc::clone(&releases);
        tracker.set_on_release(Arc::new(move || {
            releases_cb.fetch_add(1, Ordering::Relaxed);
        }));

        let open_dev = || {
            let dev = FakeDevice::new(4096, BS as u32).calm().with_atomic_commits();
            let bd = BlockDevice::open(DeviceHolder::new(dev), Options::default()).unwrap();
            bd.attach_memory_tracker(Arc::clone(&tracker));
            bd
        };
        let bd1 = open_dev();
        let bd2 = open_dev();

        let data = vec![0x3cu8; WRITE_LEN];
        bd1.write(0, &data).unwrap();
        bd2.write(0, &data).unwrap();
        assert!(
            tracker.held() >= (2 * WRITE_LEN) as u64,
            "expected >= {} held, got {}",
            2 * WRITE_LEN,
            tracker.held()
        );
        assert!(tracker.peak() >= tracker.held());

        // Stage + flush retains reusable scratch buffers under default retain_cap (16 MiB).
        bd1.stage().unwrap();
        bd1.flush().unwrap();
        bd2.flush().unwrap();
        assert!(
            tracker.held() > 0,
            "default retain_cap should keep reusable dirty/plan buffers before eviction"
        );

        // Governor eviction shrinks idle retained buffers across all live BlockDevices and lowers
        // retain_cap so subsequent flushes/aborts release buffers immediately.
        let before_releases = releases.load(Ordering::Relaxed);
        tracker.evict_to(0);
        assert_eq!(tracker.held(), 0, "evict_to(0) must release all idle buffers");
        assert_eq!(tracker.retain_cap(), 0);
        assert!(releases.load(Ordering::Relaxed) > before_releases);

        // With retain_cap == 0, staging + aborting releases dirty/plan buffers immediately.
        bd1.write(0, &data).unwrap();
        assert!(tracker.held() >= WRITE_LEN as u64);
        bd1.stage().unwrap();
        bd1.abort_staged().unwrap();
        assert_eq!(tracker.held(), 0, "abort_staged under retain_cap=0 must release all buffers");

        // Flushing under retain_cap == 0 must also drop reusable buffers rather than pinning 16 MiB.
        bd1.write(0, &data).unwrap();
        assert!(tracker.held() >= WRITE_LEN as u64);
        bd1.flush().unwrap();
        assert_eq!(tracker.held(), 0, "flush under retain_cap=0 must release all buffers");

        // Unflushed dirty data released on Drop must also zero out the tracker.
        bd2.write(0, &data).unwrap();
        assert!(tracker.held() >= WRITE_LEN as u64);
        drop(bd1);
        drop(bd2);
        assert_eq!(tracker.held(), 0, "dropping BlockDevices must release all tracked bytes");
    }
}
