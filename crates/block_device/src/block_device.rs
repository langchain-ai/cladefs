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
//! until the next read or fetch reaching it maps it again, and is counted
//! ([`BlockDevice::map_failures`]): the window is never given up on for good (board 8549).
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
use futures::executor::block_on;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::ops::{Deref, DerefMut, Range};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use storage_device::{Device, DeviceHolder, ExtentId, MAX_ROOT};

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
    /// The durable tree root before the first `stage()` in this batch.
    base_root: TreeRoot,
    /// The durable delta journal before the first `stage()` in this batch, restored by
    /// `abort_staged()` (block device v3).
    base_journal: Vec<JournalEntry>,
    /// The `mint` watermark of the durable root before the first `stage()` in this batch, used to
    /// cap staged sequence advancement within `MAX_STAGED_SPAN` so crash recovery never skips
    /// staged orphans (review 265 finding 1460).
    base_minted: u64,
    /// Extents minted and written during this staged batch (never referenced by `base_root`).
    extents: BTreeSet<ExtentId>,
    /// Extents from `base_root` (or staged extents whose immediate free failed) left unreferenced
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
    /// Minimum block-device format version (`2` or `3`) allowed for future root/node writes:
    /// initialized from the committed root on recovery so an image that already wrote v3 metadata
    /// can never downgrade its root header back to v2 (review 453 #2894).
    min_write_version: u32,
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
    /// How many times mapping the window failed.
    map_failures: AtomicU64,
}

/// Lease keeping `ReclaimState::active_runs > 0` while a caller opens, maps, or reads extents
/// returned by [`BlockDevice::runs_async_pinned`] or [`BlockDevice::try_runs_cached_pinned`],
/// preventing concurrent flushes from freeing those extents mid-read (review 389 #2353, review 393
/// #2373, #2377, #2381). Dropping releases the lease in O(1) without blocking demand workers on
/// reclamation; callers trigger [`BlockDevice::reclaim_deferred_dying`] off the critical path when
/// [`BlockDevice::has_deferred_dying`] is `true`.
pub struct PinnedRuns {
    blocks: Arc<BlockDevice>,
}

impl Drop for PinnedRuns {
    fn drop(&mut self) {
        let mut reclaim = self.blocks.reclaim.lock().unwrap_or_else(|e| e.into_inner());
        reclaim.active_runs = reclaim.active_runs.saturating_sub(1);
    }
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
    Tree { plan: &'a Plan, capacity: Option<u64> },
    Journal { plan: &'a crate::pages::JournalPlan },
}

/// Block-device format version to write on `device` according to its bucket's storage ratchet.
/// Devices that do not expose a bucket ratchet fall back conservatively to `OLDEST_STORAGE` (v2).
fn format_version(device: &dyn Device) -> u32 {
    let storage = device.storage_version().unwrap_or(formats::gates::OLDEST_STORAGE);
    format::format_for_storage(storage)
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
        let (fetched, map_failures) = (AtomicU64::new(0), AtomicU64::new(0));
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
            map_failures,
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
            min_write_version: 2,
        })
    }

    /// What `device` holds, its root's dying extents and what a crash left freed, and the root
    /// made if it was empty.
    async fn recover(device: &dyn Device) -> Result<(Inner, ReclaimState), Error> {
        let block_size = device.block_size() as usize;
        format::check_block_size(block_size)?;
        let decoded = Root::decode_with_version(&device.root().await.context("reading the root")?)?;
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
            min_write_version: 2,
        };
        let mut reclaim = ReclaimState::default();
        let Some((root_version, root)) = decoded else {
            let version = format_version(device);
            inner.min_write_version = version;
            let made = Root { minted: inner.mint, ..Root::default() };
            let encoded = made.encode_as(version)?;
            device.commit_root(&encoded).await.context("making the block device")?;
            return Ok((inner, reclaim));
        };
        if let Some(storage) = device.storage_version() {
            let allowed = format::format_for_storage(storage);
            ensure!(
                root_version <= allowed,
                "block device root format v{root_version} exceeds bucket storage gate {storage} \
                 (allows v{allowed})"
            );
        }
        inner.min_write_version = root_version;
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

    /// Async variant of [`BlockDevice::close`] (board 15939). Refuses mapped devices because
    /// synchronous [`Window::map`] callbacks cannot run inside an async executor (review 514 #3282).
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
            let reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
                let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                if reclaim.active_runs == 0 {
                    std::mem::take(&mut reclaim.dying)
                } else {
                    Vec::new()
                }
            };
            if !dying.is_empty() {
                let failed = free(&**self.device, &dying).await;
                if !failed.is_empty() {
                    self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).dying.extend(failed);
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
            let reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
    /// them again, and is logged and counted ([`BlockDevice::map_failures`]): the window stays, as
    /// pages held, fetched, read it in place (TASK-553), and no failure gives it up on for good
    /// (board 8549).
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
                self.map_failures.fetch_add(1, Ordering::Relaxed);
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

    /// How many times mapping the window failed: each left what it was for read from the extent
    /// device until mapped again.
    pub fn map_failures(&self) -> u64 {
        self.map_failures.load(Ordering::Relaxed)
    }

    /// Gives back a page fetched ([`BlockDevice::fetch`]).
    pub fn unfetch(&self) {
        let mut inner = self.inner.lock_sync();
        inner.fetches = inner.fetches.checked_sub(1).expect("a page fetched");
        // Once the last fetched pointer is released on a mapped device, refresh any stale window
        // chunks and free deferred dying extents that were held back while `fetches > 0`
        // (board 15081).
        let ready = {
            let reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
        struct ActiveRunsGuard<'a>(&'a BlockDevice);
        impl Drop for ActiveRunsGuard<'_> {
            fn drop(&mut self) {
                let mut reclaim = self.0.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_sub(1);
            }
        }
        let (total_len, unresolved, runs, _guard) = {
            let mut inner = self.lock_async().await?;
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            let plan = inner.pages.plan_unlocked_read(offset, buf, epoch);
            let Some(runs) = plan.runs else {
                return Ok(plan.total_len);
            };
            {
                let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_add(1);
            }
            (plan.total_len, plan.unresolved, runs, ActiveRunsGuard(self))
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
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!("the runs of {len} bytes at {offset}, not whole blocks of {block_size}");
        }
        let Some(end) = offset.checked_add(len) else {
            bail!("the runs of {len} bytes at {offset}, past u64::MAX");
        };
        let Some(mut inner) = self.inner.try_lock() else {
            return Ok(None);
        };
        if let Some(failed) = &inner.failed {
            bail!(Failed(failed.clone()));
        }
        let chunks = offset / block_size..end / block_size;
        let Some(runs) = inner.pages.try_runs_cached(chunks) else {
            return Ok(None);
        };
        let bytes = |chunks: Range<u64>| chunks.start * block_size..chunks.end * block_size;
        Ok(Some(runs.into_iter().map(|(chunks, contents)| (bytes(chunks), contents)).collect()))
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
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!("the runs of {len} bytes at {offset}, not whole blocks of {block_size}");
        }
        let Some(end) = offset.checked_add(len) else {
            bail!("the runs of {len} bytes at {offset}, past u64::MAX");
        };
        let chunks = offset / block_size..end / block_size;
        let bytes = |chunks: Range<u64>| chunks.start * block_size..chunks.end * block_size;
        let (cached_or_snapshot, epoch, lease) = {
            let mut inner = self.lock()?;
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            {
                let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_add(1);
            }
            let lease = PinnedRuns { blocks: Arc::clone(self) };
            if let Some(runs) = inner.pages.try_runs_cached(chunks.clone()) {
                (Ok(runs), epoch, lease)
            } else {
                let snapshot = inner.pages.snapshot_tree_for(chunks.clone(), epoch);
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
        let extents =
            runs.into_iter().map(|(chunks, contents)| (bytes(chunks), contents)).collect();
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
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!("the runs of {len} bytes at {offset}, not whole blocks of {block_size}");
        }
        let Some(end) = offset.checked_add(len) else {
            bail!("the runs of {len} bytes at {offset}, past u64::MAX");
        };
        let Some(mut inner) = self.inner.try_lock() else {
            return Ok(None);
        };
        if let Some(failed) = &inner.failed {
            bail!(Failed(failed.clone()));
        }
        let chunks = offset / block_size..end / block_size;
        let Some(runs) = inner.pages.try_runs_cached(chunks) else {
            return Ok(None);
        };
        let epoch = self.tree_epoch.load(Ordering::Acquire);
        {
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            reclaim.active_runs = reclaim.active_runs.saturating_add(1);
        }
        let lease = PinnedRuns { blocks: Arc::clone(self) };
        let bytes = |chunks: Range<u64>| chunks.start * block_size..chunks.end * block_size;
        let extents =
            runs.into_iter().map(|(chunks, contents)| (bytes(chunks), contents)).collect();
        Ok(Some((extents, epoch, lease)))
    }

    /// Acquires a [`PinnedRuns`] lease without scanning runs, deferring reclamation of dying
    /// extents (`maybe_free_dying*`) until the lease is dropped (board 16110).
    pub fn pin_runs(self: &Arc<Self>) -> PinnedRuns {
        let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
        reclaim.active_runs = reclaim.active_runs.saturating_add(1);
        PinnedRuns { blocks: Arc::clone(self) }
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
        let reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
        if reclaim.failed
            || reclaim.dying.is_empty()
            || (!reclaim.list_present && reclaim.dying.len() < DYING_KEPT)
        {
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
        let reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
                    let mut reclaim = self.blocks.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
                let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
                let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
            inner.pages.merge_loaded_nodes(loaded);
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
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!("the runs of {len} bytes at {offset}, not whole blocks of {block_size}");
        }
        let Some(end) = offset.checked_add(len) else {
            bail!("the runs of {len} bytes at {offset}, past u64::MAX");
        };
        let chunks = offset / block_size..end / block_size;
        let bytes = |chunks: Range<u64>| chunks.start * block_size..chunks.end * block_size;
        let (cached_or_snapshot, epoch, lease) = {
            let mut inner = self.lock_async().await?;
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            {
                let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_add(1);
            }
            let lease = PinnedRuns { blocks: Arc::clone(self) };
            if let Some(runs) = inner.pages.try_runs_cached(chunks.clone()) {
                (Ok(runs), epoch, lease)
            } else {
                let snapshot = inner.pages.snapshot_tree_for(chunks.clone(), epoch);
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
        let extents =
            runs.into_iter().map(|(chunks, contents)| (bytes(chunks), contents)).collect();
        Ok((extents, epoch, lease))
    }

    /// Variant of [`BlockDevice::runs_async`] that checks `should_continue` before each radix-tree
    /// level read and returns `Ok(None)` if aborted early, or `Ok(Some((extents, tree_blocks_read)))`.
    pub async fn runs_async_checked(
        &self,
        offset: u64,
        len: u64,
        should_continue: impl FnMut() -> bool,
    ) -> Result<Option<(Extents, usize)>, Error> {
        let block_size = self.block_size();
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!("the runs of {len} bytes at {offset}, not whole blocks of {block_size}");
        }
        let Some(end) = offset.checked_add(len) else {
            bail!("the runs of {len} bytes at {offset}, past u64::MAX");
        };
        let chunks = offset / block_size..end / block_size;
        let bytes = |chunks: Range<u64>| chunks.start * block_size..chunks.end * block_size;
        let snapshot = {
            let mut inner = self.lock_async().await?;
            if let Some(runs) = inner.pages.try_runs_cached(chunks.clone()) {
                return Ok(Some((
                    runs.into_iter().map(|(chunks, contents)| (bytes(chunks), contents)).collect(),
                    0,
                )));
            }
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            let snapshot = inner.pages.snapshot_tree_for(chunks.clone(), epoch);
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            reclaim.active_runs = reclaim.active_runs.saturating_add(1);
            snapshot
        };
        struct ActiveRunsGuard<'a>(&'a BlockDevice);
        impl Drop for ActiveRunsGuard<'_> {
            fn drop(&mut self) {
                let mut reclaim = self.0.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_sub(1);
            }
        }
        let _guard = ActiveRunsGuard(self);
        let res = snapshot.runs_checked(&**self.device, chunks, should_continue).await;
        match res {
            Ok(Some((runs, loaded, blocks_read))) => {
                self.try_merge_loaded(loaded);
                Ok(Some((
                    runs.into_iter().map(|(chunks, contents)| (bytes(chunks), contents)).collect(),
                    blocks_read,
                )))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(err),
        }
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
        let block_size = self.block_size();
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!("the runs of {len} bytes at {offset}, not whole blocks of {block_size}");
        }
        let Some(end) = offset.checked_add(len) else {
            bail!("the runs of {len} bytes at {offset}, past u64::MAX");
        };
        let chunks = offset / block_size..end / block_size;
        let bytes = |chunks: Range<u64>| chunks.start * block_size..chunks.end * block_size;
        let snapshot = {
            let mut inner = self.lock_async().await?;
            if let Some(runs) = inner.pages.try_runs_cached(chunks.clone()) {
                return Ok(Some(
                    runs.into_iter().map(|(chunks, contents)| (bytes(chunks), contents)).collect(),
                ));
            }
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            let snapshot = inner.pages.snapshot_tree_for(chunks.clone(), epoch);
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            reclaim.active_runs = reclaim.active_runs.saturating_add(1);
            snapshot
        };
        struct ActiveRunsGuard<'a>(&'a BlockDevice);
        impl Drop for ActiveRunsGuard<'_> {
            fn drop(&mut self) {
                let mut reclaim = self.0.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_sub(1);
            }
        }
        let _guard = ActiveRunsGuard(self);
        let res = snapshot.runs_with(chunks, read_node).await;
        match res {
            Ok(Some((runs, loaded))) => {
                self.try_merge_loaded(loaded);
                Ok(Some(
                    runs.into_iter().map(|(chunks, contents)| (bytes(chunks), contents)).collect(),
                ))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(err),
        }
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
        let snapshot = {
            let inner = self.lock_async().await?;
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            let snapshot = inner.pages.snapshot_tree_root(epoch);
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            reclaim.active_runs = reclaim.active_runs.saturating_add(1);
            snapshot
        };
        struct ActiveRunsGuard<'a>(&'a BlockDevice);
        impl Drop for ActiveRunsGuard<'_> {
            fn drop(&mut self) {
                let mut reclaim = self.0.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_sub(1);
            }
        }
        let _guard = ActiveRunsGuard(self);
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
        let snapshot = {
            let inner = self.lock_async().await?;
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            let snapshot = inner.pages.snapshot_tree_root(epoch);
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            reclaim.active_runs = reclaim.active_runs.saturating_add(1);
            snapshot
        };
        struct ActiveRunsGuard<'a>(&'a BlockDevice);
        impl Drop for ActiveRunsGuard<'_> {
            fn drop(&mut self) {
                let mut reclaim = self.0.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_sub(1);
            }
        }
        let _guard = ActiveRunsGuard(self);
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
        let snapshot = {
            let inner = self.lock_async().await?;
            let epoch = self.tree_epoch.load(Ordering::Acquire);
            let snapshot = inner.pages.snapshot_tree_root(epoch);
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            reclaim.active_runs = reclaim.active_runs.saturating_add(1);
            snapshot
        };
        struct ActiveRunsGuard<'a>(&'a BlockDevice);
        impl Drop for ActiveRunsGuard<'_> {
            fn drop(&mut self) {
                let mut reclaim = self.0.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                reclaim.active_runs = reclaim.active_runs.saturating_sub(1);
            }
        }
        let _guard = ActiveRunsGuard(self);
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
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!(
                "the populated ranges of {len} bytes at {offset}, not whole blocks of {block_size}"
            );
        }
        let Some(end) = offset.checked_add(len) else {
            bail!("the populated ranges of {len} bytes at {offset}, past u64::MAX");
        };
        let mut inner = self.lock()?;
        let chunks = offset / block_size..end / block_size;
        let ranges = block_on(inner.pages.populated_ranges(&**self.device, chunks))?;
        let bytes = |chunks: Range<u64>| chunks.start * block_size..chunks.end * block_size;
        Ok(ranges.into_iter().map(|(chunks, has_data)| (bytes(chunks), has_data)).collect())
    }

    /// Discards the `len` bytes at `offset`, whole blocks: they read as zeros, and the next flush
    /// stores nothing for them (TASK-456.2).
    pub fn discard(&self, offset: u64, len: u64) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let block_size = self.block_size();
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!("discarding {len} bytes at {offset}, not whole blocks of {block_size}");
        }
        let mut inner = self.lock()?;
        let chunks = offset / block_size..(offset + len) / block_size;
        block_on(inner.pages.discard(&**self.device, chunks))
    }

    /// Async variant of [`BlockDevice::discard`] (board 15939).
    pub async fn discard_async(&self, offset: u64, len: u64) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let block_size = self.block_size();
        if !offset.is_multiple_of(block_size) || !len.is_multiple_of(block_size) {
            bail!("discarding {len} bytes at {offset}, not whole blocks of {block_size}");
        }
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

    /// Async variant of [`BlockDevice::resize`] (board 15939).
    pub async fn resize_async(&self, size: u64) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let mut inner = self.lock_async().await?;
        inner.pages.resize(&**self.device, size).await
    }

    /// The contents' bytes, as written.
    pub fn size(&self) -> Result<u64, Error> {
        Ok(self.lock()?.pages.size())
    }

    /// Async variant of [`BlockDevice::size`] (board 15939).
    pub async fn size_async(&self) -> Result<u64, Error> {
        Ok(self.lock_async().await?.pages.size())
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
        let async_free_ns = self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).async_free_ns;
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
    }

    /// Bounds the number of committed radix-tree nodes cached in memory for this device.
    /// Useful for read-mostly/forked VM memory cells that fault each leaf node once into a
    /// Firecracker VMA and would otherwise duplicate megabytes of immutable base snapshot tree
    /// nodes across hundreds of sibling VMs.
    pub fn set_max_cached_nodes(&self, max_nodes: usize) {
        let mut inner = self.inner.lock_sync();
        inner.max_cached_nodes = max_nodes;
        inner.pages.set_max_nodes(max_nodes);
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
        let (cell, mut next) = (device.cell(), inner.mint);
        let mint = || {
            let seq = next;
            next = next
                .checked_add(1)
                .filter(|&n| n < u64::MAX)
                .context("extent sequence space exhausted")?;
            Ok(ExtentId::new(cell, seq))
        };
        let version = format_version(device).max(inner.min_write_version);
        let plan = inner.pages.plan(device, mint, self.options.max_extent_blocks, version).await?;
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
                self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).dying.extend(failed);
            }
            return Err(error.context("staging the block device"));
        }
        let staged = inner.staged.get_or_insert_with(|| Staged {
            base_root: inner.pages.root(),
            base_journal: inner.pages.journal(),
            base_minted,
            extents: BTreeSet::new(),
            dead: Vec::new(),
        });
        staged.extents.extend(plan.extents());
        // Extents minted during this staged batch were never referenced by the durable `base_root`
        // and can be freed as soon as a later stage replaces them — unless an unlocked `runs_async`
        // snapshot may still be traversing them, in which case defer them until `flush()` or
        // `abort_staged()` (review 387 finding 2326).
        let active_runs = self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).active_runs;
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
        self.tree_epoch.fetch_add(1, Ordering::Release);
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
                let active_runs =
                    self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).active_runs;
                if active_runs > 0 {
                    // Defer freeing while an unlocked `runs_async` snapshot may still be reading
                    // staged tree nodes (review 387 finding 2326).
                    self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).dying.extend(extents);
                } else {
                    let failed = free(device, &extents).await;
                    if !failed.is_empty() {
                        self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).dying.extend(failed);
                    }
                    // Best-effort flush of staged-extent frees; unreferenced extents stay reclaimable by GC.
                    let _ = device.flush().await;
                }
            }
            inner.pages = Pages::open(block_size, &staged.base_root, &staged.base_journal)
                .context("restoring the committed tree after aborting staged changes")?;
            inner.pages.set_sparse_denom(inner.sparse_denom);
            inner.pages.set_max_nodes(inner.max_cached_nodes);
            self.tree_epoch.fetch_add(1, Ordering::Release);
        } else if inner.pages.changed() {
            let base_root = inner.pages.root();
            let base_journal = inner.pages.journal();
            inner.pages = Pages::open(block_size, &base_root, &base_journal)
                .context("restoring the committed tree after aborting uncommitted changes")?;
            inner.pages.set_sparse_denom(inner.sparse_denom);
            inner.pages.set_max_nodes(inner.max_cached_nodes);
            self.tree_epoch.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    /// Commits what changed since the last flush (including any batches written via
    /// [`BlockDevice::stage`]), durably, under a single root commit: nothing if nothing did.
    pub fn flush(&self) -> Result<(), Error> {
        self.flush_inner_sync(None)
    }

    /// Async variant of [`BlockDevice::flush`] for non-blocking executors (`wasm32`, board 15939).
    pub async fn flush_async(&self) -> Result<(), Error> {
        self.flush_inner_async(None).await
    }

    /// Like [`BlockDevice::flush`], atomically committing a new cell `capacity` alongside the new
    /// block-device root in the same extent-store commit (board 15661, hotbed review 429 #2689).
    pub fn flush_with_capacity(&self, capacity: u64) -> Result<(), Error> {
        self.flush_inner_sync(Some(capacity))
    }

    /// Async variant of [`BlockDevice::flush_with_capacity`] (board 15939).
    pub async fn flush_with_capacity_async(&self, capacity: u64) -> Result<(), Error> {
        self.flush_inner_async(Some(capacity)).await
    }

    fn flush_inner_sync(&self, capacity: Option<u64>) -> Result<(), Error> {
        ensure!(!self.read_only, "block device is read-only");
        let mut inner = self.lock()?;
        let inner = &mut *inner;
        if !block_on(self.flush_commit_async(inner, capacity))? {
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
        if !self.flush_commit_async(inner, capacity).await? {
            return Ok(());
        }
        self.maybe_free_dying_async(inner).await;
        Ok(())
    }

    fn flush_needs_refresh(&self, inner: &Inner) -> bool {
        let dying_ready = {
            let reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
    ) -> Result<bool, Error> {
        // Reclaim any dying batch deferred while earlier `runs_async` snapshots were active
        // before returning early on a clean flush or checking `MAX_LISTED` (review 387 #2328).
        self.maybe_free_dying_async(inner).await;
        let changed = inner.pages.changed();
        if !changed && inner.staged.is_none() && capacity.is_none() {
            return Ok(false);
        }
        let device = &**self.device;
        let version = format_version(device).max(inner.min_write_version);
        let t_plan = crate::Timer::start();
        let mut applied_journal = false;
        if !changed && inner.staged.is_none() && (version >= 3 || inner.pages.journal().is_empty())
        {
            // Capacity-only commit on an otherwise clean device: preserve both the committed
            // radix tree and any committed delta journal without writing new extents (review 452
            // #2892).
            let current_root = inner.pages.root();
            let current_journal = inner.pages.journal();
            let empty = inner.pages.empty_plan(version);
            inner.flush_stats.flushes += 1;
            self.commit_root_inner_async(
                inner,
                &current_root,
                &current_journal,
                &[],
                version,
                CommitPayload::Tree { plan: &empty, capacity },
            )
            .await
            .context("flushing the block device")?;
            inner.min_write_version = inner.min_write_version.max(version);
            applied_journal = true;
        } else if changed && inner.staged.is_none() && capacity.is_none() {
            let (cell, mut next) = (device.cell(), inner.mint);
            let mint = || {
                let seq = next;
                next = next
                    .checked_add(1)
                    .filter(|&n| n < u64::MAX)
                    .context("extent sequence space exhausted")?;
                Ok(ExtentId::new(cell, seq))
            };
            let jplan = inner.pages.plan_journal(mint, self.options.max_extent_blocks, version);
            inner.mint = next;
            if let Some(jplan) = jplan? {
                let plan_ns = t_plan.elapsed_ns();
                inner.flush_stats.flushes += 1;
                inner.flush_stats.journal_flushes += 1;
                inner.flush_stats.plan_rest_ns += plan_ns;
                self.commit_journal_root_async(inner, &jplan, version)
                    .await
                    .context("flushing the block device")?;
                inner.min_write_version = inner.min_write_version.max(version);
                let t_apply = crate::Timer::start();
                inner.pages.apply_journal(jplan);
                self.tree_epoch.fetch_add(1, Ordering::Release);
                inner.flush_stats.apply_ns += t_apply.elapsed_ns();
                applied_journal = true;
            }
        }
        if !applied_journal {
            let mut plan = if changed || !inner.pages.journal().is_empty() {
                let (cell, mut next) = (device.cell(), inner.mint);
                let mint = || {
                    let seq = next;
                    next = next
                        .checked_add(1)
                        .filter(|&n| n < u64::MAX)
                        .context("extent sequence space exhausted")?;
                    Ok(ExtentId::new(cell, seq))
                };
                let plan =
                    inner.pages.plan(device, mint, self.options.max_extent_blocks, version).await;
                // What it minted is spent, whatever came of it.
                inner.mint = next;
                plan?
            } else {
                inner.pages.empty_plan(version)
            };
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
                .commit_root_async(inner, &plan, version, capacity)
                .await
                .context("flushing the block device")
            {
                inner.staged = staged;
                return Err(err);
            }
            inner.min_write_version = inner.min_write_version.max(version);
            if changed || !inner.pages.journal().is_empty() {
                let t_apply = crate::Timer::start();
                inner.pages.apply(plan);
                self.tree_epoch.fetch_add(1, Ordering::Release);
                inner.flush_stats.apply_ns += t_apply.elapsed_ns();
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
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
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
            self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).dying.extend(failed);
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
        version: u32,
        capacity: Option<u64>,
    ) -> Result<(), Error> {
        self.commit_root_inner_async(
            inner,
            &plan.root,
            &[],
            &plan.dead,
            version,
            CommitPayload::Tree { plan, capacity },
        )
        .await
    }

    /// Commits a v3 root carrying `jplan`'s delta-journal extent and updated journal list.
    async fn commit_journal_root_async(
        &self,
        inner: &mut Inner,
        jplan: &crate::pages::JournalPlan,
        version: u32,
    ) -> Result<(), Error> {
        self.commit_root_inner_async(
            inner,
            &jplan.root,
            &jplan.next_journal,
            &jplan.dead,
            version,
            CommitPayload::Journal { plan: jplan },
        )
        .await
    }

    async fn commit_root_inner_async(
        &self,
        inner: &mut Inner,
        tree: &TreeRoot,
        journal: &[JournalEntry],
        plan_dead: &[ExtentId],
        version: u32,
        payload: CommitPayload<'_>,
    ) -> Result<(), Error> {
        let device = &**self.device;
        // The last root's list among them: the root this commits names it not.
        let (carried, in_flight_freeing) = {
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            let carried = std::mem::take(&mut reclaim.dying);
            let freeing: Vec<_> =
                reclaim.freeing_batches.values().flat_map(|b| b.iter().copied()).collect();
            (carried, freeing)
        };
        let carried_lists = std::mem::take(&mut inner.dying_lists);
        let named = inner.list.take();
        let next_dying: Vec<_> = carried
            .iter()
            .copied()
            .chain(carried_lists.iter().copied())
            .chain(named)
            .chain(plan_dead.iter().copied())
            .collect();
        let root_dying: Vec<_> =
            next_dying.iter().copied().chain(in_flight_freeing.iter().copied()).collect();
        // More than a list holds, which no root read back may name (board 8549): nothing written.
        if root_dying.len() as u64 > MAX_LISTED {
            self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).dying.extend(carried);
            (inner.dying_lists, inner.list) = (carried_lists, named);
            bail!("{} extents dying, past the {MAX_LISTED} a list holds", root_dying.len());
        }
        let mut root = Root {
            dying: root_dying.clone(),
            tree: tree.clone(),
            journal: journal.to_vec(),
            ..Root::default()
        };
        // Too many dying extents for the root, listed in an extent of their own, written with it.
        let mut list = None;
        if root_dying.len() > DYING_KEPT {
            let Some(next_mint) = inner.mint.checked_add(1).filter(|&n| n < u64::MAX) else {
                // Restore pending reclamation state before failing on sequence exhaustion
                // (review 310 finding 1813, review 452 finding 2889).
                self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).dying.extend(carried);
                (inner.dying_lists, inner.list) = (carried_lists, named);
                bail!("extent sequence space exhausted");
            };
            let extent = ExtentId::new(device.cell(), inner.mint);
            inner.mint = next_mint;
            (root.dying, root.dying_list) = (Vec::new(), Some((extent, root_dying.len() as u64)));
            list = Some((extent, format::encode_list(&root_dying, device.block_size() as usize)));
        }
        root.minted = inner.mint;
        let encoded = match root.encode_as(version) {
            Ok(encoded) => encoded,
            Err(error) => {
                self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).dying.extend(carried);
                (inner.dying_lists, inner.list) = (carried_lists, named);
                return Err(error);
            }
        };
        let t_write = crate::Timer::start();
        // Cancellation guard (review 514 #3281): if an async `flush_async()` future is dropped
        // mid-commit, mark the block device failed and restore pending reclamation state so a
        // later operation never observes stale in-memory pages or leaked dying extents.
        struct CommitCancelGuard<'a> {
            device: &'a BlockDevice,
            inner: Option<&'a mut Inner>,
            carried: Vec<ExtentId>,
            carried_lists: Vec<ExtentId>,
            named: Option<ExtentId>,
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
                    inner.dying_lists.extend(std::mem::take(&mut self.carried_lists));
                    if let Some(ext) = self.named.take() {
                        inner.dying_lists.push(ext);
                    }
                }
                self.device.failed.store(true, Ordering::Release);
                self.device.tree_epoch.fetch_add(1, Ordering::Release);
                {
                    let mut reclaim = self.device.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                    reclaim.failed = true;
                    reclaim.dying.extend(std::mem::take(&mut self.carried));
                }
            }
        }
        let mut guard = CommitCancelGuard {
            device: self,
            inner: Some(inner),
            carried,
            carried_lists,
            named,
            armed: true,
        };
        let written = async {
            if let Some((extent, bytes)) = &list {
                let listed = device
                    .write_slices_with_opts(
                        *extent,
                        0,
                        &[bytes.as_slice()],
                        storage_device::WriteOptions::default(),
                    )
                    .await;
                listed.context("writing the dying extents' list").map_err(Failure::Writing)?;
            }
            match payload {
                CommitPayload::Tree { plan, capacity } => {
                    plan.write_with_capacity(device, Some(&encoded), capacity).await
                }
                CommitPayload::Journal { plan } => plan.write(device, &encoded).await,
            }
        }
        .await;
        guard.armed = false;
        let carried = std::mem::take(&mut guard.carried);
        let carried_lists = std::mem::take(&mut guard.carried_lists);
        let named = guard.named.take();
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
                {
                    let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
                    reclaim.dying.extend(carried);
                    reclaim.dying.extend(failed);
                }
                (inner.dying_lists, inner.list) = (carried_lists, named);
                return Err(error);
            }
            Err(Failure::Committing(error)) => {
                let error = error.context("committing the block device's root");
                inner.failed = Some(format!("{error:#}"));
                self.failed.store(true, Ordering::Release);
                self.tree_epoch.fetch_add(1, Ordering::Release);
                self.reclaim.lock().unwrap_or_else(|e| e.into_inner()).failed = true;
                return Err(error);
            }
        }
        inner.list = list.map(|(extent, _)| extent);
        // Install dying list metadata synchronously with zero `.await` points after `written`
        // succeeds so the caller immediately installs the committed page tree before yielding to
        // reclamation (review 522 #3348).
        if self.window.is_none() {
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            reclaim.list_present = inner.list.is_some();
            reclaim.dying.extend(next_dying);
        } else {
            inner.dying_lists.extend(carried_lists);
            inner.dying_lists.extend(named);
            let mut reclaim = self.reclaim.lock().unwrap_or_else(|e| e.into_inner());
            reclaim.list_present = inner.list.is_some();
            reclaim.dying.extend(carried);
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
    use crate::window::Contents;
    use std::sync::atomic::AtomicU64;
    use storage_device::fake_device::{FakeDevice, Op};

    const BLOCK: usize = 512;

    /// The runs of the contents as of the last flush: their blocks' extents, zeros where they were
    /// discarded, nothing past their end; what was written since is not among them (TASK-456.3).
    #[test]
    fn runs_say_what_the_last_flush_holds() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        blocks.write(0, &vec![1; BLOCK * 8]).unwrap();
        blocks.discard(2 * BLOCK as u64, 2 * BLOCK as u64).unwrap();
        blocks.flush().unwrap();
        blocks.write(0, &vec![2; BLOCK]).unwrap();
        let block = BLOCK as u64;
        let runs = blocks.runs(0, 10 * block).unwrap();
        let shape: Vec<_> = (runs.iter())
            .map(|(range, contents)| {
                (range.clone(), contents.map(|c| matches!(c, Contents::Zeros)))
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                (0..2 * block, Some(false)),
                (2 * block..4 * block, Some(true)),
                (4 * block..8 * block, Some(false)),
                (8 * block..10 * block, None),
            ]
        );
        // The flushed bytes, not those written since.
        let Some(Contents::Extent { extent, offset }) = runs[0].1 else { panic!("an extent") };
        let device = blocks.device();
        let mut buffer = block_on(device.allocate_buffer(BLOCK));
        block_on(device.read(extent, offset, buffer.as_mut())).unwrap();
        let mut bytes = vec![0; BLOCK];
        buffer.as_ref().copy_to_slice(&mut bytes);
        assert_eq!(bytes, vec![1; BLOCK]);
        let unaligned = blocks.runs(1, block).unwrap_err().to_string();
        assert_eq!(unaligned, "the runs of 512 bytes at 1, not whole blocks of 512");
    }

    /// A block device's opening reads its root and none of its tree; a read of a page reads the
    /// nodes on its path and the page, and the device holds those nodes alone (TASK-440).
    #[test]
    fn an_opening_reads_no_tree_and_a_read_one_path() {
        let mut device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let reads = Arc::new(AtomicU64::new(0));
        let counted = reads.clone();
        device.set_op_callback(move |op| {
            if matches!(op, Op::Read) {
                counted.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        });
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        blocks.write(0, &vec![3; BLOCK * 401]).unwrap();
        blocks.flush().unwrap();

        let before = reads.load(Ordering::Relaxed);
        let (mut inner, _reclaim) = block_on(BlockDevice::recover(&***blocks.device())).unwrap();
        // The root, which the fake device counts as a read, alone.
        assert_eq!(reads.load(Ordering::Relaxed) - before, 1, "reads at the opening");
        assert_eq!((inner.pages.root().height, inner.pages.nodes_held()), (3, 0));
        let mut page = vec![0; BLOCK];
        block_on(inner.pages.read(&***blocks.device(), BLOCK as u64 * 250, &mut page)).unwrap();
        assert_eq!(page, vec![3; BLOCK]);
        assert_eq!(reads.load(Ordering::Relaxed) - before, 1 + 4, "reads of one page");
        assert_eq!(inner.pages.nodes_held(), 3);
    }

    /// Repeated small overwrites to recently written extents serve owner trailers from cache
    /// without reading them back from the device on every commit.
    #[test]
    fn repeated_flushes_hit_cached_owners_with_zero_reads() {
        let mut device = FakeDevice::new(1 << 20, BLOCK as u32).calm().with_storage_version(3);
        let reads = Arc::new(AtomicU64::new(0));
        let counted = reads.clone();
        device.set_op_callback(move |op| {
            if matches!(op, Op::Read) {
                counted.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        });
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        blocks.write(0, &vec![1u8; BLOCK * 16]).unwrap();
        blocks.flush().unwrap();

        let before = reads.load(Ordering::Relaxed);
        for round in 2u8..12 {
            // Overwrite the same 2 blocks repeatedly; previous extents become dead or stay live
            // without going sparse, so cached owners must avoid any device read.
            blocks.write(0, &vec![round; BLOCK * 2]).unwrap();
            blocks.flush().unwrap();
        }
        assert_eq!(
            reads.load(Ordering::Relaxed) - before,
            0,
            "unexpected owner reads during flush"
        );
        let mut got = vec![0u8; BLOCK * 2];
        blocks.read(0, &mut got).unwrap();
        assert_eq!(got, vec![11u8; BLOCK * 2]);
    }

    /// Data chunks and radix-tree nodes live in separate extents so unrelated updates do not push
    /// small data extents below 50% live; reopening cold still computes live counts accurately and
    /// triggers sparse compaction once live blocks drop below 50%, and small discards clear blocks.
    #[test]
    fn split_data_and_node_extents_and_live_counts_across_reopen() {
        let mut device = FakeDevice::new(1 << 20, BLOCK as u32).calm().with_storage_version(3);
        let reads = Arc::new(AtomicU64::new(0));
        let counted = reads.clone();
        device.set_op_callback(move |op| {
            if matches!(op, Op::Read) {
                counted.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        });
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        blocks.write(0, &vec![1u8; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();

        // An unrelated write replaces only the radix-tree nodes; the 4-block data extent stays
        // 100% live and does not become sparse or require any device reads.
        let before = reads.load(Ordering::Relaxed);
        blocks.write((BLOCK * 100) as u64, &vec![2u8; BLOCK]).unwrap();
        blocks.flush().unwrap();
        blocks.write((BLOCK * 101) as u64, &vec![2u8; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(reads.load(Ordering::Relaxed) - before, 0);
        assert_eq!(blocks.flush_stats().sparse_chunks, 0);

        // Reopen cold (empty owner cache and live_counts) and overwrite blocks 0..3 one by one.
        let reopened =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        // 3/4 live (75%) -> not sparse.
        reopened.write(0, &vec![3u8; BLOCK]).unwrap();
        reopened.flush().unwrap();
        // 2/4 live (50%) -> still not sparse.
        reopened.write(BLOCK as u64, &vec![4u8; BLOCK]).unwrap();
        reopened.flush().unwrap();
        assert_eq!(reopened.flush_stats().sparse_chunks, 0);
        // 1/4 live (25%) -> marked sparse on this commit, compacted on the next commit.
        reopened.write((BLOCK * 2) as u64, &vec![5u8; BLOCK]).unwrap();
        reopened.flush().unwrap();
        assert_eq!(reopened.flush_stats().sparse_chunks, 0);
        // Next unrelated commit rewrites the single surviving block (block 3) from the sparse extent.
        reopened.write((BLOCK * 102) as u64, &vec![6u8; BLOCK]).unwrap();
        reopened.flush().unwrap();
        assert_eq!(reopened.flush_stats().sparse_chunks, 1);

        // Exercise small-discard fast path (<= 64 blocks) on block 3.
        reopened.discard((BLOCK * 3) as u64, BLOCK as u64).unwrap();
        reopened.flush().unwrap();

        // Reopen again and verify contents and extent accounting.
        let final_dev =
            BlockDevice::open(reopened.device().snapshot().unwrap(), Options::default()).unwrap();
        assert_eq!(final_dev.device().extents(), final_dev.extents().unwrap());
        let mut got = vec![0u8; BLOCK * 4];
        final_dev.read(0, &mut got).unwrap();
        assert_eq!(&got[..BLOCK], &vec![3u8; BLOCK][..]);
        assert_eq!(&got[BLOCK..BLOCK * 2], &vec![4u8; BLOCK][..]);
        assert_eq!(&got[BLOCK * 2..BLOCK * 3], &vec![5u8; BLOCK][..]);
        assert_eq!(&got[BLOCK * 3..BLOCK * 4], &vec![0u8; BLOCK][..]);
        let mut tail = vec![0u8; BLOCK * 3];
        final_dev.read((BLOCK * 100) as u64, &mut tail).unwrap();
        assert_eq!(&tail[..BLOCK], &vec![2u8; BLOCK][..]);
        assert_eq!(&tail[BLOCK..BLOCK * 2], &vec![2u8; BLOCK][..]);
        assert_eq!(&tail[BLOCK * 2..BLOCK * 3], &vec![6u8; BLOCK][..]);
    }

    /// Wraps a `FakeDevice` and panics if any caller requests an unbounded transfer buffer
    /// (> 64 MiB), proving OOM requests safely without exhausting test-runner memory.
    struct CappedAllocDevice(FakeDevice);

    impl Device for CappedAllocDevice {
        fn allocate_buffer(&self, size: usize) -> storage_device::buffer::BufferFuture<'_> {
            assert!(
                size <= 64 << 20,
                "unbounded allocation requested from untrusted root: {size} bytes"
            );
            self.0.allocate_buffer(size)
        }

        fn block_size(&self) -> u32 {
            self.0.block_size()
        }

        fn block_count(&self) -> u64 {
            self.0.block_count()
        }

        fn read<'life0, 'life1, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
            offset: u64,
            buffer: storage_device::buffer::MutableBufferRef<'life1>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.0.read(extent, offset, buffer)
        }

        fn write_with_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
            offset: u64,
            buffer: storage_device::buffer::BufferRef<'life1>,
            write_opts: storage_device::WriteOptions<'life2>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.0.write_with_opts(extent, offset, buffer, write_opts)
        }

        fn cell(&self) -> u64 {
            self.0.cell()
        }

        fn storage_version(&self) -> Option<u32> {
            self.0.storage_version()
        }

        fn next_sequence<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<u64, Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.0.next_sequence()
        }

        fn free<'life0, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.0.free(extent)
        }

        fn root<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<u8>, Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.0.root()
        }

        fn commit_root<'life0, 'life1, 'async_trait>(
            &'life0 self,
            root: &'life1 [u8],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.0.commit_root(root)
        }

        fn close<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.0.close()
        }

        fn flush<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.0.flush()
        }

        fn is_read_only(&self) -> bool {
            self.0.is_read_only()
        }
    }

    /// board 15079: `Root::decode` and `Pages::open` never bound `blocks: u32` in `TreeRoot.sparse`
    /// (or `Ref.blocks`). A crafted root with `sparse = [(extent, u32::MAX)]` passes `open()` and
    /// makes `read_owners` request a 32 GiB buffer allocation (`owner_blocks(u32::MAX, bs) * bs`)
    /// on the first `flush()`.
    #[test]
    fn crafted_root_with_huge_sparse_blocks_is_refused_without_oom() {
        let device = FakeDevice::new(1 << 16, 4096).calm();
        let crafted = Root {
            minted: 10,
            tree: crate::format::TreeRoot {
                size: 0,
                height: 0,
                top: None,
                sparse: vec![(ExtentId::new(device.cell(), 1), u32::MAX)],
            },
            ..Root::default()
        };
        block_on(device.commit_root(&crafted.encode())).unwrap();

        if let Ok(blocks) =
            BlockDevice::open(DeviceHolder::new(CappedAllocDevice(device)), Options::default())
        {
            blocks.write(0, &vec![1; 4096]).unwrap();
            assert!(
                blocks.flush().is_err(),
                "expected crafted root with u32::MAX sparse blocks to be refused"
            );
        }
    }

    /// board 15081: `BlockDevice::commit_root` frees `dying` extents once `dying.len() >= DYING_KEPT`
    /// even while `inner.fetches > 0` prevents `refresh()` from remapping the window — freeing an
    /// extent on the extent device while the window still maps it and a reader holds `fetch()`.
    #[test]
    fn commit_root_does_not_free_extent_while_fetched_in_window() {
        let device = FakeDevice::new(1 << 16, BLOCK as u32).calm().with_storage_version(3);
        let window = Box::new(crate::testing::CopyingWindow::new(64 << 20, BLOCK as u32));
        let blocks =
            BlockDevice::open_mapped(DeviceHolder::new(device), window, Options::default())
                .unwrap();

        blocks.write(0, &vec![0xAA; BLOCK]).unwrap();
        blocks.flush().unwrap();
        let runs = blocks.runs(0, BLOCK as u64).unwrap();
        let Some(Contents::Extent { extent: fetched_extent, .. }) = runs[0].1 else {
            panic!("expected an extent for page 0");
        };

        // Hold a fetched pointer into the mapped window (`inner.fetches == 1`).
        let ptr = blocks.fetch(0, BLOCK as u64).unwrap().expect("page 0 must be fetched");
        assert!(!ptr.is_null());

        // Overwrite page 0 and flush past DYING_KEPT so `commit_root` runs with a dying list.
        // Record the first dying-list extent and verify that a subsequent flush reclaims it
        // immediately rather than accumulating superseded lists while fetched (review 306 #1787).
        let flushes = DYING_KEPT + 10;
        let mut first_list: Option<ExtentId> = None;
        for i in 0..flushes {
            blocks.write(0, &vec![i as u8; BLOCK]).unwrap();
            blocks.flush().unwrap();
            if first_list.is_none() {
                first_list = blocks.inner.lock_sync().list;
            }
        }
        let first_list = first_list.expect("expected flushes past DYING_KEPT to mint a dying list");

        // Closing while a fetch is held must be refused without freeing the fetched extent
        // (review 306 finding 1785).
        assert!(
            blocks.close().is_err(),
            "close() must refuse while a fetched pointer is still held"
        );
        let still_present = blocks.device().extents().contains(&fetched_extent);
        assert!(
            !blocks.device().extents().contains(&first_list),
            "superseded dying-list extent {first_list:?} was not reclaimed while page was fetched"
        );
        blocks.unfetch();
        assert!(
            still_present,
            "extent {fetched_extent:?} was freed on the extent device while still mapped and held by fetch()"
        );
        assert!(
            !blocks.device().extents().contains(&fetched_extent),
            "extent {fetched_extent:?} should be freed promptly after unfetch()"
        );
    }

    /// Review 306 finding 1786: when `remap()` fails and fallback `window.unmap()` also fails,
    /// dying extents must not be freed until a subsequent refresh successfully unmaps them.
    #[test]
    fn failed_remap_and_unmap_defers_dying_free_until_unmap_succeeds() {
        use std::sync::atomic::AtomicBool;

        struct FlakyWindow {
            inner: crate::testing::CopyingWindow,
            fail: Arc<AtomicBool>,
        }
        impl Window for FlakyWindow {
            fn memory(&self) -> (std::ptr::NonNull<u8>, u64) {
                self.inner.memory()
            }
            fn map(&self, device: &dyn Device, runs: &[Run]) -> Result<(), Error> {
                if self.fail.load(Ordering::Acquire) {
                    bail!("injected map failure");
                }
                self.inner.map(device, runs)
            }
            fn unmap(&self, at: u64, len: u64) -> Result<(), Error> {
                if self.fail.load(Ordering::Acquire) {
                    bail!("injected unmap failure");
                }
                self.inner.unmap(at, len)
            }
        }

        let device = FakeDevice::new(1 << 16, BLOCK as u32).calm().with_storage_version(3);
        let fail = Arc::new(AtomicBool::new(false));
        let window = Box::new(FlakyWindow {
            inner: crate::testing::CopyingWindow::new(64 << 20, BLOCK as u32),
            fail: fail.clone(),
        });
        let blocks =
            BlockDevice::open_mapped(DeviceHolder::new(device), window, Options::default())
                .unwrap();

        blocks.write(0, &vec![0xAA; BLOCK]).unwrap();
        blocks.flush().unwrap();
        let runs = blocks.runs(0, BLOCK as u64).unwrap();
        let Some(Contents::Extent { extent: first_extent, .. }) = runs[0].1 else {
            panic!("expected an extent for page 0");
        };
        let ptr = blocks.fetch(0, BLOCK as u64).unwrap().expect("page 0 must be fetched");
        assert!(!ptr.is_null());

        for i in 0..=(DYING_KEPT + 2) {
            blocks.write(0, &vec![i as u8; BLOCK]).unwrap();
            blocks.flush().unwrap();
        }
        // Fail both map and unmap when unfetch triggers refresh().
        fail.store(true, Ordering::Release);
        blocks.unfetch();
        assert!(
            blocks.device().extents().contains(&first_extent),
            "extent {first_extent:?} was freed even though both remap and fallback unmap failed"
        );
        // Repeated failing reads on the same block must coalesce `stale_phys` without duplicate
        // entries (review 308 finding 1802).
        let mut buf = vec![0u8; BLOCK];
        for _ in 0..5 {
            assert_eq!(blocks.read(0, &mut buf).unwrap(), BLOCK);
        }
        assert_eq!(
            blocks.inner.lock_sync().stale_phys.len(),
            1,
            "repeated remap/unmap failures must coalesce stale_phys ranges"
        );

        // Once mapping recovers, a healthy read remaps block 0 and clears it from `stale_phys` so
        // the next `fetch()` does not unmap the replacement mapping (review 308 finding 1801).
        fail.store(false, Ordering::Release);
        let expected_byte = (DYING_KEPT + 2) as u8;
        assert_eq!(blocks.read(0, &mut buf).unwrap(), BLOCK);
        assert!(buf.iter().all(|&b| b == expected_byte));
        let ptr = blocks.fetch(0, BLOCK as u64).unwrap().expect("page 0 must be fetched");
        // SAFETY: `ptr` points to `BLOCK` mapped bytes held live until `unfetch()`.
        let fetched_slice = unsafe { std::slice::from_raw_parts(ptr, BLOCK) };
        assert!(
            fetched_slice.iter().all(|&b| b == expected_byte),
            "deferred unmap must not invalidate replacement mapping"
        );
        blocks.unfetch();

        // Next flush sees empty `stale_phys` and frees the dying extents.
        blocks.write(0, &vec![0xEE; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert!(
            !blocks.device().extents().contains(&first_extent),
            "extent {first_extent:?} should be freed once window unmap recovers"
        );
    }

    /// board 15220: `stage()` writes bounded chunks to extents without committing a new root;
    /// `abort_staged()` (or a crash/reopen before `flush()`) leaves the prior committed root
    /// intact with no leaked extents, while a final `flush()` publishes all staged batches
    /// atomically under a single root commit and frees replaced extents.
    #[test]
    fn staged_batches_publish_atomically_on_flush_and_rollback_on_abort_or_reopen() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let blocks =
            BlockDevice::open(DeviceHolder::new(device), Options { max_extent_blocks: 4 }).unwrap();
        let b = BLOCK as u64;

        // Commit base contents across 8 blocks.
        let base: Vec<u8> = (0..8u8).flat_map(|i| vec![0x10 + i; BLOCK]).collect();
        blocks.write(0, &base).unwrap();
        blocks.flush().unwrap();
        let base_root = block_on(blocks.device().root()).unwrap();
        let base_extents = blocks.device().extents();

        // Stage two separate batches (updating blocks 0..2, discarding block 3, updating blocks 4..6).
        blocks.write(0, &vec![0xA1; 2 * BLOCK]).unwrap();
        blocks.discard(3 * b, b).unwrap();
        blocks.stage().unwrap();

        blocks.write(4 * b, &vec![0xB2; 2 * BLOCK]).unwrap();
        blocks.stage().unwrap();

        // Durable root on the extent device MUST NOT have changed during `stage()`.
        assert_eq!(
            block_on(blocks.device().root()).unwrap(),
            base_root,
            "stage() must not commit a new root"
        );
        // Replaced base extents must still exist on the device until `flush()`.
        for ext in &base_extents {
            assert!(
                blocks.device().extents().contains(ext),
                "base extent {ext:?} was freed before flush()"
            );
        }

        // Aborting staged changes restores exact base contents and frees all staged extents.
        blocks.abort_staged().unwrap();
        let mut after_abort = vec![0u8; base.len()];
        assert_eq!(blocks.read(0, &mut after_abort).unwrap(), base.len());
        assert_eq!(after_abort, base);
        assert_eq!(blocks.device().extents(), base_extents, "abort_staged leaked staged extents");

        // Now stage two batches and commit them atomically in a single `flush()`.
        blocks.write(0, &vec![0xC3; 2 * BLOCK]).unwrap();
        blocks.discard(3 * b, b).unwrap();
        blocks.stage().unwrap();
        blocks.write(4 * b, &vec![0xD4; 2 * BLOCK]).unwrap();
        blocks.stage().unwrap();
        // Flush with no new dirty writes since the last `stage()` still commits the staged root.
        blocks.flush().unwrap();

        assert_ne!(block_on(blocks.device().root()).unwrap(), base_root);
        let mut expected = base.clone();
        expected[0..2 * BLOCK].fill(0xC3);
        expected[3 * BLOCK..4 * BLOCK].fill(0);
        expected[4 * BLOCK..6 * BLOCK].fill(0xD4);
        let mut read_back = vec![0u8; expected.len()];
        assert_eq!(blocks.read(0, &mut read_back).unwrap(), expected.len());
        assert_eq!(read_back, expected);

        // Stage a new batch and simulate a crash/reopen without calling `flush()` or `abort_staged()`:
        // reopening must see `expected` (not the uncommitted staged write) and free both staged
        // orphan extents and any deferred dying extents from the last commit.
        blocks.write(0, &vec![0xEE; BLOCK]).unwrap();
        blocks.stage().unwrap();
        let snap = blocks.device().snapshot().unwrap();
        let recovered = BlockDevice::open(snap, Options::default()).unwrap();
        let mut after_crash = vec![0u8; expected.len()];
        assert_eq!(recovered.read(0, &mut after_crash).unwrap(), expected.len());
        assert_eq!(after_crash, expected);
        assert_eq!(
            recovered.device().extents(),
            recovered.extents().unwrap(),
            "reopen after uncommitted stage() must reclaim staged orphan extents"
        );
    }

    /// `Root::decode` accepts an untrusted `Root` with `minted == u64::MAX`; `BlockDevice::open`
    /// sets `inner.mint = u64::MAX` and the first `flush()` runs unchecked `next += 1`, panicking
    /// with arithmetic overflow in debug builds or wrapping sequence numbers to `0` and overwriting
    /// live earlier extents in release builds.
    #[test]
    fn crafted_root_with_minted_u64_max_must_not_panic_or_wrap() {
        let device = FakeDevice::new(1 << 16, BLOCK as u32).calm();
        let mut raw = Root::default().encode();
        // Patch `minted` (right after 8-byte magic + 4-byte version) to u64::MAX directly since
        // `encode_as` also refuses exhausted minted counters (review 452 #2889).
        raw[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
        block_on(device.commit_root(&raw)).unwrap();

        if let Ok(blocks) = BlockDevice::open(DeviceHolder::new(device), Options::default()) {
            blocks.write(0, &vec![0xAB; BLOCK]).unwrap();
            let res = blocks.flush();
            assert!(
                res.is_err(),
                "expected flush() on a root with minted == u64::MAX to return Err rather than wrap or succeed: {res:?}"
            );
        }
    }

    /// Review 300 finding 1752: opening a read-only view while a writer has staged uncommitted
    /// batches via `stage()` must read the prior committed root without freeing the writer's
    /// staged extents or flushing the underlying device.
    #[test]
    fn open_read_only_during_staged_writes_preserves_staged_extents() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let writer = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();

        let base = vec![0x33u8; 4 * BLOCK];
        writer.write(0, &base).unwrap();
        writer.flush().unwrap();

        // Stage new writes without committing a new root.
        let staged_bytes = vec![0x77u8; 4 * BLOCK];
        writer.write(0, &staged_bytes).unwrap();
        writer.stage().unwrap();

        let snap = writer.device().snapshot().unwrap();
        let staged_extents = snap.extents();
        let ro = BlockDevice::open_read_only(snap, Options::default()).unwrap();

        let mut got = vec![0u8; base.len()];
        assert_eq!(ro.read(0, &mut got).unwrap(), base.len());
        assert_eq!(got, base, "read-only view must observe pre-stage committed data");
        assert_eq!(
            ro.device().extents(),
            staged_extents,
            "open_read_only must not free active writer's staged extents"
        );
        assert!(ro.write(0, &base).is_err());
        assert!(ro.discard(0, BLOCK as u64).is_err());
        assert!(ro.resize(0).is_err());
        assert!(ro.stage().is_err());
        assert!(ro.abort_staged().is_err());
        assert!(ro.flush().is_err());
        ro.close().unwrap();
        assert_eq!(ro.device().extents(), staged_extents);
    }

    #[test]
    fn sparse_denom_persists_across_abort_staged() {
        let device = FakeDevice::new(1 << 16, BLOCK as u32).calm().with_storage_version(3);
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        blocks.set_sparse_denom(8);
        blocks.write(0, &vec![1u8; BLOCK * 16]).unwrap();
        blocks.flush().unwrap();

        // Branch 1: abort uncommitted writes (no staged_base); sparse_denom must stay 8.
        blocks.write(0, &vec![2u8; BLOCK * 14]).unwrap();
        blocks.abort_staged().unwrap();
        // Overwriting 14 of 16 blocks leaves 2/16 (= 1/8, not < 1/8) live: must NOT schedule
        // compaction if sparse_denom=8 was preserved (default denom=2 would compact immediately).
        blocks.write(0, &vec![3u8; BLOCK * 14]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(blocks.inner.lock_sync().pages.root().sparse, Vec::new());

        // Branch 2: abort a staged batch (reopen rollback); sparse_denom must also stay 8.
        let off = (BLOCK * 16) as u64;
        blocks.write(off, &vec![4u8; BLOCK * 16]).unwrap();
        blocks.flush().unwrap();
        blocks.write(off, &vec![5u8; BLOCK * 14]).unwrap();
        blocks.stage().unwrap();
        blocks.abort_staged().unwrap();
        blocks.write(off, &vec![6u8; BLOCK * 14]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(blocks.inner.lock_sync().pages.root().sparse, Vec::new());
    }

    /// Review 380 findings 2297 & 2300: `try_runs_cached` returns `None` on cold tree nodes and
    /// `Some` once warm; `runs_async` releases `BlockDevice`'s mutex before reading missing tree
    /// nodes and populates the cache for subsequent `try_runs_cached` calls.
    #[test]
    fn runs_async_populates_cache_and_try_runs_cached_hits() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        let nb = blocks.node_bytes();
        blocks.write(0, &vec![0x11; BLOCK * 4]).unwrap();
        blocks.write(nb, &vec![0x22; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();

        // Reopen on the same underlying device snapshot with an empty in-memory tree cache.
        let reopened =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        assert!(
            reopened.try_runs_cached(0, BLOCK as u64 * 4).unwrap().is_none(),
            "cold tree leaf must return None from try_runs_cached"
        );
        let expected = blocks.runs(0, BLOCK as u64 * 4).unwrap();
        let loaded = block_on(reopened.runs_async(0, BLOCK as u64 * 4)).unwrap();
        assert_eq!(loaded, expected);
        // Second node is still cold, first node is now warm in the tree cache.
        assert_eq!(reopened.try_runs_cached(0, BLOCK as u64 * 4).unwrap(), Some(expected));
        assert!(
            reopened.try_runs_cached(nb, BLOCK as u64 * 4).unwrap().is_none(),
            "untouched sibling leaf must still be cold"
        );
        // Active runs counter must return to 0 after runs_async completes.
        assert_eq!(reopened.reclaim.lock().unwrap().active_runs, 0);
        // Review 393 #2378 & #2379: sync accessors never panic inside futures::executor::block_on,
        // and Debug formatting never panics when inner is locked.
        block_on(async {
            assert_eq!(reopened.size().unwrap(), blocks.size().unwrap());
            reopened.check().unwrap();
            let _held = reopened.inner.lock_async().await;
            assert!(format!("{reopened:?}").contains("<locked>"));
        });
    }

    /// board 15654: `warm_tree_async_with` loads non-hole radix-tree nodes via caller-supplied
    /// non-blocking reader so subsequent `try_runs_cached` calls hit immediately, and returns 0
    /// when the reader reports blocks non-resident.
    #[test]
    fn warm_tree_async_with_populates_cached_leaves_and_skips_non_resident() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        let nb = blocks.node_bytes();
        blocks.write(0, &vec![0x11; BLOCK * 4]).unwrap();
        blocks.write(nb, &vec![0x22; BLOCK * 4]).unwrap();
        blocks.write(3 * nb, &vec![0x33; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();

        // 1. Non-resident reader returns None -> 0 nodes loaded, leaves stay cold.
        let cold =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        let loaded =
            block_on(cold.warm_tree_async_with(64, || true, |_, _, _| async { Ok(None) })).unwrap();
        assert_eq!(loaded, 0);
        assert!(cold.try_runs_cached(0, BLOCK as u64 * 4).unwrap().is_none());
        assert_eq!(cold.reclaim.lock().unwrap().active_runs, 0);

        // 2. Resident reader serves metadata blocks -> all non-hole leaves become hot in cache.
        let warm =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        let dev = warm.device().snapshot().unwrap();
        let loaded = block_on(warm.warm_tree_async_with(
            64,
            || true,
            |extent, offset, len| {
                let dev = &dev;
                async move {
                    let mut buf = dev.allocate_buffer(len).await;
                    dev.read(extent, offset, buf.as_mut()).await?;
                    Ok(Some(buf.as_ref().to_vec().into_boxed_slice()))
                }
            },
        ))
        .unwrap();
        assert!(loaded >= 4, "expected top + 3 leaf nodes loaded, got {loaded}");
        for off in [0, nb, 3 * nb] {
            assert_eq!(
                warm.try_runs_cached(off, BLOCK as u64 * 4).unwrap(),
                Some(blocks.runs(off, BLOCK as u64 * 4).unwrap()),
                "node at {off} must hit try_runs_cached after warm_tree_async_with"
            );
        }
        assert_eq!(warm.reclaim.lock().unwrap().active_runs, 0);
    }

    #[test]
    fn max_cached_nodes_bounds_cache_and_persists_across_abort_staged() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        // Write sparse chunks across 24 distinct leaf nodes (fanout at 4 KiB blocks is 170).
        let fanout = format::fanout(BLOCK) as u64;
        for leaf in 0..24u64 {
            let off = leaf * fanout * BLOCK as u64;
            blocks.write(off, &vec![(leaf as u8).wrapping_add(1); BLOCK]).unwrap();
        }
        blocks.flush().unwrap();

        blocks.set_max_cached_nodes(8);
        assert!(blocks.inner.lock_sync().pages.nodes_held() <= 8);

        // Reading across all 24 leaves stays within the configured node cap.
        let mut buf = vec![0u8; BLOCK];
        for leaf in 0..24u64 {
            let off = leaf * fanout * BLOCK as u64;
            blocks.read(off, &mut buf).unwrap();
            assert_eq!(buf[0], (leaf as u8).wrapping_add(1));
        }
        assert!(blocks.inner.lock_sync().pages.nodes_held() <= 8);

        // Preserved across abort_staged rollback.
        blocks.write(0, &vec![99u8; BLOCK]).unwrap();
        blocks.stage().unwrap();
        blocks.abort_staged().unwrap();
        assert_eq!(blocks.inner.lock_sync().max_cached_nodes, 8);
        for leaf in 0..24u64 {
            let off = leaf * fanout * BLOCK as u64;
            blocks.read(off, &mut buf).unwrap();
            assert_eq!(buf[0], (leaf as u8).wrapping_add(1));
        }
        assert!(blocks.inner.lock_sync().pages.nodes_held() <= 8);

        // Emptying all 24 leaf nodes in a single flush must also respect `max_nodes` when
        // recycling freed node buffers into `node_pool`.
        for leaf in 0..24u64 {
            let off = leaf * fanout * BLOCK as u64;
            blocks.discard(off, BLOCK as u64).unwrap();
        }
        blocks.flush().unwrap();
        let inner = blocks.inner.lock_sync();
        assert!(inner.pages.nodes_held() <= 8);
        assert!(
            inner.pages.node_pool_len() <= 8,
            "node_pool_len {} exceeded cap 8 after emptying 24 leaves",
            inner.pages.node_pool_len()
        );
    }

    #[test]
    fn delta_journal_writes_single_raw_extent_and_cancels_overwrites() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        // Establish a fixed-size disk (16 blocks) in the radix tree.
        blocks.write(0, &vec![0x10; BLOCK * 16]).unwrap();
        blocks.flush().unwrap();
        let tree_top_before = blocks.inner.lock_sync().pages.root().top;
        assert!(blocks.inner.lock_sync().pages.journal().is_empty());

        // Single-block in-place overwrite: must go to the delta journal as 1 raw extent of
        // exactly BLOCK bytes (no radix nodes, no owners trailer), leaving tree.top unchanged.
        let before_extents: BTreeSet<_> = blocks.device().extents().into_iter().collect();
        blocks.write(BLOCK as u64 * 3, &vec![0x21; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(blocks.inner.lock_sync().pages.root().top, tree_top_before);
        let journal = blocks.inner.lock_sync().pages.journal();
        assert_eq!(journal.len(), 1);
        let delta_ext = journal[0].extent;
        assert!(!before_extents.contains(&delta_ext));
        assert_eq!(
            blocks.device().extent_len(delta_ext),
            Some(BLOCK as u64),
            "delta extent must hold raw data blocks only (no owners trailer)"
        );
        let after_extents: BTreeSet<_> = blocks.device().extents().into_iter().collect();
        assert_eq!(after_extents.difference(&before_extents).count(), 1);

        // Repeatedly overwriting the same hot WAL block 100 times cancels prior journal entries
        // without filling the journal or touching the radix tree.
        for round in 0u8..100 {
            blocks.write(BLOCK as u64 * 3, &vec![round.wrapping_add(0x30); BLOCK]).unwrap();
            blocks.flush().unwrap();
            assert_eq!(
                blocks.inner.lock_sync().pages.journal().len(),
                1,
                "overwrite cancellation must keep hot WAL block at 1 journal entry"
            );
            assert_eq!(blocks.inner.lock_sync().pages.root().top, tree_top_before);
        }

        // Verify cold reopen reads journaled data with zero radix-tree reads for the journaled
        // chunk, and both `try_runs_cached_pinned` and `runs_async_pinned` return the journal run.
        let reopened =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        assert_eq!(reopened.device().extents(), reopened.extents().unwrap());
        let expected_byte = 99u8.wrapping_add(0x30);
        let mut got = vec![0u8; BLOCK];
        reopened.read(BLOCK as u64 * 3, &mut got).unwrap();
        assert_eq!(got, vec![expected_byte; BLOCK]);

        let (cached_runs, _, lease) = reopened
            .try_runs_cached_pinned(BLOCK as u64 * 3, BLOCK as u64)
            .unwrap()
            .expect("journal-covered range must hit try_runs_cached_pinned on cold tree");
        assert_eq!(cached_runs.len(), 1);
        drop(lease);
        let (async_runs, _, lease2) =
            block_on(reopened.runs_async_pinned(0, BLOCK as u64 * 16)).unwrap();
        assert!(async_runs.len() >= 2);
        drop(lease2);
    }

    #[test]
    fn delta_journal_checkpoints_at_budget_and_on_discard_resize_stage() {
        let device = FakeDevice::new(4 << 20, BLOCK as u32).calm();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        let total_cap = format::MAX_JOURNAL_TOTAL_BLOCKS as usize;
        let per_entry_cap = format::MAX_JOURNAL_BLOCKS_PER_ENTRY as usize;
        blocks.resize(((total_cap + 64) * BLOCK) as u64).unwrap();
        blocks.flush().unwrap();

        // A small write up to `MAX_JOURNAL_BLOCKS_PER_ENTRY` must stay on the v3 delta-journal
        // path without triggering a radix-tree checkpoint and increment `journal_flushes`.
        let batch_blocks = per_entry_cap;
        let stats_before = blocks.flush_stats();
        blocks.write(0, &vec![0x5Au8; batch_blocks * BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(blocks.inner.lock_sync().pages.journal().len(), 1);
        assert_eq!(blocks.flush_stats().journal_flushes - stats_before.journal_flushes, 1);

        // Fill distinct multi-block journal entries until the total-block cap triggers a
        // checkpoint into the radix tree (before hitting MAX_JOURNAL_ENTRIES).
        let mut cursor = batch_blocks;
        while cursor <= total_cap + batch_blocks {
            let tag = ((cursor / batch_blocks) as u8).wrapping_add(1);
            blocks.write((cursor * BLOCK) as u64, &vec![tag; batch_blocks * BLOCK]).unwrap();
            blocks.flush().unwrap();
            cursor += batch_blocks;
        }
        let journal_after_checkpoint = blocks.inner.lock_sync().pages.journal();
        assert!(
            journal_after_checkpoint.len() <= 2,
            "checkpoint must have folded earlier entries (got {})",
            journal_after_checkpoint.len()
        );
        assert!(blocks.inner.lock_sync().pages.root().top.is_some());

        // Write a journal-only block in an all-hole region, then discard it:
        // discard must clear the journaled data and trigger a checkpoint.
        let hole_chunk = (total_cap + 48) as u64;
        blocks.write(hole_chunk * BLOCK as u64, &vec![0xEE; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert!(!blocks.inner.lock_sync().pages.journal().is_empty());
        blocks.discard(hole_chunk * BLOCK as u64, BLOCK as u64).unwrap();
        let mut z = vec![0xFFu8; BLOCK];
        blocks.read(hole_chunk * BLOCK as u64, &mut z).unwrap();
        assert_eq!(z, vec![0u8; BLOCK]);
        blocks.flush().unwrap();
        assert!(blocks.inner.lock_sync().pages.journal().is_empty());

        // Write a journal entry, then `stage()` + `abort_staged()` must preserve the committed
        // journal entry intact; a subsequent `stage()` + `flush()` folds it into the radix tree.
        let c1 = hole_chunk + 1;
        let c2 = hole_chunk + 2;
        blocks.write(c1 * BLOCK as u64, &vec![0xAB; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(blocks.inner.lock_sync().pages.journal().len(), 1);
        blocks.write(c2 * BLOCK as u64, &vec![0xCD; BLOCK]).unwrap();
        blocks.stage().unwrap();
        blocks.abort_staged().unwrap();
        assert_eq!(blocks.inner.lock_sync().pages.journal().len(), 1);
        let mut check121 = vec![0u8; BLOCK];
        blocks.read(c1 * BLOCK as u64, &mut check121).unwrap();
        assert_eq!(check121, vec![0xAB; BLOCK]);

        blocks.write(c2 * BLOCK as u64, &vec![0xCD; BLOCK]).unwrap();
        blocks.stage().unwrap();
        blocks.flush().unwrap();
        assert!(blocks.inner.lock_sync().pages.journal().is_empty());

        let reopened =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        assert_eq!(reopened.device().extents(), reopened.extents().unwrap());
        let mut check122 = vec![0u8; BLOCK];
        reopened.read(c2 * BLOCK as u64, &mut check122).unwrap();
        assert_eq!(check122, vec![0xCD; BLOCK]);
    }

    #[test]
    fn delta_journal_mapped_window_and_fetch_consistency() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let window = Box::new(crate::testing::CopyingWindow::new(64 * BLOCK as u64, BLOCK as u32));
        let blocks =
            BlockDevice::open_mapped(DeviceHolder::new(device), window, Options::default())
                .unwrap();
        blocks.write(0, &vec![0x11; BLOCK * 8]).unwrap();
        blocks.flush().unwrap();

        // Fetch block 1 in place from the window.
        let p = blocks.fetch(BLOCK as u64, BLOCK as u64).unwrap().expect("mapped block 1");
        // SAFETY: fetched page remains valid until `unfetch`.
        assert_eq!(unsafe { std::slice::from_raw_parts(p, BLOCK) }, vec![0x11; BLOCK]);

        // Overwrite block 1 via delta journal while fetched; held pointer keeps old bytes while
        // `read` returns new journaled bytes.
        blocks.write(BLOCK as u64, &vec![0x22; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(blocks.inner.lock_sync().pages.journal().len(), 1);
        // SAFETY: fetched page remains valid until `unfetch`.
        assert_eq!(unsafe { std::slice::from_raw_parts(p, BLOCK) }, vec![0x11; BLOCK]);
        let mut buf = vec![0u8; BLOCK];
        blocks.read(BLOCK as u64, &mut buf).unwrap();
        assert_eq!(buf, vec![0x22; BLOCK]);

        blocks.unfetch();
        let p2 = blocks.fetch(BLOCK as u64, BLOCK as u64).unwrap().expect("remapped block 1");
        // SAFETY: fetched page remains valid until `unfetch`.
        assert_eq!(unsafe { std::slice::from_raw_parts(p2, BLOCK) }, vec![0x22; BLOCK]);
        // Pinning a delta-journal extent via fetch() must defer freeing it across > DYING_KEPT
        // overwrites, then free it promptly once unfetch() releases the last pin.
        let pinned_journal_ext = blocks.inner.lock_sync().pages.journal()[0].extent;
        for i in 0..(DYING_KEPT + 5) {
            blocks.write(BLOCK as u64, &vec![(i as u8).wrapping_add(0x40); BLOCK]).unwrap();
            blocks.flush().unwrap();
        }
        assert!(
            blocks.device().extents().contains(&pinned_journal_ext),
            "fetched delta-journal extent must not be freed while pinned by fetch()"
        );
        // SAFETY: fetched page `p2` remains valid until `unfetch`.
        assert_eq!(unsafe { std::slice::from_raw_parts(p2, BLOCK) }, vec![0x22; BLOCK]);
        blocks.unfetch();
        assert!(
            !blocks.device().extents().contains(&pinned_journal_ext),
            "superseded delta-journal extent should be freed promptly after unfetch()"
        );
    }

    #[test]
    fn storage_v3_pre_ratchet_writes_v2_and_live_upgrade_v3_to_v4_recovers() {
        // (a) Pre-ratchet storage v3 writes v2 roots (version == 2, zero journal), rollback-safe.
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm().with_storage_version(3);
        let ratchet = device.storage_version_handle();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        let root_version = |b: &BlockDevice| -> u32 {
            let raw = block_on(b.device().root()).unwrap();
            u32::from_le_bytes(raw[8..12].try_into().unwrap())
        };
        assert_eq!(root_version(&blocks), 2, "pre-ratchet open must create v2 root");
        blocks.write(0, &vec![0x41; BLOCK * 8]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(root_version(&blocks), 2);
        blocks.write(BLOCK as u64, &vec![0x42; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(root_version(&blocks), 2, "pre-ratchet small flush must stay v2");
        assert!(blocks.inner.lock_sync().pages.journal().is_empty());

        // (b) Live ratchet upgrade storage 3 -> 4: next small flush switches cleanly to v3 delta
        // journal, survives crash/reopen with an uncommitted orphan extent, and forks cleanly.
        ratchet.store(4, Ordering::Release);
        blocks.write(BLOCK as u64 * 2, &vec![0x43; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(root_version(&blocks), 3, "post-ratchet small flush must write v3 root");
        assert_eq!(blocks.inner.lock_sync().pages.journal().len(), 1);

        // Seed an uncommitted orphan extent past root.minted to exercise crash recovery across the
        // v2 -> v3 upgrade boundary.
        let orphan_seq = blocks.inner.lock_sync().mint;
        let orphan_ext = ExtentId::new(blocks.device().cell(), orphan_seq);
        let mut buf = block_on(blocks.device().allocate_buffer(BLOCK));
        buf.as_mut_slice().fill(0x99);
        block_on(blocks.device().write(orphan_ext, 0, buf.as_ref())).unwrap();
        block_on(blocks.device().flush()).unwrap();

        let recovered =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        assert!(!recovered.device().extents().contains(&orphan_ext), "orphan must be swept");
        assert_eq!(recovered.device().extents(), recovered.extents().unwrap());
        let mut out = vec![0u8; BLOCK * 3];
        recovered.read(0, &mut out).unwrap();
        assert_eq!(&out[..BLOCK], &vec![0x41; BLOCK][..]);
        assert_eq!(&out[BLOCK..BLOCK * 2], &vec![0x42; BLOCK][..]);
        assert_eq!(&out[BLOCK * 2..], &vec![0x43; BLOCK][..]);

        // Fork from a cell with a non-empty v3 delta journal and checkpoint in the child.
        let child_dev = recovered.device().fork(recovered.device().cell() + 1).unwrap();
        let child = BlockDevice::open(child_dev, Options::default()).unwrap();
        let mut child_out = vec![0u8; BLOCK];
        child.read(BLOCK as u64 * 2, &mut child_out).unwrap();
        assert_eq!(child_out, vec![0x43; BLOCK]);
        // Force checkpoint in child via resize.
        child.resize(BLOCK as u64 * 9).unwrap();
        child.flush().unwrap();
        assert!(child.inner.lock_sync().pages.journal().is_empty());
        child.read(BLOCK as u64 * 2, &mut child_out).unwrap();
        assert_eq!(child_out, vec![0x43; BLOCK]);
    }

    /// Review 452 #2887 & review 453 #2900: `BlockDevice::recover` must reject roots whose
    /// delta-journal extents fall in the local orphan range (`sequence >= root.minted`) or inside
    /// the decoded `dying_list`, before calling `free()`, using valid tree heights so the recovery
    /// guards themselves are what reject the roots.
    #[test]
    fn recover_refuses_journal_extent_in_orphan_range_or_dying_list() {
        // Case 1: local journal extent with `sequence >= root.minted`.
        let mut dev1 = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let frees1 = Arc::new(AtomicU64::new(0));
        let frees1_cb = frees1.clone();
        dev1.set_op_callback(move |op| {
            if matches!(op, Op::Free) {
                frees1_cb.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        });
        let cell = dev1.cell();
        let journal_ext = ExtentId::new(cell, 5);
        let mut buf = block_on(dev1.allocate_buffer(BLOCK));
        buf.as_mut_slice().fill(0xab);
        block_on(dev1.write(journal_ext, 0, buf.as_ref())).unwrap();
        drop(buf);
        let corrupt_orphan_root = Root {
            minted: 5,
            tree: TreeRoot { size: BLOCK as u64, height: 1, top: None, sparse: Vec::new() },
            journal: vec![JournalEntry {
                extent: journal_ext,
                runs: vec![format::JournalRun { chunk_start: 0, blocks: 1 }],
            }],
            ..Root::default()
        };
        block_on(dev1.commit_root(&corrupt_orphan_root.encode_as(3).unwrap())).unwrap();
        let holder1 = DeviceHolder::new(dev1);
        let taken1 = holder1.take_when_dropped();
        let err1 = BlockDevice::open(holder1, Options::default()).unwrap_err();
        assert!(
            err1.to_string().contains("at or past minted"),
            "expected orphan-range rejection, got: {err1:#}"
        );
        assert_eq!(frees1.load(Ordering::Relaxed), 0, "must not call free() on corrupt root");
        let after1 = block_on(taken1);
        assert!(
            after1.extents().contains(&journal_ext),
            "journal extent must still exist on the device that ran recovery"
        );

        // Case 2: journal extent also listed inside `dying_list`.
        let mut dev2 = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let frees2 = Arc::new(AtomicU64::new(0));
        let frees2_cb = frees2.clone();
        dev2.set_op_callback(move |op| {
            if matches!(op, Op::Free) {
                frees2_cb.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        });
        let cell2 = dev2.cell();
        let jext2 = ExtentId::new(cell2, 2);
        let list_ext = ExtentId::new(cell2, 3);
        let mut buf2 = block_on(dev2.allocate_buffer(BLOCK));
        buf2.as_mut_slice().fill(0xcd);
        block_on(dev2.write(jext2, 0, buf2.as_ref())).unwrap();
        drop(buf2);
        let list_bytes = format::encode_list(&[jext2], BLOCK);
        let mut lbuf = block_on(dev2.allocate_buffer(list_bytes.len()));
        lbuf.as_mut_slice().copy_from_slice(&list_bytes);
        block_on(dev2.write(list_ext, 0, lbuf.as_ref())).unwrap();
        drop(lbuf);
        let corrupt_list_root = Root {
            minted: 4,
            dying_list: Some((list_ext, 1)),
            tree: TreeRoot { size: BLOCK as u64, height: 1, top: None, sparse: Vec::new() },
            journal: vec![JournalEntry {
                extent: jext2,
                runs: vec![format::JournalRun { chunk_start: 0, blocks: 1 }],
            }],
            ..Root::default()
        };
        block_on(dev2.commit_root(&corrupt_list_root.encode_as(3).unwrap())).unwrap();
        let holder2 = DeviceHolder::new(dev2);
        let taken2 = holder2.take_when_dropped();
        let err2 = BlockDevice::open(holder2, Options::default()).unwrap_err();
        assert!(
            err2.to_string().contains("appears in dying/orphan set"),
            "expected dying_list overlap rejection, got: {err2:#}"
        );
        assert_eq!(frees2.load(Ordering::Relaxed), 0, "must not call free() on corrupt root");
        let after2 = block_on(taken2);
        assert!(
            after2.extents().contains(&jext2),
            "journal extent must still exist on the device that ran recovery"
        );
    }

    /// Review 453 #2894: once a disk commits a v3 root, a subsequent writable open on a device
    /// with `storage_version() == None` (such as wire `DaemonDevice`) must preserve v3 instead of
    /// downgrading the root header to v2 over retained v3 nodes, and a writable open with
    /// `storage_version() == Some(3)` must be refused.
    #[test]
    fn v3_image_never_downgrades_to_v2_on_unversioned_device_and_refuses_storage_3_writer() {
        struct UnversionedDevice(DeviceHolder);
        impl Device for UnversionedDevice {
            fn allocate_buffer(&self, size: usize) -> storage_device::buffer::BufferFuture<'_> {
                self.0.allocate_buffer(size)
            }
            fn block_size(&self) -> u32 {
                self.0.block_size()
            }
            fn block_count(&self) -> u64 {
                self.0.block_count()
            }
            fn read<'life0, 'life1, 'async_trait>(
                &'life0 self,
                extent: ExtentId,
                offset: u64,
                buffer: storage_device::buffer::MutableBufferRef<'life1>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.0.read(extent, offset, buffer)
            }
            fn write_with_opts<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                extent: ExtentId,
                offset: u64,
                buffer: storage_device::buffer::BufferRef<'life1>,
                write_opts: storage_device::WriteOptions<'life2>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                self.0.write_with_opts(extent, offset, buffer, write_opts)
            }
            fn cell(&self) -> u64 {
                self.0.cell()
            }
            fn next_sequence<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<u64, Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.0.next_sequence()
            }
            fn free<'life0, 'async_trait>(
                &'life0 self,
                extent: ExtentId,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.0.free(extent)
            }
            fn root<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<Vec<u8>, Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.0.root()
            }
            fn commit_root<'life0, 'life1, 'async_trait>(
                &'life0 self,
                root: &'life1 [u8],
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.0.commit_root(root)
            }
            fn close<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.0.close()
            }
            fn flush<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.0.flush()
            }
            fn is_read_only(&self) -> bool {
                self.0.is_read_only()
            }
        }

        // 1. Write a v3 image (tree nodes + root v3).
        let dev = FakeDevice::new(1 << 20, BLOCK as u32).calm().with_storage_version(4);
        let ratchet = dev.storage_version_handle();
        let blocks = BlockDevice::open(DeviceHolder::new(dev), Options::default()).unwrap();
        blocks.write(0, &vec![0x55; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();
        let taken = blocks.device().take_when_dropped();
        drop(blocks);
        let holder = block_on(taken);

        // 2. Writable open on storage_version == Some(3) must fail hard; read-only still works.
        ratchet.store(3, Ordering::Release);
        let ro =
            BlockDevice::open_read_only(holder.snapshot().unwrap(), Options::default()).unwrap();
        let mut ro_buf = vec![0u8; BLOCK];
        ro.read(0, &mut ro_buf).unwrap();
        assert_eq!(ro_buf, vec![0x55; BLOCK]);
        assert!(
            BlockDevice::open(holder.snapshot().unwrap(), Options::default()).is_err(),
            "writable open of v3 image under storage=3 gate must fail"
        );

        // 3. Reopen through a device with `storage_version() == None` (DaemonDevice-like):
        //    capacity-only and regular flushes must keep root version == 3.
        let unv_dev = UnversionedDevice(holder.snapshot().unwrap());
        let unv_blocks = BlockDevice::open(DeviceHolder::new(unv_dev), Options::default()).unwrap();
        unv_blocks.flush_with_capacity(2 << 20).unwrap();
        let root_after_cap = block_on(unv_blocks.device().root()).unwrap();
        assert_eq!(
            u32::from_le_bytes(root_after_cap[8..12].try_into().unwrap()),
            3,
            "capacity-only flush on unversioned device must not downgrade v3 root to v2"
        );
        unv_blocks.write(0, &vec![0x66; BLOCK]).unwrap();
        unv_blocks.flush().unwrap();
        let root_after_write = block_on(unv_blocks.device().root()).unwrap();
        assert_eq!(
            u32::from_le_bytes(root_after_write[8..12].try_into().unwrap()),
            3,
            "regular flush on unversioned device must not downgrade v3 root to v2"
        );
    }

    /// Review 453 #2897 & review 458 #2918: an inconsistent on-disk root whose delta journal
    /// aliases a live radix-tree data extent in an unrelated uncached branch (even when the
    /// journal entry's declared block count spans past the extent's owner trailer!) must fail
    /// before freeing that extent on both overwrite cancellation and checkpoint.
    #[test]
    fn journal_retirement_refuses_to_free_aliased_radix_tree_extent() {
        let fanout = format::fanout(BLOCK) as u64;
        let dev = FakeDevice::new(1 << 20, BLOCK as u32).calm().with_storage_version(4);
        let blocks = BlockDevice::open(DeviceHolder::new(dev), Options::default()).unwrap();
        // Grow to a 2-level tree (> fanout chunks) with data at chunk 0 (leaf 0) and an unrelated
        // branch at chunk `fanout * 2` (leaf 2).
        blocks.resize((fanout * 3) * BLOCK as u64).unwrap();
        blocks.write(0, &vec![0x77; BLOCK]).unwrap();
        blocks.write(fanout * 2 * BLOCK as u64, &vec![0x55; BLOCK]).unwrap();
        blocks.flush().unwrap();
        let runs = blocks.runs(0, BLOCK as u64).unwrap();
        let data_ext = match runs[0].1 {
            Some(Contents::Extent { extent, .. }) => extent,
            _ => panic!("expected data extent"),
        };
        // Craft a corrupt v3 root that names `data_ext` (which sits in uncached leaf 0) as a
        // 3-block delta-journal entry over leaf 2 (spanning past the 1-block data + 1-block owner
        // trailer so any trailing EOF probe would read zeros!).
        let mut root = Root::decode(&block_on(blocks.device().root()).unwrap()).unwrap().unwrap();
        root.journal.push(JournalEntry {
            extent: data_ext,
            runs: vec![format::JournalRun { chunk_start: fanout * 2, blocks: 3 }],
        });
        block_on(blocks.device().commit_root(&root.encode_as(3).unwrap())).unwrap();

        // Reopen cold (leaf 0 is uncached) and overwrite leaf 2's chunks to force retirement:
        // authoritative tree reachability detects `data_ext` in leaf 0 and fails without freeing!
        let taken = blocks.device().take_when_dropped();
        drop(blocks);
        let reopened = BlockDevice::open(block_on(taken), Options::default()).unwrap();
        reopened.write(fanout * 2 * BLOCK as u64, &vec![0x88; BLOCK * 3]).unwrap();
        let err = reopened.flush().unwrap_err();
        assert!(
            err.to_string().contains("aliases a live radix-tree extent"),
            "expected authoritative alias rejection, got: {err:#}"
        );
        assert!(
            reopened.device().extents().contains(&data_ext),
            "aliased live radix-tree extent in uncached leaf must not be freed"
        );
        let mut leaf0 = vec![0u8; BLOCK];
        reopened.read(0, &mut leaf0).unwrap();
        assert_eq!(leaf0, vec![0x77; BLOCK]);
    }

    /// Review 452 #2889: minting at `u64::MAX - 1` must fail cleanly before writing/committing an
    /// unreadable root with `minted == u64::MAX`.
    #[test]
    fn sequence_exhaustion_at_u64_max_minus_1_fails_cleanly() {
        let device = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        blocks.write(0, &vec![0x11; BLOCK]).unwrap();
        blocks.flush().unwrap();

        blocks.inner.lock_sync().mint = u64::MAX - 1;
        blocks.write(0, &vec![0x22; BLOCK]).unwrap();
        assert!(
            blocks.flush().is_err(),
            "flush at mint == u64::MAX - 1 must fail before committing minted == u64::MAX"
        );
        // The previously committed root remains intact and readable.
        let reopened =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        let mut got = vec![0u8; BLOCK];
        reopened.read(0, &mut got).unwrap();
        assert_eq!(got, vec![0x11; BLOCK]);
    }

    /// Review 452 #2892: `flush_with_capacity` on an otherwise clean device must commit the new
    /// capacity while preserving any committed v3 delta journal.
    #[test]
    fn flush_with_capacity_on_clean_device_commits_capacity_and_preserves_journal() {
        struct CapDevice {
            inner: FakeDevice,
            committed_capacities: Arc<std::sync::Mutex<Vec<u64>>>,
        }
        impl Device for CapDevice {
            fn allocate_buffer(&self, size: usize) -> storage_device::buffer::BufferFuture<'_> {
                self.inner.allocate_buffer(size)
            }
            fn block_size(&self) -> u32 {
                self.inner.block_size()
            }
            fn block_count(&self) -> u64 {
                self.inner.block_count()
            }
            fn read<'life0, 'life1, 'async_trait>(
                &'life0 self,
                extent: ExtentId,
                offset: u64,
                buffer: storage_device::buffer::MutableBufferRef<'life1>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.read(extent, offset, buffer)
            }
            fn write_with_opts<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                extent: ExtentId,
                offset: u64,
                buffer: storage_device::buffer::BufferRef<'life1>,
                write_opts: storage_device::WriteOptions<'life2>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.write_with_opts(extent, offset, buffer, write_opts)
            }
            fn cell(&self) -> u64 {
                self.inner.cell()
            }
            fn storage_version(&self) -> Option<u32> {
                self.inner.storage_version()
            }
            fn next_sequence<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<u64, Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.next_sequence()
            }
            fn free<'life0, 'async_trait>(
                &'life0 self,
                extent: ExtentId,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.free(extent)
            }
            fn root<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<Vec<u8>, Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.root()
            }
            fn commit_root<'life0, 'life1, 'async_trait>(
                &'life0 self,
                root: &'life1 [u8],
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.commit_root(root)
            }
            fn commit_root_with_capacity<'life0, 'life1, 'async_trait>(
                &'life0 self,
                root: &'life1 [u8],
                cap: u64,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.committed_capacities.lock().unwrap().push(cap);
                self.inner.commit_root(root)
            }
            fn close<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.close()
            }
            fn flush<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.flush()
            }
            fn snapshot(&self) -> Result<DeviceHolder, Error> {
                self.inner.snapshot()
            }
            fn is_read_only(&self) -> bool {
                self.inner.is_read_only()
            }
        }

        let caps = Arc::new(std::sync::Mutex::new(Vec::new()));
        let device = CapDevice {
            inner: FakeDevice::new(1 << 20, BLOCK as u32).calm().with_storage_version(4),
            committed_capacities: caps.clone(),
        };
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        blocks.write(0, &vec![0x31; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();
        // Small overwrite goes into the v3 delta journal.
        blocks.write(BLOCK as u64, &vec![0x32; BLOCK]).unwrap();
        blocks.flush().unwrap();
        assert_eq!(blocks.inner.lock_sync().pages.journal().len(), 1);

        // No further block writes: flush_with_capacity must still commit the new capacity AND keep
        // the delta-journal block intact across reopen.
        let new_cap = 2 << 20;
        blocks.flush_with_capacity(new_cap).unwrap();
        assert_eq!(*caps.lock().unwrap(), vec![new_cap]);
        assert_eq!(blocks.inner.lock_sync().pages.journal().len(), 1);

        let reopened =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        assert_eq!(reopened.inner.lock_sync().pages.journal().len(), 1);
        let mut out = vec![0u8; BLOCK * 2];
        reopened.read(0, &mut out).unwrap();
        assert_eq!(&out[..BLOCK], &vec![0x31; BLOCK][..]);
        assert_eq!(&out[BLOCK..], &vec![0x32; BLOCK][..]);
    }

    /// Review 452 #2890 + doc-28: recorded crash recovery across a live `storage = 3 -> 4`
    /// upgrade preserves each crash's `storage_version` and recovers every intermediate state.
    #[test]
    fn recorded_crash_recovery_across_storage_3_to_4_upgrade() {
        let crashes = storage_device::fake_device::Crashes::every(452, 8);
        let device = FakeDevice::new(1 << 20, BLOCK as u32)
            .calm()
            .with_storage_version(3)
            .record_crashes(crashes.clone());
        let ratchet = device.storage_version_handle();
        let blocks = BlockDevice::open(DeviceHolder::new(device), Options::default()).unwrap();
        blocks.write(0, &vec![0x10; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();

        // Mark 1: pre-ratchet storage 3 small flush (v2 root).
        crashes.mark(1);
        blocks.write(BLOCK as u64, &vec![0x20; BLOCK]).unwrap();
        blocks.flush().unwrap();

        // Mark 2: ratchet live to storage 4 and issue v3 delta-journal small flush.
        ratchet.store(4, Ordering::Release);
        crashes.mark(2);
        blocks.write(BLOCK as u64 * 2, &vec![0x30; BLOCK]).unwrap();
        blocks.flush().unwrap();
        crashes.stop();

        let mut saw_v3 = 0usize;
        let mut saw_v4 = 0usize;
        for (mark, crashed_dev) in crashes.take() {
            let expected_ver = if mark == 1 { 3 } else { 4 };
            assert_eq!(
                crashed_dev.storage_version(),
                Some(expected_ver),
                "Crash::recovered must preserve storage_version at mark {mark}"
            );
            let reopened =
                BlockDevice::open(DeviceHolder::new(crashed_dev), Options::default()).unwrap();
            let mut got = vec![0u8; BLOCK * 4];
            reopened.read(0, &mut got).unwrap();
            assert_eq!(&got[..BLOCK], &vec![0x10; BLOCK][..]);
            if mark == 1 {
                saw_v3 += 1;
                assert!(
                    got[BLOCK..BLOCK * 2] == vec![0x10; BLOCK]
                        || got[BLOCK..BLOCK * 2] == vec![0x20; BLOCK]
                );
            } else {
                saw_v4 += 1;
                assert_eq!(&got[BLOCK..BLOCK * 2], &vec![0x20; BLOCK][..]);
                assert!(
                    got[BLOCK * 2..BLOCK * 3] == vec![0x10; BLOCK]
                        || got[BLOCK * 2..BLOCK * 3] == vec![0x30; BLOCK]
                );
            }
        }
        assert!(saw_v3 > 0 && saw_v4 > 0, "expected crashes on both sides of 3->4 ratchet");
    }

    /// review 541 #3504: devices supporting exact orphan enumeration (`supports_exact_orphan_scan`)
    /// are not capped by `MAX_STAGED_SPAN`, and crash recovery frees every staged orphan extent
    /// regardless of how far past `root.minted` it was minted.
    #[test]
    fn exact_orphan_scan_stages_past_span_and_recovers_every_orphan() {
        let fake = FakeDevice::new(4096, BLOCK as u32).calm().with_exact_orphan_scan();
        let blocks = BlockDevice::open(DeviceHolder::new(fake), Options::default()).unwrap();
        blocks.resize(BLOCK as u64 * 4).unwrap();
        blocks.write(0, &vec![0x11; BLOCK]).unwrap();
        blocks.flush().unwrap();

        // Advance `inner.mint` beyond `base_minted + MAX_STAGED_SPAN` and stage uncommitted writes.
        blocks.write(BLOCK as u64, &vec![0x22; BLOCK]).unwrap();
        blocks.stage().unwrap();
        {
            let mut inner = blocks.lock().unwrap();
            inner.mint += MAX_STAGED_SPAN + 500;
        }
        blocks.write(BLOCK as u64 * 2, &vec![0x33; BLOCK]).unwrap();
        blocks.stage().unwrap();

        let (before_extents, before_root) = {
            let inner = blocks.lock().unwrap();
            let staged_count = inner.staged.as_ref().map_or(0, |s| s.extents.len());
            assert!(staged_count >= 2, "expected staged extents, got {staged_count}");
            drop(inner);
            let live = block_on(blocks.device.live_extents_since(0)).unwrap().unwrap();
            let root = block_on(blocks.device.root()).unwrap();
            (live, root)
        };
        let fake2 = FakeDevice::new(4096, BLOCK as u32).calm().with_exact_orphan_scan();
        fake2.corrupt(|map, root| {
            *root = before_root;
            for ext in &before_extents {
                let mut buf = block_on(blocks.device.allocate_buffer(BLOCK));
                if block_on(blocks.device.read(*ext, 0, buf.as_mut())).is_ok() {
                    map.insert(*ext, buf.as_slice().to_vec());
                }
            }
        });
        let far_orphan = ExtentId::new(fake2.cell(), MAX_STAGED_SPAN + 999);
        fake2.corrupt(|map, _| {
            map.insert(far_orphan, vec![0xEE; BLOCK]);
        });
        assert!(fake2.held(far_orphan).is_some());

        let reopened = BlockDevice::open(DeviceHolder::new(fake2), Options::default()).unwrap();
        let remaining = block_on(reopened.device.live_extents_since(0)).unwrap().unwrap();
        assert!(
            !remaining.contains(&far_orphan),
            "exact orphan scan must free staged orphan past MAX_STAGED_SPAN"
        );
        let mut got = vec![0u8; BLOCK * 3];
        reopened.read(0, &mut got).unwrap();
        assert_eq!(&got[..BLOCK], &vec![0x11; BLOCK][..]);
        assert_eq!(&got[BLOCK..], &vec![0u8; BLOCK * 2][..]);
    }

    /// Board 16110: `pin_runs` defers dying-extent reclamation across `flush()`,
    /// `ready_dying_extents` exposes the queued dying batch once it reaches `DYING_KEPT`, and
    /// dropping the pin followed by `reclaim_deferred_dying` frees every queued extent.
    #[test]
    fn pin_runs_defers_dying_and_reports_ready_dying_extents() {
        let fake = FakeDevice::new(4096, BLOCK as u32)
            .calm()
            .with_storage_version(2)
            .with_exact_orphan_scan();
        let blocks = BlockDevice::open(DeviceHolder::new(fake), Options::default()).unwrap();
        blocks.resize(BLOCK as u64 * 4).unwrap();

        let pin = blocks.pin_runs();
        for i in 0..(DYING_KEPT + 4) {
            let byte = ((i % 250) + 1) as u8;
            blocks.write(0, &vec![byte; BLOCK]).unwrap();
            blocks.flush().unwrap();
        }

        let ready = blocks.ready_dying_extents();
        assert!(
            ready.len() >= DYING_KEPT,
            "expected at least DYING_KEPT ({DYING_KEPT}) ready dying extents while pinned, got {}",
            ready.len()
        );
        // Every queued dying extent must still be held on the device while pinned.
        let held_before: BTreeSet<ExtentId> =
            block_on(blocks.device.live_extents_since(0)).unwrap().unwrap().into_iter().collect();
        for ext in &ready {
            assert!(held_before.contains(ext), "pinned dying extent {ext:?} was freed early");
        }

        drop(pin);
        let cancel = AtomicBool::new(false);
        blocks.reclaim_deferred_dying(&cancel);
        assert!(
            blocks.ready_dying_extents().is_empty(),
            "ready_dying_extents must be empty after reclaim_deferred_dying"
        );
        let held_after: BTreeSet<ExtentId> =
            block_on(blocks.device.live_extents_since(0)).unwrap().unwrap().into_iter().collect();
        for ext in &ready {
            assert!(!held_after.contains(ext), "dying extent {ext:?} remained after reclaim");
        }
    }

    /// Gated `Device` wrapper for board 16872 concurrency tests: pauses matching `read` calls
    /// until `release` is signaled, tracking peak concurrent reads in flight.
    struct GatedReadDevice {
        inner: DeviceHolder,
        gate_target: Arc<std::sync::Mutex<Option<GateState>>>,
    }

    struct GateState {
        wait_for: usize,
        arrived: usize,
        peak: usize,
        waiters: Vec<futures::channel::oneshot::Sender<()>>,
        /// Optional external hold: if `true`, stays parked even once `arrived >= wait_for` until
        /// explicitly released by the test.
        hold_open: bool,
        notify_arrived: Option<futures::channel::oneshot::Sender<()>>,
    }

    impl GateState {
        fn new(wait_for: usize) -> Self {
            Self {
                wait_for,
                arrived: 0,
                peak: 0,
                waiters: Vec::new(),
                hold_open: false,
                notify_arrived: None,
            }
        }
    }

    impl GatedReadDevice {
        fn wrap(inner: DeviceHolder) -> (Self, Arc<std::sync::Mutex<Option<GateState>>>) {
            let gate = Arc::new(std::sync::Mutex::new(None));
            (Self { inner, gate_target: Arc::clone(&gate) }, gate)
        }
    }

    impl Device for GatedReadDevice {
        fn allocate_buffer(&self, size: usize) -> storage_device::buffer::BufferFuture<'_> {
            self.inner.allocate_buffer(size)
        }
        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }
        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }
        fn read<'life0, 'life1, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
            offset: u64,
            buffer: storage_device::buffer::MutableBufferRef<'life1>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let rx = {
                    let mut guard = self.gate_target.lock().unwrap();
                    if let Some(state) = guard.as_mut() {
                        state.arrived += 1;
                        state.peak = state.peak.max(state.arrived);
                        if state.arrived >= state.wait_for {
                            if let Some(tx) = state.notify_arrived.take() {
                                // Receiver may have been dropped if test timed out.
                                let _ = tx.send(());
                            }
                            if !state.hold_open {
                                for tx in state.waiters.drain(..) {
                                    // Best-effort wake of concurrent sibling readers.
                                    let _ = tx.send(());
                                }
                                None
                            } else {
                                let (tx, rx) = futures::channel::oneshot::channel();
                                state.waiters.push(tx);
                                Some(rx)
                            }
                        } else {
                            let (tx, rx) = futures::channel::oneshot::channel();
                            state.waiters.push(tx);
                            Some(rx)
                        }
                    } else {
                        None
                    }
                };
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
                self.inner.read(extent, offset, buffer).await
            })
        }
        fn write_with_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
            offset: u64,
            buffer: storage_device::buffer::BufferRef<'life1>,
            write_opts: storage_device::WriteOptions<'life2>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.write_with_opts(extent, offset, buffer, write_opts)
        }
        fn cell(&self) -> u64 {
            self.inner.cell()
        }
        fn storage_version(&self) -> Option<u32> {
            self.inner.storage_version()
        }
        fn next_sequence<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<u64, Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.next_sequence()
        }
        fn free<'life0, 'async_trait>(
            &'life0 self,
            extent: ExtentId,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.free(extent)
        }
        fn root<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<u8>, Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.root()
        }
        fn commit_root<'life0, 'life1, 'async_trait>(
            &'life0 self,
            root: &'life1 [u8],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.commit_root(root)
        }
        fn close<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.close()
        }
        fn flush<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), Error>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.flush()
        }
        fn is_read_only(&self) -> bool {
            self.inner.is_read_only()
        }
    }

    /// Board 16872: two concurrent unmapped `BlockDevice::read` calls execute their device I/O in
    /// parallel without holding `BlockDevice`'s mutex, and a single multi-extent read fetches all
    /// distinct extents concurrently.
    #[test]
    fn unlocked_reads_and_multi_extent_reads_execute_in_parallel() {
        // Commit 4 separate extents (one per block) and reopen cold so `journal_cache` is empty
        // and every block must be fetched from its distinct extent on `Device`.
        let setup = BlockDevice::open(
            DeviceHolder::new(FakeDevice::new(4096, BLOCK as u32).calm()),
            Options::default(),
        )
        .unwrap();
        setup.resize(BLOCK as u64 * 4).unwrap();
        for b in 0..4u8 {
            setup.write(b as u64 * BLOCK as u64, &vec![b + 1; BLOCK]).unwrap();
            setup.flush().unwrap();
        }
        let snapshot = setup.device().snapshot().unwrap();
        let (gated, gate) = GatedReadDevice::wrap(snapshot);
        let blocks = BlockDevice::open(DeviceHolder::new(gated), Options::default()).unwrap();
        // Populate radix tree cache first by reading with gate disabled.
        let mut warm = vec![0u8; BLOCK * 4];
        blocks.read(0, &mut warm).unwrap();

        // 1. Single multi-extent read across 4 distinct extents must issue all 4 device reads
        //    concurrently (would deadlock on wait_for=4 if read_extent_pieces were serial).
        *gate.lock().unwrap() = Some(GateState::new(4));
        let mut got = vec![0u8; BLOCK * 4];
        blocks.read(0, &mut got).unwrap();
        assert_eq!(got, warm);
        assert_eq!(gate.lock().unwrap().as_ref().unwrap().peak, 4);

        // 2. Two independent threads calling `BlockDevice::read` on different offsets must overlap
        //    at `Device::read` (would deadlock on wait_for=2 if `BlockDevice::read` held mutex).
        *gate.lock().unwrap() = Some(GateState::new(2));
        let b1 = Arc::clone(&blocks);
        let b2 = Arc::clone(&blocks);
        let t1 = std::thread::spawn(move || {
            let mut buf = vec![0u8; BLOCK];
            b1.read(0, &mut buf).unwrap();
            buf
        });
        let t2 = std::thread::spawn(move || {
            let mut buf = vec![0u8; BLOCK];
            b2.read(BLOCK as u64 * 2, &mut buf).unwrap();
            buf
        });
        assert_eq!(t1.join().unwrap(), vec![1u8; BLOCK]);
        assert_eq!(t2.join().unwrap(), vec![3u8; BLOCK]);
        assert_eq!(gate.lock().unwrap().as_ref().unwrap().peak, 2);
        assert_eq!(blocks.reclaim.lock().unwrap().active_runs, 0);
    }

    /// Board 16872: an unlocked `BlockDevice::read` pins `active_runs` so concurrent writes and
    /// flushes cannot free its referenced extents before the read finishes, and returns consistent
    /// pre-overwrite bytes.
    #[test]
    fn unlocked_read_defers_extent_reclaim_across_concurrent_flush() {
        let fake = FakeDevice::new(4096, BLOCK as u32).calm();
        let (gated, gate) = GatedReadDevice::wrap(DeviceHolder::new(fake));
        let blocks = BlockDevice::open(DeviceHolder::new(gated), Options::default()).unwrap();
        blocks.resize(BLOCK as u64 * 4).unwrap();
        blocks.write(0, &vec![0xAA; BLOCK]).unwrap();
        blocks.flush().unwrap();
        // Warm tree nodes so only the data extent read hits the gate.
        let mut warm = vec![0u8; BLOCK];
        blocks.read(0, &mut warm).unwrap();
        assert_eq!(warm, vec![0xAA; BLOCK]);

        let (arrived_tx, arrived_rx) = futures::channel::oneshot::channel();
        {
            let mut st = GateState::new(1);
            st.hold_open = true;
            st.notify_arrived = Some(arrived_tx);
            *gate.lock().unwrap() = Some(st);
        }
        let reader_blocks = Arc::clone(&blocks);
        let reader = std::thread::spawn(move || {
            let mut buf = vec![0u8; BLOCK];
            reader_blocks.read(0, &mut buf).unwrap();
            buf
        });
        block_on(arrived_rx).unwrap();
        assert_eq!(
            blocks.reclaim.lock().unwrap().active_runs,
            1,
            "in-flight unlocked read must hold active_runs == 1"
        );

        // Overwrite and flush enough times to pass DYING_KEPT; active_runs > 0 must defer freeing
        // the extent the paused reader is reading.
        for i in 0..(DYING_KEPT + 2) {
            let byte = ((i % 200) + 1) as u8;
            blocks.write(0, &vec![byte; BLOCK]).unwrap();
            blocks.flush().unwrap();
        }
        assert!(
            !blocks.ready_dying_extents().is_empty(),
            "dying extents must be deferred while unlocked read is active"
        );

        // Release the paused reader; it must still read the original 0xAA extent cleanly!
        {
            let mut guard = gate.lock().unwrap();
            let state = guard.as_mut().unwrap();
            state.hold_open = false;
            for tx in state.waiters.drain(..) {
                let _ = tx.send(());
            }
            *guard = None;
        }
        assert_eq!(reader.join().unwrap(), vec![0xAA; BLOCK]);
        assert_eq!(blocks.reclaim.lock().unwrap().active_runs, 0);
        let mut after = vec![0u8; BLOCK];
        blocks.read(0, &mut after).unwrap();
        assert_eq!(after, vec![(((DYING_KEPT + 1) % 200) + 1) as u8; BLOCK]);
    }

    /// Regression test: `resolve_extents_async` handles sparse multi-level trees containing
    /// unallocated hole branches, out-of-range offsets, and post-overwrite CoW extents without
    /// panicking (`Tree::at` panics on missing hole parent nodes).
    #[test]
    fn resolve_extents_async_handles_sparse_holes_and_cow_overwrites() {
        // 4 GiB sparse disk (1<<20 blocks of 4 KiB) forces a height-3 radix tree with sparse holes.
        let fake = FakeDevice::new(1 << 20, BLOCK as u32).calm();
        let blocks = BlockDevice::open(DeviceHolder::new(fake), Options::default()).unwrap();
        let disk_size = (1u64 << 20) * BLOCK as u64;

        let first_off = 0u64;
        let hole_off = 512u64 << 20;
        let far_off = 2u64 << 30;
        blocks.write(first_off, &vec![0x11; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();
        blocks.write(far_off, &vec![0x22; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();

        // Reopen cold so no radix-tree nodes are cached in memory yet.
        let cold =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        let resolved = block_on(cold.resolve_extents_async(
            &[
                (hole_off, (BLOCK * 4) as u64),
                (first_off, (BLOCK * 4) as u64),
                (far_off, (BLOCK * 4) as u64),
                (disk_size + 4096, 4096),
            ],
            || true,
        ))
        .unwrap();
        assert_eq!(resolved.len(), 2, "must resolve both written regions and skip holes cleanly");
        assert_eq!(resolved[0].2, (BLOCK * 4) as u64);
        assert_eq!(resolved[1].2, (BLOCK * 4) as u64);

        // Overwrite `first_off` (CoW rotates its ExtentId) and verify logical offset resolves to
        // the new extent.
        blocks.write(first_off, &vec![0x33; BLOCK * 4]).unwrap();
        blocks.flush().unwrap();
        let cold2 =
            BlockDevice::open(blocks.device().snapshot().unwrap(), Options::default()).unwrap();
        let resolved2 = block_on(cold2.resolve_extents_async(
            &[(first_off, (BLOCK * 4) as u64), (hole_off, (BLOCK * 4) as u64)],
            || true,
        ))
        .unwrap();
        assert_eq!(resolved2.len(), 1);
        assert_ne!(resolved2[0].0, resolved[0].0, "CoW overwrite must resolve to rotated extent");
    }
}
