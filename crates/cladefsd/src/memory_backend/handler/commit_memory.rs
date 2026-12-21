// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Daemon-scoped memory accounting, backpressure, and governor relief for Linux `F_DISK`
//! asynchronous commit queues, per-VM buffer pools, and shared copy/flush worker scratch buffers.

use super::*;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicUsize, fence};

/// Default daemon-wide cap on active `F_DISK` commit queues when no tighter governor allowance is
/// set. Allows 8 concurrent VMs at full 32 MiB queue depth while preventing hundreds of VMs from
/// accumulating gigabytes of ungoverned daemon heap.
pub(crate) const DEFAULT_TOTAL_DISK_COMMIT_BYTES: u64 = 256 << 20;

/// Default daemon-wide cap on idle pooled `F_DISK` snapshot buffers across all VMs.
#[cfg(target_os = "linux")]
const DEFAULT_TOTAL_POOL_BYTES: u64 = 64 << 20;

/// Minimum governed `F_DISK` commit budget so at least one `PERSIST_CHUNK` (1 MiB) commit can
/// always proceed without starving under a tight daemon cap.
pub(crate) const MIN_GOVERNED_DISK_COMMIT_BYTES: u64 = PERSIST_CHUNK as u64;

/// Interface implemented by each VM's [`FlushShared`] so [`DiskCommitMemory`] can trim idle
/// buffer pools and urge lingering queues during governor relief without knowing `B`.
#[cfg(target_os = "linux")]
pub(super) trait DiskCommitQueue: Send + Sync {
    fn shrink_pool(&self);
    fn urge_flush(&self);
}

/// Daemon-scoped memory budget and relief coordinator for `F_DISK` commit queues, pooled snapshot
/// buffers, and worker scratch buffers.
pub(crate) struct DiskCommitMemory {
    active_bytes: AtomicU64,
    pooled_bytes: AtomicU64,
    peak_bytes: AtomicU64,
    limit: AtomicU64,
    #[cfg(target_os = "linux")]
    combined_limit: AtomicU64,
    #[cfg(target_os = "linux")]
    pool_limit: AtomicU64,
    #[cfg(target_os = "linux")]
    pressured: AtomicBool,
    #[cfg(target_os = "linux")]
    block_buffers: Arc<block_device::MemoryTracker>,
    #[cfg(target_os = "linux")]
    waiting: AtomicUsize,
    #[cfg(target_os = "linux")]
    next_waiter_id: AtomicU64,
    #[cfg(target_os = "linux")]
    waiters: Mutex<Vec<(u64, std::sync::Weak<Bell>)>>,
    #[cfg(target_os = "linux")]
    workers: Mutex<Vec<std::sync::Weak<dyn DiskCommitQueue>>>,
}

impl DiskCommitMemory {
    pub(crate) fn new(block_buffers: Arc<block_device::MemoryTracker>) -> Arc<Self> {
        #[cfg(not(target_os = "linux"))]
        let _ = block_buffers;
        let memory = Arc::new(Self {
            active_bytes: AtomicU64::new(0),
            pooled_bytes: AtomicU64::new(0),
            peak_bytes: AtomicU64::new(0),
            limit: AtomicU64::new(DEFAULT_TOTAL_DISK_COMMIT_BYTES),
            #[cfg(target_os = "linux")]
            combined_limit: AtomicU64::new(DEFAULT_TOTAL_DISK_COMMIT_BYTES.saturating_mul(2)),
            #[cfg(target_os = "linux")]
            pool_limit: AtomicU64::new(DEFAULT_TOTAL_POOL_BYTES),
            #[cfg(target_os = "linux")]
            pressured: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            block_buffers,
            #[cfg(target_os = "linux")]
            waiting: AtomicUsize::new(0),
            #[cfg(target_os = "linux")]
            next_waiter_id: AtomicU64::new(1),
            #[cfg(target_os = "linux")]
            waiters: Mutex::new(Vec::new()),
            #[cfg(target_os = "linux")]
            workers: Mutex::new(Vec::new()),
        });
        #[cfg(target_os = "linux")]
        {
            let weak = Arc::downgrade(&memory);
            memory.block_buffers.set_on_release(Arc::new(move || {
                if let Some(mem) = weak.upgrade() {
                    mem.wake_waiters();
                }
            }));
        }
        memory
    }

    /// Bytes currently held by active (queued, in-flight, or checked-out) `F_DISK` commit buffers.
    pub(crate) fn active_bytes(&self) -> u64 {
        self.active_bytes.load(Ordering::Acquire)
    }

    /// Bytes currently held by idle per-VM `F_DISK` buffer pools.
    pub(crate) fn pooled_bytes(&self) -> u64 {
        self.pooled_bytes.load(Ordering::Acquire)
    }

    /// Bytes currently held by the shared Linux copy and flush worker pools' scratch/coalesce
    /// buffers (`0` on non-Linux or when no pool has been initialized).
    pub(crate) fn scratch_bytes(&self) -> u64 {
        #[cfg(target_os = "linux")]
        {
            DiskFlushPool::scratch_bytes().saturating_add(DiskCopyPool::scratch_bytes())
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }

    /// Total bytes held by `F_DISK` commit queues, idle buffer pools, and worker scratch buffers.
    pub(crate) fn total_bytes(&self) -> u64 {
        self.active_bytes().saturating_add(self.pooled_bytes()).saturating_add(self.scratch_bytes())
    }

    /// High-water mark of `active_bytes + pooled_bytes` observed on this daemon.
    pub(crate) fn peak_bytes(&self) -> u64 {
        self.peak_bytes.load(Ordering::Relaxed).max(self.total_bytes())
    }

    /// Current governed active limit for in-flight `F_DISK` commit snapshots.
    pub(crate) fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }

    /// Whether the governor or backpressure has marked `F_DISK` commit queues pressured (bypassing
    /// the 5 ms coalescing linger window).
    #[cfg(target_os = "linux")]
    pub(super) fn is_pressured(&self) -> bool {
        self.pressured.load(Ordering::Relaxed)
    }

    /// Per-chunk byte cap for multi-chunk asynchronous `F_DISK` commits, scaled down under tight
    /// memory budgets so individual snapshot chunks fit comfortably inside `limit`.
    #[cfg(target_os = "linux")]
    pub(super) fn async_chunk_cap(&self) -> usize {
        let ps = page_size().max(1);
        let limit = self.limit.load(Ordering::Relaxed);
        let target =
            (limit / 4).clamp(MIN_GOVERNED_DISK_COMMIT_BYTES, MAX_ASYNC_DISK_COMMIT_BYTES as u64);
        ((target / ps) * ps).max(ps) as usize
    }

    /// Staging threshold for synchronous `F_DISK` commits (`commit_runs`), keeping `BlockDevice`'s
    /// uncommitted `dirty_buf` bounded inside the governed budget.
    #[cfg(target_os = "linux")]
    pub(super) fn sync_stage_cap(&self) -> usize {
        self.async_chunk_cap()
    }

    /// Applies the governor's active commit limit, combined (`active + block_buffers`) ceiling, and
    /// idle buffer target, shrinking idle per-VM buffer pools and worker scratch buffers and urging
    /// lingering queues when under pressure.
    pub(crate) fn govern(&self, active_limit: u64, combined_limit: u64, idle_target: u64) {
        let active_limit = active_limit.max(MIN_GOVERNED_DISK_COMMIT_BYTES);
        let combined_limit = combined_limit.max(active_limit);
        let prev = self.limit.swap(active_limit, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        {
            let prev_combined = self.combined_limit.swap(combined_limit, Ordering::Relaxed);
            if active_limit > prev || combined_limit > prev_combined {
                self.wake_waiters();
            }
            let total = self.total_bytes();
            let new_pool_limit =
                if total > idle_target || idle_target < 2 * MIN_GOVERNED_DISK_COMMIT_BYTES {
                    0
                } else {
                    (idle_target / 2).min(DEFAULT_TOTAL_POOL_BYTES)
                };
            self.pool_limit.store(new_pool_limit, Ordering::Relaxed);
            if self.pooled_bytes() > new_pool_limit {
                let workers = self.live_workers();
                for worker in workers {
                    if self.pooled_bytes() <= new_pool_limit {
                        break;
                    }
                    worker.shrink_pool();
                }
            }
            let active = self.active_bytes();
            let active_plus_block = active.saturating_add(self.block_buffers.held());
            if self.scratch_bytes() > 0
                && (self.total_bytes() > idle_target || active_plus_block >= combined_limit)
            {
                DiskFlushPool::shrink_scratch();
                DiskCopyPool::shrink_scratch();
            }
            let pressured = active >= active_limit / 2
                || active_plus_block >= combined_limit.saturating_mul(3) / 4
                || self.total_bytes() > idle_target;
            self.pressured.store(pressured, Ordering::Relaxed);
            if pressured && active > 0 {
                self.urge_all();
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (prev, combined_limit, idle_target);
        }
    }

    #[cfg(target_os = "linux")]
    fn record_peak(&self) {
        let total = self.total_bytes();
        self.peak_bytes.fetch_max(total, Ordering::Relaxed);
    }

    #[cfg(target_os = "linux")]
    pub(super) fn register_queue(&self, queue: &Arc<dyn DiskCommitQueue>) {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        workers.retain(|w| w.strong_count() > 0);
        workers.push(Arc::downgrade(queue));
    }

    #[cfg(target_os = "linux")]
    fn live_workers(&self) -> Vec<Arc<dyn DiskCommitQueue>> {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut live = Vec::with_capacity(workers.len());
        workers.retain(|w| match w.upgrade() {
            Some(q) => {
                live.push(q);
                true
            }
            None => false,
        });
        live
    }

    /// Wakes every tracked `FlushShared` with queued commits so they bypass the coalescing linger
    /// window and release memory immediately.
    #[cfg(target_os = "linux")]
    pub(super) fn urge_all(&self) {
        self.pressured.store(true, Ordering::Relaxed);
        for worker in self.live_workers() {
            worker.urge_flush();
        }
    }

    /// Registers `bell` to be rung whenever active commit or `BlockDevice` memory decreases (or
    /// the governed limit rises). Removes the registration and drops its waiting count
    /// automatically when dropped so only actively blocked VMs are woken.
    #[cfg(target_os = "linux")]
    pub(super) fn register_waiter<'a>(&'a self, bell: &Arc<Bell>) -> CommitWaitGuard<'a> {
        let id = self.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
            waiters.retain(|(_, w)| w.strong_count() > 0);
            waiters.push((id, Arc::downgrade(bell)));
        }
        // Pairs with the `SeqCst` fence + `waiting.load(SeqCst)` in `wake_waiters()` so neither a
        // waiter nor a concurrent releaser can both observe stale values (Dekker store-load order).
        self.waiting.fetch_add(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        CommitWaitGuard { memory: self, id }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn wake_waiters(&self) {
        fence(Ordering::SeqCst);
        if self.waiting.load(Ordering::SeqCst) == 0 {
            return;
        }
        let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        waiters.retain(|(_, w)| match w.upgrade() {
            Some(bell) => {
                bell.ring();
                true
            }
            None => false,
        });
    }

    /// Non-blocking attempt to reserve `bytes` of active commit memory against both `limit`
    /// (active `F_DISK` snapshots) and `combined_limit` (`active + BlockDevice` dirty/plan
    /// buffers). Always succeeds when `active_bytes == 0` so at least one commit can always make
    /// progress.
    #[cfg(target_os = "linux")]
    pub(super) fn try_reserve_active(self: &Arc<Self>, bytes: usize) -> Option<CommitReservation> {
        if bytes == 0 {
            return Some(CommitReservation { bytes: 0, memory: Arc::clone(self) });
        }
        let want = bytes as u64;
        let active_limit = self.limit.load(Ordering::Relaxed);
        let combined_limit = self.combined_limit.load(Ordering::Relaxed).max(active_limit);
        let block_held = self.block_buffers.held();
        let mut cur = self.active_bytes.load(Ordering::Acquire);
        loop {
            let fits = cur == 0
                || (cur.saturating_add(want) <= active_limit
                    && cur.saturating_add(block_held).saturating_add(want) <= combined_limit);
            if !fits {
                return None;
            }
            let next = cur.saturating_add(want);
            match self.active_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.record_peak();
                    return Some(CommitReservation { bytes, memory: Arc::clone(self) });
                }
                Err(observed) => cur = observed,
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn add_active(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.active_bytes.fetch_add(bytes as u64, Ordering::AcqRel);
        self.record_peak();
    }

    #[cfg(target_os = "linux")]
    pub(super) fn sub_active(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let prev = self.active_bytes.fetch_sub(bytes as u64, Ordering::AcqRel);
        debug_assert!(
            prev >= bytes as u64,
            "DiskCommitMemory active_bytes underflow: {prev} < {bytes}"
        );
        self.wake_waiters();
    }

    #[cfg(target_os = "linux")]
    pub(super) fn try_admit_pooled(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return false;
        }
        let add = bytes as u64;
        let cap = self.pool_limit.load(Ordering::Relaxed);
        let mut cur = self.pooled_bytes.load(Ordering::Acquire);
        loop {
            if cur.saturating_add(add) > cap {
                return false;
            }
            let next = cur.saturating_add(add);
            match self.pooled_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.record_peak();
                    return true;
                }
                Err(observed) => cur = observed,
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn sub_pooled(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let prev = self.pooled_bytes.fetch_sub(bytes as u64, Ordering::AcqRel);
        debug_assert!(
            prev >= bytes as u64,
            "DiskCommitMemory pooled_bytes underflow: {prev} < {bytes}"
        );
    }
}

/// Scoped guard unregistering a blocked VM's bell and decrementing `DiskCommitMemory::waiting`
/// when it finishes waiting.
#[cfg(target_os = "linux")]
pub(super) struct CommitWaitGuard<'a> {
    memory: &'a DiskCommitMemory,
    id: u64,
}

#[cfg(target_os = "linux")]
impl Drop for CommitWaitGuard<'_> {
    fn drop(&mut self) {
        self.memory.waiting.fetch_sub(1, Ordering::SeqCst);
        let mut waiters = self.memory.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        waiters.retain(|(id, w)| *id != self.id && w.strong_count() > 0);
    }
}

/// Active byte reservation in [`DiskCommitMemory`], released automatically on drop unless
/// converted into a [`CommitBuf`].
#[cfg(target_os = "linux")]
pub(super) struct CommitReservation {
    bytes: usize,
    memory: Arc<DiskCommitMemory>,
}

#[cfg(target_os = "linux")]
impl CommitReservation {
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Converts this reservation into a [`CommitBuf`] owning `buf`, reconciling `active_bytes`
    /// with `buf.capacity()`.
    pub(super) fn into_buf(mut self, buf: Vec<u8>) -> CommitBuf {
        let actual = buf.capacity();
        let reserved = std::mem::take(&mut self.bytes);
        let memory = Arc::clone(&self.memory);
        if actual > reserved {
            memory.add_active(actual - reserved);
        } else if reserved > actual {
            memory.sub_active(reserved - actual);
        }
        CommitBuf { buf, charged: actual, memory: Some(memory) }
    }
}

#[cfg(target_os = "linux")]
impl Drop for CommitReservation {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.memory.sub_active(self.bytes);
        }
    }
}

/// A `Vec<u8>` whose allocated heap capacity is charged to [`DiskCommitMemory::active_bytes`]
/// until recycled into a VM's `buf_pool` or dropped.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct CommitBuf {
    pub(super) buf: Vec<u8>,
    pub(super) charged: usize,
    pub(super) memory: Option<Arc<DiskCommitMemory>>,
}

#[cfg(target_os = "linux")]
impl CommitBuf {
    pub(super) fn empty() -> Self {
        Self::default()
    }

    pub(super) fn attach(&mut self, memory: &Arc<DiskCommitMemory>) {
        if self.memory.is_some() {
            return;
        }
        let cap = self.buf.capacity();
        if cap > 0 {
            memory.add_active(cap);
            self.charged = cap;
        }
        self.memory = Some(Arc::clone(memory));
    }

    pub(super) fn sync(&mut self) {
        let Some(memory) = &self.memory else {
            self.charged = 0;
            return;
        };
        let actual = self.buf.capacity();
        if actual > self.charged {
            memory.add_active(actual - self.charged);
        } else if self.charged > actual {
            memory.sub_active(self.charged - actual);
        }
        self.charged = actual;
    }

    pub(super) fn resize(&mut self, new_len: usize, value: u8) {
        self.buf.resize(new_len, value);
        self.sync();
    }

    pub(super) fn len(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(target_os = "linux")]
impl From<Vec<u8>> for CommitBuf {
    fn from(buf: Vec<u8>) -> Self {
        Self { buf, charged: 0, memory: None }
    }
}

#[cfg(target_os = "linux")]
impl std::ops::Deref for CommitBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

#[cfg(target_os = "linux")]
impl std::ops::DerefMut for CommitBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

#[cfg(target_os = "linux")]
impl Drop for CommitBuf {
    fn drop(&mut self) {
        if self.charged > 0
            && let Some(memory) = &self.memory
        {
            memory.sub_active(self.charged);
        }
    }
}
