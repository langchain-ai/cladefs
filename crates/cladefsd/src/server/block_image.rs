// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Daemon-managed [`BlockDevice`] attached to a VM-socket [`Connection`] (`BLOCK_ATTACH`,
//! `BLOCK_FAULT`, `BLOCK_COMMIT`, `BLOCK_DISCARD`).
//!
//! Moves `BlockDevice` (radix tree, v3 delta journal, sparse compaction, dying-extent reclamation)
//! and coalesced asynchronous `Ordered` commits into `cladefsd`, matching Firecracker's `F_DISK`
//! pipeline for direct SQLite (`sqlite_cladefs`) and unkernel DAX (`cladefs_gofer`) clients.

use super::*;
use block_device::{BlockDevice, Contents};
use cladefs_wire::codec::{BlockAttached, BlockRun};
use std::collections::VecDeque;
use std::ops::Range;
#[cfg(not(madsim))]
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Maximum blocks per extent (512 × 4 KiB = 2 MiB), matching `F_DISK` so bulk writes stay inside
/// segments rather than creating standalone own-extent files.
const MAX_EXTENT_BLOCKS: u32 = 512;
#[cfg(not(madsim))]
const _: () = assert!(MAX_EXTENT_BLOCKS == crate::disk_image::MAX_EXTENT_BLOCKS);

/// Sparse-extent compaction denominator (8 = < 12.5% live), matching `F_DISK` (board 15418).
const SPARSE_DENOM: u64 = 8;

/// Cap on cached radix-tree nodes per attached block image (matching `F_DISK`).
const MAX_CACHED_NODES: usize = 512;

/// Maximum buffered + in-flight bytes queued for asynchronous coalesced `Ordered` commits.
const MAX_QUEUED_BYTES: usize = 64 << 20;

/// Maximum queued asynchronous `Ordered` commits before backpressure.
const MAX_QUEUED_COMMITS: usize = 256;

/// Local disk / allotment headroom safety margin required before acknowledging an `Ordered` commit
/// asynchronously; below this margin, commits flush synchronously so `ENOSPC` returns directly.
const HEADROOM_MARGIN: u64 = 64 << 20;

/// Maximum linger from the oldest queued `Ordered` commit to coalesce consecutive commits into a
/// single `BlockDevice::flush()`.
const COALESCE_WINDOW: Duration = Duration::from_millis(5);

/// Queued commit count that triggers an immediate coalesced flush without lingering.
const COALESCE_COMMITS: usize = 64;

/// Queued dirty bytes that trigger an immediate coalesced flush without lingering.
const COALESCE_BYTES: usize = 8 << 20;

/// Backoff before retrying an already-acknowledged async batch after a transient `ENOSPC` while
/// un-uploaded local segments are draining to object storage or another writer frees disk space.
const ENOSPC_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Maximum time an already-acknowledged async batch retries `ENOSPC` when no local uploads are
/// pending before failing the image with `EIO` (so transient external disk-full windows recover
/// while permanent disk-full never hangs `drain()` or wedges clients retrying `ENOSPC` forever).
const MAX_ENOSPC_RETRY_WITHOUT_UPLOADS: Duration = Duration::from_secs(5);

/// Maximum coalesced disjoint discard ranges queued between `BLOCK_DISCARD` and `BLOCK_COMMIT`.
const MAX_PENDING_DISCARDS: usize = 4096;

/// Maximum retries in `fault_map` if a concurrent flush advances `BlockDevice::tree_epoch()`.
const MAX_FAULT_RETRIES: usize = 16;

/// Buffer pool caps (sized up to 4 MiB so multi-MiB batch commits avoid per-txn `mmap`/`munmap`
/// page faults, and shrunk to zero after [`IDLE_SHRINK_DELAY`] of inactivity). Every pooled and
/// queued byte is also charged against the tenant's governed [`crate::in_flight::InFlight`] budget.
const MAX_POOLED_BUF_BYTES: usize = 4 << 20;
const MAX_POOLED_BUF_TOTAL: usize = 16 << 20;
const MAX_POOLED_BUFS: usize = 64;
const IDLE_SHRINK_DELAY: Duration = Duration::from_secs(2);

/// Extracts the most specific POSIX errno from a `BlockDevice` error chain so `ENOSPC` stays
/// `ENOSPC` rather than collapsing to `EIO`.
fn block_commit_errno(err: &anyhow::Error) -> Errno {
    for cause in err.chain() {
        if let Some(&errno) = cause.downcast_ref::<Errno>() {
            return errno;
        }
        if cause.downcast_ref::<local_cell::footprint::DiskFull>().is_some() {
            return Errno::ENOSPC;
        }
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
            && let Some(raw) = io_err.raw_os_error()
        {
            if raw == libc::ENOSPC {
                return Errno::ENOSPC;
            }
            if raw == libc::EIO {
                return Errno::EIO;
            }
        }
    }
    Errno::EIO
}

fn disk_headroom_tight(open_cell: &OpenCell, total_bytes: u64) -> bool {
    open_cell.disk_headroom_tight(total_bytes, HEADROOM_MARGIN)
}

fn can_retry_enospc(blocks: &BlockDevice, open_cell: &OpenCell) -> bool {
    !blocks.is_failed()
        && open_cell.halted().is_none()
        && matches!(
            (open_cell.committed(), open_cell.upload_status()),
            (Ok(last), Ok(Some(status))) if status.pending_bytes > 0 && status.uploaded < last
        )
        && open_cell.is_within_lag().is_ok()
}

fn urge_upload(open_cell: &OpenCell) {
    if let Some(disk) = open_cell.disk_footprint().upgrade().and_then(|fp| fp.disk().cloned()) {
        disk.urge();
    }
}

/// A `Vec<u8>` whose allocated capacity is charged against the tenant's governed
/// [`crate::in_flight::InFlight`] budget until dropped (unless `charged == 0`, in which case it
/// is an unpoolable buffer for a synchronous inline commit already covered by the receive path's
/// `in_flight` charge for the full duration of the call).
struct BudgetedBuf {
    buf: Vec<u8>,
    charged: u64,
    in_flight: Arc<crate::in_flight::InFlight>,
}

impl BudgetedBuf {
    fn empty(in_flight: Arc<crate::in_flight::InFlight>) -> Self {
        Self { buf: Vec::new(), charged: 0, in_flight }
    }

    /// Allocates an unpoolable buffer for a synchronous inline `BLOCK_COMMIT` whose bytes are
    /// already charged to `in_flight` by the connection's receive path until `commit()` returns.
    /// Dropped by `run_flusher` before signaling `sync_reply`, so it never outlives the caller's
    /// charge and never waits on budget it holds itself.
    fn covered_by_caller(min_cap: usize, in_flight: Arc<crate::in_flight::InFlight>) -> Self {
        let mut buf = Vec::new();
        buf.reserve_exact(min_cap);
        Self { buf, charged: 0, in_flight }
    }

    fn try_alloc(in_flight: &Arc<crate::in_flight::InFlight>, min_cap: usize) -> Option<Self> {
        let want = min_cap as u64;
        if !in_flight.try_take(want) {
            return None;
        }
        let mut buf = Vec::new();
        buf.reserve_exact(min_cap);
        let actual = buf.capacity() as u64;
        if actual > want {
            in_flight.add(actual - want);
        }
        Some(Self { buf, charged: actual, in_flight: Arc::clone(in_flight) })
    }

    /// Waits for governed `in_flight` budget without deadlocking on `own_charge` already held by
    /// the current request on the connection's receive path.
    async fn alloc_waiting(
        in_flight: &Arc<crate::in_flight::InFlight>,
        min_cap: usize,
        own_charge: u64,
    ) -> Self {
        let want = min_cap as u64;
        let wait_bytes = want.min(in_flight.budget().saturating_sub(own_charge));
        if wait_bytes > 0 {
            in_flight.take(wait_bytes).await;
        }
        let mut buf = Vec::new();
        buf.reserve_exact(min_cap);
        let actual = buf.capacity() as u64;
        if actual > wait_bytes {
            in_flight.add(actual - wait_bytes);
        } else if wait_bytes > actual {
            in_flight.sub(wait_bytes - actual);
        }
        Self { buf, charged: actual, in_flight: Arc::clone(in_flight) }
    }

    fn try_grow_to(&mut self, min_cap: usize) -> bool {
        if self.buf.capacity() >= min_cap {
            return true;
        }
        let need = (min_cap as u64).saturating_sub(self.charged);
        if !self.in_flight.try_take(need) {
            return false;
        }
        self.buf.reserve_exact(min_cap - self.buf.len());
        let actual = self.buf.capacity() as u64;
        let accounted = self.charged.saturating_add(need);
        if actual > accounted {
            self.in_flight.add(actual - accounted);
        } else if accounted > actual {
            self.in_flight.sub(accounted - actual);
        }
        self.charged = actual;
        true
    }
}

impl Drop for BudgetedBuf {
    fn drop(&mut self) {
        self.in_flight.sub(self.charged);
    }
}

/// Inserts `range` into a sorted, coalesced discard list, refusing disjoint growth past
/// [`MAX_PENDING_DISCARDS`] so a client cannot grow daemon memory without committing.
fn add_discard_range(ranges: &mut Vec<Range<u64>>, range: Range<u64>) -> Result<(), Errno> {
    if range.start >= range.end {
        return Ok(());
    }
    let idx = ranges.partition_point(|r| r.end < range.start);
    let mut merge_start = range.start;
    let mut merge_end = range.end;
    let mut end_idx = idx;
    while end_idx < ranges.len() && ranges[end_idx].start <= merge_end {
        merge_start = merge_start.min(ranges[end_idx].start);
        merge_end = merge_end.max(ranges[end_idx].end);
        end_idx += 1;
    }
    if end_idx == idx {
        if ranges.len() >= MAX_PENDING_DISCARDS {
            return Err(Errno::EAGAIN);
        }
        ranges.insert(idx, merge_start..merge_end);
    } else {
        ranges[idx] = merge_start..merge_end;
        if end_idx > idx + 1 {
            ranges.drain(idx + 1..end_idx);
        }
    }
    Ok(())
}

struct QueuedCommit {
    seq: u64,
    enqueued_at: tokio::time::Instant,
    discards: Vec<Range<u64>>,
    runs: Vec<BlockRun>,
    bytes: BudgetedBuf,
    size: Option<u64>,
    flush: bool,
    sync_reply: Option<tokio::sync::oneshot::Sender<Result<(), Errno>>>,
}

struct QueueState {
    queue: VecDeque<QueuedCommit>,
    queued_bytes: usize,
    in_flight: bool,
    in_flight_bytes: usize,
    next_seq: u64,
    enqueued_seq: u64,
    flushed_seq: u64,
    urgent: usize,
    closing: bool,
    failed: Option<Errno>,
    has_staged: bool,
    pending_discards: Vec<Range<u64>>,
    buf_pool: Vec<BudgetedBuf>,
    buf_pool_cap: usize,
}

impl Default for QueueState {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
            queued_bytes: 0,
            in_flight: false,
            in_flight_bytes: 0,
            next_seq: 1,
            enqueued_seq: 0,
            flushed_seq: 0,
            urgent: 0,
            closing: false,
            failed: None,
            has_staged: false,
            pending_discards: Vec::new(),
            buf_pool: Vec::new(),
            buf_pool_cap: 0,
        }
    }
}

impl QueueState {
    fn try_take_buf(
        &mut self,
        in_flight: &Arc<crate::in_flight::InFlight>,
        min_cap: usize,
    ) -> Option<BudgetedBuf> {
        if let Some(mut bbuf) = self.buf_pool.pop() {
            let old_cap = bbuf.buf.capacity();
            self.buf_pool_cap = self.buf_pool_cap.saturating_sub(old_cap);
            bbuf.buf.clear();
            if bbuf.try_grow_to(min_cap) {
                return Some(bbuf);
            }
            // Budget exhausted before growing: drop this buffer and the rest of the idle pool
            // immediately so their governed budget is freed without waiting for `IDLE_SHRINK_DELAY`,
            // then retry once.
            drop(bbuf);
            self.buf_pool.clear();
            self.buf_pool_cap = 0;
            return BudgetedBuf::try_alloc(in_flight, min_cap);
        }
        BudgetedBuf::try_alloc(in_flight, min_cap)
    }

    fn recycle_buf(&mut self, mut bbuf: BudgetedBuf) {
        let cap = bbuf.buf.capacity();
        if cap == 0
            || bbuf.charged == 0
            || cap > MAX_POOLED_BUF_BYTES
            || self.buf_pool.len() >= MAX_POOLED_BUFS
            || self.buf_pool_cap.saturating_add(cap) > MAX_POOLED_BUF_TOTAL
            || bbuf.in_flight.held() >= bbuf.in_flight.budget()
        {
            return;
        }
        bbuf.buf.clear();
        self.buf_pool_cap = self.buf_pool_cap.saturating_add(cap);
        self.buf_pool.push(bbuf);
    }

    fn has_room(&self, len: usize) -> bool {
        (self.queued_bytes.saturating_add(self.in_flight_bytes).saturating_add(len)
            <= MAX_QUEUED_BYTES
            && self.queue.len() < MAX_QUEUED_COMMITS)
            || (self.queue.is_empty() && !self.in_flight)
    }

    fn should_flush_now(&self) -> bool {
        self.closing
            || self.urgent > 0
            || self.queue.len() >= COALESCE_COMMITS
            || self.queued_bytes >= COALESCE_BYTES
            || self.queue.iter().any(|e| e.sync_reply.is_some() || !e.flush)
    }
}

struct BlockQueue {
    state: Mutex<QueueState>,
    in_flight: Arc<crate::in_flight::InFlight>,
    wake: tokio::sync::Notify,
    flushed: event_listener::Event,
}

impl BlockQueue {
    fn new(in_flight: Arc<crate::in_flight::InFlight>) -> Self {
        Self {
            state: Mutex::new(QueueState::default()),
            in_flight,
            wake: tokio::sync::Notify::new(),
            flushed: event_listener::Event::new(),
        }
    }

    fn has_pending(&self) -> bool {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.enqueued_seq > s.flushed_seq || s.in_flight || !s.pending_discards.is_empty()
    }
}

/// Target cell for DAX mapping operations during `BLOCK_FAULT` and dying-extent reclamation.
pub(super) enum BlockTarget<'a> {
    Live(&'a Arc<OpenCell>, &'a Arc<Peer>),
    ReadOnly(&'a Arc<cladefs_core::ReadOnlyCell>),
}

/// Daemon-managed [`BlockDevice`] attached to a [`Connection`].
pub(super) struct BlockImage {
    blocks: Arc<BlockDevice>,
    read_only: bool,
    queue: Option<Arc<BlockQueue>>,
    flusher: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// Source bytes for a `BLOCK_COMMIT` payload (either inline socket bytes or a shared transfer
/// slice).
pub(super) enum CommitBytes<'a> {
    Inline(&'a [u8]),
    Transfer(VolatileSlice<'a>),
}

impl CommitBytes<'_> {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Inline(s) => s.len(),
            Self::Transfer(v) => v.len(),
        }
    }

    #[inline]
    fn copy_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::Inline(s) => {
                buf.clear();
                buf.extend_from_slice(s);
            }
            Self::Transfer(v) => {
                buf.resize(v.len(), 0);
                v.copy_to(buf);
            }
        }
    }
}

impl BlockImage {
    /// Opens `BlockDevice` for a live `OpenCell`, spawning the background coalescing flusher when
    /// writable.
    pub(super) async fn attach_live(
        daemon: &Daemon,
        open_cell: Arc<OpenCell>,
        peer: Arc<Peer>,
        in_flight: Arc<crate::in_flight::InFlight>,
        read_only: bool,
    ) -> Result<(Arc<Self>, BlockAttached), Errno> {
        if let Some(kind) = open_cell.kind()
            && !matches!(kind, bucket_cell::cell::Kind::Disk | bucket_cell::cell::Kind::Sqlite)
        {
            log::warn!(
                "cladefsd: refusing BLOCK_ATTACH on cell {} of kind {}",
                open_cell.cell(),
                kind.name()
            );
            return Err(Errno::EINVAL);
        }
        let open_cell_for_dev = open_cell.clone();
        let opened =
            open_block_device(open_cell_for_dev, read_only, daemon.memory.block_buffers.clone())
                .await?;
        let (blocks, size, block_size) = opened;
        let (queue, flusher) = if read_only {
            (None, None)
        } else {
            let queue = Arc::new(BlockQueue::new(in_flight));
            let q = Arc::clone(&queue);
            let b = Arc::clone(&blocks);
            let c = open_cell.clone();
            let handle = daemon.spawn(run_flusher(q, b, c, peer));
            (Some(queue), Some(handle))
        };
        let image = Arc::new(Self { blocks, read_only, queue, flusher: Mutex::new(flusher) });
        Ok((image, BlockAttached { size, block_size }))
    }

    /// Opens a read-only `BlockDevice` for a `ReadOnlyCell` snapshot (`Opening::ReadOnlySqlite` or
    /// pinned read-only open).
    pub(super) async fn attach_read_only(
        ro: Arc<cladefs_core::ReadOnlyCell>,
    ) -> Result<(Arc<Self>, BlockAttached), Errno> {
        let device = cladefs_fs::VersionDevice::from_read_only(ro, true).map_err(|err| {
            log::error!("cladefsd: creating VersionDevice for BLOCK_ATTACH: {err:#}");
            Errno::EIO
        })?;
        let opts = block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS };
        let blocks = open_ro_block_device(extent_device::DeviceHolder::new(device), opts).await?;
        blocks.set_max_cached_nodes(MAX_CACHED_NODES);
        let size = blocks.size().map_err(|err| {
            log::error!("cladefsd: querying read-only BlockDevice size: {err:#}");
            Errno::EIO
        })?;
        let block_size = blocks.block_size() as u32;
        let image =
            Arc::new(Self { blocks, read_only: true, queue: None, flusher: Mutex::new(None) });
        Ok((image, BlockAttached { size, block_size }))
    }

    /// Records a discard range (`BLOCK_DISCARD`) to be applied in order before subsequent commits.
    pub(super) fn discard(&self, offset: u64, len: u64) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let Some(queue) = &self.queue else {
            return Err(Errno::EROFS);
        };
        let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(err) = s.failed {
            return Err(err);
        }
        if s.closing {
            return Err(Errno::EIO);
        }
        add_discard_range(&mut s.pending_discards, offset..offset + len)
    }

    /// Pure synchronous fast path for non-blocking `Ordered` commits (`!sync && !uploaded && !more`)
    /// called inline on the connection's receiver task without spawning a blocking-pool task.
    /// Returns `None` if the commit must fall through to the full async path (backpressure, tight
    /// headroom, governor budget exhaustion, upload lag, or `Fsync::Wal` cell).
    pub(super) fn try_commit_fast(
        &self,
        open_cell: &Arc<OpenCell>,
        runs: &[BlockRun],
        bytes: CommitBytes<'_>,
        size: Option<u64>,
    ) -> Option<Result<(), Errno>> {
        if self.read_only {
            return Some(Err(Errno::EROFS));
        }
        let queue = self.queue.as_ref()?;
        let total_bytes = bytes.len() as u64;
        if open_cell.waits_for_wal()
            || open_cell.is_within_lag().is_err()
            || disk_headroom_tight(open_cell, total_bytes)
        {
            return None;
        }
        {
            let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = s.failed {
                return Some(Err(err));
            }
            if s.closing {
                return Some(Err(Errno::EIO));
            }
            if !s.has_room(bytes.len()) {
                return None;
            }
            let mut bbuf = s.try_take_buf(&queue.in_flight, bytes.len())?;
            let seq = s.next_seq;
            s.next_seq = seq.wrapping_add(1).max(1);
            s.enqueued_seq = seq;
            let discards = std::mem::take(&mut s.pending_discards);
            bytes.copy_into(&mut bbuf.buf);
            s.queued_bytes = s.queued_bytes.saturating_add(bbuf.buf.len());
            s.queue.push_back(QueuedCommit {
                seq,
                enqueued_at: tokio::time::Instant::now(),
                discards,
                runs: runs.to_vec(),
                bytes: bbuf,
                size,
                flush: true,
                sync_reply: None,
            });
        }
        queue.wake.notify_one();
        Some(Ok(()))
    }

    /// Commits dirty byte runs (`BLOCK_COMMIT`).
    ///
    /// Fast path: for eligible asynchronous `Ordered` commits (`!sync`, `!waits_for_wal`, within
    /// upload lag, ample local headroom, queue and governed `in_flight` budget have room), copies
    /// `bytes` into a pooled budgeted buffer, enqueues it under a brief lock, wakes the flusher,
    /// and returns `Ok(())` with zero `.await` points.
    pub(super) async fn commit(
        &self,
        open_cell: &Arc<OpenCell>,
        runs: &[BlockRun],
        bytes: VolatileSlice<'_>,
        size: Option<u64>,
        sync: bool,
        uploaded: bool,
        more: bool,
        already_charged: bool,
        own_charge: u64,
    ) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let Some(queue) = &self.queue else {
            return Err(Errno::EROFS);
        };
        let total_bytes = bytes.len() as u64;
        let waits_for_wal = open_cell.waits_for_wal();
        let within_lag = open_cell.is_within_lag().is_ok();
        let headroom_tight = disk_headroom_tight(open_cell, total_bytes);
        let can_async = !sync && !waits_for_wal && within_lag && !headroom_tight;

        if can_async {
            let enqueued = {
                let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(err) = s.failed {
                    return Err(err);
                }
                if s.closing {
                    return Err(Errno::EIO);
                }
                if s.has_room(bytes.len())
                    && let Some(mut bbuf) = s.try_take_buf(&queue.in_flight, bytes.len())
                {
                    let seq = s.next_seq;
                    s.next_seq = seq.wrapping_add(1).max(1);
                    s.enqueued_seq = seq;
                    let discards = std::mem::take(&mut s.pending_discards);
                    bbuf.buf.resize(bytes.len(), 0);
                    bytes.copy_to(&mut bbuf.buf);
                    s.queued_bytes = s.queued_bytes.saturating_add(bbuf.buf.len());
                    s.queue.push_back(QueuedCommit {
                        seq,
                        enqueued_at: tokio::time::Instant::now(),
                        discards,
                        runs: runs.to_vec(),
                        bytes: bbuf,
                        size,
                        flush: !more,
                        sync_reply: None,
                    });
                    true
                } else {
                    false
                }
            };
            if enqueued {
                queue.wake.notify_one();
                return Ok(());
            }
        }

        // Backpressure or synchronous barrier path: if `!can_async` (e.g. `sync`, `waits_for_wal`,
        // `headroom_tight`, or `!within_lag`), wait for the commit to flush synchronously so exact
        // errors (`ENOSPC`) are returned directly without poisoning the image; if `can_async` hit
        // queue-full or governed-memory backpressure, wait for room while marking urgent so the
        // flusher drains ASAP.
        struct UrgentGuard<'a>(&'a BlockQueue);
        impl Drop for UrgentGuard<'_> {
            fn drop(&mut self) {
                let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                s.urgent = s.urgent.saturating_sub(1);
            }
        }
        {
            let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
            s.urgent += 1;
        }
        let _urgent = UrgentGuard(queue);
        queue.wake.notify_one();

        if can_async {
            let mut held_buf: Option<BudgetedBuf> = None;
            loop {
                let listener = queue.flushed.listen();
                let (enqueued, need_budget) = {
                    let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(err) = s.failed {
                        return Err(err);
                    }
                    if s.closing {
                        return Err(Errno::EIO);
                    }
                    if s.has_room(bytes.len()) {
                        let bbuf = held_buf
                            .take()
                            .or_else(|| s.try_take_buf(&queue.in_flight, bytes.len()));
                        if let Some(mut bbuf) = bbuf {
                            let seq = s.next_seq;
                            s.next_seq = seq.wrapping_add(1).max(1);
                            s.enqueued_seq = seq;
                            let discards = std::mem::take(&mut s.pending_discards);
                            bbuf.buf.resize(bytes.len(), 0);
                            bytes.copy_to(&mut bbuf.buf);
                            s.queued_bytes = s.queued_bytes.saturating_add(bbuf.buf.len());
                            s.queue.push_back(QueuedCommit {
                                seq,
                                enqueued_at: tokio::time::Instant::now(),
                                discards,
                                runs: runs.to_vec(),
                                bytes: bbuf,
                                size,
                                flush: !more,
                                sync_reply: None,
                            });
                            (true, false)
                        } else {
                            (false, true)
                        }
                    } else {
                        (false, false)
                    }
                };
                if enqueued {
                    queue.wake.notify_one();
                    return Ok(());
                }
                queue.wake.notify_one();
                if need_budget {
                    if already_charged {
                        // Inline payload bytes are already charged on the receive path until this
                        // call returns: waiting on `in_flight.take(bytes.len())` could deadlock on
                        // our own charge when `2 * bytes.len() > budget`, so fall through to the
                        // synchronous path where the receive charge covers the buffer directly.
                        break;
                    }
                    held_buf = Some(
                        BudgetedBuf::alloc_waiting(&queue.in_flight, bytes.len(), own_charge).await,
                    );
                } else {
                    listener.await;
                }
            }
        }

        // Synchronous path: inline payloads are already charged on the receive path until `rx`
        // resolves (and `run_flusher` drops unpoolable `charged == 0` buffers before signaling
        // `sync_reply`), so use `covered_by_caller` rather than double-charging or waiting on our
        // own charge; transfer payloads reserve governed memory outside the queue lock if no
        // pooled buffer is immediately available.
        let mut prealloc: Option<BudgetedBuf> = None;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut tx = Some(tx);
        loop {
            let enqueued = {
                let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(err) = s.failed {
                    return Err(err);
                }
                if s.closing {
                    return Err(Errno::EIO);
                }
                let bbuf = if already_charged {
                    Some(BudgetedBuf::covered_by_caller(bytes.len(), Arc::clone(&queue.in_flight)))
                } else {
                    prealloc.take().or_else(|| s.try_take_buf(&queue.in_flight, bytes.len()))
                };
                if let Some(mut bbuf) = bbuf {
                    let seq = s.next_seq;
                    s.next_seq = seq.wrapping_add(1).max(1);
                    s.enqueued_seq = seq;
                    let discards = std::mem::take(&mut s.pending_discards);
                    bbuf.buf.resize(bytes.len(), 0);
                    bytes.copy_to(&mut bbuf.buf);
                    s.queued_bytes = s.queued_bytes.saturating_add(bbuf.buf.len());
                    s.queue.push_back(QueuedCommit {
                        seq,
                        enqueued_at: tokio::time::Instant::now(),
                        discards,
                        runs: runs.to_vec(),
                        bytes: bbuf,
                        size,
                        flush: !more,
                        sync_reply: tx.take(),
                    });
                    true
                } else {
                    false
                }
            };
            if enqueued {
                break;
            }
            queue.wake.notify_one();
            prealloc =
                Some(BudgetedBuf::alloc_waiting(&queue.in_flight, bytes.len(), own_charge).await);
        }
        queue.wake.notify_one();
        rx.await.map_err(|_| Errno::EIO)??;
        if uploaded {
            open_cell.commit(None).await?;
        }
        Ok(())
    }

    /// Drains every queued commit (and any pending discard) into `BlockDevice` before returning.
    pub(super) async fn drain(&self) -> Result<(), Errno> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        struct UrgentGuard<'a>(&'a BlockQueue);
        impl Drop for UrgentGuard<'_> {
            fn drop(&mut self) {
                let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                s.urgent = s.urgent.saturating_sub(1);
            }
        }
        let target = {
            let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = s.failed {
                return Err(err);
            }
            if !s.pending_discards.is_empty() {
                let seq = s.next_seq;
                s.next_seq = seq.wrapping_add(1).max(1);
                s.enqueued_seq = seq;
                let discards = std::mem::take(&mut s.pending_discards);
                s.queue.push_back(QueuedCommit {
                    seq,
                    enqueued_at: tokio::time::Instant::now(),
                    discards,
                    runs: Vec::new(),
                    bytes: BudgetedBuf::empty(Arc::clone(&queue.in_flight)),
                    size: None,
                    flush: true,
                    sync_reply: None,
                });
            }
            s.urgent += 1;
            s.enqueued_seq
        };
        let _urgent = UrgentGuard(queue);
        queue.wake.notify_one();
        loop {
            let listener = queue.flushed.listen();
            {
                let s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(err) = s.failed {
                    return Err(err);
                }
                if s.flushed_seq >= target && !s.in_flight {
                    return Ok(());
                }
                if s.closing && s.queue.is_empty() && !s.in_flight {
                    return Ok(());
                }
            }
            listener.await;
        }
    }

    /// Stops the background flusher after draining all acknowledged commits (and aborting any
    /// incomplete `BLOCK_COMMIT_MORE` staged batch) so no `OpenCell` reference lingers on teardown.
    pub(super) async fn close(&self) {
        if let Some(queue) = &self.queue {
            {
                let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                s.closing = true;
            }
            queue.wake.notify_one();
        }
        let handle = self.flusher.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            // Task exit or panic is already reflected in `failed` / cell halt.
            let _ = handle.await;
        }
    }

    /// Reads `len` bytes at `offset` directly from `BlockDevice` (`BLOCK_FAULT` with
    /// `BLOCK_FAULT_READ`), draining pending commits first if any are queued.
    pub(super) async fn fault_read(&self, offset: u64, len: u64) -> Result<Vec<u8>, Errno> {
        if let Some(queue) = &self.queue
            && queue.has_pending()
        {
            self.drain().await?;
        }
        let blocks = Arc::clone(&self.blocks);
        let len_usize = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        read_block_device(blocks, offset, len_usize).await
    }

    /// Maps and warms `offset..offset + len` into the connection's `DaxWindow` (`BLOCK_FAULT`),
    /// returning a per-`map_unit` zero-page bitmask payload (`1` = hole/zeros, `0` = data).
    ///
    /// Verifies `BlockDevice::tree_epoch()` after mapping while still holding its `PinnedRuns`
    /// lease; if a concurrent flush raced the lookup/map, keeps the prior pin alive across a retry
    /// (replacing any newly-zeroed ranges as `MappingContents::Zeros` and waiting for client ack)
    /// so `reclaim_deferred_dying` can never free an extent that is still mapped in `DaxWindow`.
    pub(super) async fn fault_map(
        &self,
        offset: u64,
        len: u64,
        target: BlockTarget<'_>,
    ) -> Result<Vec<u8>, Errno> {
        let unit = cladefs_core::dax::map_unit();
        let num_units = (len / unit) as usize;
        let mut prev_pin: Option<block_device::PinnedRuns> = None;
        for attempt in 0..MAX_FAULT_RETRIES {
            let step: Result<Option<Vec<u8>>, Errno> = async {
                if let Some(queue) = &self.queue
                    && queue.has_pending()
                {
                    self.drain().await?;
                }
                let mut zero_mask = vec![0u8; num_units.div_ceil(8)];
                let (runs, epoch, pin) =
                    self.blocks.runs_async_pinned(offset, len).await.map_err(|err| {
                        log::error!("cladefsd: BLOCK_FAULT runs({offset:#x}, {len}): {err:#}");
                        block_commit_errno(&err)
                    })?;
                let mut ext_mappings = Vec::new();
                for (range, contents) in runs {
                    let run_len = range.end.saturating_sub(range.start);
                    if run_len == 0 {
                        continue;
                    }
                    match contents {
                        Some(Contents::Extent { extent, offset: ext_off }) => {
                            ext_mappings.push(WindowMapping {
                                window_offset: range.start,
                                len: run_len,
                                contents: MappingContents::Extent { extent, offset: ext_off },
                            });
                        }
                        None | Some(Contents::Zeros) => {
                            let first = ((range.start - offset) / unit) as usize;
                            let count = (run_len / unit) as usize;
                            for idx in first..first + count {
                                zero_mask[idx / 8] |= 1u8 << (idx % 8);
                            }
                            // On a retry after a concurrent flush, explicitly replace any stale
                            // extent mapped by an earlier attempt with `Zeros` before releasing
                            // `prev_pin`.
                            if attempt > 0 {
                                ext_mappings.push(WindowMapping {
                                    window_offset: range.start,
                                    len: run_len,
                                    contents: MappingContents::Zeros,
                                });
                            }
                        }
                    }
                }
                match target {
                    BlockTarget::Live(open_cell, peer) => {
                        if !ext_mappings.is_empty() {
                            open_cell.map_many_warm_keeping_private(&ext_mappings).await?;
                        }
                        if prev_pin.is_some() {
                            peer.acks.made_taking().await;
                            prev_pin = None;
                        }
                        if self.blocks.tree_epoch() == epoch {
                            drop(pin);
                            return Ok(Some(zero_mask));
                        }
                        prev_pin = Some(pin);
                        Ok(None)
                    }
                    BlockTarget::ReadOnly(ro) => {
                        if !ext_mappings.is_empty() {
                            ro.map_many_warm(&ext_mappings).await?;
                        }
                        drop(pin);
                        Ok(Some(zero_mask))
                    }
                }
            }
            .await;
            match step {
                Ok(Some(zero_mask)) => return Ok(zero_mask),
                Ok(None) => continue,
                Err(errno) => {
                    if prev_pin.is_some()
                        && let BlockTarget::Live(open_cell, peer) = target
                    {
                        // Retry failed while holding a prior pin for potentially stale mappings:
                        // best-effort revoke of our range before dropping `prev_pin`. Ignoring an
                        // `unmap` error is safe because `unmap` only fails if the window/cell is
                        // already torn down, and `reclaim_dying_safely` still checks
                        // `mapped_ranges_of_extents` and remaps any live mappings before freeing.
                        let _ = open_cell.unmap(offset, len);
                        peer.acks.made_taking().await;
                    }
                    drop(prev_pin);
                    return Err(errno);
                }
            }
        }
        if let BlockTarget::Live(open_cell, peer) = target {
            // Exhausted retries under continuous concurrent flushes: best-effort revoke of our
            // range before releasing `prev_pin`. Ignoring an `unmap` error is safe because `unmap`
            // only fails if the window/cell is already torn down, and `reclaim_dying_safely` still
            // remaps any surviving mapped dying extents before freeing them.
            let _ = open_cell.unmap(offset, len);
            peer.acks.made_taking().await;
        }
        drop(prev_pin);
        Err(Errno::EAGAIN)
    }
}

async fn open_block_device(
    open_cell: Arc<OpenCell>,
    read_only: bool,
    memory: Arc<block_device::MemoryTracker>,
) -> Result<(Arc<BlockDevice>, u64, u32), Errno> {
    let device = cladefs_fs::OpenCellDevice::for_guest_disk(open_cell).map_err(|err| {
        log::error!("cladefsd: creating OpenCellDevice for BLOCK_ATTACH: {err:#}");
        Errno::EIO
    })?;
    let opts = block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS };
    let holder = extent_device::DeviceHolder::new(device);
    let blocks = if read_only {
        open_ro_block_device(holder, opts).await?
    } else {
        open_rw_block_device(holder, opts).await?
    };
    if !read_only {
        blocks.set_sparse_denom(SPARSE_DENOM);
    }
    blocks.set_max_cached_nodes(MAX_CACHED_NODES);
    blocks.attach_memory_tracker(memory);
    let size = blocks.size().map_err(|err| {
        log::error!("cladefsd: querying BlockDevice size on BLOCK_ATTACH: {err:#}");
        Errno::EIO
    })?;
    let block_size = blocks.block_size() as u32;
    Ok((blocks, size, block_size))
}

#[cfg(not(madsim))]
async fn open_rw_block_device(
    device: extent_device::DeviceHolder,
    opts: block_device::Options,
) -> Result<Arc<BlockDevice>, Errno> {
    // outside the simulation: `#[cfg(not(madsim))]` runs blocking `BlockDevice` I/O on Tokio's blocking pool.
    tokio::task::spawn_blocking(move || BlockDevice::open(device, opts))
        .await
        .map_err(|_| Errno::EIO)?
        .map_err(|err| {
            log::error!("cladefsd: BlockDevice::open on BLOCK_ATTACH: {err:#}");
            block_commit_errno(&err)
        })
}

#[cfg(madsim)]
async fn open_rw_block_device(
    device: extent_device::DeviceHolder,
    opts: block_device::Options,
) -> Result<Arc<BlockDevice>, Errno> {
    BlockDevice::open_async(device, opts).await.map_err(|err| {
        log::error!("cladefsd: BlockDevice::open_async on BLOCK_ATTACH: {err:#}");
        block_commit_errno(&err)
    })
}

#[cfg(not(madsim))]
async fn open_ro_block_device(
    device: extent_device::DeviceHolder,
    opts: block_device::Options,
) -> Result<Arc<BlockDevice>, Errno> {
    // outside the simulation: `#[cfg(not(madsim))]` runs blocking `BlockDevice` I/O on Tokio's blocking pool.
    tokio::task::spawn_blocking(move || BlockDevice::open_read_only(device, opts))
        .await
        .map_err(|_| Errno::EIO)?
        .map_err(|err| {
            log::error!("cladefsd: BlockDevice::open_read_only on BLOCK_ATTACH: {err:#}");
            block_commit_errno(&err)
        })
}

#[cfg(madsim)]
async fn open_ro_block_device(
    device: extent_device::DeviceHolder,
    opts: block_device::Options,
) -> Result<Arc<BlockDevice>, Errno> {
    BlockDevice::open_read_only_async(device, opts).await.map_err(|err| {
        log::error!("cladefsd: BlockDevice::open_read_only_async on BLOCK_ATTACH: {err:#}");
        block_commit_errno(&err)
    })
}

#[cfg(not(madsim))]
async fn read_block_device(
    blocks: Arc<BlockDevice>,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, Errno> {
    // outside the simulation: `#[cfg(not(madsim))]` runs blocking `BlockDevice` I/O on Tokio's blocking pool.
    tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; len];
        let n = blocks.read(offset, &mut buf)?;
        buf.truncate(n);
        Ok::<_, anyhow::Error>(buf)
    })
    .await
    .map_err(|_| Errno::EIO)?
    .map_err(|err| {
        log::error!("cladefsd: BLOCK_FAULT read({offset:#x}, {len}): {err:#}");
        block_commit_errno(&err)
    })
}

#[cfg(madsim)]
async fn read_block_device(
    blocks: Arc<BlockDevice>,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, Errno> {
    let mut buf = vec![0u8; len];
    let n = blocks.read_async(offset, &mut buf).await.map_err(|err| {
        log::error!("cladefsd: BLOCK_FAULT read_async({offset:#x}, {len}): {err:#}");
        block_commit_errno(&err)
    })?;
    buf.truncate(n);
    Ok(buf)
}

/// Applies a batch of entries to `blocks` and either stages (`!do_flush`) or flushes (`do_flush`)
/// while holding a `PinnedRuns` lease so dying extents cannot be freed while mapped in `DaxWindow`.
#[cfg(not(madsim))]
async fn apply_and_flush_batch(
    blocks: Arc<BlockDevice>,
    batch: Vec<QueuedCommit>,
    do_flush: bool,
) -> (Result<Option<block_device::PinnedRuns>, anyhow::Error>, Vec<QueuedCommit>) {
    // outside the simulation: `#[cfg(not(madsim))]` runs blocking `BlockDevice` I/O on Tokio's blocking pool.
    let res = tokio::task::spawn_blocking(move || {
        let apply = (|| -> anyhow::Result<Option<block_device::PinnedRuns>> {
            for entry in &batch {
                for range in &entry.discards {
                    blocks.discard(range.start, range.end - range.start)?;
                }
                let mut at = 0usize;
                for run in &entry.runs {
                    let len = run.len as usize;
                    blocks.write(run.offset, &entry.bytes.buf[at..at + len])?;
                    at += len;
                }
                if let Some(new_size) = entry.size {
                    blocks.resize(new_size)?;
                }
            }
            if do_flush {
                let pin = blocks.pin_runs();
                if let Err(err) = blocks.flush() {
                    drop(pin);
                    return Err(err);
                }
                Ok(Some(pin))
            } else {
                blocks.stage()?;
                Ok(None)
            }
        })();
        (apply, batch)
    })
    .await;
    match res {
        Ok(pair) => pair,
        Err(join_err) => {
            (Err(anyhow::anyhow!("block image flush panicked: {join_err}")), Vec::new())
        }
    }
}

#[cfg(madsim)]
async fn apply_and_flush_batch(
    blocks: Arc<BlockDevice>,
    batch: Vec<QueuedCommit>,
    do_flush: bool,
) -> (Result<Option<block_device::PinnedRuns>, anyhow::Error>, Vec<QueuedCommit>) {
    let apply = async {
        for entry in &batch {
            for range in &entry.discards {
                blocks.discard_async(range.start, range.end - range.start).await?;
            }
            let mut at = 0usize;
            for run in &entry.runs {
                let len = run.len as usize;
                blocks.write_async(run.offset, &entry.bytes.buf[at..at + len]).await?;
                at += len;
            }
            if let Some(new_size) = entry.size {
                blocks.resize_async(new_size).await?;
            }
        }
        if do_flush {
            let pin = blocks.pin_runs();
            if let Err(err) = blocks.flush_async().await {
                drop(pin);
                return Err(err);
            }
            Ok(Some(pin))
        } else {
            blocks.stage_async().await?;
            Ok(None)
        }
    }
    .await;
    (apply, batch)
}

#[cfg(not(madsim))]
async fn abort_staged_blocks(blocks: Arc<BlockDevice>) -> bool {
    // outside the simulation: `#[cfg(not(madsim))]` runs blocking `BlockDevice` rollback on
    // Tokio's blocking pool; a failed or panicked rollback is treated as unrecoverable (`false`).
    tokio::task::spawn_blocking(move || blocks.abort_staged().is_ok()).await.unwrap_or(false)
}

#[cfg(madsim)]
async fn abort_staged_blocks(blocks: Arc<BlockDevice>) -> bool {
    blocks.abort_staged_async().await.is_ok()
}

/// Remaps any live `DaxWindow` ranges referencing `dying` extents before releasing `pin` and
/// reclaiming those dying extents (matching `disk_macos.rs`'s board 16110 sequence).
async fn reclaim_dying_safely(
    blocks: &Arc<BlockDevice>,
    open_cell: &Arc<OpenCell>,
    peer: &Arc<Peer>,
    pin: block_device::PinnedRuns,
) -> Result<(), Errno> {
    let dying = blocks.ready_dying_extents();
    if dying.is_empty() {
        drop(pin);
        return Ok(());
    }
    let ranges = open_cell.mapped_ranges_of_extents(&dying)?;
    if !ranges.is_empty() {
        let mut mappings = Vec::new();
        for range in &ranges {
            let len = range.end.saturating_sub(range.start);
            if len == 0 {
                continue;
            }
            let runs = blocks.runs_async(range.start, len).await.map_err(|err| {
                log::error!("cladefsd: listing block image runs during reclaim: {err:#}");
                Errno::EIO
            })?;
            for (run, contents) in runs {
                let run_len = run.end.saturating_sub(run.start);
                if run_len == 0 {
                    continue;
                }
                let mapped = match contents {
                    None | Some(Contents::Zeros) => MappingContents::Zeros,
                    Some(Contents::Extent { extent, offset }) => {
                        MappingContents::Extent { extent, offset }
                    }
                };
                mappings.push(WindowMapping {
                    window_offset: run.start,
                    len: run_len,
                    contents: mapped,
                });
            }
        }
        if !mappings.is_empty() {
            open_cell.map_many_keeping_private(&mappings).await?;
            peer.acks.made_taking().await;
        }
    }
    drop(pin);
    #[cfg(not(madsim))]
    {
        let b = Arc::clone(blocks);
        // outside the simulation: best-effort deferred reclamation on Tokio's blocking pool; any
        // unfreed extents stay listed in the durable root for later reclamation.
        let _ = tokio::task::spawn_blocking(move || {
            let cancel = AtomicBool::new(false);
            b.reclaim_deferred_dying(&cancel);
        })
        .await;
    }
    Ok(())
}

/// Background coalescing flusher for one attached writable [`BlockImage`].
async fn run_flusher(
    queue: Arc<BlockQueue>,
    blocks: Arc<BlockDevice>,
    open_cell: Arc<OpenCell>,
    peer: Arc<Peer>,
) {
    loop {
        // Wait for work or shutdown.
        let linger_deadline = {
            let s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.queue.is_empty() {
                if s.closing {
                    break;
                }
                None
            } else if s.should_flush_now() {
                Some(None)
            } else {
                let oldest = s.queue.front().expect("checked non-empty").enqueued_at;
                Some(Some(oldest + COALESCE_WINDOW))
            }
        };
        match linger_deadline {
            None => {
                let has_pool = {
                    let s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                    !s.buf_pool.is_empty()
                };
                if has_pool {
                    if tokio::time::timeout(IDLE_SHRINK_DELAY, queue.wake.notified()).await.is_err()
                    {
                        let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                        if s.queue.is_empty() {
                            s.buf_pool.clear();
                            s.buf_pool_cap = 0;
                        }
                    }
                } else {
                    queue.wake.notified().await;
                }
                continue;
            }
            Some(Some(deadline)) => {
                let now = tokio::time::Instant::now();
                if deadline > now {
                    tokio::select! {
                        biased;
                        () = queue.wake.notified() => continue,
                        () = tokio::time::sleep_until(deadline) => {}
                    }
                }
            }
            Some(None) => {}
        }

        // Pop the next batch: coalesce consecutive async-acked `flush: true` entries, but keep
        // `sync_reply` entries and `flush: false` staged chunks isolated on their own boundaries.
        let (batch, do_flush, max_seq, is_sync, had_staged) = {
            let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.queue.is_empty() {
                if s.closing {
                    break;
                }
                continue;
            }
            let mut batch = Vec::new();
            let mut batch_bytes = 0usize;
            let first = s.queue.pop_front().expect("checked non-empty");
            let first_sync = first.sync_reply.is_some();
            let first_flush = first.flush;
            let had_staged = s.has_staged;
            let mut max_seq = first.seq;
            batch_bytes = batch_bytes.saturating_add(first.bytes.buf.len());
            batch.push(first);
            if !first_sync && first_flush {
                while let Some(front) = s.queue.front() {
                    if front.sync_reply.is_some()
                        || !front.flush
                        || batch.len() >= COALESCE_COMMITS
                        || batch_bytes.saturating_add(front.bytes.buf.len()) > COALESCE_BYTES
                    {
                        break;
                    }
                    let next = s.queue.pop_front().expect("front existed");
                    max_seq = next.seq;
                    batch_bytes = batch_bytes.saturating_add(next.bytes.buf.len());
                    batch.push(next);
                }
            }
            s.queued_bytes = s.queued_bytes.saturating_sub(batch_bytes);
            s.in_flight = true;
            s.in_flight_bytes = batch_bytes;
            (batch, first_flush, max_seq, first_sync, had_staged)
        };

        // Run the batch (retrying transient `ENOSPC` for already-acknowledged async batches while
        // uploads can release local space or within a short grace window for transient external
        // disk pressure, unless prior `BLOCK_COMMIT_MORE` chunks are staged and cannot be replayed
        // after `abort_staged`).
        let mut current_batch = batch;
        let mut enospc_since: Option<tokio::time::Instant> = None;
        let outcome = loop {
            let (res, returned_batch) =
                apply_and_flush_batch(Arc::clone(&blocks), current_batch, do_flush).await;
            current_batch = returned_batch;
            match res {
                Ok(pin) => {
                    if let Some(pin) = pin {
                        if let Err(errno) =
                            reclaim_dying_safely(&blocks, &open_cell, &peer, pin).await
                        {
                            break Err(errno);
                        }
                    }
                    break Ok(());
                }
                Err(err) => {
                    let errno = block_commit_errno(&err);
                    let closing = queue.state.lock().unwrap_or_else(|e| e.into_inner()).closing;
                    if !is_sync
                        && !had_staged
                        && !closing
                        && errno == Errno::ENOSPC
                        && !blocks.is_failed()
                        && open_cell.halted().is_none()
                    {
                        let retryable = can_retry_enospc(&blocks, &open_cell)
                            || enospc_since.get_or_insert_with(tokio::time::Instant::now).elapsed()
                                < MAX_ENOSPC_RETRY_WITHOUT_UPLOADS;
                        if retryable {
                            urge_upload(&open_cell);
                            // Best-effort rollback before retrying transient ENOSPC.
                            let _ = abort_staged_blocks(Arc::clone(&blocks)).await;
                            tokio::select! {
                                biased;
                                () = queue.wake.notified() => {}
                                () = tokio::time::sleep(ENOSPC_RETRY_DELAY) => {}
                            }
                            continue;
                        }
                    }
                    log::error!("cladefsd: block image flush failed ({errno:?}): {err:#}");
                    break Err(errno);
                }
            }
        };

        let mut sync_reply = current_batch.last_mut().and_then(|e| e.sync_reply.take());
        match outcome {
            Ok(()) => {
                {
                    let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                    s.in_flight = false;
                    s.in_flight_bytes = 0;
                    s.flushed_seq = max_seq;
                    s.has_staged = !do_flush;
                    for entry in current_batch {
                        s.recycle_buf(entry.bytes);
                    }
                }
                if let Some(tx) = sync_reply.take() {
                    // Caller may have dropped if connection disconnected.
                    let _ = tx.send(Ok(()));
                }
                queue.flushed.notify(usize::MAX);
            }
            Err(errno) => {
                // For a synchronous commit whose root did not fail uncertainly, abort staged state
                // and return the exact errno without permanently poisoning the image (board 17396).
                let recoverable = is_sync
                    && !blocks.is_failed()
                    && open_cell.halted().is_none()
                    && abort_staged_blocks(Arc::clone(&blocks)).await;
                // Never permanently poison `s.failed` with `ENOSPC`: clients treat `ENOSPC` as
                // transient and keep retrying, whereas a dead flusher cannot recover without
                // reconnecting, so report `EIO` once unrecoverable.
                let fatal = if errno == Errno::ENOSPC { Errno::EIO } else { errno };
                let mut dropped_waiters = Vec::new();
                {
                    let mut s = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                    s.in_flight = false;
                    s.in_flight_bytes = 0;
                    if recoverable {
                        s.flushed_seq = max_seq;
                        s.has_staged = false;
                        for entry in current_batch {
                            s.recycle_buf(entry.bytes);
                        }
                    } else {
                        s.failed = Some(fatal);
                        while let Some(mut entry) = s.queue.pop_front() {
                            if let Some(tx) = entry.sync_reply.take() {
                                dropped_waiters.push(tx);
                            }
                        }
                        s.queued_bytes = 0;
                        s.buf_pool.clear();
                        s.buf_pool_cap = 0;
                        drop(current_batch);
                    }
                }
                if let Some(tx) = sync_reply.take() {
                    // Caller may have dropped if connection disconnected.
                    let _ = tx.send(Err(if recoverable { errno } else { fatal }));
                }
                for tx in dropped_waiters {
                    // Waiters may have dropped if connection disconnected.
                    let _ = tx.send(Err(fatal));
                }
                queue.flushed.notify(usize::MAX);
                if !recoverable {
                    break;
                }
            }
        }
    }

    // Roll back any incomplete `BLOCK_COMMIT_MORE` staged batch left on disconnect.
    let needs_abort = queue.state.lock().unwrap_or_else(|e| e.into_inner()).has_staged;
    if needs_abort && !blocks.is_failed() {
        // Best-effort rollback on disconnect: reopen orphan recovery also cleans staged extents.
        let _ = abort_staged_blocks(blocks).await;
    }
}
