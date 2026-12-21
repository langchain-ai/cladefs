// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The disk commit pipeline's state: queued and unflushed commits, their coalescing into large
//! writes, and the writes themselves.

use super::*;

/// Maximum dirty byte span for a single asynchronous `Ordered` `F_DISK` commit (board 15487).
/// Larger single commits stream synchronously in `PERSIST_CHUNK` pieces to avoid large temporary
/// allocations.
#[cfg(target_os = "linux")]
pub(super) const MAX_ASYNC_DISK_COMMIT_BYTES: usize = 4 << 20;

/// High-water cap on buffered + in-flight bytes queued for asynchronous `Ordered` `F_DISK` flushes
/// per VM. Bounds daemon memory under a fast/hostile guest by applying backpressure in
/// `commit_disk` while still serving `userfaultfd` faults.
#[cfg(target_os = "linux")]
pub(super) const MAX_QUEUED_DISK_COMMIT_BYTES: usize = 32 << 20;

/// Maximum number of queued asynchronous `Ordered` `F_DISK` commits per VM before backpressure.
#[cfg(target_os = "linux")]
pub(super) const MAX_QUEUED_DISK_COMMITS: usize = 256;

/// Local disk / allotment headroom safety margin required before acknowledging an `F_DISK`
/// `Ordered` commit asynchronously (board 17396, board 17452). Below this margin (or under host
/// disk pressure), `Ordered` commits flush synchronously so any `ENOSPC` is returned directly to
/// the guest rather than silently rolling back previously acknowledged commits.
#[cfg(target_os = "linux")]
pub(super) const DISK_COMMIT_HEADROOM_MARGIN: u64 = (2 * MAX_QUEUED_DISK_COMMIT_BYTES) as u64;

/// Backoff before retrying an already-acknowledged async `F_DISK` flush batch after a transient
/// `ENOSPC` while un-uploaded local WAL segments are draining to object storage.
#[cfg(target_os = "linux")]
pub(super) const DISK_ENOSPC_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Maximum time the async flush worker lingers from the oldest queued `Ordered` commit to coalesce
/// consecutive guest fsyncs into one `BlockDevice::flush()` before flushing anyway (board 15519;
/// stays well inside `doc-12`'s 50 ms `local_lag` budget and is bypassed immediately on any
/// fence/drain/backpressure/close).
#[cfg(target_os = "linux")]
pub(super) const DISK_FLUSH_COALESCE_WINDOW: Duration = Duration::from_millis(5);

/// Queued dirty byte threshold that triggers an immediate coalesced `BlockDevice::flush()` without
/// waiting for [`DISK_FLUSH_COALESCE_WINDOW`] (board 15519).
#[cfg(target_os = "linux")]
pub(super) const DISK_FLUSH_COALESCE_BYTES: usize = 2 << 20;

/// Queued commit count threshold that triggers an immediate coalesced `BlockDevice::flush()`
/// without waiting for [`DISK_FLUSH_COALESCE_WINDOW`] (board 15519).
#[cfg(target_os = "linux")]
pub(super) const DISK_FLUSH_COALESCE_COMMITS: usize = 64;

/// Minimum adaptive group-commit linger window for concurrent urgent disk commits.
#[cfg(target_os = "linux")]
pub(super) const URGENT_ADAPTIVE_MIN_LINGER: Duration = Duration::from_micros(250);

/// Maximum adaptive group-commit linger window for concurrent urgent disk commits.
#[cfg(target_os = "linux")]
pub(super) const URGENT_ADAPTIVE_MAX_LINGER: Duration = Duration::from_millis(1);

/// Maximum capacity of a single pooled async-commit snapshot buffer kept for reuse.
#[cfg(target_os = "linux")]
pub(super) const MAX_POOLED_DISK_BUF_BYTES: usize = 1 << 20;

/// Maximum aggregate retained capacity across all pooled async-commit snapshot buffers per VM so
/// 64 small coalesced buffers reuse without pinning 64 MiB when idle (review 325).
#[cfg(target_os = "linux")]
pub(super) const MAX_POOLED_DISK_BUF_TOTAL_BYTES: usize = 8 << 20;

/// Maximum number of pooled async-commit snapshot buffers retained per VM.
#[cfg(target_os = "linux")]
pub(super) const MAX_POOLED_DISK_BUFS: usize = 64;

/// How long an idle VM's [`CommitWorker`] retains pooled async-commit buffers and scratch
/// vectors after its last disk commit before releasing them back to the allocator so parked or
/// LLM-waiting VMs do not pin megabytes of idle commit scratch in `cladefsd`.
#[cfg(target_os = "linux")]
pub(super) const COMMIT_IDLE_SHRINK_DELAY: Duration = Duration::from_secs(2);

/// Work submitted to the copy stage of [`CommitWorker`] (board 14870, board 15487).
#[cfg(target_os = "linux")]
pub(super) enum CopyTask {
    /// Snapshot dirty runs from guest RAM via `process_vm_readv` into `buf` for asynchronous
    /// coalesced `Ordered` flushing.
    Snapshot { base: u64, runs: Vec<Range<u64>>, buf: CommitBuf },
    /// Stream dirty runs from guest RAM directly into `blocks` and flush synchronously (used for
    /// snapshot/quiesce commits, `COMMIT_UPLOADED`, pending discards, `private_budget_pages == 0`,
    /// or single commits larger than [`MAX_ASYNC_DISK_COMMIT_BYTES`]). Because the caller has not
    /// acknowledged this commit to the guest, `cancel` (`Vm::gone`) aborts cold discard/planning
    /// work cleanly if the VM process exits mid-commit (board 18707).
    SyncCommit {
        blocks: CellBlocks,
        base: u64,
        runs: Vec<Range<u64>>,
        discards: Vec<Range<u64>>,
        wp_ns: u64,
        cancel: Arc<AtomicBool>,
        stage_cap: usize,
        _reservation: CommitReservation,
    },
}

/// Failure returned by [`commit_runs`], pairing the underlying storage/read error with whether
/// `BlockDevice::abort_staged()` cleanly restored the last committed root.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) struct CommitRunsError {
    pub(super) error: anyhow::Error,
    pub(super) rollback_ok: bool,
}

#[cfg(target_os = "linux")]
pub(super) enum CopyOutcome {
    Snapshot(Result<(Vec<(u64, usize)>, CommitBuf, u64), Error>),
    /// Synchronous `commit_runs` result.
    Sync(Result<DiskStats, CommitRunsError>),
}

/// Extracts the most specific POSIX errno from an `F_DISK` commit error chain so `ENOSPC` stays
/// `ENOSPC` rather than collapsing to `EIO` (board 17396).
#[cfg(target_os = "linux")]
pub(super) fn disk_commit_errno(err: &anyhow::Error) -> Errno {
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

/// Retry a refused batch only while uploads can release space for it.
#[cfg(target_os = "linux")]
pub(super) trait FlushTarget: Send + Sync + 'static {
    fn can_retry_enospc(&self) -> bool {
        false
    }
    fn urge_upload(&self) {}
}

#[cfg(target_os = "linux")]
impl FlushTarget for () {}

#[cfg(target_os = "linux")]
impl FlushTarget for CellBlocks {
    fn can_retry_enospc(&self) -> bool {
        // Retry only when the block device and live cell are healthy and un-uploaded local
        // segments exist whose upload can free local disk space. A version has no uploads.
        !self.is_failed()
            && self.cell().live_cell().is_some_and(|cell| {
                cell.halted().is_none()
                    && matches!(
                        (cell.committed(), cell.upload_status()),
                        (Ok(last), Ok(Some(status)))
                            if status.pending_bytes > 0 && status.uploaded < last
                    )
                    && cell.is_within_lag().is_ok()
            })
    }

    fn urge_upload(&self) {
        if let Some(disk) = self
            .cell()
            .live_cell()
            .and_then(|cell| cell.disk_footprint().upgrade())
            .and_then(|fp| fp.disk().cloned())
        {
            disk.urge();
        }
    }
}

/// One guest `Ordered` commit (or one bounded chunk of a large `Ordered` commit) whose dirty pages
/// have already been copied out of guest RAM and are waiting to be coalesced and flushed into
/// `blocks` (board 15487, board 16673).
#[cfg(target_os = "linux")]
pub(super) struct QueuedCommit<B = CellBlocks> {
    pub(super) disk_id: u64,
    pub(super) blocks: B,
    /// Uncommitted discard ranges captured at this commit boundary, applied before `slices` so
    /// post-discard writes survive while earlier pre-discard data is punched out (board 16673).
    pub(super) discards: Vec<Range<u64>>,
    pub(super) slices: Vec<(u64, usize)>,
    pub(super) bytes: CommitBuf,
    /// True when this entry ends a commit (normal single-chunk commit or the final chunk of a
    /// multi-chunk commit > `MAX_ASYNC_DISK_COMMIT_BYTES`). When false (and `!abort_staged`),
    /// `FlushDriver` stages the writes via `BlockDevice::stage()` to bound dirty RAM and recycles
    /// `bytes` immediately without calling `BlockDevice::flush()`, preserving single-flush
    /// atomicity for the whole commit (board 16673, review 857 #5007).
    pub(super) flush: bool,
    /// Internal rollback sentinel enqueued by [`CommitWorker::abort_partial_commit`] when a
    /// multi-chunk commit fails mid-copy after an earlier chunk already started staging: calls
    /// `BlockDevice::abort_staged()` and clears `unflushed_group` without disturbing any earlier
    /// acknowledged commits (review 857 #5005).
    pub(super) abort_staged: bool,
}

/// Staged writes and discards already written into `BlockDevice` by earlier `flush: false` chunks
/// of a large `Ordered` commit that is awaiting its final `flush: true` chunk (board 16673).
/// Retains `blocks` so worker shutdown (`s.closed`) can always run `BlockDevice::abort_staged()`
/// even if the producer exited before enqueueing another chunk (review 858 #5014).
#[cfg(target_os = "linux")]
pub(super) struct UnflushedGroup<B = CellBlocks> {
    /// Preserve age while the producer copies the next chunk.
    pub(super) since: Instant,
    pub(super) blocks: B,
    pub(super) ranges: PendingRanges,
    pub(super) discards: Vec<Range<u64>>,
}

/// Completed async flush stats and sticky error for one disk, awaiting harvest by `Vm`.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct DiskOutcome {
    pub(super) stats: DiskStats,
    pub(super) error: Option<String>,
}

/// Per-disk adaptive group-commit linger tracker for urgent commits:
/// - 0 ms linger when serial/idle (`!recent_concurrency`).
/// - Short EWMA-RTT linger (`(ewma_flush_us / 8).clamp(250 µs, 1 ms)`) when concurrent commits
///   have recently overlapped on this disk, coalescing trailing commits inside
///   [`flush_queued_batch`] (deduplicating hot overwritten pages before `BlockDevice::flush`) and
///   returning to 0 ms as soon as concurrency subsides.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
pub(super) struct UrgentDiskBatcher {
    pub(super) ewma_flush_us: u64,
    pub(super) recent_concurrency: bool,
}

#[cfg(target_os = "linux")]
impl Default for UrgentDiskBatcher {
    fn default() -> Self {
        Self { ewma_flush_us: 2_000, recent_concurrency: false }
    }
}

#[cfg(target_os = "linux")]
impl UrgentDiskBatcher {
    pub(super) fn linger(&self, cap: Duration) -> Option<Duration> {
        if !self.recent_concurrency {
            return None;
        }
        let target_us = (self.ewma_flush_us / 8).clamp(
            URGENT_ADAPTIVE_MIN_LINGER.as_micros() as u64,
            URGENT_ADAPTIVE_MAX_LINGER.as_micros() as u64,
        );
        let dur = Duration::from_micros(target_us).min(cap);
        if dur.is_zero() { None } else { Some(dur) }
    }

    pub(super) fn note_concurrent(&mut self) {
        self.recent_concurrency = true;
    }

    pub(super) fn observe(
        &mut self,
        batch_commits: usize,
        has_more_for_disk: bool,
        elapsed: Duration,
    ) {
        let sample_us = (elapsed.as_micros() as u64).max(100);
        self.ewma_flush_us = (self.ewma_flush_us.saturating_mul(3).saturating_add(sample_us)) / 4;
        self.recent_concurrency = batch_commits > 1 || has_more_for_disk;
    }
}

/// Shared state between `Vm` and the pooled async flush worker of [`CommitWorker`].
#[cfg(target_os = "linux")]
pub(super) struct FlushState<B = CellBlocks> {
    pub(super) monitors: HashMap<u64, Arc<disk_metrics::Monitor>>,
    /// Oldest enqueue time in the active batch. Valid only while in_flight is Some.
    pub(super) in_flight_since: Instant,
    /// Queued `(commit, enqueued_at, seq, urgent)` entries.
    pub(super) queue: std::collections::VecDeque<(QueuedCommit<B>, Instant, u64, bool)>,
    pub(super) queued_bytes: usize,
    pub(super) urgent_flush: usize,
    pub(super) urgent_queued: usize,
    pub(super) urgent_batchers: HashMap<u64, UrgentDiskBatcher>,
    pub(super) next_seq: u64,
    pub(super) enqueued_seq: HashMap<u64, u64>,
    pub(super) flushed_seq: HashMap<u64, u64>,
    pub(super) in_flight: Option<u64>,
    /// True when the currently `in_flight` batch ends with `flush == true` (so
    /// [`CommitWorker::abort_partial_commit`] distinguishes an in-flight complete commit from an
    /// in-flight partial chunk; review 857 #5005).
    pub(super) in_flight_flushes: bool,
    pub(super) in_flight_bytes: usize,
    /// Byte ranges written or discarded by the currently in-flight `FlushDriver` batch for
    /// `in_flight` disk, allowing range-scoped reclaim conflict checks without draining the entire
    /// flush queue (review 851 #4990, board 16673).
    pub(super) in_flight_ranges: PendingRanges,
    /// Per-commit `(discards, slice_ranges)` for the currently in-flight batch (populated only
    /// when `unflushed_group` or the batch carries discards) so concurrent cold reads overlay
    /// unflushed committed discards accurately (board 16673).
    pub(super) in_flight_discard_ops: Vec<(Vec<Range<u64>>, Vec<Range<u64>>)>,
    /// Per-disk ranges and discards already written into `BlockDevice` by earlier `flush: false`
    /// chunks of an in-progress multi-chunk commit awaiting its final `flush: true` chunk
    /// (board 16673).
    pub(super) unflushed_group: HashMap<u64, UnflushedGroup<B>>,
    /// Precomputed sorted, disjoint net pending discard ranges per disk across `unflushed_group`,
    /// `in_flight`, and `queue`, letting [`CommitWorker::pending_discards`] serve cold lookups in
    /// O(1) via `Arc::clone` without scanning or sorting under the flush mutex (review 857 #5009).
    pub(super) cached_pending_discards: HashMap<u64, Arc<[Range<u64>]>>,
    pub(super) outcomes: HashMap<u64, DiskOutcome>,
    /// Disks whose storage writeback failed on `FlushDriver` (remaining queued entries dropped).
    pub(super) failed_disks: BTreeSet<u64>,
    /// Disks that refuse all new enqueues (includes `failed_disks` plus disks whose guest-memory
    /// copy failed mid-commit while earlier complete commits in `queue` must still flush cleanly;
    /// review 857 #5005).
    pub(super) reject_new_enqueues: BTreeSet<u64>,
    pub(super) buf_pool: Vec<Vec<u8>>,
    pub(super) buf_pool_cap: usize,
    pub(super) worker_active: bool,
    pub(super) scheduled_ready: bool,
    pub(super) delayed_deadline: Option<Instant>,
    pub(super) idle_shrink_at: Option<Instant>,
    pub(super) closed: bool,
    pub(super) panicked: bool,
}

#[cfg(target_os = "linux")]
impl<B> Default for FlushState<B> {
    fn default() -> Self {
        Self {
            monitors: HashMap::new(),
            in_flight_since: Instant::now(),
            queue: std::collections::VecDeque::new(),
            queued_bytes: 0,
            urgent_flush: 0,
            urgent_queued: 0,
            urgent_batchers: HashMap::new(),
            next_seq: 1,
            enqueued_seq: HashMap::new(),
            flushed_seq: HashMap::new(),
            in_flight: None,
            in_flight_flushes: false,
            in_flight_bytes: 0,
            in_flight_ranges: PendingRanges::default(),
            in_flight_discard_ops: Vec::new(),
            unflushed_group: HashMap::new(),
            cached_pending_discards: HashMap::new(),
            outcomes: HashMap::new(),
            failed_disks: BTreeSet::new(),
            reject_new_enqueues: BTreeSet::new(),
            buf_pool: Vec::new(),
            buf_pool_cap: 0,
            worker_active: false,
            scheduled_ready: false,
            delayed_deadline: None,
            idle_shrink_at: None,
            closed: false,
            panicked: false,
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) struct FlushShared<B = CellBlocks> {
    pub(super) state: Mutex<FlushState<B>>,
    pub(super) condvar: Condvar,
    pub(super) bell: Arc<Bell>,
    /// Schedules this VM's flush driver on [`DiskFlushPool`] when urgency or queue state changes.
    pub(super) wake_pool: OnceLock<Arc<dyn Fn() + Send + Sync>>,
    /// Dedicated per-VQ-worker wakeup pipes (stored as `Weak` and pruned on ring) so `Vm` drain
    /// waiters consuming `bell` or another disk's VQ worker can never steal a wakeup from a
    /// `CommitVqWorker` waiting for a durable Fast WAL flush.
    pub(super) vq_bells: Mutex<Vec<std::sync::Weak<Bell>>>,
    /// Daemon-scoped memory tracker and relief handle governing this queue's snapshot and pooled
    /// buffers alongside all other VMs on the same daemon.
    pub(super) memory: Arc<DiskCommitMemory>,
}

#[cfg(target_os = "linux")]
impl<B> FlushShared<B> {
    #[cfg(test)]
    pub(super) fn with_memory_for_test(memory: Arc<DiskCommitMemory>, bell: Arc<Bell>) -> Self {
        Self {
            state: Mutex::new(FlushState::default()),
            condvar: Condvar::new(),
            bell,
            wake_pool: OnceLock::new(),
            vq_bells: Mutex::new(Vec::new()),
            memory,
        }
    }
}

#[cfg(target_os = "linux")]
impl<B> Drop for FlushShared<B> {
    fn drop(&mut self) {
        let s = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        s.clear_buf_pool(&self.memory);
    }
}

#[cfg(target_os = "linux")]
impl<B: Send + Sync> DiskCommitQueue for FlushShared<B> {
    fn shrink_pool(&self) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.clear_buf_pool(&self.memory);
    }

    fn urge_flush(&self) {
        let has_work = {
            let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            !s.panicked && !s.queue.is_empty()
        };
        if has_work {
            self.notify_pool();
        }
    }
}

/// RAII guard registering an active drain/fence/backpressure waiter so the pooled flush worker
/// bypasses its coalescing linger window immediately (board 15519, review 327).
#[cfg(target_os = "linux")]
pub(super) struct UrgentFlushGuard<'a, B = CellBlocks> {
    pub(super) shared: &'a FlushShared<B>,
}

#[cfg(target_os = "linux")]
impl<B> Drop for UrgentFlushGuard<'_, B> {
    fn drop(&mut self) {
        let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.urgent_flush = s.urgent_flush.saturating_sub(1);
    }
}

#[cfg(target_os = "linux")]
pub(super) enum TryEnqueue<B = CellBlocks> {
    Enqueued(u64),
    DiskFailed,
    QueueFull(QueuedCommit<B>),
}

#[cfg(target_os = "linux")]
pub(super) enum TryInlineFlush {
    Done(Result<(), ()>),
    DiskFailed,
    Busy(QueuedCommit<CellBlocks>),
}

#[cfg(target_os = "linux")]
impl<B> FlushShared<B> {
    pub(super) fn record_failure(&self, disk_id: u64, error: anyhow::Error) -> String {
        let monitor = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .monitors
            .get(&disk_id)
            .cloned();
        if let Some(monitor) = monitor {
            return monitor.failed(disk_id, error);
        }
        format!("{error:#}")
    }

    pub(super) fn notify_pool(&self) {
        if let Some(wake) = self.wake_pool.get() {
            wake();
        }
    }

    pub(super) fn subscribe_vq_bell(&self) -> Result<Arc<Bell>, Error> {
        let bell = Arc::new(Bell::new().map_err(|err| Error::io("a flush vq bell pipe", err))?);
        let mut bells = self.vq_bells.lock().unwrap_or_else(PoisonError::into_inner);
        bells.retain(|w| w.strong_count() > 0);
        bells.push(Arc::downgrade(&bell));
        Ok(bell)
    }

    pub(super) fn ring_all(&self) {
        self.bell.ring();
        let mut bells = self.vq_bells.lock().unwrap_or_else(PoisonError::into_inner);
        bells.retain(|w| match w.upgrade() {
            Some(b) => {
                b.ring();
                true
            }
            None => false,
        });
    }

    pub(super) fn enter_urgent(&self) -> UrgentFlushGuard<'_, B> {
        {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.urgent_flush += 1;
            self.condvar.notify_all();
        }
        self.notify_pool();
        UrgentFlushGuard { shared: self }
    }

    pub(super) fn memory(&self) -> &Arc<DiskCommitMemory> {
        &self.memory
    }

    pub(super) fn try_take_buf(&self, min_cap: usize) -> Option<CommitBuf> {
        let reservation = self.memory.try_reserve_active(min_cap)?;
        Some(self.take_buf_reserved(reservation))
    }

    pub(super) fn take_buf_reserved(&self, reservation: CommitReservation) -> CommitBuf {
        let min_cap = reservation.bytes();
        let buf = {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(mut buf) = s.buf_pool.pop() {
                let cap = buf.capacity();
                s.buf_pool_cap = s.buf_pool_cap.saturating_sub(cap);
                self.memory.sub_pooled(cap);
                buf.clear();
                if buf.capacity() < min_cap {
                    buf.reserve(min_cap - buf.len());
                }
                buf
            } else {
                Vec::with_capacity(min_cap)
            }
        };
        reservation.into_buf(buf)
    }

    pub(super) fn recycle_buf(&self, buf: CommitBuf) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pool_cap = s.buf_pool_cap;
        recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, &self.memory, buf);
        s.buf_pool_cap = pool_cap;
    }

    /// Returns `Ok(true)` iff the flush worker is live (`!panicked && !closed`) and `disk_id` has
    /// no prior writeback or copy failure, so empty flushes cannot silently acknowledge an earlier
    /// failure.
    pub(super) fn check_disk_ok(&self, disk_id: u64) -> Result<bool, Error> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked || s.closed {
            return Err(Error::internal("disk commit worker closed or panicked"));
        }
        Ok(!s.failed_disks.contains(&disk_id) && !s.reject_new_enqueues.contains(&disk_id))
    }

    /// Returns `Ok(Ok(Some(seq)))` if `disk_id` has an un-flushed commit up to `seq`,
    /// `Ok(Ok(None))` if all commits for `disk_id` are already flushed, `Ok(Err(()))` if
    /// `disk_id` failed, or `Err` if the flush worker closed/panicked.
    pub(super) fn pending_seq(&self, disk_id: u64) -> Result<Result<Option<u64>, ()>, Error> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked || s.closed {
            return Err(Error::internal("disk commit worker closed or panicked"));
        }
        if s.failed_disks.contains(&disk_id) || s.reject_new_enqueues.contains(&disk_id) {
            return Ok(Err(()));
        }
        let enq = s.enqueued_seq.get(&disk_id).copied().unwrap_or(0);
        let flushed = s.flushed_seq.get(&disk_id).copied().unwrap_or(0);
        if enq > flushed { Ok(Ok(Some(enq))) } else { Ok(Ok(None)) }
    }

    /// Returns the highest flushed sequence for `disk_id`, or `Ok(Err(()))` if `disk_id` failed,
    /// or `Err` if the flush worker panicked or closed.
    pub(super) fn poll_flushed_seq(&self, disk_id: u64) -> Result<Result<u64, ()>, Error> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked || s.closed {
            return Err(Error::internal("disk commit worker closed or panicked"));
        }
        if s.failed_disks.contains(&disk_id) || s.reject_new_enqueues.contains(&disk_id) {
            return Ok(Err(()));
        }
        Ok(Ok(s.flushed_seq.get(&disk_id).copied().unwrap_or(0)))
    }

    /// Non-blocking bounded enqueue used by `CommitVqWorker` fast path: enqueues immediately if
    /// within backpressure limits, returns `QueueFull(commit)` if the caller should fall back to
    /// `Vm` backpressure waiting, or `DiskFailed` if `commit.disk_id` already failed.
    ///
    /// When `urgent` is true, marks the queued entry urgent so `flush_thread` bypasses
    /// `DISK_FLUSH_COALESCE_WINDOW` immediately while still coalescing any commits that arrive
    /// while a flush is already in flight.
    pub(super) fn try_enqueue_bounded(
        &self,
        mut commit: QueuedCommit<B>,
        urgent: bool,
    ) -> Result<TryEnqueue<B>, Error> {
        commit.bytes.attach(&self.memory);
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked || s.closed {
            let mut pool_cap = s.buf_pool_cap;
            recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, &self.memory, commit.bytes);
            s.buf_pool_cap = pool_cap;
            return Err(Error::internal("disk commit worker closed or panicked"));
        }
        if s.failed_disks.contains(&commit.disk_id)
            || s.reject_new_enqueues.contains(&commit.disk_id)
        {
            let mut pool_cap = s.buf_pool_cap;
            recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, &self.memory, commit.bytes);
            s.buf_pool_cap = pool_cap;
            return Ok(TryEnqueue::DiskFailed);
        }
        let len = commit.bytes.len();
        let within_cap = (s.queued_bytes.saturating_add(s.in_flight_bytes).saturating_add(len)
            <= MAX_QUEUED_DISK_COMMIT_BYTES
            && s.queue.len() < MAX_QUEUED_DISK_COMMITS)
            || (s.queue.is_empty() && s.in_flight.is_none());
        if !within_cap {
            return Ok(TryEnqueue::QueueFull(commit));
        }
        let seq = s.next_seq;
        s.next_seq = s.next_seq.saturating_add(1);
        s.enqueued_seq.insert(commit.disk_id, seq);
        s.queued_bytes = s.queued_bytes.saturating_add(len);
        if urgent {
            if s.in_flight == Some(commit.disk_id)
                || s.queue.iter().any(|(c, _, _, _)| c.disk_id == commit.disk_id)
            {
                s.urgent_batchers.entry(commit.disk_id).or_default().note_concurrent();
            }
            s.urgent_queued += 1;
        }
        let is_partial = !commit.flush;
        s.update_cached_discards_on_enqueue(commit.disk_id, &commit.discards, &commit.slices);
        s.queue.push_back((commit, Instant::now(), seq, urgent));
        let should_schedule = urgent
            || is_partial
            || s.urgent_flush > 0
            || self.memory.is_pressured()
            || s.queued_bytes >= DISK_FLUSH_COALESCE_BYTES
            || s.queue.len() >= DISK_FLUSH_COALESCE_COMMITS
            || s.queue.len() == 1;
        drop(s);
        if should_schedule {
            self.notify_pool();
        }
        Ok(TryEnqueue::Enqueued(seq))
    }
}

#[cfg(target_os = "linux")]
impl FlushShared<CellBlocks> {
    /// Executes a single synchronous `F_DISK` commit inline on `CommitVqWorker` when this VM's
    /// flush queue is completely idle, avoiding `DiskFlushPool` wakeup, `vq_bell` pipe round-trip,
    /// and cross-core L1 cache migration while keeping guest dirty bytes hot on the same core.
    ///
    /// Falls back cleanly (`TryInlineFlush::Busy`) whenever any flush is already active, queued,
    /// or has an unflushed staged group (or when a test batch gate is installed).
    pub(super) fn try_flush_inline(
        &self,
        mut commit: QueuedCommit<CellBlocks>,
        on_durable: impl FnOnce() + Send,
    ) -> Result<TryInlineFlush, Error> {
        commit.bytes.attach(&self.memory);
        let disk_id = commit.disk_id;
        let len = commit.bytes.len();
        let seq = {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if s.panicked || s.closed {
                let mut pool_cap = s.buf_pool_cap;
                recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, &self.memory, commit.bytes);
                s.buf_pool_cap = pool_cap;
                return Err(Error::internal("disk commit worker closed or panicked"));
            }
            if s.failed_disks.contains(&disk_id) || s.reject_new_enqueues.contains(&disk_id) {
                let mut pool_cap = s.buf_pool_cap;
                recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, &self.memory, commit.bytes);
                s.buf_pool_cap = pool_cap;
                return Ok(TryInlineFlush::DiskFailed);
            }
            if s.worker_active
                || s.in_flight.is_some()
                || !s.queue.is_empty()
                || s.unflushed_group.contains_key(&disk_id)
            {
                return Ok(TryInlineFlush::Busy(commit));
            }
            let seq = s.next_seq;
            s.next_seq = s.next_seq.saturating_add(1);
            s.enqueued_seq.insert(disk_id, seq);
            s.worker_active = true;
            s.in_flight_since = Instant::now();
            s.in_flight = Some(disk_id);
            s.in_flight_flushes = true;
            s.in_flight_bytes = len;
            s.in_flight_ranges.clear();
            s.in_flight_discard_ops.clear();
            for &(at, slen) in &commit.slices {
                if slen > 0 {
                    s.in_flight_ranges.push(at..at.saturating_add(slen as u64));
                }
            }
            seq
        };

        let flush_started = Instant::now();
        let mut empty_coalesce = Vec::new();
        let mut on_durable = Some(on_durable);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            flush_queued_batch_with(
                std::slice::from_ref(&commit),
                &mut empty_coalesce,
                on_durable.take(),
            )
        }));
        let flush_elapsed = flush_started.elapsed();
        let QueuedCommit { bytes, blocks, .. } = commit;
        drop(blocks);

        match res {
            Ok(Ok(stats)) => {
                let (need_ring, need_pool) = {
                    let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    s.worker_active = false;
                    s.in_flight = None;
                    s.in_flight_flushes = false;
                    s.in_flight_bytes = 0;
                    s.in_flight_ranges.clear();
                    s.in_flight_discard_ops.clear();
                    let mut pool_cap = s.buf_pool_cap;
                    recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, &self.memory, bytes);
                    s.buf_pool_cap = pool_cap;
                    if s.buf_pool_cap > 0 {
                        s.idle_shrink_at = Some(Instant::now() + COMMIT_IDLE_SHRINK_DELAY);
                    }
                    s.outcomes.entry(disk_id).or_default().stats.add(&stats);
                    let prev = s.flushed_seq.get(&disk_id).copied().unwrap_or(0);
                    s.flushed_seq.insert(disk_id, prev.max(seq));
                    let has_more = s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id);
                    s.urgent_batchers.entry(disk_id).or_default().observe(
                        1,
                        has_more,
                        flush_elapsed,
                    );
                    let need_ring = s.urgent_flush > 0 || s.closed;
                    let need_pool =
                        !s.queue.is_empty() || (s.closed && !s.unflushed_group.is_empty());
                    self.condvar.notify_all();
                    (need_ring, need_pool)
                };
                if need_ring {
                    self.ring_all();
                }
                if need_pool {
                    self.notify_pool();
                }
                Ok(TryInlineFlush::Done(Ok(())))
            }
            Ok(Err(err)) => {
                let err = self.record_failure(disk_id, err);
                let need_pool = {
                    let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    s.worker_active = false;
                    s.in_flight = None;
                    s.in_flight_flushes = false;
                    s.in_flight_bytes = 0;
                    s.in_flight_ranges.clear();
                    s.in_flight_discard_ops.clear();
                    let mut pool_cap = s.buf_pool_cap;
                    recycle_buf_locked(&mut s.buf_pool, &mut pool_cap, &self.memory, bytes);
                    s.failed_disks.insert(disk_id);
                    s.reject_new_enqueues.insert(disk_id);
                    s.unflushed_group.remove(&disk_id);
                    s.cached_pending_discards.remove(&disk_id);
                    let entry = s.outcomes.entry(disk_id).or_default();
                    if entry.error.is_none() {
                        entry.error = Some(err);
                    }
                    let mut kept = std::collections::VecDeque::with_capacity(s.queue.len());
                    while let Some((item, enqueued_at, qseq, urgent)) = s.queue.pop_front() {
                        if item.disk_id == disk_id {
                            s.queued_bytes = s.queued_bytes.saturating_sub(item.bytes.len());
                            if urgent {
                                s.urgent_queued = s.urgent_queued.saturating_sub(1);
                            }
                            recycle_buf_locked(
                                &mut s.buf_pool,
                                &mut pool_cap,
                                &self.memory,
                                item.bytes,
                            );
                        } else {
                            kept.push_back((item, enqueued_at, qseq, urgent));
                        }
                    }
                    s.buf_pool_cap = pool_cap;
                    s.queue = kept;
                    let need_pool =
                        !s.queue.is_empty() || (s.closed && !s.unflushed_group.is_empty());
                    self.condvar.notify_all();
                    need_pool
                };
                self.ring_all();
                if need_pool {
                    self.notify_pool();
                }
                Ok(TryInlineFlush::Done(Err(())))
            }
            // Record worker failure and wake pending requests below.
            Err(_) => {
                {
                    let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    s.panicked = true;
                    s.worker_active = false;
                    s.in_flight = None;
                    s.in_flight_flushes = false;
                    s.in_flight_bytes = 0;
                    s.in_flight_ranges.clear();
                    s.in_flight_discard_ops.clear();
                    s.queued_bytes = 0;
                    s.urgent_queued = 0;
                    s.queue.clear();
                    s.unflushed_group.clear();
                    s.cached_pending_discards.clear();
                    s.clear_buf_pool(&self.memory);
                    self.condvar.notify_all();
                }
                self.ring_all();
                Err(Error::internal("disk commit worker panicked"))
            }
        }
    }
}

/// Core waiter loop shared by `Vm::wait_for_flush_condition` and unit tests (board 15519,
/// board 15530): registers urgency via [`FlushShared::enter_urgent`] if `pred` is not already
/// satisfied, then waits via `wait_bell` until `pred` holds or the flush worker panics.
#[cfg(target_os = "linux")]
pub(super) fn wait_for_flush_with<B, P, W>(
    shared: &FlushShared<B>,
    mut pred: P,
    mut wait_bell: W,
) -> Result<(), Error>
where
    P: FnMut(&FlushState<B>) -> bool,
    W: FnMut(&Bell) -> Result<(), Error>,
{
    shared.bell.answer();
    let mut _urgent: Option<UrgentFlushGuard<'_, B>> = None;
    loop {
        {
            let state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.panicked {
                return Err(Error::internal("disk commit worker panicked"));
            }
            if pred(&state) {
                return Ok(());
            }
        }
        if _urgent.is_none() {
            _urgent = Some(shared.enter_urgent());
        }
        wait_bell(&shared.bell)?;
    }
}

#[cfg(target_os = "linux")]
impl<B> FlushState<B> {
    pub(super) fn clear_buf_pool(&mut self, memory: &DiskCommitMemory) {
        let cap = self.buf_pool_cap;
        self.buf_pool.clear();
        self.buf_pool.shrink_to_fit();
        self.buf_pool_cap = 0;
        self.idle_shrink_at = None;
        memory.sub_pooled(cap);
    }

    /// Returns how long `flush_thread` should wait in `wait_timeout` at `now` before flushing the
    /// front disk's batch, or `None` when a flush should proceed immediately.
    pub(super) fn linger_remaining(
        &self,
        now: Instant,
        coalesce_window: Duration,
        pressured: bool,
    ) -> Option<Duration> {
        if self.closed
            || self.urgent_flush > 0
            || pressured
            || self.queued_bytes >= DISK_FLUSH_COALESCE_BYTES
            || self.queue.len() >= DISK_FLUSH_COALESCE_COMMITS
        {
            return None;
        }
        let (front, since, _, front_urgent) = self.queue.front()?;
        if !front.flush {
            // Stream non-final chunks of a multi-chunk commit immediately into `BlockDevice` to
            // recycle their copy buffers without stalling on the 5 ms coalesce window.
            return None;
        }
        let window = if self.urgent_queued > 0 {
            if !*front_urgent {
                // Never delay an urgent commit behind a non-urgent disk's coalesce window.
                return None;
            }
            self.urgent_batchers.get(&front.disk_id).and_then(|b| b.linger(coalesce_window))?
        } else {
            coalesce_window
        };
        let deadline = *since + window;
        deadline.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// Pops queued commits belonging to the front entry's disk into `batch`, preserving each
    /// surviving entry's original enqueue timestamp (board 15519, board 15530, review 345).
    ///
    /// Never mixes an `abort_staged` sentinel with normal commits, and when at least one normal
    /// commit ahead of any sentinel has `flush == true`, stops after the last such `flush == true`
    /// entry so a trailing incomplete multi-chunk commit (`flush == false`) is neither flushed
    /// prematurely nor allowed to suppress flushing completed commits ahead of it (board 16673,
    /// review 857 #5005). Returns `(disk_id, batch_bytes, max_seq, had_urgent)`.
    pub(super) fn pop_target_batch(
        &mut self,
        batch: &mut Vec<QueuedCommit<B>>,
        batch_meta: &mut Vec<(Instant, u64, bool)>,
    ) -> Option<(u64, usize, u64, bool)> {
        let (front, since, _, _) = self.queue.front()?;
        self.in_flight_since = *since;
        let target = front.disk_id;
        if front.abort_staged {
            let (item, enqueued_at, seq, urgent) = self.queue.pop_front().expect("checked front");
            let len = item.bytes.len();
            self.queued_bytes = self.queued_bytes.saturating_sub(len);
            if urgent {
                self.urgent_queued = self.urgent_queued.saturating_sub(1);
            }
            batch.clear();
            batch_meta.clear();
            batch.push(item);
            batch_meta.push((enqueued_at, seq, urgent));
            return Some((target, len, seq, urgent));
        }
        let abort_pos = self
            .queue
            .iter()
            .enumerate()
            .find(|(_, (c, _, _, _))| c.disk_id == target && c.abort_staged)
            .map(|(i, _)| i);
        let scan_end = abort_pos.unwrap_or(self.queue.len());
        let last_flush_pos = self
            .queue
            .iter()
            .enumerate()
            .rev()
            .find(|&(i, (c, _, _, _))| i < scan_end && c.disk_id == target && c.flush)
            .map(|(i, _)| i);
        let take_limit = last_flush_pos.map_or(scan_end, |p| p + 1);
        batch.clear();
        batch_meta.clear();
        let mut batch_bytes = 0usize;
        let mut max_seq = 0u64;
        let mut had_urgent = false;
        let mut kept = std::collections::VecDeque::with_capacity(self.queue.len());
        let mut idx = 0usize;
        while let Some((item, enqueued_at, seq, urgent)) = self.queue.pop_front() {
            let take = item.disk_id == target && idx < take_limit;
            idx += 1;
            if take {
                let len = item.bytes.len();
                self.queued_bytes = self.queued_bytes.saturating_sub(len);
                if urgent {
                    self.urgent_queued = self.urgent_queued.saturating_sub(1);
                    had_urgent = true;
                }
                batch_bytes = batch_bytes.saturating_add(len);
                max_seq = max_seq.max(seq);
                batch.push(item);
                batch_meta.push((enqueued_at, seq, urgent));
            } else {
                kept.push_back((item, enqueued_at, seq, urgent));
            }
        }
        self.queue = kept;
        Some((target, batch_bytes, max_seq, had_urgent))
    }

    /// Incrementally updates `cached_pending_discards` for `disk_id` on enqueue in O(N + M) bulk
    /// (O(1) no-op when `discards` is empty and `disk_id` has no cached pending discards; review
    /// 857 #5009).
    pub(super) fn update_cached_discards_on_enqueue(
        &mut self,
        disk_id: u64,
        discards: &[Range<u64>],
        slices: &[(u64, usize)],
    ) {
        // Both enqueue paths come through here. pending_ranges binary searches
        // these two lists independently, even when there are no discards.
        debug_assert!(discards.windows(2).all(|pair| pair[0].end <= pair[1].start));
        debug_assert!(slices.windows(2).all(|pair| {
            let (start, len) = pair[0];
            start.checked_add(len as u64).is_some_and(|end| end <= pair[1].0)
        }));
        if discards.is_empty() && !self.cached_pending_discards.contains_key(&disk_id) {
            return;
        }
        let mut acc =
            self.cached_pending_discards.get(&disk_id).map(|a| a.to_vec()).unwrap_or_default();
        if !discards.is_empty() {
            union_ranges_bulk(&mut acc, discards);
        }
        if !acc.is_empty() && !slices.is_empty() {
            let slice_ranges: Vec<Range<u64>> = slices
                .iter()
                .filter(|&&(_, len)| len > 0)
                .map(|&(at, len)| at..at.saturating_add(len as u64))
                .collect();
            subtract_ranges_bulk(&mut acc, &slice_ranges);
        }
        if acc.is_empty() {
            self.cached_pending_discards.remove(&disk_id);
        } else {
            self.cached_pending_discards.insert(disk_id, Arc::from(acc));
        }
    }

    /// Recomputes `cached_pending_discards` for `disk_id` in O(N + M) bulk across
    /// `unflushed_group`, `in_flight_discard_ops`, and `queue` (O(1) removal in the common case
    /// where no discards remain for `disk_id`; review 857 #5009).
    pub(super) fn recompute_cached_pending_discards(&mut self, disk_id: u64) {
        let has_group = self.unflushed_group.get(&disk_id).is_some_and(|g| !g.discards.is_empty());
        let has_in_flight =
            self.in_flight == Some(disk_id) && !self.in_flight_discard_ops.is_empty();
        let has_queued =
            self.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id && !c.discards.is_empty());
        if !has_group && !has_in_flight && !has_queued {
            self.cached_pending_discards.remove(&disk_id);
            return;
        }
        let mut out =
            self.unflushed_group.get(&disk_id).map(|g| g.discards.clone()).unwrap_or_default();
        if self.in_flight == Some(disk_id) {
            for (discards, slices) in &self.in_flight_discard_ops {
                if !discards.is_empty() {
                    union_ranges_bulk(&mut out, discards);
                }
                if !out.is_empty() && !slices.is_empty() {
                    subtract_ranges_bulk(&mut out, slices);
                }
            }
        }
        for (c, _, _, _) in &self.queue {
            if c.disk_id == disk_id {
                if !c.discards.is_empty() {
                    union_ranges_bulk(&mut out, &c.discards);
                }
                if !out.is_empty() && !c.slices.is_empty() {
                    let slice_ranges: Vec<Range<u64>> = c
                        .slices
                        .iter()
                        .filter(|&&(_, len)| len > 0)
                        .map(|&(at, len)| at..at.saturating_add(len as u64))
                        .collect();
                    subtract_ranges_bulk(&mut out, &slice_ranges);
                }
            }
        }
        if out.is_empty() {
            self.cached_pending_discards.remove(&disk_id);
        } else {
            self.cached_pending_discards.insert(disk_id, Arc::from(out));
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn recycle_buf_locked(
    pool: &mut Vec<Vec<u8>>,
    pool_cap: &mut usize,
    memory: &DiskCommitMemory,
    mut commit_buf: CommitBuf,
) {
    let cap = commit_buf.buf.capacity();
    if cap > 0
        && pool.len() < MAX_POOLED_DISK_BUFS
        && cap <= MAX_POOLED_DISK_BUF_BYTES
        && pool_cap.saturating_add(cap) <= MAX_POOLED_DISK_BUF_TOTAL_BYTES
        && memory.try_admit_pooled(cap)
    {
        let charged = std::mem::take(&mut commit_buf.charged);
        if charged > 0
            && let Some(mem) = commit_buf.memory.take()
        {
            mem.sub_active(charged);
        }
        let mut buf = std::mem::take(&mut commit_buf.buf);
        buf.clear();
        *pool_cap = pool_cap.saturating_add(cap);
        pool.push(buf);
    }
}

/// Writes a contiguous sub-slice of discard-free [`QueuedCommit`]s into `blocks`, coalescing
/// overwritten pages across multiple commits up to `PERSIST_CHUNK`.
#[cfg(target_os = "linux")]
pub(super) fn write_coalesced_commits(
    blocks: &CellBlocks,
    commits: &[QueuedCommit<CellBlocks>],
    coalesce_buf: &mut Vec<u8>,
    ps: u64,
) -> anyhow::Result<()> {
    if commits.is_empty() {
        return Ok(());
    }
    let ps_usize = ps as usize;
    if commits.len() == 1 {
        let commit = &commits[0];
        let mut off = 0usize;
        for &(at, len) in &commit.slices {
            write_disk_pages(blocks, at, &commit.bytes[off..off + len], ps)?;
            off += len;
        }
        return Ok(());
    }
    let mut latest: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for (bi, commit) in commits.iter().enumerate() {
        let mut off = 0usize;
        for &(at, len) in &commit.slices {
            for p in (0..len).step_by(ps_usize) {
                latest.insert(at + p as u64, (bi, off + p));
            }
            off += len;
        }
    }
    coalesce_buf.clear();
    let mut run_start = 0u64;
    let mut run_end = 0u64;
    for (disk_off, (bi, byte_off)) in latest {
        if !coalesce_buf.is_empty()
            && (disk_off != run_end || coalesce_buf.len() + ps_usize > PERSIST_CHUNK)
        {
            write_disk_pages(blocks, run_start, coalesce_buf, ps)?;
            coalesce_buf.clear();
        }
        if coalesce_buf.is_empty() {
            run_start = disk_off;
            run_end = disk_off;
        }
        let Some(page) = commits[bi].bytes.get(byte_off..byte_off.saturating_add(ps_usize)) else {
            anyhow::bail!(
                "disk commit batch entry {bi} short page at {byte_off} (len {}, page {ps_usize})",
                commits[bi].bytes.len()
            );
        };
        coalesce_buf.extend_from_slice(page);
        run_end += ps;
    }
    if !coalesce_buf.is_empty() {
        write_disk_pages(blocks, run_start, coalesce_buf, ps)?;
        coalesce_buf.clear();
    }
    Ok(())
}

/// Coalesces `batch` of FIFO-ordered [`QueuedCommit`]s for one disk (applying any per-commit
/// `discards` in exact FIFO order before that commit's writes, and merging adjacent writes up to
/// `PERSIST_CHUNK`), staging non-final chunks via [`BlockDevice::stage`] to bound dirty daemon RAM
/// and flushing `BlockDevice` once at the end iff the final entry has `flush == true` (board
/// 15487, board 16673, review 857 #5005, #5007).
#[cfg(target_os = "linux")]
pub(super) fn flush_queued_batch(
    batch: &[QueuedCommit<CellBlocks>],
    coalesce_buf: &mut Vec<u8>,
) -> anyhow::Result<DiskStats> {
    flush_queued_batch_with(batch, coalesce_buf, Option::<fn()>::None)
}

#[cfg(target_os = "linux")]
pub(super) fn flush_queued_batch_with(
    batch: &[QueuedCommit<CellBlocks>],
    coalesce_buf: &mut Vec<u8>,
    on_durable: Option<impl FnOnce() + Send>,
) -> anyhow::Result<DiskStats> {
    if batch.is_empty() {
        return Ok(DiskStats::default());
    }
    let blocks = &batch[0].blocks;
    if batch.len() == 1 && batch[0].abort_staged {
        blocks.abort_staged().context("aborting staged disk commit")?;
        return Ok(DiskStats::default());
    }
    let ps = page_size();
    let should_flush = batch.last().is_some_and(|c| c.flush);
    let t_write = Instant::now();
    let write_res: anyhow::Result<()> = (|| {
        let mut seg_start = 0usize;
        for (i, commit) in batch.iter().enumerate() {
            if commit.discards.is_empty() {
                continue;
            }
            write_coalesced_commits(blocks, &batch[seg_start..i], coalesce_buf, ps)?;
            for range in &commit.discards {
                blocks
                    .discard(range.start, range.end - range.start)
                    .with_context(|| format!("discarding {range:#x?} on disk"))?;
            }
            let mut off = 0usize;
            for &(at, len) in &commit.slices {
                write_disk_pages(blocks, at, &commit.bytes[off..off + len], ps)?;
                off += len;
            }
            seg_start = i + 1;
        }
        write_coalesced_commits(blocks, &batch[seg_start..], coalesce_buf, ps)
    })();
    let rollback = |err: anyhow::Error| match blocks.abort_staged() {
        Ok(()) => err,
        Err(abort) => err.context(format!("rollback also failed: {abort:#}")),
    };
    write_res.map_err(rollback)?;
    if !should_flush {
        blocks.stage().context("staging its image").map_err(rollback)?;
        let write_ns = t_write.elapsed().as_nanos() as u64;
        return Ok(DiskStats { write_ns, flush_ns: 0, ..DiskStats::default() });
    }
    let write_ns = t_write.elapsed().as_nanos() as u64;
    let flush_before = blocks.flush_stats();
    let t_flush = Instant::now();
    match on_durable {
        Some(cb) => {
            blocks.flush_with_post_commit(cb).context("committing its image").map_err(rollback)?;
        }
        None => {
            blocks.flush().context("committing its image").map_err(rollback)?;
        }
    }
    let flush_ns = t_flush.elapsed().as_nanos() as u64;
    let flush_delta = blocks.flush_stats().saturating_sub(flush_before);
    crate::metrics::record_disk_flush_phases(write_ns, flush_ns, flush_delta);
    Ok(DiskStats { write_ns, flush_ns, ..DiskStats::default() })
}

/// Inputs for a synchronous [`commit_runs`] disk commit.
#[cfg(target_os = "linux")]
pub(super) struct CommitRunsJob<'a> {
    pub(super) guest: &'a dyn GuestMemory,
    pub(super) blocks: &'a BlockDevice,
    pub(super) base: u64,
    pub(super) runs: &'a [Range<u64>],
    pub(super) discards: &'a [Range<u64>],
    pub(super) wp_ns: u64,
    pub(super) cancel: &'a AtomicBool,
    /// Stage uncommitted writes into extents whenever this many bytes accumulate in
    /// `BlockDevice::dirty_buf`, keeping daemon heap bounded during large synchronous commits.
    pub(super) stage_cap: usize,
}

/// Reads `job.runs` from `job.guest` at `job.base`, writes them into `job.blocks` (all-zero pages
/// as holes), and commits `job.blocks`, reusing `buf` across commits. On error (or cooperative
/// `job.cancel` when the VM process exits before this unacknowledged commit lands; board 18707),
/// calls `BlockDevice::abort_staged()` and returns [`CommitRunsError`] so callers know whether the
/// last committed root was cleanly restored.
#[cfg(target_os = "linux")]
pub(super) fn commit_runs(
    job: CommitRunsJob<'_>,
    buf: &mut Vec<u8>,
) -> Result<DiskStats, CommitRunsError> {
    let blocks = job.blocks;
    match commit_runs_inner(job, buf) {
        Ok(stats) => Ok(stats),
        Err(error) => {
            let rollback_ok = blocks.abort_staged().is_ok();
            Err(CommitRunsError { error, rollback_ok })
        }
    }
}

#[cfg(target_os = "linux")]
fn commit_runs_inner(job: CommitRunsJob<'_>, buf: &mut Vec<u8>) -> anyhow::Result<DiskStats> {
    let CommitRunsJob { guest, blocks, base, runs, discards, wp_ns, cancel, stage_cap } = job;
    const MAX_IOV: usize = 64;
    let ps = page_size();
    let stage_cap = stage_cap.max(PERSIST_CHUNK);
    let total_bytes: usize =
        runs.iter().map(|run| (run.end - run.start) as usize).fold(0usize, usize::saturating_add);
    let need = total_bytes.min(PERSIST_CHUNK);
    if buf.len() < need {
        buf.resize(need, 0);
    }
    let (mut pages, mut read_ns, mut write_ns) = (0u64, 0u64, 0u64);
    let mut staged_bytes = 0usize;
    let mut written_total = 0usize;
    if !discards.is_empty() {
        let t = Instant::now();
        for range in discards {
            blocks
                .discard_cancellable(range.start, range.end - range.start, cancel)
                .with_context(|| format!("discarding {range:#x?} on disk"))?;
        }
        write_ns += t.elapsed().as_nanos() as u64;
    }
    let mut remote: Vec<(u64, usize)> = Vec::with_capacity(runs.len().min(MAX_IOV));
    let mut slices: Vec<(u64, usize)> = Vec::with_capacity(runs.len().min(MAX_IOV));
    let mut batch_len = 0usize;

    let flush_batch = |remote: &mut Vec<(u64, usize)>,
                       slices: &mut Vec<(u64, usize)>,
                       batch_len: &mut usize,
                       staged_bytes: &mut usize,
                       written_total: &mut usize,
                       buf: &mut [u8],
                       read_ns: &mut u64,
                       write_ns: &mut u64|
     -> anyhow::Result<()> {
        if *batch_len == 0 {
            return Ok(());
        }
        if cancel.load(Ordering::Acquire) {
            return Err(block_device::Cancelled.into());
        }
        let bytes = &mut buf[..*batch_len];
        let t = Instant::now();
        guest
            .read_vectored(remote, bytes)
            .with_context(|| format!("reading its memory ({} runs)", remote.len()))?;
        *read_ns += t.elapsed().as_nanos() as u64;
        let t = Instant::now();
        let mut off = 0usize;
        for &(at, len) in slices.iter() {
            if cancel.load(Ordering::Acquire) {
                return Err(block_device::Cancelled.into());
            }
            write_disk_pages_inner(blocks, at, &bytes[off..off + len], ps, Some(cancel))?;
            off += len;
        }
        *staged_bytes = staged_bytes.saturating_add(*batch_len);
        *written_total = written_total.saturating_add(*batch_len);
        if *staged_bytes >= stage_cap && *written_total < total_bytes {
            blocks.stage().context("staging synchronous disk commit")?;
            *staged_bytes = 0;
        }
        *write_ns += t.elapsed().as_nanos() as u64;
        remote.clear();
        slices.clear();
        *batch_len = 0;
        Ok(())
    };

    for run in runs {
        if cancel.load(Ordering::Acquire) {
            return Err(block_device::Cancelled.into());
        }
        pages += (run.end - run.start) / ps;
        let mut at = run.start;
        while at < run.end {
            let chunk = ((run.end - at) as usize).min(PERSIST_CHUNK - batch_len);
            if chunk == 0 || remote.len() >= MAX_IOV {
                flush_batch(
                    &mut remote,
                    &mut slices,
                    &mut batch_len,
                    &mut staged_bytes,
                    &mut written_total,
                    buf,
                    &mut read_ns,
                    &mut write_ns,
                )?;
                continue;
            }
            remote.push((base + at, chunk));
            slices.push((at, chunk));
            batch_len += chunk;
            at += chunk as u64;
            if batch_len == PERSIST_CHUNK || remote.len() == MAX_IOV {
                flush_batch(
                    &mut remote,
                    &mut slices,
                    &mut batch_len,
                    &mut staged_bytes,
                    &mut written_total,
                    buf,
                    &mut read_ns,
                    &mut write_ns,
                )?;
            }
        }
    }
    flush_batch(
        &mut remote,
        &mut slices,
        &mut batch_len,
        &mut staged_bytes,
        &mut written_total,
        buf,
        &mut read_ns,
        &mut write_ns,
    )?;
    let flush_before = blocks.flush_stats();
    let t = Instant::now();
    blocks.flush_cancellable(cancel).context("committing its image")?;
    let flush_ns = t.elapsed().as_nanos() as u64;
    let flush_delta = blocks.flush_stats().saturating_sub(flush_before);
    crate::metrics::record_disk_commit(pages * ps, wp_ns, read_ns, write_ns, flush_ns);
    crate::metrics::record_disk_flush(flush_delta);
    Ok(DiskStats {
        commits: 1,
        pages,
        wp_faults: 0,
        wp_ns,
        read_ns,
        write_ns,
        flush_ns,
        ..DiskStats::default()
    })
}

/// Returns true if every byte in `page` is zero, checking 16-byte chunks at a time.
pub(super) fn is_all_zero(page: &[u8]) -> bool {
    let mut chunks = page.chunks_exact(16);
    chunks.all(|c| u128::from_ne_bytes(c.try_into().unwrap()) == 0)
        && chunks.remainder().iter().all(|&b| b == 0)
}

/// Writes `bytes`, whole pages of `ps` bytes, at `offset` in `blocks`: runs of all-zero pages
/// discarded, holes, the rest written.
/// Minimum contiguous all-zero page run (64 KiB at 4 KiB pages) converted to `BlockDevice::discard`
/// during incremental `F_DISK` `COMMIT_DIRTY` flushes. Smaller zero runs (such as trailing zeroed
/// 4 KiB blocks in database WAL or XFS log commits) stay as regular writes so they stay on the v3
/// delta journal instead of forcing a full radix-tree checkpoint.
#[cfg(target_os = "linux")]
pub(super) const DISK_WRITE_DISCARD_MIN_PAGES: usize = 16;

#[cfg(target_os = "linux")]
pub(super) fn write_disk_pages(
    blocks: &BlockDevice,
    offset: u64,
    bytes: &[u8],
    ps: u64,
) -> anyhow::Result<()> {
    write_disk_pages_inner(blocks, offset, bytes, ps, None)
}

#[cfg(target_os = "linux")]
fn write_disk_pages_inner(
    blocks: &BlockDevice,
    offset: u64,
    bytes: &[u8],
    ps: u64,
    cancel: Option<&AtomicBool>,
) -> anyhow::Result<()> {
    let ps_usize = ps as usize;
    let zero = |page: usize| is_all_zero(&bytes[page * ps_usize..(page + 1) * ps_usize]);
    let pages = bytes.len() / ps_usize;
    let mut page = 0;
    while page < pages {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(block_device::Cancelled.into());
        }
        let zeros = zero(page);
        let mut end = page + 1;
        while end < pages && zero(end) == zeros {
            end += 1;
        }
        let at = offset + (page * ps_usize) as u64;
        let len = ((end - page) * ps_usize) as u64;
        let written = if zeros {
            if end - page >= DISK_WRITE_DISCARD_MIN_PAGES {
                match cancel {
                    Some(cancel) => blocks.discard_cancellable(at, len, cancel),
                    None => blocks.discard(at, len),
                }
            } else {
                // Keep already-sparse holes unallocated (including on full `Fsync::Ordered` cells)
                // while letting small zero overwrites of existing data stay on the v3 delta
                // journal instead of forcing a radix-tree checkpoint (review 1031 #5658).
                blocks.write_zeros_preserving_holes(at, len)
            }
        } else {
            blocks.write(at, &bytes[page * ps_usize..end * ps_usize])
        };
        written.with_context(|| format!("writing its image at {at:#x}"))?;
        page = end;
    }
    Ok(())
}

pub(super) fn write_pages(
    blocks: &BlockDevice,
    offset: u64,
    bytes: &[u8],
    ps: u64,
) -> Result<(), Error> {
    let ps = ps as usize;
    let zero = |page: usize| is_all_zero(&bytes[page * ps..(page + 1) * ps]);
    let pages = bytes.len() / ps;
    let mut page = 0;
    while page < pages {
        let zeros = zero(page);
        let mut end = page + 1;
        while end < pages && zero(end) == zeros {
            end += 1;
        }
        let (at, run) = (offset + (page * ps) as u64, &bytes[page * ps..end * ps]);
        let written =
            if zeros { blocks.discard(at, run.len() as u64) } else { blocks.write(at, run) };
        written
            .map_err(|err| Error::Storage(err.context(format!("writing its image at {at:#x}"))))?;
        page = end;
    }
    Ok(())
}
