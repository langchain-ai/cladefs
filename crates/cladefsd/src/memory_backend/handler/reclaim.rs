// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Reclaim of an attached `F_DISK`'s private pages: picking, write-protecting, verifying and
//! dropping them back to the image under the disk's private-byte target.

use super::*;

/// Default high-water cap on clean private anonymous pages retained in a VM process's `F_DISK`
/// DAX window before cold committed nodes are reclaimed back to `Entry::Lazy` (and re-faulted as
/// shared arena mappings on later reads).
pub(super) const DEFAULT_DISK_PRIVATE_BYTES: u64 = 2 << 30;

/// Maximum private-page bytes verified and reclaimed in one incremental UFFD-WP batch inside
/// `step_reclaim_disk_private` (board 15790, board 15796, board 16619): keeps each individual
/// pause to a few milliseconds while `Vm::run` yields to faults, swaps, and commits between
/// batches.
#[cfg(target_os = "linux")]
pub(super) const MAX_RECLAIM_BYTES_PER_BATCH: u64 = 16 << 20;

/// Hard cap on total candidate node span bytes `(end - start)` verified in one incremental
/// UFFD-WP batch so scan-time sparse nodes that are subsequently dirtied before
/// `execute_reclaim_batch` runs cannot inflate a single batch's verification work past ~16 MiB
/// (review 842 #4938).
#[cfg(target_os = "linux")]
pub(super) const MAX_RECLAIM_SPAN_BYTES_PER_BATCH: u64 = 16 << 20;

/// Maximum materialized virtual-address bytes scanned per `Vm::run` turn when building an
/// incremental background `F_DISK` reclaim pass, preventing a multi-GiB `PAGEMAP_SCAN` from
/// monopolizing the VM event loop (review 842 #4937).
#[cfg(target_os = "linux")]
pub(super) const MAX_RECLAIM_SCAN_BYTES_PER_TURN: u64 = 64 << 20;

/// Maximum grace window to defer a `ReclaimState::Draining` batch while a single `Ordered` flush
/// on the same disk is actively holding `BlockDevice`'s lock (`s.in_flight == Some(disk_id)`).
/// Avoids pausing guest `fsync()` behind a transient slow flush while guaranteeing continuous
/// `Ordered` writeback can never starve clean-page reclaim under memory pressure (review 849
/// #4970, review 851 #4990).
#[cfg(target_os = "linux")]
pub(super) const MAX_RECLAIM_FLUSH_DEFER: Duration = Duration::from_millis(250);

/// Maximum coldest candidate nodes retained in memory per incremental `ReclaimScan` pass: covers
/// >5.5 GiB of real 680 KiB `BlockDevice` nodes (exceeding `MAX_RECLAIM_BATCHES_PER_PASS *
/// MAX_RECLAIM_SPAN_BYTES_PER_BATCH = 4 GiB`) while keeping final candidate sorting O(1)-bounded
/// on `Vm::run` regardless of disk size (review 849 #4972).
#[cfg(target_os = "linux")]
pub(super) const MAX_RECLAIM_PASS_CANDIDATES: usize = 8192;

/// Maximum cold nodes verified and reclaimed in one incremental UFFD-WP batch inside
/// `step_reclaim_disk_private` (board 15790, board 15796, board 16619).
#[cfg(target_os = "linux")]
pub(super) const MAX_RECLAIM_NODES_PER_BATCH: usize = 512;

/// Maximum incremental UFFD-WP batches executed in a single background reclaim pass before
/// re-scanning via `PAGEMAP_SCAN` (board 15796, board 16619): `256 * 16 MiB = 4 GiB` per pass so
/// heavy parallel writes drain back below `DEFAULT_DISK_PRIVATE_BYTES` without unbounded RSS growth
/// while bounding work on a 100%-modified region.
#[cfg(target_os = "linux")]
pub(super) const MAX_RECLAIM_BATCHES_PER_PASS: usize = 256;

/// Maximum contiguous byte span read in a single `process_vm_readv` + `BlockDevice::read_no_fill`
/// pair inside [`verify_reclaim_candidates`], matching `block_device`'s 2 MiB `TRANSFER_PIECE`
/// extent-coalescing chunk (board 16619).
#[cfg(target_os = "linux")]
pub(super) const RECLAIM_VERIFY_CHUNK: u64 = 2 << 20;

/// Maximum consecutive busy `Vm::run` turns before checking whether a pressured disk needs an
/// incremental background reclaim batch, preventing continuous faulting from starving memory
/// reclaim under genuine host or cgroup pressure (board 16619).
#[cfg(target_os = "linux")]
pub(super) const RECLAIM_BUSY_TURN_CADENCE: u32 = 32;

/// Steady-state cadence for measuring actual private anonymous RSS via `PAGEMAP_SCAN` (accounting
/// for 2 MiB THP folios and unreported `mmap(MAP_SHARED)` stores).
#[cfg(target_os = "linux")]
pub(super) const RSS_SCAN_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(target_os = "linux")]
pub(super) fn rss_scan_interval() -> Duration {
    #[cfg(feature = "failpoints")]
    {
        // One environment override for the process.
        static OVERRIDE: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
        *OVERRIDE.get_or_init(|| {
            std::env::var("CLADEFS_RSS_SCAN_MS")
                // Only a valid environment override changes the default.
                .ok()
                // Only a valid environment override changes the default.
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_millis)
                .unwrap_or(RSS_SCAN_INTERVAL)
        })
    }
    #[cfg(not(feature = "failpoints"))]
    {
        RSS_SCAN_INTERVAL
    }
}

/// Shortened reclaim cadence used while a prior reclaim pass made progress yet private anonymous
/// RSS remained above the reclaim target (board 15790), preventing unbounded private-page growth
/// under sustained write bursts.
#[cfg(target_os = "linux")]
pub(super) const RSS_SCAN_BACKLOG_INTERVAL: Duration = Duration::from_millis(50);

/// Fast-path VQ commit byte threshold that forces an immediate reclaim check without waiting for
/// [`RSS_SCAN_INTERVAL`] (board 15790).
#[cfg(target_os = "linux")]
pub(super) const RSS_RECLAIM_FAST_BYTES: u64 = 64 << 20;

/// Incremental `PAGEMAP_SCAN` phase of a background `F_DISK` private-page reclaim pass, bounded
/// to [`MAX_RECLAIM_SCAN_BYTES_PER_TURN`] of materialized VA per `Vm::run` turn and retaining only
/// the coldest [`MAX_RECLAIM_PASS_CANDIDATES`] nodes incrementally in a bounded max-heap so the
/// final turn never allocates or sorts a whole-disk collection (review 842 #4937/#4939, review 849
/// #4972/#4975).
#[cfg(target_os = "linux")]
pub(super) struct ReclaimScan {
    /// `disk.lru_gen` when scanning started; nodes dirtied/modified at a higher generation are
    /// skipped as freshly hot (review 842 #4944).
    pub(super) scan_lru_gen: u64,
    /// `disk.vq_fast_commit_gen` captured BEFORE scanning began so an empty scan never erases a
    /// concurrent fast-path VQ commit (review 842 #4939).
    pub(super) start_vq_gen: u64,
    /// Next disk byte offset inside `0..disk_size` to scan.
    pub(super) cursor_offset: u64,
    pub(super) disk_size: u64,
    pub(super) nb: u64,
    pub(super) total_private_pages: u64,
    /// Accumulator for the highest node index seen so far (handles a single node straddling a
    /// 64 MiB scan-slice boundary without keeping a whole-disk map).
    pub(super) current_node: Option<(u64, u64)>,
    /// Bounded max-heap of the coldest `<= MAX_RECLAIM_PASS_CANDIDATES` candidates
    /// `(last_gen, node, pages)`; `peek()` is the hottest retained entry so eviction is O(log K)
    /// and `into_sorted_vec()` yields coldest-first order in O(K log K).
    pub(super) coldest: std::collections::BinaryHeap<(u64, u64, u64)>,
    /// True if more than `MAX_RECLAIM_PASS_CANDIDATES` eligible nodes were observed.
    pub(super) truncated: bool,
    pub(super) work_ns: u64,
}

#[cfg(target_os = "linux")]
impl ReclaimScan {
    pub(super) fn push_candidate(&mut self, node: u64, pages: u64, last_gen: u64, cap: usize) {
        if pages == 0 || cap == 0 {
            return;
        }
        let item = (last_gen, node, pages);
        if self.coldest.len() < cap {
            self.coldest.push(item);
        } else if let Some(&top) = self.coldest.peek() {
            self.truncated = true;
            if (last_gen, node) < (top.0, top.1) {
                // Remove the entry. Its old value is no longer needed.
                let _ = self.coldest.pop();
                self.coldest.push(item);
            }
        }
    }

    pub(super) fn flush_current_node(&mut self, disk: &Disk, cap: usize) {
        let Some((node, pages)) = self.current_node.take() else {
            return;
        };
        let start = node * self.nb;
        let end = ((node + 1) * self.nb).min(self.disk_size);
        if start >= end || disk.is_lazy(start) || disk.dirty.range(start..end).next().is_some() {
            return;
        }
        let last_gen = disk.node_last_gen.get(&node).copied().unwrap_or(0);
        self.push_candidate(node, pages, last_gen, cap);
    }

    /// Removes already-scanned candidates overlapping `node_range` (on `discard_disk`) without
    /// resetting `cursor_offset`, keeping scan progress intact across disjoint discards (review
    /// 849 #4975).
    pub(super) fn prune_nodes(&mut self, node_range: Range<u64>) {
        if let Some((node, pages)) = self.current_node
            && node_range.contains(&node)
        {
            self.current_node = None;
            self.total_private_pages = self.total_private_pages.saturating_sub(pages);
        }
        if self.coldest.is_empty() {
            return;
        }
        let mut removed_pages = 0u64;
        let kept: Vec<(u64, u64, u64)> = self
            .coldest
            .drain()
            .filter(|&(_, node, pages)| {
                if node_range.contains(&node) {
                    removed_pages = removed_pages.saturating_add(pages);
                    false
                } else {
                    true
                }
            })
            .collect();
        self.total_private_pages = self.total_private_pages.saturating_sub(removed_pages);
        self.coldest = std::collections::BinaryHeap::from(kept);
    }
}

/// Incremental background `F_DISK` private-page reclaim pass state held on [`Disk`] across
/// `Vm::run` turns so multi-GiB reclaim runs in small bounded UFFD-WP batches without stalling
/// guest `fsync()` commits or vCPU faults (board 16619).
#[cfg(target_os = "linux")]
pub(super) struct ReclaimPass {
    /// `disk.lru_gen` when `PAGEMAP_SCAN` started; nodes touched at a higher generation between
    /// batches are skipped as freshly hot (review 842 #4944).
    pub(super) scan_lru_gen: u64,
    /// Coldest-first `(last_gen, node, private_pages)` candidates from the incremental scan.
    pub(super) candidates: Vec<(u64, u64, u64)>,
    pub(super) cursor: usize,
    pub(super) remaining: u64,
    pub(super) target: u64,
    pub(super) truncated: bool,
    /// When this draining pass first deferred waiting for an active in-flight flush on the same
    /// disk (`s.in_flight == Some(disk_id)`), bounded by [`MAX_RECLAIM_FLUSH_DEFER`] so continuous
    /// writeback can never starve reclaim (review 851 #4990).
    pub(super) flush_defer_since: Option<Instant>,
    pub(super) batches_done: usize,
    pub(super) reclaimed_nodes: u64,
    pub(super) reclaimed_pages: u64,
    /// Cumulative active reclaim time (initial `PAGEMAP_SCAN` + executed batches), excluding
    /// yield intervals between batches.
    pub(super) work_ns: u64,
}

#[cfg(target_os = "linux")]
impl ReclaimPass {
    pub(super) fn flush_defer_expired(&self) -> bool {
        self.flush_defer_since.is_some_and(|t| t.elapsed() >= MAX_RECLAIM_FLUSH_DEFER)
    }

    /// Removes unvisited candidates overlapping `node_range` (on `discard_disk`) without resetting
    /// `cursor` (review 849 #4975).
    pub(super) fn prune_nodes(&mut self, node_range: Range<u64>) {
        if self.cursor >= self.candidates.len() {
            return;
        }
        let mut removed_pages = 0u64;
        let mut write = self.cursor;
        for read in self.cursor..self.candidates.len() {
            let item @ (_, node, pages) = self.candidates[read];
            if node_range.contains(&node) {
                removed_pages = removed_pages.saturating_add(pages);
            } else {
                self.candidates[write] = item;
                write += 1;
            }
        }
        self.candidates.truncate(write);
        self.remaining = self.remaining.saturating_sub(removed_pages);
    }
}

/// Two-phase state machine for incremental background `F_DISK` private-page reclaim (board 16619,
/// review 842 #4937).
#[cfg(target_os = "linux")]
pub(super) enum ReclaimState {
    Scanning(ReclaimScan),
    Draining(ReclaimPass),
}

/// Active UFFD-WP write-freeze state on [`Vm`] while a background reclaim batch is verifying on
/// [`DiskReclaimPool`], respected automatically by [`Vm::fault`] and [`Vm::fault_sync`] so every
/// fault loop (`Vm::run`, `run_copy_task`, `wait_for_flush_condition`, `wait_for_vq_reply`)
/// preserves disk `index`'s freeze while unrelated disks and disjoint ranges keep committing
/// (board 15781, review 842 #4936, board 16661, board 16673).
#[cfg(target_os = "linux")]
pub(super) struct ReclaimWpState {
    pub(super) base: u64,
    pub(super) protect_ranges: Vec<Range<u64>>,
    pub(super) deferred_wp: Vec<Fault>,
}

/// Top-level asynchronous `F_DISK` reclaim verification job in flight on [`DiskReclaimPool`] for
/// one disk region while `Vm::run` continues serving faults, swaps, unrelated-disk commits, and
/// disjoint same-disk commits (board 16661, board 16673).
#[cfg(target_os = "linux")]
pub(super) struct ActiveReclaimVerify {
    pub(super) index: usize,
    pub(super) disk_id: u64,
    pub(super) base: u64,
    pub(super) pass: ReclaimPass,
    pub(super) started: Instant,
    pub(super) max_batches: usize,
    pub(super) done_rx: Receiver<Result<ReclaimVerified, Error>>,
}

/// Request targeting the disk with an active [`ActiveReclaimVerify`] that conflicts with its
/// UFFD-WP write freeze (or arrived behind an already-parked conflicting request on that same
/// disk), parked in FIFO order until verification finishes so unrelated disks' slow-path VQ and
/// stream commits never stall behind it (review 857 #5008).
#[cfg(target_os = "linux")]
pub(super) enum DeferredReclaimOp {
    VqSlow(VqSlowCommit),
    Window(window::Request),
}

/// Partitioned clean vs modified victim nodes returned by [`verify_reclaim_candidates`]
/// (board 15781, board 16619).
#[cfg(target_os = "linux")]
pub(super) struct ReclaimVerified {
    pub(super) clean: Vec<(u64, u64, u64, u64)>,
    pub(super) modified: Vec<(u64, Range<u64>)>,
}

/// Number of shared worker threads in [`DiskReclaimPool`]: intentionally smaller than
/// [`DiskCopyPool`] (`2..=4`) so background `F_DISK` private-page verification cannot saturate all
/// host CPUs or starve latency-critical `Snapshot`/`SyncCommit` copy tasks (board 16619).
#[cfg(target_os = "linux")]
pub(super) fn disk_reclaim_pool_threads() -> usize {
    (disk_pool_threads() / 2).clamp(2, 4)
}

#[cfg(target_os = "linux")]
pub(super) type ReclaimWorkItem = Box<dyn FnOnce(&mut Vec<u8>, &mut Vec<u8>) + Send>;

#[cfg(target_os = "linux")]
pub(super) struct PermitWaiter {
    pub(super) id: u64,
    pub(super) granted: bool,
    pub(super) bell: Arc<Bell>,
}

#[cfg(target_os = "linux")]
pub(super) struct ReclaimPoolState {
    pub(super) queue: std::collections::VecDeque<ReclaimWorkItem>,
    pub(super) active_permits: usize,
    pub(super) capacity: usize,
    pub(super) next_waiter_id: u64,
    /// FIFO waiters for synchronous eager reclaim (`private_budget_pages == 0`); freed permits
    /// hand off directly to the oldest ungranted waiter and ring its `Bell` before any background
    /// caller can take capacity (review 851 #4991).
    pub(super) waiters: std::collections::VecDeque<PermitWaiter>,
    pub(super) closed: bool,
}

#[cfg(target_os = "linux")]
pub(super) fn release_permit_locked(s: &mut ReclaimPoolState) -> Option<Arc<Bell>> {
    for w in &mut s.waiters {
        if !w.granted {
            w.granted = true;
            return Some(Arc::clone(&w.bell));
        }
    }
    s.active_permits = s.active_permits.saturating_sub(1);
    None
}

/// Reservation of one worker slot on [`DiskReclaimPool`], acquired before
/// `step_reclaim_disk_private` pauses a disk's commit queue or arms UFFD-WP so a saturated pool
/// never stalls guest `fsync()` behind queued verification workers (review 842 #4936).
#[cfg(target_os = "linux")]
pub(super) struct DiskReclaimPermit {
    pub(super) state: Arc<(Mutex<ReclaimPoolState>, Condvar)>,
}

#[cfg(target_os = "linux")]
impl Drop for DiskReclaimPermit {
    fn drop(&mut self) {
        let bell_to_ring = {
            let (lock, cv) = &*self.state;
            let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let bell = release_permit_locked(&mut s);
            cv.notify_all();
            bell
        };
        if let Some(bell) = bell_to_ring {
            bell.ring();
        }
    }
}

/// Cancellable FIFO waiter registration on [`DiskReclaimPool`] for synchronous eager reclaim; if
/// dropped before [`PermitWaitGuard::try_take`] claims a granted permit (e.g. UFFD error or
/// unwind), automatically hands off or releases the permit so capacity can never leak (review 851
/// #4991).
#[cfg(target_os = "linux")]
pub(super) struct PermitWaitGuard {
    pub(super) state: Arc<(Mutex<ReclaimPoolState>, Condvar)>,
    pub(super) id: u64,
    pub(super) taken: bool,
}

#[cfg(target_os = "linux")]
impl PermitWaitGuard {
    pub(super) fn try_take(&mut self) -> Option<DiskReclaimPermit> {
        let (lock, _) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let pos = s.waiters.iter().position(|w| w.id == self.id)?;
        if !s.waiters[pos].granted {
            return None;
        }
        // Remove the entry. Its old value is no longer needed.
        let _ = s.waiters.remove(pos);
        self.taken = true;
        Some(DiskReclaimPermit { state: Arc::clone(&self.state) })
    }
}

#[cfg(target_os = "linux")]
impl Drop for PermitWaitGuard {
    fn drop(&mut self) {
        if self.taken {
            return;
        }
        let bell_to_ring = {
            let (lock, cv) = &*self.state;
            let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let was_granted = s
                .waiters
                .iter()
                .position(|w| w.id == self.id)
                .and_then(|pos| s.waiters.remove(pos))
                .is_some_and(|w| w.granted);
            if was_granted {
                let bell = release_permit_locked(&mut s);
                cv.notify_all();
                bell
            } else {
                None
            }
        };
        if let Some(bell) = bell_to_ring {
            bell.ring();
        }
    }
}

/// Process-wide dynamic worker pool dedicated exclusively to background `F_DISK` private-page
/// reclaim verification ([`verify_reclaim_candidates`]), isolated from [`DiskCopyPool`] so guest
/// `fsync()` snapshots and sync commits never head-of-line block behind reclaim verification
/// (board 16619).
#[cfg(target_os = "linux")]
pub(super) struct DiskReclaimPool {
    pub(super) state: Arc<(Mutex<ReclaimPoolState>, Condvar)>,
}

#[cfg(target_os = "linux")]
impl DiskReclaimPool {
    pub(super) fn spawn_with<F>(count: usize, mut spawn: F) -> Result<Self, Error>
    where
        F: FnMut(
            usize,
            Box<dyn FnOnce() + Send + 'static>,
        ) -> std::io::Result<std::thread::JoinHandle<()>>,
    {
        let state = Arc::new((
            Mutex::new(ReclaimPoolState {
                queue: std::collections::VecDeque::new(),
                active_permits: 0,
                capacity: count,
                next_waiter_id: 1,
                waiters: std::collections::VecDeque::new(),
                closed: false,
            }),
            Condvar::new(),
        ));
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let shared = Arc::clone(&state);
            let body: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
                let mut live_buf = Vec::new();
                let mut committed_buf = Vec::new();
                loop {
                    let job = {
                        let (lock, cv) = &*shared;
                        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        while s.queue.is_empty() && !s.closed {
                            if live_buf.capacity() > 0 || committed_buf.capacity() > 0 {
                                let (next_s, wait_res) = cv
                                    .wait_timeout(s, COMMIT_IDLE_SHRINK_DELAY)
                                    .unwrap_or_else(PoisonError::into_inner);
                                s = next_s;
                                if wait_res.timed_out() && s.queue.is_empty() && !s.closed {
                                    live_buf = Vec::new();
                                    committed_buf = Vec::new();
                                }
                            } else {
                                s = cv.wait(s).unwrap_or_else(PoisonError::into_inner);
                            }
                        }
                        if s.closed && s.queue.is_empty() {
                            return;
                        }
                        s.queue.pop_front().expect("checked non-empty")
                    };
                    job(&mut live_buf, &mut committed_buf);
                }
            });
            match spawn(i, body) {
                Ok(handle) => handles.push(handle),
                Err(err) => {
                    {
                        let (lock, cv) = &*state;
                        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        s.closed = true;
                        cv.notify_all();
                    }
                    for handle in handles {
                        // Joining for teardown. A panicked worker has already stopped.
                        let _ = handle.join();
                    }
                    return Err(Error::io(
                        format!("spawning shared disk reclaim pool worker {i}"),
                        err,
                    ));
                }
            }
        }
        // Workers run for the daemon's lifetime once all `count` threads start cleanly.
        drop(handles);
        Ok(Self { state })
    }

    pub(super) fn global() -> Result<Arc<Self>, Error> {
        // The process shares worker threads across disks. Jobs carry their own disk state.
        static POOL: Mutex<Option<Arc<DiskReclaimPool>>> = Mutex::new(None);
        let mut guard = POOL.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pool) = guard.as_ref() {
            return Ok(Arc::clone(pool));
        }
        let count = disk_reclaim_pool_threads();
        // cladefs: outside the simulation: shared daemon pool for background F_DISK private-page
        // reclaim verification (board 16619, review 842 #4940).
        let pool = Arc::new(Self::spawn_with(count, |i, body| {
            std::thread::Builder::new().name(format!("cladefsd disk reclaim {i}")).spawn(body)
        })?);
        *guard = Some(Arc::clone(&pool));
        Ok(pool)
    }

    pub(super) fn try_acquire_permit(&self) -> Option<DiskReclaimPermit> {
        let (lock, _) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if s.active_permits >= s.capacity || s.waiters.iter().any(|w| !w.granted) {
            return None;
        }
        s.active_permits += 1;
        Some(DiskReclaimPermit { state: Arc::clone(&self.state) })
    }

    /// Acquires a permit immediately when capacity is free and no earlier waiter is queued, or
    /// registers a cancellable FIFO waiter woken through `bell` on direct permit handoff (review
    /// 851 #4991).
    pub(super) fn acquire_or_register_waiter(
        &self,
        bell: Arc<Bell>,
    ) -> Result<DiskReclaimPermit, PermitWaitGuard> {
        let (lock, _) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if s.active_permits < s.capacity && !s.waiters.iter().any(|w| !w.granted) {
            s.active_permits += 1;
            return Ok(DiskReclaimPermit { state: Arc::clone(&self.state) });
        }
        let id = s.next_waiter_id;
        s.next_waiter_id = s.next_waiter_id.wrapping_add(1).max(1);
        s.waiters.push_back(PermitWaiter { id, granted: false, bell });
        Err(PermitWaitGuard { state: Arc::clone(&self.state), id, taken: false })
    }

    pub(super) fn enqueue(&self, job: ReclaimWorkItem) {
        let (lock, cv) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        s.queue.push_back(job);
        cv.notify_one();
    }
}

/// Candidate batch submitted to [`ReclaimWorker`] for off-thread verification on [`DiskReclaimPool`].
#[cfg(target_os = "linux")]
pub(super) struct ReclaimVerifyJob {
    pub(super) guest: Arc<dyn GuestMemory>,
    pub(super) blocks: CellBlocks,
    pub(super) base: u64,
    pub(super) chosen: Vec<(u64, u64, u64, u64)>,
    pub(super) pending_discards: Vec<Range<u64>>,
}

/// Per-VM handle for submitting background `F_DISK` reclaim verification jobs to
/// [`DiskReclaimPool`] and fencing in-flight jobs on `Vm::drop` (after `filling` closes UFFD) so
/// no `CellBlocks` or `Peer` handle outlives `Vm` (board 16619).
#[cfg(target_os = "linux")]
pub(super) struct ReclaimWorker {
    pub(super) bell: Option<Arc<Bell>>,
    pub(super) in_flight: Arc<(Mutex<usize>, Condvar)>,
}

#[cfg(target_os = "linux")]
impl ReclaimWorker {
    pub(super) fn new() -> Self {
        Self { bell: None, in_flight: Arc::new((Mutex::new(0), Condvar::new())) }
    }

    pub(super) fn ensure_bell(&mut self) -> Result<Arc<Bell>, Error> {
        match &self.bell {
            Some(bell) => Ok(bell.clone()),
            None => {
                let created = Arc::new(Bell::new().map_err(|err| Error::io("a pipe", err))?);
                self.bell = Some(created.clone());
                Ok(created)
            }
        }
    }

    pub(super) fn submit_with_bell(
        &mut self,
        pool: &Arc<DiskReclaimPool>,
        permit: DiskReclaimPermit,
        job: ReclaimVerifyJob,
        notify_bell: Arc<Bell>,
    ) -> Receiver<Result<ReclaimVerified, Error>> {
        let ReclaimVerifyJob { guest, blocks, base, chosen, pending_discards } = job;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        struct InFlightGuard(Arc<(Mutex<usize>, Condvar)>);
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                let mut count = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.0.1.notify_all();
                }
            }
        }
        {
            let mut count = self.in_flight.0.lock().unwrap_or_else(PoisonError::into_inner);
            *count += 1;
        }
        // Construct `guard` immediately upon incrementing `in_flight` (after `pool` is already
        // initialized) so any early failure or unwind still decrements `in_flight` and
        // `ReclaimWorker::drop` can never hang (review 842 #4940).
        let guard = InFlightGuard(self.in_flight.clone());
        pool.enqueue(Box::new(move |live_buf, committed_buf| {
            let _guard = guard;
            let _permit = permit;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                verify_reclaim_candidates(
                    &*guest,
                    &blocks,
                    base,
                    chosen,
                    &pending_discards,
                    live_buf,
                    committed_buf,
                )
            }));
            // Release `_permit` before signalling `done_tx`/`notify_bell` so the woken VM sees the
            // freed pool slot immediately, while `guest` and `blocks` were moved into
            // `catch_unwind` and are already dropped before `_guard` signals `in_flight == 0`.
            drop(_permit);
            if let Ok(outcome) = res {
                // A closed channel means the receiver has gone.
                let _ = done_tx.send(outcome);
            }
            drop(done_tx);
            notify_bell.ring();
        }));
        done_rx
    }

    pub(super) fn submit(
        &mut self,
        pool: &Arc<DiskReclaimPool>,
        permit: DiskReclaimPermit,
        job: ReclaimVerifyJob,
    ) -> Result<(Arc<Bell>, Receiver<Result<ReclaimVerified, Error>>), Error> {
        let bell = self.ensure_bell()?;
        bell.answer();
        let done_rx = self.submit_with_bell(pool, permit, job, bell.clone());
        Ok((bell, done_rx))
    }

    /// Waits for any in-flight verification worker to drop its `GuestMemory`/`CellBlocks`
    /// references and finish (used on dead-peer `detach_disk` teardown so no `Arc<OpenCell>`
    /// outlives detach).
    pub(super) fn wait_idle(&self) {
        let mut count = self.in_flight.0.lock().unwrap_or_else(PoisonError::into_inner);
        while *count > 0 {
            count = self.in_flight.1.wait(count).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ReclaimWorker {
    fn drop(&mut self) {
        let mut count = self.in_flight.0.lock().unwrap_or_else(PoisonError::into_inner);
        while *count > 0 {
            count = self.in_flight.1.wait(count).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Selects the next bounded batch of victim nodes from `pass`, enforcing per-batch node count
/// (`max_nodes`), scan-time private page count (`max_pages`), and total candidate node span byte
/// cap (`max_span_bytes`) so scan-time sparse nodes dirtied later cannot inflate one batch's
/// verification work past ~16 MiB (review 842 #4938). Always admits at least one eligible node for
/// forward progress on large-page architectures.
#[cfg(target_os = "linux")]
pub(super) fn select_reclaim_batch<F>(
    pass: &mut ReclaimPass,
    nb: u64,
    disk_size: u64,
    max_nodes: usize,
    max_pages: u64,
    max_span_bytes: u64,
    mut is_eligible: F,
) -> Vec<(u64, u64, u64, u64)>
where
    F: FnMut(u64, u64, u64) -> bool,
{
    let mut chosen_pages = 0u64;
    let mut chosen_span_bytes = 0u64;
    let mut chosen = Vec::new();
    while pass.cursor < pass.candidates.len()
        && chosen.len() < max_nodes
        && chosen_pages < max_pages
        && pass.remaining.saturating_sub(chosen_pages) > pass.target
    {
        let (_, node, page_count) = pass.candidates[pass.cursor];
        let start = node * nb;
        let end = ((node + 1) * nb).min(disk_size);
        if start >= end || !is_eligible(node, start, end) {
            pass.cursor += 1;
            continue;
        }
        let node_span = end - start;
        if !chosen.is_empty() && chosen_span_bytes.saturating_add(node_span) > max_span_bytes {
            break;
        }
        pass.cursor += 1;
        chosen.push((node, start, end, page_count));
        chosen_pages = chosen_pages.saturating_add(page_count);
        chosen_span_bytes = chosen_span_bytes.saturating_add(node_span);
    }
    chosen
}

/// Finalizes or aborts an in-progress [`ReclaimState`] on `disk` (board 16619, review 842 #4937).
#[cfg(target_os = "linux")]
pub(super) fn finish_reclaim_state(disk: &mut Disk, state: ReclaimState, ps: u64) {
    match state {
        ReclaimState::Scanning(_) => {}
        ReclaimState::Draining(pass) => finish_reclaim_pass(disk, pass, ps),
    }
}

/// Records stats, metrics, scan timestamp, and backlog status when an incremental [`ReclaimPass`]
/// finishes or is cut short (board 16619).
#[cfg(target_os = "linux")]
pub(super) fn finish_reclaim_pass(disk: &mut Disk, pass: ReclaimPass, ps: u64) {
    disk.last_rss_scan = Some(Instant::now());
    if pass.reclaimed_nodes > 0 {
        disk.stats.reclaimed_nodes += pass.reclaimed_nodes;
        disk.stats.reclaimed_pages += pass.reclaimed_pages;
        disk.stats.reclaim_ns += pass.work_ns;
        crate::metrics::record_disk_reclaim(
            pass.reclaimed_nodes,
            pass.reclaimed_pages * ps,
            pass.work_ns,
        );
    }
    disk.reclaim_backlog = pass.reclaimed_pages > 0
        && pass.remaining > pass.target
        && (pass.cursor < pass.candidates.len() || pass.truncated);
}

/// Snapshots `runs` from `peer` at `base` into `buf` via `process_vm_readv`, returning
/// `(slices, buf, read_ns)` for asynchronous coalesced flushing (board 15487).
#[cfg(target_os = "linux")]
pub(super) fn read_runs_snapshot(
    guest: &dyn GuestMemory,
    base: u64,
    runs: &[Range<u64>],
    mut buf: CommitBuf,
) -> Result<(Vec<(u64, usize)>, CommitBuf, u64), Error> {
    const MAX_IOV: usize = 64;
    let total_bytes: usize =
        runs.iter().map(|run| (run.end - run.start) as usize).fold(0usize, usize::saturating_add);
    buf.resize(total_bytes, 0);
    let mut slices = Vec::with_capacity(runs.len());
    let mut remote = [(0u64, 0usize); MAX_IOV];
    let mut remote_len = 0usize;
    let mut off = 0usize;
    let mut batch_start = 0usize;
    let mut read_ns = 0u64;
    for run in runs {
        let len = (run.end - run.start) as usize;
        slices.push((run.start, len));
        remote[remote_len] = (base + run.start, len);
        remote_len += 1;
        off += len;
        if remote_len == MAX_IOV {
            let t = Instant::now();
            guest
                .read_vectored(&remote[..remote_len], &mut buf[batch_start..off])
                .map_err(|err| Error::io(format!("reading its memory ({remote_len} runs)"), err))?;
            read_ns += t.elapsed().as_nanos() as u64;
            remote_len = 0;
            batch_start = off;
        }
    }
    if remote_len > 0 {
        let t = Instant::now();
        guest
            .read_vectored(&remote[..remote_len], &mut buf[batch_start..off])
            .map_err(|err| Error::io(format!("reading its memory ({remote_len} runs)"), err))?;
        read_ns += t.elapsed().as_nanos() as u64;
    }
    Ok((slices, buf, read_ns))
}

/// Verifies candidate victim nodes for `F_DISK` private-page reclaim on [`DiskReclaimPool`]:
/// scans private runs via [`GuestMemory::private_pages`], reads live pages via
/// [`GuestMemory::read`] and committed pages via `BlockDevice::read_no_fill` in coalesced chunks
/// up to [`RECLAIM_VERIFY_CHUNK`] (2 MiB, matching `block_device`'s `TRANSFER_PIECE`
/// extent-coalescing unit) across contiguous nodes, and compares against the committed image
/// accounting for `pending_discards` (board 15781, board 16619).
#[cfg(target_os = "linux")]
pub(super) fn verify_reclaim_candidates(
    guest: &dyn GuestMemory,
    blocks: &CellBlocks,
    base: u64,
    chosen: Vec<(u64, u64, u64, u64)>,
    pending_discards: &[Range<u64>],
    live_buf: &mut Vec<u8>,
    committed_buf: &mut Vec<u8>,
) -> Result<ReclaimVerified, Error> {
    let pagemap = guest.private_pages().map_err(|err| Error::io("its pagemap", err))?;
    let mut clean = Vec::with_capacity(chosen.len());
    let mut modified = Vec::new();
    let mut node_modified = Vec::new();
    // Coalesce `PAGEMAP_SCAN`, `process_vm_readv`, and `BlockDevice::read_no_fill` across
    // contiguous `chosen` nodes (sorted ascending by node) instead of issuing one ioctl + read +
    // decompression per 64 KiB node (board 15790, board 16619).
    let mut i = 0usize;
    while i < chosen.len() {
        let span_start = chosen[i].1;
        let mut j = i + 1;
        while j < chosen.len() && chosen[j - 1].2 == chosen[j].1 {
            j += 1;
        }
        let span = &chosen[i..j];
        let span_end = span[span.len() - 1].2;
        let span_va_start = base + span_start;
        let span_va_end = base + span_end;
        let priv_runs = pagemap.runs(span_va_start, span_va_end).map_err(|err| {
            Error::io(format!("scanning reclaim span {span_start:#x}..{span_end:#x}"), err)
        })?;
        node_modified.clear();
        node_modified.resize(span.len(), false);
        let mut node_idx = 0usize;
        for run in priv_runs {
            let run_start = run.start.max(span_va_start);
            let run_end = run.end.min(span_va_end);
            let mut chunk_va = run_start;
            while chunk_va < run_end {
                while node_idx < span.len() && base + span[node_idx].2 <= chunk_va {
                    node_idx += 1;
                }
                if node_idx >= span.len() {
                    break;
                }
                let chunk_end = chunk_va.saturating_add(RECLAIM_VERIFY_CHUNK).min(run_end);
                // If the entire chunk falls inside a single node already proven modified by an
                // earlier run/chunk, skip redundant guest and storage reads for that node.
                if node_modified[node_idx] && base + span[node_idx].2 >= chunk_end {
                    chunk_va = chunk_end;
                    continue;
                }
                let len = (chunk_end - chunk_va) as usize;
                if live_buf.len() < len {
                    live_buf.resize(len, 0);
                }
                if committed_buf.len() < len {
                    committed_buf.resize(len, 0);
                }
                guest
                    .read(chunk_va, &mut live_buf[..len])
                    .map_err(|err| Error::io(format!("reading reclaim {chunk_va:#x}"), err))?;
                let off = chunk_va - base;
                let read = blocks.read_no_fill(off, &mut committed_buf[..len]).map_err(|err| {
                    Error::Storage(err.context(format!("reading committed {off:#x}")))
                })?;
                // The batch is clipped to disk.size. EOF here is a failed
                // verification, never evidence that the guest modified a node.
                if read != len {
                    return Err(Error::internal(format!(
                        "short committed read node={} offset={off:#x} expected={len} read={read}",
                        span[node_idx].0
                    )));
                }
                zero_discarded_bytes(off, &mut committed_buf[..len], pending_discards);
                let mut k = node_idx;
                while k < span.len() && base + span[k].1 < chunk_end {
                    if !node_modified[k] {
                        let ov_start = chunk_va.max(base + span[k].1);
                        let ov_end = chunk_end.min(base + span[k].2);
                        let rel_start = (ov_start - chunk_va) as usize;
                        let rel_end = (ov_end - chunk_va) as usize;
                        if live_buf[rel_start..rel_end] != committed_buf[rel_start..rel_end] {
                            node_modified[k] = true;
                        }
                    }
                    k += 1;
                }
                chunk_va = chunk_end;
            }
        }
        for (idx, &item @ (node, start, end, _)) in span.iter().enumerate() {
            if node_modified[idx] {
                modified.push((node, start..end));
            } else {
                clean.push(item);
            }
        }
        i = j;
    }
    Ok(ReclaimVerified { clean, modified })
}

impl Vm {
    /// Runs [`verify_reclaim_candidates`] on [`DiskReclaimPool`] (isolated from [`DiskCopyPool`],
    /// board 16619) synchronously for eager `disk_private_bytes == 0` reclaim while continuing to
    /// serve `userfaultfd` faults via [`Vm::fault_sync`] (which honors `self.reclaim_wp`; board
    /// 15781, review 842 #4936).
    #[cfg(target_os = "linux")]
    pub(super) fn run_reclaim_verify_task(
        &mut self,
        pool: &Arc<DiskReclaimPool>,
        permit: DiskReclaimPermit,
        blocks: CellBlocks,
        base: u64,
        chosen: Vec<(u64, u64, u64, u64)>,
        pending_discards: Vec<Range<u64>>,
    ) -> Result<Option<Result<ReclaimVerified, Error>>, Error> {
        let guest = self.guest.clone();
        let (bell, done_rx) = self.reclaim.worker.submit(
            pool,
            permit,
            ReclaimVerifyJob { guest, blocks, base, chosen, pending_discards },
        )?;
        loop {
            while let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
                self.fault_sync(fault)?;
            }
            match done_rx.try_recv() {
                Ok(res) => return Ok(Some(res)),
                Err(TryRecvError::Disconnected) => return Ok(None),
                Err(TryRecvError::Empty) => {}
            }
            match self.uffd().next(100, Some(bell.fd())) {
                Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                Ok(Next::Also) => bell.answer(),
                Ok(Next::Event | Next::Nothing) => {}
                Err(err) => return Err(Error::io("its faults", err)),
            }
        }
    }

    /// Probes `chosen` `Entry::Lazy` replacements against `self.budget.windows`, returning
    /// `(kept, dropped)` where `kept` is guaranteed not to exceed `self.budget.windows` without
    /// modifying `self.regions[index].layout`.
    #[cfg(target_os = "linux")]
    pub(super) fn fit_reclaim_budget(
        &mut self,
        index: usize,
        chosen: Vec<(u64, u64, u64, u64)>,
    ) -> (Vec<(u64, u64, u64, u64)>, Vec<(u64, u64, u64, u64)>) {
        if chosen.is_empty() {
            return (chosen, Vec::new());
        }
        let (probe, _) = lazy_entries_for(&chosen);
        let steps = self.lay_out(index, &probe);
        let within = self.mappings(true) <= self.budget.windows;
        self.regions[index].layout.undo(steps);
        if within {
            return (chosen, Vec::new());
        }
        // Group into contiguous spans and keep only spans that fit within `budget.windows`.
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        let mut all_steps = Vec::new();
        let mut i = 0;
        while i < chosen.len() {
            let mut j = i + 1;
            while j < chosen.len() && chosen[j - 1].2 == chosen[j].1 {
                j += 1;
            }
            let span_entry =
                [Entry::Lazy { offset: chosen[i].1, len: chosen[j - 1].2 - chosen[i].1 }];
            let steps = self.lay_out(index, &span_entry);
            if self.mappings(true) <= self.budget.windows {
                all_steps.extend(steps);
                kept.extend_from_slice(&chosen[i..j]);
            } else {
                self.regions[index].layout.undo(steps);
                dropped.extend_from_slice(&chosen[i..j]);
            }
            i = j;
        }
        self.regions[index].layout.undo(all_steps);
        (kept, dropped)
    }

    /// Whether host memory or this VM's own cgroup is currently under memory pressure warranting
    /// `F_DISK` private-page reclaim (board 15816).
    #[cfg(target_os = "linux")]
    pub(super) fn disk_private_reclaim_pressured(&mut self) -> bool {
        if crate::governor::disk_reclaim_pressured_on(self.tenant.daemon()) {
            return true;
        }
        if self.peer.is_self() {
            return false;
        }
        const CGROUP_PRESSURE_TTL: Duration = Duration::from_millis(250);
        let now = Instant::now();
        if let Some((at, pressured)) = self.reclaim.cgroup_pressure_cache
            && now.saturating_duration_since(at) < CGROUP_PRESSURE_TTL
        {
            return pressured;
        }
        let pressured = crate::governor::pid_cgroup_pressured(self.peer.pid());
        self.reclaim.cgroup_pressure_cache = Some((now, pressured));
        pressured
    }

    /// Waits fairly for a capacity-bounded [`DiskReclaimPermit`] (used only by synchronous eager
    /// `private_budget_pages == 0` reclaim) via a cancellable FIFO waiter woken through `Bell`
    /// alongside UFFD faults, so neither background VMs nor fault stalls can starve an eager
    /// `fsync()` or leak a permit on error (review 849 #4976, review 851 #4991).
    #[cfg(target_os = "linux")]
    pub(super) fn wait_for_reclaim_permit(
        &mut self,
        pool: &Arc<DiskReclaimPool>,
    ) -> Result<DiskReclaimPermit, Error> {
        let bell = self.reclaim.worker.ensure_bell()?;
        bell.answer();
        let mut waiter = match pool.acquire_or_register_waiter(bell.clone()) {
            Ok(permit) => return Ok(permit),
            Err(waiter) => waiter,
        };
        loop {
            if let Some(permit) = waiter.try_take() {
                return Ok(permit);
            }
            while let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
                self.fault_sync(fault)?;
            }
            match self.uffd().next(100, Some(bell.fd())) {
                Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                Ok(Next::Also) => bell.answer(),
                Ok(Next::Event | Next::Nothing) => {}
                Err(err) => return Err(Error::io("its faults", err)),
            }
        }
    }

    /// Executes one bounded UFFD-WP verify-and-remap batch for `chosen` victim nodes on disk
    /// region `index`, assuming disk `index`'s commit queue is paused and `inflight_faults` +
    /// disk `index`'s async flush queue are empty.
    ///
    /// Returns `(reclaimed_nodes, reclaimed_pages, stop_pass)` where `stop_pass` is `true` only
    /// when the disk failed or the verification worker disconnected (an unfittable batch returns
    /// `stop_pass = false` so the pass can advance to later reclaimable candidates; review 849
    /// #4973).
    #[cfg(target_os = "linux")]
    pub(super) fn execute_reclaim_batch(
        &mut self,
        index: usize,
        mut chosen: Vec<(u64, u64, u64, u64)>,
        pool: &Arc<DiskReclaimPool>,
        permit: DiskReclaimPermit,
    ) -> Result<(u64, u64, bool), Error> {
        chosen.sort_unstable_by_key(|&(node, _, _, _)| node);
        let (chosen, dropped) = self.fit_reclaim_budget(index, chosen);
        if !dropped.is_empty()
            && let Some(disk) = self.regions[index].disk_mut()
        {
            let skip_gen = disk.next_lru_gen();
            for (node, _, _, _) in dropped {
                disk.note_touched_node(node, skip_gen);
            }
        }
        if chosen.is_empty() {
            // Advance past this unfittable batch rather than stopping the entire pass so later
            // candidates that fit 1-for-1 within `budget.windows` are still reclaimed (review 849
            // #4973).
            return Ok((0, 0, false));
        }
        let Some(disk) = self.regions[index].disk().filter(|d| !d.failed) else {
            return Ok((0, 0, true));
        };
        let blocks = disk.blocks.clone();
        let scan_gen = disk.lru_gen;
        let pending_discards = self.effective_pending_discards(index).to_vec();
        let base = self.regions[index].described.base_host_virt_addr;
        // Freeze candidate victim nodes with UFFD-WP before verifying via
        // `GuestMemory::private_pages` + `GuestMemory::read` (on `DiskReclaimPool`, off the
        // `Vm::run` UFFD thread and isolated from `DiskCopyPool`; board 15781, board 16619) that
        // every present/swapped anonymous page matches the committed `BlockDevice` image. Any
        // uncommitted `pwrite` or un-msynced `mmap(MAP_SHARED)` write causes the node to be skipped
        // and unprotected, while any post-WP write stalls in UFFD until `mremap(Entry::Lazy)` +
        // `uffd.wake` retries it on the new lazy VMA.
        let mut protect_ranges: Vec<Range<u64>> = Vec::new();
        for &(_, start, end, _) in &chosen {
            match protect_ranges.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => protect_ranges.push(start..end),
            }
        }
        for r in &protect_ranges {
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                self.uffd().register_wp(base + uz.start, uz.end - uz.start).map_err(|err| {
                    Error::io(format!("registering reclaim {:#x}", base + uz.start), err)
                })?;
            }
            self.uffd_writeprotect(
                base + r.start,
                r.end - r.start,
                true,
                &format!("protecting reclaim {:#x}", base + r.start),
            )?;
        }
        self.reclaim.wp = Some(ReclaimWpState { base, protect_ranges, deferred_wp: Vec::new() });
        let verify_result =
            self.run_reclaim_verify_task(pool, permit, blocks, base, chosen, pending_discards);
        let wp = self.reclaim.wp.take().expect("reclaim_wp set above");
        let disk = self.regions[index].disk().expect("verified disk");
        let verified = match verify_result.and_then(|v| disk.verified_reclaim(&wp, scan_gen, v)) {
            Ok(verified) => verified,
            Err(err) => {
                return Err(self.abort_reclaim(index, base, wp, err));
            }
        };
        let ReclaimWpState { deferred_wp, .. } = wp;
        let mut clean = verified.clean;
        let mut skipped = Vec::with_capacity(verified.modified.len());
        if !verified.modified.is_empty() {
            let modified_gen = self.regions[index].disk_mut().map(Disk::next_lru_gen);
            for (node, range) in verified.modified {
                if let (Some(disk), Some(touch_gen)) =
                    (self.regions[index].disk_mut(), modified_gen)
                {
                    disk.note_touched_node(node, touch_gen);
                }
                skipped.push(range);
            }
        }
        // Re-check `fit_reclaim_budget` unconditionally whenever `!clean.is_empty()`: skipping
        // dirty victims may split a contiguous range, AND a concurrent sync fault on another disk
        // during `run_reclaim_verify_task` may have consumed window VMA budget (review 842 #4936,
        // review 849 #4973).
        if !clean.is_empty() {
            let (fit, over_budget) = self.fit_reclaim_budget(index, clean);
            clean = fit;
            if !over_budget.is_empty() {
                let skip_gen = self.regions[index].disk_mut().map(Disk::next_lru_gen);
                for (node, start, end, _) in over_budget {
                    if let (Some(disk), Some(touch_gen)) =
                        (self.regions[index].disk_mut(), skip_gen)
                    {
                        disk.note_touched_node(node, touch_gen);
                    }
                    skipped.push(start..end);
                }
            }
        }
        self.unprotect_reclaim(index, base, &skipped)?;
        let mut reclaimed_pages = 0u64;
        let reclaimed_nodes = clean.len() as u64;
        if !clean.is_empty() {
            let (entries, ranges) = lazy_entries_for(&clean);
            bucket_cell::buggify::probe("fdisk_reclaim_ran");
            drop(self.lay_out(index, &entries));
            self.send_map(index, entries, &[])?;
            let region = &mut self.regions[index];
            for &(node, start, end, page_count) in &clean {
                cut(&mut region.pieces, start, end);
                if let Some(disk) = region.disk_mut() {
                    drop(disk.nodes.remove(&node));
                    disk.add_lazy(start..end);
                    disk.node_last_gen.remove(&node);
                }
                reclaimed_pages += page_count;
            }
            for fault in deferred_wp.into_iter().rev() {
                self.window_dispatch.pending_faults.push_front(fault);
            }
            // Any WP fault queued while `send_map` ran for a reclaimed range is stale. `mremap`
            // with `MREMAP_FIXED` does not wake threads sleeping in `ctx->fault_wqh` /
            // `fault_pending_wqh`, so wake every reclaimed range explicitly so faulting vCPUs retry
            // on the new `Entry::Lazy` VMA instead of hanging forever.
            self.window_dispatch.pending_faults.retain(|fault| {
                if !fault.wp {
                    return true;
                }
                let Some(off) = fault.address.checked_sub(base) else {
                    return true;
                };
                !ranges.iter().any(|r| r.contains(&off))
            });
            for r in &ranges {
                self.uffd().wake(base + r.start, r.end - r.start).map_err(|err| {
                    Error::io(format!("waking reclaimed {:#x}", base + r.start), err)
                })?;
            }
        } else {
            for fault in deferred_wp.into_iter().rev() {
                self.window_dispatch.pending_faults.push_front(fault);
            }
        }
        Ok((reclaimed_nodes, reclaimed_pages, false))
    }

    /// Eager synchronous reclaim used only when `disk.private_budget_pages == 0` (every clean
    /// private node reclaimed before `commit_disk_at` returns).
    #[cfg(target_os = "linux")]
    pub(super) fn reclaim_disk_private_sync(&mut self, index: usize) -> Result<(), Error> {
        let t0 = Instant::now();
        let ps = page_size();
        let (nb, disk_size, start_vq_gen) = {
            let Some(disk) = self.regions[index].disk_mut() else {
                return Ok(());
            };
            disk.last_rss_scan = Some(t0);
            disk.committed_bytes_since_rss_scan = 0;
            disk.vq_fast_bytes_since_rss_scan.swap(0, Ordering::AcqRel);
            let start_vq_gen = disk.vq_fast_commit_gen.load(Ordering::Acquire);
            (node_bytes(&disk.blocks), disk.size, start_vq_gen)
        };
        let priv_runs = self.scan_materialized_private(index, disk_size)?;
        let mut total_private_pages = 0u64;
        let mut node_pages: HashMap<u64, u64> = HashMap::new();
        for r in priv_runs {
            let mut at = r.start;
            while at < r.end {
                let node = at / nb;
                let node_end = ((node + 1) * nb).min(r.end);
                let pages = (node_end - at) / ps;
                total_private_pages += pages;
                *node_pages.entry(node).or_default() += pages;
                at = node_end;
            }
        }
        if total_private_pages == 0 {
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_backlog = false;
                disk.empty_scan_vq_gen = disk.empty_scan_vq_gen.max(start_vq_gen);
            }
            self.refresh_vq_fast_path(index)?;
            return Ok(());
        }
        // Fence: drain any queued async `Ordered` commits on disk `index` before reading
        // `blocks.read_no_fill(...)` and arming `protect_ranges` (board 15781, review 842 #4936).
        bucket_cell::buggify::maybe_yield_sync("mem::reclaim_disk_private");
        self.drain_disk(index)?;
        let Some(disk) = self.regions[index].disk() else {
            return Ok(());
        };
        if disk.failed {
            return Ok(());
        }
        let mut chosen: Vec<(u64, u64, u64, u64)> = node_pages
            .into_iter()
            .filter_map(|(node, pages)| {
                let start = node * nb;
                let end = ((node + 1) * nb).min(disk_size);
                if start >= end
                    || disk.is_lazy(start)
                    || disk.dirty.range(start..end).next().is_some()
                {
                    return None;
                }
                Some((node, start, end, pages))
            })
            .collect();
        if chosen.is_empty() {
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_backlog = false;
            }
            self.refresh_vq_fast_path(index)?;
            return Ok(());
        }
        chosen.sort_unstable_by_key(|&(node, _, _, _)| node);
        let pool = DiskReclaimPool::global()?;
        let permit = self.wait_for_reclaim_permit(&pool)?;
        let res = self.execute_reclaim_batch(index, chosen, &pool, permit);
        let (reclaimed_nodes, reclaimed_pages, early_err) = match res {
            Ok((nodes, pages, _)) => (nodes, pages, None),
            Err(err) => (0, 0, Some(err)),
        };
        if let Some(disk) = self.regions[index].disk_mut() {
            let elapsed = t0.elapsed().as_nanos() as u64;
            disk.last_rss_scan = Some(Instant::now());
            if reclaimed_nodes > 0 {
                disk.stats.reclaimed_nodes += reclaimed_nodes;
                disk.stats.reclaimed_pages += reclaimed_pages;
                disk.stats.reclaim_ns += elapsed;
                crate::metrics::record_disk_reclaim(reclaimed_nodes, reclaimed_pages * ps, elapsed);
            }
            disk.reclaim_backlog = false;
        }
        self.refresh_vq_fast_path(index)?;
        if let Some(err) = early_err {
            return Err(err);
        }
        Ok(())
    }

    /// Selects the next disk eligible for incremental background private-page reclaim on `Vm::run`,
    /// preferring a disk that already has a ready [`ReclaimState`] in progress and rotating across
    /// attached disks starting at `self.next_reclaim_region` so a continuously-due first disk
    /// cannot starve later disks and a draining disk waiting on cold faults or pending flushes
    /// does not block other disks (board 16619, review 849 #4970/#4974).
    #[cfg(target_os = "linux")]
    pub(super) fn next_reclaim_disk(&self) -> Option<usize> {
        let n = self.regions.len();
        if n == 0 {
            return None;
        }
        let start = self.reclaim.next_region % n;
        let has_cold_faults = !self.cold.inflight.is_empty() || !self.cold.deferred.is_empty();
        for off in 0..n {
            let idx = (start + off) % n;
            if let Some(d) = self.regions[idx].disk()
                && !d.failed
                && d.private_budget_pages > 0
            {
                let ready = match &d.reclaim_state {
                    Some(ReclaimState::Scanning(_)) => true,
                    Some(ReclaimState::Draining(pass)) => {
                        !has_cold_faults
                            && (!self.has_inflight_disk_flush(idx)
                                || pass.flush_defer_since.is_none()
                                || pass.flush_defer_expired())
                    }
                    None => false,
                };
                if ready {
                    return Some(idx);
                }
            }
        }
        for off in 0..n {
            let idx = (start + off) % n;
            if self.regions[idx].disk().is_some_and(|d| {
                !d.failed
                    && d.private_budget_pages > 0
                    && d.reclaim_state.is_none()
                    && (d.read_only
                        || d.commit_gen > 0
                        || d.vq_fast_commit_gen.load(Ordering::Acquire) > d.empty_scan_vq_gen)
                    && d.rss_scan_due()
            }) {
                return Some(idx);
            }
        }
        None
    }

    /// True when any non-failed disk currently has an in-progress [`ReclaimState`] or an
    /// asynchronous verification job in flight on [`DiskReclaimPool`] (review 842 #4936,
    /// review 849 #4970, board 16661).
    #[cfg(target_os = "linux")]
    pub(super) fn has_active_reclaim(&self) -> bool {
        self.reclaim.active.is_some()
            || self.regions.iter().any(|r| {
                r.disk().is_some_and(|d| {
                    !d.failed && d.private_budget_pages > 0 && d.reclaim_state.is_some()
                })
            })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn abort_reclaim(
        &mut self,
        index: usize,
        base: u64,
        wp: ReclaimWpState,
        cause: Error,
    ) -> Error {
        match self.release_reclaim_wp_and_vq(index, base, wp) {
            Ok(()) => cause,
            Err(cleanup) => Error::internal(format!("{cause}; {cleanup}")),
        }
    }

    /// Releases UFFD-WP on `wp.protect_ranges`, clears `fp.reclaim_protected`, and
    /// re-queues `wp.deferred_wp` onto `self.pending_faults` so no guest vCPU stays wedged if a
    /// reclaim batch aborts or errors.
    #[cfg(target_os = "linux")]
    pub(super) fn release_reclaim_wp_and_vq(
        &mut self,
        index: usize,
        base: u64,
        wp: ReclaimWpState,
    ) -> Result<(), Error> {
        let result = self.unprotect_reclaim(index, base, &wp.protect_ranges);
        self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
        for fault in wp.deferred_wp.into_iter().rev() {
            self.window_dispatch.pending_faults.push_front(fault);
        }
        result
    }

    #[cfg(target_os = "linux")]
    pub(super) fn unprotect_reclaim(
        &mut self,
        index: usize,
        base: u64,
        ranges: &[Range<u64>],
    ) -> Result<(), Error> {
        // Attempt every release even if one fails. Continuing with WP left
        // armed could strand a vCPU indefinitely.
        let mut result = Ok(());
        let disk_id = self.regions[index].disk().map(|d| d.id);
        for r in ranges {
            if let Err(err) = self.uffd_writeprotect(
                base + r.start,
                r.end - r.start,
                false,
                &format!("reclaim cleanup disk={disk_id:?} op=unprotect range={r:#x?}"),
            ) {
                self.tenant
                    .daemon()
                    .memory_backends
                    .diagnostics
                    .counters
                    .reclaim_errors
                    .fetch_add(1, Ordering::Relaxed);
                log::error!("{err}");
                result = Err(err);
            }
            let unregistered = self.regions[index].layout.unregistered_zeros_in(r.clone());
            for uz in unregistered {
                if let Err(err) = self.uffd().unregister(base + uz.start, uz.end - uz.start) {
                    self.tenant
                        .daemon()
                        .memory_backends
                        .diagnostics
                        .counters
                        .reclaim_errors
                        .fetch_add(1, Ordering::Relaxed);
                    let context =
                        format!("reclaim cleanup disk={disk_id:?} op=unregister range={uz:#x?}");
                    log::error!("{context} error={err}");
                    result = Err(Error::io(context, err));
                }
            }
        }
        result
    }

    /// True when committing `guest_runs`/`sync` on disk `index` conflicts with an active
    /// [`ActiveReclaimVerify`] on that same disk and must wait for it to finish (board 16661,
    /// board 16673, review 857 #5008).
    #[cfg(target_os = "linux")]
    pub(super) fn commit_conflicts_with_active_reclaim(
        &self,
        index: usize,
        guest_runs: Option<&[Range<u64>]>,
        sync: bool,
    ) -> bool {
        let Some(active) = self.reclaim.active.as_ref() else {
            return false;
        };
        if active.index != index {
            return false;
        }
        let Some(disk) = self.regions[index].disk() else {
            return false;
        };
        if guest_runs.is_none()
            || sync
            || disk.private_budget_pages == 0
            || !disk.pending_discards.is_empty()
        {
            return true;
        }
        let Some(wp) = self.reclaim.wp.as_ref() else {
            return true;
        };
        let ps = page_size();
        if disk.dirty.iter().any(|&p| ranges_overlap(&wp.protect_ranges, p..p.saturating_add(ps))) {
            return true;
        }
        guest_runs
            .is_some_and(|rs| rs.iter().any(|r| ranges_overlap(&wp.protect_ranges, r.clone())))
    }

    /// True when `slow` should be parked in `self.deferred_reclaim_ops` instead of stalling
    /// `Vm::run` on `settle_active_reclaim`, preserving strict FIFO ordering on the reclaiming
    /// disk while letting unrelated disks proceed immediately (review 857 #5008).
    #[cfg(target_os = "linux")]
    pub(super) fn vq_slow_conflicts_with_active_reclaim(&self, slow: &VqSlowCommit) -> bool {
        let Some(active) = self.reclaim.active.as_ref() else {
            return false;
        };
        if slow.region_index != active.index {
            return false;
        }
        if !self.reclaim.deferred_ops.is_empty() {
            return true;
        }
        let Some(disk) = self.regions.get(active.index).and_then(|r| r.disk()) else {
            return false;
        };
        if slow.expected_disk_id.is_some_and(|id| id != disk.id)
            || disk.read_only
            || disk.failed
            || disk.blocks.cell().halted().is_some()
        {
            return false;
        }
        self.commit_conflicts_with_active_reclaim(active.index, Some(&slow.runs), false)
    }

    /// True when window request `req` should be parked in `self.deferred_reclaim_ops` until the
    /// active reclaim verification on its disk completes (review 857 #5008).
    #[cfg(target_os = "linux")]
    pub(super) fn window_conflicts_with_active_reclaim(&self, req: &window::Request) -> bool {
        let Some(active) = self.reclaim.active.as_ref() else {
            return false;
        };
        if self.window_of(&req.device) != Some(active.index) {
            return false;
        }
        if matches!(req.change, window::Change::DetachDisk) && self.peer.has_exited() {
            return false;
        }
        if !self.reclaim.deferred_ops.is_empty() {
            return true;
        }
        let Some(disk) = self.regions[active.index].disk() else {
            return false;
        };
        if !disk.blocks.cell().same(&req.cell) {
            return false;
        }
        match &req.change {
            window::Change::Disk { .. } => false,
            window::Change::ResizeDisk { .. }
            | window::Change::Discard { .. }
            | window::Change::DetachDisk
            | window::Change::VerifyDiskDax { .. } => true,
            window::Change::Commit { runs, sync } => {
                if disk.read_only || disk.failed {
                    return false;
                }
                self.commit_conflicts_with_active_reclaim(active.index, runs.as_deref(), *sync)
            }
        }
    }

    /// True when `change` is a device-wide window barrier that must block same-disk `Plan::Fast`
    /// VQ commits while parked in `self.deferred_reclaim_ops` (review 864 #5069).
    #[cfg(target_os = "linux")]
    pub(super) fn window_is_device_barrier(change: &window::Change) -> bool {
        !matches!(change, window::Change::Commit { runs: Some(_), sync: false })
    }

    /// Recomputes `fp.barrier_parked` (and clears `fp.reclaim_protected` once no reclaim or parked
    /// range-scoped window commit remains for a queue) after replaying or discarding entries from
    /// `self.deferred_reclaim_ops` (review 864 #5069).
    #[cfg(target_os = "linux")]
    pub(super) fn refresh_vq_parked_barriers(&self) {
        let active_index = self.reclaim.active.as_ref().map(|a| a.index);
        for q in &self.commit_vq.queues {
            let has_barrier = self.reclaim.deferred_ops.iter().any(|op| {
                matches!(
                    op,
                    DeferredReclaimOp::Window(req)
                        if self.window_of(&req.device) == Some(q.region_index)
                            && Self::window_is_device_barrier(&req.change)
                )
            });
            let clear_ranges = active_index != Some(q.region_index)
                && !self.reclaim.deferred_ops.iter().any(|op| {
                    matches!(
                        op,
                        DeferredReclaimOp::Window(req)
                            if self.window_of(&req.device) == Some(q.region_index)
                                && matches!(
                                    req.change,
                                    window::Change::Commit { runs: Some(_), sync: false }
                                )
                    )
                });
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            let mut changed = false;
            if fp.barrier_parked != has_barrier {
                fp.barrier_parked = has_barrier;
                changed = true;
            }
            if clear_ranges && !fp.reclaim_protected.is_empty() {
                fp.reclaim_protected.clear();
                changed = true;
            }
            if changed {
                fp.fence.bump();
            }
        }
    }

    /// Parks a conflicting request in `self.deferred_reclaim_ops`, publishes any parked device
    /// barrier (or range-scoped commit spans) to the region's VQ fast path so later `Plan::Fast`
    /// commits cannot overtake it (review 864 #5069), and notifies test hooks deterministically
    /// (review 857 #5008, review 858 #5017).
    #[cfg(target_os = "linux")]
    pub(super) fn park_deferred_reclaim_op(&mut self, op: DeferredReclaimOp) {
        if let DeferredReclaimOp::Window(ref req) = op
            && let Some(region_index) = self.window_of(&req.device)
            && let Some(q) = self.commit_vq.queues.iter().find(|q| q.region_index == region_index)
        {
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            if Self::window_is_device_barrier(&req.change) {
                fp.barrier_parked = true;
                fp.fence.bump();
            } else if let window::Change::Commit { runs: Some(runs), sync: false } = &req.change {
                if !runs.is_empty() {
                    union_ranges_bulk(&mut fp.reclaim_protected, runs);
                    fp.fence.bump();
                }
            }
        }
        self.reclaim.deferred_ops.push_back(op);
    }

    /// Rejects any parked slow-path VQ requests for `region_index` sitting in
    /// `self.deferred_reclaim_ops` while preserving FIFO order for all other parked entries,
    /// ensuring `revoke_commit_queue` / `join_stopped_commit_queue` never wait on a parked slow
    /// request belonging to the revoked worker (review 858 #5012).
    #[cfg(target_os = "linux")]
    pub(super) fn reject_deferred_vq_slow_for_region(&mut self, region_index: usize, errno: Errno) {
        if self.reclaim.deferred_ops.is_empty() {
            return;
        }
        let mut kept = std::collections::VecDeque::with_capacity(self.reclaim.deferred_ops.len());
        while let Some(op) = self.reclaim.deferred_ops.pop_front() {
            match op {
                DeferredReclaimOp::VqSlow(slow) if slow.region_index == region_index => {
                    slow.reply(Err(errno));
                }
                other => kept.push_back(other),
            }
        }
        self.reclaim.deferred_ops = kept;
    }

    /// Drains all parked conflicting requests in FIFO order once `self.active_reclaim` has
    /// finished (used before global barriers such as `persist`, `handle_swap`, and commit-queue
    /// control so a parked `CommitVqWorker` unblocks before `VqWorkerCtrl::Sync`/`Detach`;
    /// review 857 #5008, review 858 #5012).
    #[cfg(target_os = "linux")]
    pub(super) fn drain_deferred_reclaim_ops(&mut self) -> Result<(), Error> {
        debug_assert!(self.reclaim.active.is_none());
        while let Some(op) = self.reclaim.deferred_ops.pop_front() {
            match op {
                DeferredReclaimOp::VqSlow(slow) => self.serve_vq_slow_commit(slow)?,
                DeferredReclaimOp::Window(req) => self.serve_window(req)?,
            }
            self.refresh_vq_parked_barriers();
        }
        Ok(())
    }

    /// Drops an active async reclaim job on a confirmed dead peer (without issuing UFFD/map RPCs)
    /// and closes `userfaultfd` BEFORE waiting for the verification worker thread to exit and drop
    /// its `CellBlocks`/`Peer` handles so a worker blocked inside `process_vm_readv` ->
    /// `handle_userfault` on the dead peer's `mm` unblocks immediately instead of deadlocking
    /// `detach_disk` (board 15524, board 16661, review 864 #5068).
    #[cfg(target_os = "linux")]
    pub(super) fn discard_active_reclaim_on_dead_peer(&mut self) {
        self.gone.store(true, Ordering::Release);
        self.close_uffd_on_dead_peer();
        let active_index = self.reclaim.active.take().map(|a| a.index);
        if let Some(index) = active_index {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
        }
        self.reclaim.wp = None;
        self.reclaim.worker.wait_idle();
        // `self.gone` is now true so `Vm::run` will exit immediately after this dead-peer detach
        // replies; fail parked and buffered window requests and release their `Arc<OpenCell>`
        // handles BEFORE replying to `detach_disk` instead of holding them until `Vm::drop`
        // (review 867 #5096).
        while let Some(op) = self.reclaim.deferred_ops.pop_front() {
            match op {
                DeferredReclaimOp::VqSlow(slow) => {
                    let err = if active_index == Some(slow.region_index) {
                        Errno::EINVAL
                    } else {
                        Errno::EIO
                    };
                    slow.reply(Err(err));
                }
                DeferredReclaimOp::Window(req) => {
                    drop(req.cell);
                    // A closed channel means the receiver has gone.
                    let _ = req.answer.send(Err(Errno::EIO));
                }
            }
        }
        while let Some(req) = self.window_dispatch.pending_windows.pop_front() {
            drop(req.cell);
            // A closed channel means the receiver has gone.
            let _ = req.answer.send(Err(Errno::EIO));
        }
        self.refresh_vq_parked_barriers();
    }

    /// Non-blocking poll for a completed top-level asynchronous [`ActiveReclaimVerify`] job on
    /// `Vm::run`. Returns `Ok(true)` when a completed verification was harvested and applied.
    #[cfg(target_os = "linux")]
    pub(super) fn poll_active_reclaim(&mut self) -> Result<bool, Error> {
        let result = {
            let Some(active) = self.reclaim.active.as_ref() else {
                return Ok(false);
            };
            match active.done_rx.try_recv() {
                Ok(res) => Some(res),
                Err(TryRecvError::Disconnected) => None,
                Err(TryRecvError::Empty) => return Ok(false),
            }
        };
        let active = self.reclaim.active.take().expect("active_reclaim checked Some above");
        let wp = self.reclaim.wp.take().expect("reclaim_wp set whenever active_reclaim is Some");
        self.finish_active_reclaim(active, wp, result)?;
        Ok(true)
    }

    /// Synchronously waits for any active asynchronous [`ActiveReclaimVerify`] job to finish
    /// (while servicing UFFD faults via `fault_sync` respecting `self.reclaim_wp`), applies its
    /// remap/unprotect, and drains any parked conflicting ops before a conflicting barrier
    /// operation proceeds (board 16661, board 16673, review 857 #5008).
    #[cfg(target_os = "linux")]
    pub(super) fn settle_active_reclaim(&mut self) -> Result<(), Error> {
        if let Some(active) = self.reclaim.active.take() {
            let bell = self.window_dispatch.bell.clone();
            let waited: Result<Option<Result<ReclaimVerified, Error>>, Error> = (|| loop {
                while let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
                    self.fault_sync(fault)?;
                }
                match active.done_rx.try_recv() {
                    Ok(res) => return Ok(Some(res)),
                    Err(TryRecvError::Disconnected) => return Ok(None),
                    Err(TryRecvError::Empty) => {}
                }
                if self.peer.has_exited() {
                    return Err(Error::peer_gone("peer exited while settling active reclaim"));
                }
                match self.uffd().next(100, Some(bell.fd())) {
                    Ok(Next::Fault(fault)) => self.fault_sync(fault)?,
                    Ok(Next::Also) => bell.answer(),
                    Ok(Next::Event | Next::Nothing) => {}
                    Err(err) => return Err(Error::io("its faults", err)),
                }
            })();
            // Re-ring `self.bell` so any unrelated event that shared `self.bell` while we settled
            // is still observed promptly by `Vm::run`.
            bell.ring();
            let wp =
                self.reclaim.wp.take().expect("reclaim_wp set whenever active_reclaim is Some");
            let verify_result = match waited {
                Ok(res) => res,
                Err(err) => {
                    return Err(self.abort_reclaim(active.index, active.base, wp, err));
                }
            };
            self.finish_active_reclaim(active, wp, verify_result)?;
        }
        self.drain_deferred_reclaim_ops()
    }

    /// Completes an asynchronous [`ActiveReclaimVerify`] batch: unprotects modified/over-budget
    /// nodes, remaps clean nodes to `Entry::Lazy`, atomically updates `CommitVqWorker`'s cached
    /// `lazy_ranges` and clears `reclaim_protected`, wakes deferred WP faults, and advances or
    /// finishes the disk's [`ReclaimPass`] (board 16661, board 16673).
    #[cfg(target_os = "linux")]
    pub(super) fn finish_active_reclaim(
        &mut self,
        active: ActiveReclaimVerify,
        wp: ReclaimWpState,
        verify_result: Option<Result<ReclaimVerified, Error>>,
    ) -> Result<(), Error> {
        let ActiveReclaimVerify { index, disk_id, base, mut pass, started, max_batches, .. } =
            active;
        let ps = page_size();
        let still_same_disk =
            self.regions[index].disk().is_some_and(|d| d.id == disk_id && !d.failed);
        if !still_same_disk {
            let current = self.regions[index].disk().map(|d| (d.id, d.failed));
            self.tenant
                .daemon()
                .memory_backends
                .diagnostics
                .counters
                .reclaim_errors
                .fetch_add(1, Ordering::Relaxed);
            log::error!(
                "stale reclaim disk={disk_id} current={current:?} wp=true ranges={:#x?} scan_gen={}",
                wp.protect_ranges,
                pass.scan_lru_gen
            );
            self.release_reclaim_wp_and_vq(index, base, wp)?;
            return Ok(());
        }
        let disk = self.regions[index].disk().expect("same disk");
        let verified = match disk.verified_reclaim(&wp, pass.scan_lru_gen, verify_result) {
            Ok(verified) => verified,
            Err(err) => {
                let err = self.abort_reclaim(index, base, wp, err);
                pass.work_ns = pass.work_ns.saturating_add(started.elapsed().as_nanos() as u64);
                pass.batches_done += 1;
                if let Some(disk) = self.regions[index].disk_mut() {
                    finish_reclaim_pass(disk, pass, ps);
                }
                self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
                return Err(err);
            }
        };
        let ReclaimWpState { deferred_wp, .. } = wp;
        let mut clean = verified.clean;
        let mut skipped = Vec::with_capacity(verified.modified.len());
        if !verified.modified.is_empty() {
            let modified_gen = self.regions[index].disk_mut().map(Disk::next_lru_gen);
            for (node, range) in verified.modified {
                if let (Some(disk), Some(touch_gen)) =
                    (self.regions[index].disk_mut(), modified_gen)
                {
                    disk.note_touched_node(node, touch_gen);
                }
                skipped.push(range);
            }
        }
        // Re-check `fit_reclaim_budget` unconditionally whenever `!clean.is_empty()`: skipping
        // dirty victims may split a contiguous range, AND concurrent faults/commits while
        // verification ran asynchronously may have consumed window VMA budget (review 842 #4936,
        // review 849 #4973, board 16661).
        if !clean.is_empty() {
            let (fit, over_budget) = self.fit_reclaim_budget(index, clean);
            clean = fit;
            if !over_budget.is_empty() {
                let skip_gen = self.regions[index].disk_mut().map(Disk::next_lru_gen);
                for (node, start, end, _) in over_budget {
                    if let (Some(disk), Some(touch_gen)) =
                        (self.regions[index].disk_mut(), skip_gen)
                    {
                        disk.note_touched_node(node, touch_gen);
                    }
                    skipped.push(start..end);
                }
            }
        }
        if let Err(err) = self.unprotect_reclaim(index, base, &skipped) {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            for fault in deferred_wp.into_iter().rev() {
                self.window_dispatch.pending_faults.push_front(fault);
            }
            return Err(err);
        }
        let mut reclaimed_pages = 0u64;
        let reclaimed_nodes = clean.len() as u64;
        if !clean.is_empty() {
            let (entries, ranges) = lazy_entries_for(&clean);
            bucket_cell::buggify::probe("fdisk_reclaim_ran");
            drop(self.lay_out(index, &entries));
            if let Err(err) = self.send_map(index, entries, &[]) {
                self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
                for fault in deferred_wp.into_iter().rev() {
                    self.window_dispatch.pending_faults.push_front(fault);
                }
                return Err(err);
            }
            let region = &mut self.regions[index];
            for &(node, start, end, page_count) in &clean {
                cut(&mut region.pieces, start, end);
                if let Some(disk) = region.disk_mut() {
                    drop(disk.nodes.remove(&node));
                    disk.add_lazy(start..end);
                    disk.node_last_gen.remove(&node);
                }
                reclaimed_pages += page_count;
            }
            // Atomically record reclaimed `ranges` in `CommitVqWorker`'s cached `lazy_ranges` AND
            // clear `reclaim_protected` under one lock so no fast-path commit can race the remap.
            self.clear_vq_reclaim_protected_and_add_lazy(index, &ranges);
            for fault in deferred_wp.into_iter().rev() {
                self.window_dispatch.pending_faults.push_front(fault);
            }
            self.window_dispatch.pending_faults.retain(|fault| {
                if !fault.wp {
                    return true;
                }
                let Some(off) = fault.address.checked_sub(base) else {
                    return true;
                };
                !ranges_overlap(&ranges, off..off.saturating_add(1))
            });
            for r in &ranges {
                self.uffd().wake(base + r.start, r.end - r.start).map_err(|err| {
                    Error::io(format!("waking reclaimed {:#x}", base + r.start), err)
                })?;
            }
        } else {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            for fault in deferred_wp.into_iter().rev() {
                self.window_dispatch.pending_faults.push_front(fault);
            }
        }
        pass.work_ns = pass.work_ns.saturating_add(started.elapsed().as_nanos() as u64);
        pass.batches_done += 1;
        pass.reclaimed_nodes += reclaimed_nodes;
        pass.reclaimed_pages += reclaimed_pages;
        pass.remaining = pass.remaining.saturating_sub(reclaimed_pages);
        if let Some(disk) = self.regions[index].disk_mut() {
            let keep_going = !disk.failed
                && pass.remaining > pass.target
                && pass.cursor < pass.candidates.len()
                && pass.batches_done < max_batches;
            if keep_going {
                disk.reclaim_state = Some(ReclaimState::Draining(pass));
            } else {
                finish_reclaim_pass(disk, pass, ps);
            }
        }
        if self.regions[index].disk().is_none_or(|d| d.reclaim_state.is_none()) {
            self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
        }
        // Unblock any WP faults deferred on skipped nodes immediately instead of waiting across
        // multiple `Vm::run` turns, without synchronously blocking on non-WP cold missing faults
        // that may have arrived behind them during `send_map`.
        while self.window_dispatch.pending_faults.front().is_some_and(|fault| fault.wp) {
            let fault = self.window_dispatch.pending_faults.pop_front().expect("checked front");
            self.fault_sync(fault)?;
        }
        Ok(())
    }

    /// Advances background private-page reclaim on disk region `index` by either one bounded
    /// `PAGEMAP_SCAN` slice ([`MAX_RECLAIM_SCAN_BYTES_PER_TURN`]) or starting one bounded
    /// asynchronous UFFD-WP verification batch on [`DiskReclaimPool`] with range-scoped
    /// `fp.reclaim_protected` (never pausing disjoint `F_COMMIT_VQ` commits on the same disk or
    /// blocking `Vm::run` for unrelated-disk commits; board 16619, board 16661, board 16673).
    #[cfg(target_os = "linux")]
    pub(super) fn step_reclaim_disk_private(&mut self, index: usize) -> Result<bool, Error> {
        if self.reclaim.active.is_some() || !self.reclaim.deferred_ops.is_empty() {
            return Ok(false);
        }
        let ps = page_size();
        let Some((budget_pages, is_draining)) = self.regions[index]
            .disk()
            .filter(|d| !d.failed && d.private_budget_pages > 0)
            .map(|d| {
                (d.private_budget_pages, matches!(d.reclaim_state, Some(ReclaimState::Draining(_))))
            })
        else {
            return Ok(false);
        };
        if self.reclaim.disk_private_reclaim_on_pressure && !self.disk_private_reclaim_pressured() {
            if let Some(disk) = self.regions[index].disk_mut() {
                if let Some(state) = disk.reclaim_state.take() {
                    finish_reclaim_state(disk, state, ps);
                }
                disk.last_rss_scan = Some(Instant::now());
                disk.committed_bytes_since_rss_scan = 0;
                disk.vq_fast_bytes_since_rss_scan.swap(0, Ordering::AcqRel);
                disk.reclaim_backlog = false;
            }
            self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
            return Ok(false);
        }
        if !is_draining {
            let t_scan = Instant::now();
            let mut scan = {
                let Some(disk) = self.regions[index].disk_mut() else {
                    return Ok(false);
                };
                match disk.reclaim_state.take() {
                    Some(ReclaimState::Scanning(scan)) => scan,
                    Some(ReclaimState::Draining(pass)) => {
                        disk.reclaim_state = Some(ReclaimState::Draining(pass));
                        return Ok(false);
                    }
                    None => {
                        let start_vq_gen = disk.vq_fast_commit_gen.load(Ordering::Acquire);
                        disk.committed_bytes_since_rss_scan = 0;
                        disk.vq_fast_bytes_since_rss_scan.swap(0, Ordering::AcqRel);
                        ReclaimScan {
                            scan_lru_gen: disk.lru_gen,
                            start_vq_gen,
                            cursor_offset: 0,
                            disk_size: disk.size,
                            nb: node_bytes(&disk.blocks),
                            total_private_pages: 0,
                            current_node: None,
                            coldest: std::collections::BinaryHeap::new(),
                            truncated: false,
                            work_ns: 0,
                        }
                    }
                }
            };
            let (priv_runs, next_offset) = match self.scan_materialized_private_step(
                index,
                scan.cursor_offset,
                scan.disk_size,
                MAX_RECLAIM_SCAN_BYTES_PER_TURN,
            ) {
                Ok(step) => step,
                Err(err) => {
                    // Only measured residency so far. Retry on the next periodic scan.
                    log::warn!("cladefsd: deferring disk private page scan: {err}");
                    if let Some(disk) = self.regions[index].disk_mut() {
                        disk.last_rss_scan = Some(Instant::now());
                        disk.reclaim_backlog = false;
                        disk.committed_bytes_since_rss_scan = 0;
                        disk.vq_fast_bytes_since_rss_scan.swap(0, Ordering::AcqRel);
                    }
                    self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
                    return Ok(false);
                }
            };
            {
                let Some(disk) = self.regions[index].disk() else {
                    return Ok(false);
                };
                if disk.failed {
                    return Ok(false);
                }
                for r in priv_runs {
                    let mut at = r.start;
                    while at < r.end {
                        let node = at / scan.nb;
                        let node_end = ((node + 1) * scan.nb).min(r.end);
                        let pages = (node_end - at) / ps;
                        scan.total_private_pages += pages;
                        match scan.current_node {
                            Some((cur, ref mut cur_pages)) if cur == node => {
                                *cur_pages += pages;
                            }
                            _ => {
                                scan.flush_current_node(disk, MAX_RECLAIM_PASS_CANDIDATES);
                                scan.current_node = Some((node, pages));
                            }
                        }
                        at = node_end;
                    }
                }
                scan.cursor_offset = next_offset;
                if scan.cursor_offset >= scan.disk_size {
                    scan.flush_current_node(disk, MAX_RECLAIM_PASS_CANDIDATES);
                }
            }
            scan.work_ns = scan.work_ns.saturating_add(t_scan.elapsed().as_nanos() as u64);
            if scan.cursor_offset < scan.disk_size {
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.reclaim_state = Some(ReclaimState::Scanning(scan));
                }
                return Ok(true);
            }
            // Scan reached `disk_size`: either finish immediately if within budget, or sort the
            // bounded top-K heap (`<= MAX_RECLAIM_PASS_CANDIDATES`) and yield once to `Vm::run`
            // before starting batch 1 (review 849 #4972).
            if scan.total_private_pages <= budget_pages {
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.last_rss_scan = Some(Instant::now());
                    disk.reclaim_backlog = false;
                    if scan.total_private_pages == 0 {
                        disk.empty_scan_vq_gen = disk.empty_scan_vq_gen.max(scan.start_vq_gen);
                    }
                }
                self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
                return Ok(true);
            }
            let candidates = scan.coldest.into_sorted_vec();
            if candidates.is_empty() {
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.last_rss_scan = Some(Instant::now());
                    disk.reclaim_backlog = false;
                }
                self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
                return Ok(true);
            }
            let target = budget_pages - budget_pages / 4;
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_state = Some(ReclaimState::Draining(ReclaimPass {
                    scan_lru_gen: scan.scan_lru_gen,
                    candidates,
                    cursor: 0,
                    remaining: scan.total_private_pages,
                    target,
                    truncated: scan.truncated,
                    flush_defer_since: None,
                    batches_done: 0,
                    reclaimed_nodes: 0,
                    reclaimed_pages: 0,
                    work_ns: scan.work_ns,
                }));
            }
            return Ok(true);
        }

        // Defer draining while cold UFFD faults (anywhere on the VM) are outstanding so we never
        // hold a `DiskReclaimPool` permit waiting on an unrelated disk's storage read (review 849
        // #4970).
        if !self.cold.inflight.is_empty() || !self.cold.deferred.is_empty() {
            return Ok(false);
        }

        // Briefly defer while an active flush on disk `index` holds `BlockDevice`'s lock (up to
        // `MAX_RECLAIM_FLUSH_DEFER`), avoiding stalls behind a transient slow flush without letting
        // continuous writeback starve clean-page reclaim (review 849 #4970, review 851 #4990).
        if self.has_inflight_disk_flush(index) {
            if let Some(disk) = self.regions[index].disk_mut()
                && let Some(ReclaimState::Draining(pass)) = disk.reclaim_state.as_mut()
                && !pass.flush_defer_expired()
            {
                if pass.flush_defer_since.is_none() {
                    pass.flush_defer_since = Some(Instant::now());
                }
                return Ok(false);
            }
        }

        // Acquire a `DiskReclaimPool` worker permit BEFORE fencing `reclaim_protected` or arming
        // UFFD-WP so a saturated pool never disrupts guest `fsync()` (review 842 #4936).
        let pool = DiskReclaimPool::global()?;
        let Some(permit) = pool.try_acquire_permit() else {
            return Ok(false);
        };

        self.harvest_disk_outcomes(index)?;
        let Some(mut pass) =
            self.regions[index].disk_mut().and_then(|d| match d.reclaim_state.take() {
                Some(ReclaimState::Draining(pass)) => Some(pass),
                other => {
                    d.reclaim_state = other;
                    None
                }
            })
        else {
            return Ok(false);
        };
        pass.flush_defer_since = None;
        let t_batch = Instant::now();
        let max_nodes = MAX_RECLAIM_NODES_PER_BATCH;
        let max_batches = MAX_RECLAIM_BATCHES_PER_PASS;
        let max_pages = (MAX_RECLAIM_BYTES_PER_BATCH / ps).max(1);
        let saved_cursor = pass.cursor;
        let pre_pending_ranges = self.pending_disk_commit_ranges(index);
        let mut skipped_pending_flush = 0usize;
        let mut chosen: Vec<(u64, u64, u64, u64)> = Vec::new();
        let mut disk_ok = false;
        if let Some(disk) = self.regions[index].disk()
            && !disk.failed
        {
            disk_ok = true;
            let nb = node_bytes(&disk.blocks);
            let disk_size = disk.size;
            let scan_lru_gen = pass.scan_lru_gen;
            chosen = select_reclaim_batch(
                &mut pass,
                nb,
                disk_size,
                max_nodes,
                max_pages,
                MAX_RECLAIM_SPAN_BYTES_PER_BATCH,
                |node, start, end| {
                    if disk.is_lazy(start)
                        || disk.dirty.range(start..end).next().is_some()
                        || disk.node_last_gen.get(&node).copied().unwrap_or(0) > scan_lru_gen
                    {
                        return false;
                    }
                    if ranges_overlap(&pre_pending_ranges, start..end) {
                        disk.reclaim_event(
                            start..end,
                            "pre_fence_pending",
                            false,
                            &disk.monitor.counters.reclaim_retries,
                        );
                        skipped_pending_flush += 1;
                        return false;
                    }
                    true
                },
            );
        }
        if disk_ok && chosen.is_empty() && skipped_pending_flush > 0 {
            pass.cursor = saved_cursor;
            if self.has_inflight_disk_flush(index) {
                pass.flush_defer_since = Some(Instant::now());
            }
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_state = Some(ReclaimState::Draining(pass));
            }
            return Ok(false);
        }
        if !disk_ok || chosen.is_empty() {
            if let Some(disk) = self.regions[index].disk_mut() {
                finish_reclaim_pass(disk, pass, ps);
            }
            self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
            return Ok(true);
        }
        chosen.sort_unstable_by_key(|&(node, _, _, _)| node);
        let (mut chosen, dropped) = self.fit_reclaim_budget(index, chosen);
        if !dropped.is_empty()
            && let Some(disk) = self.regions[index].disk_mut()
        {
            let skip_gen = disk.next_lru_gen();
            for (node, _, _, _) in dropped {
                disk.note_touched_node(node, skip_gen);
            }
        }
        if chosen.is_empty() {
            pass.work_ns = pass.work_ns.saturating_add(t_batch.elapsed().as_nanos() as u64);
            pass.batches_done += 1;
            if let Some(disk) = self.regions[index].disk_mut() {
                let keep_going = !disk.failed
                    && pass.remaining > pass.target
                    && pass.cursor < pass.candidates.len()
                    && pass.batches_done < max_batches;
                if keep_going {
                    disk.reclaim_state = Some(ReclaimState::Draining(pass));
                } else {
                    finish_reclaim_pass(disk, pass, ps);
                }
            }
            if self.regions[index].disk().is_none_or(|d| d.reclaim_state.is_none()) {
                self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
            }
            return Ok(true);
        }

        let mut protect_ranges: Vec<Range<u64>> = Vec::new();
        for &(_, start, end, _) in &chosen {
            match protect_ranges.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => protect_ranges.push(start..end),
            }
        }
        // Range-scoped commit-queue fence (board 16673): installs `fp.reclaim_protected` without
        // pausing disjoint `Plan::Fast` commits on disk `index`, then fences any already-mid-copy
        // fast-path commit via `VqWorkerCtrl::Barrier { wait_durable: false }`.
        if let Err(err) = self.fence_commit_queue_reclaim_ranges(index, protect_ranges.clone()) {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            return Err(err);
        }

        bucket_cell::buggify::maybe_yield_sync("mem::reclaim_disk_private");
        if let Err(err) = self.harvest_disk_outcomes(index) {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            return Err(err);
        }
        if !self.cold.inflight.is_empty() || !self.cold.deferred.is_empty() {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            pass.cursor = saved_cursor;
            if let Some(disk) = self.regions[index].disk_mut() {
                disk.reclaim_state = Some(ReclaimState::Draining(pass));
            }
            return Ok(false);
        }
        // Re-check `chosen` against post-fence `pending_ranges`, `lazy_ranges`, `dirty`, and
        // `node_last_gen` in case an in-flight fast commit completed right before the fence.
        let post_pending_ranges = self.pending_disk_commit_ranges(index);
        let mut post_skipped_pending = 0usize;
        let scan_lru_gen = pass.scan_lru_gen;
        let disk_still_ok = self.regions[index].disk().is_some_and(|d| !d.failed);
        if disk_still_ok {
            let disk = self.regions[index].disk().expect("disk verified above");
            chosen.retain(|&(node, start, end, _)| {
                if disk.is_lazy(start)
                    || disk.dirty.range(start..end).next().is_some()
                    || disk.node_last_gen.get(&node).copied().unwrap_or(0) > scan_lru_gen
                {
                    return false;
                }
                if ranges_overlap(&post_pending_ranges, start..end) {
                    disk.reclaim_event(
                        start..end,
                        "post_fence_pending",
                        false,
                        &disk.monitor.counters.reclaim_retries,
                    );
                    post_skipped_pending += 1;
                    return false;
                }
                true
            });
        } else {
            chosen.clear();
        }
        if !chosen.is_empty() {
            let (fit, dropped) = self.fit_reclaim_budget(index, chosen);
            chosen = fit;
            if !dropped.is_empty()
                && let Some(disk) = self.regions[index].disk_mut()
            {
                let skip_gen = disk.next_lru_gen();
                for (node, _, _, _) in dropped {
                    disk.note_touched_node(node, skip_gen);
                }
            }
        }
        if chosen.is_empty() {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            if disk_still_ok && post_skipped_pending > 0 {
                pass.cursor = saved_cursor;
                if self.has_inflight_disk_flush(index) {
                    pass.flush_defer_since = Some(Instant::now());
                }
                if let Some(disk) = self.regions[index].disk_mut() {
                    disk.reclaim_state = Some(ReclaimState::Draining(pass));
                }
                return Ok(false);
            }
            if let Some(disk) = self.regions[index].disk_mut() {
                finish_reclaim_pass(disk, pass, ps);
            }
            self.reclaim.next_region = (index + 1) % self.regions.len().max(1);
            return Ok(true);
        }

        // Recompute `protect_ranges` if post-fence filtering shrank `chosen`, and shrink
        // `fp.reclaim_protected` in place (subset of already-fenced ranges, no new barrier needed).
        protect_ranges.clear();
        for &(_, start, end, _) in &chosen {
            match protect_ranges.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => protect_ranges.push(start..end),
            }
        }
        self.set_vq_reclaim_protected(index, protect_ranges.clone());

        let Some((disk_id, blocks)) =
            self.regions[index].disk().filter(|d| !d.failed).map(|d| (d.id, d.blocks.clone()))
        else {
            self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
            return Ok(false);
        };
        let pending_discards = self.effective_pending_discards(index).to_vec();
        let base = self.regions[index].described.base_host_virt_addr;
        let mut armed = 0usize;
        for r in &protect_ranges {
            let mut arm_err: Option<Error> = None;
            for uz in self.regions[index].layout.unregistered_zeros_in(r.clone()) {
                if let Err(err) =
                    self.uffd().register_wp(base + uz.start, uz.end - uz.start).map_err(|err| {
                        Error::io(format!("registering reclaim {:#x}", base + uz.start), err)
                    })
                {
                    arm_err = Some(err);
                    break;
                }
            }
            if arm_err.is_none()
                && let Err(err) = self.uffd_writeprotect(
                    base + r.start,
                    r.end - r.start,
                    true,
                    &format!("protecting reclaim {:#x}", base + r.start),
                )
            {
                arm_err = Some(err);
            }
            if let Some(err) = arm_err {
                let cleanup = self.unprotect_reclaim(index, base, &protect_ranges[..=armed]);
                self.clear_vq_reclaim_protected_and_add_lazy(index, &[]);
                if let Err(cleanup) = cleanup {
                    return Err(Error::internal(format!("{err}; {cleanup}")));
                }
                return Err(err);
            }
            armed += 1;
        }
        self.reclaim.wp = Some(ReclaimWpState { base, protect_ranges, deferred_wp: Vec::new() });
        let guest = self.guest.clone();
        let done_rx = self.reclaim.worker.submit_with_bell(
            &pool,
            permit,
            ReclaimVerifyJob { guest, blocks, base, chosen, pending_discards },
            self.window_dispatch.bell.clone(),
        );
        self.reclaim.active = Some(ActiveReclaimVerify {
            index,
            disk_id,
            base,
            pass,
            started: t_batch,
            max_batches,
            done_rx,
        });
        Ok(true)
    }

    /// Periodically advances incremental background `F_DISK` private-page reclaim by one bounded
    /// step even while `Vm::run` is continuously busy with faults, window requests, or prefault
    /// hints (board 16619, review 842 #4942).
    #[cfg(target_os = "linux")]
    pub(super) fn maybe_step_reclaim_on_busy_turn(&mut self) -> Result<(), Error> {
        if self.reclaim.active.is_some() || !self.reclaim.deferred_ops.is_empty() {
            return Ok(());
        }
        self.reclaim.turns_since_check = self.reclaim.turns_since_check.saturating_add(1);
        if self.reclaim.turns_since_check >= RECLAIM_BUSY_TURN_CADENCE {
            self.reclaim.turns_since_check = 0;
            if let Some(index) = self.next_reclaim_disk() {
                self.step_reclaim_disk_private(index)?;
            }
        }
        Ok(())
    }

    /// Checks `fault` against any active `self.reclaim_wp` UFFD-WP write freeze:
    /// - Returns `Some(None)` if `fault` is a `WP` fault inside `protect_ranges` (deferring it to
    ///   `reclaim_wp.deferred_wp` until the reclaim batch finishes `send_map(Entry::Lazy)` or
    ///   unprotects skipped ranges).
    /// - Returns `Some(Some(true))` if `fault` is a `MISSING`/`MINOR` fault inside
    ///   `protect_ranges` so the caller resolves it synchronously with `force_wp = true`.
    /// - Returns `None` if `fault` lies outside `protect_ranges` (or no freeze is active).
    #[cfg(target_os = "linux")]
    pub(super) fn check_reclaim_wp(&mut self, fault: &Fault) -> Option<Option<bool>> {
        let in_protected = self.reclaim.wp.as_ref().is_some_and(|wp| {
            fault
                .address
                .checked_sub(wp.base)
                .is_some_and(|off| ranges_overlap(&wp.protect_ranges, off..off.saturating_add(1)))
        });
        if !in_protected {
            return None;
        }
        if fault.wp {
            self.reclaim.wp.as_mut().expect("checked Some above").deferred_wp.push(*fault);
            Some(None)
        } else {
            Some(Some(true))
        }
    }
}
