// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The commit virtqueue (`VIRTIO_EXTENT_COMMIT_DIRTY`) as the `Vm` thread sees it: its handle,
//! its fast path's state, and attaching, pausing, revoking and detaching it.

use super::*;

/// Parameters for attaching a direct `F_DISK` commit virtqueue (`F_COMMIT_VQ`).
#[cfg(target_os = "linux")]
pub(super) struct AttachCommitQueueParams {
    pub(super) device: String,
    pub(super) size: u16,
    pub(super) desc_table: u64,
    pub(super) avail_ring: u64,
    pub(super) used_ring: u64,
    pub(super) next_avail: u16,
    pub(super) next_used: u16,
    pub(super) kick_fd: File,
    pub(super) call_fd: File,
}

/// Control request from the VMM for a direct `F_DISK` commit virtqueue (`F_COMMIT_VQ`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "commit vq needs Linux"))]
pub(super) enum CommitQueueControl {
    Attach {
        id: u64,
        device: String,
        size: u16,
        desc_table: u64,
        avail_ring: u64,
        used_ring: u64,
        next_avail: u16,
        next_used: u16,
        kick_fd: File,
        call_fd: File,
    },
    Sync {
        id: u64,
        device: String,
    },
    Detach {
        id: u64,
        device: String,
    },
}

/// Snapshot of an attached disk's fast-path commit state shared between `Vm` and `CommitVqWorker`.
/// Held only for brief in-memory checks (never across remote peer memory accesses).
#[cfg(target_os = "linux")]
pub(super) struct VqDiskState<B = CellBlocks> {
    pub(super) disk_id: u64,
    pub(super) blocks: B,
    pub(super) region_base: u64,
    pub(super) disk_size: u64,
    pub(super) lazy_ranges: Vec<Range<u64>>,
    /// True iff fast-path async enqueue is eligible (`!failed && pending_discards.is_empty() &&
    /// dirty.is_empty() && private_budget_pages > 0`).
    pub(super) fast_allowed: bool,
    /// Shared monotonic generation incremented by `CommitVqWorker` on `Plan::Fast` enqueues so
    /// background reclaim detects fast-path-only disks without losing concurrent commits to an
    /// empty scan (review 461 #2933, review 842 #4939).
    pub(super) vq_fast_commit_gen: Arc<AtomicU64>,
    /// Shared byte counter incremented by `CommitVqWorker` on `Plan::Fast` enqueues so `Vm::run`
    /// detects heavy write bursts without forcing `CommitVqWorker` onto `Plan::Slow` (board 16619).
    pub(super) vq_fast_bytes_since_rss_scan: Arc<AtomicU64>,
    pub(super) flush: Arc<FlushShared<B>>,
}

/// Per-queue fast-path coordination state shared between `Vm` and `CommitVqWorker`.
#[cfg(target_os = "linux")]
pub(super) struct VqDiskFastPath<B = CellBlocks> {
    /// Shared generation-fenced revocation latch (`stage_gen` + terminal `revoked` bit) bumped on
    /// every disk state mutation, pause, resume, range protection update, or revoke (board 17172).
    pub(super) fence: RevocationFence,
    /// True while `Vm` is executing a whole-disk barrier op (resize, discard, vsock commit,
    /// persist).
    pub(super) paused: bool,
    /// Sorted, disjoint byte ranges currently frozen by an active background reclaim verification
    /// (or parked range-scoped window commits) on this disk (board 16673, review 864 #5069).
    /// Fast-path `F_COMMIT_VQ` commits whose dirty runs do not overlap `reclaim_protected` (and
    /// when `!barrier_parked`) continue immediately without waiting for verification.
    pub(super) reclaim_protected: Vec<Range<u64>>,
    /// True while a device-wide window barrier (`DetachDisk`, `Discard`, `ResizeDisk`, `Disk`,
    /// full snapshot `Commit`, or `sync: true` `Commit`) is parked in `Vm::deferred_reclaim_ops`
    /// for this region, forcing `CommitVqWorker` onto `Plan::Slow` so fast-path commits cannot
    /// overtake an already-admitted device barrier (review 864 #5069).
    pub(super) barrier_parked: bool,
    /// Monotonic `Disk::id` bound at attach or first commit; prevents a replacement disk from
    /// receiving work from a prior disk's queue.
    pub(super) bound_disk_id: Option<u64>,
    pub(super) active: Option<VqDiskState<B>>,
}

#[cfg(target_os = "linux")]
impl<B> VqDiskFastPath<B> {
    pub(super) fn revoke(&mut self) {
        self.active = None;
        self.fence.revoke();
    }

    pub(super) fn pause(&mut self) {
        self.paused = true;
        self.fence.bump();
    }

    pub(super) fn update_active(&mut self, state: Option<VqDiskState<B>>, unpause: bool) {
        self.fence.bump();
        if self.fence.is_revoked() {
            self.active = None;
            if unpause {
                self.paused = false;
            }
            return;
        }
        if let Some(ref s) = state
            && self.bound_disk_id.is_some_and(|bound| bound != s.disk_id)
        {
            self.active = None;
            if unpause {
                self.paused = false;
            }
            return;
        }
        self.active = state;
        if unpause {
            self.paused = false;
        }
    }

    pub(super) fn disable_fast(&mut self) {
        if let Some(s) = self.active.as_mut() {
            s.fast_allowed = false;
        }
        self.fence.bump();
    }

    pub(super) fn set_reclaim_protected(&mut self, protect_ranges: Vec<Range<u64>>) {
        self.reclaim_protected = protect_ranges;
        self.fence.bump();
    }

    pub(super) fn validate_fast_commit(&self, expected_gen: StageGen, disk_id: u64) -> bool {
        self.fence.matches_live(expected_gen)
            && !self.paused
            && !self.barrier_parked
            && self.active.as_ref().is_some_and(|s| s.disk_id == disk_id && s.fast_allowed)
    }
}

/// Slow-path commit forwarded from `CommitVqWorker` to `Vm` (when paused, queue full, pending
/// discards, large commit, budget 0, or epoch changed mid-copy).
#[cfg(target_os = "linux")]
pub(super) struct VqSlowCommit {
    pub(super) region_index: usize,
    pub(super) expected_disk_id: Option<u64>,
    pub(super) runs: Vec<Range<u64>>,
    pub(super) answer: mpsc::SyncSender<Result<(), Errno>>,
    /// Per-worker wakeup pipe rung after sending on `answer` so `CommitVqWorker` can await slow
    /// completions non-blockingly while continuing to service `VqWorkerCtrl::Barrier` (review 858
    /// #5012).
    pub(super) reply_bell: Arc<Bell>,
}

#[cfg(target_os = "linux")]
impl VqSlowCommit {
    pub(super) fn reply(self, outcome: Result<(), Errno>) {
        // A closed channel means the receiver has gone.
        let _ = self.answer.send(outcome);
        self.reply_bell.ring();
    }
}

/// Error returned by [`VqWorkerCtrl::Detach`], distinguishing a peer VMM that has already exited
/// from a genuine ring/protocol failure on a live VM (board 15816).
#[cfg(target_os = "linux")]
pub(super) enum VqDetachError {
    PeerExited,
    Broken(String),
}

#[cfg(target_os = "linux")]
impl From<VqDetachError> for Error {
    fn from(err: VqDetachError) -> Self {
        match err {
            VqDetachError::PeerExited => Error::peer_gone("peer process exited"),
            VqDetachError::Broken(msg) => Error::internal(msg),
        }
    }
}

/// Outcome of [`Vm::revoke_commit_queue`] (board 15816).
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RevokeOutcome {
    /// No queue was attached, or the queue detached cleanly and its indices were preserved.
    Clean,
    /// The VMM process has already exited; the worker was stopped cleanly without failing teardown.
    PeerExited,
    /// Revocation failed while the VMM was still alive; `vq_broken` is set.
    Failed,
}

/// Control messages sent from `Vm` to a per-queue `CommitVqWorker` thread.
#[cfg(target_os = "linux")]
pub(super) enum VqWorkerCtrl {
    /// Wait for any in-flight fast-path copy/enqueue to complete (does not drain new avail
    /// entries). When `wait_durable` is `true`, also waits for all pending Fast WAL durability
    /// completions; `false` is used by background reclaim so a slow Fast WAL flush on a disjoint
    /// range cannot stall or time out the VM backend (review 852 #4992).
    Barrier { wait_durable: bool, reply: mpsc::SyncSender<Result<(), Error>> },
    /// Drain any in-flight `pending_slow` request, the full available ring, and all pending Fast
    /// WAL durability completions without clearing `dirty_resp_pages`/`dirty_all` (used by
    /// `VerifyDiskDax` so live-migration dirty tracking stays intact).
    Drain { reply: mpsc::SyncSender<Result<(), Error>> },
    /// Drain all currently available ring entries and report
    /// `(next_avail, next_used, dirty_pages, dirty_all)` without exiting.
    Sync { reply: mpsc::SyncSender<Result<(u16, u16, Vec<u64>, bool), Error>> },
    /// Drain all currently available ring entries, report
    /// `(next_avail, next_used, dirty_pages, dirty_all)`, and exit the worker thread.
    Detach { reply: mpsc::SyncSender<Result<(u16, u16, Vec<u64>, bool), VqDetachError>> },
    /// Exit immediately without draining (used on `DetachDisk` revoke and `Vm::drop`).
    Stop,
}

/// Handle owned by `Vm` for an attached direct `F_DISK` commit virtqueue (`F_COMMIT_VQ`).
/// The queue runs on its own dedicated `CommitVqWorker` thread so `Vm` never performs remote
/// peer memory accesses on the UFFD fault-serving thread.
#[cfg(target_os = "linux")]
pub(super) struct CommitQueueHandle {
    pub(super) region_index: usize,
    pub(super) device: String,
    pub(super) ctrl_tx: mpsc::Sender<VqWorkerCtrl>,
    pub(super) ctrl_bell: Arc<Bell>,
    pub(super) reply_bell: Arc<Bell>,
    pub(super) fast_path: Arc<Mutex<VqDiskFastPath>>,
    pub(super) stop_flag: Arc<AtomicBool>,
    /// Held by `write_vq_completion` across guest memory writes; once locked and set to `true`
    /// during stop/revocation, no old worker can still be writing into or start writing into guest
    /// memory.
    pub(super) publish_gate: Arc<Mutex<bool>>,
    pub(super) stopped: bool,
    pub(super) thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl CommitQueueHandle {
    /// Signals the worker to exit without ever touching a peer-shared fd or blocking on its join
    /// (uses only our daemon-private `ctrl_bell`, immune to a peer clearing `O_NONBLOCK`).
    pub(super) fn signal_stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.stop_flag.store(true, Ordering::Release);
        if let Ok(mut gate) = self.publish_gate.try_lock() {
            *gate = true;
        }
        {
            let mut fp = self.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.revoke();
        }
        // The worker may already have stopped.
        let _ = self.ctrl_tx.send(VqWorkerCtrl::Stop);
        self.ctrl_bell.ring();
    }

    pub(super) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
    }
}

#[cfg(target_os = "linux")]
impl Drop for CommitQueueHandle {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(handle) = self.thread.take() {
            let deadline = Instant::now() + Duration::from_millis(200);
            while !handle.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            if handle.is_finished() {
                // Joining for teardown. A panicked worker has already stopped.
                let _ = handle.join();
            } else {
                log::error!(
                    "cladefsd: detaching unresponsive commit-vq worker for {:?} on drop",
                    self.device
                );
            }
        }
    }
}

impl Vm {
    /// Builds the validated, non-pmem guest RAM span table for lock-free GPA->HVA translation on
    /// `CommitVqWorker`.
    #[cfg(target_os = "linux")]
    pub(super) fn ram_spans(&self) -> Vec<RamSpan> {
        self.regions
            .iter()
            .filter(|r| r.described.pmem_id.is_none())
            .filter_map(|r| {
                Some(RamSpan {
                    gpa: r.described.guest_phys_addr?,
                    hva: r.described.base_host_virt_addr,
                    len: r.described.size as u64,
                })
            })
            .collect()
    }

    /// Publishes the current `Disk` fast-path snapshot for `region_index` into any attached
    /// non-revoked commit queue on that region, bumping `epoch` so any concurrent mid-copy worker
    /// revalidates before enqueueing. When `unpause` is true, clears `fp.paused = false`
    /// atomically under the same lock after updating `fp.active` so a worker can never observe
    /// `paused == false` with stale `fast_allowed` (e.g. after `discard_disk`).
    #[cfg(target_os = "linux")]
    pub(super) fn build_vq_disk_state(
        &mut self,
        region_index: usize,
    ) -> Result<Option<VqDiskState>, Error> {
        let flush = if self.regions[region_index].disk().is_some() {
            self.ensure_committer()?;
            self.committer.as_ref().map(CommitWorker::flush_shared)
        } else {
            None
        };
        Ok(self.regions[region_index].disk().and_then(|disk| {
            let flush = flush?;
            let fast_allowed = !disk.failed
                && !disk.read_only
                && disk.pending_discards.is_empty()
                && disk.dirty.is_empty()
                && disk.private_budget_pages > 0;
            Some(VqDiskState {
                disk_id: disk.id,
                blocks: disk.blocks.clone(),
                region_base: self.regions[region_index].described.base_host_virt_addr,
                disk_size: disk.size,
                lazy_ranges: disk.lazy_ranges.clone(),
                fast_allowed,
                vq_fast_commit_gen: disk.vq_fast_commit_gen.clone(),
                vq_fast_bytes_since_rss_scan: disk.vq_fast_bytes_since_rss_scan.clone(),
                flush,
            })
        }))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn update_vq_fast_path(
        &mut self,
        region_index: usize,
        unpause: bool,
    ) -> Result<(), Error> {
        let Some(q_idx) = self.commit_vq.queues.iter().position(|q| q.region_index == region_index)
        else {
            return Ok(());
        };
        let state = self.build_vq_disk_state(region_index)?;
        let mut fp =
            self.commit_vq.queues[q_idx].fast_path.lock().unwrap_or_else(PoisonError::into_inner);
        fp.update_active(state, unpause);
        Ok(())
    }

    /// Disables the VQ fast path for `region_index` BEFORE releasing a newly WP-dirtied page so
    /// subsequent guest flushes go through `Vm`'s slow path and drain `disk.dirty`.
    #[cfg(target_os = "linux")]
    pub(super) fn disable_vq_fast_path(&self, region_index: usize) {
        if let Some(q) = self.commit_vq.queues.iter().find(|q| q.region_index == region_index) {
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.disable_fast();
        }
    }

    /// Removes `range` from the VQ fast-path's cached `lazy_ranges` BEFORE installing pages into
    /// the guest address space so a concurrent flush can never skip a newly materialized page.
    #[cfg(target_os = "linux")]
    pub(super) fn clear_vq_lazy_range(&self, region_index: usize, range: Range<u64>) {
        if let Some(q) = self.commit_vq.queues.iter().find(|q| q.region_index == region_index) {
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(s) = fp.active.as_mut() {
                sub_range(&mut s.lazy_ranges, range);
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn refresh_vq_fast_path(&mut self, region_index: usize) -> Result<(), Error> {
        self.update_vq_fast_path(region_index, false).map_err(|err| {
            err.with_context(format!("refreshing VQ fast path for region {region_index}"))
        })
    }

    /// Pauses the fast path on `region_index`'s commit queue (if attached) and waits for any
    /// in-flight fast-path copy and pending Fast WAL durability completions to finish so `Vm` can
    /// safely execute a full barrier operation (`ResizeDisk`, `Discard`, `vsock commit_disk`, or
    /// `Persist`).
    #[cfg(target_os = "linux")]
    pub(super) fn pause_commit_queue(&mut self, region_index: usize) -> Result<(), Error> {
        let Some(q_idx) = self.commit_vq.queues.iter().position(|q| q.region_index == region_index)
        else {
            return Ok(());
        };
        {
            let mut fp = self.commit_vq.queues[q_idx]
                .fast_path
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            fp.pause();
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_vq.queues[q_idx].reply_bell.clone();
        if self.commit_vq.queues[q_idx]
            .ctrl_tx
            .send(VqWorkerCtrl::Barrier { wait_durable: true, reply: reply_tx })
            .is_err()
        {
            return Ok(());
        }
        self.commit_vq.queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        // `CommitVqWorker` answers `Barrier` without waiting on any `pending_slow` request, so
        // `wait_for_vq_reply` does not drain `vq_slow_rx` here (avoiding re-entrancy or parking a
        // conflicting slow request from the worker being fenced; review 858 #5012).
        match self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, false) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) | Err(err) => {
                self.commit_vq.broken.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    /// Installs `protect_ranges` into `region_index`'s commit-queue fast path WITHOUT setting
    /// `fp.paused = true` (so disjoint fast-path `fsync()`s on the same disk continue immediately),
    /// then runs a non-durability `VqWorkerCtrl::Barrier` to fence any already-mid-copy fast-path
    /// request (review 852 #4992, board 16673).
    #[cfg(target_os = "linux")]
    pub(super) fn fence_commit_queue_reclaim_ranges(
        &mut self,
        region_index: usize,
        protect_ranges: Vec<Range<u64>>,
    ) -> Result<(), Error> {
        let Some(q_idx) = self.commit_vq.queues.iter().position(|q| q.region_index == region_index)
        else {
            return Ok(());
        };
        {
            let mut fp = self.commit_vq.queues[q_idx]
                .fast_path
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            fp.set_reclaim_protected(protect_ranges);
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_vq.queues[q_idx].reply_bell.clone();
        if self.commit_vq.queues[q_idx]
            .ctrl_tx
            .send(VqWorkerCtrl::Barrier { wait_durable: false, reply: reply_tx })
            .is_err()
        {
            return Ok(());
        }
        self.commit_vq.queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        match self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, false) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) | Err(err) => {
                self.commit_vq.broken.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    /// Updates `fp.reclaim_protected` in place (used to shrink the protected range set after the
    /// initial fence filtered out candidates touched by a racing fast-path commit).
    #[cfg(target_os = "linux")]
    pub(super) fn set_vq_reclaim_protected(
        &self,
        region_index: usize,
        protect_ranges: Vec<Range<u64>>,
    ) {
        if let Some(q) = self.commit_vq.queues.iter().find(|q| q.region_index == region_index) {
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.set_reclaim_protected(protect_ranges);
        }
    }

    /// Atomically adds any newly reclaimed `lazy_ranges` into `region_index`'s fast-path cache and
    /// clears `fp.reclaim_protected` under one lock after `send_map(Entry::Lazy)` completes
    /// (board 16673).
    #[cfg(target_os = "linux")]
    pub(super) fn clear_vq_reclaim_protected_and_add_lazy(
        &self,
        region_index: usize,
        added_lazy: &[Range<u64>],
    ) {
        if let Some(q) = self.commit_vq.queues.iter().find(|q| q.region_index == region_index) {
            // Preserve protection over any range-scoped window commits still queued in
            // `deferred_reclaim_ops` for this region (leaving `fp.barrier_parked` intact until
            // those parked barriers actually execute; review 864 #5069).
            let mut remaining_parked_ranges: Vec<Range<u64>> = Vec::new();
            for op in &self.reclaim.deferred_ops {
                if let DeferredReclaimOp::Window(req) = op
                    && self.window_of(&req.device) == Some(region_index)
                    && let window::Change::Commit { runs: Some(runs), sync: false } = &req.change
                {
                    union_ranges_bulk(&mut remaining_parked_ranges, runs);
                }
            }
            let mut fp = q.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            if !added_lazy.is_empty()
                && let Some(s) = fp.active.as_mut()
            {
                for r in added_lazy {
                    add_range(&mut s.lazy_ranges, r.clone());
                }
            }
            fp.set_reclaim_protected(remaining_parked_ranges);
        }
    }

    /// Atomically refreshes the fast-path snapshot and resumes `region_index`'s commit queue after
    /// a barrier operation.
    #[cfg(target_os = "linux")]
    pub(super) fn resume_commit_queue(&mut self, region_index: usize) -> Result<(), Error> {
        self.update_vq_fast_path(region_index, true).map_err(|err| {
            err.with_context(format!("resuming VQ fast path for region {region_index}"))
        })
    }

    /// Stops and joins a `CommitQueueHandle` for an already-exited peer while draining any
    /// in-flight `vq_slow_rx` requests so a worker blocked on `ans_rx.recv()` unblocks and exits
    /// cleanly before `CommitQueueHandle::drop` runs (review 461 #2939).
    #[cfg(target_os = "linux")]
    pub(super) fn join_stopped_commit_queue(
        &mut self,
        mut handle: CommitQueueHandle,
        region_index: usize,
    ) {
        self.reject_deferred_vq_slow_for_region(region_index, Errno::EINVAL);
        handle.signal_stop();
        let deadline = Instant::now() + ANSWER;
        while !handle.is_finished() && Instant::now() < deadline {
            while let Ok(slow) = self.commit_vq.slow_rx.try_recv() {
                let err =
                    if slow.region_index == region_index { Errno::EINVAL } else { Errno::EIO };
                slow.reply(Err(err));
            }
            if let Err(err) = handle.reply_bell.wait(2) {
                log::error!("joining stopped commit queue region={region_index} error={err}");
                break;
            }
        }
        while let Ok(slow) = self.commit_vq.slow_rx.try_recv() {
            let err = if slow.region_index == region_index { Errno::EINVAL } else { Errno::EIO };
            slow.reply(Err(err));
        }
        drop(handle);
    }

    /// Permanently revokes and stops any commit queue attached to `region_index` (called on
    /// `DetachDisk` or queue replacement), preserving its final ring indices and dirty response
    /// pages in `revoked_commit_queues` so a later VMM `SyncCommitQueue`/`DetachCommitQueue`
    /// never sees fabricated zero indices. Drains both `pending_faults`/`uffd` and `vq_slow_rx`
    /// while waiting so revocation can never deadlock.
    #[cfg(target_os = "linux")]
    pub(super) fn revoke_commit_queue(&mut self, region_index: usize) -> RevokeOutcome {
        let Some(q_idx) = self.commit_vq.queues.iter().position(|q| q.region_index == region_index)
        else {
            return RevokeOutcome::Clean;
        };
        let handle = self.commit_vq.queues.remove(q_idx);
        {
            let mut fp = handle.fast_path.lock().unwrap_or_else(PoisonError::into_inner);
            fp.revoke();
        }
        // Fail any slow-path commit for `region_index` that was parked in `deferred_reclaim_ops`
        // (e.g. behind a parked `DetachDisk`) before waiting on `VqWorkerCtrl::Detach` so the
        // target worker unblocks and drains cleanly (review 858 #5012).
        self.reject_deferred_vq_slow_for_region(region_index, Errno::EINVAL);
        if self.peer.has_exited() {
            self.join_stopped_commit_queue(handle, region_index);
            return RevokeOutcome::PeerExited;
        }
        let mut handle = handle;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let sent = handle.ctrl_tx.send(VqWorkerCtrl::Detach { reply: reply_tx }).is_ok();
        handle.ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        let mut reply: Option<Result<(u16, u16, Vec<u64>, bool), VqDetachError>> = None;
        if sent {
            loop {
                match reply_rx.try_recv() {
                    Ok(res) => {
                        reply = Some(res);
                        break;
                    }
                    Err(mpsc::TryRecvError::Disconnected) => break,
                    Err(mpsc::TryRecvError::Empty) => {}
                }
                while let Ok(slow) = self.commit_vq.slow_rx.try_recv() {
                    if slow.region_index == region_index {
                        slow.reply(Err(Errno::EINVAL));
                    } else if self.vq_slow_conflicts_with_active_reclaim(&slow) {
                        self.park_deferred_reclaim_op(DeferredReclaimOp::VqSlow(slow));
                    } else if let Err(err) = self.serve_vq_slow_commit(slow) {
                        log::error!(
                            "cladefsd: slow commit failed during queue revocation on region \
                             {region_index}: {err}"
                        );
                        self.commit_vq.broken.store(true, Ordering::Release);
                    }
                }
                if let Err(err) = self.drain_ready_cold_faults() {
                    log::error!(
                        "cladefsd: cold fault failed during queue revocation on region \
                         {region_index}: {err}"
                    );
                    self.commit_vq.broken.store(true, Ordering::Release);
                }
                while let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
                    if let Err(err) = self.fault_sync(fault) {
                        log::error!(
                            "cladefsd: fault failed during queue revocation on region \
                             {region_index}: {err}"
                        );
                        self.commit_vq.broken.store(true, Ordering::Release);
                    }
                }
                if Instant::now() >= deadline {
                    break;
                }
                let served = match &self.filling {
                    Filling::Faults(uffd) => match uffd.next(5, Some(handle.reply_bell.fd())) {
                        Ok(Next::Fault(fault)) => self.fault_sync(fault),
                        Ok(Next::Also) => {
                            handle.reply_bell.answer();
                            Ok(())
                        }
                        Ok(Next::Event | Next::Nothing) => Ok(()),
                        Err(err) => Err(Error::io("polling faults", err)),
                    },
                    Filling::Closed | Filling::Eager => handle
                        .reply_bell
                        .wait(5)
                        .map_err(|err| Error::io("commit queue reply bell", err)),
                };
                if let Err(err) = served {
                    reply = Some(Err(VqDetachError::Broken(err.to_string())));
                    break;
                }
            }
        }
        match reply {
            Some(Ok((next_avail, next_used, dirty_pages, dirty_all))) => {
                handle.stopped = true;
                let entry = self
                    .commit_vq
                    .revoked
                    .entry(handle.device.clone())
                    .or_insert_with(|| (next_avail, next_used, BTreeSet::new(), false));
                entry.0 = next_avail;
                entry.1 = next_used;
                if dirty_all {
                    entry.2.clear();
                    entry.3 = true;
                } else if !entry.3 {
                    entry.2.extend(dirty_pages);
                }
                drop(handle);
                RevokeOutcome::Clean
            }
            Some(Err(VqDetachError::PeerExited)) => {
                self.join_stopped_commit_queue(handle, region_index);
                RevokeOutcome::PeerExited
            }
            other if self.peer.has_exited() => {
                let _ = other;
                self.join_stopped_commit_queue(handle, region_index);
                RevokeOutcome::PeerExited
            }
            other => {
                let reason = match other {
                    Some(Err(VqDetachError::Broken(err))) => err,
                    None => "worker exited or timed out without replying".to_owned(),
                    Some(Ok(_)) | Some(Err(VqDetachError::PeerExited)) => unreachable!(),
                };
                log::error!(
                    "cladefsd: revoked commit queue on region {region_index} ({:?}) did not \
                     detach cleanly: {reason}",
                    handle.device
                );
                self.commit_vq.failed.insert(handle.device.clone());
                self.commit_vq.revoked.remove(&handle.device);
                handle.signal_stop();
                self.quiesce_commit_queue_publish(&handle);
                // Remove the entry. Its old value is no longer needed.
                let _ = handle.thread.take();
                self.commit_vq.broken.store(true, Ordering::Release);
                RevokeOutcome::Failed
            }
        }
    }

    /// Acquires `handle.publish_gate` and marks it stopped while continuing to serve UFFD faults
    /// (including ready/deferred cold faults and buffered `pending_faults`) if an in-progress
    /// `write_vq_completion` faulted on a lazy guest page, guaranteeing that no old worker can
    /// write response/used bytes into guest memory after queue retirement (board 15725).
    #[cfg(target_os = "linux")]
    pub(super) fn quiesce_commit_queue_publish(&mut self, handle: &CommitQueueHandle) {
        bucket_cell::buggify::maybe_yield_sync("mem::quiesce_commit_queue_publish");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match handle.publish_gate.try_lock() {
                Ok(mut stopped) => {
                    *stopped = true;
                    return;
                }
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    *poisoned.into_inner() = true;
                    return;
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        log::warn!(
                            "cladefsd: timed out quiescing in-progress commit queue completion \
                             write for {:?}",
                            handle.device
                        );
                        return;
                    }
                    // Pump already-completed cold faults, deferred cold faults, and buffered
                    // `pending_faults` before polling `uffd` so a `write_mem` parked on a fault
                    // already drained from `uffd` wakes immediately instead of stalling until the
                    // deadline (board 15725).
                    let mut made_progress = false;
                    match self.drain_ready_cold_faults() {
                        Ok(drained) => made_progress |= drained,
                        Err(err) => {
                            log::error!(
                                "cladefsd: cold fault failed while quiescing commit queue for \
                                 {:?}: {err}",
                                handle.device
                            );
                        }
                    }
                    if let Some(deferred) = self.cold.deferred.pop_front() {
                        made_progress = true;
                        if let Err(err) = self.resolve_deferred_cold_fault_sync(deferred) {
                            log::error!(
                                "cladefsd: deferred cold fault failed while quiescing commit \
                                 queue for {:?}: {err}",
                                handle.device
                            );
                        }
                    }
                    if let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
                        made_progress = true;
                        if let Err(err) = self.fault_sync(fault) {
                            log::error!(
                                "cladefsd: fault failed while quiescing commit queue for {:?}: \
                                 {err}",
                                handle.device
                            );
                        }
                    }
                    if made_progress {
                        continue;
                    }
                    // Serve any newly arriving UFFD fault in case `write_mem` faulted on a lazy
                    // RAM page, and wake immediately on `self.bell` when an in-flight cold fault
                    // finishes.
                    match &self.filling {
                        Filling::Faults(uffd) => {
                            match uffd.next(1, Some(self.window_dispatch.bell.fd())) {
                                Ok(Next::Fault(fault)) => {
                                    if let Err(err) = self.fault_sync(fault) {
                                        log::error!(
                                            "cladefsd: fault failed while quiescing commit queue for \
                                         {:?}: {err}",
                                            handle.device
                                        );
                                    }
                                }
                                Ok(Next::Also) => self.window_dispatch.bell.answer(),
                                Ok(Next::Event | Next::Nothing) => {}
                                Err(err) => {
                                    log::error!(
                                        "cladefsd: polling faults while quiescing commit queue for \
                                     {:?}: {err}",
                                        handle.device
                                    );
                                    std::thread::sleep(Duration::from_millis(1));
                                }
                            }
                        }
                        Filling::Closed | Filling::Eager => {
                            std::thread::sleep(Duration::from_millis(1))
                        }
                    }
                }
            }
        }
    }

    /// Waits for a reply from a `CommitVqWorker` control message while continuing to serve
    /// `userfaultfd` faults, `pending_faults`, and optionally `vq_slow_rx` requests so no cycle
    /// can ever deadlock.
    #[cfg(target_os = "linux")]
    pub(super) fn wait_for_vq_reply<T>(
        &mut self,
        reply_rx: &Receiver<T>,
        reply_bell: &Arc<Bell>,
        deadline: Instant,
        serve_slow: bool,
    ) -> Result<T, Error> {
        loop {
            self.drain_ready_cold_faults()?;
            while let Some(fault) = self.window_dispatch.pending_faults.pop_front() {
                self.fault_sync(fault)?;
            }
            if serve_slow {
                while let Ok(slow) = self.commit_vq.slow_rx.try_recv() {
                    if self.vq_slow_conflicts_with_active_reclaim(&slow) {
                        self.park_deferred_reclaim_op(DeferredReclaimOp::VqSlow(slow));
                    } else {
                        self.serve_vq_slow_commit(slow)?;
                    }
                }
            }
            match reply_rx.try_recv() {
                Ok(val) => return Ok(val),
                Err(TryRecvError::Disconnected) => {
                    return Err(Error::internal("commit virtqueue worker exited unexpectedly"));
                }
                Err(TryRecvError::Empty) => {}
            }
            if crate::drain::draining(self.tenant.daemon()) {
                return Err(Error::cancelled("the daemon drains"));
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Err(Error::timeout("commit virtqueue control operation timed out"));
            };
            let wait_ms = (left.as_millis().min(50) as i32).max(1);
            match &self.filling {
                Filling::Faults(uffd) => {
                    match uffd
                        .next(wait_ms, Some(reply_bell.fd()))
                        .map_err(|e| Error::io("its faults while waiting on commit queue", e))?
                    {
                        Next::Fault(fault) => self.fault_sync(fault)?,
                        Next::Also => reply_bell.answer(),
                        Next::Event | Next::Nothing => {}
                    }
                }
                Filling::Closed | Filling::Eager => {
                    reply_bell
                        .wait(wait_ms)
                        .map_err(|err| Error::io("commit queue reply bell", err))?;
                }
            }
        }
    }

    /// Serves one slow-path `F_COMMIT_VQ` commit forwarded from a `CommitVqWorker` on `Vm`.
    #[cfg(target_os = "linux")]
    pub(super) fn serve_vq_slow_commit(&mut self, req: VqSlowCommit) -> Result<(), Error> {
        let VqSlowCommit { region_index, expected_disk_id, runs, answer, reply_bell } = req;
        let result = match self.regions.get_mut(region_index).and_then(|r| r.disk_mut()) {
            None => Ok(Err(Errno::EINVAL)),
            Some(disk) => {
                if expected_disk_id.is_some_and(|id| id != disk.id) {
                    Ok(Err(Errno::EINVAL))
                } else if let Some(errno) = disk.blocks.cell().halted() {
                    Ok(Err(errno))
                } else {
                    let ps = page_size();
                    let disk_size = disk.size;
                    let valid = runs.iter().all(|r| {
                        r.start < r.end
                            && r.start.is_multiple_of(ps)
                            && r.end.is_multiple_of(ps)
                            && r.end <= disk_size
                    });
                    if !valid {
                        Ok(Err(Errno::EINVAL))
                    } else {
                        let res = self.commit_disk_at(region_index, Some(runs), false);
                        let refreshed = self.refresh_vq_fast_path(region_index);
                        res.and_then(|reply| refreshed.map(|()| reply))
                    }
                }
            }
        };
        let (reply, ended) = match result {
            Ok(inner) => (inner, Ok(())),
            Err(err) => (Err(Errno::EIO), Err(err)),
        };
        // A closed channel means the receiver has gone.
        let _ = answer.send(reply);
        reply_bell.ring();
        ended
    }

    /// Sends a commit-queue control reply with a bounded `ANSWER` write deadline.
    pub(super) fn send_commit_queue_reply(&self, reply: &ToVmm) -> Result<(), Error> {
        let deadline = Instant::now() + ANSWER;
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        send_within(&writer, reply, &[], deadline, ANSWER, self.tenant.daemon())
            .map_err(|err| err.with_context("sending commit queue reply"))
    }

    /// Handles a VMM control message for a direct `F_DISK` commit virtqueue (`F_COMMIT_VQ`).
    pub(super) fn handle_commit_queue_control(
        &mut self,
        ctrl: CommitQueueControl,
    ) -> Result<(), Error> {
        #[cfg(not(target_os = "linux"))]
        {
            let reply = match ctrl {
                CommitQueueControl::Attach { id, .. } => ToVmm::CommitQueueRefused {
                    id,
                    error: "direct commit virtqueues require Linux".into(),
                },
                CommitQueueControl::Sync { id, .. } | CommitQueueControl::Detach { id, .. } => {
                    ToVmm::CommitQueueState {
                        id,
                        next_avail: 0,
                        next_used: 0,
                        dirty_pages: Vec::new(),
                        dirty_all: false,
                    }
                }
            };
            return self.send_commit_queue_reply(&reply);
        }
        #[cfg(target_os = "linux")]
        {
            self.settle_active_reclaim()?;
            let reply = match ctrl {
                CommitQueueControl::Attach {
                    id,
                    device,
                    size,
                    desc_table,
                    avail_ring,
                    used_ring,
                    next_avail,
                    next_used,
                    kick_fd,
                    call_fd,
                } => match self.attach_commit_queue_inner(AttachCommitQueueParams {
                    device,
                    size,
                    desc_table,
                    avail_ring,
                    used_ring,
                    next_avail,
                    next_used,
                    kick_fd,
                    call_fd,
                }) {
                    Ok(()) => ToVmm::CommitQueueAttached { id },
                    Err(error) => ToVmm::CommitQueueRefused { id, error: error.to_string() },
                },
                CommitQueueControl::Sync { id, device } => {
                    match self.sync_commit_queue_inner(&device)? {
                        Ok((next_avail, next_used, dirty_pages, dirty_all)) => {
                            ToVmm::CommitQueueState {
                                id,
                                next_avail,
                                next_used,
                                dirty_pages,
                                dirty_all,
                            }
                        }
                        Err(error) => ToVmm::CommitQueueRefused { id, error: error.to_string() },
                    }
                }
                CommitQueueControl::Detach { id, device } => {
                    match self.detach_commit_queue_inner(&device)? {
                        Ok((next_avail, next_used, dirty_pages, dirty_all)) => {
                            ToVmm::CommitQueueState {
                                id,
                                next_avail,
                                next_used,
                                dirty_pages,
                                dirty_all,
                            }
                        }
                        Err(error) => ToVmm::CommitQueueRefused { id, error: error.to_string() },
                    }
                }
            };
            self.send_commit_queue_reply(&reply)
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn sync_commit_queue_inner(
        &mut self,
        device: &str,
    ) -> Result<Result<(u16, u16, Vec<u64>, bool), Error>, Error> {
        if self.commit_vq.failed.contains(device) {
            return Ok(Err(Error::internal(format!(
                "commit queue for {device:?} previously failed"
            ))));
        }
        let Some(q_idx) = self.commit_vq.queues.iter().position(|q| q.device == device) else {
            if let Some((na, nu, dirty, all)) = self.commit_vq.revoked.get_mut(device) {
                let pages: Vec<u64> = std::mem::take(dirty).into_iter().collect();
                let was_all = std::mem::take(all);
                return Ok(Ok((*na, *nu, pages, was_all)));
            }
            return Ok(Err(Error::protocol(format!("no commit queue attached for {device:?}"))));
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_vq.queues[q_idx].reply_bell.clone();
        if self.commit_vq.queues[q_idx]
            .ctrl_tx
            .send(VqWorkerCtrl::Sync { reply: reply_tx })
            .is_err()
        {
            self.commit_vq.failed.insert(device.to_owned());
            return Ok(Err(Error::internal(format!(
                "commit queue for {device:?} is no longer running"
            ))));
        }
        self.commit_vq.queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        let res = self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, true)?;
        if res.is_err() {
            self.commit_vq.failed.insert(device.to_owned());
        }
        Ok(res)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn detach_commit_queue_inner(
        &mut self,
        device: &str,
    ) -> Result<Result<(u16, u16, Vec<u64>, bool), Error>, Error> {
        if self.commit_vq.failed.contains(device) {
            return Ok(Err(Error::internal(format!(
                "commit queue for {device:?} previously failed"
            ))));
        }
        let Some(q_idx) = self.commit_vq.queues.iter().position(|q| q.device == device) else {
            if let Some((na, nu, dirty, all)) = self.commit_vq.revoked.remove(device) {
                return Ok(Ok((na, nu, dirty.into_iter().collect(), all)));
            }
            return Ok(Err(Error::protocol(format!("no commit queue attached for {device:?}"))));
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let reply_bell = self.commit_vq.queues[q_idx].reply_bell.clone();
        if self.commit_vq.queues[q_idx]
            .ctrl_tx
            .send(VqWorkerCtrl::Detach { reply: reply_tx })
            .is_err()
        {
            self.commit_vq.failed.insert(device.to_owned());
            // Remove the entry. Its old value is no longer needed.
            let _ = self.commit_vq.queues.remove(q_idx);
            return Ok(Err(Error::internal(format!(
                "commit queue for {device:?} exited before detach"
            ))));
        }
        self.commit_vq.queues[q_idx].ctrl_bell.ring();
        let deadline = Instant::now() + ANSWER;
        let res = self.wait_for_vq_reply(&reply_rx, &reply_bell, deadline, true);
        let mut handle = self.commit_vq.queues.remove(q_idx);
        match res {
            Ok(Ok(state)) => {
                handle.stopped = true;
                drop(handle);
                Ok(Ok(state))
            }
            Ok(Err(err)) => {
                self.commit_vq.failed.insert(device.to_owned());
                handle.stopped = true;
                drop(handle);
                Ok(Err(Error::from(err)))
            }
            Err(err) => {
                self.commit_vq.failed.insert(device.to_owned());
                handle.signal_stop();
                self.quiesce_commit_queue_publish(&handle);
                // Remove the entry. Its old value is no longer needed.
                let _ = handle.thread.take();
                self.commit_vq.broken.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn attach_commit_queue_inner(
        &mut self,
        params: AttachCommitQueueParams,
    ) -> Result<(), Error> {
        let AttachCommitQueueParams {
            device,
            size,
            desc_table,
            avail_ring,
            used_ring,
            next_avail,
            next_used,
            kick_fd,
            call_fd,
        } = params;
        const MAX_VQ_SIZE: u16 = 1024;
        if self.commit_vq.broken.load(Ordering::Acquire) {
            return Err(Error::internal("memory backend commit virtqueue is broken"));
        }
        if !self.guest.writable() {
            return Err(Error::internal(
                "peer /proc/<pid>/mem unavailable for direct commit virtqueue",
            ));
        }
        if size == 0 || !size.is_power_of_two() || size > MAX_VQ_SIZE {
            return Err(Error::protocol(format!("invalid commit queue size {size}")));
        }
        if !desc_table.is_multiple_of(16)
            || !avail_ring.is_multiple_of(2)
            || !used_ring.is_multiple_of(4)
        {
            return Err(Error::protocol(format!(
                "unaligned commit queue rings (desc={desc_table:#x}, avail={avail_ring:#x}, \
                 used={used_ring:#x})"
            )));
        }
        let desc_bytes = u64::from(size) * 16;
        let avail_bytes = 4 + u64::from(size) * 2;
        let used_bytes = 4 + u64::from(size) * 8;
        let ram_spans = self.ram_spans();
        let desc_hva = translate_ram_gpa(&ram_spans, desc_table, desc_bytes).ok_or_else(|| {
            Error::protocol(format!(
                "commit queue desc_table {desc_table:#x}+{desc_bytes:#x} outside guest RAM"
            ))
        })?;
        let avail_hva =
            translate_ram_gpa(&ram_spans, avail_ring, avail_bytes).ok_or_else(|| {
                Error::protocol(format!(
                    "commit queue avail_ring {avail_ring:#x}+{avail_bytes:#x} outside guest RAM"
                ))
            })?;
        let used_hva = translate_ram_gpa(&ram_spans, used_ring, used_bytes).ok_or_else(|| {
            Error::protocol(format!(
                "commit queue used_ring {used_ring:#x}+{used_bytes:#x} outside guest RAM"
            ))
        })?;
        // Reject overlapping desc/avail/used ring structures.
        let mut ring_ranges = [
            (desc_table, desc_table + desc_bytes),
            (avail_ring, avail_ring + avail_bytes),
            (used_ring, used_ring + used_bytes),
        ];
        ring_ranges.sort_unstable();
        if ring_ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err(Error::protocol("commit queue desc/avail/used rings overlap"));
        }
        let Some(region_index) = self.window_of(&device) else {
            return Err(Error::protocol(format!(
                "commit queue device {device:?} has no pmem region"
            )));
        };
        validate_and_prepare_eventfd(&kick_fd, "kick_fd")?;
        validate_and_prepare_eventfd(&call_fd, "call_fd")?;

        // Replace any prior queue on this region cleanly.
        match self.revoke_commit_queue(region_index) {
            RevokeOutcome::Clean => {
                if self.commit_vq.broken.load(Ordering::Acquire) {
                    return Err(Error::internal(format!(
                        "replacing prior commit queue for {device:?} failed"
                    )));
                }
            }
            RevokeOutcome::PeerExited => {
                self.gone.store(true, Ordering::Release);
                return Ok(());
            }
            RevokeOutcome::Failed => {
                return Err(Error::internal(format!(
                    "replacing prior commit queue for {device:?} failed"
                )));
            }
        }

        // Ensure the persistent `CommitWorker` is spawned and build the initial disk fast-path
        // snapshot BEFORE spawning `CommitVqWorker` so a pending kick on `kick_fd` immediately
        // sees the live disk state instead of `active == None`.
        self.ensure_committer()?;
        let initial_state = self.build_vq_disk_state(region_index)?;

        let (peer, guest) = (self.peer.clone(), self.guest.clone());
        let ctrl_bell = Arc::new(Bell::new().map_err(|err| Error::io("VQ ctrl bell", err))?);
        let reply_bell = Arc::new(Bell::new().map_err(|err| Error::io("VQ reply bell", err))?);
        let slow_reply_bell =
            Arc::new(Bell::new().map_err(|err| Error::io("VQ slow reply bell", err))?);
        let lag_bell = Arc::new(Bell::new().map_err(|err| Error::io("VQ lag bell", err))?);
        let (ctrl_tx, ctrl_rx) = mpsc::channel();
        let bound_disk_id = initial_state.as_ref().map(|s| s.disk_id);
        let mut initial_reclaim_protected = self
            .reclaim
            .wp
            .as_ref()
            .filter(|_| self.reclaim.active.as_ref().is_some_and(|a| a.index == region_index))
            .map(|wp| wp.protect_ranges.clone())
            .unwrap_or_default();
        let mut initial_barrier_parked = false;
        for op in &self.reclaim.deferred_ops {
            if let DeferredReclaimOp::Window(req) = op
                && self.window_of(&req.device) == Some(region_index)
            {
                if Self::window_is_device_barrier(&req.change) {
                    initial_barrier_parked = true;
                } else if let window::Change::Commit { runs: Some(runs), sync: false } = &req.change
                {
                    union_ranges_bulk(&mut initial_reclaim_protected, runs);
                }
            }
        }
        let fast_path = Arc::new(Mutex::new(VqDiskFastPath {
            fence: RevocationFence::new(),
            paused: false,
            reclaim_protected: initial_reclaim_protected,
            barrier_parked: initial_barrier_parked,
            bound_disk_id,
            active: initial_state,
        }));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let publish_gate = Arc::new(Mutex::new(false));
        let worker_cfg = CommitVqWorkerConfig {
            region_index,
            peer,
            guest,
            ram_spans,
            kick_fd,
            call_fd,
            size,
            desc_hva,
            avail_hva,
            used_hva,
            next_avail,
            next_used,
            ctrl_rx,
            ctrl_bell: ctrl_bell.clone(),
            reply_bell: reply_bell.clone(),
            slow_reply_bell,
            lag_bell,
            vm_bell: self.window_dispatch.bell.clone(),
            vq_slow_tx: self.commit_vq.slow_tx.clone(),
            fast_path: fast_path.clone(),
            vq_broken: self.commit_vq.broken.clone(),
            stop_flag: stop_flag.clone(),
            publish_gate: publish_gate.clone(),
        };
        // cladefs: outside the simulation: a VM's commit queue, served on a thread of its own.
        let thread = std::thread::Builder::new()
            .name(format!("cladefsd commit-vq {device}"))
            .spawn(move || run_commit_vq_worker(worker_cfg))
            .map_err(|err| Error::io("spawning commit-vq worker", err))?;
        self.commit_vq.failed.remove(&device);
        self.commit_vq.revoked.remove(&device);
        self.commit_vq.queues.push(CommitQueueHandle {
            region_index,
            device,
            ctrl_tx,
            ctrl_bell,
            reply_bell,
            fast_path,
            stop_flag,
            publish_gate,
            stopped: false,
            thread: Some(thread),
        });
        Ok(())
    }
}
