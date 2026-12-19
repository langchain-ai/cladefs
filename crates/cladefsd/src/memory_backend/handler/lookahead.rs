// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Sequential lookahead over an attached `F_DISK`'s image: warming the nodes a guest reads in order
//! ahead of its faults (board 15559).

use super::*;

/// Maximum concurrent background sequential lookahead tasks per attached `F_DISK` (board 15559).
#[cfg(target_os = "linux")]
pub(super) const MAX_LOOKAHEAD_INFLIGHT: usize = 2;

/// Hard byte cap warmed by one sequential `BlockDevice` node lookahead trigger (board 15559).
#[cfg(target_os = "linux")]
pub(super) const MAX_LOOKAHEAD_BYTES: u64 = 8 << 20;

/// Hard distinct physical part cap warmed by one sequential `BlockDevice` node lookahead trigger
/// (applies to both metadata and data reads so fragmented disks cannot burst hundreds of small
/// storage reads inside 8 MiB; review 389 finding 2359).
#[cfg(target_os = "linux")]
pub(super) const MAX_LOOKAHEAD_PARTS: usize = 8;

/// Shared progress tracker between [`DiskLookahead`] and its active background workers so
/// overlapping workers reserve disjoint windows, record only their actually completed node ranges,
/// and never skip an unfinished hole left by an earlier worker that hit budget or was suppressed
/// (review 387 #2337, review 389 #2360).
#[derive(Default)]
pub(super) struct LookaheadProgress {
    pub(super) generation: u64,
    pub(super) next_worker: u64,
    /// Active in-flight worker reservations `(worker_id, range)` (at most `MAX_LOOKAHEAD_INFLIGHT`).
    pub(super) active: Vec<(u64, Range<u64>)>,
    /// Sorted, non-overlapping coalesced node ranges already completed in this sequential run.
    pub(super) completed: Vec<Range<u64>>,
}

impl LookaheadProgress {
    /// Returns the first maximal contiguous uncovered sub-range inside `want` not already
    /// covered by `completed` or any `active` worker.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn first_uncovered(&mut self, want: Range<u64>) -> Range<u64> {
        // Prune completed ranges strictly behind the current sequential horizon.
        self.completed.retain(|r| r.end > want.start);
        if want.is_empty() {
            return 0..0;
        }
        let mut covered: Vec<Range<u64>> = self
            .completed
            .iter()
            .chain(self.active.iter().map(|(_, r)| r))
            .filter(|r| r.end > want.start && r.start < want.end)
            .map(|r| r.start.max(want.start)..r.end.min(want.end))
            .collect();
        covered.sort_by_key(|r| r.start);
        let mut cursor = want.start;
        for r in covered {
            if r.start > cursor {
                return cursor..r.start;
            }
            cursor = cursor.max(r.end);
            if cursor >= want.end {
                return 0..0;
            }
        }
        cursor..want.end
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn insert_completed(&mut self, mut range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let mut out = Vec::with_capacity(self.completed.len() + 1);
        let mut inserted = false;
        for existing in self.completed.drain(..) {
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
        self.completed = out;
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn finish_worker(&mut self, generation: u64, worker_id: u64, completed: Range<u64>) {
        if self.generation != generation {
            return;
        }
        self.active.retain(|(id, _)| *id != worker_id);
        self.insert_completed(completed);
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn reset(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.active.clear();
        self.completed.clear();
    }
}

/// Sequential logical-node lookahead tracker for `RegionKind::Disk` (board 15559).
/// Doubles the lookahead window (`1 -> 2 -> 4 -> 8` nodes) on consecutive sequential node faults
/// (`node == prev + 1`) and resets on non-sequential jumps.
#[derive(Default)]
pub(super) struct DiskLookahead {
    pub(super) last_node: Option<u64>,
    pub(super) window: u64,
    pub(super) hot_window: u64,
    pub(super) progress: Arc<Mutex<LookaheadProgress>>,
}

impl DiskLookahead {
    pub(super) const MAX_WINDOW: u64 = 8;
    /// Maximum contiguous sequential hot disk nodes batched into a single `ToVmm::Map` +
    /// `UFFDIO_CONTINUE` pass (8 × 680 KiB ≈ 5.3 MiB, matched to `MAX_WINDOW` so sequential hot
    /// batches never outrun background lookahead on cold WAN scans; board 15654).
    #[cfg(target_os = "linux")]
    pub(super) const MAX_HOT_MAP_NODES: u64 = 8;

    /// Returns the maximum number of contiguous hot nodes to batch when a fault lands on `node`,
    /// without mutating sequential state: `1` on first touch or scattered seeks, ramping
    /// `2 -> 4 -> 8 -> 16` along sequential continuation (board 15654).
    #[cfg(target_os = "linux")]
    pub(super) fn peek_hot_batch_limit(&self, node: u64) -> usize {
        if self.last_node.is_some_and(|prev| node == prev.saturating_add(1)) {
            (self.hot_window.saturating_mul(2)).clamp(2, Self::MAX_HOT_MAP_NODES) as usize
        } else {
            1
        }
    }

    /// Advances sequential observation for a demand fault mapping logical nodes
    /// `first_node..=last_node` (within `0..max_nodes`) and returns the candidate range of
    /// subsequent logical nodes to warm into `ExtentCache` without reserving it until admission
    /// succeeds ([`Self::admit_window`]; review 380 #2303, board 15654).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn plan_fault_range(
        &mut self,
        first_node: u64,
        last_node: u64,
        max_nodes: u64,
    ) -> Range<u64> {
        let sequential = self.last_node.is_some_and(|prev| first_node == prev.saturating_add(1));
        self.last_node = Some(last_node);
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if !sequential {
            self.window = 0;
            self.hot_window = 1;
            progress.reset();
            return 0..0;
        }
        self.window =
            if self.window == 0 { 1 } else { self.window.saturating_mul(2).min(Self::MAX_WINDOW) };
        #[cfg(target_os = "linux")]
        {
            self.hot_window = (self.hot_window.saturating_mul(2)).clamp(2, Self::MAX_HOT_MAP_NODES);
        }
        let want_start = last_node.saturating_add(1);
        let want_end = want_start.saturating_add(self.window).min(max_nodes);
        if want_start >= want_end {
            return 0..0;
        }
        progress.first_uncovered(want_start..want_end)
    }

    /// Reserves `range` as actively in flight after governor and concurrency checks pass,
    /// returning `(generation, worker_id)` so the worker removes its reservation and records only
    /// its completed sub-range on exit (review 387 #2337, review 389 #2360).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn admit_window(&mut self, range: Range<u64>) -> (u64, u64) {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        let worker_id = progress.next_worker;
        progress.next_worker = progress.next_worker.wrapping_add(1);
        progress.active.push((worker_id, range));
        (progress.generation, worker_id)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn reset(&mut self) {
        self.last_node = None;
        self.window = 0;
        self.hot_window = 0;
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        progress.reset();
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct LookaheadTracker {
    pub(super) state: Mutex<LookaheadTrackerState>,
    pub(super) idle: Condvar,
    /// Detach-only cancellation token for off-path deferred dying-extent reclamation (set ONLY in
    /// `abort_and_wait`, NEVER in `cancel_and_reset_lookahead`/`abort_all`, so `discard_disk` /
    /// `resize_disk` canceling lookahead cannot cancel or strand reclamation; review 396 #2414).
    pub(super) reclaim_cancel: Arc<AtomicBool>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct LookaheadTrackerState {
    /// Active lookahead async tasks that may hold upgraded `Arc<BlockDevice>` / `Arc<OpenCell>`:
    /// `abort_and_wait` fences until `tasks == 0 && !reclaim_active` before `detach_disk` replies
    /// (review 380 #2299, review 395 #2403/#2405).
    pub(super) tasks: usize,
    /// Single-flight reservation for off-path deferred dying-extent reclamation on this disk so
    /// concurrent demand faults / lookahead exits coalesce onto at most one blocking reclaimer
    /// without consuming lookahead `tasks` or `credits` (review 395 findings 2403, 2404, 2405).
    pub(super) reclaim_active: bool,
    /// Set when another caller notices deferred dying work while a reclaim worker is already
    /// active, so the exiting worker runs one bounded follow-up pass without losing a wakeup.
    pub(super) reclaim_pending: bool,
    /// Set during `abort_and_wait` so exiting workers never spawn new reclaimers while
    /// `detach_disk` is draining.
    pub(super) draining: bool,
    /// Active concurrency credits spanning both the lookahead task AND every dispatched pager
    /// `read_part` fill (which holds no `BlockDevice` / `OpenCell`), so aborting/resetting cannot
    /// release the concurrency slot until in-flight pager fills actually complete (review 387
    /// finding 2336).
    pub(super) credits: usize,
    pub(super) handles: Vec<tokio::task::JoinHandle<()>>,
    /// Handle of the single-flight reclaim worker, kept separate from lookahead `handles` so
    /// `abort_all()` (`discard_disk` / `resize_disk`) only aborts lookahead tasks (review 396
    /// finding 2414).
    pub(super) reclaim_handle: Option<tokio::task::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl LookaheadTracker {
    pub(super) fn try_enter(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.handles.retain(|h| !h.is_finished());
        if state.draining
            || state.tasks >= MAX_LOOKAHEAD_INFLIGHT
            || state.credits >= MAX_LOOKAHEAD_INFLIGHT
        {
            return false;
        }
        state.tasks += 1;
        state.credits += 1;
        true
    }

    /// Registers a non-blocking auxiliary disk task (e.g. `attach_disk` resident radix-tree
    /// metadata pre-warming, board 15654) that must be aborted and joined before `detach_disk`
    /// returns without consuming a `MAX_LOOKAHEAD_INFLIGHT` pager credit.
    pub(super) fn enter_aux_task(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.handles.retain(|h| !h.is_finished());
        if state.draining {
            return false;
        }
        state.tasks += 1;
        true
    }

    pub(super) fn register_handle(&self, handle: tokio::task::JoinHandle<()>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.handles.retain(|h| !h.is_finished());
        state.handles.push(handle);
    }

    pub(super) fn leave_task(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.tasks = state.tasks.saturating_sub(1);
        if state.tasks == 0 && !state.reclaim_active {
            self.idle.notify_all();
        }
    }

    pub(super) fn leave_credit(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.credits = state.credits.saturating_sub(1);
    }

    /// Schedules at most one background blocking worker per disk to reclaim deferred dying extents
    /// off the demand-fault critical path (`reclaim_active` single-flight + `reclaim_pending`
    /// coalescing; review 393 #2377, review 395 #2403/#2404/#2405, review 396 #2413/#2414/#2415).
    /// The spawned worker owns its `Arc<BlockDevice>` inside `ReclaimTaskGuard` and explicitly
    /// drops it BEFORE clearing `reclaim_active` and notifying `idle`.
    pub(super) fn schedule_reclaim_if_needed(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        blocks: &Arc<BlockDevice>,
    ) {
        if self.reclaim_cancel.load(Ordering::Acquire) || !blocks.has_deferred_dying() {
            return;
        }
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.draining {
                return;
            }
            if state.reclaim_active {
                state.reclaim_pending = true;
                return;
            }
            state.reclaim_active = true;
            state.reclaim_pending = false;
        }
        self.spawn_reclaim_worker(runtime, Arc::clone(blocks));
    }

    pub(super) fn spawn_reclaim_worker(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        blocks: Arc<BlockDevice>,
    ) {
        struct ReclaimTaskGuard {
            tracker: Arc<LookaheadTracker>,
            runtime: tokio::runtime::Handle,
            blocks: Option<Arc<BlockDevice>>,
            weak_blocks: std::sync::Weak<BlockDevice>,
        }
        impl Drop for ReclaimTaskGuard {
            fn drop(&mut self) {
                // Drop `Arc<BlockDevice>` (and its `OpenCell` ref) FIRST before ever clearing
                // `reclaim_active` and notifying `idle` (review 395 finding 2405).
                drop(self.blocks.take());
                loop {
                    let should_retry = {
                        let mut state =
                            self.tracker.state.lock().unwrap_or_else(PoisonError::into_inner);
                        if state.reclaim_pending
                            && !state.draining
                            && !self.tracker.reclaim_cancel.load(Ordering::Acquire)
                        {
                            // Keep `reclaim_active = true` across the handoff so `abort_and_wait`
                            // never observes idle while the follow-up worker is being spawned.
                            state.reclaim_pending = false;
                            true
                        } else {
                            state.reclaim_active = false;
                            state.reclaim_pending = false;
                            if state.tasks == 0 {
                                self.tracker.idle.notify_all();
                            }
                            false
                        }
                    };
                    if !should_retry {
                        return;
                    }
                    let next = self.weak_blocks.upgrade().filter(|b| {
                        !self.tracker.reclaim_cancel.load(Ordering::Acquire)
                            && b.has_deferred_dying()
                    });
                    if let Some(next_blocks) = next {
                        self.tracker.spawn_reclaim_worker(&self.runtime, next_blocks);
                        return;
                    }
                    // Loop back under the tracker mutex instead of clearing `reclaim_pending`
                    // unconditionally, so any last-snapshot notification arriving during
                    // `has_deferred_dying()` is observed rather than erased (review 396 #2415).
                }
            }
        }
        let weak_blocks = Arc::downgrade(&blocks);
        let guard = ReclaimTaskGuard {
            tracker: Arc::clone(self),
            runtime: runtime.clone(),
            blocks: Some(blocks),
            weak_blocks,
        };
        // cladefs: outside the simulation: memory_backend is not built under madsim (doc-24).
        let handle = runtime.spawn_blocking(move || {
            // Closure captures ONLY `guard` (no separate `Arc<BlockDevice>`), guaranteeing
            // `ReclaimTaskGuard::drop` always drops `blocks` before signalling idle.
            let guard = guard;
            loop {
                {
                    let mut state =
                        guard.tracker.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.reclaim_pending = false;
                }
                let Some(blocks) = guard.blocks.as_ref() else {
                    break;
                };
                blocks.reclaim_deferred_dying(&guard.tracker.reclaim_cancel);
                if guard.tracker.reclaim_cancel.load(Ordering::Acquire) {
                    break;
                }
                // Re-run ONLY when a caller explicitly signalled `reclaim_pending` (never on
                // `blocks.has_deferred_dying()`, so a persistently failing `free()` batch exits
                // cleanly instead of spinning; review 396 finding 2413).
                let more = {
                    let state = guard.tracker.state.lock().unwrap_or_else(PoisonError::into_inner);
                    !state.draining && state.reclaim_pending
                };
                if !more {
                    break;
                }
            }
            drop(guard);
        });
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.reclaim_handle = Some(handle);
    }

    pub(super) fn abort_all(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for handle in state.handles.drain(..) {
            handle.abort();
        }
    }

    pub(super) fn abort_and_wait(&self) -> bool {
        self.reclaim_cancel.store(true, Ordering::Release);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.draining = true;
        for handle in state.handles.drain(..) {
            handle.abort();
        }
        if let Some(handle) = state.reclaim_handle.take() {
            handle.abort();
        }
        while state.tasks > 0 || state.reclaim_active {
            state = self.idle.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        // Sample task/reclaim activity under the EXACT same `MutexGuard` before unlocking so a
        // test removing only the `while` loop above is guaranteed to observe `true` regardless of
        // worker scheduling (review 398 finding 2432).
        let active_after_wait = state.tasks > 0 || state.reclaim_active;
        state.draining = false;
        active_after_wait
    }
}

impl Vm {
    /// Board 15654: non-blocking radix-tree metadata pre-warmer launched on `attach_disk`.
    /// Walks committed non-hole tree nodes (up to 2,048 leaves) reading ONLY blocks already
    /// resident in `ExtentCache` RAM (`try_extent_for_list_hot` + `try_read_present`), issuing
    /// zero WAN GETs / zero `PartCache` I/O / zero `ExtentCache` allocations, and fenced by
    /// `disk.lookahead_tracker` so `detach_disk` aborts and joins it before returning.
    #[cfg(target_os = "linux")]
    pub(super) fn spawn_disk_tree_warm(&mut self, index: usize) {
        const MAX_WARM_LEAVES: usize = 2048;
        let daemon = Arc::clone(self.tenant.daemon());
        if !crate::governor::lookahead_allowed_on(&daemon) {
            return;
        }
        let Some(disk) = self.regions[index].disk() else {
            return;
        };
        let Some(live) = disk.blocks.cell().live_cell() else {
            return;
        };
        if !disk.lookahead_tracker.enter_aux_task() {
            return;
        }
        let read = LookaheadRead::new(disk, 0..disk.size);
        let blocks = Arc::downgrade(disk.blocks.blocks());
        let cell = Arc::downgrade(live);
        let tracker = Arc::clone(&disk.lookahead_tracker);
        let cancel = Arc::clone(&disk.lookahead_cancel);
        let runtime = self.runtime.clone();

        struct TreeWarmGuard {
            tracker: Arc<LookaheadTracker>,
            runtime: tokio::runtime::Handle,
            blocks: std::sync::Weak<BlockDevice>,
        }
        impl Drop for TreeWarmGuard {
            fn drop(&mut self) {
                if !self.tracker.reclaim_cancel.load(Ordering::Acquire)
                    && let Some(blocks) = self.blocks.upgrade()
                {
                    self.tracker.schedule_reclaim_if_needed(&self.runtime, &blocks);
                    drop(blocks);
                }
                self.tracker.leave_task();
            }
        }
        let guard = TreeWarmGuard {
            tracker: Arc::clone(&tracker),
            runtime: runtime.clone(),
            blocks: blocks.clone(),
        };
        let handle = self.runtime.spawn(async move {
            let _guard = guard;
            if cancel.load(Ordering::Acquire) || !crate::governor::lookahead_allowed_on(&daemon) {
                return;
            }
            let Some(blocks) = blocks.upgrade() else {
                return;
            };
            let cancel_ref = &cancel;
            let daemon_ref = &daemon;
            let cell_ref = &cell;
            let read_ref = &read;
            if let Err(err) = blocks
                .warm_tree_async_with(
                    MAX_WARM_LEAVES,
                    || {
                        !cancel_ref.load(Ordering::Acquire)
                            && crate::governor::lookahead_allowed_on(daemon_ref)
                    },
                    move |extent, offset, block_len| {
                        let cell_c = cell_ref.clone();
                        async move {
                            let Some(cell) = cell_c.upgrade() else {
                                return Ok(None);
                            };
                            if cell.halted().is_some() {
                                return Ok(None);
                            }
                            let eid = ExtentId { cell: extent.cell, sequence: extent.sequence };
                            let Some(Some((cached, within))) = read_ref.probe(
                                cell.try_extent_for_list_hot(eid, offset, block_len as u64),
                                eid,
                                offset,
                                block_len as u64,
                            ) else {
                                return Ok(None);
                            };
                            if within < block_len as u64 {
                                return Ok(None);
                            }
                            let mut buf = vec![0u8; block_len].into_boxed_slice();
                            if read_ref.probe(
                                cached.try_read_present(offset, &mut buf),
                                eid,
                                offset,
                                block_len as u64,
                            ) != Some(true)
                            {
                                return Ok(None);
                            }
                            if cell.halted().is_some() {
                                return Ok(None);
                            }
                            Ok(Some(buf))
                        }
                    },
                )
                .await
            {
                read.error(&err);
            }
        });
        tracker.register_handle(handle);
    }

    /// Board 15559 + board 15654: on sequential `RegionKind::Disk` node faults
    /// (`first_node == prev + 1`), spawns a non-blocking bounded background task on `self.runtime`
    /// to warm the next `1 -> 2 -> 4 -> 8` logical `BlockDevice` nodes past `last_node` into
    /// `ExtentCache` across 2 MiB extent boundaries. Suppressed immediately under memory governor
    /// pressure, thrashing, or full conditions; uses unlocked [`BlockDevice::runs_async_with`] so
    /// cold tree metadata reads share the exact same 8 MiB / 8-part budget, credit guards, halt
    /// checks, and no-promotion policy as data reads; overlays `pending_discards`; tracks
    /// per-worker reservations and exact completed node boundaries; and joins task refs before
    /// `detach_disk` replies (review 380 #2299–2305, review 387 #2334–2337 & #2342, review 389
    /// #2357–2362 & #2365).
    #[cfg(target_os = "linux")]
    pub(super) fn maybe_spawn_disk_lookahead_range(
        &mut self,
        index: usize,
        first_node: u64,
        last_node: u64,
        node_bytes: u64,
    ) {
        let daemon = Arc::clone(self.tenant.daemon());
        let Some(disk) = self.regions[index].disk_mut() else {
            return;
        };
        let Some(live) = disk.blocks.cell().live_cell() else {
            return;
        };
        let max_nodes = disk.size.div_ceil(node_bytes);
        let nodes = disk.lookahead.plan_fault_range(first_node, last_node, max_nodes);
        if nodes.is_empty() {
            return;
        }
        if !crate::governor::lookahead_allowed_on(&daemon) {
            crate::metrics::record_disk_lookahead_suppressed();
            return;
        }
        let start = nodes.start.saturating_mul(node_bytes);
        let raw_end = nodes.end.saturating_mul(node_bytes).min(disk.size);
        let len = raw_end.saturating_sub(start).min(MAX_LOOKAHEAD_BYTES);
        if len == 0 {
            return;
        }
        let window_end = start.saturating_add(len);
        // Clamp `planned_end` to the exact node range covered by `start..window_end` so a short
        // final disk node counts as completed when `run_end >= window_end` while any partial
        // truncation uses floor division (review 389 finding 2361).
        let planned_start = nodes.start;
        let planned_end = if window_end == raw_end {
            nodes.end
        } else {
            (window_end / node_bytes).min(nodes.end)
        };
        if planned_start >= planned_end {
            return;
        }
        // Bound concurrent lookahead tasks & active pager fills per disk
        // (`MAX_LOOKAHEAD_INFLIGHT = 2`); only reserve the window once admission succeeds.
        if !disk.lookahead_tracker.try_enter() {
            return;
        }
        let (generation, worker_id) = disk.lookahead.admit_window(planned_start..planned_end);
        let read = LookaheadRead::new(disk, start..window_end);
        let progress = Arc::clone(&disk.lookahead.progress);
        let pending_discards: Vec<Range<u64>> =
            match self.committer.as_ref().and_then(|w| w.pending_discards(disk.id)) {
                None => disk
                    .pending_discards
                    .iter()
                    .filter(|r| r.end > start && r.start < window_end)
                    .cloned()
                    .collect(),
                Some(queued) => {
                    let mut all_discards: Vec<Range<u64>> = queued
                        .iter()
                        .filter(|r| r.end > start && r.start < window_end)
                        .cloned()
                        .collect();
                    if !disk.pending_discards.is_empty() {
                        let extra: Vec<Range<u64>> = disk
                            .pending_discards
                            .iter()
                            .filter(|r| r.end > start && r.start < window_end)
                            .cloned()
                            .collect();
                        union_ranges_bulk(&mut all_discards, &extra);
                    }
                    all_discards
                }
            };
        let blocks = Arc::downgrade(disk.blocks.blocks());
        let cell = Arc::downgrade(live);
        let tracker = Arc::clone(&disk.lookahead_tracker);
        let cancel = Arc::clone(&disk.lookahead_cancel);
        let runtime = self.runtime.clone();

        // `LookaheadTaskGuard` is constructed OUTSIDE `async move` so even a pre-poll abort drops
        // `tasks`, removes its active reservation, and records only its actually completed nodes,
        // while binding `_task_guard` first inside the async block guarantees every upgraded
        // `Arc<BlockDevice>` / `Arc<OpenCell>` drops BEFORE `leave_task()` wakes `detach_disk`.
        // When exiting releases the last `active_runs` snapshot while deferred dying extents wait,
        // `Drop` schedules bounded single-flight reclamation BEFORE `leave_task()` (review 395
        // finding 2404).
        struct LookaheadTaskGuard {
            tracker: Arc<LookaheadTracker>,
            progress: Arc<Mutex<LookaheadProgress>>,
            runtime: tokio::runtime::Handle,
            blocks: std::sync::Weak<BlockDevice>,
            generation: u64,
            worker_id: u64,
            planned_start: u64,
            reached_node: Arc<AtomicU64>,
        }
        impl Drop for LookaheadTaskGuard {
            fn drop(&mut self) {
                let reached = self.reached_node.load(Ordering::Acquire);
                {
                    let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
                    progress.finish_worker(
                        self.generation,
                        self.worker_id,
                        self.planned_start..reached,
                    );
                }
                // Check the detach-only `reclaim_cancel` token (NOT the lookahead cancel token
                // replaced on `discard_disk`/`resize_disk`) so canceling lookahead while it holds
                // the last `active_runs` snapshot still schedules reclamation (review 396 #2414).
                if !self.tracker.reclaim_cancel.load(Ordering::Acquire)
                    && let Some(blocks) = self.blocks.upgrade()
                {
                    self.tracker.schedule_reclaim_if_needed(&self.runtime, &blocks);
                    drop(blocks);
                }
                self.tracker.leave_task();
            }
        }
        // `LookaheadCreditGuard` holds NO `BlockDevice` or `OpenCell` — only `Arc<LookaheadTracker>`
        // — and is shared with every pager `read_part` spawned by `read_ahead_budgeted` (both
        // metadata and data), so cancelling/aborting lookahead cannot release the concurrency
        // credit until all spawned pager fills actually finish (review 387 #2336, review 389 #2357).
        struct LookaheadCreditGuard(Arc<LookaheadTracker>);
        impl Drop for LookaheadCreditGuard {
            fn drop(&mut self) {
                self.0.leave_credit();
            }
        }
        let reached_node = Arc::new(AtomicU64::new(planned_start));
        let task_guard = LookaheadTaskGuard {
            tracker: Arc::clone(&tracker),
            progress,
            runtime: runtime.clone(),
            blocks: blocks.clone(),
            generation,
            worker_id,
            planned_start,
            reached_node: Arc::clone(&reached_node),
        };
        let credit: Arc<dyn std::any::Any + Send + Sync> =
            Arc::new(LookaheadCreditGuard(Arc::clone(&tracker)));
        let tracker_for_task = Arc::clone(&tracker);
        let handle = self.runtime.spawn(async move {
            let _task_guard = task_guard;
            let _credit = Arc::clone(&credit);
            if cancel.load(Ordering::Acquire) {
                return;
            }
            if !crate::governor::lookahead_allowed_on(&daemon) {
                crate::metrics::record_disk_lookahead_suppressed();
                return;
            }
            // Shared (remaining_bytes, remaining_parts) budget enforced atomically at admission
            // for BOTH cold radix-tree metadata blocks and data runs (review 389 #2357 & #2359).
            let budget = Arc::new(Mutex::new((MAX_LOOKAHEAD_BYTES, MAX_LOOKAHEAD_PARTS)));
            let runs = {
                let Some(blocks) = blocks.upgrade() else { return };
                let cancel_ref = &cancel;
                let daemon_ref = &daemon;
                let cell_ref = &cell;
                let credit_ref = &credit;
                let budget_ref = &budget;
                let read_ref = &read;
                let res = blocks
                    .runs_async_with(start, len, move |extent, offset, block_len| {
                        let cancel_c = Arc::clone(cancel_ref);
                        let daemon_c = Arc::clone(daemon_ref);
                        let cell_c = cell_ref.clone();
                        let credit_c = Arc::clone(credit_ref);
                        let budget_c = Arc::clone(budget_ref);
                        async move {
                            if cancel_c.load(Ordering::Acquire) {
                                return Ok(None);
                            }
                            if !crate::governor::lookahead_allowed_on(&daemon_c) {
                                crate::metrics::record_disk_lookahead_suppressed();
                                return Ok(None);
                            }
                            let eid = ExtentId { cell: extent.cell, sequence: extent.sequence };
                            let cached = {
                                let Some(cell) = cell_c.upgrade() else { return Ok(None) };
                                read_ref
                                    .probe(
                                        cell.extent_for_lookahead(eid, offset, block_len as u64),
                                        eid,
                                        offset,
                                        block_len as u64,
                                    )
                                    .flatten()
                                    .filter(|(_, within)| *within > 0)
                            };
                            let Some((cached, within)) = cached else { return Ok(None) };
                            let (mut rem_bytes, mut rem_parts) =
                                *budget_c.lock().unwrap_or_else(PoisonError::into_inner);
                            let (_, fully_warmed) = cached
                                .read_ahead_budgeted(
                                    offset,
                                    within,
                                    &mut rem_bytes,
                                    &mut rem_parts,
                                    Some(credit_c),
                                )
                                .await;
                            *budget_c.lock().unwrap_or_else(PoisonError::into_inner) =
                                (rem_bytes, rem_parts);
                            if !fully_warmed || cancel_c.load(Ordering::Acquire) {
                                return Ok(None);
                            }
                            let mut buf = vec![0u8; block_len].into_boxed_slice();
                            if read_ref.probe(
                                cached.try_read_present(offset, &mut buf),
                                eid,
                                offset,
                                block_len as u64,
                            ) != Some(true)
                            {
                                return Ok(None);
                            }
                            // Post-read halt check before parsing metadata from shared cache.
                            if cell_c.upgrade().is_none_or(|c| c.halted().is_some()) {
                                return Ok(None);
                            }
                            Ok(Some(buf))
                        }
                    })
                    .await;
                // Releasing `runs_async_with`'s `ActiveRunsGuard` may have dropped `active_runs`
                // to 0 while deferred dying extents are waiting; kick off bounded background
                // reclamation immediately without waiting for data prefetch to finish (review 395
                // finding 2404).
                tracker_for_task.schedule_reclaim_if_needed(&runtime, &blocks);
                match res {
                    Ok(Some(runs)) => runs,
                    Ok(None) => return,
                    Err(err) => {
                        read.error(&err);
                        return;
                    }
                }
            };
            let (mut remaining_bytes, mut remaining_parts) =
                *budget.lock().unwrap_or_else(PoisonError::into_inner);
            if cancel.load(Ordering::Acquire) {
                return;
            }
            if !crate::governor::lookahead_allowed_on(&daemon) {
                crate::metrics::record_disk_lookahead_suppressed();
                return;
            }
            // Overlay uncommitted `discard_disk` holes (finding 2304) and merge contiguous runs
            // per extent while tracking the exact logical `run_end` byte offset covered so far.
            let mut steps: Vec<(Option<(ExtentId, u64, u64)>, u64)> = Vec::new();
            for (raw_run, raw_contents) in runs {
                for (run, contents) in overlay_discards(raw_run, raw_contents, &pending_discards) {
                    let run_len = run.end.saturating_sub(run.start);
                    if run_len == 0 {
                        continue;
                    }
                    match contents {
                        Some(Contents::Extent { extent, offset: at }) => {
                            let eid = ExtentId { cell: extent.cell, sequence: extent.sequence };
                            if let Some((Some(last), last_end)) = steps.last_mut()
                                && last.0 == eid
                                && last.1.saturating_add(last.2) == at
                            {
                                last.2 = last.2.saturating_add(run_len);
                                *last_end = run.end;
                            } else {
                                steps.push((Some((eid, at, run_len)), run.end));
                            }
                        }
                        Some(Contents::Zeros) | None => {
                            steps.push((None, run.end));
                        }
                    }
                }
            }
            let completed_through = |run_end: u64| -> u64 {
                if run_end >= window_end {
                    planned_end
                } else {
                    (run_end / node_bytes).min(planned_end)
                }
            };
            for (entry, run_end) in steps {
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                let Some((eid, at, run_len)) = entry else {
                    reached_node.store(completed_through(run_end), Ordering::Release);
                    continue;
                };
                if !crate::governor::lookahead_allowed_on(&daemon) {
                    crate::metrics::record_disk_lookahead_suppressed();
                    break;
                }
                // `extent_for_lookahead` never triggers unbudgeted tenant->public promotion moves
                // and holds `cell` only synchronously (review 387 #2335, review 389 #2358).
                let cached = {
                    let Some(cell) = cell.upgrade() else { break };
                    read.probe(cell.extent_for_lookahead(eid, at, run_len), eid, at, run_len)
                        .flatten()
                        .filter(|(_, within)| *within > 0)
                };
                let Some((cached, within)) = cached else {
                    break;
                };
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                if !crate::governor::lookahead_allowed_on(&daemon) {
                    crate::metrics::record_disk_lookahead_suppressed();
                    break;
                }
                // Atomically reserve phase-aware physical slab bytes AND part slots under
                // `cached.parts` lock as slots transition to `Filling`, attaching `credit` to
                // every spawned pager fill (review 387 #2334/#2336, review 389 #2359/#2361).
                let (filled, fully_warmed) = cached
                    .read_ahead_budgeted(
                        at,
                        within,
                        &mut remaining_bytes,
                        &mut remaining_parts,
                        Some(Arc::clone(&credit)),
                    )
                    .await;
                if filled > 0 {
                    crate::metrics::record_disk_lookahead_extent();
                }
                if !fully_warmed {
                    break;
                }
                reached_node.store(completed_through(run_end), Ordering::Release);
            }
        });
        tracker.register_handle(handle);
    }
}
