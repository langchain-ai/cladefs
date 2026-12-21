// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The disk commit pipeline's workers: the copy and flush pools and the per-disk `CommitWorker`.

use super::*;

/// Number of shared worker threads in [`DiskCopyPool`] and [`DiskFlushPool`]: scales with host
/// CPUs (`2..=16`) instead of spawning two dedicated OS threads per VM.
#[cfg(target_os = "linux")]
pub(super) fn disk_pool_threads() -> usize {
    std::thread::available_parallelism().map(usize::from).unwrap_or(4).clamp(2, 16)
}

#[cfg(target_os = "linux")]
pub(super) type CopyWorkItem = Box<dyn FnOnce(&mut Vec<u8>) + Send>;

#[cfg(target_os = "linux")]
pub(super) struct CopyShard {
    pub(super) queue: Mutex<std::collections::VecDeque<CopyWorkItem>>,
    pub(super) cv: Condvar,
}

#[cfg(target_os = "linux")]
fn sync_pool_scratch(buf: &Vec<u8>, tracked: &mut usize, counter: &AtomicU64) {
    let now = buf.capacity();
    if now > *tracked {
        counter.fetch_add((now - *tracked) as u64, Ordering::Relaxed);
    } else if *tracked > now {
        counter.fetch_sub((*tracked - now) as u64, Ordering::Relaxed);
    }
    *tracked = now;
}

/// Process-wide sharded worker pool for `F_DISK` copy tasks (`process_vm_readv` and streaming
/// sync commits): each VM pins to one shard so its copy tasks execute in strict FIFO order and
/// reuse the shard's scratch buffer without spawning an OS thread per VM.
#[cfg(target_os = "linux")]
pub(super) struct DiskCopyPool {
    pub(super) shards: Vec<Arc<CopyShard>>,
    pub(super) next_shard: std::sync::atomic::AtomicUsize,
    scratch_bytes: Arc<AtomicU64>,
    shrink_gen: Arc<AtomicU64>,
}

#[cfg(target_os = "linux")]
impl DiskCopyPool {
    fn slot() -> &'static OnceLock<DiskCopyPool> {
        // The process shares worker threads across disks. Jobs carry their own disk state.
        static POOL: OnceLock<DiskCopyPool> = OnceLock::new();
        &POOL
    }

    pub(super) fn scratch_bytes() -> u64 {
        Self::slot().get().map_or(0, |p| p.scratch_bytes.load(Ordering::Relaxed))
    }

    pub(super) fn shrink_scratch() {
        let Some(pool) = Self::slot().get() else {
            return;
        };
        pool.shrink_gen.fetch_add(1, Ordering::AcqRel);
        for shard in &pool.shards {
            shard.cv.notify_all();
        }
    }

    pub(super) fn global() -> &'static Self {
        Self::slot().get_or_init(|| {
            let count = disk_pool_threads();
            let scratch_bytes = Arc::new(AtomicU64::new(0));
            let shrink_gen = Arc::new(AtomicU64::new(0));
            let mut shards = Vec::with_capacity(count);
            for i in 0..count {
                let shard = Arc::new(CopyShard {
                    queue: Mutex::new(std::collections::VecDeque::new()),
                    cv: Condvar::new(),
                });
                let worker = shard.clone();
                let scratch_counter = Arc::clone(&scratch_bytes);
                let shrink_counter = Arc::clone(&shrink_gen);
                // cladefs: outside the simulation: shared daemon pool for VM disk copies (doc-24).
                std::thread::Builder::new()
                    .name(format!("cladefsd disk copy {i}"))
                    .spawn(move || {
                        let mut scratch = Vec::new();
                        let mut tracked = 0usize;
                        let mut seen_shrink = shrink_counter.load(Ordering::Acquire);
                        loop {
                            let job = {
                                let mut q =
                                    worker.queue.lock().unwrap_or_else(PoisonError::into_inner);
                                while q.is_empty() {
                                    let cur_shrink = shrink_counter.load(Ordering::Acquire);
                                    if cur_shrink != seen_shrink {
                                        seen_shrink = cur_shrink;
                                        if scratch.capacity() > 0 {
                                            scratch = Vec::new();
                                            sync_pool_scratch(
                                                &scratch,
                                                &mut tracked,
                                                &scratch_counter,
                                            );
                                        }
                                    }
                                    if scratch.capacity() > 0 {
                                        let (guard, wait_res) = worker
                                            .cv
                                            .wait_timeout(q, COMMIT_IDLE_SHRINK_DELAY)
                                            .unwrap_or_else(PoisonError::into_inner);
                                        q = guard;
                                        let cur_shrink = shrink_counter.load(Ordering::Acquire);
                                        if (wait_res.timed_out() || cur_shrink != seen_shrink)
                                            && q.is_empty()
                                        {
                                            seen_shrink = cur_shrink;
                                            scratch = Vec::new();
                                            sync_pool_scratch(
                                                &scratch,
                                                &mut tracked,
                                                &scratch_counter,
                                            );
                                        }
                                    } else {
                                        q = worker
                                            .cv
                                            .wait(q)
                                            .unwrap_or_else(PoisonError::into_inner);
                                    }
                                }
                                q.pop_front().expect("checked non-empty")
                            };
                            job(&mut scratch);
                            let cur_shrink = shrink_counter.load(Ordering::Acquire);
                            if cur_shrink != seen_shrink {
                                seen_shrink = cur_shrink;
                                scratch = Vec::new();
                            }
                            sync_pool_scratch(&scratch, &mut tracked, &scratch_counter);
                        }
                    })
                    .expect("spawning shared disk copy pool worker");
                shards.push(shard);
            }
            Self {
                shards,
                next_shard: std::sync::atomic::AtomicUsize::new(0),
                scratch_bytes,
                shrink_gen,
            }
        })
    }

    pub(super) fn assign_shard(&self) -> Arc<CopyShard> {
        let idx = self.next_shard.fetch_add(1, Ordering::Relaxed) % self.shards.len();
        self.shards[idx].clone()
    }
}

#[cfg(target_os = "linux")]
impl CopyShard {
    pub(super) fn enqueue(&self, job: CopyWorkItem) {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        q.push_back(job);
        self.cv.notify_one();
    }
}

#[cfg(target_os = "linux")]
pub(super) trait FlushDriver: Send + Sync {
    fn drive(self: Arc<Self>, coalesce_buf: &mut Vec<u8>);
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct FlushPoolState {
    pub(super) ready: std::collections::VecDeque<std::sync::Weak<dyn FlushDriver>>,
    pub(super) delayed: BTreeMap<(Instant, u64), std::sync::Weak<dyn FlushDriver>>,
    pub(super) next_seq: u64,
}

/// Process-wide worker pool for asynchronous coalesced `F_DISK` flushes: preserves strict per-VM
/// batch serialization, 5 ms coalesce linger windows, urgent drain wakeups, and 2 s idle buffer
/// release without spawning an OS thread per VM.
#[cfg(target_os = "linux")]
pub(super) struct DiskFlushPool {
    pub(super) state: Arc<(Mutex<FlushPoolState>, Condvar)>,
    scratch_bytes: Arc<AtomicU64>,
    shrink_gen: Arc<AtomicU64>,
}

#[cfg(target_os = "linux")]
impl DiskFlushPool {
    fn slot() -> &'static OnceLock<DiskFlushPool> {
        // The process shares worker threads across disks. Jobs carry their own disk state.
        static POOL: OnceLock<DiskFlushPool> = OnceLock::new();
        &POOL
    }

    pub(super) fn scratch_bytes() -> u64 {
        Self::slot().get().map_or(0, |p| p.scratch_bytes.load(Ordering::Relaxed))
    }

    pub(super) fn shrink_scratch() {
        let Some(pool) = Self::slot().get() else {
            return;
        };
        pool.shrink_gen.fetch_add(1, Ordering::AcqRel);
        pool.state.1.notify_all();
    }

    pub(super) fn global() -> &'static Self {
        Self::slot().get_or_init(|| {
            let state = Arc::new((Mutex::new(FlushPoolState::default()), Condvar::new()));
            let scratch_bytes = Arc::new(AtomicU64::new(0));
            let shrink_gen = Arc::new(AtomicU64::new(0));
            let count = disk_pool_threads();
            for i in 0..count {
                let shared = state.clone();
                let scratch_counter = Arc::clone(&scratch_bytes);
                let shrink_counter = Arc::clone(&shrink_gen);
                // cladefs: outside the simulation: shared daemon pool for VM disk flushes (doc-24).
                std::thread::Builder::new()
                    .name(format!("cladefsd disk flush {i}"))
                    .spawn(move || {
                        let mut coalesce_buf = Vec::new();
                        let mut tracked = 0usize;
                        let mut seen_shrink = shrink_counter.load(Ordering::Acquire);
                        loop {
                            let driver = {
                                let (lock, cv) = &*shared;
                                let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
                                loop {
                                    let cur_shrink = shrink_counter.load(Ordering::Acquire);
                                    if cur_shrink != seen_shrink {
                                        seen_shrink = cur_shrink;
                                        if coalesce_buf.capacity() > 0 {
                                            coalesce_buf = Vec::new();
                                            sync_pool_scratch(
                                                &coalesce_buf,
                                                &mut tracked,
                                                &scratch_counter,
                                            );
                                        }
                                    }
                                    let now = Instant::now();
                                    while let Some((&(at, _), drv)) = s.delayed.first_key_value() {
                                        if drv.strong_count() == 0 {
                                            s.delayed.pop_first();
                                        } else if at <= now {
                                            let (_, drv) = s
                                                .delayed
                                                .pop_first()
                                                .expect("first_key_value existed");
                                            s.ready.push_back(drv);
                                        } else {
                                            break;
                                        }
                                    }
                                    let mut ready_driver = None;
                                    while let Some(weak) = s.ready.pop_front() {
                                        if let Some(drv) = weak.upgrade() {
                                            ready_driver = Some(drv);
                                            break;
                                        }
                                    }
                                    if let Some(drv) = ready_driver {
                                        break drv;
                                    }
                                    let next_delay = s
                                        .delayed
                                        .first_key_value()
                                        .map(|(&(at, _), _)| at.saturating_duration_since(now));
                                    let wait_for = match (next_delay, coalesce_buf.capacity() > 0) {
                                        (Some(d), true) => Some(d.min(COMMIT_IDLE_SHRINK_DELAY)),
                                        (Some(d), false) => Some(d),
                                        (None, true) => Some(COMMIT_IDLE_SHRINK_DELAY),
                                        (None, false) => None,
                                    };
                                    match wait_for {
                                        Some(dur) => {
                                            let (guard, wait_res) = cv
                                                .wait_timeout(s, dur)
                                                .unwrap_or_else(PoisonError::into_inner);
                                            s = guard;
                                            let cur_shrink = shrink_counter.load(Ordering::Acquire);
                                            if (cur_shrink != seen_shrink
                                                || (wait_res.timed_out()
                                                    && s.ready.is_empty()
                                                    && next_delay.is_none()))
                                                && coalesce_buf.capacity() > 0
                                            {
                                                seen_shrink = cur_shrink;
                                                coalesce_buf = Vec::new();
                                                sync_pool_scratch(
                                                    &coalesce_buf,
                                                    &mut tracked,
                                                    &scratch_counter,
                                                );
                                            }
                                        }
                                        None => {
                                            s = cv.wait(s).unwrap_or_else(PoisonError::into_inner);
                                        }
                                    }
                                }
                            };
                            driver.drive(&mut coalesce_buf);
                            let cur_shrink = shrink_counter.load(Ordering::Acquire);
                            if cur_shrink != seen_shrink {
                                seen_shrink = cur_shrink;
                                coalesce_buf = Vec::new();
                            }
                            sync_pool_scratch(&coalesce_buf, &mut tracked, &scratch_counter);
                        }
                    })
                    .expect("spawning shared disk flush pool worker");
            }
            Self { state, scratch_bytes, shrink_gen }
        })
    }

    pub(super) fn schedule_ready(&self, driver: Arc<dyn FlushDriver>) {
        let (lock, cv) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        s.ready.push_back(Arc::downgrade(&driver));
        cv.notify_one();
    }

    pub(super) fn schedule_delayed(&self, at: Instant, driver: Arc<dyn FlushDriver>) {
        let (lock, cv) = &*self.state;
        let mut s = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = s.next_seq;
        s.next_seq = s.next_seq.wrapping_add(1);
        s.delayed.insert((at, seq), Arc::downgrade(&driver));
        cv.notify_one();
    }
}

#[cfg(target_os = "linux")]
pub(super) struct FlushDriverImpl<B, FF> {
    pub(super) shared: Arc<FlushShared<B>>,
    pub(super) run_flush: Mutex<FF>,
    pub(super) coalesce_window: Duration,
    pub(super) idle_shrink_delay: Duration,
}

#[cfg(target_os = "linux")]
impl<B, FF> FlushDriverImpl<B, FF>
where
    B: FlushTarget,
    FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> anyhow::Result<DiskStats> + Send + 'static,
{
    pub(super) fn schedule(self: &Arc<Self>) {
        let action = {
            let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            if s.panicked || s.worker_active {
                return;
            }
            let now = Instant::now();
            let has_closed_staged = s.closed && !s.unflushed_group.is_empty();
            if !s.queue.is_empty() || has_closed_staged {
                let linger = if has_closed_staged {
                    None
                } else {
                    s.linger_remaining(now, self.coalesce_window, self.shared.memory.is_pressured())
                };
                match linger {
                    None => {
                        if s.scheduled_ready {
                            return;
                        }
                        s.scheduled_ready = true;
                        Some(None)
                    }
                    Some(rem) => {
                        let at = now + rem;
                        if s.scheduled_ready || s.delayed_deadline.is_some_and(|d| d <= at) {
                            return;
                        }
                        s.delayed_deadline = Some(at);
                        Some(Some(at))
                    }
                }
            } else if !s.closed
                && s.buf_pool_cap > 0
                && let Some(at) = s.idle_shrink_at
            {
                if at <= now {
                    if s.scheduled_ready {
                        return;
                    }
                    s.scheduled_ready = true;
                    Some(None)
                } else {
                    if s.scheduled_ready || s.delayed_deadline.is_some_and(|d| d <= at) {
                        return;
                    }
                    s.delayed_deadline = Some(at);
                    Some(Some(at))
                }
            } else {
                None
            }
        };
        match action {
            Some(None) => DiskFlushPool::global().schedule_ready(self.clone()),
            Some(Some(at)) => DiskFlushPool::global().schedule_delayed(at, self.clone()),
            None => {}
        }
    }
}

#[cfg(target_os = "linux")]
impl<B, FF> FlushDriver for FlushDriverImpl<B, FF>
where
    B: FlushTarget,
    FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> anyhow::Result<DiskStats> + Send + 'static,
{
    fn drive(self: Arc<Self>, coalesce_buf: &mut Vec<u8>) {
        {
            let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.scheduled_ready = false;
            if s.delayed_deadline.is_some_and(|d| d <= Instant::now()) {
                s.delayed_deadline = None;
            }
            if s.worker_active || s.panicked {
                return;
            }
            s.worker_active = true;
        }
        let mut batch: Vec<QueuedCommit<B>> = Vec::new();
        let mut batch_meta: Vec<(Instant, u64, bool)> = Vec::new();
        let mut next_delay: Option<Instant> = None;
        loop {
            let (disk_id, max_seq, had_urgent, batch_flushes, batch_aborts) = {
                let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                if s.queue.is_empty() {
                    if s.closed
                        && let Some(&target) = s.unflushed_group.keys().next()
                    {
                        // Producer exited after earlier `flush: false` chunks already staged into
                        // `BlockDevice` with nothing left in `queue`: synthesize an `abort_staged`
                        // rollback using the saved `blocks` handle (review 858 #5014).
                        let group = s.unflushed_group.remove(&target).expect("key existed");
                        batch.clear();
                        batch_meta.clear();
                        batch.push(QueuedCommit {
                            disk_id: target,
                            blocks: group.blocks,
                            discards: Vec::new(),
                            slices: Vec::new(),
                            bytes: CommitBuf::empty(),
                            flush: false,
                            abort_staged: true,
                        });
                        s.in_flight_since = now;
                        s.in_flight = Some(target);
                        s.in_flight_flushes = false;
                        s.in_flight_bytes = 0;
                        s.in_flight_ranges.clear();
                        s.in_flight_discard_ops.clear();
                        (target, 0, false, false, true)
                    } else {
                        if s.buf_pool_cap > 0 {
                            if s.closed || s.idle_shrink_at.is_some_and(|at| at <= now) {
                                s.clear_buf_pool(&self.shared.memory);
                            } else if let Some(at) = s.idle_shrink_at {
                                s.delayed_deadline = Some(at);
                                next_delay = Some(at);
                            }
                        }
                        s.worker_active = false;
                        self.shared.condvar.notify_all();
                        break;
                    }
                } else {
                    if let Some(remaining) = s.linger_remaining(
                        now,
                        self.coalesce_window,
                        self.shared.memory.is_pressured(),
                    ) {
                        let at = now + remaining;
                        s.delayed_deadline = Some(at);
                        next_delay = Some(at);
                        s.worker_active = false;
                        self.shared.condvar.notify_all();
                        break;
                    }
                    // Lag is checked before guest admission. Always finish admitted batches,
                    // including a staged prefix needed by the next page fault (board 17452).
                    let Some((target, mut batch_bytes, max_seq, had_urgent)) =
                        s.pop_target_batch(&mut batch, &mut batch_meta)
                    else {
                        s.worker_active = false;
                        self.shared.condvar.notify_all();
                        break;
                    };
                    if s.failed_disks.contains(&target) {
                        let mut pool_cap = s.buf_pool_cap;
                        for item in batch.drain(..) {
                            recycle_buf_locked(
                                &mut s.buf_pool,
                                &mut pool_cap,
                                &self.shared.memory,
                                item.bytes,
                            );
                        }
                        s.buf_pool_cap = pool_cap;
                        if s.buf_pool_cap > 0 {
                            s.idle_shrink_at = Some(Instant::now() + self.idle_shrink_delay);
                        }
                        self.shared.condvar.notify_all();
                        drop(s);
                        self.shared.ring_all();
                        continue;
                    }
                    let mut batch_aborts = batch.len() == 1 && batch[0].abort_staged;
                    let batch_flushes = !batch_aborts && batch.last().is_some_and(|c| c.flush);
                    // On `CommitWorker::drop` (`s.closed`), no further chunks can ever arrive;
                    // discard any orphaned trailing `flush: false` chunks (converting to
                    // `abort_staged` if an earlier chunk already staged into `BlockDevice`).
                    if s.closed && !batch_flushes && !batch_aborts {
                        let mut pool_cap = s.buf_pool_cap;
                        if s.unflushed_group.contains_key(&target) {
                            for item in batch.drain(1..) {
                                recycle_buf_locked(
                                    &mut s.buf_pool,
                                    &mut pool_cap,
                                    &self.shared.memory,
                                    item.bytes,
                                );
                            }
                            let bytes = std::mem::take(&mut batch[0].bytes);
                            recycle_buf_locked(
                                &mut s.buf_pool,
                                &mut pool_cap,
                                &self.shared.memory,
                                bytes,
                            );
                            batch[0].discards.clear();
                            batch[0].slices.clear();
                            batch[0].abort_staged = true;
                            batch_aborts = true;
                            batch_bytes = 0;
                            s.buf_pool_cap = pool_cap;
                        } else {
                            for item in batch.drain(..) {
                                recycle_buf_locked(
                                    &mut s.buf_pool,
                                    &mut pool_cap,
                                    &self.shared.memory,
                                    item.bytes,
                                );
                            }
                            s.buf_pool_cap = pool_cap;
                            s.recompute_cached_pending_discards(target);
                            self.shared.condvar.notify_all();
                            drop(s);
                            self.shared.ring_all();
                            continue;
                        }
                    }
                    s.in_flight = Some(target);
                    s.in_flight_flushes = batch_flushes;
                    s.in_flight_bytes = batch_bytes;
                    s.in_flight_ranges.clear();
                    s.in_flight_discard_ops.clear();
                    if !batch_aborts {
                        let track_discards =
                            s.unflushed_group.get(&target).is_some_and(|g| !g.discards.is_empty())
                                || batch.iter().any(|c| !c.discards.is_empty());
                        for item in &batch {
                            for r in &item.discards {
                                if !r.is_empty() {
                                    s.in_flight_ranges.push(r.clone());
                                }
                            }
                            let mut slice_ranges = if track_discards {
                                Vec::with_capacity(item.slices.len())
                            } else {
                                Vec::new()
                            };
                            for &(at, len) in &item.slices {
                                if len > 0 {
                                    let r = at..at.saturating_add(len as u64);
                                    s.in_flight_ranges.push(r.clone());
                                    if track_discards {
                                        slice_ranges.push(r);
                                    }
                                }
                            }
                            if track_discards {
                                s.in_flight_discard_ops.push((item.discards.clone(), slice_ranges));
                            }
                        }
                    }
                    (target, max_seq, had_urgent, batch_flushes, batch_aborts)
                }
            };
            let batch_len = batch.len();
            let flush_started = Instant::now();
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut f = self.run_flush.lock().unwrap_or_else(PoisonError::into_inner);
                (f)(coalesce_buf, &batch)
            }));
            let flush_elapsed = flush_started.elapsed();
            match res {
                Ok(res) => {
                    // Board 17396: if an already-acknowledged self-contained async batch hits a
                    // transient `ENOSPC` while un-uploaded local segments exist (whose upload will
                    // free local disk space), urge uploads and re-queue the batch instead of
                    // dropping acknowledged commits and permanently killing the disk.
                    if let Err(err) = res {
                        let retry = {
                            let mut s =
                                self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                            let can_retry = !batch_aborts
                                && !s.closed
                                && !s.failed_disks.contains(&disk_id)
                                && !s.unflushed_group.contains_key(&disk_id)
                                && batch.len() == batch_meta.len()
                                && disk_commit_errno(&err) == Errno::ENOSPC
                                && batch.first().is_some_and(|item| item.blocks.can_retry_enospc());
                            if can_retry {
                                batch[0].blocks.urge_upload();
                                s.in_flight = None;
                                s.in_flight_flushes = false;
                                s.in_flight_bytes = 0;
                                s.in_flight_ranges.clear();
                                s.in_flight_discard_ops.clear();
                                let mut re_queued = std::collections::VecDeque::with_capacity(
                                    batch.len() + s.queue.len(),
                                );
                                for (item, (enqueued_at, seq, urgent)) in
                                    batch.drain(..).zip(batch_meta.drain(..))
                                {
                                    s.queued_bytes =
                                        s.queued_bytes.saturating_add(item.bytes.len());
                                    if urgent {
                                        s.urgent_queued = s.urgent_queued.saturating_add(1);
                                    }
                                    re_queued.push_back((item, enqueued_at, seq, urgent));
                                }
                                re_queued.append(&mut s.queue);
                                s.queue = re_queued;
                                s.recompute_cached_pending_discards(disk_id);
                                let at = Instant::now() + DISK_ENOSPC_RETRY_DELAY;
                                s.delayed_deadline = Some(at);
                                next_delay = Some(at);
                                s.worker_active = false;
                                self.shared.condvar.notify_all();
                                true
                            } else {
                                false
                            }
                        };
                        if retry {
                            log::warn!(
                                "cladefsd: disk {disk_id} hit transient ENOSPC with un-uploaded \
                                 segments; urging uploads and retrying batch: {err:#}"
                            );
                            self.shared.ring_all();
                            break;
                        }
                        let recorded = self.shared.record_failure(disk_id, err);
                        let mut s =
                            self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                        s.in_flight = None;
                        s.in_flight_flushes = false;
                        s.in_flight_bytes = 0;
                        s.in_flight_ranges.clear();
                        s.in_flight_discard_ops.clear();
                        let mut pool_cap = s.buf_pool_cap;
                        for item in batch.drain(..) {
                            recycle_buf_locked(
                                &mut s.buf_pool,
                                &mut pool_cap,
                                &self.shared.memory,
                                item.bytes,
                            );
                        }
                        batch_meta.clear();
                        s.buf_pool_cap = pool_cap;
                        if s.buf_pool_cap > 0 {
                            s.idle_shrink_at = Some(Instant::now() + self.idle_shrink_delay);
                        }
                        s.failed_disks.insert(disk_id);
                        s.reject_new_enqueues.insert(disk_id);
                        s.unflushed_group.remove(&disk_id);
                        s.cached_pending_discards.remove(&disk_id);
                        let entry = s.outcomes.entry(disk_id).or_default();
                        if entry.error.is_none() {
                            entry.error = Some(recorded);
                        }
                        let mut kept = std::collections::VecDeque::with_capacity(s.queue.len());
                        let mut pool_cap = s.buf_pool_cap;
                        while let Some((item, enqueued_at, seq, urgent)) = s.queue.pop_front() {
                            if item.disk_id == disk_id {
                                s.queued_bytes = s.queued_bytes.saturating_sub(item.bytes.len());
                                if urgent {
                                    s.urgent_queued = s.urgent_queued.saturating_sub(1);
                                }
                                recycle_buf_locked(
                                    &mut s.buf_pool,
                                    &mut pool_cap,
                                    &self.shared.memory,
                                    item.bytes,
                                );
                            } else {
                                kept.push_back((item, enqueued_at, seq, urgent));
                            }
                        }
                        s.buf_pool_cap = pool_cap;
                        s.queue = kept;
                        self.shared.condvar.notify_all();
                        drop(s);
                        self.shared.ring_all();
                        continue;
                    }
                    let stats = res.expect("Err handled above");
                    let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                    s.in_flight = None;
                    s.in_flight_flushes = false;
                    s.in_flight_bytes = 0;
                    let completed_ranges = std::mem::take(&mut s.in_flight_ranges);
                    let completed_discard_ops = std::mem::take(&mut s.in_flight_discard_ops);
                    // Only retain one `B` handle when this non-flushing batch may insert a new
                    // `unflushed_group` entry, and drop any unused handle BEFORE `notify_all()` /
                    // `drop(s)` / `ring_all()` so `drain_disk` / `detach_disk` can never observe a
                    // completed drain while `FlushDriver` still holds an `Arc<OpenCell>`
                    // (review 864 #5070).
                    let need_staged_blocks = !batch_aborts
                        && !batch_flushes
                        && !s.failed_disks.contains(&disk_id)
                        && !s.unflushed_group.contains_key(&disk_id);
                    let mut staged_blocks: Option<B> = None;
                    let mut pool_cap = s.buf_pool_cap;
                    for item in batch.drain(..) {
                        recycle_buf_locked(
                            &mut s.buf_pool,
                            &mut pool_cap,
                            &self.shared.memory,
                            item.bytes,
                        );
                        if need_staged_blocks && staged_blocks.is_none() {
                            staged_blocks = Some(item.blocks);
                        }
                    }
                    batch_meta.clear();
                    s.buf_pool_cap = pool_cap;
                    if s.buf_pool_cap > 0 {
                        s.idle_shrink_at = Some(Instant::now() + self.idle_shrink_delay);
                    }
                    if batch_aborts {
                        s.unflushed_group.remove(&disk_id);
                        s.recompute_cached_pending_discards(disk_id);
                    } else if batch_flushes {
                        s.outcomes.entry(disk_id).or_default().stats.add(&stats);
                        s.unflushed_group.remove(&disk_id);
                        let prev = s.flushed_seq.get(&disk_id).copied().unwrap_or(0);
                        s.flushed_seq.insert(disk_id, prev.max(max_seq));
                        if had_urgent {
                            let has_more = s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id);
                            s.urgent_batchers.entry(disk_id).or_default().observe(
                                batch_len,
                                has_more,
                                flush_elapsed,
                            );
                        }
                        s.recompute_cached_pending_discards(disk_id);
                    } else if !s.failed_disks.contains(&disk_id) {
                        s.outcomes.entry(disk_id).or_default().stats.add(&stats);
                        let since = s.in_flight_since;
                        let group = match s.unflushed_group.entry(disk_id) {
                            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                            std::collections::hash_map::Entry::Vacant(e) => {
                                e.insert(UnflushedGroup {
                                    since,
                                    blocks: staged_blocks
                                        .take()
                                        .expect("non-empty batch carried blocks"),
                                    ranges: PendingRanges::default(),
                                    discards: Vec::new(),
                                })
                            }
                        };
                        group.ranges.append(completed_ranges);
                        for (discards, slices) in completed_discard_ops {
                            if !discards.is_empty() {
                                union_ranges_bulk(&mut group.discards, &discards);
                            }
                            if !group.discards.is_empty() && !slices.is_empty() {
                                subtract_ranges_bulk(&mut group.discards, &slices);
                            }
                        }
                    }
                    drop(staged_blocks);
                    self.shared.condvar.notify_all();
                    drop(s);
                    self.shared.ring_all();
                }
                // Record worker failure and wake pending requests below.
                Err(_) => {
                    let mut s = self.shared.state.lock().unwrap_or_else(PoisonError::into_inner);
                    s.panicked = true;
                    s.in_flight = None;
                    s.in_flight_flushes = false;
                    s.in_flight_bytes = 0;
                    s.in_flight_ranges.clear();
                    s.in_flight_discard_ops.clear();
                    s.unflushed_group.clear();
                    s.cached_pending_discards.clear();
                    s.queue.clear();
                    s.queued_bytes = 0;
                    s.urgent_queued = 0;
                    s.worker_active = false;
                    batch.clear();
                    self.shared.condvar.notify_all();
                    drop(s);
                    self.shared.ring_all();
                    return;
                }
            }
        }
        if let Some(at) = next_delay {
            DiskFlushPool::global().schedule_delayed(at, self);
        }
    }
}

/// Per-VM state for pooled copy tasks on one [`CopyShard`].
#[cfg(target_os = "linux")]
pub(super) struct CopySlotState {
    pub(super) in_flight: usize,
    pub(super) closed: bool,
    pub(super) panicked: bool,
}

/// Pooled two-stage worker handle for `F_DISK` commits (board 14870, board 15487):
/// 1. Submits copy tasks (`process_vm_readv` and streaming sync commits) to a pinned shard of
///    [`DiskCopyPool`] while `Vm` keeps serving `userfaultfd` faults.
/// 2. Schedules asynchronous coalesced [`QueuedCommit`] batches per `disk_id` on [`DiskFlushPool`],
///    draining every already-snapshotted commit on drop (even if the VMM is `SIGKILL`ed).
/// Zero dedicated OS threads are spawned per VM.
#[cfg(target_os = "linux")]
pub(super) struct CommitWorker<J = CopyTask, O = CopyOutcome, B = CellBlocks> {
    pub(super) copy_submit: Box<dyn Fn(J) -> bool + Send>,
    pub(super) copy_state: Arc<(Mutex<CopySlotState>, Condvar)>,
    pub(super) copy_done: Receiver<(O, Vec<Range<u64>>)>,
    pub(super) copy_bell: Arc<Bell>,
    pub(super) flush: Arc<FlushShared<B>>,
    /// Keeps the per-VM [`FlushDriverImpl`] alive until `CommitWorker::drop` finishes draining,
    /// while [`FlushShared::wake_pool`] holds only a `Weak` reference to avoid an `Arc` cycle.
    pub(super) _flush_driver: Arc<dyn std::any::Any + Send + Sync>,
}

#[cfg(target_os = "linux")]
impl CommitWorker<CopyTask, CopyOutcome, CellBlocks> {
    pub(super) fn spawn(
        guest: &Arc<dyn GuestMemory>,
        memory: Arc<DiskCommitMemory>,
    ) -> Result<Self, Error> {
        let guest = guest.clone();
        Self::spawn_with_handlers_timing_and_memory(
            move |scratch, task| match task {
                CopyTask::Snapshot { base, runs, buf } => {
                    let res = read_runs_snapshot(&*guest, base, &runs, buf);
                    (CopyOutcome::Snapshot(res), runs)
                }
                CopyTask::SyncCommit {
                    blocks,
                    base,
                    runs,
                    discards,
                    wp_ns,
                    cancel,
                    stage_cap,
                    _reservation,
                } => {
                    let res = commit_runs(
                        CommitRunsJob {
                            guest: &*guest,
                            blocks: &blocks,
                            base,
                            runs: &runs,
                            discards: &discards,
                            wp_ns,
                            cancel: &cancel,
                            stage_cap,
                        },
                        scratch,
                    );
                    (CopyOutcome::Sync(res), runs)
                }
            },
            |coalesce_buf, batch| flush_queued_batch(batch, coalesce_buf),
            DISK_FLUSH_COALESCE_WINDOW,
            COMMIT_IDLE_SHRINK_DELAY,
            memory,
        )
    }
}

#[cfg(target_os = "linux")]
impl<J: Send + 'static, O: Send + 'static, B: FlushTarget> CommitWorker<J, O, B> {
    #[cfg(test)]
    pub(super) fn spawn_with_handlers<FC, FF>(run_copy: FC, run_flush: FF) -> Result<Self, Error>
    where
        FC: FnMut(&mut Vec<u8>, J) -> (O, Vec<Range<u64>>) + Send + 'static,
        FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> anyhow::Result<DiskStats> + Send + 'static,
    {
        Self::spawn_with_handlers_window(run_copy, run_flush, DISK_FLUSH_COALESCE_WINDOW)
    }

    #[cfg(test)]
    pub(super) fn spawn_with_handlers_window<FC, FF>(
        run_copy: FC,
        run_flush: FF,
        coalesce_window: Duration,
    ) -> Result<Self, Error>
    where
        FC: FnMut(&mut Vec<u8>, J) -> (O, Vec<Range<u64>>) + Send + 'static,
        FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> anyhow::Result<DiskStats> + Send + 'static,
    {
        Self::spawn_with_handlers_timing(
            run_copy,
            run_flush,
            coalesce_window,
            COMMIT_IDLE_SHRINK_DELAY,
        )
    }

    #[cfg(test)]
    pub(super) fn spawn_with_handlers_timing<FC, FF>(
        run_copy: FC,
        run_flush: FF,
        coalesce_window: Duration,
        idle_shrink_delay: Duration,
    ) -> Result<Self, Error>
    where
        FC: FnMut(&mut Vec<u8>, J) -> (O, Vec<Range<u64>>) + Send + 'static,
        FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> anyhow::Result<DiskStats> + Send + 'static,
    {
        Self::spawn_with_handlers_timing_and_memory(
            run_copy,
            run_flush,
            coalesce_window,
            idle_shrink_delay,
            DiskCommitMemory::new(Arc::new(block_device::MemoryTracker::new())),
        )
    }

    pub(super) fn spawn_with_handlers_timing_and_memory<FC, FF>(
        run_copy: FC,
        run_flush: FF,
        coalesce_window: Duration,
        idle_shrink_delay: Duration,
        memory: Arc<DiskCommitMemory>,
    ) -> Result<Self, Error>
    where
        FC: FnMut(&mut Vec<u8>, J) -> (O, Vec<Range<u64>>) + Send + 'static,
        FF: FnMut(&mut Vec<u8>, &[QueuedCommit<B>]) -> anyhow::Result<DiskStats> + Send + 'static,
    {
        let copy_bell = Arc::new(Bell::new().map_err(|err| Error::io("a pipe", err))?);
        let flush_bell = Arc::new(Bell::new().map_err(|err| Error::io("a pipe", err))?);
        let (done_tx, done_rx) = mpsc::channel::<(O, Vec<Range<u64>>)>();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let copy_state = Arc::new((
            Mutex::new(CopySlotState { in_flight: 0, closed: false, panicked: false }),
            Condvar::new(),
        ));
        let shard = DiskCopyPool::global().assign_shard();
        let copy_fn = Arc::new(Mutex::new(run_copy));
        let submit_state = copy_state.clone();
        let submit_bell = copy_bell.clone();
        let submit_done = done_tx.clone();
        let copy_submit = Box::new(move |job: J| {
            {
                let mut s = submit_state.0.lock().unwrap_or_else(PoisonError::into_inner);
                if s.closed || s.panicked {
                    return false;
                }
                s.in_flight += 1;
            }
            let copy_fn = copy_fn.clone();
            let done_tx = submit_done.clone();
            let bell = submit_bell.clone();
            let state = submit_state.clone();
            shard.enqueue(Box::new(move |scratch| {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut f = copy_fn.lock().unwrap_or_else(PoisonError::into_inner);
                    (f)(scratch, job)
                }));
                match res {
                    Ok(output) => {
                        let tx = done_tx.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(tx) = tx.as_ref() {
                            // A closed channel means the receiver has gone.
                            let _ = tx.send(output);
                        }
                        drop(tx);
                        bell.ring();
                    }
                    // Record worker failure and wake pending requests below.
                    Err(_) => {
                        // Drop `done_tx` before ringing `bell` so `try_recv_copy` immediately sees
                        // `Disconnected` when woken, matching the dedicated-thread exit order.
                        done_tx.lock().unwrap_or_else(PoisonError::into_inner).take();
                        let mut s = state.0.lock().unwrap_or_else(PoisonError::into_inner);
                        s.panicked = true;
                        drop(s);
                        bell.ring();
                    }
                }
                let mut s = state.0.lock().unwrap_or_else(PoisonError::into_inner);
                s.in_flight = s.in_flight.saturating_sub(1);
                if s.in_flight == 0 {
                    state.1.notify_all();
                }
            }));
            true
        });

        let flush = Arc::new(FlushShared {
            state: Mutex::new(FlushState::default()),
            condvar: Condvar::new(),
            bell: flush_bell,
            wake_pool: OnceLock::new(),
            vq_bells: Mutex::new(Vec::new()),
            memory: Arc::clone(&memory),
        });
        let queue_ref: Arc<dyn DiskCommitQueue> = flush.clone();
        memory.register_queue(&queue_ref);
        let driver = Arc::new(FlushDriverImpl {
            shared: flush.clone(),
            run_flush: Mutex::new(run_flush),
            coalesce_window,
            idle_shrink_delay,
        });
        let weak_driver = Arc::downgrade(&driver);
        assert!(
            flush
                .wake_pool
                .set(Arc::new(move || {
                    if let Some(drv) = weak_driver.upgrade() {
                        drv.schedule();
                    }
                }))
                .is_ok(),
            "a new flush worker has no previous wakeup"
        );

        Ok(Self {
            copy_submit,
            copy_state,
            copy_done: done_rx,
            copy_bell,
            flush,
            _flush_driver: driver,
        })
    }

    pub(super) fn flush_shared(&self) -> Arc<FlushShared<B>> {
        self.flush.clone()
    }

    pub(super) fn submit_copy(&self, job: J) -> bool {
        (self.copy_submit)(job)
    }

    pub(super) fn try_recv_copy(&self) -> Result<(O, Vec<Range<u64>>), TryRecvError> {
        self.copy_done.try_recv()
    }

    pub(super) fn take_buf_reserved(&self, reservation: CommitReservation) -> CommitBuf {
        self.flush.take_buf_reserved(reservation)
    }

    pub(super) fn recycle_buf(&self, buf: CommitBuf) {
        self.flush.recycle_buf(buf);
    }

    /// Enqueues `commit` for asynchronous coalesced flushing. Returns `Ok(false)` (recycling
    /// `commit.bytes`) if `commit.disk_id` has already failed, or `Err` if the flush worker
    /// panicked, so `commit_disk` never acknowledges a snapshot that would be discarded (review
    /// 325).
    pub(super) fn enqueue(&self, commit: QueuedCommit<B>) -> Result<bool, Error> {
        self.enqueue_at(commit, Instant::now())
    }

    pub(super) fn enqueue_at(
        &self,
        mut commit: QueuedCommit<B>,
        enqueued_at: Instant,
    ) -> Result<bool, Error> {
        commit.bytes.attach(&self.flush.memory);
        let should_schedule = {
            let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            if s.panicked {
                let mut pool_cap = s.buf_pool_cap;
                recycle_buf_locked(
                    &mut s.buf_pool,
                    &mut pool_cap,
                    &self.flush.memory,
                    commit.bytes,
                );
                s.buf_pool_cap = pool_cap;
                return Err(Error::internal("disk commit worker panicked"));
            }
            if s.failed_disks.contains(&commit.disk_id)
                || s.reject_new_enqueues.contains(&commit.disk_id)
            {
                let mut pool_cap = s.buf_pool_cap;
                recycle_buf_locked(
                    &mut s.buf_pool,
                    &mut pool_cap,
                    &self.flush.memory,
                    commit.bytes,
                );
                s.buf_pool_cap = pool_cap;
                return Ok(false);
            }
            let seq = s.next_seq;
            s.next_seq = s.next_seq.saturating_add(1);
            s.enqueued_seq.insert(commit.disk_id, seq);
            s.queued_bytes = s.queued_bytes.saturating_add(commit.bytes.len());
            let is_partial = !commit.flush;
            s.update_cached_discards_on_enqueue(commit.disk_id, &commit.discards, &commit.slices);
            s.queue.push_back((commit, enqueued_at, seq, false));
            is_partial
                || s.urgent_flush > 0
                || self.flush.memory.is_pressured()
                || s.queued_bytes >= DISK_FLUSH_COALESCE_BYTES
                || s.queue.len() >= DISK_FLUSH_COALESCE_COMMITS
                || s.queue.len() == 1
        };
        if should_schedule {
            self.flush.notify_pool();
        }
        Ok(true)
    }

    /// Aborts ONLY the incomplete trailing partial multi-chunk commit for `disk_id` after a
    /// guest-memory copy error while preserving every earlier acknowledged `flush: true` commit
    /// ahead of it in `queue` (review 857 #5005). Refuses all subsequent new enqueues for
    /// `disk_id`, and enqueues an `abort_staged` sentinel whenever an earlier chunk of the
    /// aborted commit already staged (or is currently staging) into `BlockDevice`.
    pub(super) fn abort_partial_commit(&self, disk_id: u64, blocks: B, err: String) {
        let should_schedule = {
            let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.reject_new_enqueues.insert(disk_id);
            let entry = s.outcomes.entry(disk_id).or_default();
            if entry.error.is_none() {
                entry.error = Some(err);
            }
            let last_complete_pos = s
                .queue
                .iter()
                .enumerate()
                .rev()
                .find(|(_, (c, _, _, _))| c.disk_id == disk_id && c.flush)
                .map(|(i, _)| i);
            let mut kept = std::collections::VecDeque::with_capacity(s.queue.len());
            let mut pool_cap = s.buf_pool_cap;
            let mut idx = 0usize;
            while let Some((item, enqueued_at, seq, urgent)) = s.queue.pop_front() {
                let drop_partial = item.disk_id == disk_id
                    && !item.flush
                    && !item.abort_staged
                    && last_complete_pos.is_none_or(|limit| idx > limit);
                idx += 1;
                if drop_partial {
                    s.queued_bytes = s.queued_bytes.saturating_sub(item.bytes.len());
                    if urgent {
                        s.urgent_queued = s.urgent_queued.saturating_sub(1);
                    }
                    recycle_buf_locked(
                        &mut s.buf_pool,
                        &mut pool_cap,
                        &self.flush.memory,
                        item.bytes,
                    );
                } else {
                    kept.push_back((item, enqueued_at, seq, urgent));
                }
            }
            s.buf_pool_cap = pool_cap;
            s.queue = kept;
            let partial_started = !s.failed_disks.contains(&disk_id)
                && (s.unflushed_group.contains_key(&disk_id)
                    || (s.in_flight == Some(disk_id) && !s.in_flight_flushes));
            if partial_started {
                let seq = s.next_seq;
                s.next_seq = s.next_seq.saturating_add(1);
                s.queue.push_back((
                    QueuedCommit {
                        disk_id,
                        blocks,
                        discards: Vec::new(),
                        slices: Vec::new(),
                        bytes: CommitBuf::empty(),
                        flush: false,
                        abort_staged: true,
                    },
                    Instant::now(),
                    seq,
                    false,
                ));
            }
            s.recompute_cached_pending_discards(disk_id);
            self.flush.condvar.notify_all();
            partial_started || s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
        };
        self.flush.ring_all();
        if should_schedule {
            self.flush.notify_pool();
        }
    }

    pub(super) fn take_outcome(&self, disk_id: u64) -> Result<Option<DiskOutcome>, Error> {
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.panicked {
            return Err(Error::internal("disk commit worker panicked"));
        }
        Ok(s.outcomes.remove(&disk_id))
    }

    /// Releases per-disk failure/outcome tracking for a detached disk ID so repeated attach/fail/
    /// detach cycles do not accumulate stale IDs (board 15531, review 343).
    pub(super) fn forget_disk(&self, disk_id: u64) {
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.monitors.remove(&disk_id);
        s.failed_disks.remove(&disk_id);
        s.reject_new_enqueues.remove(&disk_id);
        s.unflushed_group.remove(&disk_id);
        s.cached_pending_discards.remove(&disk_id);
        s.outcomes.remove(&disk_id);
        s.enqueued_seq.remove(&disk_id);
        s.flushed_seq.remove(&disk_id);
        s.urgent_batchers.remove(&disk_id);
    }

    pub(super) fn has_pending(&self, disk_id: u64) -> bool {
        let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.in_flight == Some(disk_id)
            || s.unflushed_group.contains_key(&disk_id)
            || s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
    }

    pub(super) fn has_queued_or_inflight(&self, disk_id: u64) -> bool {
        let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.in_flight == Some(disk_id) || s.queue.iter().any(|(c, _, _, _)| c.disk_id == disk_id)
    }

    pub(super) fn has_in_flight(&self, disk_id: u64) -> bool {
        let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.in_flight == Some(disk_id)
    }

    pub(super) fn pending_ranges(&self, disk_id: u64) -> Vec<Range<u64>> {
        let mut ranges: Vec<_> = self
            .flush
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending_ranges(disk_id, 0..u64::MAX)
            .collect();
        merge_ranges_in_place(&mut ranges);
        ranges
    }

    /// Returns precomputed sorted, disjoint byte ranges that have been committed via `Ordered`
    /// discard commits in `CommitWorker` and not yet durably flushed to `BlockDevice` (net of any
    /// subsequent queued/in-flight writes; board 16673, review 857 #5009). O(1) under the flush
    /// mutex (`None` when no discards are pending; `Some(Arc)` clone otherwise).
    pub(super) fn pending_discards(&self, disk_id: u64) -> Option<Arc<[Range<u64>]>> {
        let s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.cached_pending_discards.get(&disk_id).cloned()
    }

    pub(super) fn drain_blocking(&self) {
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !s.panicked && (s.in_flight.is_some() || !s.queue.is_empty()) {
            s.urgent_flush += 1;
            self.flush.condvar.notify_all();
            drop(s);
            self.flush.notify_pool();
            s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            while !s.panicked && (s.in_flight.is_some() || !s.queue.is_empty()) {
                s = self.flush.condvar.wait(s).unwrap_or_else(PoisonError::into_inner);
            }
            s.urgent_flush = s.urgent_flush.saturating_sub(1);
        }
    }
    /// Marks the flush worker closed and waits for every queued complete commit to flush AND every
    /// already-staged partial prefix (`unflushed_group`) to roll back via `abort_staged` (review
    /// 858 #5014).
    pub(super) fn close_and_drain_blocking(&self) {
        {
            let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.closed = true;
            s.urgent_flush += 1;
            self.flush.condvar.notify_all();
        }
        self.flush.notify_pool();
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !s.panicked
            && (s.worker_active
                || s.in_flight.is_some()
                || !s.queue.is_empty()
                || !s.unflushed_group.is_empty())
        {
            s = self.flush.condvar.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
        s.urgent_flush = s.urgent_flush.saturating_sub(1);
    }
}

#[cfg(target_os = "linux")]
impl<J, O, B> Drop for CommitWorker<J, O, B> {
    fn drop(&mut self) {
        // Wait for any in-flight copy task for this VM first (after `Vm::drop` shut down the
        // socket and `filling` closed the userfaultfd), then mark closed and drain every
        // already-snapshotted `Ordered` commit (and abort any orphaned staged prefix) on
        // `DiskFlushPool` before `Vm` drops (review 858 #5014).
        {
            let mut s = self.copy_state.0.lock().unwrap_or_else(PoisonError::into_inner);
            s.closed = true;
            while s.in_flight > 0 {
                s = self.copy_state.1.wait(s).unwrap_or_else(PoisonError::into_inner);
            }
        }
        {
            let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.closed = true;
            s.urgent_flush += 1;
            self.flush.condvar.notify_all();
        }
        self.flush.notify_pool();
        let mut s = self.flush.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !s.panicked
            && (s.worker_active
                || s.in_flight.is_some()
                || !s.queue.is_empty()
                || !s.unflushed_group.is_empty())
        {
            s = self.flush.condvar.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
        // A detached commit queue can keep FlushShared alive past VM teardown.
        s.monitors.clear();
        s.clear_buf_pool(&self.flush.memory);
    }
}
