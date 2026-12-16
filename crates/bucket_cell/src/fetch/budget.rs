// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Request and byte budgets for reads, read-ahead and uploads.

use super::*;

/// Whether a read waits for its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priority {
    Demand,
    Ahead,
}

impl Priority {
    pub const ALL: [Self; 2] = [Self::Demand, Self::Ahead];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Demand => "demand",
            Self::Ahead => "ahead",
        }
    }
}

/// Kind of bucket GET issued by a [`Fetcher`] (board 15591), exposing GET amplification
/// (`parts_fetched / bucket_gets`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BucketGetKind {
    Tail = 0,
    Part = 1,
    Coalesced = 2,
    Whole = 3,
}

impl BucketGetKind {
    pub const ALL: [Self; 4] = [Self::Tail, Self::Part, Self::Coalesced, Self::Whole];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Tail => "tail",
            Self::Part => "part",
            Self::Coalesced => "coalesced",
            Self::Whole => "whole",
        }
    }
}

/// Kind of caller that joined an already-in-flight fetch instead of issuing a duplicate GET
/// (board 15591, board 15572).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoalescedKind {
    Demand = 0,
    Ahead = 1,
    PeerStored = 2,
    Hydrate = 3,
}

impl CoalescedKind {
    pub const ALL: [Self; 4] = [Self::Demand, Self::Ahead, Self::PeerStored, Self::Hydrate];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Demand => "demand",
            Self::Ahead => "ahead",
            Self::PeerStored => "peer_stored",
            Self::Hydrate => "hydrate",
        }
    }
}

/// Snapshot of [`Budget`] occupancy, queueing, wait latency, and promotions (board 15591).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudgetStats {
    pub in_flight_demand: u64,
    pub in_flight_ahead: u64,
    pub in_flight_demand_bytes: u64,
    pub in_flight_ahead_bytes: u64,
    pub waiting_demand: u64,
    pub waiting_ahead: u64,
    pub wait_events_demand: u64,
    pub wait_events_ahead: u64,
    pub wait_ns_demand: u64,
    pub wait_ns_ahead: u64,
    pub promotions: u64,
}

impl BudgetStats {
    pub(super) fn add(&mut self, other: Self) {
        self.in_flight_demand = self.in_flight_demand.saturating_add(other.in_flight_demand);
        self.in_flight_ahead = self.in_flight_ahead.saturating_add(other.in_flight_ahead);
        self.in_flight_demand_bytes =
            self.in_flight_demand_bytes.saturating_add(other.in_flight_demand_bytes);
        self.in_flight_ahead_bytes =
            self.in_flight_ahead_bytes.saturating_add(other.in_flight_ahead_bytes);
        self.waiting_demand = self.waiting_demand.saturating_add(other.waiting_demand);
        self.waiting_ahead = self.waiting_ahead.saturating_add(other.waiting_ahead);
        self.wait_events_demand = self.wait_events_demand.saturating_add(other.wait_events_demand);
        self.wait_events_ahead = self.wait_events_ahead.saturating_add(other.wait_events_ahead);
        self.wait_ns_demand = self.wait_ns_demand.saturating_add(other.wait_ns_demand);
        self.wait_ns_ahead = self.wait_ns_ahead.saturating_add(other.wait_ns_ahead);
        self.promotions = self.promotions.saturating_add(other.promotions);
    }
}

/// How many requests may be in flight, of how many bytes in all. One goes whatever its size.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub requests: usize,
    pub bytes: u64,
}

impl Limits {
    /// No bound: every request goes at once.
    pub const UNBOUNDED: Self = Self { requests: usize::MAX, bytes: u64::MAX };
}

/// Concurrency and byte sub-limits for [`Priority::Ahead`] background fetches within a [`Budget`]
/// (board 15557), preserving immediate headroom for foreground [`Priority::Demand`] reads even
/// when hundreds of background prefetch or hydration tasks are queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AheadLimits {
    /// Maximum total in-flight requests at which a new `Ahead` request may start when no `Demand`
    /// request is active. Slots between `idle_requests` and `Limits::requests` stay reserved
    /// exclusively for `Demand`.
    pub idle_requests: usize,
    /// Maximum total in-flight bytes at which a new `Ahead` request may start when no `Demand`
    /// request is active.
    pub idle_bytes: u64,
    /// Maximum in-flight `Ahead` requests permitted while any `Demand` request is in flight.
    pub under_demand_requests: usize,
    /// Maximum in-flight `Ahead` bytes permitted while any `Demand` request is in flight.
    pub under_demand_bytes: u64,
}

impl AheadLimits {
    /// No separate `Ahead` cap beyond the parent [`Limits`].
    pub const UNBOUNDED: Self = Self {
        idle_requests: usize::MAX,
        idle_bytes: u64::MAX,
        under_demand_requests: usize::MAX,
        under_demand_bytes: u64::MAX,
    };

    /// Default QoS sub-limits derived from total [`Limits`]:
    /// - When idle (`demand_requests == 0`), `Ahead` uses at most half the budget (`requests / 2`,
    ///   `bytes / 2`), reserving half for immediate foreground `Demand` bursts.
    /// - While any `Demand` request is in flight, `Ahead` throttles down to `requests / 8` and
    ///   `bytes / 8` (0 when `requests < 8`) so foreground reads get uncontended slots and
    ///   bandwidth, ramping back up immediately once demand drains.
    /// - Single-slot budgets (`requests <= 1`) keep `idle_requests = requests` so background work
    ///   can still run when idle; `Limits::UNBOUNDED` stays unbounded.
    pub fn for_limits(limits: Limits) -> Self {
        let idle_requests = if limits.requests == usize::MAX {
            usize::MAX
        } else if limits.requests <= 1 {
            limits.requests
        } else {
            (limits.requests / 2).max(1)
        };
        let idle_bytes = if limits.bytes == u64::MAX {
            u64::MAX
        } else if limits.requests <= 1 {
            limits.bytes
        } else {
            (limits.bytes / 2).max(1)
        };
        let under_demand_requests = if limits.requests == usize::MAX {
            usize::MAX
        } else if limits.requests < 8 {
            0
        } else {
            (limits.requests / 8).max(1)
        };
        let under_demand_bytes = if limits.bytes == u64::MAX {
            u64::MAX
        } else if limits.requests < 8 {
            0
        } else {
            (limits.bytes / 8).max(1)
        };
        Self { idle_requests, idle_bytes, under_demand_requests, under_demand_bytes }
    }
}

/// Upper bounds for host-wide object-storage upload PUT duration histograms, in seconds
/// (board 17254).
pub const UPLOAD_PUT_DURATION_BOUNDS_SECS: [f64; 14] =
    [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

/// Upper bounds for host-wide object-storage upload PUT payload size histograms, in bytes
/// (4 KiB through 128 MiB; board 17254).
pub const UPLOAD_PUT_BYTES_BOUNDS: [u64; 11] = [
    4 << 10,
    16 << 10,
    64 << 10,
    256 << 10,
    1 << 20,
    4 << 20,
    8 << 20,
    16 << 20,
    32 << 20,
    64 << 20,
    128 << 20,
];

/// Snapshot of host-wide object-storage upload PUT concurrency, latency, and payload size
/// histograms tracked on a [`Budget`] (board 17254).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UploadPutStats {
    /// PUTs currently uploading over object storage on this host.
    pub puts_in_flight: u64,
    /// Per-bucket counts (non-cumulative) matching [`UPLOAD_PUT_DURATION_BOUNDS_SECS`].
    pub duration_buckets: [u64; UPLOAD_PUT_DURATION_BOUNDS_SECS.len()],
    /// Total completed PUTs across all duration buckets (including `> 30 s`, matching `+Inf`).
    pub duration_count: u64,
    /// Cumulative nanoseconds across completed PUTs.
    pub duration_ns: u64,
    /// Per-bucket counts (non-cumulative) matching [`UPLOAD_PUT_BYTES_BOUNDS`].
    pub bytes_buckets: [u64; UPLOAD_PUT_BYTES_BOUNDS.len()],
    /// Total completed PUTs across all byte buckets (including `> 128 MiB`, matching `+Inf`).
    pub bytes_count: u64,
    /// Cumulative bytes across completed PUTs.
    pub bytes_sum: u64,
}

pub(super) struct UploadPutMetrics {
    pub(super) puts_in_flight: AtomicU64,
    pub(super) duration_buckets: [AtomicU64; UPLOAD_PUT_DURATION_BOUNDS_SECS.len() + 1],
    pub(super) duration_ns: AtomicU64,
    pub(super) bytes_buckets: [AtomicU64; UPLOAD_PUT_BYTES_BOUNDS.len() + 1],
    pub(super) bytes_sum: AtomicU64,
}

impl Default for UploadPutMetrics {
    fn default() -> Self {
        Self {
            puts_in_flight: AtomicU64::new(0),
            duration_buckets: [const { AtomicU64::new(0) };
                UPLOAD_PUT_DURATION_BOUNDS_SECS.len() + 1],
            duration_ns: AtomicU64::new(0),
            bytes_buckets: [const { AtomicU64::new(0) }; UPLOAD_PUT_BYTES_BOUNDS.len() + 1],
            bytes_sum: AtomicU64::new(0),
        }
    }
}

/// RAII guard tracking one active object-storage upload PUT on a [`Budget`] (board 17254).
/// Decrements `puts_in_flight` on drop so cancelled or failed PUTs never leak the gauge.
pub(crate) struct PutGuard<'a> {
    pub(super) metrics: &'a UploadPutMetrics,
}

impl Drop for PutGuard<'_> {
    fn drop(&mut self) {
        self.metrics.puts_in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Requests in flight, and those waiting to go, demand first, each in the order it came: a host's
/// GETs, which hold the parts they fetch, or the PUTs its writers upload objects with, which hold
/// the objects' bytes ([`Writer::uploading_within`](crate::Writer::uploading_within)).
pub struct Budget {
    pub(super) limits: Limits,
    pub(super) ahead: AheadLimits,
    pub(super) queues: Mutex<Queues>,
    pub(super) puts: UploadPutMetrics,
}

/// cladefs: the budgets a fetcher's GETs go under (TASK-633.4): one for all, or one for each bucket
/// its keys' cells are of ([`crate::objectid::bucket_of`]), each of the same limits, so that a
/// bucket slow or failing, another cloud region's, holds up no GET of another bucket's. Cloned, it
/// is the same budgets, as a host's fetchers share them.
#[derive(Clone)]
pub enum Budgets {
    One(Arc<Budget>),
    PerBucket(Arc<(Limits, Mutex<std::collections::BTreeMap<u16, Arc<Budget>>>)>),
}

impl Budgets {
    /// One budget of `limits` for each bucket.
    pub fn per_bucket(limits: Limits) -> Self {
        Self::PerBucket(Arc::new((limits, Mutex::default())))
    }

    /// The budget a GET of the object at `key` goes under: its cell's bucket's, the cells tests
    /// name and keys of no cell's under number 0's.
    pub fn of(&self, key: &str) -> Arc<Budget> {
        match self {
            Self::One(budget) => budget.clone(),
            Self::PerBucket(per) => {
                let (limits, each) = &**per;
                let number = crate::layout::cell_of(key)
                    .map_or(0, |cell| crate::objectid::bucket_of(cell.id));
                let mut each = each.lock().unwrap();
                each.entry(number).or_insert_with(|| Budget::new(*limits)).clone()
            }
        }
    }

    /// Aggregated [`BudgetStats`] across all buckets in this budget set (board 15591).
    pub fn stats(&self) -> BudgetStats {
        match self {
            Self::One(budget) => budget.stats(),
            Self::PerBucket(per) => {
                let each = per.1.lock().unwrap();
                let mut total = BudgetStats::default();
                for budget in each.values() {
                    total.add(budget.stats());
                }
                total
            }
        }
    }
}

impl From<Arc<Budget>> for Budgets {
    fn from(budget: Arc<Budget>) -> Self {
        Self::One(budget)
    }
}

#[derive(Default)]
pub(super) struct Queues {
    pub(super) requests: usize,
    pub(super) bytes: u64,
    /// Foreground [`Priority::Demand`] requests and bytes currently in flight (board 15557, 15591).
    pub(super) demand_requests: usize,
    pub(super) demand_bytes: u64,
    /// Background [`Priority::Ahead`] requests and bytes currently in flight (board 15557).
    pub(super) ahead_requests: usize,
    pub(super) ahead_bytes: u64,
    /// Number of requests that had to wait in queue before admission, by [`Priority`] (board 15591).
    pub(super) wait_events: [u64; 2],
    /// Cumulative nanoseconds spent waiting in queue before admission, by [`Priority`] (board 15591).
    pub(super) wait_ns: [u64; 2],
    /// Queued `Ahead` waiters promoted to `Demand` (board 15591).
    pub(super) promotions: u64,
    /// cladefs: the most bytes in flight at once (TASK-317).
    pub(super) peak: u64,
    pub(super) tickets: u64,
    /// By [`Priority`].
    pub(super) waiting: [VecDeque<Waiter>; 2],
}

impl Queues {
    pub(super) fn charge(&mut self, priority: Priority, bytes: u64) {
        self.requests += 1;
        self.bytes += bytes;
        match priority {
            Priority::Demand => {
                self.demand_requests += 1;
                self.demand_bytes += bytes;
            }
            Priority::Ahead => {
                self.ahead_requests += 1;
                self.ahead_bytes += bytes;
            }
        }
        self.peak = self.peak.max(self.bytes);
    }

    pub(super) fn release(&mut self, priority: Priority, bytes: u64) {
        self.requests -= 1;
        self.bytes -= bytes;
        match priority {
            Priority::Demand => {
                self.demand_requests -= 1;
                self.demand_bytes -= bytes;
            }
            Priority::Ahead => {
                self.ahead_requests -= 1;
                self.ahead_bytes -= bytes;
            }
        }
    }
}

pub(super) struct Waiter {
    pub(super) ticket: u64,
    pub(super) bytes: u64,
    /// Timestamp stamped only if the waiter actually queued past immediate admission (board 15591).
    pub(super) entered_at: Option<Instant>,
    pub(super) go: oneshot::Sender<Slot>,
}

/// A request's place in its budget, given up when it is dropped.
pub struct Slot {
    pub(super) budget: Option<Arc<Budget>>,
    pub(super) bytes: u64,
    pub(super) priority: Priority,
}

impl Slot {
    /// Bytes currently charged to the owning [`Budget`] by this slot.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Reduces the byte charge held by this slot to `new_bytes` (no-op if `new_bytes >= self.bytes`),
    /// immediately releasing the freed headroom to waiting requests in the [`Budget`] (board 17253).
    pub fn shrink(&mut self, new_bytes: u64) {
        if new_bytes >= self.bytes {
            return;
        }
        let Some(budget) = self.budget.as_ref() else {
            return;
        };
        let delta = self.bytes - new_bytes;
        let mut queues = budget.queues.lock().unwrap();
        queues.bytes -= delta;
        match self.priority {
            Priority::Demand => queues.demand_bytes -= delta,
            Priority::Ahead => queues.ahead_bytes -= delta,
        }
        self.bytes = new_bytes;
        budget.admit(&mut queues);
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(budget) = self.budget.take() {
            let mut queues = budget.queues.lock().unwrap();
            queues.release(self.priority, self.bytes);
            budget.admit(&mut queues);
        }
    }
}

impl Budget {
    pub fn new(limits: Limits) -> Arc<Self> {
        Self::with_ahead_limits(limits, AheadLimits::for_limits(limits))
    }

    /// Creates a budget with explicit [`AheadLimits`] overriding the default QoS headroom
    /// (board 15557).
    pub fn with_ahead_limits(limits: Limits, ahead: AheadLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            ahead,
            queues: Mutex::default(),
            puts: UploadPutMetrics::default(),
        })
    }

    /// Marks one upload PUT as in flight on this budget until the returned guard drops
    /// (board 17254).
    pub(crate) fn start_put(&self) -> PutGuard<'_> {
        self.puts.puts_in_flight.fetch_add(1, Ordering::Relaxed);
        PutGuard { metrics: &self.puts }
    }

    /// Records one completed upload PUT's duration and payload size in this budget's histograms
    /// (board 17254).
    pub(crate) fn record_put(&self, took: Duration, bytes: u64) {
        let secs = took.as_secs_f64();
        let dur_idx = UPLOAD_PUT_DURATION_BOUNDS_SECS
            .iter()
            .position(|bound| secs <= *bound)
            .unwrap_or(UPLOAD_PUT_DURATION_BOUNDS_SECS.len());
        self.puts.duration_buckets[dur_idx].fetch_add(1, Ordering::Relaxed);
        self.puts.duration_ns.fetch_add(took.as_nanos() as u64, Ordering::Relaxed);

        let bytes_idx = UPLOAD_PUT_BYTES_BOUNDS
            .iter()
            .position(|bound| bytes <= *bound)
            .unwrap_or(UPLOAD_PUT_BYTES_BOUNDS.len());
        self.puts.bytes_buckets[bytes_idx].fetch_add(1, Ordering::Relaxed);
        self.puts.bytes_sum.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Snapshot of active upload PUT concurrency and per-PUT duration/size histograms (board 17254).
    pub fn upload_put_stats(&self) -> UploadPutStats {
        let mut duration_buckets = [0u64; UPLOAD_PUT_DURATION_BOUNDS_SECS.len()];
        let mut duration_count = 0u64;
        for (i, slot) in self.puts.duration_buckets.iter().enumerate() {
            let v = slot.load(Ordering::Relaxed);
            if i < duration_buckets.len() {
                duration_buckets[i] = v;
            }
            duration_count = duration_count.saturating_add(v);
        }
        let mut bytes_buckets = [0u64; UPLOAD_PUT_BYTES_BOUNDS.len()];
        let mut bytes_count = 0u64;
        for (i, slot) in self.puts.bytes_buckets.iter().enumerate() {
            let v = slot.load(Ordering::Relaxed);
            if i < bytes_buckets.len() {
                bytes_buckets[i] = v;
            }
            bytes_count = bytes_count.saturating_add(v);
        }
        UploadPutStats {
            puts_in_flight: self.puts.puts_in_flight.load(Ordering::Relaxed),
            duration_buckets,
            duration_count,
            duration_ns: self.puts.duration_ns.load(Ordering::Relaxed),
            bytes_buckets,
            bytes_count,
            bytes_sum: self.puts.bytes_sum.load(Ordering::Relaxed),
        }
    }

    /// What it lets go at once.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Snapshot of current occupancy, queue depth, wait latency, and promotions (board 15591).
    pub fn stats(&self) -> BudgetStats {
        let q = self.queues.lock().unwrap();
        BudgetStats {
            in_flight_demand: q.demand_requests as u64,
            in_flight_ahead: q.ahead_requests as u64,
            in_flight_demand_bytes: q.demand_bytes,
            in_flight_ahead_bytes: q.ahead_bytes,
            waiting_demand: q.waiting[Priority::Demand as usize].len() as u64,
            waiting_ahead: q.waiting[Priority::Ahead as usize].len() as u64,
            wait_events_demand: q.wait_events[Priority::Demand as usize],
            wait_events_ahead: q.wait_events[Priority::Ahead as usize],
            wait_ns_demand: q.wait_ns[Priority::Demand as usize],
            wait_ns_ahead: q.wait_ns[Priority::Ahead as usize],
            promotions: q.promotions,
        }
    }

    /// cladefs: the bytes its requests in flight hold now, and the most they held at once
    /// (TASK-317): within its limit, but for a request larger than it, which goes alone.
    pub fn held(&self) -> (u64, u64) {
        let queues = self.queues.lock().unwrap();
        (queues.bytes, queues.peak)
    }

    /// A place for a request of `bytes`: its ticket, by which [`Budget::promote`] finds it, and the
    /// wait for it.
    pub(crate) fn enter(
        self: &Arc<Self>,
        priority: Priority,
        bytes: u64,
    ) -> (u64, impl Future<Output = Slot> + Send + use<>) {
        let (go, given) = oneshot::channel();
        let mut queues = self.queues.lock().unwrap();
        queues.tickets += 1;
        let ticket = queues.tickets;
        queues.waiting[priority as usize].push_back(Waiter { ticket, bytes, entered_at: None, go });
        self.admit(&mut queues);
        // Only pay `Instant::now()` when the request actually queued rather than going immediately.
        if let Some(waiter) = queues.waiting[priority as usize].back_mut()
            && waiter.ticket == ticket
        {
            waiter.entered_at = Some(Instant::now());
        }
        // Its sender goes only with a slot, and the budget, which holds it, outlives this.
        (ticket, async move { given.await.expect("a waiter is given its place") })
    }

    /// cladefs: a place for `bytes` held outside a request, as long as what it returns is: what a
    /// writer's relocation round holds read (doc-27), in the budget of the host's uploads, behind
    /// them. Dropping the future while queued immediately removes its ticket from the budget queue
    /// so cancelled callers never stall later waiters (review 372 #2230).
    pub async fn hold(self: &Arc<Self>, priority: Priority, bytes: u64) -> Slot {
        let (ticket, given) = self.enter(priority, bytes);
        struct WaiterGuard<'a> {
            budget: &'a Arc<Budget>,
            ticket: u64,
            armed: bool,
        }
        impl Drop for WaiterGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.budget.cancel(self.ticket);
                }
            }
        }
        let mut guard = WaiterGuard { budget: self, ticket, armed: true };
        let slot = given.await;
        guard.armed = false;
        slot
    }

    /// Moves the request of `ticket`, if it waits behind demand, up to it.
    pub(super) fn promote(self: &Arc<Self>, ticket: u64) {
        let mut queues = self.queues.lock().unwrap();
        let ahead = &mut queues.waiting[Priority::Ahead as usize];
        if let Some(at) = ahead.iter().position(|waiter| waiter.ticket == ticket) {
            let mut waiter = ahead.remove(at).unwrap();
            // Attribute any queue time accrued while Ahead to Ahead, and only count Demand wait
            // if the promoted waiter still cannot be admitted immediately under Demand's limits.
            if let Some(entered) = waiter.entered_at.take() {
                let p = Priority::Ahead as usize;
                queues.wait_events[p] = queues.wait_events[p].saturating_add(1);
                queues.wait_ns[p] =
                    queues.wait_ns[p].saturating_add(entered.elapsed().as_nanos() as u64);
            }
            queues.promotions = queues.promotions.saturating_add(1);
            queues.waiting[Priority::Demand as usize].push_back(waiter);
            self.admit(&mut queues);
            if let Some(still_waiting) = queues.waiting[Priority::Demand as usize].back_mut()
                && still_waiting.ticket == ticket
            {
                still_waiting.entered_at = Some(Instant::now());
            }
        }
    }

    /// Removes a queued waiter (`ticket`) whose callers all gave up so it leaves the queue
    /// immediately (TASK-542, board 2480).
    pub(super) fn cancel(self: &Arc<Self>, ticket: u64) {
        let mut queues = self.queues.lock().unwrap();
        for p in 0..queues.waiting.len() {
            if let Some(at) = queues.waiting[p].iter().position(|waiter| waiter.ticket == ticket) {
                let waiter = queues.waiting[p].remove(at).unwrap();
                if let Some(entered) = waiter.entered_at {
                    queues.wait_events[p] = queues.wait_events[p].saturating_add(1);
                    queues.wait_ns[p] =
                        queues.wait_ns[p].saturating_add(entered.elapsed().as_nanos() as u64);
                }
                self.admit(&mut queues);
                return;
            }
        }
    }

    pub(super) fn grant(self: &Arc<Self>, queues: &mut Queues, priority: Priority, waiter: Waiter) {
        let bytes = waiter.bytes;
        queues.charge(priority, bytes);
        let slot = Slot { budget: Some(self.clone()), bytes, priority };
        // Its reader gave up: its place goes to the next.
        if let Err(mut slot) = waiter.go.send(slot) {
            slot.budget = None;
            queues.release(slot.priority, slot.bytes);
        } else if let Some(at) = waiter.entered_at {
            let p = priority as usize;
            queues.wait_events[p] = queues.wait_events[p].saturating_add(1);
            queues.wait_ns[p] = queues.wait_ns[p].saturating_add(at.elapsed().as_nanos() as u64);
        }
    }

    /// Lets the requests waiting first go, as far as the limits and [`AheadLimits`] QoS headroom
    /// allow (board 15557).
    pub(super) fn admit(self: &Arc<Self>, queues: &mut Queues) {
        // 1. Foreground Demand goes first, up to the full budget.
        while let Some(front) = queues.waiting[Priority::Demand as usize].front() {
            let bytes = front.bytes;
            let fits = queues.requests < self.limits.requests
                && queues.bytes.saturating_add(bytes) <= self.limits.bytes;
            if queues.requests > 0 && !fits {
                return;
            }
            let waiter = queues.waiting[Priority::Demand as usize].pop_front().unwrap();
            self.grant(queues, Priority::Demand, waiter);
        }
        // 2. Background Ahead goes only when no Demand waits, bounded by `AheadLimits` so
        //    foreground Demand retains reserved headroom and throttles Ahead while active.
        //    While `demand_requests > 0`, an oversized Ahead waiter (e.g. a 16 MiB whole-object
        //    GET that exceeds the 8 MiB under-demand cap) cannot fit until demand drains, so scan
        //    past oversized waiters to admit smaller eligible Ahead requests (review 372 #2234);
        //    when idle (`demand_requests == 0`), strict FIFO prevents starving large waiters.
        loop {
            let ahead_queue = &mut queues.waiting[Priority::Ahead as usize];
            if ahead_queue.is_empty() {
                return;
            }
            let next_idx = if queues.demand_requests > 0 {
                if queues.ahead_requests >= self.ahead.under_demand_requests
                    || queues.requests >= self.limits.requests
                {
                    return;
                }
                let mut chosen = None;
                for (i, waiter) in ahead_queue.iter().enumerate() {
                    let b = waiter.bytes;
                    let fits_total = queues.bytes.saturating_add(b) <= self.limits.bytes;
                    let fits_under_demand =
                        queues.ahead_bytes.saturating_add(b) <= self.ahead.under_demand_bytes;
                    if fits_total && fits_under_demand {
                        chosen = Some(i);
                        break;
                    }
                    // Preserve FIFO among waiters that could fit under demand once current Ahead
                    // bytes drain; only skip past waiters intrinsically larger than the cap.
                    if b <= self.ahead.under_demand_bytes {
                        break;
                    }
                }
                chosen
            } else {
                let bytes = ahead_queue.front().unwrap().bytes;
                let fits_total = queues.requests < self.limits.requests
                    && queues.bytes.saturating_add(bytes) <= self.limits.bytes;
                let fits_idle = queues.requests < self.ahead.idle_requests
                    && queues.bytes.saturating_add(bytes) <= self.ahead.idle_bytes;
                let alone = queues.requests == 0 && self.ahead.idle_requests > 0;
                ((fits_total && fits_idle) || alone).then_some(0)
            };
            let Some(idx) = next_idx else {
                return;
            };
            let waiter = ahead_queue.remove(idx).unwrap();
            self.grant(queues, Priority::Ahead, waiter);
        }
    }
}

impl std::fmt::Debug for Budgets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::One(budget) => f.debug_tuple("One").field(&budget.limits()).finish(),
            Self::PerBucket(per) => f.debug_tuple("PerBucket").field(&per.0).finish(),
        }
    }
}
