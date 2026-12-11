// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A host's reads of extents from a bucket (doc-7, Reading): by whole [`PART`]s of objects, each
//! a GET of its stored bytes, which the object's table says where are, checked against its CRC
//! and decompressed; one GET for a part however many reads want it at once; GETs in flight
//! bounded in number and bytes, by a [`Budget`] a host's fetchers share, where reads waiting for
//! their data go before read-ahead. An extent is read where its cell names it, or not at all: the
//! collector moves nothing (doc-27). Every read of an extent's data is a fetcher's: a host's, or
//! one of its own ([`read`]).
//!
//! A host's fetcher keeps the parts it fetches in the host's cache, as stored, and those it
//! fetched last in memory too, as fetched, which the first read that wants one unpacks: a part
//! read ahead is unpacked once, by the read it was read ahead of, not read back from the cache and
//! unpacked again (TASK-92.21). What its fetchers keep in memory, those parts and objects' tails,
//! and the GETs in flight, the host's fetchers share ([`Memory`]), as they share its budget and its
//! cache: they keep each once, and send one GET of each, however many of the host's cells read
//! it, as the forks of one base read its parts, and within bounds that hold for the host, however
//! many cells it serves.
//!
//! A checkpoint's extents are looked up a block at a time ([`Fetcher::lookup`]): its tail holds its
//! table, which says where the block that would hold an extent's entry is, read by the parts it is
//! in, as extents' data is (doc-7, Checkpoints).
//!
//! An extent is read where the footer of the object at its key says it is, not where the reader's
//! index does: keys of segments name no writer, so a writer taken over, its create landing late,
//! can create an object at a key the collector deleted, holding extents of its own. Neither CRCs
//! nor keys tell such an object from the one deleted; its footer, which names what it holds, does,
//! and an object that holds no longer what a reader's index says is read as one gone: lost there,
//! as its cell's writer may have relocated the extent since (doc-27). The footer and the table are
//! tied to one version of an object by their CRCs, which the trailer and the table hold, and the
//! parts by theirs, which the table holds.
//!
//! cladefs: what a host's fetchers keep, they keep as stored, encrypted, as a reader holding no key
//! reads it, and open with the keys of every cell the host serves ([`Memory::keys`],
//! `keys::HostRing`, TASK-411.3): an object's tail is opened, its MACs checked, once the host holds
//! its key, and a part unpacked by the tail so opened; a part encrypted under a key the host
//! doesn't hold yet is unread ([`Error::NoKey`]), and read once it does. An object in the clear is
//! corrupt (TASK-411.28); and an extent's own object whose footer names another extent than its
//! key is no object of its.

use crate::Error;
use crate::bucket::{self, Bucket, ByteRange};
use crate::cache::Cache;
use crate::checkpoint::Table;
use crate::keys::{self, HostRing};
use crate::layout::{self, Footer, Kind, Location, PART};
use crate::lru::LruMap;
use crate::object::{self, TAIL};
use crate::peer::{Peer, Peers};
use crate::trace::{self, Source};
use extent_device::ExtentId;
use futures::channel::oneshot;
use futures::future::{BoxFuture, FutureExt as _, Shared};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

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
    fn add(&mut self, other: Self) {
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

/// Summary of parts and bytes hydrated into [`Cache`] by [`Fetcher::hydrate_object`] or
/// [`Fetcher::fetch_ahead_range`] (board 15561, board 15562).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hydrated {
    /// Parts newly written into the part cache (bucket + peer combined).
    pub parts: u64,
    /// Stored bytes of those newly cached parts (bucket + peer combined).
    pub bytes: u64,
    /// Bucket GETs issued by this call (excluding coalesced waiters).
    pub gets: u64,
    /// Subset of `parts` fetched from warm/remote peers (`Source::Peer`) rather than local bucket GETs.
    pub peer_parts: u64,
    /// Stored bytes of `peer_parts`.
    pub peer_bytes: u64,
}

/// Result of [`Fetcher::read_sourced`]: unpacked bytes together with how many uncompressed bytes
/// missed all local/peer caches and were fetched from `Source::Bucket` (board 15562).
#[derive(Clone, Debug)]
pub struct ReadBytes {
    pub bytes: Vec<u8>,
    /// Uncompressed bytes of constituent parts whose backing source was `Source::Bucket` (never
    /// `Source::Peer`, `Source::PartCache`, or `Source::Memory`), computed unconditionally
    /// regardless of whether OTel tracing is enabled.
    pub bucket_bytes: u64,
    /// Farthest [`Source`] consulted across the parts of this read.
    pub source: Option<Source>,
}

/// Zero-copy view of a byte subrange within a cached [`PartBytes`] buffer (board 15886).
#[derive(Clone)]
pub struct PartSlice {
    bytes: PartBytes,
    range: Range<usize>,
}

impl PartSlice {
    fn new(bytes: PartBytes, range: Range<usize>) -> Self {
        assert!(
            range.start <= range.end && range.end <= bytes.len(),
            "PartSlice range {range:?} out of bounds for {} bytes",
            bytes.len()
        );
        Self { bytes, range }
    }
}

impl std::ops::Deref for PartSlice {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[self.range.clone()]
    }
}

impl AsRef<[u8]> for PartSlice {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl std::fmt::Debug for PartSlice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartSlice").field("len", &self.len()).finish()
    }
}

/// Zero-copy sequence of unpacked part slices returned by [`Fetcher::read_chunks`],
/// [`Fetcher::read_sourced_chunks`], and [`Fetcher::read_local_cached_chunks`] (board 15886).
///
/// Holding [`PartSlice`] handles directly avoids allocating and copying a separate `Vec<u8>`
/// per read, keeping cold Zstd bucket reads under default 64 MiB `Memory` well within the
/// 2 MiB/MiB allocation budget while still allowing `PartMemory::take_spare_buf` to reclaim
/// buffers once callers drop the returned handle.
#[derive(Clone, Default)]
pub struct ReadChunks {
    slices: Vec<PartSlice>,
    len: usize,
}

impl ReadChunks {
    fn from_slices(slices: Vec<PartSlice>, len: usize) -> Self {
        Self { slices, len }
    }

    /// Wraps an already-owned `Vec<u8>` without copying or reallocating its buffer.
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        if len == 0 {
            return Self::default();
        }
        let held = bytes.capacity() as u64;
        let part = PartBytes::from_owned(Arc::new(bytes), held);
        Self { slices: vec![PartSlice::new(part, 0..len)], len }
    }

    /// Total number of bytes across all slices.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether these chunks contain zero bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Ordered zero-copy byte slices covering this read.
    pub fn slices(&self) -> &[PartSlice] {
        &self.slices
    }

    /// Copies up to `dst.len()` bytes from these slices into `dst`, returning the number of bytes
    /// copied.
    pub fn copy_into(&self, dst: &mut [u8]) -> usize {
        let mut pos = 0usize;
        for slice in &self.slices {
            let avail = dst.len().saturating_sub(pos);
            if avail == 0 {
                break;
            }
            let n = slice.len().min(avail);
            dst[pos..pos + n].copy_from_slice(&slice[..n]);
            pos += n;
        }
        pos
    }

    /// Materializes the slices into a single contiguous `Vec<u8>`.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len);
        for slice in &self.slices {
            out.extend_from_slice(slice);
        }
        out
    }

    /// Compares the byte sequence against `other` without allocating.
    pub fn equals_slice(&self, other: &[u8]) -> bool {
        if self.len != other.len() {
            return false;
        }
        let mut pos = 0usize;
        for slice in &self.slices {
            let n = slice.len();
            if &**slice != &other[pos..pos + n] {
                return false;
            }
            pos += n;
        }
        true
    }
}

impl std::fmt::Debug for ReadChunks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadChunks")
            .field("len", &self.len)
            .field("slices", &self.slices.len())
            .finish()
    }
}

impl PartialEq<[u8]> for ReadChunks {
    fn eq(&self, other: &[u8]) -> bool {
        self.equals_slice(other)
    }
}

impl PartialEq<&[u8]> for ReadChunks {
    fn eq(&self, other: &&[u8]) -> bool {
        self.equals_slice(other)
    }
}

impl PartialEq<Vec<u8>> for ReadChunks {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.equals_slice(other)
    }
}

impl From<Vec<u8>> for ReadChunks {
    fn from(bytes: Vec<u8>) -> Self {
        Self::from_vec(bytes)
    }
}

/// Result of [`Fetcher::read_sourced_chunks`]: zero-copy unpacked [`ReadChunks`] together with
/// `Source::Bucket` miss bytes and farthest [`Source`] (board 15562, board 15886).
#[derive(Clone, Debug)]
pub struct ReadSourcedChunks {
    pub chunks: ReadChunks,
    pub bucket_bytes: u64,
    pub source: Option<Source>,
}

/// The bytes of `extent`, at `location` in `bucket`, read once, by a fetcher of its own that keeps
/// nothing and bounds no GET: a ranged read of its object's tail, and of each part it is in,
/// checked and decompressed. A host reads through its [`Fetcher`], which keeps the parts it
/// fetches, under its budget. cladefs: holding `keys`, its cell's ring: every object's data is
/// encrypted (TASK-411.28).
pub async fn read<B: Bucket>(
    bucket: &Arc<B>,
    keys: &Arc<keys::Ring>,
    extent: ExtentId,
    location: &Location,
) -> Result<Vec<u8>, Error> {
    let memory = Memory::new();
    let _held = memory.keys().hold(keys.clone());
    let fetcher = Fetcher::new(bucket.clone(), Budget::new(Limits::UNBOUNDED), memory, None);
    fetcher.read(extent, location, 0, location.len, Priority::Demand).await
}

/// Requests in flight, and those waiting to go, demand first, each in the order it came: a host's
/// GETs, which hold the parts they fetch, or the PUTs its writers upload objects with, which hold
/// the objects' bytes ([`Writer::uploading_within`](crate::Writer::uploading_within)).
pub struct Budget {
    limits: Limits,
    ahead: AheadLimits,
    queues: Mutex<Queues>,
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
struct Queues {
    requests: usize,
    bytes: u64,
    /// Foreground [`Priority::Demand`] requests and bytes currently in flight (board 15557, 15591).
    demand_requests: usize,
    demand_bytes: u64,
    /// Background [`Priority::Ahead`] requests and bytes currently in flight (board 15557).
    ahead_requests: usize,
    ahead_bytes: u64,
    /// Number of requests that had to wait in queue before admission, by [`Priority`] (board 15591).
    wait_events: [u64; 2],
    /// Cumulative nanoseconds spent waiting in queue before admission, by [`Priority`] (board 15591).
    wait_ns: [u64; 2],
    /// Queued `Ahead` waiters promoted to `Demand` (board 15591).
    promotions: u64,
    /// cladefs: the most bytes in flight at once (TASK-317).
    peak: u64,
    tickets: u64,
    /// By [`Priority`].
    waiting: [VecDeque<Waiter>; 2],
}

struct Waiter {
    ticket: u64,
    bytes: u64,
    /// Timestamp stamped only if the waiter actually queued past immediate admission (board 15591).
    entered_at: Option<Instant>,
    go: oneshot::Sender<Slot>,
}

/// A request's place in its budget, given up when it is dropped.
pub struct Slot {
    budget: Option<Arc<Budget>>,
    bytes: u64,
    priority: Priority,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(budget) = self.budget.take() {
            let mut queues = budget.queues.lock().unwrap();
            queues.requests -= 1;
            queues.bytes -= self.bytes;
            match self.priority {
                Priority::Demand => {
                    queues.demand_requests -= 1;
                    queues.demand_bytes -= self.bytes;
                }
                Priority::Ahead => {
                    queues.ahead_requests -= 1;
                    queues.ahead_bytes -= self.bytes;
                }
            }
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
        Arc::new(Self { limits, ahead, queues: Mutex::default() })
    }

    /// What it lets go at once.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Background [`Priority::Ahead`] sub-limits enforced by this budget (board 15557).
    pub fn ahead_limits(&self) -> AheadLimits {
        self.ahead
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
    fn promote(self: &Arc<Self>, ticket: u64) {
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
    fn cancel(self: &Arc<Self>, ticket: u64) {
        let mut queues = self.queues.lock().unwrap();
        for queue in &mut queues.waiting {
            if let Some(at) = queue.iter().position(|waiter| waiter.ticket == ticket) {
                queue.remove(at);
                self.admit(&mut queues);
                return;
            }
        }
    }

    /// Lets the requests waiting first go, as far as the limits and [`AheadLimits`] QoS headroom
    /// allow (board 15557).
    fn admit(self: &Arc<Self>, queues: &mut Queues) {
        // 1. Foreground Demand goes first, up to the full budget.
        while let Some(front) = queues.waiting[Priority::Demand as usize].front() {
            let bytes = front.bytes;
            let fits = queues.requests < self.limits.requests
                && queues.bytes.saturating_add(bytes) <= self.limits.bytes;
            if queues.requests > 0 && !fits {
                return;
            }
            let waiter = queues.waiting[Priority::Demand as usize].pop_front().unwrap();
            queues.requests += 1;
            queues.bytes += bytes;
            queues.demand_requests += 1;
            queues.demand_bytes += bytes;
            queues.peak = queues.peak.max(queues.bytes);
            let slot = Slot { budget: Some(self.clone()), bytes, priority: Priority::Demand };
            // Its reader gave up: its place goes to the next.
            if let Err(mut slot) = waiter.go.send(slot) {
                slot.budget = None;
                queues.requests -= 1;
                queues.bytes -= bytes;
                queues.demand_requests -= 1;
                queues.demand_bytes -= bytes;
            } else if let Some(at) = waiter.entered_at {
                let p = Priority::Demand as usize;
                queues.wait_events[p] = queues.wait_events[p].saturating_add(1);
                queues.wait_ns[p] =
                    queues.wait_ns[p].saturating_add(at.elapsed().as_nanos() as u64);
            }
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
            let bytes = waiter.bytes;
            queues.requests += 1;
            queues.bytes += bytes;
            queues.ahead_requests += 1;
            queues.ahead_bytes += bytes;
            queues.peak = queues.peak.max(queues.bytes);
            let slot = Slot { budget: Some(self.clone()), bytes, priority: Priority::Ahead };
            if let Err(mut slot) = waiter.go.send(slot) {
                slot.budget = None;
                queues.requests -= 1;
                queues.bytes -= bytes;
                queues.ahead_requests -= 1;
                queues.ahead_bytes -= bytes;
            } else if let Some(at) = waiter.entered_at {
                let p = Priority::Ahead as usize;
                queues.wait_events[p] = queues.wait_events[p].saturating_add(1);
                queues.wait_ns[p] =
                    queues.wait_ns[p].saturating_add(at.elapsed().as_nanos() as u64);
            }
        }
    }
}

/// An object's frame, where its parts are stored, and where in its data each extent it holds is,
/// as its footer says, or, a checkpoint's, its table: its tail. cladefs: as read, by a reader
/// holding no key, which a peer's asking goes by; and opened under the host's keys once they hold
/// its key (TASK-411.3).
#[derive(Debug)]
struct Tail {
    raw: object::Tail,
    /// Its parts as a reader holding its key reads them, its MACs checked: once the host holds it.
    opened: OnceLock<extent_frame::Parts>,
    /// Each extent's offset in its data, and its length.
    extents: HashMap<ExtentId, (u64, u64)>,
    /// A checkpoint's table, which its footer is.
    table: Option<Table>,
}

impl Tail {
    /// The tail of the object at `key`, as read, `tail`: a segment's footer names the extents
    /// sealed in it; an extent stored on its own is its
    /// object's whole data, which its key names; a checkpoint's footer is its table. Other objects
    /// hold no extents. cladefs: an extent's footer names it: one naming another is refused, a
    /// whole object copied to another key (TASK-411.3).
    fn of(key: &str, tail: object::Tail) -> Result<Self, Error> {
        let parts = &tail.parts;
        let footer = tail.footer();
        let (extents, table) = match layout::kind(key) {
            // cladefs: and those of the commit it goes on with, sealed in it too (TASK-92.41).
            Kind::Segment { .. } => {
                let decoded = Footer::decode(footer, layout::FORMAT)?;
                decoded
                    .validate_runs_within(parts.frame.data_len)
                    .map_err(|err| Error::Corrupt(format!("{key}: {err}")))?;
                let mut extents = HashMap::new();
                for &(extent, offset, len) in decoded.contents.runs() {
                    extents.insert(extent, (offset, len));
                }
                (extents, None)
            }
            Kind::Extent { cell, sequence, .. } => {
                let extent = ExtentId::new(cell.id, sequence);
                let named = layout::decode_own_extent_footer(footer)?;
                if named != extent {
                    return Err(Error::Corrupt(format!("{key} holds extent {named:?}")));
                }
                (HashMap::from([(extent, (0, parts.frame.data_len))]), None)
            }
            Kind::Checkpoint { .. } => (HashMap::new(), Some(Table::decode(footer)?)),
            _ => (HashMap::new(), None),
        };
        Ok(Self { raw: tail, opened: OnceLock::new(), extents, table })
    }

    /// Where its parts are stored, as read.
    fn parts(&self) -> &extent_frame::Parts {
        &self.raw.parts
    }

    /// Part `part` of the object at `key`, as read: where it is stored, and how long it is
    /// unpacked.
    fn part(&self, key: &str, part: u64) -> Result<extent_frame::Part, Error> {
        part_of(self.parts(), key, part)
    }

    /// cladefs: its parts, as a reader holding `ring`, the host's keys now, reads them: opened, its
    /// table and footer checked against their MACs, under its key if `ring` holds it, and kept so;
    /// as read otherwise, an encrypted one's unread. Refused if it is authenticated under a key it
    /// doesn't hold, and `ring` holds the object's cell encrypted (TASK-411.3).
    fn opened(&self, ring: &HostRing, key: &str) -> Result<Cow<'_, extent_frame::Parts>, Error> {
        if let Some(opened) = self.opened.get() {
            return Ok(Cow::Borrowed(opened));
        }
        let ring = ring.ring();
        let parts = self.raw.open(&keys::of_key(&ring, key))?;
        match parts.opens() {
            true => Ok(Cow::Borrowed(self.opened.get_or_init(|| parts))),
            false => Ok(Cow::Owned(parts)),
        }
    }

    /// About the bytes it takes in memory: where its parts are stored, where its extents are, and
    /// a checkpoint's table, which takes about what its footer does as read.
    fn size(&self) -> u64 {
        use std::mem::size_of;
        // A map's entries, and a byte of control each, in a table an eighth larger than they fill.
        let extents = self.extents.capacity() * (size_of::<(ExtentId, (u64, u64))>() + 1) * 8 / 7;
        // cladefs: as read, and opened, and its bytes as read (TASK-411.3).
        let parts = 2 * self.parts().stored.capacity() * size_of::<extent_frame::Stored>();
        let table = self.table.as_ref().map_or(0, |_| self.parts().frame.footer_len as usize);
        (size_of::<Self>() + extents + parts + table + self.raw.bytes.len()) as u64
    }
}

/// Part `part` of `parts`, the object at `key`'s: where it is stored, how long it is unpacked, and
/// how it is opened.
fn part_of(parts: &extent_frame::Parts, key: &str, part: u64) -> Result<extent_frame::Part, Error> {
    (parts.part(part)).map_err(|_| Error::Corrupt(format!("part {part} of {key}, past its end")))
}

/// What a host's fetchers keep in memory, which they share, as they share its budget and its
/// cache: objects' tails, and the parts fetched/unpacked last, each kept once for the host however
/// many of its cells read it, within bounds that hold for the host, not for each cell (TASK-92.21,
/// TASK-92.22, board 6026); and the GETs of parts in flight, which the reads of all of them that
/// want a part while its GET is in flight share (TASK-92.43).
pub struct Memory {
    tails: Mutex<Tails>,
    recent: Arc<PartMemory>,
    parts: Mutex<Parts>,
    /// Whole-object hydration flights in progress, keyed by object key (board 15561).
    hydrating: Mutex<HashMap<String, HydratingFlight>>,
    /// Coalesced fallback stored-byte GETs for late peer callers that joined an already-unpacking
    /// flight whose stored bytes were not kept in `PartCache` (review 372 #2233).
    stored_fallbacks: Mutex<HashMap<(String, u64), (usize, Flight<Option<Arc<[u8]>>>)>>,
    /// cladefs: the keys of the cells the host serves, which what it keeps is opened with
    /// (TASK-411.3).
    keys: Arc<HostRing>,
    /// cladefs: where the host's fetchers found the parts and tails they fetched.
    fetches: Fetches,
}

impl Default for Memory {
    fn default() -> Self {
        Self::of(PartMemory::new(RECENT))
    }
}

/// cladefs: where a host's fetchers found the parts and the tails they fetched, since its start,
/// for its cells' reads and its peers' alike, each counted once however many reads shared it: of
/// each [`Source`], how many parts and their stored bytes, and how many tails. A part kept in memory
/// counts as one read found it there; a read joining another's fetch in flight counts nothing. A
/// tail counts only as read from the part cache or the bucket, never kept in memory, which every
/// read of an object finds; and by no bytes: one from the bucket may take two GETs, of more than it
/// keeps.
#[derive(Default)]
struct Fetches {
    parts: [Counter; 4],
    /// Parts found by `(source, priority)` (board 15591).
    parts_by_priority: [[AtomicU64; 2]; 4],
    tails: [AtomicU64; 4],
    /// Bucket GETs issued by [`BucketGetKind`] and their downloaded byte totals (board 15591).
    bucket_gets: [Counter; 4],
    /// Callers that coalesced onto an existing in-flight fetch by [`CoalescedKind`] (board 15591).
    coalesced: [AtomicU64; 4],
}

#[derive(Default)]
struct Counter {
    count: AtomicU64,
    bytes: AtomicU64,
}

impl Counter {
    fn add(&self, bytes: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn load(&self) -> Tally {
        Tally {
            count: self.count.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
        }
    }
}

/// The place of `source` among counts kept one for each [`Source`].
fn at(source: Source) -> usize {
    source as usize - 1
}

/// cladefs: how many parts or tails a host's fetchers found at a [`Source`], and their stored bytes
/// ([`Memory::fetches`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// How many.
    pub count: u64,
    /// Their stored bytes, as the bucket holds them.
    pub bytes: u64,
}

/// cladefs: where a host's fetchers found the parts and tails they fetched ([`Memory::fetches`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FetchCounts {
    parts: [Tally; 4],
    parts_by_priority: [[u64; 2]; 4],
    tails: [u64; 4],
    bucket_gets: [Tally; 4],
    coalesced: [u64; 4],
}

impl FetchCounts {
    /// The parts found at `source`.
    pub fn parts(&self, source: Source) -> Tally {
        self.parts[at(source)]
    }

    /// The parts found at `source` for requests of `priority` (board 15591).
    pub fn parts_by_priority(&self, source: Source, priority: Priority) -> u64 {
        self.parts_by_priority[at(source)][priority as usize]
    }

    /// The tails read from `source`: none in memory, as those are not counted.
    pub fn tails(&self, source: Source) -> u64 {
        self.tails[at(source)]
    }

    /// Bucket GETs issued of `kind` and their total downloaded bytes (board 15591).
    pub fn bucket_gets(&self, kind: BucketGetKind) -> Tally {
        self.bucket_gets[kind as usize]
    }

    /// Callers coalesced onto an in-flight fetch of `kind` (board 15591).
    pub fn coalesced(&self, kind: CoalescedKind) -> u64 {
        self.coalesced[kind as usize]
    }
}

impl Memory {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// A fetcher memory sharing `recent` with local framed part unpacking (board 6026).
    pub fn with_parts(recent: Arc<PartMemory>) -> Arc<Self> {
        Arc::new(Self::of(recent))
    }

    /// A fetcher memory keeping parts in `recent`.
    fn of(recent: Arc<PartMemory>) -> Self {
        Self {
            tails: Mutex::default(),
            recent,
            parts: Mutex::default(),
            hydrating: Mutex::default(),
            stored_fallbacks: Mutex::default(),
            keys: Arc::default(),
            fetches: Fetches::default(),
        }
    }

    /// cladefs: where the host's fetchers found the parts and tails they fetched, since its start
    /// ([`Fetches`]).
    pub fn fetches(&self) -> FetchCounts {
        let Fetches { parts, parts_by_priority, tails, bucket_gets, coalesced } = &self.fetches;
        FetchCounts {
            parts: std::array::from_fn(|at| parts[at].load()),
            parts_by_priority: std::array::from_fn(|s| {
                std::array::from_fn(|p| parts_by_priority[s][p].load(Ordering::Relaxed))
            }),
            tails: std::array::from_fn(|at| tails[at].load(Ordering::Relaxed)),
            bucket_gets: std::array::from_fn(|k| bucket_gets[k].load()),
            coalesced: std::array::from_fn(|k| coalesced[k].load(Ordering::Relaxed)),
        }
    }

    /// cladefs: counts a part of `bytes` stored bytes found at `source` for `priority`.
    fn found_part(&self, source: Source, bytes: u64, priority: Priority) {
        trace::note(Some(source));
        let idx = at(source);
        self.fetches.parts[idx].add(bytes);
        self.fetches.parts_by_priority[idx][priority as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Records a bucket GET of `kind` returning `bytes` (board 15591).
    fn record_bucket_get(&self, kind: BucketGetKind, bytes: u64) {
        self.fetches.bucket_gets[kind as usize].add(bytes);
    }

    /// Records a caller coalescing onto an existing in-flight fetch (board 15591).
    fn record_coalesced(&self, kind: CoalescedKind) {
        self.fetches.coalesced[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// cladefs: counts a tail read from `source`.
    fn found_tail(&self, source: Source) {
        self.fetches.tails[at(source)].fetch_add(1, Ordering::Relaxed);
    }

    /// Cumulative `(unpacked, stored)` evictions from the host's `PartMemory` LRU (board 15591).
    pub fn recent_evictions(&self) -> (u64, u64) {
        self.recent.evictions()
    }

    /// Bytes held in cached object tails.
    pub fn tails_bytes(&self) -> u64 {
        self.tails.lock().unwrap().bytes
    }

    /// Evicts cached object tails least-recently-used first down to `target` bytes, returning the
    /// bytes still held.
    pub fn evict_tails_to(&self, target: u64) -> u64 {
        let mut tails = self.tails.lock().unwrap();
        tails.evict_to(target);
        tails.bytes
    }

    /// Bytes held in the unified recent/unpacked part cache.
    pub fn recent_bytes(&self) -> u64 {
        self.recent.bytes()
    }

    /// Peak bytes held in the unified recent/unpacked part cache.
    pub fn recent_peak(&self) -> u64 {
        self.recent.peak()
    }

    /// Current byte limit of the unified recent/unpacked part cache.
    pub fn recent_limit(&self) -> u64 {
        self.recent.limit()
    }

    /// Resizes the unified recent/unpacked part cache to `limit` bytes, evicting least-recently-used
    /// entries down to `limit`, and returns the bytes still held (board 12313).
    pub fn size_recent_to(&self, limit: u64) -> u64 {
        self.recent.size_to(limit)
    }

    /// cladefs: the keys of the cells the host serves, which its cells hold theirs in as they open
    /// (`local_cell::upload`, TASK-411.3).
    pub fn keys(&self) -> &Arc<HostRing> {
        &self.keys
    }

    /// cladefs: drops what it keeps of the objects of `scope`'s cells, as a host told a tenant's
    /// KEK is revoked or destroyed, or a cell shredded, does (doc-16, Shredding; TASK-411.7): their
    /// tails, opened under keys it may hold no more, and the parts fetched last, unpacked, in the
    /// clear. Read again, they are opened under the keys the host holds then: those other cells
    /// hold, as a fork of another tenant's keeps what it inherited, and no others
    /// ([`HostRing::forget`]). GETs in flight finish as they would. Returns how many tails and
    /// parts it dropped.
    pub fn forget_kept(&self, scope: keys::Scope) -> usize {
        self.forget_kept_where(|cell| scope.covers(cell))
    }

    /// cladefs: drops cached object tails and unpacked parts for every cell matching `matches`
    /// (board 11667: scoped multi-bucket per-KMS revocation). Returns how many tails and parts it
    /// dropped.
    pub fn forget_kept_where(&self, matches: impl Fn(layout::CellId) -> bool) -> usize {
        let of = |key: &str| layout::cell_of(key).is_some_and(&matches);
        let tails = {
            let mut tails = self.tails.lock().unwrap();
            let doomed: Vec<String> = tails.kept.keys().filter(|key| of(key)).cloned().collect();
            for key in &doomed {
                tails.remove(key, None);
            }
            doomed.len()
        };
        let parts = self.recent.forget_bucket(of);
        tails + parts
    }
}

/// How many bytes of objects' tails a host's fetchers keep in memory, those used least recently
/// going first: and kept in the cache, if they keep one, from which they are read again
/// (TASK-92.22).
const TAILS: u64 = 64 << 20;

/// Objects' tails the host's fetchers keep in memory, or the reads of them in flight, by key, least
/// recently used first, and the bytes they take ([`Tail::size`]): [`TAIL`] for a read in flight,
/// which reads as many at first. None is the tail of an object gone.
#[derive(Default)]
struct Tails {
    kept: LruMap<String, KeptTail>,
    bytes: u64,
}

struct KeptTail {
    /// Which read of it it is.
    read: u64,
    size: u64,
    flight: TailState,
}

/// Policy controlling whether suffix-captured parts from a tail GET enter `PartMemory`
/// (board 16871, board 16874).
#[derive(Clone, Copy, PartialEq, Eq)]
enum TailAdmit {
    /// Background `fetch_ahead` / `fetch_ahead_range`: persist to `PartCache` only.
    None,
    /// Cold-open small-segment warm: admit into `PartMemory` only while `PartMemory` remains
    /// below half its governed limit so foreground demand entries are never evicted.
    WarmUnderHalf,
    /// Foreground `Priority::Demand` (or promoted to demand): admit into `PartMemory`.
    Demand,
}

// Only active callers own a pending GET and its budget slot.
enum TailState {
    /// Its read, its optional read-ahead budget ticket (moved up to demand if a demand reader
    /// joins, TASK-702.3), and its `PartMemory` admission policy for suffix-captured parts.
    Reading(
        futures::future::WeakShared<BoxFuture<'static, Sourced<Option<Arc<Tail>>>>>,
        Option<(Arc<Budget>, u64)>,
        TailAdmit,
    ),
    Ready(Arc<Tail>),
}

impl Tails {
    /// Returns an already-ready parsed tail for `key` from memory without starting any fetch
    /// (board 15816, review 461 #2938).
    fn ready(&mut self, key: &str) -> Option<Arc<Tail>> {
        let kept = self.kept.get_mut(key)?;
        match &kept.flight {
            TailState::Ready(tail) => Some(tail.clone()),
            TailState::Reading(..) => None,
        }
    }

    /// The read of the tail of the object at `key`, kept or in flight, if there is one: used now,
    /// and moved up to demand if it waits behind it and `priority` is demand.
    fn get(
        &mut self,
        key: &str,
        priority: Priority,
        admit: TailAdmit,
    ) -> Option<Flight<Option<Arc<Tail>>>> {
        let kept = self.kept.get_mut(key)?;
        match &mut kept.flight {
            TailState::Reading(flight, ahead, current_admit) => {
                if priority == Priority::Demand
                    && let Some((budget, ticket)) = ahead.take()
                {
                    budget.promote(ticket);
                }
                if admit == TailAdmit::Demand
                    || (admit == TailAdmit::WarmUnderHalf && *current_admit == TailAdmit::None)
                {
                    *current_admit = admit;
                }
                flight.upgrade()
            }
            TailState::Ready(tail) => {
                let kept = (Ok(Some(tail.clone())), Some(Source::Memory));
                Some(futures::future::ready(kept).boxed().shared())
            }
        }
    }

    /// The number of the next read of a tail.
    fn next_read(&mut self) -> u64 {
        self.kept.tick()
    }

    /// Keeps `flight`, read `read` of the tail of the object at `key`, now going, its place in a
    /// budget as read-ahead `ahead`, if it went so.
    fn insert(
        &mut self,
        key: &str,
        read: u64,
        flight: Flight<Option<Arc<Tail>>>,
        ahead: Option<(Arc<Budget>, u64)>,
        admit: TailAdmit,
    ) {
        self.remove(key, None);
        let flight = TailState::Reading(flight.downgrade().expect("new tail read"), ahead, admit);
        self.kept.insert(key.to_owned(), KeptTail { read, size: 0, flight });
        self.settle(key, read, TAIL);
    }

    /// Inserts an already-verified `tail` (e.g. extracted during [`Fetcher::hydrate_object`]) if
    /// no tail is already cached or in flight for `key` (board 15561).
    fn insert_ready(&mut self, key: &str, tail: Arc<Tail>, size: u64) {
        if self.kept.peek(key).is_some() {
            return;
        }
        let read = self.next_read();
        self.kept
            .insert(key.to_owned(), KeptTail { read, size: 0, flight: TailState::Ready(tail) });
        self.settle(key, read, size);
    }

    /// Read `read` of the tail of the object at `key` takes `size` bytes, unless it was dropped
    /// since: those used least recently go while they all take more than [`TAILS`].
    fn settle(&mut self, key: &str, read: u64, size: u64) {
        let Some(kept) = self.kept.peek_mut(key).filter(|kept| kept.read == read) else { return };
        self.bytes = self.bytes - kept.size + size;
        kept.size = size;
        self.evict_to(TAILS);
    }

    fn evict_to(&mut self, target: u64) {
        while self.bytes > target
            && let Some((_, dropped)) = self.kept.pop_oldest()
        {
            self.bytes -= dropped.size;
        }
    }

    /// Drops the tail of the object at `key`: if it is read `read`, if one is given.
    fn remove(&mut self, key: &str, read: Option<u64>) {
        if let Some(kept) = self.kept.peek(key)
            && read.is_none_or(|read| read == kept.read)
        {
            let kept = self.kept.remove(key).unwrap();
            self.bytes -= kept.size;
        }
    }
}

/// A GET, or what it found, which reads that come while it is in flight share; cladefs: with where
/// it went for it, which each of its readers notes as it lands ([`land`], TASK-672.2).
type Flight<T> = Shared<BoxFuture<'static, Sourced<T>>>;

/// What a flight found, and the farthest it went for it ([`trace::sourced`]).
type Sourced<T> = (Result<T, Error>, Option<Source>);

/// `read` in flight, gathering where it goes ([`trace::sourced`]), for its readers to share.
fn fly<T: Clone + 'static>(
    read: impl Future<Output = Result<T, Error>> + Send + 'static,
) -> Flight<T> {
    trace::sourced(read).boxed().shared()
}

/// What `flight` found, its reader noting where it went for it ([`trace::note`]): the reader that
/// started it and those that joined it alike, so that each read says it waited for the bucket.
async fn land<T: Clone>(flight: Flight<T>) -> Result<T, Error> {
    let (found, source) = flight.await;
    trace::note(source);
    found
}

/// A part of an object, read by its tail, with the backing [`Source`] that supplied it.
#[derive(Clone)]
enum FetchedPart {
    /// Its bytes (either stored ciphertext/compressed or already unpacked plaintext) and source.
    Data(Fetched, Source),
    /// The object is gone.
    Gone,
}

/// How many zstd-compressed bucket parts this process unpacked (decompressed) since it started
/// (board 12313): mirrors `local_cell::framed::unpacks()`.
// The process's count, every simulated host's together, as `local_cell::framed::UNPACKS` is.
static UNPACKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many zstd-compressed bucket parts this process unpacked (decompressed) since it started.
pub fn unpacks() -> u64 {
    UNPACKS.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Clone)]
enum PartBacking {
    Slice(Arc<[u8]>),
    Boxed(Arc<Box<[u8]>>),
    Owned(Arc<dyn AsRef<[u8]> + Send + Sync>),
}

/// Drop-counted byte lease shared by a [`PartBytes`] buffer and every [`PartSlice`] cloned from
/// it so [`PartMemory::bytes`] keeps charging the backing allocation until the last holder drops
/// it, even after LRU eviction removes the entry from `PartMemory` (review 505 #3194).
struct PartLease {
    counter: Arc<AtomicU64>,
    bytes: u64,
}

impl Drop for PartLease {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Unpacked part bytes kept in memory, counted by their held capacity (board 6026).
#[derive(Clone)]
pub struct PartBytes {
    bytes: PartBacking,
    held: u64,
    lease: Option<Arc<PartLease>>,
}

impl PartBytes {
    /// Wraps an `Arc<[u8]>` slice without copying.
    pub fn from_arc(bytes: Arc<[u8]>) -> Self {
        let held = bytes.len() as u64;
        Self { bytes: PartBacking::Slice(bytes), held, lease: None }
    }

    /// Wraps an owned `Box<[u8]>` without copying the slice bytes (board 12313), allowing
    /// [`PartMemory::take_spare_buf`] to reclaim and reuse the buffer on LRU eviction.
    pub fn from_box(bytes: Box<[u8]>) -> Self {
        let held = bytes.len() as u64;
        Self { bytes: PartBacking::Boxed(Arc::new(bytes)), held, lease: None }
    }

    /// Wraps an arbitrary shared byte buffer (such as an aligned direct-I/O buffer) with its held
    /// allocation capacity in bytes.
    pub fn from_owned<T: AsRef<[u8]> + Send + Sync + 'static>(bytes: Arc<T>, held: u64) -> Self {
        Self { bytes: PartBacking::Owned(bytes), held, lease: None }
    }

    /// The bytes held in memory for governor accounting.
    pub fn held(&self) -> u64 {
        self.held
    }
}

impl std::ops::Deref for PartBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match &self.bytes {
            PartBacking::Slice(bytes) => bytes,
            PartBacking::Boxed(bytes) => bytes,
            PartBacking::Owned(bytes) => (**bytes).as_ref(),
        }
    }
}

/// A part retained in a single representation (board 6026): either its stored bytes (fetched ahead
/// or for peer serving, before unpacking) or its unpacked plaintext bytes (after a demand read),
/// never both at once.
#[derive(Clone)]
enum Fetched {
    /// Stored bytes paired with the `extent_frame::Stored` descriptor whose CRC was verified when
    /// these bytes were admitted, so callers never skip CRC verification against a different tail
    /// (review 492 #3096). `as_is_lease` ensures coalesced `as_is()` readers promoting this shared
    /// `Arc<[u8]>` into [`PartBytes`] attach at most one [`PartLease`] (review 506 #3198).
    Stored {
        bytes: Arc<[u8]>,
        verified: extent_frame::Stored,
        as_is_lease: Arc<std::sync::OnceLock<Arc<PartLease>>>,
    },
    Unpacked(PartBytes),
}

/// How many bytes of parts the unified recent/unpacked part cache keeps in memory (board 6026).
pub const RECENT: u64 = 64 << 20;

/// Per-entry key/tree metadata overhead charged for small stored parts so many tiny compressed
/// parts cannot overrun [`PartMemory`]'s budget.
const STORED_ENTRY_OVERHEAD: u64 = 128;

/// Key of a part in the unified [`PartMemory`] cache (board 6026).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PartKey {
    /// A part of a local framed file: `(opening_id, part_number)`.
    Local(u64, u64),
    /// A part of a bucket object: `(object_key, part_number)`. Shared via `Arc<str>` so `LruMap`
    /// keeps one copy of the key string.
    Bucket(Arc<str>, u64),
}

impl PartKey {
    fn stored_overhead(&self) -> u64 {
        match self {
            Self::Local(_, _) => STORED_ENTRY_OVERHEAD,
            Self::Bucket(key, _) => key.len() as u64 + STORED_ENTRY_OVERHEAD,
        }
    }
}

/// Shared, governed LRU cache of recent bucket parts and unpacked local framed parts (board 6026,
/// board 12313).
///
/// Uses `std::sync::Mutex` so it is safe to lock from `Drop` (such as `local_cell::framed::Framed`)
/// without creating Shuttle schedule points (TASK-675).
pub struct PartMemory {
    kept: Mutex<Recent>,
    /// Live bytes of all unpacked [`PartBytes`] buffers accounted against this cache (both entries
    /// currently resident in `kept` and evicted buffers still pinned by outstanding [`PartSlice`]
    /// handles; review 505 #3194).
    live_unpacked: Arc<AtomicU64>,
}

impl Default for PartMemory {
    fn default() -> Self {
        Self { kept: Mutex::new(Recent::new(RECENT)), live_unpacked: Arc::new(AtomicU64::new(0)) }
    }
}

/// The process's default host's unified recent/unpacked part cache outside `madsim` (board 6026).
#[cfg(not(madsim))]
pub fn shared_parts() -> &'static Arc<PartMemory> {
    crate::Host::process().parts()
}

impl PartMemory {
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Self {
            kept: Mutex::new(Recent::new(limit)),
            live_unpacked: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Attaches a [`PartLease`] to `plain` if not already leased so `live_unpacked` charges the
    /// backing allocation once from creation until its last holder drops it (review 505 #3194).
    fn charge(&self, plain: &mut PartBytes) {
        if plain.lease.is_none() && plain.held > 0 {
            self.live_unpacked.fetch_add(plain.held, std::sync::atomic::Ordering::AcqRel);
            plain.lease = Some(Arc::new(PartLease {
                counter: Arc::clone(&self.live_unpacked),
                bytes: plain.held,
            }));
        }
    }

    fn charge_fetched(&self, fetched: &mut Fetched) {
        if let Fetched::Unpacked(plain) = fetched {
            self.charge(plain);
        }
    }

    /// Charges `plain` once, optionally inserts a clone into `kept` if `insert_at_gen` matches the
    /// current `forget_gen`, trims resident entries to `limit`, updates `peak`, and returns the
    /// leased [`PartBytes`] (review 506 #3198/#3199).
    fn admit_bucket_unpacked(
        &self,
        key: &str,
        part: u64,
        mut plain: PartBytes,
        insert_at_gen: Option<u64>,
    ) -> PartBytes {
        self.charge(&mut plain);
        let mut kept = self.kept.lock().unwrap();
        if let Some(expected_gen) = insert_at_gen
            && kept.forget_gen == expected_gen
        {
            kept.insert(PartKey::Bucket(Arc::from(key), part), Fetched::Unpacked(plain.clone()));
        }
        let limit = kept.limit;
        self.evict_locked(&mut kept, limit);
        let total = self.total_bytes(&kept);
        kept.peak = kept.peak.max(total);
        plain
    }

    /// Atomically promotes a shared [`Fetched::Stored`] `Arc<[u8]>` into a leased [`PartBytes`]
    /// for `as_is()` readers, initializing `as_is_lease` at most once and replacing/removing any
    /// matching resident `Fetched::Stored` entry under the `kept` lock so the same backing buffer
    /// is never double-charged across coalesced readers or across `stored_bytes` + `live_unpacked`
    /// (review 506 #3198).
    fn promote_stored_as_is(
        &self,
        key: &str,
        part: u64,
        bytes: Arc<[u8]>,
        as_is_lease: &Arc<std::sync::OnceLock<Arc<PartLease>>>,
        insert_at_gen: Option<u64>,
    ) -> PartBytes {
        let mut kept = self.kept.lock().unwrap();
        let held = bytes.len() as u64;
        let lease = if held > 0 {
            Some(
                as_is_lease
                    .get_or_init(|| {
                        self.live_unpacked.fetch_add(held, std::sync::atomic::Ordering::AcqRel);
                        Arc::new(PartLease {
                            counter: Arc::clone(&self.live_unpacked),
                            bytes: held,
                        })
                    })
                    .clone(),
            )
        } else {
            None
        };
        let plain = PartBytes { bytes: PartBacking::Slice(bytes), held, lease };
        let id = PartKey::Bucket(Arc::from(key), part);
        if let Some(expected_gen) = insert_at_gen
            && kept.forget_gen == expected_gen
        {
            kept.insert(id, Fetched::Unpacked(plain.clone()));
        } else if matches!(
            kept.parts.peek(&id),
            Some(Fetched::Stored { as_is_lease: existing, .. }) if Arc::ptr_eq(existing, as_is_lease)
        ) && let Some(dropped) = kept.parts.remove(&id)
        {
            kept.remove_size(&id, &dropped);
        }
        let limit = kept.limit;
        self.evict_locked(&mut kept, limit);
        let total = self.total_bytes(&kept);
        kept.peak = kept.peak.max(total);
        plain
    }

    /// Wraps `plain[range]` as a [`PartSlice`] accounted against this [`PartMemory`], copying
    /// small subranges (`< 1/4` of a `> 64 KiB` part) into a right-sized buffer so tiny reads
    /// never pin an entire 1 MiB backing buffer (review 505 #3194). Drops the temporary full-part
    /// handle before charging and trimming resident entries to `limit` (review 506 #3199).
    fn slice_part(&self, mut plain: PartBytes, range: Range<usize>) -> PartSlice {
        let slice_len = range.end.saturating_sub(range.start);
        if plain.len() > 64 * 1024 && slice_len < plain.len() / 4 {
            let mut small = PartBytes::from_box(plain[range].to_vec().into_boxed_slice());
            drop(plain);
            self.charge(&mut small);
            let mut kept = self.kept.lock().unwrap();
            let limit = kept.limit;
            self.evict_locked(&mut kept, limit);
            let total = self.total_bytes(&kept);
            kept.peak = kept.peak.max(total);
            let len = small.len();
            return PartSlice::new(small, 0..len);
        }
        if plain.lease.is_none() && plain.held > 0 {
            self.charge(&mut plain);
            let mut kept = self.kept.lock().unwrap();
            let limit = kept.limit;
            self.evict_locked(&mut kept, limit);
            let total = self.total_bytes(&kept);
            kept.peak = kept.peak.max(total);
        }
        PartSlice::new(plain, range)
    }

    fn total_bytes(&self, kept: &Recent) -> u64 {
        kept.stored_bytes
            .saturating_add(self.live_unpacked.load(std::sync::atomic::Ordering::Acquire))
    }

    fn evict_locked(&self, kept: &mut Recent, target: u64) {
        while self.total_bytes(kept) > target
            && let Some((id, dropped)) = kept.parts.pop_oldest()
        {
            kept.remove_size(&id, &dropped);
            match dropped {
                Fetched::Unpacked(_) => {
                    kept.evictions_unpacked = kept.evictions_unpacked.saturating_add(1);
                }
                Fetched::Stored { .. } => {
                    kept.evictions_stored = kept.evictions_stored.saturating_add(1);
                }
            }
            // `dropped` drops here before the next `total_bytes` check so evicting an unpinned
            // entry releases its `PartLease`, while evicting a pinned entry continues evicting
            // remaining unpinned entries until `total_bytes <= target` or the cache empties.
        }
    }

    /// Bytes currently held by cached parts and any evicted backing buffers still retained by
    /// outstanding [`PartSlice`] handles.
    pub fn bytes(&self) -> u64 {
        let kept = self.kept.lock().unwrap();
        self.total_bytes(&kept)
    }

    /// Peak bytes held by cached parts.
    pub fn peak(&self) -> u64 {
        let kept = self.kept.lock().unwrap();
        kept.peak.max(self.total_bytes(&kept))
    }

    /// Current byte limit of this cache.
    pub fn limit(&self) -> u64 {
        self.kept.lock().unwrap().limit
    }

    /// Cumulative `(unpacked, stored)` LRU evictions from this cache (board 15591).
    pub fn evictions(&self) -> (u64, u64) {
        let kept = self.kept.lock().unwrap();
        (kept.evictions_unpacked, kept.evictions_stored)
    }

    /// Updates the cache's byte limit to `limit`, evicting least-recently-used entries down to it,
    /// and returns bytes still held (board 12313).
    pub fn size_to(&self, limit: u64) -> u64 {
        let mut kept = self.kept.lock().unwrap();
        kept.limit = limit;
        self.evict_locked(&mut kept, limit);
        self.total_bytes(&kept)
    }

    /// Evicts least-recently-used parts until at most `target` bytes remain, returning bytes held.
    pub fn evict_to(&self, target: u64) -> u64 {
        let mut kept = self.kept.lock().unwrap();
        self.evict_locked(&mut kept, target);
        self.total_bytes(&kept)
    }

    /// When inserting a new `len`-byte unpacked part would exceed the cache's limit, reclaims the
    /// least-recently-used entry's `Box<[u8]>` if it is uniquely owned and has exact length `len`
    /// (board 12313). Reusing an already-faulted 1 MiB buffer avoids repeated `mmap`/`munmap` and
    /// anonymous page-fault churn when `M_MMAP_THRESHOLD == 1 MiB` without retaining idle memory.
    pub fn take_spare_buf(&self, len: usize) -> Option<Box<[u8]>> {
        let mut kept = self.kept.lock().unwrap();
        if kept.limit == 0 || self.total_bytes(&kept).saturating_add(len as u64) <= kept.limit {
            return None;
        }
        let reusable = matches!(
            kept.parts.peek_oldest(),
            Some((_, Fetched::Unpacked(PartBytes { bytes: PartBacking::Boxed(arc), .. })))
                if arc.len() == len && Arc::strong_count(arc) == 1
        );
        if !reusable {
            return None;
        }
        let (id, dropped) = kept.parts.pop_oldest()?;
        kept.remove_size(&id, &dropped);
        kept.evictions_unpacked = kept.evictions_unpacked.saturating_add(1);
        match dropped {
            Fetched::Unpacked(PartBytes { bytes: PartBacking::Boxed(arc), lease, .. }) => {
                drop(lease);
                Arc::into_inner(arc)
            }
            _ => None,
        }
    }

    /// Looks up a local framed file's unpacked part.
    pub fn get_local(&self, file: u64, part: u64) -> Option<PartBytes> {
        let mut kept = self.kept.lock().unwrap();
        match kept.parts.get(&PartKey::Local(file, part)) {
            Some(Fetched::Unpacked(bytes)) => Some(bytes.clone()),
            _ => None,
        }
    }

    /// Inserts a local framed file's unpacked part, charging the allocation before cloning it
    /// into the cache so the returned [`PartBytes`] keeps the lease even if the cache immediately
    /// evicts it under a zero-byte limit (review 506 #3198).
    pub fn put_local(&self, file: u64, part: u64, mut bytes: PartBytes) -> PartBytes {
        self.charge(&mut bytes);
        let mut kept = self.kept.lock().unwrap();
        kept.insert(PartKey::Local(file, part), Fetched::Unpacked(bytes.clone()));
        let limit = kept.limit;
        self.evict_locked(&mut kept, limit);
        let total = self.total_bytes(&kept);
        kept.peak = kept.peak.max(total);
        bytes
    }

    /// Drops all unpacked parts belonging to local framed file opening `file`.
    pub fn forget_local(&self, file: u64) {
        let mut kept = self.kept.lock().unwrap();
        let dropped =
            kept.parts.remove_range(PartKey::Local(file, 0)..=PartKey::Local(file, u64::MAX));
        drop(dropped);
    }

    fn get_bucket(&self, key: &str, part: u64) -> Option<Fetched> {
        self.kept.lock().unwrap().parts.get(&PartKey::Bucket(Arc::from(key), part)).cloned()
    }

    /// Checks whether `(key, part)` is currently in memory without modifying LRU recency
    /// (board 15557).
    fn contains_bucket(&self, key: &str, part: u64) -> bool {
        self.kept.lock().unwrap().parts.peek(&PartKey::Bucket(Arc::from(key), part)).is_some()
    }

    fn get_bucket_stored(
        &self,
        key: &str,
        part: u64,
        expected: extent_frame::Stored,
    ) -> Option<Arc<[u8]>> {
        match self.get_bucket_stored_entry(key, part, expected) {
            Some(Fetched::Stored { bytes, .. }) => Some(bytes),
            _ => None,
        }
    }

    fn get_bucket_stored_entry(
        &self,
        key: &str,
        part: u64,
        expected: extent_frame::Stored,
    ) -> Option<Fetched> {
        let mut kept = self.kept.lock().unwrap();
        match kept.parts.get(&PartKey::Bucket(Arc::from(key), part)) {
            Some(entry @ Fetched::Stored { verified, .. }) if *verified == expected => {
                Some(entry.clone())
            }
            _ => None,
        }
    }

    fn forget_gen(&self) -> u64 {
        self.kept.lock().unwrap().forget_gen
    }

    /// Inserts `fetched` only if no `forget_bucket` has run since `expected_gen` was captured
    /// (atomic under `self.kept` mutex, closing the shred/revocation re-insertion race): taken
    /// before the read that fetched it began, its GET's included (board 14751). Every part kept
    /// goes through a generation, so that none read across a forget is kept.
    fn put_bucket_at_gen(&self, key: &str, part: u64, mut fetched: Fetched, expected_gen: u64) {
        let mut kept = self.kept.lock().unwrap();
        if kept.forget_gen != expected_gen {
            return;
        }
        self.charge_fetched(&mut fetched);
        kept.insert(PartKey::Bucket(Arc::from(key), part), fetched);
        let limit = kept.limit;
        self.evict_locked(&mut kept, limit);
        let total = self.total_bytes(&kept);
        kept.peak = kept.peak.max(total);
    }

    /// Stores `fetched` if no unpacked plaintext entry already occupies `(key, part)`, and no
    /// `forget_bucket` has run since `expected_gen` ([`PartMemory::put_bucket_at_gen`]).
    fn put_bucket_if_not_unpacked(
        &self,
        key: &str,
        part: u64,
        mut fetched: Fetched,
        expected_gen: u64,
    ) {
        let mut kept = self.kept.lock().unwrap();
        if kept.forget_gen != expected_gen {
            return;
        }
        let id = PartKey::Bucket(Arc::from(key), part);
        if matches!(kept.parts.peek(&id), Some(Fetched::Unpacked(_))) {
            return;
        }
        self.charge_fetched(&mut fetched);
        kept.insert(id, fetched);
        let limit = kept.limit;
        self.evict_locked(&mut kept, limit);
        let total = self.total_bytes(&kept);
        kept.peak = kept.peak.max(total);
    }

    fn forget_bucket(&self, mut matches: impl FnMut(&str) -> bool) -> usize {
        let mut kept = self.kept.lock().unwrap();
        kept.forget_gen += 1;
        let doomed: Vec<PartKey> = kept
            .parts
            .keys()
            .filter(|k| matches!(k, PartKey::Bucket(key, _) if matches(key)))
            .cloned()
            .collect();
        let count = doomed.len();
        for id in doomed {
            if let Some(dropped) = kept.parts.remove(&id) {
                kept.remove_size(&id, &dropped);
            }
        }
        count
    }
}

/// The parts fetched or unpacked last, least recently used first, and the stored-ciphertext bytes
/// they hold (unpacked bytes are drop-counted via [`PartMemory::live_unpacked`]).
struct Recent {
    parts: LruMap<PartKey, Fetched>,
    stored_bytes: u64,
    peak: u64,
    limit: u64,
    forget_gen: u64,
    evictions_unpacked: u64,
    evictions_stored: u64,
}

impl Recent {
    fn new(limit: u64) -> Self {
        Self {
            parts: LruMap::new(),
            stored_bytes: 0,
            peak: 0,
            limit,
            forget_gen: 0,
            evictions_unpacked: 0,
            evictions_stored: 0,
        }
    }

    fn stored_size(id: &PartKey, fetched: &Fetched) -> u64 {
        match fetched {
            Fetched::Stored { bytes, .. } => bytes.len() as u64 + id.stored_overhead(),
            Fetched::Unpacked(_) => 0,
        }
    }

    fn add_size(&mut self, id: &PartKey, fetched: &Fetched) {
        self.stored_bytes += Self::stored_size(id, fetched);
    }

    fn remove_size(&mut self, id: &PartKey, fetched: &Fetched) {
        self.stored_bytes -= Self::stored_size(id, fetched);
    }

    fn insert(&mut self, id: PartKey, fetched: Fetched) {
        self.add_size(&id, &fetched);
        if let Some(replaced) = self.parts.insert(id.clone(), fetched) {
            self.remove_size(&id, &replaced);
        }
    }
}

enum FoundSourced {
    Chunks(ReadSourcedChunks),
    Gone,
}

/// An active coalesced range GET (`fetch_coalesced_run`) downloading a contiguous run of parts
/// into `PartCache`. Stored inside [`Parts`] under the same lock as `flights` so overlapping
/// `fetch_ahead_range` calls and foreground `Priority::Demand` reads coalesce onto the in-flight
/// range GET (promoting its budget ticket on demand) instead of issuing duplicate bucket GETs
/// (review 372 #2226, board 15915).
struct RangeFlight {
    done: futures::future::Shared<oneshot::Receiver<()>>,
    budget: Arc<Budget>,
    ticket: u64,
}

/// An in-flight part or coalesced range GET skipped during a `fetch_ahead_range` scan or claim so
/// the caller awaits its removal before re-checking `PartCache`, without retaining the underlying
/// `Flight` future or its budget `Slot` (board 15968, review 524 #3368-#3370).
struct SkippedInFlight {
    part: u64,
    done: futures::future::Shared<oneshot::Receiver<()>>,
}

/// The GETs of parts that reads wait for, the reads of a host's fetchers, each until its last
/// reader leaves it, together with active coalesced range-hydration parts sharing the same lock.
#[derive(Default)]
struct Parts {
    flights: HashMap<Flown, Waited>,
    range_parts: HashMap<(String, u64), RangeFlight>,
}

/// What a part's GET fetches, by which reads find it in flight: its object's key, the part's
/// number, and whether it asks the part's owner first (TASK-406.2). Local demand reads and peer
/// `stored_part` RPCs on the rendezvous owner (`asks_peer = false`) share one flight so they
/// coalesce into a single bucket GET (board 15572).
type Flown = (String, u64, bool);

impl std::fmt::Debug for Budgets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::One(budget) => f.debug_tuple("One").field(&budget.limits()).finish(),
            Self::PerBucket(per) => f.debug_tuple("PerBucket").field(&per.0).finish(),
        }
    }
}

struct Waited {
    /// The budget it enters if it must GET from the bucket, its current priority, and its ticket
    /// once entered (deferred until after any peer ask so peer RPCs never hold GET budget slots,
    /// TASK-542 / board 2480).
    budget: Arc<Budget>,
    priority: Priority,
    /// Whether any caller on this flight requires raw stored bytes (peer `stored_part`, board
    /// 15572). When true, the flight returns `Fetched::Stored` so both peer callers and local
    /// demand readers share one bucket GET.
    need_stored: bool,
    /// Whether any caller on this flight will consume unpacked plaintext immediately (`part_counted`
    /// for `read`, `read_chunks`, `read_into`, `lookup`, regardless of `Priority::Demand` vs
    /// `Priority::Ahead`). False for disk-only `fetch_ahead` and raw-ciphertext peer `stored_part`.
    want_unpacked: bool,
    /// Whether this flight should insert into the 64 MiB `PartMemory` LRU (board 15557): true for
    /// foreground demand, sequential read-ahead, and peer serving; false for bulk `fetch_ahead`
    /// (`PartCacheOnly`) unless a memory-keeping reader joins the flight.
    keep_in_memory: bool,
    /// Whether a foreground `Priority::Demand` reader has already claimed this flight for
    /// `ReadBytes::bucket_bytes` accounting so N coalesced `Demand` waiters charge the bucket
    /// miss once while a `Demand` reader promoting an in-flight `Ahead` read still records its
    /// cold bucket stall (review 372 finding 2227).
    demand_claimed: bool,
    ticket: Option<u64>,
    readers: usize,
    flight: Flight<FetchedPart>,
    /// Signaled in [`Reading::drop`] only after `parts.flights.remove` and dropping `flight` (and
    /// any held budget `Slot`), so overlap hydration observers never retain `flight`, never panic
    /// on cancelled readers, never deadlock a 1-slot budget, and never rejoin a completed failed
    /// flight before its last reader drops (review 524 #3368-#3370).
    removed: futures::future::Shared<oneshot::Receiver<()>>,
    removed_tx: Option<oneshot::Sender<()>>,
}

/// Whole-object hydration flight in progress for one object key (board 15561).
struct HydratingFlight {
    budget: Arc<Budget>,
    ticket: Option<u64>,
    readers: usize,
    flight: Flight<Hydrated>,
    /// Its whole-object GET's state as part reads see it ([`OnWire`]).
    wire: Arc<OnWire>,
}

/// What part reads of its object see of a whole-object hydration's GET, under the `hydrating`
/// lock (board 16982).
#[derive(Default)]
struct OnWire {
    /// Whether the GET is on the wire: given its place, past its recheck, its bytes coming. Only
    /// then does a part's read wait for it ([`WHOLE_WAITED_MAX`]): never behind a place in the
    /// budget, which `Ahead` waits for behind every `Demand`.
    downloading: AtomicBool,
    /// Whether a part's read waits for it, trusting its tail that the object is within the
    /// whole-GET ceiling: if the GET finds it past, the tail and the object disagree, and the
    /// hydration fails as corrupt rather than give way to range GETs that would wait for that
    /// read's flight, as it waits for them (review 1035).
    waited: AtomicBool,
}

/// The largest object, by its tail, whose whole-object GET on the wire a part's read waits for
/// rather than fetching its part beside it (board 16982): no more than a few parts' transfer.
/// Within the whole-GET ceiling too, so that the GET never gives way to range GETs, which would
/// wait for the part's own flight.
const WHOLE_WAITED_MAX: u64 = 4 * extent_frame::PART;

/// Budget byte reservation for a whole-segment hydration GET (`Priority::Ahead`, board 15561):
/// sized so at most ~2 whole-segment GETs run concurrently under the 32 MiB idle `Ahead` cap and
/// new whole-segment GETs yield immediately when foreground `Demand` is active.
const HYDRATE_BUDGET_BYTES: u64 = 16 << 20;

/// Hard upper bound on bytes buffered by a single whole-object hydration GET (review 372 #2211);
/// objects exceeding this cap fall back to bounded [`MAX_COALESCED_BYTES`] range GETs.
const MAX_WHOLE_HYDRATE_BYTES: u64 = 64 << 20;

/// Maximum contiguous byte span merged into one bounded range GET by [`Fetcher::fetch_ahead_range`]
/// (board 15561).
const MAX_COALESCED_BYTES: u64 = 8 << 20;

/// Reads extents from a bucket by parts, under a budget.
pub struct Fetcher<B: Bucket> {
    shared: Arc<Fetching<B>>,
    /// Where reads of each object stopped, and how far ahead of them parts are read.
    streams: Arc<Mutex<HashMap<String, Stream>>>,
    /// Runs read-ahead, which no read waits for.
    spawn: Option<Spawn>,
}

/// Runs a future to its end, no one waiting for it.
pub type Spawn = Arc<dyn Fn(BoxFuture<'static, ()>) + Send + Sync>;

impl<B: Bucket> Clone for Fetcher<B> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            streams: self.streams.clone(),
            spawn: self.spawn.clone(),
        }
    }
}

/// Reads of an object, as read-ahead follows them.
struct Stream {
    /// The part after the last one read.
    next: u64,
    /// How many parts are read ahead of the next.
    window: u64,
    /// The part after the last one read ahead.
    ahead: u64,
}

/// The most parts read ahead of a read.
const AHEAD: u64 = 16;

/// How many objects' reads read-ahead follows.
const STREAMS: usize = 1024;

/// What a part's GET needs.
struct Fetching<B: Bucket> {
    bucket: Arc<B>,
    budgets: Budgets,
    /// Objects' tails, or the reads of them, and, if it keeps the parts it fetches, those it
    /// fetched last, as fetched.
    memory: Arc<Memory>,
    /// Where it keeps the parts it fetches, as stored, and their objects' tails, if it does.
    cache: Option<Arc<Cache>>,
    /// cladefs: the hosts sharing its bucket, which it asks for the parts they own before the
    /// bucket, if it does (TASK-406.2).
    peers: Option<Arc<dyn Peers>>,
}

impl<B: Bucket> Fetcher<B> {
    /// Reads `bucket` under `budgets` (a budget for all, or one for each bucket: [`Budgets`]),
    /// keeping objects' tails in `memory`; and, with a `cache`, the parts it fetches there, those
    /// it fetched last in `memory` too.
    pub fn new(
        bucket: Arc<B>,
        budgets: impl Into<Budgets>,
        memory: Arc<Memory>,
        cache: Option<Arc<Cache>>,
    ) -> Self {
        let budgets = budgets.into();
        let shared = Arc::new(Fetching { bucket, budgets, memory, cache, peers: None });
        Self { shared, streams: Arc::default(), spawn: None }
    }

    /// cladefs: asks `peers`, the hosts sharing its bucket, for the parts another of them owns
    /// before the bucket (TASK-406.2, [`crate::peer`]).
    pub fn asking(mut self, peers: Arc<dyn Peers>) -> Self {
        Arc::get_mut(&mut self.shared).expect("a fetcher not cloned yet").peers = Some(peers);
        self
    }

    /// Reads ahead of reads that wait for their data, by `spawn`, into the cache: with none, it
    /// reads nothing ahead.
    pub fn reading_ahead(self, spawn: Spawn) -> Self {
        Self { spawn: Some(spawn), ..self }
    }

    /// `len` bytes at `offset` in `extent`, at `location`: as many as it holds. The object at a key
    /// holds the extent where its footer says. One there that names it not, or whose parts fail
    /// the CRCs its tail gives, is corrupt: a key names one object for good (TASK-407). One gone
    /// is [`Error::Lost`]: cladefs: its cell's writer may have relocated the extent since, which
    /// its reader looks up again (doc-27).
    pub async fn read(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
        priority: Priority,
    ) -> Result<Vec<u8>, Error> {
        Ok(self.read_sourced(extent, location, offset, len, priority).await?.bytes)
    }

    /// Zero-copy counterpart to [`Fetcher::read`] returning [`ReadChunks`] backed directly by
    /// cached [`PartBytes`] buffers (board 15886).
    pub async fn read_chunks(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
        priority: Priority,
    ) -> Result<ReadChunks, Error> {
        Ok(self.read_sourced_chunks(extent, location, offset, len, priority).await?.chunks)
    }

    /// Reads up to `len.min(dst.len() as u64)` bytes directly into `dst` without allocating an
    /// intermediate output `Vec<u8>` or temporary small-slice buffer, returning the number of
    /// bytes written (board 15886, review 506 #3201).
    pub async fn read_into(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
        priority: Priority,
        dst: &mut [u8],
    ) -> Result<usize, Error> {
        let bounded = len.min(dst.len() as u64);
        let range = offset..offset.saturating_add(bounded);
        self.located(extent, location, range, priority, |key, tail, range| async move {
            if priority == Priority::Demand && !range.is_empty() {
                self.read_ahead(&key, range.start / PART, (range.end - 1) / PART);
            }
            Ok(self
                .data_sourced_with(
                    &key,
                    &tail,
                    range,
                    priority,
                    |_, _| 0usize,
                    |written, part, slice| {
                        let n = slice.len();
                        dst[*written..*written + n].copy_from_slice(&part[slice]);
                        *written += n;
                    },
                )
                .await?
                .map(|(written, _, _, _)| written))
        })
        .await
    }

    /// Like [`Fetcher::read`], also returning how many uncompressed bytes of constituent parts
    /// missed all local/peer caches and were fetched from `Source::Bucket`, unconditionally
    /// regardless of whether OTel tracing is enabled (board 15562). Copies directly from each
    /// part into the owned `Vec<u8>` without creating escaping `PartSlice` handles or temporary
    /// small-slice buffers (review 506 #3201).
    pub async fn read_sourced(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
        priority: Priority,
    ) -> Result<ReadBytes, Error> {
        let range = offset..offset.saturating_add(len);
        self.located(extent, location, range, priority, |key, tail, range| async move {
            if priority == Priority::Demand && !range.is_empty() {
                self.read_ahead(&key, range.start / PART, (range.end - 1) / PART);
            }
            Ok(self
                .data_sourced_with(
                    &key,
                    &tail,
                    range,
                    priority,
                    |total_len, _| Vec::with_capacity(total_len),
                    |bytes, part, slice| bytes.extend_from_slice(&part[slice]),
                )
                .await?
                .map(|(bytes, bucket_bytes, source, _)| ReadBytes { bytes, bucket_bytes, source }))
        })
        .await
    }

    /// Zero-copy counterpart to [`Fetcher::read_sourced`] returning [`ReadSourcedChunks`]
    /// backed directly by cached [`PartBytes`] buffers (board 15562, board 15886).
    pub async fn read_sourced_chunks(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
        priority: Priority,
    ) -> Result<ReadSourcedChunks, Error> {
        let range = offset..offset.saturating_add(len);
        self.located(extent, location, range, priority, |key, tail, range| async move {
            if priority == Priority::Demand && !range.is_empty() {
                self.read_ahead(&key, range.start / PART, (range.end - 1) / PART);
            }
            Ok(match self.data_sourced_chunks(&key, &tail, range, priority).await? {
                FoundSourced::Chunks(read) => Some(read),
                FoundSourced::Gone => None,
            })
        })
        .await
    }

    /// Reads `len` bytes at `offset` of `extent` (at `location`) strictly from local memory or the
    /// local disk `PartCache`, with zero remote bucket or peer GETs and without triggering
    /// `Fetcher::read_ahead` (board 15816, review 461 #2938). Returns `Ok(None)` if the object's
    /// tail or any required part is not locally cached (e.g., concurrently evicted).
    ///
    /// Streams each decoded part directly into the owned output `Vec<u8>` and drops its
    /// [`PartBytes`] handle before decoding the next part so [`PartMemory::take_spare_buf`] can
    /// recycle buffers across multi-part reads even under a 1-part `PartMemory` (review 505 #3195).
    pub async fn read_local_cached(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
    ) -> Result<Option<Vec<u8>>, Error> {
        let found = self
            .read_local_cached_with(
                extent,
                location,
                offset,
                len,
                |total_len, _| Vec::with_capacity(total_len),
                |bytes, plain, range| {
                    bytes.extend_from_slice(&plain[range]);
                },
            )
            .await?;
        Ok(found.map(|(bytes, _)| bytes))
    }

    /// Zero-copy counterpart to [`Fetcher::read_local_cached`] returning [`ReadChunks`] backed
    /// directly by cached [`PartBytes`] buffers (board 15816, board 15886).
    pub async fn read_local_cached_chunks(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
    ) -> Result<Option<ReadChunks>, Error> {
        let found = self
            .read_local_cached_with(
                extent,
                location,
                offset,
                len,
                |_, part_count| Vec::with_capacity(part_count),
                |slices, plain, range| {
                    slices.push(self.shared.memory.recent.slice_part(plain, range));
                },
            )
            .await?;
        Ok(found.map(|(slices, written)| ReadChunks::from_slices(slices, written)))
    }

    async fn read_local_cached_with<Acc>(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
        init: impl FnOnce(usize, usize) -> Acc,
        mut on_slice: impl FnMut(&mut Acc, PartBytes, Range<usize>),
    ) -> Result<Option<(Acc, usize)>, Error> {
        let key = &location.key;
        let tail = {
            let mut tails = self.shared.memory.tails.lock().unwrap();
            tails.ready(key)
        };
        let tail = match tail {
            Some(tail) => tail,
            None => {
                let Some(raw) = self.shared.kept_tail(key).await? else {
                    return Ok(None);
                };
                self.shared.memory.found_tail(Source::PartCache);
                Arc::new(Tail::of(key, raw)?)
            }
        };
        let Some(&(at, held)) = tail.extents.get(&extent) else {
            return Err(Error::Corrupt(format!("{key} holds no {extent:?}, named there")));
        };
        let range = offset..offset.saturating_add(len);
        let start = at.checked_add(range.start.min(held)).ok_or_else(|| {
            Error::Corrupt(format!("{key} extent {extent:?} start overflows u64"))
        })?;
        let end = at
            .checked_add(range.end.min(held))
            .ok_or_else(|| Error::Corrupt(format!("{key} extent {extent:?} end overflows u64")))?;
        if start > end || end > tail.parts().frame.data_len {
            return Err(Error::Corrupt(format!(
                "{key} extent {extent:?} range {start:#x}..{end:#x} past data_len {:#x}",
                tail.parts().frame.data_len
            )));
        }
        let forget_gen = self.shared.memory.recent.forget_gen();
        let opened = tail.opened(&self.shared.memory.keys, key)?;
        let numbers = tail.parts().frame.parts_of(start..end);
        let mut acc = init(
            (end - start) as usize,
            usize::try_from(numbers.end.saturating_sub(numbers.start)).unwrap_or(0),
        );
        let mut written = 0u64;
        enum LocalPart {
            Memory(Fetched),
            DiskUnpacked(PartBytes),
            Disk(extent_frame::Stored, Vec<u8>),
        }
        for number in numbers {
            let opened_part = part_of(&opened, key, number)?;
            let local = if let Some(recent) = self.shared.recent_part(key, number) {
                self.shared.memory.found_part(
                    Source::Memory,
                    tail.part(key, number)?.stored.len,
                    Priority::Ahead,
                );
                LocalPart::Memory(recent)
            } else if opened_part.stored.encoding == extent_frame::Encoding::Zstd
                && !opened_part.is_unchecked()
                && !opened_part.as_is()
                && opened_part.check_open().is_ok()
            {
                // Review 492 #3097: unpack Zstd directly from the reused direct-I/O bounce buffer
                // without allocating an intermediate `Vec<u8>` for the ciphertext.
                match self
                    .shared
                    .kept_with(key, number, |cached_stored, bytes| {
                        unpack_slice_in_place(
                            &opened_part,
                            bytes,
                            cached_stored == opened_part.stored,
                            &self.shared.memory.recent,
                        )
                    })
                    .await?
                {
                    Some(Ok(plain)) => {
                        self.shared.memory.found_part(
                            Source::PartCache,
                            opened_part.stored.len,
                            Priority::Ahead,
                        );
                        LocalPart::DiskUnpacked(plain)
                    }
                    Some(Err(extent_frame::Error::Corrupt(err))) => {
                        self.shared.forget_kept(key, number).await;
                        return Err(Error::Corrupt(format!("part {number} of {key}: {err}")));
                    }
                    Some(Err(err)) => return Err(Error::from(err)),
                    None => return Ok(None),
                }
            } else if let Some((cached_stored, stored)) = self.shared.kept_meta(key, number).await?
            {
                // Review 477 #3014: treat unverified `PartCache` entries as cache misses for
                // keyless `Authenticated` readers (preserving zero remote I/O in
                // `read_local_cached`).
                if opened_part.is_unchecked() {
                    return Ok(None);
                }
                self.shared.memory.found_part(
                    Source::PartCache,
                    tail.part(key, number)?.stored.len,
                    Priority::Ahead,
                );
                LocalPart::Disk(cached_stored, stored)
            } else {
                return Ok(None);
            };
            let plain = match local {
                LocalPart::Memory(Fetched::Unpacked(plain)) => {
                    opened_part.check_open()?;
                    plain
                }
                LocalPart::Memory(Fetched::Stored { bytes: stored, verified, as_is_lease }) => {
                    if opened_part.is_unchecked() {
                        return Ok(None);
                    }
                    let crc_verified = verified == opened_part.stored;
                    let insert_gen = self.shared.cache.is_some().then_some(forget_gen);
                    if opened_part.as_is() {
                        if !crc_verified {
                            opened_part.stored.check(&stored).map_err(|err| {
                                Error::Corrupt(format!("part {number} of {key}: {err}"))
                            })?;
                        }
                        self.shared.memory.recent.promote_stored_as_is(
                            key,
                            number,
                            stored,
                            &as_is_lease,
                            insert_gen,
                        )
                    } else {
                        let out_len = opened_part.len() as usize;
                        let mut out = self
                            .shared
                            .memory
                            .recent
                            .take_spare_buf(out_len)
                            .unwrap_or_else(|| vec![0; out_len].into_boxed_slice());
                        let unpacked = if crc_verified {
                            opened_part.unpack_copy_into_checked(&stored, &mut out)
                        } else {
                            opened_part.unpack_copy_into(&stored, &mut out)
                        };
                        let plain = match unpacked {
                            Ok(()) => {
                                if opened_part.stored.encoding == extent_frame::Encoding::Zstd {
                                    UNPACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                                PartBytes::from_box(out)
                            }
                            Err(extent_frame::Error::Corrupt(err)) => {
                                return Err(Error::Corrupt(format!(
                                    "part {number} of {key}: {err}"
                                )));
                            }
                            Err(err) => return Err(Error::from(err)),
                        };
                        self.shared
                            .memory
                            .recent
                            .admit_bucket_unpacked(key, number, plain, insert_gen)
                    }
                }
                LocalPart::DiskUnpacked(plain) => self.shared.memory.recent.admit_bucket_unpacked(
                    key,
                    number,
                    plain,
                    self.shared.cache.is_some().then_some(forget_gen),
                ),
                // Review 491 #3092 & review 492 #3096: unpack owned `PartCache` `Vec<u8>` in place
                // without copying into `Arc<[u8]>` first, skipping CRC only when the cache's
                // verified `Stored` descriptor matches `opened_part.stored`.
                LocalPart::Disk(cached_stored, stored) => {
                    let crc_verified = cached_stored == opened_part.stored;
                    let plain = if opened_part.as_is() {
                        if !crc_verified && let Err(err) = opened_part.stored.check(&stored) {
                            self.shared.forget_kept(key, number).await;
                            return Err(Error::Corrupt(format!("part {number} of {key}: {err}")));
                        }
                        PartBytes::from_box(stored.into_boxed_slice())
                    } else {
                        match unpack_owned_with_crc(
                            &opened_part,
                            stored,
                            crc_verified,
                            &self.shared.memory.recent,
                        ) {
                            Ok(plain) => plain,
                            Err(extent_frame::Error::Corrupt(err)) => {
                                // Review 477 #3014: evict detected bad `PartCache` entry even on
                                // the local-only read path so subsequent reads don't repeat the
                                // corruption error.
                                self.shared.forget_kept(key, number).await;
                                return Err(Error::Corrupt(format!(
                                    "part {number} of {key}: {err}"
                                )));
                            }
                            Err(err) => return Err(Error::from(err)),
                        }
                    };
                    self.shared.memory.recent.admit_bucket_unpacked(
                        key,
                        number,
                        plain,
                        self.shared.cache.is_some().then_some(forget_gen),
                    )
                }
            };
            let at_pos = start + written;
            let from = ((at_pos % PART) as usize).min(plain.len());
            let to = (from + (end - at_pos) as usize).min(plain.len());
            if from < to {
                on_slice(&mut acc, plain, from..to);
                written += (to - from) as u64;
            }
        }
        Ok(Some((acc, written as usize)))
    }

    /// cladefs: whether it keeps the parts it fetches in a cache, which [`Fetcher::fetch_ahead`]
    /// fetches into: what a read of them after it then reads, with no request (board 6225).
    pub fn keeps_parts(&self) -> bool {
        self.shared.cache.is_some()
    }

    /// The disk [`Cache`] this fetcher writes parts into, if configured (board 15562).
    pub fn cache(&self) -> Option<&Arc<Cache>> {
        self.shared.cache.as_ref()
    }

    /// Whether this fetcher is configured to query cooperative cluster peers (`CLADEFSD_PEERS`,
    /// board 15562).
    pub fn has_peers(&self) -> bool {
        self.shared.peers.is_some()
    }

    /// cladefs: fetches the parts that hold the `len` bytes at `offset` in `extent`, at `location`,
    /// into the disk part cache (`PartCacheOnly`), as read-ahead: behind reads that wait for their
    /// data, its object's tail too, from the host that owns each first, if another does, without
    /// unpacking or polluting the 64 MiB `PartMemory` LRU (TASK-702.3, board 15557). How many it
    /// fetched: by flights of its own, not those the cache or memory held, or reads in flight were
    /// fetching; none past the extent's end, or if the fetcher keeps nothing, having no cache.
    pub async fn fetch_ahead(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
    ) -> Result<u64, Error> {
        let Some(cache) = &self.shared.cache else { return Ok(0) };
        // Nothing fetched ahead that the cache can't keep (board 16982): a demand read fetches it.
        if !cache.fills() {
            return Ok(0);
        }
        let range = offset..offset.saturating_add(len);
        let ahead = Priority::Ahead;
        self.located(extent, location, range, ahead, |key, tail, range| async move {
            let mut fetched = 0;
            for part in tail.parts().frame.parts_of(range) {
                if cache.holds(&key, part) || self.shared.memory.recent.contains_bucket(&key, part)
                {
                    continue;
                }
                let owner = self.shared.peers.as_ref().and_then(|peers| peers.owner(&key, part));
                // A `PartCacheOnly` flight (`keep_in_memory = false`) so bulk read-ahead does not
                // evict foreground demand entries from `PartMemory` (board 15557); a demand reader
                // joining the flight promotes both priority and memory retention.
                let (flight, new, _, _reading) =
                    self.join_kind(&key, part, &tail, ahead, owner, false, false, false)?;
                match land(flight).await? {
                    FetchedPart::Data(_, _) => fetched += u64::from(new),
                    FetchedPart::Gone => return Ok(None),
                }
            }
            Ok(Some(fetched))
        })
        .await
    }

    /// Hydrates an entire framed object (`key`) into the disk part cache in one whole-object
    /// bucket GET under `Priority::Ahead` QoS headroom (board 15561, board 15557), validating the
    /// trailer, tail CRCs, and every stored part's CRC before writing to `PartCache` and without
    /// inserting into the 64 MiB `PartMemory` LRU.
    ///
    /// Concurrent `hydrate_object` calls for the same `key` coalesce into one GET; returns
    /// [`Hydrated::default`] with 0 GETs if no cache is configured, the cache already holds all
    /// parts of `key`, or the object is gone.
    /// Warms a small segment (`<= TAIL`) in the background at `Priority::Ahead`: issues a single
    /// suffix tail GET (coalescing with any in-flight demand read and promoting to demand if one
    /// joins), persists the tail and CRC-verified parts to `PartCache`, and admits suffix parts
    /// into `PartMemory` only while `PartMemory` remains below half its governed limit (board
    /// 16874). Returns `Ok(true)` if a tail fetch ran, `Ok(false)` if already warm or skipped.
    pub async fn warm_small_tail(&self, key: &str) -> Result<bool, Error> {
        if self.shared.cache.is_none() {
            return Ok(false);
        }
        let already_in_ram = self.shared.memory.tails.lock().unwrap().ready(key).is_some()
            && self.shared.memory.recent.get_bucket(key, 0).is_some();
        if already_in_ram {
            return Ok(false);
        }
        let limit = self.shared.memory.recent.limit();
        if limit == 0 || self.shared.memory.recent.bytes() >= limit / 2 {
            return Ok(false);
        }
        let tail = self.shared.tail_with_admit(key, Priority::Ahead, TailAdmit::WarmUnderHalf);
        let res = land(tail).await?;
        Ok(res.is_some())
    }

    pub async fn hydrate_object(&self, key: &str) -> Result<Hydrated, Error> {
        let Some(cache) = &self.shared.cache else { return Ok(Hydrated::default()) };
        // Nothing hydrated that the cache can't keep, as a host's cache comes up (board 16982).
        if cache.holds_all(key) || !cache.fills() {
            return Ok(Hydrated::default());
        }
        // Some of it kept or under way already, as a demand read's parts are: only what is missing,
        // by range GETs that join what is under way, never the whole object again (board 16968:
        // the base hydrator's whole-segment GETs fetched again each part a fork's boot had read).
        if self.shared.partly_had(cache, key) {
            return self.fetch_ahead_range(key, 0..u64::MAX).await;
        }
        let (flight, new, _guard) = self.join_hydrate(key);
        let res = land(flight).await?;
        // Only the flight leader reports written parts/bytes/gets so coalesced joiners never
        // double-count the leader's disk writes (review 372 #2219).
        if new { Ok(res) } else { Ok(Hydrated::default()) }
    }

    /// Fetches a range of parts of the framed object at `key` into the disk part cache
    /// (`PartCacheOnly`, board 15561):
    /// - Ensures the object's tail is persisted on disk before writing parts (review 372 #2218).
    /// - Reuses stored bytes already resident in `PartMemory` without issuing a bucket GET, while
    ///   still filling disk-missing parts (review 372 #2218).
    /// - Coalesces with active whole-object hydrations, active demand part flights, and
    ///   overlapping range hydrations (review 372 #2226).
    /// - Parts owned by a remote peer (`CLADEFSD_PEERS`) are fetched from that peer over LAN
    ///   with `Priority::Ahead` / `PartCacheOnly` without bypassing warm peers.
    /// - Contiguous missing parts with no remote peer owner (peerless mode, or parts owned by this
    ///   host) are coalesced into bounded multi-part range GETs (up to [`MAX_COALESCED_BYTES`]
    ///   each) under `Priority::Ahead`, validating every constituent part's CRC before caching.
    pub async fn fetch_ahead_range(&self, key: &str, parts: Range<u64>) -> Result<Hydrated, Error> {
        self.fetch_ahead_range_inner(key, parts, true).await
    }

    async fn fetch_ahead_range_inner(
        &self,
        key: &str,
        parts: Range<u64>,
        check_whole: bool,
    ) -> Result<Hydrated, Error> {
        let Some(cache) = &self.shared.cache else { return Ok(Hydrated::default()) };
        // Nothing hydrated that the cache can't keep (board 16982).
        if parts.is_empty() || cache.holds_all(key) || !cache.fills() {
            return Ok(Hydrated::default());
        }
        // If a whole-object hydration is already running for `key`, wait for it rather than
        // issuing overlapping range GETs (review 372 #2226).
        if check_whole {
            let existing_whole = {
                let mut hydrating = self.shared.memory.hydrating.lock().unwrap();
                hydrating.get_mut(key).map(|entry| {
                    entry.readers += 1;
                    entry.flight.clone()
                })
            };
            if let Some(flight) = existing_whole {
                let _guard =
                    HydratingGuard { map: &self.shared.memory.hydrating, key: key.to_owned() };
                land(flight).await?;
                if cache.holds_all(key) {
                    return Ok(Hydrated::default());
                }
            }
        }
        let Some(tail) = land(self.shared.tail_at(key, Priority::Ahead)).await? else {
            return Ok(Hydrated::default());
        };
        // Ensure the matching tail is persisted on disk `PartCache` even if `tail_at` returned an
        // in-memory tail whose disk copy was evicted (review 372 #2218).
        {
            let cache = cache.clone();
            let key_owned = key.to_owned();
            let raw_tail = tail.raw.clone();
            let kept_tail =
                host_fs::blocking_async(move || cache.keep_tail(&key_owned, &raw_tail)).await;
            if let Err(err) = kept_tail {
                log::warn!("cladefs: keeping tail of {key} before range hydration: {err}");
                return Ok(Hydrated::default());
            }
        }
        let end = parts.end.min(tail.parts().frame.parts());
        if parts.start >= end {
            return Ok(Hydrated::default());
        }
        let mut total = Hydrated::default();
        let max_span = MAX_COALESCED_BYTES.min(self.shared.budgets.of(key).limits().bytes);
        const MAX_ALIGN_GAP: u64 = 4096;
        const MAX_OVERLAP_PASSES: usize = 8;
        let mut remaining: Vec<u64> = (parts.start..end).collect();
        for pass in 0..MAX_OVERLAP_PASSES {
            let mut peer_parts = Vec::new();
            let mut local_missing: Vec<(u64, extent_frame::Stored)> = Vec::new();
            let mut skipped: Vec<SkippedInFlight> = Vec::new();
            for part in remaining {
                if cache.holds(key, part) {
                    continue;
                }
                let opened = tail.part(key, part)?;
                // If stored bytes are already resident in `PartMemory` RAM (verified against this
                // tail's `Stored` descriptor), write them straight to disk `PartCache` with zero
                // bucket/peer GETs (review 372 #2218, review 492 #3096).
                if let Some(stored_bytes) = self.shared.recent_stored(key, part, opened.stored) {
                    let cache = cache.clone();
                    let key_owned = key.to_owned();
                    let bytes_len = stored_bytes.len() as u64;
                    let stored_meta = opened.stored;
                    let raw_tail = tail.raw.clone();
                    // Best-effort hydration: cache write failures already log and count on the
                    // shard; skip incrementing hydrated totals on error.
                    if host_fs::blocking_async(move || {
                        cache.keep_part_verified(
                            &key_owned,
                            part,
                            &stored_bytes,
                            &stored_meta,
                            &raw_tail,
                        )
                    })
                    .await
                    .is_ok_and(|kept| kept)
                    {
                        total.parts += 1;
                        total.bytes += bytes_len;
                    }
                    continue;
                }
                if let Some(owner) = self.shared.peers.as_ref().and_then(|p| p.owner(key, part)) {
                    peer_parts.push((part, owner));
                } else {
                    // Observe removal of any in-flight part or coalesced range flight via a
                    // completion channel without retaining the part's `Flight` future or its
                    // budget `Slot` (review 372 #2226, board 15915, board 15968, review 524
                    // #3368-#3370).
                    let active = {
                        let parts = self.shared.memory.parts.lock().unwrap();
                        if let Some(entry) = parts.range_parts.get(&(key.to_owned(), part)) {
                            Some(SkippedInFlight { part, done: entry.done.clone() })
                        } else if let Some(w) = parts
                            .flights
                            .get(&(key.to_owned(), part, false))
                            .or_else(|| parts.flights.get(&(key.to_owned(), part, true)))
                        {
                            Some(SkippedInFlight { part, done: w.removed.clone() })
                        } else {
                            None
                        }
                    };
                    if let Some(wait) = active {
                        skipped.push(wait);
                    } else {
                        local_missing.push((part, opened.stored));
                    }
                }
            }
            // 1. Fetch peer-owned parts from their rendezvous owners (`PartCacheOnly`).
            //    Request `need_stored = true` so an unpacked RAM entry never bypasses disk
            //    `PartCache` hydration (review 524 #3374, review 528 #3398).
            for (part, owner) in peer_parts {
                let stored = tail.part(key, part)?.stored;
                match self
                    .hydrate_single_part(cache, key, part, &tail, stored, Some(owner), &mut total)
                    .await?
                {
                    Some(Some(wait)) => skipped.push(wait),
                    Some(None) => {}
                    None => return Ok(total),
                }
            }
            // 2. Group contiguous missing non-peer parts into coalesced bounded range GETs.
            //    `extent_frame` aligns each stored part to a 4 KiB block boundary for hole-punching
            //    in `PartCache`, so adjacent parts may have up to 4095 bytes of alignment padding
            //    between `prev_stored.offset + prev_stored.len` and `next_stored.offset`.
            //    Grouping is bounded by both `MAX_COALESCED_BYTES` and `budget.limits().bytes`
            //    (board 15969, review 515 #3302).
            let mut idx = 0;
            while idx < local_missing.len() {
                let run_start_offset = local_missing[idx].1.offset;
                let mut run_end = idx + 1;
                while run_end < local_missing.len() {
                    let (prev_part, prev_stored) = local_missing[run_end - 1];
                    let (next_part, next_stored) = local_missing[run_end];
                    let prev_end = prev_stored.offset.saturating_add(prev_stored.len);
                    let next_end = next_stored.offset.saturating_add(next_stored.len);
                    let contiguous = next_part == prev_part + 1
                        && next_stored.offset >= prev_end
                        && next_stored.offset - prev_end <= MAX_ALIGN_GAP;
                    let fits = next_end.saturating_sub(run_start_offset) <= max_span;
                    if contiguous && fits {
                        run_end += 1;
                    } else {
                        break;
                    }
                }
                let run = &local_missing[idx..run_end];
                if run.len() == 1 {
                    let (part, stored) = run[0];
                    // Request `need_stored = true` so an unpacked RAM entry never bypasses disk
                    // `PartCache` hydration (review 524 #3374, review 528 #3398).
                    match self
                        .hydrate_single_part(cache, key, part, &tail, stored, None, &mut total)
                        .await?
                    {
                        Some(Some(wait)) => skipped.push(wait),
                        Some(None) => {}
                        None => return Ok(total),
                    }
                } else {
                    let (hydrated, run_skipped) =
                        self.shared.fetch_coalesced_run_tracking(key, run, &tail.raw).await?;
                    total.parts += hydrated.parts;
                    total.bytes += hydrated.bytes;
                    total.gets += hydrated.gets;
                    skipped.extend(run_skipped);
                }
                idx = run_end;
            }
            if skipped.is_empty() {
                return Ok(total);
            }
            // 3. Await removal of any overlapping in-flight fetches observed during scanning or
            //    claiming, then re-check only parts still absent from `PartCache` without
            //    double-counting parts hydrated by other flights (board 15968, review 524
            //    #3368-#3370).
            let mut next_remaining = Vec::with_capacity(skipped.len());
            for SkippedInFlight { part, done } in skipped {
                // A cancelled sender (`Err(Canceled)`) means the overlapping flight ended without
                // populating PartCache; re-checking `part` on the next pass fetches it.
                let _ = done.await;
                next_remaining.push(part);
            }
            next_remaining.sort_unstable();
            next_remaining.dedup();
            next_remaining.retain(|&part| !cache.holds(key, part));
            if next_remaining.is_empty() {
                return Ok(total);
            }
            if pass + 1 == MAX_OVERLAP_PASSES {
                return Err(Error::Read(format!(
                    "{key}: {} part(s) still missing from PartCache after {MAX_OVERLAP_PASSES} \
                     overlapping hydration passes",
                    next_remaining.len()
                )));
            }
            remaining = next_remaining;
        }
        Ok(total)
    }

    fn join_hydrate(&self, key: &str) -> (Flight<Hydrated>, bool, HydratingGuard<'_>) {
        let map = &self.shared.memory.hydrating;
        let mut new = false;
        let flight = {
            let mut hydrating = map.lock().unwrap();
            let entry = hydrating.entry(key.to_owned()).or_insert_with(|| {
                new = true;
                let budget = self.shared.budgets.of(key);
                let (shared, key_owned) = (self.shared.clone(), key.to_owned());
                let wire = Arc::new(OnWire::default());
                let watched = wire.clone();
                let flight = async move { shared.hydrate_object_now(&key_owned, &watched).await };
                let flight = fly(flight);
                HydratingFlight { budget, ticket: None, readers: 0, flight, wire }
            });
            entry.readers += 1;
            entry.flight.clone()
        };
        if !new {
            self.shared.memory.record_coalesced(CoalescedKind::Hydrate);
        }
        (flight, new, HydratingGuard { map, key: key.to_owned() })
    }

    /// What `found` makes of the bytes `range` of `extent` (as many as it holds), at `location`:
    /// given the key of the object holding it, the object's tail, read at `priority`, and the
    /// bytes' range in its data; none if the object is gone, [`Error::Lost`] then. The object at a
    /// key holds the extent where its footer says; one that names it not is corrupt.
    async fn located<T, F: Future<Output = Result<Option<T>, Error>>>(
        &self,
        extent: ExtentId,
        location: &Location,
        range: Range<u64>,
        priority: Priority,
        found: impl FnOnce(Arc<str>, Arc<Tail>, Range<u64>) -> F,
    ) -> Result<T, Error> {
        let key = &location.key;
        let lost = || Error::Lost(format!("{extent:?} in {key}"));
        let tail = land(self.shared.tail_at(key, priority)).await?.ok_or_else(lost)?;
        let Some(&(at, held)) = tail.extents.get(&extent) else {
            return Err(Error::Corrupt(format!("{key} holds no {extent:?}, named there")));
        };
        let start = at.checked_add(range.start.min(held)).ok_or_else(|| {
            Error::Corrupt(format!("{key} extent {extent:?} start overflows u64"))
        })?;
        let end = at
            .checked_add(range.end.min(held))
            .ok_or_else(|| Error::Corrupt(format!("{key} extent {extent:?} end overflows u64")))?;
        if start > end || end > tail.parts().frame.data_len {
            return Err(Error::Corrupt(format!(
                "{key} extent {extent:?} range {start:#x}..{end:#x} past data_len {:#x}",
                tail.parts().frame.data_len
            )));
        }
        let held = start..end;
        found(key.clone(), tail, held).await?.ok_or_else(lost)
    }

    /// Where `extent` is as of the checkpoint at `key`, if it holds it, looked up a block at a time
    /// (doc-7, Checkpoints), rather than read whole: the checkpoint's tail, kept as other objects'
    /// are, holds its table, which says where the block that would hold the extent's entry is; the
    /// block is read by the parts it is in, as extents' data is, within the budget, and kept in the
    /// cache. One whose parts fail the CRCs its tail gives is corrupt. A checkpoint gone is lost.
    pub async fn lookup(&self, key: &str, extent: ExtentId) -> Result<Option<Location>, Error> {
        let tail = land(self.shared.tail(key)).await?.ok_or_else(|| Error::Lost(key.to_owned()))?;
        let Some(table) = &tail.table else {
            return Err(Error::Corrupt(format!("{key} holds no checkpoint")));
        };
        let Some(block) = table.block(extent) else { return Ok(None) };
        let range = block.offset..block.offset + u64::from(block.len);
        match self.data_sourced_chunks(key, &tail, range, Priority::Demand).await? {
            FoundSourced::Chunks(read) => match read.chunks.slices() {
                [single] => table.find(single, block, extent),
                _ => table.find(&read.chunks.to_vec(), block, extent),
            },
            FoundSourced::Gone => Err(Error::Lost(key.to_owned())),
        }
    }

    async fn data_sourced_chunks(
        &self,
        key: &str,
        tail: &Arc<Tail>,
        range: Range<u64>,
        priority: Priority,
    ) -> Result<FoundSourced, Error> {
        Ok(
            match self
                .data_sourced_with(
                    key,
                    tail,
                    range,
                    priority,
                    |_, part_count| Vec::with_capacity(part_count),
                    |slices, part, slice| {
                        slices.push(self.shared.memory.recent.slice_part(part, slice));
                    },
                )
                .await?
            {
                Some((slices, bucket_bytes, source, written)) => {
                    FoundSourced::Chunks(ReadSourcedChunks {
                        chunks: ReadChunks::from_slices(slices, written),
                        bucket_bytes,
                        source,
                    })
                }
                None => FoundSourced::Gone,
            },
        )
    }

    async fn data_sourced_with<Acc>(
        &self,
        key: &str,
        tail: &Arc<Tail>,
        range: Range<u64>,
        priority: Priority,
        init: impl FnOnce(usize, usize) -> Acc,
        mut on_slice: impl FnMut(&mut Acc, PartBytes, Range<usize>),
    ) -> Result<Option<(Acc, u64, Option<Source>, usize)>, Error> {
        if range.start > range.end || range.end > tail.parts().frame.data_len {
            return Err(Error::Corrupt(format!("{range:?} past the end of {key}")));
        }
        // cladefs: opened under the host's keys (TASK-411.3).
        let forget_gen = self.shared.memory.recent.forget_gen();
        let opened = tail.opened(&self.shared.memory.keys, key)?;
        let numbers = tail.parts().frame.parts_of(range.clone());
        let part_count = usize::try_from(numbers.end.saturating_sub(numbers.start)).unwrap_or(0);
        let parts = numbers.clone().map(|part| self.part_counted(key, part, tail, priority));
        let parts = futures::future::try_join_all(parts).await?;
        let Range { start, end } = range;
        let total_len = usize::try_from(end.saturating_sub(start)).unwrap_or(0);
        let mut acc = init(total_len, part_count);
        let mut written = 0u64;
        let mut bucket_bytes = 0u64;
        let mut farthest: Option<Source> = None;
        for (number, (part, is_leader)) in numbers.zip(parts) {
            let opened_part = part_of(&opened, key, number)?;
            let (part, source) = match part {
                FetchedPart::Data(Fetched::Unpacked(plain), source) => {
                    opened_part.check_open()?;
                    (plain, source)
                }
                FetchedPart::Data(Fetched::Stored { bytes, verified, as_is_lease }, source) => {
                    let crc_verified = verified == opened_part.stored;
                    let insert_gen = self.shared.cache.is_some().then_some(forget_gen);
                    let plain = if opened_part.as_is() {
                        if !crc_verified {
                            opened_part.stored.check(&bytes).map_err(|err| {
                                Error::Corrupt(format!("part {number} of {key}: {err}"))
                            })?;
                        }
                        self.shared.memory.recent.promote_stored_as_is(
                            key,
                            number,
                            bytes,
                            &as_is_lease,
                            insert_gen,
                        )
                    } else {
                        let len = opened_part.len() as usize;
                        let mut out = self
                            .shared
                            .memory
                            .recent
                            .take_spare_buf(len)
                            .unwrap_or_else(|| vec![0; len].into_boxed_slice());
                        let unpacked = if crc_verified {
                            opened_part.unpack_copy_into_checked(&bytes, &mut out)
                        } else {
                            opened_part.unpack_copy_into(&bytes, &mut out)
                        };
                        let plain = match unpacked {
                            Ok(()) => {
                                if opened_part.stored.encoding == extent_frame::Encoding::Zstd {
                                    UNPACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                                PartBytes::from_box(out)
                            }
                            Err(extent_frame::Error::Corrupt(err)) => {
                                return Err(Error::Corrupt(format!(
                                    "part {number} of {key}: {err}"
                                )));
                            }
                            Err(err) => return Err(Error::from(err)),
                        };
                        self.shared
                            .memory
                            .recent
                            .admit_bucket_unpacked(key, number, plain, insert_gen)
                    };
                    (plain, source)
                }
                FetchedPart::Gone => return Ok(None),
            };
            farthest = Some(farthest.map_or(source, |prev| prev.max(source)));
            // Charge each fetched bucket part once (to the flight leader) so N coalesced waiters
            // on one bucket GET never inflate origin miss volume by N× (review 372 #2227).
            if source == Source::Bucket && is_leader {
                bucket_bytes = bucket_bytes.saturating_add(opened_part.len());
            }
            let at = start + written;
            let from = ((at % PART) as usize).min(part.len());
            let to = (from + (end - at) as usize).min(part.len());
            if from < to {
                on_slice(&mut acc, part, from..to);
                written += (to - from) as u64;
            }
        }
        Ok(Some((acc, bucket_bytes, farthest, written as usize)))
    }

    /// Reads ahead of a read of parts `first..=last` of the object at `key`: the part after them,
    /// and twice as many as the time before, up to [`AHEAD`], while reads go on where the last
    /// stopped, dispatching via [`Fetcher::fetch_ahead_range`] (`PartCacheOnly`, coalesced range
    /// GETs, warm-peer aware; board 15655) so speculative parts never pollute `PartMemory` LRU and
    /// multi-part sequential windows coalesce into single bounded range GETs while single-part
    /// lookahead still joins `parts.flights` for demand coalescing. Parts the cache holds are
    /// skipped (TASK-225).
    fn read_ahead(&self, key: &str, first: u64, last: u64) {
        let Some(spawn) = self.spawn.as_ref().filter(|_| self.shared.cache.is_some()) else {
            return;
        };
        let parts = {
            let mut streams = self.streams.lock().unwrap();
            if streams.len() >= STREAMS && !streams.contains_key(key) {
                streams.clear();
            }
            let stream = (streams.entry(key.to_owned())).or_insert(Stream {
                next: u64::MAX,
                window: 0,
                ahead: 0,
            });
            let sequential = first <= stream.next && stream.next <= last + 1;
            if sequential {
                stream.window = (stream.window * 2).clamp(1, AHEAD);
            } else {
                stream.window = 1;
                stream.ahead = 0;
            }
            let parts = stream.ahead.max(last + 1)..last + 1 + stream.window;
            stream.next = last + 1;
            stream.ahead = stream.ahead.max(parts.end);
            parts
        };
        if parts.is_empty() {
            return;
        }
        let (this, key) = (self.clone(), key.to_owned());
        spawn(Box::pin(async move {
            if let Err(err) = this.fetch_ahead_range(&key, parts).await {
                log::debug!("cladefs: reading {key} ahead: {err}");
            }
        }));
    }

    /// cladefs: the stored bytes of part `part` of the object at `key`, which a peer asks for
    /// (TASK-406.2): kept in this host's memory or its cache, or fetched from the bucket by one
    /// GET, however many ask at once (coalescing with local demand reads on this owner too,
    /// board 15572), and kept then, never asking another peer. None if the object is gone, or
    /// holds no such part. The asker checks them against the CRC its own tail gives.
    pub async fn stored_part(&self, key: &str, part: u64) -> Result<Option<Arc<[u8]>>, Error> {
        Ok(self.stored_part_sourced(key, part).await?.map(|(bytes, _)| bytes))
    }

    /// Like [`Fetcher::stored_part`], also returning the backing [`Source`] (`Memory`,
    /// `PartCache`, or `Bucket`) regardless of whether OTel tracing is enabled (board 15591).
    pub async fn stored_part_sourced(
        &self,
        key: &str,
        part: u64,
    ) -> Result<Option<(Arc<[u8]>, Source)>, Error> {
        self.stored_part_sourced_with(key, part, Priority::Demand, true).await
    }

    /// Like [`Fetcher::stored_part_sourced`], honoring `priority` and `keep_in_memory` propagated
    /// across peer RPCs (review 372 #2215) and coalescing rare fallback bucket GETs (review 372
    /// #2233).
    pub async fn stored_part_sourced_with(
        &self,
        key: &str,
        part: u64,
        priority: Priority,
        keep_in_memory: bool,
    ) -> Result<Option<(Arc<[u8]>, Source)>, Error> {
        let Some(tail) = land(self.shared.tail_at(key, priority)).await? else { return Ok(None) };
        let Ok(expected) = tail.part(key, part).map(|p| p.stored) else {
            return Ok(None);
        };
        if let Some(bytes) = self.shared.recent_stored(key, part, expected) {
            self.shared.memory.found_part(Source::Memory, bytes.len() as u64, priority);
            return Ok(Some((bytes, Source::Memory)));
        }
        match self
            .flight_kind(key, part, &tail, priority, None, true, false, keep_in_memory)
            .await?
        {
            FetchedPart::Data(Fetched::Stored { bytes, .. }, source) => Ok(Some((bytes, source))),
            FetchedPart::Data(Fetched::Unpacked(_), _) => {
                // Rare race: we joined a local demand flight after it already began unpacking in
                // place, or it hit an already-unpacked `PartMemory` entry. The flight wrote stored
                // bytes to `PartCache` via `keep()` before unpacking, so read them locally first.
                if let Some((cached_stored, bytes)) = self.shared.kept_meta(key, part).await? {
                    let (corrupt, unverified_auth) =
                        match tail.opened(&self.shared.memory.keys, key) {
                            Ok(opened_parts) => {
                                let opened_part = part_of(&opened_parts, key, part)?;
                                let verify = if cached_stored == opened_part.stored {
                                    opened_part.verify_stored_checked(&bytes)
                                } else {
                                    opened_part.verify_stored(&bytes)
                                };
                                let corrupt = opened_part.is_keyed_open()
                                    && matches!(verify, Err(extent_frame::Error::Corrupt(_)));
                                (corrupt, opened_part.is_unchecked())
                            }
                            Err(Error::NoKey(_)) => (false, false),
                            Err(err) => return Err(err),
                        };
                    if corrupt {
                        log::warn!(
                            "cladefs: part {part} of {key} in PartCache fails its authentication \
                             tag on stored_part; evicting and refetching"
                        );
                        self.shared.forget_kept(key, part).await;
                    } else if !unverified_auth {
                        self.shared.memory.found_part(
                            Source::PartCache,
                            bytes.len() as u64,
                            priority,
                        );
                        return Ok(Some((bytes.into(), Source::PartCache)));
                    }
                }
                // `PartCache` evicted or skipped keeping the part; coalesce concurrent late peer
                // callers onto one stored-byte bucket GET under `priority` (review 372 #2233).
                let opened = tail.part(key, part)?;
                let fetched = self
                    .shared
                    .fetch_stored_fallback_coalesced(
                        key,
                        part,
                        opened.stored,
                        Arc::clone(&tail),
                        priority,
                    )
                    .await?;
                Ok(fetched.map(|b| (b, Source::Bucket)))
            }
            FetchedPart::Gone => Ok(None),
        }
    }

    /// Part `part` of the object at `key`, whose tail is `tail`: kept in the host's memory, which
    /// needs no GET, nor the lock of those in flight, which the host's fetchers share; or the GET
    /// for it in flight ([`Fetcher::flight`]), which asks the host that owns it first, if another
    /// does (TASK-406.2). Also reports whether this caller led a new flight (`true`) vs joined an
    /// existing in-flight fetch or hit memory (`false`, review 372 #2227).
    async fn part_counted(
        &self,
        key: &str,
        part: u64,
        tail: &Arc<Tail>,
        priority: Priority,
    ) -> Result<(FetchedPart, bool), Error> {
        if let Some(fetched) = self.shared.recent_part(key, part) {
            self.shared.memory.found_part(
                Source::Memory,
                tail.part(key, part)?.stored.len,
                priority,
            );
            return Ok((FetchedPart::Data(fetched, Source::Memory), false));
        }
        let owner = self.shared.peers.as_ref().and_then(|peers| peers.owner(key, part));
        let (flight, _, claimed_demand, _reading) =
            self.join_kind(key, part, tail, priority, owner, false, true, true)?;
        Ok((land(flight).await?, claimed_demand))
    }

    /// Part `part` of the object at `key`, whose tail is `tail`, by the GET for it in flight, this
    /// fetcher's or another of the host's, asking `owner` first or not as it does ([`Flown`]), or
    /// a new one. The GET goes, and gives up its place in the budget, once no read waits for it.
    #[allow(clippy::too_many_arguments)]
    async fn flight_kind(
        &self,
        key: &str,
        part: u64,
        tail: &Arc<Tail>,
        priority: Priority,
        owner: Option<Arc<dyn Peer>>,
        need_stored: bool,
        want_unpacked: bool,
        keep_in_memory: bool,
    ) -> Result<FetchedPart, Error> {
        let (flight, _, _, _reading) = self.join_kind(
            key,
            part,
            tail,
            priority,
            owner,
            need_stored,
            want_unpacked,
            keep_in_memory,
        )?;
        land(flight).await
    }

    #[allow(clippy::too_many_arguments)]
    fn join_kind(
        &self,
        key: &str,
        part: u64,
        tail: &Arc<Tail>,
        priority: Priority,
        owner: Option<Arc<dyn Peer>>,
        need_stored: bool,
        want_unpacked: bool,
        keep_in_memory: bool,
    ) -> Result<(Flight<FetchedPart>, bool, bool, Reading<'_>), Error> {
        tail.part(key, part)?;
        let id: Flown = (key.to_owned(), part, owner.is_some());
        let parts = &self.shared.memory.parts;
        let mut new = false;
        let mut claimed_demand = false;
        let flight = {
            let mut parts = parts.lock().unwrap();
            let waited = parts.flights.entry(id.clone()).or_insert_with(|| {
                new = true;
                let budget = self.shared.budgets.of(key);
                let (shared, tail, key, id) =
                    (self.shared.clone(), tail.clone(), key.to_owned(), id.clone());
                let flight =
                    async move { shared.part(&key, part, &tail, id, owner, need_stored).await };
                let (removed_tx, removed_rx) = oneshot::channel();
                Waited {
                    budget,
                    priority,
                    need_stored,
                    want_unpacked,
                    keep_in_memory,
                    demand_claimed: false,
                    ticket: None,
                    readers: 0,
                    flight: fly(flight),
                    removed: removed_rx.shared(),
                    removed_tx: Some(removed_tx),
                }
            });
            if priority == Priority::Demand {
                waited.priority = Priority::Demand;
                if !waited.demand_claimed {
                    waited.demand_claimed = true;
                    claimed_demand = true;
                }
                if let Some(ticket) = waited.ticket {
                    waited.budget.promote(ticket);
                }
            }
            if need_stored {
                waited.need_stored = true;
            }
            if want_unpacked {
                waited.want_unpacked = true;
            }
            if keep_in_memory {
                waited.keep_in_memory = true;
            }
            waited.readers += 1;
            let flight = waited.flight.clone();
            if priority == Priority::Demand
                && let Some(range) = parts.range_parts.get(&(key.to_owned(), part))
            {
                range.budget.promote(range.ticket);
            }
            flight
        };
        if !new {
            let kind = if need_stored {
                CoalescedKind::PeerStored
            } else if priority == Priority::Demand {
                CoalescedKind::Demand
            } else {
                CoalescedKind::Ahead
            };
            self.shared.memory.record_coalesced(kind);
        }
        Ok((flight, new, claimed_demand, Reading { parts, id }))
    }

    /// Hydrates one part into disk `PartCache` via `join_kind(..., need_stored = true)`, handling
    /// both stored-byte writeback (`review 524 #3374`) and late joins onto an already-unpacked or
    /// mismatched flight (`review 528 #3398`). Returns `Ok(None)` if the object is gone,
    /// `Ok(Some(None))` when hydrated (or best-effort disk writeback attempted), or
    /// `Ok(Some(Some(wait)))` when a late-joined flight left disk `PartCache` empty and must be
    /// retried after that flight leaves `parts.flights`.
    #[allow(clippy::too_many_arguments)]
    async fn hydrate_single_part(
        &self,
        cache: &Arc<Cache>,
        key: &str,
        part: u64,
        tail: &Arc<Tail>,
        stored: extent_frame::Stored,
        owner: Option<Arc<dyn Peer>>,
        total: &mut Hydrated,
    ) -> Result<Option<Option<SkippedInFlight>>, Error> {
        let (flight, new, _, reading) =
            self.join_kind(key, part, tail, Priority::Ahead, owner, true, false, false)?;
        match land(flight).await? {
            FetchedPart::Data(Fetched::Stored { bytes, verified, .. }, source) => {
                if !cache.holds(key, part) && verified == stored {
                    let cache_bg = cache.clone();
                    let key_owned = key.to_owned();
                    let raw_tail = tail.raw.clone();
                    // Best-effort disk hydration from already-verified stored bytes; errors leave
                    // `cache.holds(key, part) == false` for accurate accounting.
                    let _ = host_fs::blocking_async(move || {
                        cache_bg.keep_part_verified(&key_owned, part, &bytes, &stored, &raw_tail)
                    })
                    .await;
                }
                if new && cache.holds(key, part) {
                    total.parts += 1;
                    total.bytes += stored.len;
                    if source == Source::Peer {
                        total.peer_parts += 1;
                        total.peer_bytes += stored.len;
                    } else if source == Source::Bucket {
                        total.gets += 1;
                    }
                }
                if !new && verified != stored && !cache.holds(key, part) {
                    return Ok(Some(Some(SkippedInFlight { part, done: reading.into_removed() })));
                }
                Ok(Some(None))
            }
            FetchedPart::Data(Fetched::Unpacked(_), _) => {
                // Late join onto a flight that already completed or began unpacking before our
                // `need_stored = true` took effect (review 528 #3398): release our reader guard
                // and retry once that flight leaves `parts.flights` if disk `PartCache` is still
                // missing the part.
                if !cache.holds(key, part) {
                    return Ok(Some(Some(SkippedInFlight { part, done: reading.into_removed() })));
                }
                Ok(Some(None))
            }
            FetchedPart::Gone => Ok(None),
        }
    }
}

/// RAII guard for a whole-object hydration flight in `Memory::hydrating` (board 15561).
struct HydratingGuard<'a> {
    map: &'a Mutex<HashMap<String, HydratingFlight>>,
    key: String,
}

impl Drop for HydratingGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap();
        let entry = map.get_mut(&self.key).expect("a hydrating flight its callers keep");
        entry.readers -= 1;
        if entry.readers == 0 {
            let removed = map.remove(&self.key).expect("a hydrating flight its callers keep");
            if let Some(ticket) = removed.ticket {
                removed.budget.cancel(ticket);
            }
        }
    }
}

/// A read waiting for a part's flight, or done with it: one of the readers its flight counts, which
/// goes when they all have.
struct Reading<'a> {
    parts: &'a Mutex<Parts>,
    id: Flown,
}

impl Reading<'_> {
    /// Captures the flight's removal notification and drops this reader guard so that if this was
    /// the last reader, the flight is removed and the returned future resolves immediately
    /// (review 528 #3398).
    fn into_removed(self) -> Shared<oneshot::Receiver<()>> {
        let removed = self
            .parts
            .lock()
            .unwrap()
            .flights
            .get(&self.id)
            .expect("a flight its readers keep")
            .removed
            .clone();
        drop(self);
        removed
    }
}

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        let removed = {
            let mut parts = self.parts.lock().unwrap();
            let waited = parts.flights.get_mut(&self.id).expect("a flight its readers keep");
            waited.readers -= 1;
            if waited.readers == 0 {
                let removed = parts.flights.remove(&self.id).expect("a flight its readers keep");
                if let Some(ticket) = removed.ticket {
                    removed.budget.cancel(ticket);
                }
                Some(removed)
            } else {
                None
            }
        };
        if let Some(mut removed) = removed {
            // Drop `removed.flight` (releasing any held budget `Slot`) BEFORE signaling
            // `removed_tx` so overlap hydration observers wake with the flight already removed and
            // its budget slot returned (review 524 #3368-#3370).
            let tx = removed.removed_tx.take();
            drop(removed);
            if let Some(tx) = tx {
                // `Err(())` means no overlap hydration waiter is observing this flight's removal.
                let _ = tx.send(());
            }
        }
    }
}

enum AuthenticatedCached {
    Unpacked(PartBytes),
    Stored(Vec<u8>),
}

/// Unpacks a Zstd part directly from a mutable slice (such as a reused direct-I/O bounce buffer),
/// avoiding an intermediate `Vec<u8>` allocation for the ciphertext (board 2530 / TASK-567,
/// review 492 #3097).
fn unpack_slice_in_place(
    opened_part: &extent_frame::Part,
    stored: &mut [u8],
    crc_verified: bool,
    recent: &PartMemory,
) -> Result<PartBytes, extent_frame::Error> {
    let len = opened_part.len() as usize;
    let mut out = recent.take_spare_buf(len).unwrap_or_else(|| vec![0; len].into_boxed_slice());
    if crc_verified {
        opened_part.unpack_into_checked(stored, &mut out)?;
    } else {
        opened_part.unpack_into(stored, &mut out)?;
    }
    UNPACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(PartBytes::from_box(out))
}

/// Unpacks an owned stored part buffer in place (avoiding copying the stored ciphertext, avoiding
/// copying the unpacked 1 MiB plaintext into `Arc<[u8]>`, and skipping a redundant CRC pass when
/// `crc_verified` confirms the bytes were checked against `opened_part.stored`; board 12313,
/// board 2530 / TASK-567, review 492 #3096).
fn unpack_owned_with_crc(
    opened_part: &extent_frame::Part,
    mut stored: Vec<u8>,
    crc_verified: bool,
    recent: &PartMemory,
) -> Result<PartBytes, extent_frame::Error> {
    let len = opened_part.len() as usize;
    match opened_part.stored.encoding {
        extent_frame::Encoding::Raw => {
            let opened_len = if crc_verified {
                opened_part.open_checked(&mut stored)?.len()
            } else {
                opened_part.open(&mut stored)?.len()
            };
            if opened_len != len {
                return Err(extent_frame::Error::Corrupt(extent_frame::Corrupt(
                    "an object's raw part, of the wrong length".to_owned(),
                )));
            }
            stored.truncate(len);
            Ok(PartBytes::from_box(stored.into_boxed_slice()))
        }
        extent_frame::Encoding::Zstd => {
            unpack_slice_in_place(opened_part, &mut stored, crc_verified, recent)
        }
    }
}

fn unpack_owned_checked(
    opened_part: &extent_frame::Part,
    stored: Vec<u8>,
    recent: &PartMemory,
) -> Result<PartBytes, extent_frame::Error> {
    unpack_owned_with_crc(opened_part, stored, true, recent)
}

fn unpack_owned(
    opened_part: &extent_frame::Part,
    key: &str,
    number: u64,
    stored: Vec<u8>,
    recent: &PartMemory,
) -> Result<PartBytes, Error> {
    unpack_owned_checked(opened_part, stored, recent).map_err(|err| match err {
        extent_frame::Error::Corrupt(err) => {
            Error::Corrupt(format!("part {number} of {key}: {err}"))
        }
        err => Error::from(err),
    })
}

/// Validates a whole framed object fetched by [`Fetcher::hydrate_object`] (board 15561): checks
/// its trailer, total size, tail CRCs (table + footer), and every stored part's CRC before any
/// byte is written to `PartCache`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn validate_whole_object(
    key: &str,
    bytes: &[u8],
) -> Result<(object::Tail, Vec<(u64, Range<usize>)>), Error> {
    let frame = extent_frame::Frame::of_trailer(bytes)?;
    if frame.size() != bytes.len() as u64 {
        return Err(Error::Corrupt(format!(
            "{key}: whole object length {} differs from frame size {}",
            bytes.len(),
            frame.size()
        )));
    }
    let tail_range = frame.tail();
    let tail_start = usize::try_from(tail_range.start)
        .map_err(|_| Error::Corrupt(format!("{key}: tail start overflows usize")))?;
    let tail_end = usize::try_from(tail_range.end)
        .map_err(|_| Error::Corrupt(format!("{key}: tail end overflows usize")))?;
    let tail_slice = bytes
        .get(tail_start..tail_end)
        .ok_or_else(|| Error::Corrupt(format!("{key}: tail range out of bounds")))?;
    let tail = object::Tail::of(key, tail_slice.to_vec())?;
    let mut parts = Vec::with_capacity(tail.parts.stored.len());
    for (idx, stored) in tail.parts.stored.iter().enumerate() {
        let part = idx as u64;
        let range = stored.range();
        let start = usize::try_from(range.start)
            .map_err(|_| Error::Corrupt(format!("part {part} of {key}: start overflows usize")))?;
        let end = usize::try_from(range.end)
            .map_err(|_| Error::Corrupt(format!("part {part} of {key}: end overflows usize")))?;
        let slice = bytes
            .get(start..end)
            .ok_or_else(|| Error::Corrupt(format!("part {part} of {key}, past its end")))?;
        if stored.check(slice).is_err() {
            return Err(Error::Corrupt(format!("part {part} of {key}, by its CRC")));
        }
        parts.push((part, start..end));
    }
    Ok((tail, parts))
}

/// Validates a contiguous multi-part byte span fetched by [`Fetcher::fetch_ahead_range`]
/// (board 15561): checks bounds and every constituent part's CRC before caching.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn validate_coalesced_run(
    key: &str,
    base_offset: u64,
    bytes: &[u8],
    run: &[(u64, extent_frame::Stored)],
) -> Result<Vec<(u64, Range<usize>)>, Error> {
    let mut slices = Vec::with_capacity(run.len());
    for &(part, stored) in run {
        let rel_start = stored
            .offset
            .checked_sub(base_offset)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| Error::Corrupt(format!("part {part} of {key}: offset underflow")))?;
        let len = usize::try_from(stored.len)
            .map_err(|_| Error::Corrupt(format!("part {part} of {key}: len overflows usize")))?;
        let rel_end = rel_start
            .checked_add(len)
            .ok_or_else(|| Error::Corrupt(format!("part {part} of {key}: end overflows usize")))?;
        let slice = bytes
            .get(rel_start..rel_end)
            .ok_or_else(|| Error::Corrupt(format!("part {part} of {key}, past its end")))?;
        if stored.check(slice).is_err() {
            return Err(Error::Corrupt(format!("part {part} of {key}, by its CRC")));
        }
        slices.push((part, rel_start..rel_end));
    }
    Ok(slices)
}

impl<B: Bucket> Fetching<B> {
    /// Part `part` of the object at `key`, whose tail is `tail`, checked against the CRC the tail
    /// gives: kept, in memory, as one fetched since its first reader looked there is, or in the
    /// cache; or fetched from `owner`, the host that owns it, if another does (without holding a
    /// local GET budget slot so two hosts asking each other cannot deadlock, TASK-542 / board
    /// 2480), or from the bucket once the budget lets its GET go, and kept then; unpacked only
    /// once a read wants it ([`Fetched`]).
    async fn part(
        self: &Arc<Self>,
        key: &str,
        part: u64,
        tail: &Tail,
        id: Flown,
        owner: Option<Arc<dyn Peer>>,
        need_stored: bool,
    ) -> Result<FetchedPart, Error> {
        // Before anything is read, its GET's await among it: a forget meanwhile keeps nothing
        // of it (board 14751), its flight's tail opened under the keys forgotten.
        let forget_gen = self.memory.recent.forget_gen();
        let opened = tail.part(key, part)?;
        let stored = opened.stored;
        let (initial_priority, initial_need_stored, initial_want_unpacked) = self
            .memory
            .parts
            .lock()
            .unwrap()
            .flights
            .get(&id)
            .map_or((Priority::Demand, need_stored, false), |w| {
                (w.priority, w.need_stored, w.want_unpacked)
            });
        let cached = if initial_need_stored {
            self.recent_stored_entry(key, part, stored)
        } else {
            self.recent_part(key, part)
        };
        if let Some(fetched) = cached {
            self.memory.found_part(Source::Memory, stored.len, initial_priority);
            return Ok(FetchedPart::Data(fetched, Source::Memory));
        }
        // Board 15915: if a coalesced read-ahead range GET (`fetch_coalesced_run`) is already
        // downloading this part into `PartCache`, promote its budget ticket on demand and wait for
        // it to finish writing to `PartCache` before probing `PartCache` below, preventing
        // duplicate bucket GETs on sequential scans.
        let in_range = {
            let parts = self.memory.parts.lock().unwrap();
            let demand = parts.flights.get(&id).is_some_and(|w| w.priority == Priority::Demand);
            parts.range_parts.get(&(key.to_owned(), part)).map(|entry| {
                if demand {
                    entry.budget.promote(entry.ticket);
                }
                entry.done.clone()
            })
        };
        if let Some(done) = in_range {
            // A cancelled range-fetch sender (`Err(Canceled)`) means the range GET ended without
            // completing; fall through to re-probe PartCache / issue a normal part fetch.
            let _ = done.await;
        }
        // Likewise a whole-object GET of its object on the wire, of an object small enough that
        // the rest of its transfer costs a few parts' (board 16982): joined as one of its readers,
        // so that its callers' going cancels nothing under it, then PartCache probed below. Never
        // one still waiting for its place, behind every `Demand`, nor one of an object past the
        // whole-GET ceiling, which would give way to range GETs waiting for this flight.
        let ceiling = MAX_WHOLE_HYDRATE_BYTES.min(self.budgets.of(key).limits().bytes);
        let size = tail.parts().frame.size();
        let whole = {
            let mut hydrating = self.memory.hydrating.lock().unwrap();
            hydrating.get_mut(key).and_then(|entry| {
                let on_wire = entry.wire.downloading.load(Ordering::Acquire);
                let waits = on_wire && size <= WHOLE_WAITED_MAX.min(ceiling);
                if !waits {
                    log::debug!(
                        "cladefs: part {part} of {key} fetched beside its whole-object \
                         hydration (on the wire: {on_wire}, {size} bytes, ceiling {ceiling})"
                    );
                }
                waits.then(|| {
                    entry.readers += 1;
                    entry.wire.waited.store(true, Ordering::Release);
                    entry.flight.clone()
                })
            })
        };
        if let Some(whole) = whole {
            let _joined = HydratingGuard { map: &self.memory.hydrating, key: key.to_owned() };
            // Its failing, or the object gone, falls through to the part's own fetch below, which
            // says so authoritatively.
            let _ = land(whole).await;
        }
        let (want_unpacked_for_cache, need_stored_for_cache) = self
            .memory
            .parts
            .lock()
            .unwrap()
            .flights
            .get(&id)
            .map_or((initial_want_unpacked, initial_need_stored), |w| {
                (w.want_unpacked, w.need_stored)
            });
        let mut pre_unpacked: Option<PartBytes> = None;
        // Review 492 #3097: on Zstd plaintext reads that do not need stored bytes, read & unpack
        // directly from the cache's reused direct-I/O bounce buffer without allocating an
        // intermediate `Vec<u8>` for the ciphertext.
        let mut tried_zstd_in_place = false;
        if want_unpacked_for_cache
            && !need_stored_for_cache
            && stored.encoding == extent_frame::Encoding::Zstd
            && let Ok(opened_parts) = tail.opened(&self.memory.keys, key)
        {
            let opened_part = part_of(&opened_parts, key, part)?;
            if opened_part.is_keyed_open() && !opened_part.as_is() {
                tried_zstd_in_place = true;
                match self
                    .kept_with(key, part, |cached_stored, bytes| {
                        unpack_slice_in_place(
                            &opened_part,
                            bytes,
                            cached_stored == opened_part.stored,
                            &self.memory.recent,
                        )
                    })
                    .await?
                {
                    Some(Ok(plain)) => {
                        let priority = self
                            .memory
                            .parts
                            .lock()
                            .unwrap()
                            .flights
                            .get(&id)
                            .map_or(initial_priority, |w| w.priority);
                        self.memory.found_part(Source::PartCache, stored.len, priority);
                        let plain = self.memory.recent.admit_bucket_unpacked(
                            key,
                            part,
                            plain,
                            self.cache.is_some().then_some(forget_gen),
                        );
                        return Ok(FetchedPart::Data(Fetched::Unpacked(plain), Source::PartCache));
                    }
                    Some(Err(extent_frame::Error::Corrupt(err))) => {
                        log::warn!(
                            "cladefs: part {part} of {key} in PartCache fails its authentication \
                             tag: {err}; evicting and refetching"
                        );
                        self.forget_kept(key, part).await;
                    }
                    Some(Err(err)) => return Err(Error::from(err)),
                    None => {}
                }
            }
        }
        let cached_disk = if tried_zstd_in_place {
            None
        } else {
            match self.kept_meta(key, part).await? {
                Some((cached_stored, bytes)) => {
                    // Review 473 #2983 & board 2530 (TASK-567): if we hold the key, verify cached
                    // bytes against the AEAD/GMAC tag before serving them, unpacking owned
                    // `Vec<u8>` in place on demand reads without copying stored bytes or
                    // re-checking CRC32 when the cache's `Stored` metadata matches.
                    match self.authenticate_cached_owned(
                        &id,
                        key,
                        part,
                        tail,
                        cached_stored,
                        bytes,
                        need_stored,
                    )? {
                        Ok(AuthenticatedCached::Unpacked(plain)) => {
                            let priority = self
                                .memory
                                .parts
                                .lock()
                                .unwrap()
                                .flights
                                .get(&id)
                                .map_or(initial_priority, |w| w.priority);
                            self.memory.found_part(Source::PartCache, stored.len, priority);
                            let plain = self.memory.recent.admit_bucket_unpacked(
                                key,
                                part,
                                plain,
                                self.cache.is_some().then_some(forget_gen),
                            );
                            return Ok(FetchedPart::Data(
                                Fetched::Unpacked(plain),
                                Source::PartCache,
                            ));
                        }
                        Ok(AuthenticatedCached::Stored(bytes)) => {
                            let priority = self
                                .memory
                                .parts
                                .lock()
                                .unwrap()
                                .flights
                                .get(&id)
                                .map_or(initial_priority, |w| w.priority);
                            self.memory.found_part(Source::PartCache, stored.len, priority);
                            Some(bytes)
                        }
                        Err(Some(err)) => {
                            log::warn!(
                                "cladefs: part {part} of {key} in PartCache fails its \
                                 authentication tag: {err}; evicting and refetching"
                            );
                            self.forget_kept(key, part).await;
                            None
                        }
                        Err(None) => None,
                    }
                }
                None => None,
            }
        };
        let (bytes, source) = match cached_disk {
            Some(bytes) => (bytes, Source::PartCache),
            None => {
                let from_peer = match owner {
                    Some(owner) => match owner
                        .part_with_priority(key, part, initial_priority == Priority::Ahead)
                        .await
                    {
                        Some(bytes)
                            if bytes.len() as u64 == stored.len && stored.check(&bytes).is_ok() =>
                        {
                            // Board 2622 (TASK-613, review 473 #2982): require positive
                            // cryptographic tag verification (DEK loaded, `is_keyed_open()`)
                            // BEFORE caching peer bytes in `PartCache` or `PartMemory`; keyless
                            // readers and tag failures fall back to the bucket.
                            match self.authenticate_stored(
                                &id,
                                key,
                                part,
                                tail,
                                &bytes,
                                need_stored,
                                true,
                            )? {
                                Ok(unpacked) => {
                                    pre_unpacked = unpacked;
                                    owner.gave(stored.len);
                                    let priority = self
                                        .memory
                                        .parts
                                        .lock()
                                        .unwrap()
                                        .flights
                                        .get(&id)
                                        .map_or(initial_priority, |w| w.priority);
                                    self.memory.found_part(Source::Peer, stored.len, priority);
                                    Some(bytes)
                                }
                                Err(Some(err)) => {
                                    log::warn!(
                                        "cladefs: part {part} of {key}, from its owner, fails \
                                         its authentication tag: {err}"
                                    );
                                    owner.failed();
                                    None
                                }
                                Err(None) => None,
                            }
                        }
                        Some(_) => {
                            log::warn!(
                                "cladefs: part {part} of {key}, from its owner, fails its CRC"
                            );
                            owner.failed();
                            None
                        }
                        None => None,
                    },
                    None => None,
                };
                let (fetched, source) = match from_peer {
                    Some(bytes) => (Some(bytes), Source::Peer),
                    None => {
                        let budget = self.budgets.of(key);
                        let given = {
                            let mut parts = self.memory.parts.lock().unwrap();
                            let priority =
                                parts.flights.get(&id).map_or(Priority::Demand, |w| w.priority);
                            let (ticket, given) = budget.enter(priority, PART);
                            if let Some(waited) = parts.flights.get_mut(&id) {
                                waited.ticket = Some(ticket);
                            }
                            given
                        };
                        let slot = given.await;
                        let fetched = self.fetch_bucket(key, part, &stored).await;
                        drop(slot);
                        let fetched = fetched?;
                        if fetched.is_some() {
                            let priority = self
                                .memory
                                .parts
                                .lock()
                                .unwrap()
                                .flights
                                .get(&id)
                                .map_or(initial_priority, |w| w.priority);
                            self.memory.found_part(Source::Bucket, stored.len, priority);
                        }
                        (fetched, Source::Bucket)
                    }
                };
                let Some(fetched) = fetched else { return Ok(FetchedPart::Gone) };
                self.keep(key, part, &fetched, &stored, &tail.raw).await;
                (fetched, source)
            }
        };
        // For plaintext reads with no peer `stored_part` caller joined on this flight
        // (`want_unpacked_now && !need_stored_now`), unpack once inside the shared flight in place
        // so concurrent readers share one decrypt+decompress, avoid copying the stored/unpacked
        // buffers, and never insert `Stored` into `PartMemory` only to replace it immediately
        // (board 12313, board 15886). When a peer `stored_part` caller joined (`need_stored_now`),
        // return `Fetched::Stored` so both local readers and peer callers share one bucket GET
        // (board 15572). Bulk `fetch_ahead` (`!keep_in_memory`) skips `PartMemory` LRU insertion
        // so it never evicts hot foreground demand entries (board 15557).
        let (want_unpacked_now, need_stored_now, keep_in_memory) = self
            .memory
            .parts
            .lock()
            .unwrap()
            .flights
            .get(&id)
            .map_or((false, need_stored, true), |w| {
                (w.want_unpacked, w.need_stored, w.keep_in_memory)
            });
        if want_unpacked_now && !need_stored_now {
            if let Some(plain) = pre_unpacked {
                let plain = self.memory.recent.admit_bucket_unpacked(
                    key,
                    part,
                    plain,
                    self.cache.is_some().then_some(forget_gen),
                );
                return Ok(FetchedPart::Data(Fetched::Unpacked(plain), source));
            }
            match tail.opened(&self.memory.keys, key) {
                Ok(opened_parts) => {
                    let opened_part = part_of(&opened_parts, key, part)?;
                    if !opened_part.as_is() && opened_part.check_open().is_ok() {
                        let plain =
                            unpack_owned(&opened_part, key, part, bytes, &self.memory.recent)?;
                        let plain = self.memory.recent.admit_bucket_unpacked(
                            key,
                            part,
                            plain,
                            self.cache.is_some().then_some(forget_gen),
                        );
                        return Ok(FetchedPart::Data(Fetched::Unpacked(plain), source));
                    }
                }
                Err(Error::NoKey(_)) => {}
                Err(err) => return Err(err),
            }
        }
        let fetched = Fetched::Stored {
            bytes: bytes.into(),
            verified: stored,
            as_is_lease: Arc::new(std::sync::OnceLock::new()),
        };
        if self.cache.is_some() && keep_in_memory {
            let recent = &self.memory.recent;
            if need_stored_now {
                recent.put_bucket_if_not_unpacked(key, part, fetched.clone(), forget_gen);
            } else {
                recent.put_bucket_at_gen(key, part, fetched.clone(), forget_gen);
            }
        }
        Ok(FetchedPart::Data(fetched, source))
    }

    /// Coalesced fallback single-part bucket GET for [`Fetcher::stored_part_sourced_with`] when a
    /// coalesced flight unpacked in place before late peer callers joined and `PartCache` no
    /// longer held the stored bytes (review 372 #2233).
    async fn fetch_stored_fallback_coalesced(
        self: &Arc<Self>,
        key: &str,
        part: u64,
        stored: extent_frame::Stored,
        tail: Arc<Tail>,
        priority: Priority,
    ) -> Result<Option<Arc<[u8]>>, Error> {
        let map = &self.memory.stored_fallbacks;
        let id = (key.to_owned(), part);
        let flight = {
            let mut fallbacks = map.lock().unwrap();
            let entry = fallbacks.entry(id.clone()).or_insert_with(|| {
                let shared = Arc::clone(self);
                let key = key.to_owned();
                let tail = Arc::clone(&tail);
                let fut = async move {
                    let budget = shared.budgets.of(&key);
                    let slot = budget.hold(priority, PART).await;
                    let fetched = shared.fetch_bucket(&key, part, &stored).await;
                    drop(slot);
                    let fetched = fetched?;
                    if let Some(bytes) = fetched {
                        shared.memory.found_part(Source::Bucket, stored.len, priority);
                        shared.keep(&key, part, &bytes, &stored, &tail.raw).await;
                        Ok(Some(Arc::<[u8]>::from(bytes)))
                    } else {
                        Ok(None)
                    }
                };
                (0, fly(fut))
            });
            entry.0 += 1;
            entry.1.clone()
        };
        struct Guard<'a> {
            map: &'a Mutex<HashMap<(String, u64), (usize, Flight<Option<Arc<[u8]>>>)>>,
            id: (String, u64),
        }
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                let mut map = self.map.lock().unwrap();
                if let Some(entry) = map.get_mut(&self.id) {
                    entry.0 = entry.0.saturating_sub(1);
                    if entry.0 == 0 {
                        map.remove(&self.id);
                    }
                }
            }
        }
        let _guard = Guard { map, id };
        land(flight).await
    }

    /// Whether any part of the object at `key` is kept in `cache`, or in a part's or a range's
    /// flight: what a whole-object GET would fetch again (board 16982).
    fn partly_had(&self, cache: &Cache, key: &str) -> bool {
        if cache.holds_any(key) {
            return true;
        }
        let parts = self.memory.parts.lock().unwrap();
        parts.flights.keys().any(|(flown, _, _)| flown == key)
            || parts.range_parts.keys().any(|(ranged, _)| ranged == key)
    }

    /// Fetches a whole framed object (`key`) in one bounded bucket GET under `Priority::Ahead`
    /// (`<= MAX_WHOLE_HYDRATE_BYTES`, falling back to bounded range GETs if oversized; review 372
    /// #2211), validates its tail and every part CRC, and writes missing parts directly into
    /// `PartCache` without inserting into `PartMemory` while holding the budget slot until the
    /// buffer is released (board 15561, review 372 #2211/#2212/#2219).
    async fn hydrate_object_now(
        self: &Arc<Self>,
        key: &str,
        wire: &OnWire,
    ) -> Result<Hydrated, Error> {
        let Some(cache) = &self.cache else { return Ok(Hydrated::default()) };
        if cache.holds_all(key) {
            return Ok(Hydrated::default());
        }
        let budget = self.budgets.of(key);
        let cap = MAX_WHOLE_HYDRATE_BYTES.min(budget.limits().bytes);
        let reserve = HYDRATE_BUDGET_BYTES.min(cap);
        let given = {
            let mut hydrating = self.memory.hydrating.lock().unwrap();
            let (ticket, given) = budget.enter(Priority::Ahead, reserve);
            if let Some(entry) = hydrating.get_mut(key) {
                entry.ticket = Some(ticket);
            }
            given
        };
        let slot = given.await;
        // Nor once it had its place: the cache may have gone offline meanwhile (board 16982).
        if cache.holds_all(key) || !cache.fills() {
            drop(slot);
            return Ok(Hydrated::default());
        }
        // Reads came while it waited for its place, as a boot's do, held back as it is behind
        // them: only what they left, by range GETs that join what is under way, as
        // `hydrate_object` does when they came first (board 16982). Not `check_whole`: this is the
        // whole-object hydration it would wait for. A read that comes once the GET is under way
        // fetches its part beside it, rather than wait behind a speculative transfer.
        // Checked, and marked on the wire if not, under the lock a part's read takes to see whether
        // to wait for it: either it sees the read's flight, or the read sees it on the wire.
        let partly = {
            let _hydrating = self.memory.hydrating.lock().unwrap();
            let partly = self.partly_had(cache, key);
            if !partly {
                wire.downloading.store(true, Ordering::Release);
            }
            partly
        };
        if partly {
            log::debug!("cladefs: whole-object hydration of {key} by range: reads came first");
            drop(slot);
            let helper = Fetcher { shared: Arc::clone(self), streams: Arc::default(), spawn: None };
            return helper.fetch_ahead_range_inner(key, 0..u64::MAX, false).await;
        }
        log::debug!("cladefs: whole-object hydration of {key} on the wire");
        trace::note(Some(Source::Bucket));
        let got =
            bucket::get_range(&*self.bucket, key, ByteRange::Bounded(0..cap.saturating_add(1)))
                .await;
        let bytes = match got {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                drop(slot);
                return Ok(Hydrated::default());
            }
            Err(bucket::Unread::Past(_)) => {
                drop(slot);
                return Err(Error::Corrupt(format!("{key}: empty object")));
            }
            Err(bucket::Unread::Refused(refused)) => {
                drop(slot);
                return Err(refused.into());
            }
        };
        self.memory.record_bucket_get(BucketGetKind::Whole, bytes.len() as u64);
        if (bytes.len() as u64) > cap {
            // Off the wire for part reads, under their lock: none joins it from here. One that
            // joined trusted a tail of it saying it is within the ceiling, which it is not: corrupt,
            // and failed so, as range GETs would wait for that read's flight (review 1035).
            let waited = {
                let _hydrating = self.memory.hydrating.lock().unwrap();
                wire.downloading.store(false, Ordering::Release);
                wire.waited.load(Ordering::Acquire)
            };
            if waited {
                drop(bytes);
                drop(slot);
                return Err(Error::Corrupt(format!(
                    "{key}: past {cap} bytes, though a tail of it says it is within them"
                )));
            }
            // Object exceeds the bounded whole-GET ceiling: drop the buffer and slot before
            // falling back to bounded `MAX_COALESCED_BYTES` range GETs (review 372 #2211).
            drop(bytes);
            drop(slot);
            let helper = Fetcher { shared: Arc::clone(self), streams: Arc::default(), spawn: None };
            return helper.fetch_ahead_range_inner(key, 0..u64::MAX, false).await;
        }
        let (raw_tail, part_slices) = validate_whole_object(key, &bytes)?;
        let parsed_tail = Tail::of(key, raw_tail.clone())?;
        let tail_size = parsed_tail.size();
        self.memory.found_tail(Source::Bucket);
        self.memory.tails.lock().unwrap().insert_ready(key, Arc::new(parsed_tail), tail_size);
        let key_owned = key.to_owned();
        let (parts_kept, bytes_kept) = host_fs::blocking_async(|| {
            if let Err(err) = cache.keep_tail(&key_owned, &raw_tail) {
                log::warn!("cladefs: keeping hydrated tail of {key_owned} in the cache: {err}");
                return (0u64, 0u64);
            }
            let mut count = 0u64;
            let mut written_bytes = 0u64;
            for &(part, ref range) in &part_slices {
                if cache.holds(&key_owned, part) {
                    continue;
                }
                let slice = &bytes[range.start..range.end];
                let stored = raw_tail.parts.stored.get(part as usize);
                let kept = match stored {
                    Some(stored) => {
                        cache.keep_part_verified(&key_owned, part, slice, stored, &raw_tail)
                    }
                    None => cache.keep_part_checked(&key_owned, part, slice),
                };
                match kept {
                    Ok(true) => {
                        count += 1;
                        written_bytes += slice.len() as u64;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        log::warn!(
                            "cladefs: keeping hydrated part {part} of {key_owned} in the cache: {err}"
                        );
                    }
                }
            }
            (count, written_bytes)
        })
        .await;
        log::debug!(
            "cladefs: whole-object hydration of {key} kept {parts_kept} of {} parts",
            part_slices.len()
        );
        // Release the full object buffer BEFORE releasing the budget byte reservation (review 372 #2211).
        drop(bytes);
        drop(slot);
        for &(part, ref range) in &part_slices {
            if range.end >= range.start {
                self.memory.found_part(
                    Source::Bucket,
                    (range.end - range.start) as u64,
                    Priority::Ahead,
                );
            }
            let _ = part;
        }
        Ok(Hydrated { parts: parts_kept, bytes: bytes_kept, gets: 1, ..Hydrated::default() })
    }

    /// Fetches a contiguous run of >= 2 missing parts in one bounded range GET under
    /// `Priority::Ahead`, validates every part CRC, and writes them to `PartCache` without
    /// polluting `PartMemory`, retaining the budget reservation until the buffer is released
    /// (board 15561, review 372 #2211/#2212/#2219). Claims unclaimed parts atomically in
    /// `memory.parts.range_parts` with a cancellable budget ticket and completion signal so
    /// overlapping range calls and foreground demand reads coalesce onto the in-flight range GET
    /// without issuing duplicate bucket GETs (board 15915).
    async fn fetch_coalesced_run_tracking(
        &self,
        key: &str,
        run: &[(u64, extent_frame::Stored)],
        tail: &object::Tail,
    ) -> Result<(Hydrated, Vec<SkippedInFlight>), Error> {
        let Some(cache) = &self.cache else {
            return Ok((Hydrated::default(), Vec::new()));
        };
        struct RangeRunGuard<'a> {
            parts: &'a Mutex<Parts>,
            claimed: Vec<(String, u64)>,
            pending_ticket: Option<(Arc<Budget>, u64)>,
            done_tx: Option<oneshot::Sender<()>>,
        }
        impl Drop for RangeRunGuard<'_> {
            fn drop(&mut self) {
                if !self.claimed.is_empty() {
                    let mut parts = self.parts.lock().unwrap();
                    for k in self.claimed.drain(..) {
                        parts.range_parts.remove(&k);
                    }
                }
                if let Some((budget, ticket)) = self.pending_ticket.take() {
                    budget.cancel(ticket);
                }
                if let Some(tx) = self.done_tx.take() {
                    // `Err(())` means no foreground readers are waiting on this range fetch.
                    let _ = tx.send(());
                }
            }
        }
        let budget = self.budgets.of(key);
        let mut total = Hydrated::default();
        let mut skipped = Vec::new();
        let mut cursor = 0usize;
        while cursor < run.len() {
            // Review 515 #3293 / review 518 #3308 / board 15968: claim only maximal contiguous
            // unclaimed sub-runs under `memory.parts`, classifying each candidate once and
            // recording any active in-flight handles for parts skipped due to concurrent claims.
            let next_claim = {
                let mut parts = self.memory.parts.lock().unwrap();
                let classify = |parts: &Parts, part: u64| -> Option<Option<SkippedInFlight>> {
                    if cache.holds(key, part) {
                        Some(None)
                    } else if let Some(entry) = parts.range_parts.get(&(key.to_owned(), part)) {
                        Some(Some(SkippedInFlight { part, done: entry.done.clone() }))
                    } else if let Some(w) = parts
                        .flights
                        .get(&(key.to_owned(), part, false))
                        .or_else(|| parts.flights.get(&(key.to_owned(), part, true)))
                    {
                        Some(Some(SkippedInFlight { part, done: w.removed.clone() }))
                    } else {
                        None
                    }
                };
                let mut claimed_run = Vec::new();
                while cursor < run.len() {
                    let item = run[cursor];
                    cursor += 1;
                    if let Some(maybe_wait) = classify(&parts, item.0) {
                        if let Some(wait) = maybe_wait {
                            skipped.push(wait);
                        }
                    } else {
                        claimed_run.push(item);
                        while cursor < run.len() {
                            let next = run[cursor];
                            cursor += 1;
                            if let Some(maybe_wait) = classify(&parts, next.0) {
                                if let Some(wait) = maybe_wait {
                                    skipped.push(wait);
                                }
                                break;
                            }
                            claimed_run.push(next);
                        }
                        break;
                    }
                }
                if claimed_run.is_empty() {
                    None
                } else {
                    let first = claimed_run[0].1;
                    let last = claimed_run[claimed_run.len() - 1].1;
                    let start = first.offset;
                    let end = last.offset.checked_add(last.len).ok_or_else(|| {
                        Error::Corrupt(format!("{key}: coalesced range end overflows u64"))
                    })?;
                    let span_bytes = end.saturating_sub(start);
                    // Account the full span against the bucket budget (using Budget's
                    // oversized-single-request semantics if a span exceeds `budget.limits().bytes`)
                    // rather than clamping and under-accounting the actual transfer (board 15969,
                    // review 515 #3302).
                    let reserve = span_bytes.max(PART);
                    let (ticket, given) = budget.enter(Priority::Ahead, reserve);
                    let (done_tx, done_rx) = oneshot::channel();
                    let done = done_rx.shared();
                    let mut claimed_keys = Vec::with_capacity(claimed_run.len());
                    for &(part, _) in &claimed_run {
                        let k = (key.to_owned(), part);
                        parts.range_parts.insert(
                            k.clone(),
                            RangeFlight { done: done.clone(), budget: budget.clone(), ticket },
                        );
                        claimed_keys.push(k);
                    }
                    let guard = RangeRunGuard {
                        parts: &self.memory.parts,
                        claimed: claimed_keys,
                        pending_ticket: Some((budget.clone(), ticket)),
                        done_tx: Some(done_tx),
                    };
                    Some((claimed_run, start, end, given, guard))
                }
            };
            let Some((claimed_run, start, end, given, mut guard)) = next_claim else {
                break;
            };
            let slot = given.await;
            guard.pending_ticket = None;
            trace::note(Some(Source::Bucket));
            let got = bucket::get_range(&*self.bucket, key, ByteRange::Bounded(start..end)).await;
            let fetched = match got {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    drop(slot);
                    return Ok((total, Vec::new()));
                }
                Err(bucket::Unread::Past(_)) => {
                    drop(slot);
                    return Err(Error::Corrupt(format!(
                        "{key}: coalesced range {start}..{end} past end"
                    )));
                }
                Err(bucket::Unread::Refused(refused)) => {
                    drop(slot);
                    return Err(refused.into());
                }
            };
            self.memory.record_bucket_get(BucketGetKind::Coalesced, fetched.len() as u64);
            let slices = validate_coalesced_run(key, start, &fetched, &claimed_run)?;
            let key_owned = key.to_owned();
            let (parts_kept, bytes_kept) = host_fs::blocking_async(|| {
                let mut count = 0u64;
                let mut bytes = 0u64;
                for ((part, range), &(_, stored)) in slices.iter().zip(claimed_run.iter()) {
                    let part = *part;
                    if cache.holds(&key_owned, part) {
                        continue;
                    }
                    let slice = &fetched[range.start..range.end];
                    match cache.keep_part_verified(&key_owned, part, slice, &stored, tail) {
                        Ok(true) => {
                            count += 1;
                            bytes += slice.len() as u64;
                        }
                        Ok(false) => {}
                        Err(err) => {
                            log::warn!(
                                "cladefs: keeping coalesced part {part} of {key_owned} in the cache: {err}"
                            );
                        }
                    }
                }
                (count, bytes)
            })
            .await;
            drop(fetched);
            drop(slot);
            for &(_, stored) in &claimed_run {
                self.memory.found_part(Source::Bucket, stored.len, Priority::Ahead);
            }
            drop(guard);
            total.parts += parts_kept;
            total.bytes += bytes_kept;
            total.gets += 1;
        }
        Ok((total, skipped))
    }

    /// The stored bytes of part `part` of the object at `key`, stored as `stored` says, fetched by
    /// a GET of the bucket's and checked against its CRC. None if the object is gone. The bucket's
    /// failing the CRC, or past the object's end, are corrupt: the object at a key is the one its
    /// tail is of, for good (TASK-407).
    async fn fetch_bucket(
        &self,
        key: &str,
        part: u64,
        stored: &extent_frame::Stored,
    ) -> Result<Option<Vec<u8>>, Error> {
        let range = ByteRange::Bounded(stored.range());
        trace::note(Some(Source::Bucket));
        match bucket::get_range(&*self.bucket, key, range).await {
            Ok(Some(fetched)) if stored.check(&fetched).is_ok() => {
                self.memory.record_bucket_get(BucketGetKind::Part, fetched.len() as u64);
                Ok(Some(fetched))
            }
            Ok(None) => Ok(None),
            Ok(Some(_)) => Err(Error::Corrupt(format!("part {part} of {key}, by its CRC"))),
            Err(bucket::Unread::Past(_)) => {
                Err(Error::Corrupt(format!("part {part} of {key}, past its end")))
            }
            Err(bucket::Unread::Refused(refused)) => Err(refused.into()),
        }
    }

    /// Part `part` of the object at `key`, if fetched last and kept in the host's memory.
    fn recent_part(&self, key: &str, part: u64) -> Option<Fetched> {
        self.cache.as_ref()?;
        self.memory.recent.get_bucket(key, part)
    }

    /// Stored bytes of part `part` of the object at `key`, if kept unpacked-not-yet in memory and
    /// verified against `expected` (review 492 #3096).
    fn recent_stored(
        &self,
        key: &str,
        part: u64,
        expected: extent_frame::Stored,
    ) -> Option<Arc<[u8]>> {
        self.cache.as_ref()?;
        self.memory.recent.get_bucket_stored(key, part, expected)
    }

    fn recent_stored_entry(
        &self,
        key: &str,
        part: u64,
        expected: extent_frame::Stored,
    ) -> Option<Fetched> {
        self.cache.as_ref()?;
        self.memory.recent.get_bucket_stored_entry(key, part, expected)
    }

    /// What `io` does with the files of its cache, if it keeps one: behind the unified async disk
    /// boundary ([`host_fs::blocking_async`]).
    async fn cached<T>(&self, io: impl FnOnce(&Cache) -> T) -> Option<T> {
        let cache = self.cache.as_deref()?;
        Some(host_fs::blocking_async(|| io(cache)).await)
    }

    /// The stored bytes of part `part` of the object at `key`, along with the `Stored` descriptor
    /// from the cache's tail whose CRC was verified ([`Cache::part_meta`]). Hardware disk I/O
    /// errors (`EIO`/`ENODEV`/`ENXIO`/`EROFS`/`ESTALE`) already recorded against shard health are
    /// treated as cache misses so the discovering read falls back to the bucket instead of failing
    /// (board 15093, review 318 #1845), while unexpected non-disk local errors (e.g. `EISDIR`)
    /// fail hard so bugs do not silently turn into bucket traffic (TASK-528).
    async fn kept_meta(
        &self,
        key: &str,
        part: u64,
    ) -> Result<Option<(extent_frame::Stored, Vec<u8>)>, Error> {
        let Some(result) = self.cached(|cache| cache.part_meta(key, part)).await else {
            return Ok(None);
        };
        match result {
            Ok(found) => Ok(found),
            Err(err) if crate::cache::is_disk_io_error(&err) => {
                log::warn!(
                    "cladefs: part {part} of {key} from the part cache hit disk I/O error ({err}); \
                     falling back to bucket"
                );
                Ok(None)
            }
            Err(err) => {
                Err(Error::Read(format!("part {part} of {key} from the part cache: {err}")))
            }
        }
    }

    /// Reads part `part` of `key` from `PartCache` directly into a reused direct-I/O bounce buffer
    /// and invokes `f(cached_stored, bytes)` in place without allocating an intermediate `Vec<u8>`
    /// (board 2530 / TASK-567, review 492 #3097).
    async fn kept_with<R>(
        &self,
        key: &str,
        part: u64,
        f: impl FnMut(extent_frame::Stored, &mut [u8]) -> R,
    ) -> Result<Option<R>, Error> {
        let Some(result) = self.cached(|cache| cache.with_part(key, part, f)).await else {
            return Ok(None);
        };
        match result {
            Ok(found) => Ok(found),
            Err(err) if crate::cache::is_disk_io_error(&err) => {
                log::warn!(
                    "cladefs: part {part} of {key} from the part cache hit disk I/O error ({err}); \
                     falling back to bucket"
                );
                Ok(None)
            }
            Err(err) => {
                Err(Error::Read(format!("part {part} of {key} from the part cache: {err}")))
            }
        }
    }

    /// Authenticates owned `PartCache` `bytes` (already CRC-checked by `Cache::part_meta` against
    /// `cached_stored`) against the AEAD/GMAC/sectors tag of `part`, unpacking in place without
    /// extra copies or redundant CRC when `demand_now && !need_stored_now` and `cached_stored ==
    /// opened_part.stored` (board 2530 / TASK-567, review 473 #2983, review 492 #3096).
    #[allow(clippy::too_many_arguments)]
    fn authenticate_cached_owned(
        &self,
        id: &Flown,
        key: &str,
        part: u64,
        tail: &Tail,
        cached_stored: extent_frame::Stored,
        bytes: Vec<u8>,
        need_stored: bool,
    ) -> Result<Result<AuthenticatedCached, Option<extent_frame::Corrupt>>, Error> {
        let (want_unpacked_now, need_stored_now) = self
            .memory
            .parts
            .lock()
            .unwrap()
            .flights
            .get(id)
            .map_or((false, need_stored), |w| (w.want_unpacked, w.need_stored));
        match tail.opened(&self.memory.keys, key) {
            Ok(opened_parts) => {
                let opened_part = part_of(&opened_parts, key, part)?;
                let crc_verified = cached_stored == opened_part.stored;
                if !opened_part.is_keyed_open() {
                    // Review 477 #3014: never trust unverified `PartCache` bytes for keyless
                    // `Authenticated` objects (`is_unchecked()`); for keyless `Encrypted`
                    // (`Locked`), allow `PartCache` only when serving raw ciphertext to a peer
                    // (`need_stored_now`), where the peer verifies the AEAD tag.
                    let allow = need_stored_now && !opened_part.is_unchecked() && crc_verified;
                    return Ok(if allow {
                        Ok(AuthenticatedCached::Stored(bytes))
                    } else {
                        Err(None)
                    });
                }
                if want_unpacked_now && !need_stored_now {
                    match unpack_owned_with_crc(
                        &opened_part,
                        bytes,
                        crc_verified,
                        &self.memory.recent,
                    ) {
                        Ok(plain) => Ok(Ok(AuthenticatedCached::Unpacked(plain))),
                        Err(extent_frame::Error::Corrupt(err)) => Ok(Err(Some(err))),
                        Err(err) => Err(Error::from(err)),
                    }
                } else {
                    let verified = if crc_verified {
                        opened_part.verify_stored_checked(&bytes)
                    } else {
                        opened_part.verify_stored(&bytes)
                    };
                    match verified {
                        Ok(()) => Ok(Ok(AuthenticatedCached::Stored(bytes))),
                        Err(extent_frame::Error::Corrupt(err)) => Ok(Err(Some(err))),
                        Err(extent_frame::Error::NoKey(_)) => {
                            Ok(Ok(AuthenticatedCached::Stored(bytes)))
                        }
                        Err(err) => Err(Error::from(err)),
                    }
                }
            }
            Err(Error::NoKey(_)) => {
                Ok(if need_stored_now && cached_stored == tail.part(key, part)?.stored {
                    Ok(AuthenticatedCached::Stored(bytes))
                } else {
                    Err(None)
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Authenticates `bytes` (already CRC-checked) against the AEAD/GMAC/sectors tag of `part`
    /// when this host holds the object's DEK (`is_keyed_open()`), unpacking in one pass on demand
    /// flights that don't also need stored bytes (board 2622, review 473 #2982/#2983).
    /// When `require_keyed` is `true` (peer bytes), returns `Ok(Err(None))` whenever the DEK is
    /// unavailable (including keyless `Authenticated` objects) so unauthenticated bytes are never
    /// admitted into cache.
    #[allow(clippy::too_many_arguments)]
    fn authenticate_stored(
        &self,
        id: &Flown,
        key: &str,
        part: u64,
        tail: &Tail,
        bytes: &[u8],
        need_stored: bool,
        require_keyed: bool,
    ) -> Result<Result<Option<PartBytes>, Option<extent_frame::Corrupt>>, Error> {
        let (want_unpacked_now, need_stored_now) = self
            .memory
            .parts
            .lock()
            .unwrap()
            .flights
            .get(id)
            .map_or((false, need_stored), |w| (w.want_unpacked, w.need_stored));
        match tail.opened(&self.memory.keys, key) {
            Ok(opened_parts) => {
                let opened_part = part_of(&opened_parts, key, part)?;
                if !opened_part.is_keyed_open() {
                    // Review 477 #3014: never trust unverified `PartCache` or peer bytes for
                    // keyless `Authenticated` objects (`is_unchecked()`); for keyless `Encrypted`
                    // (`Locked`), allow `PartCache` only when serving raw ciphertext to a peer
                    // (`!require_keyed && need_stored_now`), where the peer verifies the AEAD tag.
                    let allow = !require_keyed && need_stored_now && !opened_part.is_unchecked();
                    return Ok(if allow { Ok(None) } else { Err(None) });
                }
                if want_unpacked_now && !need_stored_now {
                    let len = opened_part.len() as usize;
                    let mut out = self
                        .memory
                        .recent
                        .take_spare_buf(len)
                        .unwrap_or_else(|| vec![0; len].into_boxed_slice());
                    match opened_part.unpack_copy_into_checked(bytes, &mut out) {
                        Ok(()) => {
                            if opened_part.stored.encoding == extent_frame::Encoding::Zstd {
                                UNPACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            Ok(Ok(Some(PartBytes::from_box(out))))
                        }
                        Err(extent_frame::Error::Corrupt(err)) => Ok(Err(Some(err))),
                        Err(err) => Err(Error::from(err)),
                    }
                } else {
                    match opened_part.verify_stored_checked(bytes) {
                        Ok(()) => Ok(Ok(None)),
                        Err(extent_frame::Error::Corrupt(err)) => Ok(Err(Some(err))),
                        Err(extent_frame::Error::NoKey(_)) => {
                            Ok(if require_keyed { Err(None) } else { Ok(None) })
                        }
                        Err(err) => Err(Error::from(err)),
                    }
                }
            }
            Err(Error::NoKey(_)) => {
                let allow = !require_keyed && need_stored_now;
                Ok(if allow { Ok(None) } else { Err(None) })
            }
            Err(err) => Err(err),
        }
    }

    /// Evicts a corrupted or tag-invalid cached part from the local `PartCache` (review 473
    /// #2983).
    async fn forget_kept(&self, key: &str, part: u64) {
        if let Some(Err(err)) = self.cached(|cache| cache.forget_part(key, part)).await {
            log::warn!("cladefs: evicting corrupt part {part} of {key} from the cache: {err}");
        }
    }

    /// Keeps `bytes`, part `part`'s stored bytes (already verified against `stored`), in the
    /// cache, re-keeping `tail` first if the cache evicted or forgot `key`'s tail while it stayed
    /// in fetcher RAM (board 2528 / TASK-566, board 2530 / TASK-567).
    async fn keep(
        &self,
        key: &str,
        part: u64,
        bytes: &[u8],
        stored: &extent_frame::Stored,
        tail: &object::Tail,
    ) {
        if let Some(Err(err)) =
            self.cached(|cache| cache.keep_part_verified(key, part, bytes, stored, tail)).await
        {
            log::warn!("cladefs: keeping part {part} of {key} in the cache: {err}");
        }
    }

    /// The tail of the object at `key`: kept, or in flight, or fetched now, under a place in the
    /// budget.
    fn tail(self: &Arc<Self>, key: &str) -> Flight<Option<Arc<Tail>>> {
        self.tail_at(key, Priority::Demand)
    }

    /// The tail of the object at `key`, as [`Fetching::tail`] has it, read at `priority` if it is
    /// read now: read-ahead's goes behind reads that wait for theirs, until one waits for it.
    fn tail_at(self: &Arc<Self>, key: &str, priority: Priority) -> Flight<Option<Arc<Tail>>> {
        let admit = match priority {
            Priority::Demand => TailAdmit::Demand,
            Priority::Ahead => TailAdmit::None,
        };
        self.tail_with_admit(key, priority, admit)
    }

    fn tail_with_admit(
        self: &Arc<Self>,
        key: &str,
        priority: Priority,
        admit: TailAdmit,
    ) -> Flight<Option<Arc<Tail>>> {
        let mut tails = self.memory.tails.lock().unwrap();
        if let Some(tail) = tails.get(key, priority, admit) {
            return tail;
        }
        let (shared, key_owned, read) = (self.clone(), key.to_owned(), tails.next_read());
        let budget = self.budgets.of(key);
        let (ticket, given) = budget.enter(priority, TAIL);
        let ahead = (priority == Priority::Ahead).then_some((budget, ticket));
        let tail = async move {
            let fetched = shared.read_tail(&key_owned, given, read, admit).await;
            let mut tails = shared.memory.tails.lock().unwrap();
            match &fetched {
                Ok(Some((tail, size))) => {
                    if let Some(entry) =
                        tails.kept.peek_mut(&key_owned).filter(|entry| entry.read == read)
                    {
                        entry.flight = TailState::Ready(tail.clone());
                        tails.settle(&key_owned, read, *size);
                    }
                }
                // What failed, or found the object gone, is not kept.
                _ => tails.remove(&key_owned, Some(read)),
            }
            fetched.map(|fetched| fetched.map(|(tail, _)| tail))
        };
        let tail = fly(tail);
        tails.insert(key, read, tail.clone(), ahead, admit);
        tail
    }

    /// The tail of the object at `key`, if there is one, and the bytes it takes in memory: the
    /// cache's copy of it, or one read from the bucket, once `given` gives it its place in the
    /// budget, and kept in the cache then. Any complete CRC-verified parts already carried in the
    /// suffix GET are persisted to `PartCache` and—when permitted by [`TailAdmit`]—admitted into
    /// `PartMemory` under a pre-GET `forget_gen` so small segments need no second serial GET
    /// without polluting `PartMemory` on `Priority::Ahead` reads (board 16871, board 16874).
    async fn read_tail(
        &self,
        key: &str,
        given: impl Future<Output = Slot>,
        read: u64,
        initial_admit: TailAdmit,
    ) -> Result<Option<(Arc<Tail>, u64)>, Error> {
        let forget_gen = self.memory.recent.forget_gen();
        let tail = match self.kept_tail(key).await? {
            Some(tail) => {
                trace::note(Some(Source::PartCache));
                self.memory.found_tail(Source::PartCache);
                tail
            }
            None => {
                let slot = given.await;
                trace::note(Some(Source::Bucket));
                let fetched = object::tail_with_parts(&*self.bucket, key).await;
                drop(slot);
                let Some(object::TailRead { tail, parts, gets, wire_bytes }) = fetched? else {
                    return Ok(None);
                };
                for _ in 0..gets {
                    self.memory.record_bucket_get(BucketGetKind::Tail, 0);
                }
                self.memory.fetches.bucket_gets[BucketGetKind::Tail as usize]
                    .bytes
                    .fetch_add(wire_bytes, Ordering::Relaxed);
                self.memory.found_tail(Source::Bucket);
                if self.cache.is_some() && !parts.is_empty() {
                    let admit = {
                        let tails = self.memory.tails.lock().unwrap();
                        tails.kept.peek(key).filter(|entry| entry.read == read).map_or(
                            initial_admit,
                            |entry| match entry.flight {
                                TailState::Reading(_, _, admit) => admit,
                                TailState::Ready(_) => initial_admit,
                            },
                        )
                    };
                    if admit != TailAdmit::None {
                        for (part, stored, bytes) in &parts {
                            if admit == TailAdmit::WarmUnderHalf {
                                let limit = self.memory.recent.limit();
                                if limit == 0
                                    || self.memory.recent.bytes().saturating_add(stored.len)
                                        > limit / 2
                                {
                                    break;
                                }
                            }
                            let stored_bytes: Arc<[u8]> = Arc::from(bytes.as_slice());
                            self.memory.recent.put_bucket_if_not_unpacked(
                                key,
                                *part,
                                Fetched::Stored {
                                    bytes: stored_bytes,
                                    verified: *stored,
                                    as_is_lease: Arc::new(std::sync::OnceLock::new()),
                                },
                                forget_gen,
                            );
                        }
                    }
                    self.keep_tail_with_parts(key, &tail, &parts).await;
                } else {
                    self.keep_tail(key, &tail).await;
                }
                tail
            }
        };
        let tail = Tail::of(key, tail)?;
        let size = tail.size();
        Ok(Some((Arc::new(tail), size)))
    }

    /// The tail of the object at `key`, if the cache has it: checked, one that fails dropped from
    /// the cache ([`Cache::tail`]). Hardware disk I/O errors already recorded against shard health
    /// fall back to the bucket (board 15093, review 318 #1845); unexpected non-disk local errors
    /// fail hard (TASK-528).
    async fn kept_tail(&self, key: &str) -> Result<Option<object::Tail>, Error> {
        let Some(result) = self.cached(|cache| cache.tail(key)).await else {
            return Ok(None);
        };
        match result {
            Ok(tail) => Ok(tail),
            Err(err) if crate::cache::is_disk_io_error(&err) => {
                log::warn!(
                    "cladefs: tail of {key} from the part cache hit disk I/O error ({err}); \
                     falling back to bucket"
                );
                Ok(None)
            }
            Err(err) => Err(Error::Read(format!("the tail of {key} from the part cache: {err}"))),
        }
    }

    /// Keeps `tail`, the tail of the object at `key`, as read, in the cache.
    async fn keep_tail(&self, key: &str, tail: &object::Tail) {
        if let Some(Err(err)) = self.cached(|cache| cache.keep_tail(key, tail)).await {
            log::warn!("cladefs: keeping the tail of {key} in the cache: {err}");
        }
    }

    /// Keeps `tail` and every CRC-verified part captured inside the suffix GET in `PartCache` in a
    /// single blocking disk turn (board 16871).
    async fn keep_tail_with_parts(
        &self,
        key: &str,
        tail: &object::Tail,
        parts: &[(u64, extent_frame::Stored, Vec<u8>)],
    ) {
        // `cached` returns `Option<()>` (`None` when no PartCache is configured); errors inside
        // the closure are logged explicitly above.
        let _ = self
            .cached(|cache| {
                if let Err(err) = cache.keep_tail(key, tail) {
                    log::warn!("cladefs: keeping the tail of {key} in the cache: {err}");
                    return;
                }
                for (part, stored, bytes) in parts {
                    if let Err(err) = cache.keep_part_verified(key, *part, bytes, stored, tail) {
                        log::warn!(
                            "cladefs: keeping suffix-captured part {part} of {key} in the cache: \
                             {err}"
                        );
                    }
                }
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    mod audit_tests;

    use super::*;
    use crate::bucket::PutMode;
    use crate::layout::test_cell;
    use crate::layout::{self, Frame};
    use crate::object::TAIL;
    use crate::testing::{Direct, Fault, SimBucket};
    use futures::executor::{LocalPool, block_on};
    use futures::task::LocalSpawnExt as _;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// The keys of a host serving the tests' cell: the tests' DEK (`testing::encrypting`), which
    /// their objects are encrypted under (TASK-411.28).
    fn ring() -> Arc<keys::Ring> {
        crate::testing::ring([test_cell(1)])
    }

    /// A host's memory, holding [`ring`] for as long as it lives.
    fn memory() -> Arc<Memory> {
        let memory = Memory::new();
        std::mem::forget(memory.keys().hold(ring()));
        memory
    }

    const KEY: &str = "tenants/0000000000001/cells/0000000000001/\
                       segments/0000000000001.0000000000000";

    /// Bytes that compress.
    fn pattern(len: u64) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ (i / PART) as u8).collect()
    }

    /// Bytes that don't, from a xorshift generator: their objects' parts are stored raw, each at
    /// its offset in the data.
    fn noise(len: u64) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    /// A segment's object of `data`, whose footer names `extents` in it, each at an offset, of a
    /// length.
    fn segment(data: &[u8], extents: Vec<(ExtentId, u64, u64)>) -> Vec<u8> {
        let contents = layout::Contents { extents, ..layout::Contents::default() };
        let footer = layout::Chain::new(test_cell(1), 1, 0, 0).close(contents);
        layout::Segment { data: data.to_vec(), footer }
            .encode(crate::testing::encrypting(test_cell(1)))
    }

    /// A segment's object of `data`, all of which is [`EXTENT`].
    fn whole(data: &[u8]) -> Vec<u8> {
        segment(data, vec![(EXTENT, 0, data.len() as u64)])
    }

    /// A bucket holding `bytes` at [`KEY`], its requests completed by the test.
    fn holding(bytes: Vec<u8>) -> Arc<SimBucket> {
        let bucket = SimBucket::new();
        block_on(Direct(bucket.clone()).put(KEY, bytes.into(), PutMode::Create)).unwrap();
        bucket
    }

    /// A bucket holding a segment of `data` at [`KEY`], all of which is [`EXTENT`].
    fn bucket(data: &[u8]) -> Arc<SimBucket> {
        holding(whole(data))
    }

    /// The bytes `bucket` holds at [`KEY`]: each segment framed encrypted under a salt of its own
    /// (TASK-411.28), the object a test made, as it is.
    fn stored_at(bucket: &Arc<SimBucket>) -> Vec<u8> {
        block_on(Direct(bucket.clone()).get(KEY)).unwrap().bytes.to_vec()
    }

    fn location(len: u64) -> Location {
        Location { key: KEY.into(), offset: 0, len }
    }

    const EXTENT: ExtentId = ExtentId::new(1, 1);

    type Read = Result<Vec<u8>, Error>;

    /// Reads, each spawned, whose results land in the returned cells.
    struct Reads {
        pool: LocalPool,
        results: Vec<Rc<RefCell<Option<Read>>>>,
        aborts: Vec<futures::future::AbortHandle>,
        /// What fetchers spawned, to be run.
        spawned: Arc<Mutex<Vec<BoxFuture<'static, ()>>>>,
    }

    impl Reads {
        fn new() -> Self {
            let spawned = Arc::default();
            Self { pool: LocalPool::new(), results: Vec::new(), aborts: Vec::new(), spawned }
        }

        /// Runs the reads, and what fetchers spawned, until they all wait.
        fn run(&mut self) {
            loop {
                self.pool.run_until_stalled();
                let spawned = std::mem::take(&mut *self.spawned.lock().unwrap());
                if spawned.is_empty() {
                    return;
                }
                for future in spawned {
                    self.pool.spawner().spawn_local(future).unwrap();
                }
            }
        }

        /// Reads `len` bytes at `offset` in [`EXTENT`], at `location`, with `fetcher`
        /// ([`Reads::read_of`]).
        fn read(
            &mut self,
            fetcher: &Rc<Fetcher<SimBucket>>,
            location: Location,
            offset: u64,
            len: u64,
            priority: Priority,
        ) -> usize {
            self.read_of(fetcher, EXTENT, location, offset, len, priority)
        }

        /// Reads `len` bytes at `offset` in `extent`, at `location`, with `fetcher`, running the
        /// reads until they all wait: the read, by which its result is found.
        fn read_of(
            &mut self,
            fetcher: &Rc<Fetcher<SimBucket>>,
            extent: ExtentId,
            location: Location,
            offset: u64,
            len: u64,
            priority: Priority,
        ) -> usize {
            let fetcher = fetcher.clone();
            let (result, abort) = self.spawned(async move {
                fetcher.read(extent, &location, offset, len, priority).await
            });
            self.results.push(result);
            self.aborts.push(abort);
            self.results.len() - 1
        }

        /// Spawns `future`, abortable, and runs the reads until they all wait: where its output
        /// lands, and what aborts it.
        fn spawned<T: 'static>(
            &mut self,
            future: impl Future<Output = T> + 'static,
        ) -> (Rc<RefCell<Option<T>>>, futures::future::AbortHandle) {
            let result = Rc::new(RefCell::new(None));
            let into = result.clone();
            let (future, abort) = futures::future::abortable(async move {
                *into.borrow_mut() = Some(future.await);
            });
            self.pool.spawner().spawn_local(future.map(drop)).unwrap();
            self.run();
            (result, abort)
        }

        /// Abandons read `read`.
        fn abandon(&mut self, read: usize) {
            self.aborts[read].abort();
            self.run();
        }

        fn result(&self, read: usize) -> Option<Read> {
            self.results[read].borrow().clone()
        }
    }

    /// Completes the waiting requests, each as it comes, until none waits.
    fn complete_all(bucket: &SimBucket, reads: &mut Reads) -> Vec<String> {
        let mut completed = Vec::new();
        while bucket.waiting() > 0 {
            completed.push(bucket.describe(0));
            bucket.complete(0, Fault::None);
            reads.run();
        }
        completed
    }

    fn limits(requests: usize) -> Arc<Budget> {
        Budget::new(Limits { requests, bytes: u64::MAX })
    }

    /// A cell's kept plaintext forgotten (`forget_kept`, as a shred or a revocation does) while a
    /// demand read's part GET is in flight stays forgotten: `put_bucket_at_gen` refuses a part
    /// read before a forget, but `Fetching::part` takes the forget generation after the GET's await
    /// (where `data()` takes it before), and opens the part with its flight's own tail, whose keys
    /// are already opened: the shredded cell's part goes back into the host's memory, unpacked,
    /// after `forget_kept` returned (the class of TASK-630 and board 5544).
    #[test]
    fn parts_in_flight_as_their_cell_is_forgotten_stay_forgotten() {
        let data = noise(2 * PART);
        let bucket = bucket(&data);
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 16 * PART).unwrap());
        let held = memory();
        let fetcher = Rc::new(Fetcher::new(bucket.clone(), limits(8), held.clone(), Some(cache)));
        let mut reads = Reads::new();
        let read = reads.read(&fetcher, location(2 * PART), 0, 1, Priority::Demand);
        // The tail's GET answered; the part's waits.
        assert_eq!(bucket.describe(0), format!("get {KEY} last {TAIL}"));
        bucket.complete(0, Fault::None);
        reads.run();
        assert_eq!(bucket.describe(0), format!("get {KEY} 0..{PART}"));
        held.forget_kept(keys::Scope::Cell(test_cell(1)));
        bucket.complete(0, Fault::None);
        reads.run();
        assert_eq!(reads.result(read), Some(Ok(data[..1].to_vec())));
        assert_eq!(held.recent_bytes(), 0, "the forgotten cell's part kept, unpacked");
    }

    /// A part that fails its CRC is corrupt, and the read fails: the object at a key is the one its
    /// tail is of, for good (TASK-407). Before, it was fetched again, once, by its object's tail
    /// fetched anew, as an object recreated at its key would have it read.
    #[test]
    fn parts_failing_their_crcs_are_corrupt() {
        let data = noise(PART + 100);
        let bucket = bucket(&data);
        let fetcher = Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), None));
        let mut reads = Reads::new();
        let mut flipped = whole(&data);
        flipped[PART as usize + 7] ^= 1;
        block_on(Direct(bucket.clone()).put(KEY, flipped.into(), PutMode::Overwrite)).unwrap();
        let read = reads.read(&fetcher, location(PART + 100), PART, 100, Priority::Demand);
        let (tail, part) =
            (format!("get {KEY} last {TAIL}"), format!("get {KEY} {PART}..{}", PART + 100));
        assert_eq!(complete_all(&bucket, &mut reads), [tail, part]);
        let corrupt = format!("part 1 of {KEY}, by its CRC");
        assert_eq!(reads.result(read), Some(Err(Error::Corrupt(corrupt))));
    }

    /// A part kept that fails its CRC is dropped and fetched; fetched failing it too, the read
    /// fails, corrupt. Read by a fetcher with a memory of its own each time, which holds none of
    /// it: the part, and its object's tail, are in the cache only.
    #[test]
    fn parts_kept_failing_their_crcs_are_fetched() {
        let data = noise(PART);
        let bucket = bucket(&data);
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 8 * PART).unwrap());
        let fetcher =
            || Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), Some(cache.clone())));
        let mut reads = Reads::new();
        reads.read(&fetcher(), location(PART), 0, 10, Priority::Demand);
        complete_all(&bucket, &mut reads);
        let flip = |bytes: &mut Vec<u8>| bytes[3] ^= 1;
        let mut kept = std::fs::read(cache.path(KEY)).unwrap();
        flip(&mut kept);
        std::fs::write(cache.path(KEY), kept).unwrap();

        // The bucket's is whole.
        let read = reads.read(&fetcher(), location(PART), 0, 10, Priority::Demand);
        let part = format!("get {KEY} 0..{PART}");
        assert_eq!(complete_all(&bucket, &mut reads), std::slice::from_ref(&part));
        assert_eq!(reads.result(read), Some(Ok(data[..10].to_vec())));
        // As stored, encrypted.
        let object = stored_at(&bucket);
        let stored = extent_frame::Parts::of(&object, &extent_frame::NoKeys).unwrap().stored[0];
        let stored = object[stored.range().start as usize..stored.range().end as usize].to_vec();
        assert_eq!(cache.part(KEY, 0).unwrap(), Some(stored));

        // Neither is.
        let mut kept = std::fs::read(cache.path(KEY)).unwrap();
        flip(&mut kept);
        std::fs::write(cache.path(KEY), kept).unwrap();
        let mut object = stored_at(&bucket);
        flip(&mut object);
        block_on(Direct(bucket.clone()).put(KEY, object.into(), PutMode::Overwrite)).unwrap();
        let read = reads.read(&fetcher(), location(PART), 0, 10, Priority::Demand);
        assert_eq!(complete_all(&bucket, &mut reads), [part]);
        let corrupt = format!("part 0 of {KEY}, by its CRC");
        assert_eq!(reads.result(read), Some(Err(Error::Corrupt(corrupt))));
        assert_eq!(cache.part(KEY, 0).unwrap(), None);
    }

    /// A segment's footer naming an extent at an offset past what a u64 holds is corrupt, and the
    /// read of it fails so: `Fetcher::located` adds the footer's offset to the range read
    /// (`at + range.end.min(held)`) unchecked, and overflows, a panic in every profile cladefs
    /// builds (`overflow-checks = true`), which halts the cell reading it. The footer is decoded
    /// from the tail with its CRC alone (`Tail::of`, `Footer::decode`, which checks no run), its
    /// MAC checked only later, in `Fetcher::data`: one who can write the bucket and holds no key
    /// halts every cell, every fork of a base, that reads the segment (AGENTS.md, "Trust
    /// boundaries": a bucket's objects before their MACs are checked).
    #[test]
    fn footers_naming_extents_past_a_u64_are_corrupt() {
        let bucket = holding(segment(&noise(PART), vec![(EXTENT, u64::MAX, 1)]));
        let read_back = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            bucket.served(read(&bucket, &ring(), EXTENT, &location(1))).0
        }));
        let read_back = read_back.map_err(|panic| {
            panic
                .downcast_ref::<String>()
                .cloned()
                .or(panic.downcast_ref::<&str>().map(|s| s.to_string()))
        });
        assert!(matches!(read_back, Ok(Err(Error::Corrupt(_)))), "{read_back:?}");
    }

    /// Board 14713: segment footers with edge offsets (`0`, `1`, `data_len`, `u64::MAX`) are
    /// validated against `data_len` on every reader (`Fetcher` / `Tail::of` and `Segment::footer`),
    /// for both `extents` and `continued.extents`.
    #[test]
    fn footers_with_edge_offsets_are_validated_against_data_len() {
        let data = noise(PART);
        let data_len = data.len() as u64;
        for (offset, len, valid) in [
            (0, 0, true),
            (0, 1, true),
            (1, data_len - 1, true),
            (data_len, 0, true),
            (data_len, 1, false),
            (1, data_len, false),
            (u64::MAX, 0, false),
            (u64::MAX, 1, false),
        ] {
            for as_continued in [false, true] {
                let contents = if as_continued {
                    layout::Contents {
                        continued: Some(layout::Continued {
                            commit: layout::tag(1, 1),
                            extents: vec![(EXTENT, offset, len)],
                        }),
                        ..layout::Contents::default()
                    }
                } else {
                    layout::Contents {
                        extents: vec![(EXTENT, offset, len)],
                        ..layout::Contents::default()
                    }
                };
                let footer = layout::Chain::new(test_cell(1), 1, 0, 0).close(contents);
                let bytes = layout::Segment { data: data.clone(), footer }
                    .encode(crate::testing::encrypting(test_cell(1)));

                let decoded = layout::Segment::footer(&bytes);
                assert_eq!(
                    decoded.is_ok(),
                    valid,
                    "Segment::footer offset={offset} len={len} continued={as_continued}: {decoded:?}"
                );

                let bucket = holding(bytes);
                let res = bucket.served(read(&bucket, &ring(), EXTENT, &location(len.min(16)))).0;
                if valid {
                    assert!(
                        res.is_ok(),
                        "Fetcher read valid offset={offset} len={len} continued={as_continued}: {res:?}"
                    );
                } else {
                    assert!(
                        matches!(res, Err(Error::Corrupt(_))),
                        "Fetcher must reject offset={offset} len={len} continued={as_continued}, got {res:?}"
                    );
                }
            }
        }
    }

    /// An object shorter than a tail's read whose trailer says another length is corrupt.
    #[test]
    fn short_objects_whose_trailers_lie_are_corrupt() {
        let data = noise(100);
        let bucket = bucket(&data);
        let mut longer = vec![0; 10];
        longer.extend_from_slice(&whole(&data));
        block_on(Direct(bucket.clone()).put(KEY, longer.into(), PutMode::Overwrite)).unwrap();
        let fetcher = Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), None));
        let mut reads = Reads::new();
        let read = reads.read(&fetcher, location(100), 0, 10, Priority::Demand);
        complete_all(&bucket, &mut reads);
        assert_eq!(reads.result(read), Some(Err(Error::Corrupt(format!("{KEY}, by its trailer")))));
    }

    /// TASK-165.4: a part a host's cache kept before it restarted whose bytes changed since, as a
    /// write a crash tore leaves them, is fetched again, once: the cache's copy fails its CRC, and
    /// goes; the one fetched is kept.
    #[test]
    fn parts_torn_before_a_restart_are_fetched_again() {
        let data = noise(PART);
        let bucket = bucket(&data);
        let dir = tempfile::tempdir().unwrap();
        let read = || {
            let cache = Arc::new(Cache::open(dir.path(), 8 * PART).unwrap());
            let fetcher = Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), Some(cache)));
            let mut reads = Reads::new();
            let read = reads.read(&fetcher, location(PART), 100, 10, Priority::Demand);
            let asked = complete_all(&bucket, &mut reads);
            assert_eq!(reads.result(read), Some(Ok(data[100..110].to_vec())));
            asked
        };
        let part = format!("get {KEY} 0..{PART}");
        assert_eq!(read(), [format!("get {KEY} last {TAIL}"), part.clone()]);
        let path = dir.path().join("cladefs-parts").join(KEY);
        let file = std::fs::File::options().write(true).open(path).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&file, &[0; 4096], 8192).unwrap();
        assert_eq!(read(), [part]);
        assert_eq!(read(), Vec::<String>::new());
    }

    /// cladefs: a host that owns every part, another's fetcher, which serves them as a peer is
    /// served ([`Fetcher::stored_part`]); or one that gives wrong bytes, of the right length.
    struct Owner {
        fetcher: Option<Arc<Fetcher<SimBucket>>>,
        asked: std::sync::atomic::AtomicUsize,
        failed: std::sync::atomic::AtomicUsize,
    }

    impl Owner {
        fn of(fetcher: Option<Arc<Fetcher<SimBucket>>>) -> Arc<Self> {
            Arc::new(Self { fetcher, asked: Default::default(), failed: Default::default() })
        }

        fn counts(&self) -> (usize, usize) {
            use std::sync::atomic::Ordering::Relaxed;
            (self.asked.load(Relaxed), self.failed.load(Relaxed))
        }
    }

    impl Peers for Arc<Owner> {
        fn owner(&self, _: &str, _: u64) -> Option<Arc<dyn Peer>> {
            Some(self.clone())
        }
    }

    impl Peer for Owner {
        fn part(&self, key: &str, part: u64) -> BoxFuture<'static, Option<Vec<u8>>> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(fetcher) = self.fetcher.clone() else {
                return futures::future::ready(Some(vec![0xa5; PART as usize])).boxed();
            };
            let key = key.to_owned();
            // Where it went for the part its own to note, as another host's are (TASK-672.2).
            let serving = trace::sourced(async move { fetcher.stored_part(&key, part).await });
            async move { Some(serving.await.0.unwrap()?.to_vec()) }.boxed()
        }

        fn gave(&self, _: u64) {}

        fn failed(&self) {
            self.failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// TASK-406.2: a part its owner gives wrong, failing the CRC the asker's tail gives it, is
    /// fetched from the bucket, and its owner told it failed.
    #[test]
    fn parts_their_owner_gives_wrong_come_from_the_bucket() {
        let data = noise(2 * PART);
        let bucket = bucket(&data);
        let owner = Owner::of(None);
        let fetcher = Fetcher::new(bucket.clone(), limits(8), memory(), None);
        let fetcher = Rc::new(fetcher.asking(Arc::new(owner.clone())));
        let mut reads = Reads::new();
        let read = reads.read(&fetcher, location(2 * PART), 0, 2 * PART, Priority::Demand);
        assert_eq!(complete_all(&bucket, &mut reads).len(), 3, "the tail, and each part");
        assert_eq!(reads.result(read), Some(Ok(data)));
        assert_eq!(owner.counts(), (2, 2));
    }

    /// Pure-Rust Castagnoli CRC32C matching `extent_frame::Stored::check`.
    fn crc32c_for_tests(bytes: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }
        !crc
    }

    /// Flips `orig[0]` and adjusts the trailing 4 bytes so `crc32c_for_tests` stays identical
    /// while invalidating the part's AEAD/GMAC authentication tag (board 2622, review 473).
    fn corrupt_keeping_crc32c(orig: &[u8]) -> Vec<u8> {
        assert!(orig.len() >= 8);
        let target = crc32c_for_tests(orig);
        let mut altered = orig.to_vec();
        altered[0] ^= 0xFF;
        let n = altered.len();
        let base = {
            altered[n - 4..].fill(0);
            crc32c_for_tests(&altered)
        };
        let need = target ^ base;
        let mut cols = [0u32; 32];
        for bit in 0..32 {
            altered[n - 4..].fill(0);
            altered[n - 4 + (bit / 8)] = 1u8 << (bit % 8);
            cols[bit] = crc32c_for_tests(&altered) ^ base;
        }
        let mut mat = [0u64; 32];
        for r in 0..32 {
            let mut row = 0u64;
            for c in 0..32 {
                if (cols[c] >> r) & 1 != 0 {
                    row |= 1u64 << c;
                }
            }
            if (need >> r) & 1 != 0 {
                row |= 1u64 << 32;
            }
            mat[r] = row;
        }
        for col in 0..32 {
            let pivot = (col..32).find(|&r| (mat[r] >> col) & 1 != 0).unwrap();
            mat.swap(col, pivot);
            for r in 0..32 {
                if r != col && (mat[r] >> col) & 1 != 0 {
                    mat[r] ^= mat[col];
                }
            }
        }
        altered[n - 4..].fill(0);
        for bit in 0..32 {
            if (mat[bit] >> 32) & 1 != 0 {
                altered[n - 4 + (bit / 8)] |= 1u8 << (bit % 8);
            }
        }
        assert_eq!(crc32c_for_tests(&altered), target);
        assert_ne!(altered, orig);
        altered
    }

    /// Board 2622 (TASK-613): a peer serving bytes whose CRC32C matches the tail's stored CRC but
    /// whose AEAD/GMAC tag is invalid must NOT be admitted into `PartCache` or `PartMemory`; the
    /// asker rejects the bad peer bytes, records `owner.failed()`, refetches from the bucket, and
    /// caches the authentic bucket bytes so subsequent reads succeed from cache.
    #[test]
    fn peer_part_with_valid_crc_and_bad_tag_falls_back_to_bucket_and_is_not_cached() {
        struct BadTagPeer {
            corrupted: Vec<u8>,
            asked: std::sync::atomic::AtomicU64,
            gave: std::sync::atomic::AtomicU64,
            failed: std::sync::atomic::AtomicU64,
        }
        impl Peer for BadTagPeer {
            fn part(&self, _key: &str, _part: u64) -> BoxFuture<'static, Option<Vec<u8>>> {
                self.asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                futures::future::ready(Some(self.corrupted.clone())).boxed()
            }
            fn gave(&self, _bytes: u64) {
                self.gave.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            fn failed(&self) {
                self.failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        struct SinglePeer(Arc<BadTagPeer>);
        impl Peers for SinglePeer {
            fn owner(&self, _key: &str, _part: u64) -> Option<Arc<dyn Peer>> {
                Some(self.0.clone())
            }
        }

        let data = noise(PART);
        let bucket = bucket(&data);
        let object = stored_at(&bucket);
        let parts = extent_frame::Parts::of(&object, &extent_frame::NoKeys).unwrap();
        let stored0 = parts.part(0).unwrap().stored;
        let orig_bytes = &object[stored0.offset as usize..(stored0.offset + stored0.len) as usize];
        let corrupted = corrupt_keeping_crc32c(orig_bytes);
        assert!(stored0.check(&corrupted).is_ok(), "corrupted part must pass CRC32C check");

        let dir = tempfile::tempdir().unwrap();
        let part_cache = Arc::new(Cache::open(dir.path(), 8 * PART).unwrap());
        let peer = Arc::new(BadTagPeer {
            corrupted,
            asked: Default::default(),
            gave: Default::default(),
            failed: Default::default(),
        });
        let fetcher = Rc::new(
            Fetcher::new(bucket.clone(), limits(8), memory(), Some(part_cache.clone()))
                .asking(Arc::new(SinglePeer(peer.clone()))),
        );

        // First read: peer serves CRC-valid / tag-invalid bytes; asker rejects them, records
        // failure, fetches from bucket, and returns authentic plaintext.
        let mut reads = Reads::new();
        let r1 = reads.read(&fetcher, location(PART), 0, PART, Priority::Demand);
        let bucket_gets = complete_all(&bucket, &mut reads);
        assert_eq!(bucket_gets.len(), 2, "must fetch tail and fall back to bucket for part 0");
        assert_eq!(reads.result(r1), Some(Ok(data.clone())));
        assert_eq!(peer.asked.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(peer.gave.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(peer.failed.load(std::sync::atomic::Ordering::Relaxed), 1);

        // Second read with fresh PartMemory over the SAME PartCache: must serve authentic bytes
        // straight from PartCache with zero bucket GETs for part 0 and zero peer calls.
        let fetcher2 = Rc::new(
            Fetcher::new(bucket.clone(), limits(8), memory(), Some(part_cache))
                .asking(Arc::new(SinglePeer(peer.clone()))),
        );
        let mut reads2 = Reads::new();
        let r2 = reads2.read(&fetcher2, location(PART), 0, PART, Priority::Demand);
        let bucket_gets2 = complete_all(&bucket, &mut reads2);
        assert_eq!(
            bucket_gets2.len(),
            0,
            "both tail and part 0 come authentic from PartCache with zero bucket GETs"
        );
        assert_eq!(reads2.result(r2), Some(Ok(data)));
        assert_eq!(
            peer.asked.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "second read must hit authentic PartCache entry instead of re-asking peer"
        );
    }

    /// Review 473 #2982: a keyless reader of an `Authenticated` (plaintext + GMAC) object must
    /// NOT admit unauthenticated peer bytes into `PartCache`; it falls back to the bucket so a
    /// subsequent keyed reader sharing that `PartCache` sees authentic bytes.
    #[test]
    fn keyless_authenticated_peer_part_is_not_cached_and_falls_back_to_bucket() {
        struct BadTagPeer {
            corrupted: Vec<u8>,
            gave: std::sync::atomic::AtomicU64,
        }
        impl Peer for BadTagPeer {
            fn part(&self, _key: &str, _part: u64) -> BoxFuture<'static, Option<Vec<u8>>> {
                futures::future::ready(Some(self.corrupted.clone())).boxed()
            }
            fn gave(&self, _bytes: u64) {
                self.gave.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            fn failed(&self) {}
        }
        struct SinglePeer(Arc<BadTagPeer>);
        impl Peers for SinglePeer {
            fn owner(&self, _key: &str, _part: u64) -> Option<Arc<dyn Peer>> {
                Some(self.0.clone())
            }
        }

        let data = noise(PART);
        let contents = layout::Contents { extents: vec![(EXTENT, 0, PART)], ..Default::default() };
        let footer = layout::Chain::new(test_cell(1), 1, 0, 0).close(contents);
        let footer_bytes = layout::encode_segment_footer(&footer);
        // Authenticated (plaintext + GMAC, NOT encrypted) so a keyless reader opens as Unchecked.
        let (dek, key_id) = crate::testing::encrypting(test_cell(1));
        let object = extent_frame::framed_keyed(
            &data,
            &footer_bytes,
            (dek, key_id, extent_frame::Keyed::Authenticated),
        );
        let parts = extent_frame::Parts::of(&object, &extent_frame::NoKeys).unwrap();
        let stored0 = parts.part(0).unwrap().stored;
        let orig_bytes = &object[stored0.offset as usize..(stored0.offset + stored0.len) as usize];
        let corrupted = corrupt_keeping_crc32c(orig_bytes);
        assert!(stored0.check(&corrupted).is_ok());

        let bucket = holding(object);
        let dir = tempfile::tempdir().unwrap();
        let part_cache = Arc::new(Cache::open(dir.path(), 8 * PART).unwrap());
        let peer = Arc::new(BadTagPeer { corrupted, gave: Default::default() });

        // Keyless reader (`Memory::new()` with no ring loaded): must NOT accept/cache forged peer
        // bytes; must fetch authentic bytes from the bucket instead.
        let keyless_fetcher = Rc::new(
            Fetcher::new(bucket.clone(), limits(8), Memory::new(), Some(part_cache.clone()))
                .asking(Arc::new(SinglePeer(peer.clone()))),
        );
        let mut reads1 = Reads::new();
        let r1 = reads1.read(&keyless_fetcher, location(PART), 0, PART, Priority::Demand);
        let gets1 = complete_all(&bucket, &mut reads1);
        assert_eq!(gets1.len(), 2, "keyless reader must fall back to bucket for part 0");
        assert_eq!(reads1.result(r1), Some(Ok(data.clone())));
        assert_eq!(peer.gave.load(std::sync::atomic::Ordering::Relaxed), 0);

        // Subsequent keyed reader sharing the same PartCache reads authentic cached bytes.
        let keyed_fetcher = Rc::new(
            Fetcher::new(bucket.clone(), limits(8), memory(), Some(part_cache))
                .asking(Arc::new(SinglePeer(peer))),
        );
        let mut reads2 = Reads::new();
        let r2 = reads2.read(&keyed_fetcher, location(PART), 0, PART, Priority::Demand);
        let gets2 = complete_all(&bucket, &mut reads2);
        assert_eq!(gets2.len(), 0, "keyed reader hits authentic PartCache entry");
        assert_eq!(reads2.result(r2), Some(Ok(data)));
    }

    /// Review 473 #2983: a pre-existing CRC-valid / tag-invalid entry already sitting in local
    /// `PartCache` (e.g. from before an upgrade) is detected on a keyed read, evicted from
    /// `PartCache`, and refetched authentically from the bucket so subsequent reads succeed.
    #[test]
    fn poisoned_part_cache_entry_with_valid_crc_is_evicted_and_refetched_from_bucket() {
        let data = noise(PART);
        let bucket = bucket(&data);
        let object = stored_at(&bucket);
        let frame = Frame::of(&object).unwrap();
        let tail_range = frame.tail();
        let tail = object::Tail::of(
            KEY,
            object[tail_range.start as usize..tail_range.end as usize].to_vec(),
        )
        .unwrap();
        let parts = extent_frame::Parts::of(&object, &extent_frame::NoKeys).unwrap();
        let stored0 = parts.part(0).unwrap().stored;
        let orig_bytes = &object[stored0.offset as usize..(stored0.offset + stored0.len) as usize];
        let corrupted = corrupt_keeping_crc32c(orig_bytes);
        assert!(stored0.check(&corrupted).is_ok());

        // Seed PartCache with the pre-existing CRC-valid / tag-invalid bytes.
        let dir = tempfile::tempdir().unwrap();
        let part_cache = Arc::new(Cache::open(dir.path(), 8 * PART).unwrap());
        part_cache.keep_tail(KEY, &tail).unwrap();
        part_cache.keep_part(KEY, 0, &corrupted).unwrap();

        let fetcher =
            Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), Some(part_cache.clone())));
        let mut reads1 = Reads::new();
        let r1 = reads1.read(&fetcher, location(PART), 0, PART, Priority::Demand);
        let gets1 = complete_all(&bucket, &mut reads1);
        assert_eq!(gets1.len(), 1, "poisoned PartCache entry must be evicted and refetched");
        assert_eq!(reads1.result(r1), Some(Ok(data.clone())));

        // Verify PartCache is healed: a fresh Memory over the same PartCache hits locally.
        let fetcher2 = Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), Some(part_cache)));
        let mut reads2 = Reads::new();
        let r2 = reads2.read(&fetcher2, location(PART), 0, PART, Priority::Demand);
        let gets2 = complete_all(&bucket, &mut reads2);
        assert_eq!(gets2.len(), 0, "healed PartCache entry must serve locally");
        assert_eq!(reads2.result(r2), Some(Ok(data)));
    }

    /// Review 477 #3014:
    /// 1. A keyless reader of a raw `Authenticated` part must treat a pre-existing unverified
    ///    `PartCache` entry as a cache miss (falling back to the bucket on `read`, and returning
    ///    `Ok(None)` with zero bucket I/O on `read_local_cached`).
    /// 2. A keyed `read_local_cached` detecting a CRC-valid / tag-invalid `PartCache` entry must
    ///    evict it from `PartCache` while preserving zero remote I/O, so a subsequent
    ///    `read_local_cached` sees `Ok(None)` instead of repeating `Error::Corrupt`.
    #[test]
    fn keyless_and_local_cached_reads_do_not_trust_stale_part_cache() {
        let data = noise(PART);
        let contents = layout::Contents { extents: vec![(EXTENT, 0, PART)], ..Default::default() };
        let footer = layout::Chain::new(test_cell(1), 1, 0, 0).close(contents);
        let footer_bytes = layout::encode_segment_footer(&footer);
        let (dek, key_id) = crate::testing::encrypting(test_cell(1));
        let object = extent_frame::framed_keyed(
            &data,
            &footer_bytes,
            (dek, key_id, extent_frame::Keyed::Authenticated),
        );
        let frame = Frame::of(&object).unwrap();
        let tail_range = frame.tail();
        let tail = object::Tail::of(
            KEY,
            object[tail_range.start as usize..tail_range.end as usize].to_vec(),
        )
        .unwrap();
        let parts = extent_frame::Parts::of(&object, &extent_frame::NoKeys).unwrap();
        let stored0 = parts.part(0).unwrap().stored;
        let orig_bytes = &object[stored0.offset as usize..(stored0.offset + stored0.len) as usize];
        let corrupted = corrupt_keeping_crc32c(orig_bytes);
        assert!(stored0.check(&corrupted).is_ok());

        let bucket = holding(object);
        let dir = tempfile::tempdir().unwrap();
        let part_cache = Arc::new(Cache::open(dir.path(), 8 * PART).unwrap());
        part_cache.keep_tail(KEY, &tail).unwrap();
        part_cache.keep_part(KEY, 0, &corrupted).unwrap();

        // 1a. Keyless `read_local_cached` must treat unverified PartCache entry as a miss with
        //     zero remote I/O.
        let keyless_fetcher = Rc::new(Fetcher::new(
            bucket.clone(),
            limits(8),
            Memory::new(),
            Some(part_cache.clone()),
        ));
        let local_keyless =
            block_on(keyless_fetcher.read_local_cached(EXTENT, &location(PART), 0, PART));
        assert_eq!(local_keyless, Ok(None), "keyless read_local_cached must not trust PartCache");
        assert_eq!(bucket.waiting(), 0, "read_local_cached must issue zero remote I/O");

        // 1b. Keyless `read` must bypass stale PartCache entry and fetch authentic bytes from the
        //     bucket.
        let mut reads = Reads::new();
        let r1 = reads.read(&keyless_fetcher, location(PART), 0, PART, Priority::Demand);
        let gets = complete_all(&bucket, &mut reads);
        assert_eq!(gets.len(), 1, "keyless read must refetch part 0 from bucket");
        assert_eq!(reads.result(r1), Some(Ok(data)));

        // 2. Re-seed corrupted bytes and verify keyed `read_local_cached` evicts the bad entry on
        //    Corrupt (zero remote I/O) so the next `read_local_cached` returns `Ok(None)`.
        part_cache.keep_part(KEY, 0, &corrupted).unwrap();
        let keyed_fetcher =
            Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), Some(part_cache)));
        let first = block_on(keyed_fetcher.read_local_cached(EXTENT, &location(PART), 0, PART));
        assert!(
            matches!(first, Err(Error::Corrupt(_))),
            "keyed read_local_cached must reject corrupted PartCache entry: {first:?}"
        );
        assert_eq!(bucket.waiting(), 0, "keyed read_local_cached must issue zero remote I/O");
        let second = block_on(keyed_fetcher.read_local_cached(EXTENT, &location(PART), 0, PART));
        assert_eq!(
            second,
            Ok(None),
            "bad PartCache entry must be evicted so next read_local_cached returns Ok(None)"
        );
        assert_eq!(bucket.waiting(), 0, "second read_local_cached must issue zero remote I/O");
    }

    /// TASK-542 (board 2480): two hosts that each share one GET budget (`requests: 2`) between
    /// their local fetcher and their peer-serving fetcher, and each queue 4 demand reads of parts
    /// the other host serves (no timeout), must finish every read without deadlocking.
    #[test]
    fn peers_reading_each_others_parts_do_not_deadlock_their_budgets() {
        const PARTS: u64 = 8;
        let data = noise(PARTS * PART);
        let bucket = bucket(&data);

        let budget_a = Budget::new(Limits { requests: 2, bytes: 2 * PART });
        let budget_b = Budget::new(Limits { requests: 2, bytes: 2 * PART });
        let mem_a = memory();
        let mem_b = memory();

        let serve_a = Arc::new(Fetcher::new(bucket.clone(), budget_a.clone(), mem_a.clone(), None));
        let serve_b = Arc::new(Fetcher::new(bucket.clone(), budget_b.clone(), mem_b.clone(), None));
        let owner_a = Owner::of(Some(serve_a));
        let owner_b = Owner::of(Some(serve_b));

        // Host A asks Host B for every part; Host B asks Host A for every part.
        let local_a = Rc::new(
            Fetcher::new(bucket.clone(), budget_a, mem_a, None).asking(Arc::new(owner_b.clone())),
        );
        let local_b = Rc::new(
            Fetcher::new(bucket.clone(), budget_b, mem_b, None).asking(Arc::new(owner_a.clone())),
        );

        let mut reads = Reads::new();
        let mut handles_a = Vec::new();
        let mut handles_b = Vec::new();
        for part in 0..4u64 {
            handles_a.push((
                part,
                reads.read(&local_a, location(PARTS * PART), part * PART, PART, Priority::Demand),
            ));
            handles_b.push((
                part + 4,
                reads.read(
                    &local_b,
                    location(PARTS * PART),
                    (part + 4) * PART,
                    PART,
                    Priority::Demand,
                ),
            ));
        }

        complete_all(&bucket, &mut reads);

        for (part, handle) in handles_a.into_iter().chain(handles_b) {
            let expected = data[(part * PART) as usize..((part + 1) * PART) as usize].to_vec();
            assert_eq!(reads.result(handle), Some(Ok(expected)), "part {part} did not finish");
        }
        assert_eq!(owner_a.counts(), (4, 0));
        assert_eq!(owner_b.counts(), (4, 0));
    }

    fn compressible_parts(parts: u64) -> Vec<u8> {
        const NOISE_PREFIX: usize = 80 << 10;
        let mut out = Vec::with_capacity((parts * PART) as usize);
        let mut state = 0x517c_c1b7_2722_0a95_u64;
        for part in 0..parts {
            for _ in 0..NOISE_PREFIX {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                out.push(state as u8);
            }
            let fill = (part as u8).wrapping_mul(37).wrapping_add(1);
            out.resize(out.len() + (PART as usize - NOISE_PREFIX), fill);
        }
        out
    }

    /// board 16968: `hydrate_object` of an object some of whose parts a demand read has already
    /// fetched, or is fetching, fetches only the parts missing, joining the one in flight, never
    /// the whole object again, as the base hydrator's whole-segment GETs did after a fork's boot
    /// had read part of each segment.
    #[test]
    fn hydrate_object_of_an_object_partly_read_fetches_only_what_is_missing() {
        let data = compressible_parts(6);
        let bucket = bucket(&data);
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 32 * PART).unwrap());
        let fetcher =
            Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), Some(cache.clone())));
        let mut reads = Reads::new();
        let loc = location(6 * PART);

        // Part 3 read and kept; part 1's read under way when the hydration begins.
        let three = reads.read(&fetcher, loc.clone(), 3 * PART + 7, 64, Priority::Demand);
        complete_all(&bucket, &mut reads);
        assert_eq!(reads.result(three), Some(Ok(data[3 * PART as usize + 7..][..64].to_vec())));
        assert!(cache.holds(KEY, 3));
        let one = reads.read(&fetcher, loc, PART + 5, 64, Priority::Demand);
        assert_eq!(bucket.waiting(), 1, "part 1's GET under way");
        let f = fetcher.clone();
        let (hydrated, _) = reads.spawned(async move { f.hydrate_object(KEY).await });
        let asked = complete_all(&bucket, &mut reads);

        assert!(cache.holds_all(KEY));
        assert_eq!(reads.result(one), Some(Ok(data[PART as usize + 5..][..64].to_vec())));
        let whole = format!("get {KEY} 0..{}", MAX_WHOLE_HYDRATE_BYTES + 1);
        assert!(!asked.contains(&whole), "no whole-object GET: {asked:?}");
        // Part 1's own GET, then parts 0, 2 and 4..=5 in ranges: no byte of parts 1 or 3 again.
        let hydrated = hydrated.borrow().clone().unwrap().unwrap();
        assert_eq!(hydrated.parts, 4, "parts 0, 2, 4 and 5: {asked:?}");
        assert_eq!(asked.len(), 1 + hydrated.gets as usize, "{asked:?}");
    }

    /// board 16982: a whole-object hydration held back behind a boot's reads, as `Ahead` is while
    /// `Demand` is in flight, finds once it has its place the part a read fetched meanwhile, and
    /// fetches only the rest, by range, never the whole object.
    #[test]
    fn a_whole_hydration_held_behind_reads_fetches_only_what_they_left() {
        let data = compressible_parts(3);
        let bucket = bucket(&data);
        let other = crate::testing::paths().segment(test_cell(1), 98, 1);
        block_on(Direct(bucket.clone()).put(&other, whole(&data).into(), PutMode::Create)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 32 * PART).unwrap());
        // Four places: `Ahead` gets none while a `Demand` request is in flight.
        let fetcher =
            Rc::new(Fetcher::new(bucket.clone(), limits(4), memory(), Some(cache.clone())));
        let mut reads = Reads::new();

        // Another object's read in flight; the hydration of KEY waits behind it; then a read of
        // KEY's part 2, which goes first.
        let elsewhere = Location { key: other.clone().into(), ..location(3 * PART) };
        let busy = reads.read(&fetcher, elsewhere, 9, 64, Priority::Demand);
        let f = fetcher.clone();
        let (hydrated, _) = reads.spawned(async move { f.hydrate_object(KEY).await });
        let read = reads.read(&fetcher, location(3 * PART), 2 * PART + 9, 64, Priority::Demand);
        // KEY's GETs answered first, the other object's held in flight meanwhile, so that the
        // hydration still waits when KEY's part 2 lands.
        let mut asked = Vec::new();
        while let Some(at) = (0..bucket.waiting()).find(|&at| !bucket.describe(at).contains(&other))
        {
            asked.push(bucket.describe(at));
            bucket.complete(at, Fault::None);
            reads.run();
        }
        assert_eq!(reads.result(read), Some(Ok(data[2 * PART as usize + 9..][..64].to_vec())));
        assert!(cache.holds(KEY, 2) && !cache.holds(KEY, 0), "{asked:?}");
        asked.extend(complete_all(&bucket, &mut reads));

        assert_eq!(reads.result(busy), Some(Ok(data[9..][..64].to_vec())));
        assert!(hydrated.borrow().clone().unwrap().is_ok());
        assert!(cache.holds_all(KEY));
        let whole = format!("get {KEY} 0..{}", MAX_WHOLE_HYDRATE_BYTES + 1);
        assert!(!asked.contains(&whole), "no whole-object GET of KEY: {asked:?}");
        let of_key = asked.iter().filter(|a| a.starts_with(&format!("get {KEY} "))).count();
        // KEY's tail, its part 2, then parts 0 and 1 in one range.
        assert_eq!(of_key, 3, "{asked:?}");
    }

    /// board 16982: a part's read of a small object whose whole-object GET is on the wire waits
    /// for it, a reader of it, and reads the part from the cache it fills, rather than fetching
    /// the part beside it; and if every caller of the hydration goes meanwhile, its read still
    /// lands, nothing cancelled under it.
    #[test]
    fn a_part_read_beside_a_small_objects_whole_get_on_the_wire_waits_for_it() {
        for abandoned in [false, true] {
            let data = compressible_parts(3);
            let bucket = bucket(&data);
            let dir = tempfile::tempdir().unwrap();
            let cache = Arc::new(Cache::open(dir.path(), 32 * PART).unwrap());
            let fetcher =
                Rc::new(Fetcher::new(bucket.clone(), limits(8), memory(), Some(cache.clone())));
            let mut reads = Reads::new();

            // Its whole-object GET on the wire, its place given at once, nothing else in flight.
            let f = fetcher.clone();
            let (hydrated, hydrating) = reads.spawned(async move { f.hydrate_object(KEY).await });
            assert_eq!(bucket.waiting(), 1, "the whole-object GET");
            let read = reads.read(&fetcher, location(3 * PART), 2 * PART + 9, 64, Priority::Demand);
            // The read's tail answered first: it then waits for the whole-object GET, asking for
            // no part of its own.
            let whole = format!("get {KEY} 0..{}", MAX_WHOLE_HYDRATE_BYTES + 1);
            let tail = (0..bucket.waiting()).find(|&at| bucket.describe(at) != whole).unwrap();
            let mut asked = vec![bucket.describe(tail)];
            bucket.complete(tail, Fault::None);
            reads.run();
            assert_eq!(bucket.waiting(), 1, "only the whole-object GET: {asked:?}");
            assert_eq!(reads.result(read), None, "the read waits for it");
            if abandoned {
                hydrating.abort();
                reads.run();
            }
            asked.extend(complete_all(&bucket, &mut reads));

            let got = reads.result(read);
            assert_eq!(got, Some(Ok(data[2 * PART as usize + 9..][..64].to_vec())), "{abandoned}");
            assert_eq!(hydrated.borrow().is_some(), !abandoned);
            assert!(cache.holds_all(KEY), "{abandoned}");
            assert!(asked.contains(&whole), "{asked:?}");
            assert_eq!(asked.len(), 2, "the whole-object GET and the read's tail GET: {asked:?}");
        }
    }

    /// review 1035: an object whose tail says it is within the whole-GET ceiling, but which is
    /// past it (a crafted object, whose tail is read from its end), fails its whole-object
    /// hydration as corrupt once a part's read waits for it, rather than giving way to range GETs
    /// that wait for that read's flight as it waits for them: neither hangs.
    #[test]
    fn a_whole_hydration_of_an_object_past_what_its_tail_says_fails_rather_than_hangs() {
        // Incompressible: its parts past its tail's 64 KiB, so that the read's tail carries none.
        let data = pattern(2 * PART);
        let framed = whole(&data);
        // A 32 MiB budget: the whole-GET ceiling, past which the object is, behind junk.
        let budget = Budget::new(Limits { requests: 8, bytes: 32 << 20 });
        let mut object = vec![0x5a; (33 << 20) as usize];
        object.extend_from_slice(&framed);
        let bucket = holding(object);
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 128 << 20).unwrap());
        let fetcher = Rc::new(Fetcher::new(bucket.clone(), budget, memory(), Some(cache)));
        let mut reads = Reads::new();

        let f = fetcher.clone();
        let (hydrated, _) = reads.spawned(async move { f.hydrate_object(KEY).await });
        assert_eq!(bucket.waiting(), 1, "the whole-object GET");
        let read = reads.read(&fetcher, location(2 * PART), 9, 64, Priority::Demand);
        // The read's tail first: it then waits for the whole-object GET.
        let whole = format!("get {KEY} 0..{}", (32u64 << 20) + 1);
        let tail = (0..bucket.waiting()).find(|&at| bucket.describe(at) != whole).unwrap();
        bucket.complete(tail, Fault::None);
        reads.run();
        assert_eq!(bucket.waiting(), 1, "the read waits for the whole-object GET");
        complete_all(&bucket, &mut reads);

        let hydrated = hydrated.borrow().clone();
        assert!(matches!(hydrated, Some(Err(Error::Corrupt(_)))), "{hydrated:?}");
        assert!(matches!(reads.result(read), Some(Err(_))), "the read ends, refused");
    }

    /// Review 372 finding 2212: `Cache::keep_part_checked` refuses mismatched length or CRC in
    /// release builds instead of panicking on `debug_assert!`.
    #[test]
    fn keep_part_checked_rejects_mismatched_bytes_without_panicking() {
        let data = pattern(2 * PART);
        let object = whole(&data);
        let frame = extent_frame::Frame::of_trailer(&object).unwrap();
        let tail_range = frame.tail();
        let tail = crate::object::Tail::of(
            KEY,
            object[tail_range.start as usize..tail_range.end as usize].to_vec(),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path(), 8 * PART).unwrap();
        cache.keep_tail(KEY, &tail).unwrap();

        // Wrong length (shorter and longer).
        let short = vec![0u8; 7];
        assert!(!cache.keep_part_checked(KEY, 0, &short).unwrap());
        assert!(!cache.holds(KEY, 0));

        // Right length, wrong CRC.
        let stored = tail.parts.part(0).unwrap().stored;
        let mut bad = object[stored.range().start as usize..stored.range().end as usize].to_vec();
        bad[0] ^= 0xff;
        assert!(!cache.keep_part_checked(KEY, 0, &bad).unwrap());
        assert!(!cache.holds(KEY, 0));

        // Extra trailing bytes (longer than stored.len).
        let mut long = object[stored.range().start as usize..stored.range().end as usize].to_vec();
        long.push(0);
        assert!(!cache.keep_part_checked(KEY, 0, &long).unwrap());
        assert!(!cache.holds(KEY, 0));

        // Valid bytes write cleanly and return `Ok(true)`, second call returns `Ok(false)`.
        let good = &object[stored.range().start as usize..stored.range().end as usize];
        assert!(cache.keep_part_checked(KEY, 0, good).unwrap());
        assert!(!cache.keep_part_checked(KEY, 0, good).unwrap());
        assert!(cache.holds(KEY, 0));
    }

    /// Review 492 #3096: `Fetched::Stored` entries in `PartMemory` retain the `Stored` metadata
    /// whose CRC was verified. If the RAM and disk tails are later replaced with a different
    /// object of matching stored and decoded lengths, a keyless `Authenticated` Zstd read must not
    /// skip CRC verification and return stale bytes from the old part.
    #[test]
    fn stale_stored_part_in_memory_is_rejected_after_tail_replacement() {
        let prefix = noise(80 << 10);
        let mut data_a = prefix.clone();
        data_a.resize(PART as usize, 0x11u8);
        let mut data_b = prefix;
        data_b.resize(PART as usize, 0x22u8);
        let contents = layout::Contents { extents: vec![(EXTENT, 0, PART)], ..Default::default() };
        let footer = layout::Chain::new(test_cell(1), 1, 0, 0).close(contents);
        let footer_bytes = layout::encode_segment_footer(&footer);
        let (dek, key_id) = crate::testing::encrypting(test_cell(1));
        let obj_a = extent_frame::framed_keyed(
            &data_a,
            &footer_bytes,
            (&dek, key_id, extent_frame::Keyed::Authenticated),
        );
        let obj_b = extent_frame::framed_keyed(
            &data_b,
            &footer_bytes,
            (&dek, key_id, extent_frame::Keyed::Authenticated),
        );
        let parts_a = extent_frame::Parts::of(&obj_a, &extent_frame::NoKeys).unwrap();
        let parts_b = extent_frame::Parts::of(&obj_b, &extent_frame::NoKeys).unwrap();
        assert_eq!(parts_a.stored[0].encoding, extent_frame::Encoding::Zstd);
        assert_eq!(parts_b.stored[0].encoding, extent_frame::Encoding::Zstd);
        assert_eq!(parts_a.stored[0].len, parts_b.stored[0].len);
        assert_ne!(parts_a.stored[0].crc, parts_b.stored[0].crc);

        let bucket = holding(obj_a);
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 16 * PART).unwrap());
        // Keyless memory: `Authenticated` parts open as `Opening::Unchecked` (no tag check).
        let mem = Arc::new(Memory::default());
        let fetcher =
            Rc::new(Fetcher::new(bucket.clone(), limits(8), mem.clone(), Some(cache.clone())));

        // 1. A `stored_part` call caches `Fetched::Stored` for `obj_a` in `PartMemory`.
        use std::task::{Context, Poll, Waker};
        let mut stored_fut = Box::pin(fetcher.stored_part(KEY, 0));
        loop {
            let mut cx = Context::from_waker(Waker::noop());
            if let Poll::Ready(res) = stored_fut.as_mut().poll(&mut cx) {
                assert!(res.unwrap().is_some());
                break;
            }
            assert!(bucket.waiting() > 0, "stored_part stalled with no pending bucket request");
            bucket.complete(0, Fault::None);
        }

        // 2. Replace `KEY` in the bucket and drop its disk & RAM tails while leaving the old
        //    `Fetched::Stored` entry behind in `PartMemory`.
        block_on(Direct(bucket.clone()).put(KEY, obj_b.into(), PutMode::Overwrite)).unwrap();
        cache.forget(KEY).unwrap();
        mem.tails.lock().unwrap().remove(KEY, None);

        // 3. A keyless demand read loads `obj_b`'s tail and pairs it with the stale
        //    `Fetched::Stored` entry in `PartMemory`. Because `verified != opened_part.stored`,
        //    CRC verification runs and rejects the stale entry instead of returning `data_a`.
        let mut reads = Reads::new();
        let r = reads.read(&fetcher, location(PART), 0, PART, Priority::Demand);
        complete_all(&bucket, &mut reads);
        assert!(
            matches!(reads.result(r), Some(Err(Error::Corrupt(_)))),
            "expected Corrupt on stale Fetched::Stored after tail replacement, got {:?}",
            reads.result(r)
        );
    }

    /// Board 16871: concurrent `forget_kept` during `read_tail` must not admit suffix-captured
    /// parts of the forgotten cell into `PartMemory`.
    #[test]
    fn suffix_captured_parts_respect_forget_gen() {
        let data = noise(4096);
        let bucket = bucket(&data);
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 8 * PART).unwrap());
        let mem = memory();
        let fetcher = Rc::new(Fetcher::new(bucket.clone(), limits(8), mem.clone(), Some(cache)));
        let mut reads = Reads::new();
        let f = fetcher.clone();
        let (tail_res, _) = reads.spawned(async move { f.shared.tail(KEY).await });
        assert_eq!(bucket.describe(0), format!("get {KEY} last {TAIL}"));
        mem.forget_kept(keys::Scope::Cell(test_cell(1)));
        bucket.complete(0, Fault::None);
        reads.run();
        assert!(tail_res.borrow().as_ref().is_some_and(|(r, _)| r.is_ok()));
        // Tail completed after forget_gen advanced, so part 0 must not enter `PartMemory`.
        assert_eq!(
            mem.recent_bytes(),
            0,
            "forgotten cell's suffix-captured part must not enter RAM"
        );
    }

    /// Board 16871: a corrupt suffix payload fails CRC verification in `object::tail_with_parts`
    /// and is never admitted into `PartMemory` or `PartCache`, so the demand read still fails with
    /// `Error::Corrupt`.
    #[test]
    fn corrupt_suffix_payload_is_rejected_and_not_cached() {
        let data = noise(4096);
        let bucket = bucket(&data);
        let mut flipped = whole(&data);
        flipped[17] ^= 1;
        block_on(Direct(bucket.clone()).put(KEY, flipped.into(), PutMode::Overwrite)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache::open(dir.path(), 8 * PART).unwrap());
        let mem = memory();
        let fetcher =
            Rc::new(Fetcher::new(bucket.clone(), limits(8), mem.clone(), Some(cache.clone())));
        let mut reads = Reads::new();
        let read = reads.read(&fetcher, location(data.len() as u64), 0, 64, Priority::Demand);
        let asked = complete_all(&bucket, &mut reads);
        assert_eq!(asked.len(), 2, "corrupt suffix part must not be cached; part GET must run");
        assert_eq!(
            reads.result(read),
            Some(Err(Error::Corrupt(format!("part 0 of {KEY}, by its CRC"))))
        );
        assert!(!cache.holds(KEY, 0), "corrupt part must never enter PartCache");
        assert_eq!(mem.recent_bytes(), 0, "corrupt part must never enter PartMemory");
    }
}
