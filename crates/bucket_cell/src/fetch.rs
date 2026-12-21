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
use extent_frame::{Checked, CheckedMut};
use futures::channel::oneshot;
use futures::future::{BoxFuture, FutureExt as _, Shared};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

mod budget;
mod chunks;
mod parts;
mod tails;
mod validate;

pub use budget::*;
pub use chunks::*;
pub use parts::*;
use tails::*;
use validate::*;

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
            Disk(Checked<Vec<u8>>),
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
                    .kept_with(key, number, |bytes| {
                        unpack_slice_in_place(&opened_part, bytes, &self.shared.memory.recent)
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
            } else if let Some(stored) = self.shared.kept_meta(key, number).await? {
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
                LocalPart::Disk(stored)
            } else {
                return Ok(None);
            };
            let plain = match local {
                LocalPart::Memory(Fetched::Unpacked(plain)) => {
                    opened_part.check_open()?;
                    plain
                }
                LocalPart::Memory(Fetched::Stored { bytes: stored, as_is_lease }) => {
                    if opened_part.is_unchecked() {
                        return Ok(None);
                    }
                    let insert_gen = self.shared.cache.is_some().then_some(forget_gen);
                    if opened_part.as_is() {
                        stored.borrowed().for_stored(opened_part.stored).map_err(|err| {
                            Error::Corrupt(format!("part {number} of {key}: {err}"))
                        })?;
                        self.shared.memory.recent.promote_stored_as_is(
                            key,
                            number,
                            stored.into_inner(),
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
                        let unpacked = opened_part.unpack_copy_into(stored.borrowed(), &mut out);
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
                LocalPart::Disk(stored) => {
                    let plain = if opened_part.as_is() {
                        if let Err(err) = stored.borrowed().for_stored(opened_part.stored) {
                            self.shared.forget_kept(key, number).await;
                            return Err(Error::Corrupt(format!("part {number} of {key}: {err}")));
                        }
                        PartBytes::from_box(stored.into_inner().into_boxed_slice())
                    } else {
                        match unpack_buffer(&opened_part, stored, &self.shared.memory.recent) {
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
        if let Err(err) = cache.keep_tail(key, &tail.raw).await {
            log::warn!("cladefs: keeping tail of {key} before range hydration: {err}");
            return Ok(Hydrated::default());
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
                    let bytes_len = stored_bytes.len() as u64;
                    // Best-effort hydration: cache write failures already log and count on the
                    // shard; skip incrementing hydrated totals on error.
                    if cache
                        .keep_part_verified(key, part, &stored_bytes, &opened.stored, &tail.raw)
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
        for attempt in 0..2 {
            let tail =
                land(self.shared.tail(key)).await?.ok_or_else(|| Error::Lost(key.to_owned()))?;
            let Some(table) = &tail.table else {
                return Err(Error::Corrupt(format!("{key} holds no checkpoint")));
            };
            let Some(block) = table.block(extent) else { return Ok(None) };
            let range = block.offset..block.offset + u64::from(block.len);
            let res = match self.data_sourced_chunks(key, &tail, range, Priority::Demand).await {
                Ok(FoundSourced::Chunks(read)) => match read.chunks.slices() {
                    [single] => table.find(single, block, extent),
                    _ => table.find(&read.chunks.to_vec(), block, extent),
                },
                Ok(FoundSourced::Gone) => Err(Error::Lost(key.to_owned())),
                Err(err) => Err(err),
            };
            match res {
                // An in-place format upgrade sweep re-encodes checkpoint parts/salt while keeping
                // the same key, and the re-encoded object can differ in length (causing a range
                // computed from a stale cached tail to return `Gone` / `Error::Lost` or fail CRC /
                // AEAD as `Error::Corrupt`). Evict the stale cached tail and retry once with a
                // freshly fetched DEK-authenticated tail; genuine corruption or absence still
                // fails on the second attempt.
                Err(Error::Corrupt(_) | Error::Lost(_)) if attempt == 0 => {
                    self.shared.memory.tails.lock().unwrap().remove(key, None);
                    if let Some(cache) = &self.shared.cache {
                        cache.invalidate_object(key).await;
                    }
                    continue;
                }
                other => return other,
            }
        }
        unreachable!("loop returns on attempt 1")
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
                FetchedPart::Data(Fetched::Stored { bytes, as_is_lease }, source) => {
                    let insert_gen = self.shared.cache.is_some().then_some(forget_gen);
                    let plain = if opened_part.as_is() {
                        bytes.borrowed().for_stored(opened_part.stored).map_err(|err| {
                            Error::Corrupt(format!("part {number} of {key}: {err}"))
                        })?;
                        self.shared.memory.recent.promote_stored_as_is(
                            key,
                            number,
                            bytes.into_inner(),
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
                        let unpacked = opened_part.unpack_copy_into(bytes.borrowed(), &mut out);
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
            FetchedPart::Data(Fetched::Stored { bytes, .. }, source) => {
                Ok(Some((bytes.into_inner(), source)))
            }
            FetchedPart::Data(Fetched::Unpacked(_), _) => {
                // Rare race: we joined a local demand flight after it already began unpacking in
                // place, or it hit an already-unpacked `PartMemory` entry. The flight wrote stored
                // bytes to `PartCache` via `keep()` before unpacking, so read them locally first.
                if let Some(bytes) = self.shared.kept_meta(key, part).await? {
                    let (corrupt, unverified_auth) =
                        match tail.opened(&self.shared.memory.keys, key) {
                            Ok(opened_parts) => {
                                let opened_part = part_of(&opened_parts, key, part)?;
                                let verify = opened_part.verify_stored(bytes.borrowed());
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
                        return Ok(Some((bytes.into_inner().into(), Source::PartCache)));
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
            FetchedPart::Data(Fetched::Stored { bytes, .. }, source) => {
                if !cache.holds(key, part) && bytes.stored() == stored {
                    // Best-effort disk hydration from already-verified stored bytes; errors leave
                    // `cache.holds(key, part) == false` for accurate accounting.
                    let _ = cache.keep_part_verified(key, part, &bytes, &stored, &tail.raw).await;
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
                if !new && bytes.stored() != stored && !cache.holds(key, part) {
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

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    mod audit_tests;

    use super::*;
    use crate::bucket::PutMode;
    use crate::layout::{self, test_cell};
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
        let cache = Arc::new(block_on(Cache::open(dir.path(), 32 * PART)).unwrap());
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
        let cache = Arc::new(block_on(Cache::open(dir.path(), 32 * PART)).unwrap());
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

    /// board 17254: `Budget` upload PUT metrics track active concurrency via RAII guards, bucket
    /// edge durations and payload sizes accurately (including `+Inf` overflow), and preserve
    /// queued wait time even when a waiting caller cancels before admission.
    #[test]
    fn upload_put_metrics_track_in_flight_buckets_and_cancelled_budget_waits() {
        let budget = Budget::new(Limits { requests: 1, bytes: 1 << 20 });
        {
            let g1 = budget.start_put();
            let g2 = budget.start_put();
            assert_eq!(budget.upload_put_stats().puts_in_flight, 2);
            drop(g1);
            assert_eq!(budget.upload_put_stats().puts_in_flight, 1);
            drop(g2);
        }
        assert_eq!(budget.upload_put_stats().puts_in_flight, 0);

        // Edge durations: 0s (bucket 0), exact 1ms (bucket 0), 30s (last finite bucket), 31s (+Inf).
        budget.record_put(Duration::ZERO, 0);
        budget.record_put(Duration::from_millis(1), 4 << 10);
        budget.record_put(Duration::from_secs(30), 128 << 20);
        budget.record_put(Duration::from_secs(31), 200 << 20);

        let stats = budget.upload_put_stats();
        assert_eq!(stats.duration_count, 4);
        assert_eq!(stats.duration_buckets[0], 2);
        assert_eq!(stats.duration_buckets[UPLOAD_PUT_DURATION_BOUNDS_SECS.len() - 1], 1);
        assert_eq!(stats.duration_buckets.iter().sum::<u64>(), 3);
        assert_eq!(stats.duration_ns, Duration::from_millis(61_001).as_nanos() as u64);

        assert_eq!(stats.bytes_count, 4);
        assert_eq!(stats.bytes_buckets[0], 2);
        assert_eq!(stats.bytes_buckets[UPLOAD_PUT_BYTES_BOUNDS.len() - 1], 1);
        assert_eq!(stats.bytes_buckets.iter().sum::<u64>(), 3);
        assert_eq!(stats.bytes_sum, (4 << 10) + (128 << 20) + (200 << 20));

        // Hold the sole budget slot, queue a second waiter, sleep briefly, cancel it, and verify
        // its wait was recorded rather than silently dropped.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let _held = budget.hold(Priority::Demand, 1 << 20).await;
            let mut waiter = Box::pin(budget.hold(Priority::Demand, 1 << 20));
            // Poll once so the waiter registers in the queue with `entered_at`.
            assert!(futures::poll!(waiter.as_mut()).is_pending());
            std::thread::sleep(Duration::from_millis(5));
            // Dropping `waiter` triggers `Budget::cancel`.
            drop(waiter);
        });
        let bstats = budget.stats();
        assert_eq!(bstats.wait_events_demand, 1);
        assert!(bstats.wait_ns_demand >= Duration::from_millis(1).as_nanos() as u64);
    }

    /// Board 17253: shrinking a granted upload slot after temporary framing/repack buffers are
    /// dropped immediately wakes queued waiters and keeps byte/stat accounting exact.
    #[test]
    fn slot_shrink_wakes_waiters_and_preserves_accounting() {
        let budget = Budget::new(Limits { requests: 8, bytes: 100 });
        let (_, first_fut) = budget.enter(Priority::Demand, 98);
        let mut first = first_fut.now_or_never().expect("first fits immediately");
        assert_eq!(first.bytes(), 98);
        assert_eq!(budget.held(), (98, 98));

        let (_, second_fut) = budget.enter(Priority::Demand, 30);
        let (_, third_fut) = budget.enter(Priority::Demand, 30);
        let mut second_fut = std::pin::pin!(second_fut);
        let mut third_fut = std::pin::pin!(third_fut);
        assert!(second_fut.as_mut().now_or_never().is_none(), "second must wait while 98/100 held");
        assert!(third_fut.as_mut().now_or_never().is_none(), "third must wait while 98/100 held");

        // Growing via `shrink` is a no-op.
        first.shrink(120);
        assert_eq!(first.bytes(), 98);
        assert_eq!(budget.held(), (98, 98));

        // Shrinking from 98 to 20 frees 78 bytes, admitting both 30-byte waiters (total 80 <= 100).
        first.shrink(20);
        assert_eq!(first.bytes(), 20);
        let second = second_fut.now_or_never().expect("second admitted immediately on shrink");
        let third = third_fut.now_or_never().expect("third admitted immediately on shrink");
        assert_eq!(budget.held(), (80, 98));
        let stats = budget.stats();
        assert_eq!(stats.in_flight_demand, 3);
        assert_eq!(stats.in_flight_demand_bytes, 80);
        assert_eq!(stats.waiting_demand, 0);

        drop(first);
        drop(second);
        drop(third);
        assert_eq!(budget.held(), (0, 98));
        let stats = budget.stats();
        assert_eq!(stats.in_flight_demand, 0);
        assert_eq!(stats.in_flight_demand_bytes, 0);
    }
}
