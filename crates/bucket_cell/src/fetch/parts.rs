// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Part memory, in-flight part reads and coalesced bucket requests.

use super::*;

/// A part of an object, read by its tail, with the backing [`Source`] that supplied it.
#[derive(Clone)]
pub(super) enum FetchedPart {
    /// Its bytes (either stored ciphertext/compressed or already unpacked plaintext) and source.
    Data(Fetched, Source),
    /// The object is gone.
    Gone,
}

/// How many zstd-compressed bucket parts this process unpacked (decompressed) since it started
/// (board 12313): mirrors `local_cell::framed::unpacks()`.
// The process's count, every simulated host's together, as `local_cell::framed::UNPACKS` is.
pub(super) static UNPACKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many zstd-compressed bucket parts this process unpacked (decompressed) since it started.
pub fn unpacks() -> u64 {
    UNPACKS.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Clone)]
pub(super) enum PartBacking {
    Slice(Arc<[u8]>),
    Boxed(Arc<Box<[u8]>>),
    Owned(Arc<dyn AsRef<[u8]> + Send + Sync>),
}

/// Drop-counted byte lease shared by a [`PartBytes`] buffer and every [`PartSlice`] cloned from
/// it so [`PartMemory::bytes`] keeps charging the backing allocation until the last holder drops
/// it, even after LRU eviction removes the entry from `PartMemory` (review 505 #3194).
pub(super) struct PartLease {
    pub(super) counter: Arc<AtomicU64>,
    pub(super) bytes: u64,
}

impl Drop for PartLease {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Unpacked part bytes kept in memory, counted by their held capacity (board 6026).
#[derive(Clone)]
pub struct PartBytes {
    pub(super) bytes: PartBacking,
    pub(super) held: u64,
    pub(super) lease: Option<Arc<PartLease>>,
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
pub(super) enum Fetched {
    /// Stored bytes paired with the `extent_frame::Stored` descriptor whose CRC was verified when
    /// these bytes were admitted, so callers never skip CRC verification against a different tail
    /// (review 492 #3096). `as_is_lease` ensures coalesced `as_is()` readers promoting this shared
    /// `Arc<[u8]>` into [`PartBytes`] attach at most one [`PartLease`] (review 506 #3198).
    Stored {
        bytes: Checked<Arc<[u8]>>,
        as_is_lease: Arc<std::sync::OnceLock<Arc<PartLease>>>,
    },
    Unpacked(PartBytes),
}

/// How many bytes of parts the unified recent/unpacked part cache keeps in memory (board 6026).
pub const RECENT: u64 = 64 << 20;

/// Per-entry key/tree metadata overhead charged for small stored parts so many tiny compressed
/// parts cannot overrun [`PartMemory`]'s budget.
pub(super) const STORED_ENTRY_OVERHEAD: u64 = 128;

/// Key of a part in the unified [`PartMemory`] cache (board 6026).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PartKey {
    /// A part of a local framed file: `(opening_id, part_number)`.
    Local(u64, u64),
    /// A part of a bucket object: `(object_key, part_number)`. Shared via `Arc<str>` so `LruMap`
    /// keeps one copy of the key string.
    Bucket(Arc<str>, u64),
}

impl PartKey {
    pub(super) fn stored_overhead(&self) -> u64 {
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
    pub(super) kept: Mutex<Recent>,
    /// Live bytes of all unpacked [`PartBytes`] buffers accounted against this cache (both entries
    /// currently resident in `kept` and evicted buffers still pinned by outstanding [`PartSlice`]
    /// handles; review 505 #3194).
    pub(super) live_unpacked: Arc<AtomicU64>,
}

impl Default for PartMemory {
    fn default() -> Self {
        Self { kept: Mutex::new(Recent::new(RECENT)), live_unpacked: Arc::new(AtomicU64::new(0)) }
    }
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
    pub(super) fn charge(&self, plain: &mut PartBytes) {
        if plain.lease.is_none() && plain.held > 0 {
            self.live_unpacked.fetch_add(plain.held, std::sync::atomic::Ordering::AcqRel);
            plain.lease = Some(Arc::new(PartLease {
                counter: Arc::clone(&self.live_unpacked),
                bytes: plain.held,
            }));
        }
    }

    pub(super) fn charge_fetched(&self, fetched: &mut Fetched) {
        if let Fetched::Unpacked(plain) = fetched {
            self.charge(plain);
        }
    }

    /// Charges `plain` once, optionally inserts a clone into `kept` if `insert_at_gen` matches the
    /// current `forget_gen`, trims resident entries to `limit`, updates `peak`, and returns the
    /// leased [`PartBytes`] (review 506 #3198/#3199).
    pub(super) fn admit_bucket_unpacked(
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
    pub(super) fn promote_stored_as_is(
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
    pub(super) fn slice_part(&self, mut plain: PartBytes, range: Range<usize>) -> PartSlice {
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

    pub(super) fn total_bytes(&self, kept: &Recent) -> u64 {
        kept.stored_bytes
            .saturating_add(self.live_unpacked.load(std::sync::atomic::Ordering::Acquire))
    }

    pub(super) fn evict_locked(&self, kept: &mut Recent, target: u64) {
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

    pub(super) fn get_bucket(&self, key: &str, part: u64) -> Option<Fetched> {
        self.kept.lock().unwrap().parts.get(&PartKey::Bucket(Arc::from(key), part)).cloned()
    }

    /// Checks whether `(key, part)` is currently in memory without modifying LRU recency
    /// (board 15557).
    pub(super) fn contains_bucket(&self, key: &str, part: u64) -> bool {
        self.kept.lock().unwrap().parts.peek(&PartKey::Bucket(Arc::from(key), part)).is_some()
    }

    pub(super) fn get_bucket_stored(
        &self,
        key: &str,
        part: u64,
        expected: extent_frame::Stored,
    ) -> Option<Arc<[u8]>> {
        match self.get_bucket_stored_entry(key, part, expected) {
            Some(Fetched::Stored { bytes, .. }) => Some(bytes.into_inner()),
            _ => None,
        }
    }

    pub(super) fn get_bucket_stored_entry(
        &self,
        key: &str,
        part: u64,
        expected: extent_frame::Stored,
    ) -> Option<Fetched> {
        let mut kept = self.kept.lock().unwrap();
        match kept.parts.get(&PartKey::Bucket(Arc::from(key), part)) {
            Some(entry @ Fetched::Stored { bytes, .. }) if bytes.stored() == expected => {
                Some(entry.clone())
            }
            _ => None,
        }
    }

    pub(super) fn forget_gen(&self) -> u64 {
        self.kept.lock().unwrap().forget_gen
    }

    /// Inserts `fetched` only if no `forget_bucket` has run since `expected_gen` was captured
    /// (atomic under `self.kept` mutex, closing the shred/revocation re-insertion race): taken
    /// before the read that fetched it began, its GET's included (board 14751). Every part kept
    /// goes through a generation, so that none read across a forget is kept.
    pub(super) fn put_bucket_at_gen(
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
        self.charge_fetched(&mut fetched);
        kept.insert(PartKey::Bucket(Arc::from(key), part), fetched);
        let limit = kept.limit;
        self.evict_locked(&mut kept, limit);
        let total = self.total_bytes(&kept);
        kept.peak = kept.peak.max(total);
    }

    /// Stores `fetched` if no unpacked plaintext entry already occupies `(key, part)`, and no
    /// `forget_bucket` has run since `expected_gen` ([`PartMemory::put_bucket_at_gen`]).
    pub(super) fn put_bucket_if_not_unpacked(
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

    pub(super) fn forget_bucket(&self, mut matches: impl FnMut(&str) -> bool) -> usize {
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
pub(super) struct Recent {
    pub(super) parts: LruMap<PartKey, Fetched>,
    pub(super) stored_bytes: u64,
    pub(super) peak: u64,
    pub(super) limit: u64,
    pub(super) forget_gen: u64,
    pub(super) evictions_unpacked: u64,
    pub(super) evictions_stored: u64,
}

impl Recent {
    pub(super) fn new(limit: u64) -> Self {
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

    pub(super) fn stored_size(id: &PartKey, fetched: &Fetched) -> u64 {
        match fetched {
            Fetched::Stored { bytes, .. } => bytes.len() as u64 + id.stored_overhead(),
            Fetched::Unpacked(_) => 0,
        }
    }

    pub(super) fn add_size(&mut self, id: &PartKey, fetched: &Fetched) {
        self.stored_bytes += Self::stored_size(id, fetched);
    }

    pub(super) fn remove_size(&mut self, id: &PartKey, fetched: &Fetched) {
        self.stored_bytes -= Self::stored_size(id, fetched);
    }

    pub(super) fn insert(&mut self, id: PartKey, fetched: Fetched) {
        self.add_size(&id, &fetched);
        if let Some(replaced) = self.parts.insert(id.clone(), fetched) {
            self.remove_size(&id, &replaced);
        }
    }
}

pub(super) enum FoundSourced {
    Chunks(ReadSourcedChunks),
    Gone,
}

/// An active coalesced range GET (`fetch_coalesced_run`) downloading a contiguous run of parts
/// into `PartCache`. Stored inside [`Parts`] under the same lock as `flights` so overlapping
/// `fetch_ahead_range` calls and foreground `Priority::Demand` reads coalesce onto the in-flight
/// range GET (promoting its budget ticket on demand) instead of issuing duplicate bucket GETs
/// (review 372 #2226, board 15915).
pub(super) struct RangeFlight {
    pub(super) done: futures::future::Shared<oneshot::Receiver<()>>,
    pub(super) budget: Arc<Budget>,
    pub(super) ticket: u64,
}

/// An in-flight part or coalesced range GET skipped during a `fetch_ahead_range` scan or claim so
/// the caller awaits its removal before re-checking `PartCache`, without retaining the underlying
/// `Flight` future or its budget `Slot` (board 15968, review 524 #3368-#3370).
pub(super) struct SkippedInFlight {
    pub(super) part: u64,
    pub(super) done: futures::future::Shared<oneshot::Receiver<()>>,
}

/// The GETs of parts that reads wait for, the reads of a host's fetchers, each until its last
/// reader leaves it, together with active coalesced range-hydration parts sharing the same lock.
#[derive(Default)]
pub(super) struct Parts {
    pub(super) flights: HashMap<Flown, Waited>,
    pub(super) range_parts: HashMap<(String, u64), RangeFlight>,
}

/// What a part's GET fetches, by which reads find it in flight: its object's key, the part's
/// number, and whether it asks the part's owner first (TASK-406.2). Local demand reads and peer
/// `stored_part` RPCs on the rendezvous owner (`asks_peer = false`) share one flight so they
/// coalesce into a single bucket GET (board 15572).
pub(super) type Flown = (String, u64, bool);

impl<B: Bucket> Fetching<B> {
    /// Part `part` of the object at `key`, whose tail is `tail`, checked against the CRC the tail
    /// gives: kept, in memory, as one fetched since its first reader looked there is, or in the
    /// cache; or fetched from `owner`, the host that owns it, if another does (without holding a
    /// local GET budget slot so two hosts asking each other cannot deadlock, TASK-542 / board
    /// 2480), or from the bucket once the budget lets its GET go, and kept then; unpacked only
    /// once a read wants it ([`Fetched`]).
    pub(super) async fn part(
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
                    .kept_with(key, part, |bytes| {
                        unpack_slice_in_place(&opened_part, bytes, &self.memory.recent)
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
                Some(bytes) => {
                    // Review 473 #2983 & board 2530 (TASK-567): if we hold the key, verify cached
                    // bytes against the AEAD/GMAC tag before serving them, unpacking owned
                    // `Vec<u8>` in place on demand reads without copying stored bytes or
                    // re-checking CRC32 when the cache's `Stored` metadata matches.
                    match self.authenticate_cached_owned(
                        &id,
                        key,
                        part,
                        tail,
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
                        .map(|bytes| {
                            if bytes.len() as u64 == stored.len {
                                stored.check_vec(bytes).map_err(|_| ())
                            } else {
                                Err(())
                            }
                        }) {
                        Some(Ok(bytes)) => {
                            // Board 2622 (TASK-613, review 473 #2982): require positive
                            // cryptographic tag verification (DEK loaded, `is_keyed_open()`)
                            // BEFORE caching peer bytes in `PartCache` or `PartMemory`; keyless
                            // readers and tag failures fall back to the bucket.
                            match self.authenticate_stored(
                                &id,
                                key,
                                part,
                                tail,
                                bytes.borrowed(),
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
                        Some(Err(())) => {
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
            bytes: bytes.into_shared(),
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
    pub(super) async fn fetch_stored_fallback_coalesced(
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
                        Ok(Some(Arc::<[u8]>::from(bytes.into_inner())))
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
    pub(super) fn partly_had(&self, cache: &Cache, key: &str) -> bool {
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
    pub(super) async fn hydrate_object_now(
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
        let (parts_kept, bytes_kept) = if let Err(err) = cache.keep_tail(key, &raw_tail).await {
            log::warn!("cladefs: keeping hydrated tail of {key} in the cache: {err}");
            (0u64, 0u64)
        } else {
            let mut count = 0u64;
            let mut written_bytes = 0u64;
            for &(part, ref range) in &part_slices {
                if cache.holds(key, part) {
                    continue;
                }
                let slice = &bytes[range.start..range.end];
                let stored = raw_tail.parts.stored.get(part as usize);
                let kept = match stored {
                    Some(stored) => {
                        cache.keep_part_verified(key, part, slice, stored, &raw_tail).await
                    }
                    None => cache.keep_part_checked(key, part, slice).await,
                };
                match kept {
                    Ok(true) => {
                        count += 1;
                        written_bytes += slice.len() as u64;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        log::warn!(
                            "cladefs: keeping hydrated part {part} of {key} in the cache: {err}"
                        );
                    }
                }
            }
            (count, written_bytes)
        };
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
    pub(super) async fn fetch_coalesced_run_tracking(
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
            let mut parts_kept = 0u64;
            let mut bytes_kept = 0u64;
            for ((part, range), &(_, stored)) in slices.iter().zip(claimed_run.iter()) {
                let part = *part;
                if cache.holds(key, part) {
                    continue;
                }
                let slice = &fetched[range.start..range.end];
                match cache.keep_part_verified(key, part, slice, &stored, tail).await {
                    Ok(true) => {
                        parts_kept += 1;
                        bytes_kept += slice.len() as u64;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        log::warn!(
                            "cladefs: keeping coalesced part {part} of {key} in the cache: {err}"
                        );
                    }
                }
            }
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
    pub(super) async fn fetch_bucket(
        &self,
        key: &str,
        part: u64,
        stored: &extent_frame::Stored,
    ) -> Result<Option<Checked<Vec<u8>>>, Error> {
        let range = ByteRange::Bounded(stored.range());
        trace::note(Some(Source::Bucket));
        match bucket::get_range(&*self.bucket, key, range).await {
            Ok(Some(fetched)) => {
                let fetched = stored
                    .check_vec(fetched)
                    .map_err(|_| Error::Corrupt(format!("part {part} of {key}, by its CRC")))?;
                self.memory.record_bucket_get(BucketGetKind::Part, fetched.len() as u64);
                Ok(Some(fetched))
            }
            Ok(None) => Ok(None),
            Err(bucket::Unread::Past(_)) => {
                Err(Error::Corrupt(format!("part {part} of {key}, past its end")))
            }
            Err(bucket::Unread::Refused(refused)) => Err(refused.into()),
        }
    }

    /// Part `part` of the object at `key`, if fetched last and kept in the host's memory.
    pub(super) fn recent_part(&self, key: &str, part: u64) -> Option<Fetched> {
        self.cache.as_ref()?;
        self.memory.recent.get_bucket(key, part)
    }

    /// Stored bytes of part `part` of the object at `key`, if kept unpacked-not-yet in memory and
    /// verified against `expected` (review 492 #3096).
    pub(super) fn recent_stored(
        &self,
        key: &str,
        part: u64,
        expected: extent_frame::Stored,
    ) -> Option<Arc<[u8]>> {
        self.cache.as_ref()?;
        self.memory.recent.get_bucket_stored(key, part, expected)
    }

    pub(super) fn recent_stored_entry(
        &self,
        key: &str,
        part: u64,
        expected: extent_frame::Stored,
    ) -> Option<Fetched> {
        self.cache.as_ref()?;
        self.memory.recent.get_bucket_stored_entry(key, part, expected)
    }

    /// The stored bytes of part `part` of the object at `key`, along with the `Stored` descriptor
    /// from the cache's tail whose CRC was verified ([`Cache::part_meta`]). Hardware disk I/O
    /// errors (`EIO`/`ENODEV`/`ENXIO`/`EROFS`/`ESTALE`) already recorded against shard health are
    /// treated as cache misses so the discovering read falls back to the bucket instead of failing
    /// (board 15093, review 318 #1845), while unexpected non-disk local errors (e.g. `EISDIR`)
    /// fail hard so bugs do not silently turn into bucket traffic (TASK-528).
    pub(super) async fn kept_meta(
        &self,
        key: &str,
        part: u64,
    ) -> Result<Option<Checked<Vec<u8>>>, Error> {
        let Some(cache) = self.cache.as_deref() else {
            return Ok(None);
        };
        match cache.part_meta(key, part).await {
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
    /// and invokes `f` on the checked bytes in place without allocating an intermediate `Vec<u8>`
    /// (board 2530 / TASK-567, review 492 #3097).
    pub(super) async fn kept_with<R>(
        &self,
        key: &str,
        part: u64,
        f: impl FnMut(CheckedMut<'_>) -> R,
    ) -> Result<Option<R>, Error> {
        let Some(cache) = self.cache.as_deref() else {
            return Ok(None);
        };
        match cache.with_part(key, part, f).await {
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

    /// Evicts a corrupted or tag-invalid cached part from the local `PartCache` (review 473
    /// #2983).
    pub(super) async fn forget_kept(&self, key: &str, part: u64) {
        if let Some(cache) = self.cache.as_deref()
            && let Err(err) = cache.forget_part(key, part).await
        {
            log::warn!("cladefs: evicting corrupt part {part} of {key} from the cache: {err}");
        }
    }

    /// Keeps `bytes`, part `part`'s stored bytes (already verified against `stored`), in the
    /// cache, re-keeping `tail` first if the cache evicted or forgot `key`'s tail while it stayed
    /// in fetcher RAM (board 2528 / TASK-566, board 2530 / TASK-567).
    pub(super) async fn keep(
        &self,
        key: &str,
        part: u64,
        bytes: &[u8],
        stored: &extent_frame::Stored,
        tail: &object::Tail,
    ) {
        if let Some(cache) = self.cache.as_deref()
            && let Err(err) = cache.keep_part_verified(key, part, bytes, stored, tail).await
        {
            log::warn!("cladefs: keeping part {part} of {key} in the cache: {err}");
        }
    }
}
