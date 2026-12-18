// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Object tails, their in-flight reads and the tails kept in memory.

use super::*;

/// An object's frame, where its parts are stored, and where in its data each extent it holds is,
/// as its footer says, or, a checkpoint's, its table: its tail. cladefs: as read, by a reader
/// holding no key, which a peer's asking goes by; and opened under the host's keys once they hold
/// its key (TASK-411.3).
#[derive(Debug)]
pub(super) struct Tail {
    pub(super) raw: object::Tail,
    /// Its parts as a reader holding its key reads them, its MACs checked: once the host holds it.
    pub(super) opened: OnceLock<extent_frame::Parts>,
    /// Each extent's offset in its data, and its length.
    pub(super) extents: HashMap<ExtentId, (u64, u64)>,
    /// A checkpoint's table, which its footer is.
    pub(super) table: Option<Table>,
}

impl Tail {
    /// The tail of the object at `key`, as read, `tail`: a segment's footer names the extents
    /// sealed in it; an extent stored on its own is its
    /// object's whole data, which its key names; a checkpoint's footer is its table. Other objects
    /// hold no extents. cladefs: an extent's footer names it: one naming another is refused, a
    /// whole object copied to another key (TASK-411.3).
    pub(super) fn of(key: &str, tail: object::Tail) -> Result<Self, Error> {
        let parts = &tail.parts;
        let footer = tail.footer();
        let (extents, table) = match layout::kind(key) {
            // cladefs: and those of the commit it goes on with, sealed in it too (TASK-92.41).
            Kind::Segment { .. } => {
                let decoded = Footer::decode(footer, layout::DATA_FOOTER_FORMAT)?;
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
    pub(super) fn parts(&self) -> &extent_frame::Parts {
        &self.raw.parts
    }

    /// Part `part` of the object at `key`, as read: where it is stored, and how long it is
    /// unpacked.
    pub(super) fn part(&self, key: &str, part: u64) -> Result<extent_frame::Part, Error> {
        part_of(self.parts(), key, part)
    }

    /// cladefs: its parts, as a reader holding `ring`, the host's keys now, reads them: opened, its
    /// table and footer checked against their MACs, under its key if `ring` holds it, and kept so;
    /// as read otherwise, an encrypted one's unread. Refused if it is authenticated under a key it
    /// doesn't hold, and `ring` holds the object's cell encrypted (TASK-411.3).
    pub(super) fn opened(
        &self,
        ring: &HostRing,
        key: &str,
    ) -> Result<Cow<'_, extent_frame::Parts>, Error> {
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
    pub(super) fn size(&self) -> u64 {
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
pub(super) fn part_of(
    parts: &extent_frame::Parts,
    key: &str,
    part: u64,
) -> Result<extent_frame::Part, Error> {
    (parts.part(part)).map_err(|_| Error::Corrupt(format!("part {part} of {key}, past its end")))
}

/// How many bytes of objects' tails a host's fetchers keep in memory, those used least recently
/// going first: and kept in the cache, if they keep one, from which they are read again
/// (TASK-92.22).
pub(super) const TAILS: u64 = 64 << 20;

/// Objects' tails the host's fetchers keep in memory, or the reads of them in flight, by key, least
/// recently used first, and the bytes they take ([`Tail::size`]): [`TAIL`] for a read in flight,
/// which reads as many at first. None is the tail of an object gone.
#[derive(Default)]
pub(super) struct Tails {
    pub(super) kept: LruMap<String, KeptTail>,
    pub(super) bytes: u64,
}

pub(super) struct KeptTail {
    /// Which read of it it is.
    pub(super) read: u64,
    pub(super) size: u64,
    pub(super) flight: TailState,
}

/// Policy controlling whether suffix-captured parts from a tail GET enter `PartMemory`
/// (board 16871, board 16874).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TailAdmit {
    /// Background `fetch_ahead` / `fetch_ahead_range`: persist to `PartCache` only.
    None,
    /// Cold-open small-segment warm: admit into `PartMemory` only while `PartMemory` remains
    /// below half its governed limit so foreground demand entries are never evicted.
    WarmUnderHalf,
    /// Foreground `Priority::Demand` (or promoted to demand): admit into `PartMemory`.
    Demand,
}

// Only active callers own a pending GET and its budget slot.
pub(super) enum TailState {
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
    pub(super) fn ready(&mut self, key: &str) -> Option<Arc<Tail>> {
        let kept = self.kept.get_mut(key)?;
        match &kept.flight {
            TailState::Ready(tail) => Some(tail.clone()),
            TailState::Reading(..) => None,
        }
    }

    /// The read of the tail of the object at `key`, kept or in flight, if there is one: used now,
    /// and moved up to demand if it waits behind it and `priority` is demand.
    pub(super) fn get(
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
    pub(super) fn next_read(&mut self) -> u64 {
        self.kept.tick()
    }

    /// Keeps `flight`, read `read` of the tail of the object at `key`, now going, its place in a
    /// budget as read-ahead `ahead`, if it went so.
    pub(super) fn insert(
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
    pub(super) fn insert_ready(&mut self, key: &str, tail: Arc<Tail>, size: u64) {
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
    pub(super) fn settle(&mut self, key: &str, read: u64, size: u64) {
        let Some(kept) = self.kept.peek_mut(key).filter(|kept| kept.read == read) else { return };
        self.bytes = self.bytes - kept.size + size;
        kept.size = size;
        self.evict_to(TAILS);
    }

    pub(super) fn evict_to(&mut self, target: u64) {
        while self.bytes > target
            && let Some((_, dropped)) = self.kept.pop_oldest()
        {
            self.bytes -= dropped.size;
        }
    }

    /// Drops the tail of the object at `key`: if it is read `read`, if one is given.
    pub(super) fn remove(&mut self, key: &str, read: Option<u64>) {
        if let Some(kept) = self.kept.peek(key)
            && read.is_none_or(|read| read == kept.read)
        {
            let kept = self.kept.remove(key).unwrap();
            self.bytes -= kept.size;
        }
    }
}

impl<B: Bucket> Fetching<B> {
    /// The tail of the object at `key`: kept, or in flight, or fetched now, under a place in the
    /// budget.
    pub(super) fn tail(self: &Arc<Self>, key: &str) -> Flight<Option<Arc<Tail>>> {
        self.tail_at(key, Priority::Demand)
    }

    /// The tail of the object at `key`, as [`Fetching::tail`] has it, read at `priority` if it is
    /// read now: read-ahead's goes behind reads that wait for theirs, until one waits for it.
    pub(super) fn tail_at(
        self: &Arc<Self>,
        key: &str,
        priority: Priority,
    ) -> Flight<Option<Arc<Tail>>> {
        let admit = match priority {
            Priority::Demand => TailAdmit::Demand,
            Priority::Ahead => TailAdmit::None,
        };
        self.tail_with_admit(key, priority, admit)
    }

    pub(super) fn tail_with_admit(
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
    pub(super) async fn read_tail(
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
                        for (part, bytes) in &parts {
                            let stored = bytes.stored();
                            if admit == TailAdmit::WarmUnderHalf {
                                let limit = self.memory.recent.limit();
                                if limit == 0
                                    || self.memory.recent.bytes().saturating_add(stored.len)
                                        > limit / 2
                                {
                                    break;
                                }
                            }
                            self.memory.recent.put_bucket_if_not_unpacked(
                                key,
                                *part,
                                Fetched::Stored {
                                    bytes: bytes.borrowed().shared(),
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
    pub(super) async fn kept_tail(&self, key: &str) -> Result<Option<object::Tail>, Error> {
        let Some(cache) = self.cache.as_deref() else {
            return Ok(None);
        };
        match cache.tail(key).await {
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
    pub(super) async fn keep_tail(&self, key: &str, tail: &object::Tail) {
        if let Some(cache) = self.cache.as_deref()
            && let Err(err) = cache.keep_tail(key, tail).await
        {
            log::warn!("cladefs: keeping the tail of {key} in the cache: {err}");
        }
    }

    /// Keeps `tail` and every CRC-verified part captured inside the suffix GET in `PartCache`
    /// (board 16871).
    pub(super) async fn keep_tail_with_parts(
        &self,
        key: &str,
        tail: &object::Tail,
        parts: &[(u64, Checked<Vec<u8>>)],
    ) {
        let Some(cache) = self.cache.as_deref() else {
            return;
        };
        if let Err(err) = cache.keep_tail(key, tail).await {
            log::warn!("cladefs: keeping the tail of {key} in the cache: {err}");
            return;
        }
        for (part, bytes) in parts {
            if let Err(err) =
                cache.keep_part_verified(key, *part, bytes, &bytes.stored(), tail).await
            {
                log::warn!(
                    "cladefs: keeping suffix-captured part {part} of {key} in the cache: {err}"
                );
            }
        }
    }
}
