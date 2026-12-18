// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Part cache accounting, object state and eviction order.

use super::*;

/// The cache's index: the objects it keeps parts of, and those parts by when they were last read.
#[derive(Debug)]
pub(super) struct Index {
    pub(super) objects: HashMap<String, Object>,
    /// The parts kept, by when they were last read.
    pub(super) by_use: BTreeMap<u64, (String, u64)>,
    /// The objects whose files are being removed, or replaced by one adopted.
    pub(super) removing: HashSet<String>,
    /// Keys currently owned by an in-flight `Evicted::Remove` inside [`Shard::evict`]:
    /// [`Shard::drain_superseded`] treats these as busy so it never unlinks or clears `removing` /
    /// `superseded` while the eviction still owns the path or its rollback payload (review 355
    /// #2089).
    pub(super) evicting: HashSet<String>,
    /// Keys currently in `removing` that were superseded by another shard's adoption while an
    /// eviction was in flight: prevents failed-unlink rollback from restoring the stale copy and
    /// keeps `removing` held until durable removal drains (review 354 #2083).
    pub(super) superseded: HashSet<String>,
    pub(super) clock: u64,
    /// Monotonic invalidation epoch incremented on [`Shard::invalidate_all`] so a concurrent
    /// eviction rollback cannot restore a stale object after invalidation (review 353 #2077).
    pub(super) epoch: u64,
    /// The bytes of the parts kept, and being written: as its disk counts them too
    /// ([`Index::take`], [`Index::give`]).
    pub(super) bytes: u64,
    /// cladefs: its filesystem's disk, which counts what it keeps (doc-22).
    pub(super) disk: Arc<HostDisk>,
}

/// An object the cache keeps some of, or is writing: in the cache's index while it keeps or
/// writes any of it. Its parts are kept only with its tail, and it is read only by it. It is
/// readable, its tail being written, or forgotten.
#[derive(Debug)]
pub(super) struct Object {
    /// Where its parts are stored, as its tail says.
    pub(super) parts: Parts,
    /// The parts kept, its tail among them once written ([`TAIL`]), and when each was last read,
    /// its tail after its parts: their places in `by_use`.
    pub(super) kept: HashMap<u64, u64>,
    /// The parts being written, or punched.
    pub(super) busy: HashMap<u64, Busy>,
    /// Dropped while parts of it were busy: nothing more of it is kept, and its file goes, with
    /// what they wrote, once they are done.
    pub(super) forgotten: bool,
}

/// What is being done with a part busy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Busy {
    Writing,
    Punching,
}

impl Object {
    /// An object of parts stored as `parts` says, whose part `part` is being written.
    pub(super) fn writing(parts: Parts, part: u64) -> Self {
        let busy = HashMap::from([(part, Busy::Writing)]);
        Self { parts, kept: HashMap::new(), busy, forgotten: false }
    }

    /// Where part `part`, or its tail, is in its file.
    pub(super) fn place(&self, part: u64) -> Range<u64> {
        match part {
            TAIL => self.parts.frame.tail(),
            part => self.parts.stored[part as usize].range(),
        }
    }

    pub(super) fn len(&self, part: u64) -> u64 {
        let place = self.place(part);
        place.end - place.start
    }

    /// Whether its tail is kept: whether it can be read.
    pub(super) fn readable(&self) -> bool {
        self.kept.contains_key(&TAIL)
    }
}

/// What evicting a part leaves to do with its object's file, outside the cache's lock.
#[derive(Debug)]
pub(super) enum Evicted {
    /// Punch the part's hole: where it is in the file.
    Punch { key: String, part: u64, place: Range<u64> },
    /// Remove the file of the object, whose last part it was. `rollback` is `Some((epoch, parts,
    /// kept))` when evicting a valid object for space, so if `remove_file` fails with `EIO` the
    /// object is restored to the index only if `Index::epoch` has not advanced due to a
    /// cold-recovery invalidation (board 15049, review 353 #2077).
    Remove { key: String, rollback: Option<(u64, Parts, Vec<u64>)> },
}

impl Index {
    pub(super) fn new(disk: Arc<HostDisk>) -> Self {
        Self {
            objects: HashMap::new(),
            by_use: BTreeMap::new(),
            removing: HashSet::new(),
            evicting: HashSet::new(),
            superseded: HashSet::new(),
            clock: 0,
            epoch: 0,
            bytes: 0,
            disk,
        }
    }

    /// Counts `len` bytes more kept, or being written, here and on its disk.
    pub(super) fn take(&mut self, len: u64) {
        self.bytes += len;
        self.disk.cache.add(len);
    }

    /// Counts `len` bytes fewer.
    pub(super) fn give(&mut self, len: u64) {
        self.bytes -= len;
        self.disk.cache.sub(len);
    }

    /// Counts part `part` of the object at `key` read now, and its tail after it.
    pub(super) fn touch(&mut self, key: &str, part: u64) {
        let parts: &[u64] = if part == TAIL { &[TAIL] } else { &[part, TAIL] };
        for &part in parts {
            let Some(used) =
                self.objects.get_mut(key).and_then(|object| object.kept.get_mut(&part))
            else {
                continue;
            };
            self.clock += 1;
            self.by_use.remove(used);
            *used = self.clock;
            self.by_use.insert(self.clock, (key.to_owned(), part));
        }
    }

    /// Keeps part `part` of the object at `key`, read now.
    pub(super) fn keep(&mut self, key: &str, part: u64) {
        self.clock += 1;
        let object = self.objects.get_mut(key).expect("an object kept");
        object.kept.insert(part, self.clock);
        self.by_use.insert(self.clock, (key.to_owned(), part));
    }

    /// Keeps the object at `key` that `found` is, its parts read now, its tail after them.
    pub(super) fn insert(&mut self, key: &str, found: Found) {
        let object = Object {
            parts: found.parts,
            kept: HashMap::new(),
            busy: HashMap::new(),
            forgotten: false,
        };
        self.objects.insert(key.to_owned(), object);
        for part in found.kept.into_iter().chain([TAIL]) {
            self.keep(key, part);
        }
    }

    /// Evicts what was read least recently, but tails whose objects keep or work on other parts,
    /// until `len` bytes more fit in `limit`; or nothing, if they can't be made to. Returns whether
    /// they fit, and what the evictions leave to do. Chosen first, evicted only if enough: a fill
    /// that can't fit evicted all it could, emptying the cache for nothing (TASK-443.8).
    pub(super) fn make_room(&mut self, limit: u64, len: u64) -> (bool, Vec<Evicted>) {
        self.make_room_inner(limit, len, false)
    }

    /// Best-effort eviction toward `limit` when lowering the cache budget or governed limit:
    /// evicts all idle entries down to `limit` even when busy in-flight fills keep `self.bytes`
    /// above `limit` (board 5530).
    pub(super) fn evict_toward(&mut self, limit: u64) -> Vec<Evicted> {
        self.make_room_inner(limit, 0, true).1
    }

    pub(super) fn make_room_inner(
        &mut self,
        limit: u64,
        len: u64,
        best_effort: bool,
    ) -> (bool, Vec<Evicted>) {
        let (mut chosen, mut freed) = (Vec::new(), 0);
        // What each object keeps, as the evictions chosen leave it.
        let mut left: HashMap<&str, usize> = HashMap::new();
        for (&used, (key, part)) in &self.by_use {
            if self.bytes + len <= limit.saturating_add(freed) {
                break;
            }
            let object = &self.objects[key];
            let kept = left.entry(key).or_insert(object.kept.len());
            // A tail goes with its object's last part, and not while any part of it is busy.
            if *part == TAIL && (*kept > 1 || !object.busy.is_empty()) {
                continue;
            }
            *kept -= 1;
            freed += object.len(*part);
            chosen.push((key.clone(), *part));
            // If evicting this part leaves only a previously skipped idle TAIL (older in LRU
            // order than this part, e.g. after a part fill settled), take the TAIL too so a
            // single `set_limit(0)` / `make_room` pass reclaims the whole object (board 5530).
            if *part != TAIL
                && *kept == 1
                && object.busy.is_empty()
                && self.bytes + len > limit.saturating_add(freed)
                && let Some(&tail_used) = object.kept.get(&TAIL)
                && tail_used < used
            {
                *kept -= 1;
                freed += object.len(TAIL);
                chosen.push((key.clone(), TAIL));
            }
        }
        let fits = self.bytes + len <= limit.saturating_add(freed);
        if !fits && !best_effort {
            return (false, Vec::new());
        }
        // Objects whose tail was also chosen are unlinked whole in one step (preserving their full
        // state for rollback if unlink fails with EIO, board 15049) instead of punching parts first.
        let whole: HashSet<String> =
            chosen.iter().filter_map(|(key, part)| (*part == TAIL).then(|| key.clone())).collect();
        let mut evicted = Vec::new();
        for (key, part) in chosen {
            if whole.contains(&key) {
                if part == TAIL {
                    evicted.extend(self.evict_object(&key));
                }
            } else {
                evicted.extend(self.evict(&key, part));
            }
        }
        (fits, evicted)
    }

    /// Drops a whole, idle, valid object at `key` for space reclamation, keeping its `(epoch,
    /// Parts, kept)` on the returned [`Evicted::Remove`] so a failed unlink restores it only if
    /// the shard was not invalidated meanwhile (board 15049, review 353 #2077).
    pub(super) fn evict_object(&mut self, key: &str) -> Option<Evicted> {
        let (parts, kept_parts) = self.take_idle_object(key)?;
        self.evicting.insert(key.to_owned());
        Some(Evicted::Remove {
            key: key.to_owned(),
            rollback: Some((self.epoch, parts, kept_parts)),
        })
    }

    /// Removes an idle object at `key` from `objects` and `by_use`, subtracts its bytes, marks it
    /// `removing`, and returns its `(Parts, kept_parts)` in original LRU order so callers can
    /// restore it deterministically on failure.
    pub(super) fn take_idle_object(&mut self, key: &str) -> Option<(Parts, Vec<u64>)> {
        let object = self.objects.remove(key)?;
        debug_assert!(object.busy.is_empty(), "evicting busy object {key}");
        let mut kept_parts: Vec<(u64, u64)> = Vec::with_capacity(object.kept.len());
        let mut gone = 0;
        for (&part, &used) in &object.kept {
            self.by_use.remove(&used);
            gone += object.len(part);
            kept_parts.push((part, used));
        }
        kept_parts.sort_unstable_by_key(|&(_, used)| used);
        self.give(gone);
        self.removing.insert(key.to_owned());
        Some((object.parts, kept_parts.into_iter().map(|(part, _)| part).collect()))
    }

    /// Restores a valid object at `key` whose eviction unlink or replacing rename failed, so memory
    /// stays consistent with the file still on disk (board 15049).
    pub(super) fn restore_object(&mut self, key: &str, parts: Parts, kept_parts: Vec<u64>) {
        self.removing.remove(key);
        let object = Object { parts, kept: HashMap::new(), busy: HashMap::new(), forgotten: false };
        let bytes: u64 = kept_parts.iter().map(|&part| object.len(part)).sum();
        self.objects.insert(key.to_owned(), object);
        self.take(bytes);
        // Non-tail parts first, then TAIL, so `used < object.kept[&TAIL]` holds.
        for &part in &kept_parts {
            if part != TAIL {
                self.keep(key, part);
            }
        }
        if kept_parts.contains(&TAIL) {
            self.keep(key, TAIL);
        }
    }

    /// Restores part `part` of `key` whose `punch_hole` failed with an I/O error: if the object is
    /// not forgotten, its blocks remain allocated on disk so the part is kept and accounted again;
    /// if the object was forgotten meanwhile, releases it for full removal (board 15049).
    pub(super) fn restore_punched(&mut self, key: &str, part: u64) -> Option<Evicted> {
        let (forgotten, len) = {
            let object = self.objects.get_mut(key).expect("an object its busy parts keep");
            object.busy.remove(&part);
            (object.forgotten, object.len(part))
        };
        if forgotten {
            return self.release(key);
        }
        self.take(len);
        self.keep(key, part);
        self.touch(key, TAIL);
        None
    }

    /// Drops part `part` of the object at `key`, kept: its tail drops the object. Returns what that
    /// leaves to do with its file, the part, or its object, busy until done.
    pub(super) fn evict(&mut self, key: &str, part: u64) -> Option<Evicted> {
        if part == TAIL {
            return self.forget(key);
        }
        let object = self.objects.get_mut(key).expect("an object kept");
        let used = object.kept.remove(&part).expect("a part kept");
        self.by_use.remove(&used);
        let place = object.place(part);
        object.busy.insert(part, Busy::Punching);
        self.give(place.end - place.start);
        Some(Evicted::Punch { key: key.to_owned(), part, place })
    }

    /// Drops what is kept of the object at `key`. Returns its file to remove via [`Shard::evict`],
    /// if none of it is busy: else the last part of it that is removes it once done.
    pub(super) fn forget(&mut self, key: &str) -> Option<Evicted> {
        self.forget_inner(key, true)
    }

    /// Drops what is kept of the object at `key` for supersession / cold initialization where the
    /// caller handles durable unlinking directly (or defers it to `drain_superseded`) rather than
    /// passing an `Evicted::Remove` to [`Shard::evict`], so `evicting` is never permanently
    /// claimed (review 356 #2099). Returns whether the object was idle and ready to unlink.
    pub(super) fn drop_for_supersede(&mut self, key: &str) -> bool {
        self.forget_inner(key, false).is_some()
    }

    pub(super) fn forget_inner(&mut self, key: &str, for_evict: bool) -> Option<Evicted> {
        let object = self.objects.get_mut(key)?;
        object.forgotten = true;
        let mut gone = 0;
        for (part, used) in std::mem::take(&mut object.kept) {
            self.by_use.remove(&used);
            gone += object.len(part);
        }
        self.give(gone);
        self.release_inner(key, for_evict)
    }

    /// Part `part` of the object at `key`, which was being written, is written, if `written`: kept
    /// then, unless its object was forgotten meanwhile. Returns the object's file to remove, if
    /// that leaves it nothing.
    pub(super) fn written(&mut self, key: &str, part: u64, written: bool) -> Option<Evicted> {
        let object = self.objects.get_mut(key).expect("an object its busy parts keep");
        let len = object.len(part);
        self.disk.cache_writing.sub(len);
        if written && !object.forgotten {
            object.busy.remove(&part);
            self.keep(key, part);
            self.touch(key, TAIL);
            return None;
        }
        self.give(len);
        self.freed(key, part)
    }

    /// Part `part` of the object at `key`, not kept, is busy no more. Returns the object's file to
    /// remove, if that leaves it nothing.
    pub(super) fn freed(&mut self, key: &str, part: u64) -> Option<Evicted> {
        (self.objects.get_mut(key).expect("an object its busy parts keep").busy).remove(&part);
        self.release(key)
    }

    /// The file of the object at `key` to remove via [`Shard::evict`], if it keeps nothing and
    /// nothing of it is busy.
    pub(super) fn release(&mut self, key: &str) -> Option<Evicted> {
        self.release_inner(key, true)
    }

    pub(super) fn release_inner(&mut self, key: &str, for_evict: bool) -> Option<Evicted> {
        let object = &self.objects[key];
        if !object.kept.is_empty() || !object.busy.is_empty() {
            return None;
        }
        self.objects.remove(key);
        self.removing.insert(key.to_owned());
        if for_evict {
            self.evicting.insert(key.to_owned());
        }
        Some(Evicted::Remove { key: key.to_owned(), rollback: None })
    }
}
