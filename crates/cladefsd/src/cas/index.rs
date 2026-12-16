// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Blob locations and the bounded digest index.

use super::*;

/// Where a blob is in the bucket: its pack's key and its stored bytes' place there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Remote {
    pub key: Arc<str>,
    pub stored: Stored,
}

/// Where a blob is on this host's disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Local {
    pub pack: store::PackId,
    pub stored: Stored,
    /// Whether in a pack of blobs given this host, which is uploaded: not a cache's, which is
    /// never, and given back as it may be (review 501 finding 3148).
    pub own: bool,
}

/// What this host knows of where a blob is.
#[derive(Clone, Debug, Default)]
pub(crate) struct Entry {
    /// Its length.
    pub size: u64,
    /// Where on this host's disk, if it is.
    pub local: Option<Local>,
    /// Where in the bucket, as the bucket says: this host's upload, a manifest or pack's table or
    /// action's wrapper read from it, or the blob read there and checked. What an action's result
    /// written to the bucket names (review 501 finding 3152).
    pub remote: Option<Remote>,
    /// Whether `remote` was confirmed against a live bucket pack/upload/read rather than learned
    /// solely from an unverified manifest (board 16446).
    pub remote_verified: bool,
    /// Where in the bucket a peer says it is: read there, checked, before it counts for more.
    pub hinted: Option<Remote>,
    /// The peers that said they hold it, most recent first: as its owner, told by them.
    pub holders: Vec<Arc<str>>,
    /// The last place in the bucket a read found it isn't at, or isn't it: noted again by no word
    /// of a peer's, nor of a manifest's or an action's wrapper, but a read's alone (review 509
    /// Why a `(Sha, Remote)` coordinate was retired: `PayloadCorrupt` records a failed payload
    /// read/verification (never cleared by suffix-only metadata), whereas `Replaced` records
    /// absence from an earlier `Exact` replacement table (superseded if a later live verified pack
    /// restores that coordinate; review 652 #4079, review 661 #4157).
    pub retired: Option<(Remote, RetireReason)>,
}

/// Reason a specific `(Sha, Remote)` coordinate is retired in [`Cas::retired`] and
/// [`Entry::retired`] (review 661 #4157).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetireReason {
    /// A payload read or verification failed (corrupt bytes or 404 on this coordinate): must not
    /// be cleared by a suffix-only match.
    PayloadCorrupt,
    /// Absent from an earlier `Exact` replacement table for the same pack key: blocks stale
    /// manifests even if `replaced_packs` evicts the pack key, while allowing a subsequent live
    /// verified table for that pack key to supersede it.
    Replaced,
}

/// The most peers an owner keeps as holding a blob.
pub(super) const MOST_HOLDERS: usize = 4;

/// Adds `more` to `holders`, each once, [`MOST_HOLDERS`] in all at most (review 509 finding 3237).
pub(super) fn add_holders(holders: &mut Vec<Arc<str>>, more: &[Arc<str>]) {
    for holder in more {
        if holders.len() >= MOST_HOLDERS {
            return;
        }
        if !holders.contains(holder) {
            holders.push(Arc::clone(holder));
        }
    }
}

/// Whole-pack retirement metadata preserved in `Cas::retired_packs` (review 563 #3623, review 724
/// #4463).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RetiredPack {
    /// Whether this retirement resulted from observing a corrupt pack object in the bucket rather
    /// than `404 NotFound`, allowing a later valid suffix read (even after `Known::packs` eviction
    /// or on backends without ETags) to recognize an in-place repair.
    pub(crate) corrupt_object: bool,
    /// Object version hash (`meta_version_hash`) of the corrupt object when known.
    pub(crate) meta_hash: Option<u64>,
}

impl RetiredPack {
    pub(crate) const NOT_FOUND: Self = Self { corrupt_object: false, meta_hash: None };

    pub(crate) const fn corrupt(meta_hash: Option<u64>) -> Self {
        Self { corrupt_object: true, meta_hash }
    }
}

pub(super) type RetiredPacks = Bounded<Arc<str>, RetiredPack>;

impl Entry {
    /// Authoritative remote coordinate if its pack has not been retired as missing (`404`)
    /// (review 564 #3628).
    pub(super) fn live_remote<'a>(&'a self, retired_packs: &RetiredPacks) -> Option<&'a Remote> {
        self.remote.as_ref().filter(|remote| retired_packs.peek(&remote.key).is_none())
    }

    /// Live-verified authoritative remote coordinate (confirmed against a live bucket pack object
    /// or uploaded in this process, never manifest-only; board 16446, review 787 #4690).
    pub(super) fn live_verified_remote<'a>(
        &'a self,
        retired_packs: &RetiredPacks,
    ) -> Option<&'a Remote> {
        self.remote_verified.then(|| self.live_remote(retired_packs)).flatten()
    }

    /// Sets `self.remote` while preserving live-verified provenance if `remote` matches an already
    /// live-verified coordinate (board 16446).
    pub(super) fn set_remote(&mut self, remote: Remote, verified: bool) {
        let keep_verified = self.remote_verified && self.remote.as_ref() == Some(&remote);
        self.remote = Some(remote);
        self.remote_verified = verified || keep_verified;
    }

    /// Clears `self.remote` and resets its live-verified provenance (board 16446).
    pub(super) fn clear_remote(&mut self) {
        self.remote = None;
        self.remote_verified = false;
    }

    /// Takes `self.remote` if `pred` matches, resetting `remote_verified` when taken.
    pub(super) fn take_remote_if(
        &mut self,
        pred: impl FnOnce(&mut Remote) -> bool,
    ) -> Option<Remote> {
        let taken = self.remote.take_if(pred);
        if taken.is_some() {
            self.remote_verified = false;
        }
        taken
    }

    /// Peer-hinted remote coordinate if its pack has not been retired as missing (`404`)
    /// (review 564 #3628).
    pub(super) fn live_hinted<'a>(&'a self, retired_packs: &RetiredPacks) -> Option<&'a Remote> {
        self.hinted.as_ref().filter(|remote| retired_packs.peek(&remote.key).is_none())
    }

    /// Whether it is anywhere, as far as this host knows, excluding packs proved missing in the
    /// bucket (review 564 #3628).
    pub(super) fn live_anywhere(&self, retired_packs: &RetiredPacks) -> bool {
        self.local.is_some()
            || self.live_remote(retired_packs).is_some()
            || self.live_hinted(retired_packs).is_some()
            || !self.holders.is_empty()
    }

    /// Where in the bucket it is, as far as this host knows (authoritative or hinted), excluding
    /// packs proved missing in the bucket (review 564 #3628).
    pub(super) fn live_in_bucket<'a>(&'a self, retired_packs: &RetiredPacks) -> Option<&'a Remote> {
        self.live_remote(retired_packs).or_else(|| self.live_hinted(retired_packs))
    }

    /// Notes that `holder` holds it.
    pub(super) fn held_by(&mut self, holder: Arc<str>) {
        self.holders.retain(|known| *known != holder);
        self.holders.insert(0, holder);
        self.holders.truncate(MOST_HOLDERS);
    }

    pub(super) fn is_retired_coord(&self, remote: &Remote) -> bool {
        self.retired.as_ref().is_some_and(|(r, _)| r == remote)
    }

    pub(super) fn is_retired_corrupt(&self, remote: &Remote) -> bool {
        self.retired
            .as_ref()
            .is_some_and(|(r, reason)| r == remote && *reason == RetireReason::PayloadCorrupt)
    }

    pub(super) fn retire_coord(&mut self, remote: Remote, reason: RetireReason) {
        if reason == RetireReason::Replaced && self.is_retired_corrupt(&remote) {
            return;
        }
        self.retired = Some((remote, reason));
    }

    pub(super) fn clear_replaced_retirement(&mut self, remote: &Remote) {
        if self
            .retired
            .as_ref()
            .is_some_and(|(r, reason)| r == remote && *reason == RetireReason::Replaced)
        {
            self.retired = None;
        }
    }

    /// Notes that a peer says it is in the bucket at `remote`, unless the bucket said where (in a
    /// non-retired pack), or a read found it isn't there.
    pub(super) fn hint(&mut self, remote: Remote, retired_packs: &RetiredPacks) {
        if self.live_remote(retired_packs).is_none() && !self.is_retired_coord(&remote) {
            self.hinted = Some(remote);
        }
    }

    /// Whether a word that it is `size` bytes long fits what this host knows of it: once its place
    /// on this host's disk or in the bucket (in a non-retired pack) says how long it is, no other
    /// length is taken (review 509 finding 3225). Otherwise taken, and what was said of another
    /// length forgotten.
    pub(super) fn sized(&mut self, size: u64, retired_packs: &RetiredPacks) -> bool {
        if self.local.is_some() || self.live_remote(retired_packs).is_some() {
            return self.size == size;
        }
        if self.size != size {
            self.size = size;
            self.hinted = None;
            self.holders.clear();
        }
        true
    }
}

/// An LRU map bounded by the weight of what it holds, its oldest dropped past it.
pub(crate) struct Bounded<K, V> {
    pub(super) map: bucket_cell::lru::LruMap<K, V>,
    pub(super) weight: u64,
    pub(super) most: u64,
    pub(super) weigh: fn(&V) -> u64,
    pub(super) evictions: u64,
}

impl<K: Ord + Clone, V> Bounded<K, V> {
    pub(super) fn new(most: u64, weigh: fn(&V) -> u64) -> Self {
        Self { map: bucket_cell::lru::LruMap::new(), weight: 0, most, weigh, evictions: 0 }
    }

    pub(super) fn evictions(&self) -> u64 {
        self.evictions
    }

    pub(super) fn get(&mut self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    pub(super) fn peek(&self, key: &K) -> Option<&V> {
        self.map.peek(key)
    }

    pub(super) fn peek_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.peek_mut(key)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.map.len()
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &K> {
        self.map.keys()
    }

    pub(super) fn retain_keys(&mut self, mut keep: impl FnMut(&K) -> bool) {
        let drop_keys: Vec<K> = self.map.keys().filter(|k| !keep(k)).cloned().collect();
        for key in drop_keys {
            self.remove(&key);
        }
    }

    pub(super) fn insert(&mut self, key: K, value: V) {
        self.insert_with_evicted(key, value, |_, _| {});
    }

    pub(super) fn insert_with_evicted(
        &mut self,
        key: K,
        value: V,
        mut on_evict: impl FnMut(&K, V),
    ) {
        self.weight = self.weight.saturating_add((self.weigh)(&value));
        if let Some(old) = self.map.insert(key, value) {
            self.weight = self.weight.saturating_sub((self.weigh)(&old));
        }
        while self.weight > self.most {
            let Some((ev_key, ev_val)) = self.map.pop_oldest() else { break };
            self.weight = self.weight.saturating_sub((self.weigh)(&ev_val));
            self.evictions = self.evictions.saturating_add(1);
            on_evict(&ev_key, ev_val);
        }
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let value = self.map.remove(key)?;
        self.weight = self.weight.saturating_sub((self.weigh)(&value));
        Some(value)
    }

    /// Drops its oldest until it weighs `most` at most.
    pub(super) fn evict_to(&mut self, most: u64) {
        while self.weight > most {
            let Some((_, value)) = self.map.pop_oldest() else { break };
            self.weight = self.weight.saturating_sub((self.weigh)(&value));
            self.evictions = self.evictions.saturating_add(1);
        }
    }
}

/// Per-pack reverse entry in [`DigestIndex`]: live `Sha`s referencing this pack key plus the
/// exact table fingerprint recorded while those references survive, so `known.packs` LRU eviction
/// cannot hide a conflicting or superset manifest (board 16219, review 702 #4359).
#[derive(Default)]
pub(super) struct PackIndex {
    pub(super) shas: HashSet<Sha>,
    pub(super) fingerprint: Option<[u8; 32]>,
}

/// Bounded digest index paired with a reverse map from bucket pack key to the `Sha`s currently
/// referencing that pack (via `remote` or `hinted`), kept in sync across updates, in-place edits,
/// and LRU evictions with amortized shrinking so backing capacity stays proportional to live
/// membership (board 16219, review 702 #4359/#4361).
pub(super) struct DigestIndex {
    pub(super) map: Bounded<Sha, Entry>,
    pub(super) pack_shas: HashMap<Arc<str>, PackIndex>,
}

impl DigestIndex {
    pub(super) fn new(most: u64) -> Self {
        Self { map: Bounded::new(most, |_| 1), pack_shas: HashMap::new() }
    }

    pub(super) fn evictions(&self) -> u64 {
        self.map.evictions()
    }

    pub(super) fn get(&mut self, key: &Sha) -> Option<&Entry> {
        self.map.get(key)
    }

    pub(super) fn peek(&self, key: &Sha) -> Option<&Entry> {
        self.map.peek(key)
    }

    pub(super) fn pack_entry(&self, pack_key: &str) -> Option<&PackIndex> {
        self.pack_shas.get(pack_key)
    }

    pub(super) fn set_pack_fingerprint(&mut self, pack_key: &str, fp: [u8; 32]) {
        if let Some(pack) = self.pack_shas.get_mut(pack_key) {
            pack.fingerprint = Some(fp);
        }
    }

    pub(super) fn pack_fingerprint(&self, pack_key: &str) -> Option<[u8; 32]> {
        self.pack_shas.get(pack_key).and_then(|pack| pack.fingerprint)
    }

    pub(super) fn pack_table_conflicts_locked(
        &self,
        pack_key: &str,
        fp: [u8; 32],
        table: &format::Table,
    ) -> bool {
        let Some(pack) = self.pack_entry(pack_key) else {
            return false;
        };
        if pack.shas.is_empty() {
            return false;
        }
        if let Some(prev_fp) = pack.fingerprint {
            return prev_fp != fp;
        }
        // Pack entries were learned only from individual hints/reads without a full table: collect
        // only the retained `(Sha, Stored)` coordinates in `pack.shas` (bounded by `DigestIndex`'s
        // own capacity, never `table.entries.len()`) and scan `table.entries` once so a small index
        // never copies a million-entry table under CAS locks (review 702 #4360, review 713).
        let mut needed: HashSet<(Sha, Stored)> = HashSet::with_capacity(pack.shas.len());
        for sha in &pack.shas {
            let Some(entry) = self.peek(sha) else { continue };
            if let Some(remote) = &entry.remote
                && remote.key.as_ref() == pack_key
            {
                needed.insert((*sha, remote.stored));
            }
            if let Some(hinted) = &entry.hinted
                && hinted.key.as_ref() == pack_key
            {
                needed.insert((*sha, hinted.stored));
            }
        }
        if needed.is_empty() {
            return false;
        }
        for entry in &table.entries {
            needed.remove(entry);
            if needed.is_empty() {
                return false;
            }
        }
        true
    }

    pub(super) fn shas_for_pack(&self, pack_key: &str) -> Vec<Sha> {
        self.pack_shas
            .get(pack_key)
            .map(|pack| pack.shas.iter().copied().collect())
            .unwrap_or_default()
    }

    pub(super) fn link_key(pack_shas: &mut HashMap<Arc<str>, PackIndex>, sha: Sha, key: &Arc<str>) {
        pack_shas.entry(Arc::clone(key)).or_default().shas.insert(sha);
    }

    pub(super) fn unlink_key(pack_shas: &mut HashMap<Arc<str>, PackIndex>, sha: &Sha, key: &str) {
        let removed_pack = if let Some(pack) = pack_shas.get_mut(key) {
            pack.shas.remove(sha);
            if pack.shas.is_empty() {
                pack_shas.remove(key);
                true
            } else {
                // Amortized shrink so sparse surviving sets cannot retain historical peak
                // allocations past the digest budget (review 702 #4361).
                if pack.shas.capacity() > 64
                    && pack.shas.len().saturating_mul(4) < pack.shas.capacity()
                {
                    pack.shas.shrink_to(pack.shas.len().saturating_mul(2));
                }
                false
            }
        } else {
            false
        };
        if removed_pack
            && pack_shas.capacity() > 64
            && pack_shas.len().saturating_mul(4) < pack_shas.capacity()
        {
            pack_shas.shrink_to(pack_shas.len().saturating_mul(2));
        }
    }

    pub(super) fn entry_keys(entry: &Entry) -> [Option<Arc<str>>; 2] {
        [
            entry.remote.as_ref().map(|r| Arc::clone(&r.key)),
            entry.hinted.as_ref().map(|h| Arc::clone(&h.key)),
        ]
    }

    /// Reconciles `pack_shas` reverse links for `sha` by set difference: links newly added keys
    /// first and only unlinks keys no longer referenced by `entry`, preserving any retained
    /// pack's `PackIndex` and pinned `fingerprint` even for a single-record pack (review 705
    /// #4375).
    pub(super) fn sync_entry_links(
        pack_shas: &mut HashMap<Arc<str>, PackIndex>,
        sha: Sha,
        old_keys: &[Option<Arc<str>>; 2],
        entry: &Entry,
    ) {
        let new_keys = [
            entry.remote.as_ref().map(|r| r.key.as_ref()),
            entry.hinted.as_ref().map(|h| h.key.as_ref()),
        ];
        for key in [&entry.remote, &entry.hinted].into_iter().flatten() {
            let was_present = old_keys.iter().flatten().any(|old| old.as_ref() == key.key.as_ref());
            if !was_present {
                Self::link_key(pack_shas, sha, &key.key);
            }
        }
        for old in old_keys.iter().flatten() {
            let still_present = new_keys.iter().flatten().any(|new| *new == old.as_ref());
            if !still_present {
                Self::unlink_key(pack_shas, &sha, old.as_ref());
            }
        }
    }

    pub(super) fn unlink_entry(
        pack_shas: &mut HashMap<Arc<str>, PackIndex>,
        sha: &Sha,
        entry: &Entry,
    ) {
        if let Some(remote) = &entry.remote {
            Self::unlink_key(pack_shas, sha, &remote.key);
        }
        if let Some(hinted) = &entry.hinted {
            Self::unlink_key(pack_shas, sha, &hinted.key);
        }
    }

    pub(super) fn update(&mut self, sha: Sha, change: impl FnOnce(&mut Entry)) {
        let mut entry = self.map.remove(&sha).unwrap_or_default();
        let old_keys = Self::entry_keys(&entry);
        change(&mut entry);
        Self::sync_entry_links(&mut self.pack_shas, sha, &old_keys, &entry);
        let pack_shas = &mut self.pack_shas;
        self.map.insert_with_evicted(sha, entry, |ev_sha, ev_entry| {
            Self::unlink_entry(pack_shas, ev_sha, &ev_entry);
        });
    }

    pub(super) fn edit(&mut self, sha: &Sha, change: impl FnOnce(&mut Entry)) {
        let Some(entry) = self.map.peek_mut(sha) else { return };
        let old_keys = Self::entry_keys(entry);
        change(entry);
        Self::sync_entry_links(&mut self.pack_shas, *sha, &old_keys, entry);
    }
}
