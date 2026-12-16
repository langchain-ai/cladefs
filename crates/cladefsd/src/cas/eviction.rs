// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Disk and memory eviction.

use super::*;

impl Cas {
    /// Whether this CAS stores its packs on `disk`.
    pub(crate) fn uses_disk(&self, disk: &Arc<HostDisk>) -> bool {
        Arc::ptr_eq(self.store.disk(), disk)
    }

    /// Triggers background eviction of evictable CAS packs (and seals any open `.copen` cache
    /// pack) to bring total CAS bytes within `disk_bytes.min(spare_for_cas())` (review 571 #3674).
    pub(crate) fn trim_disk(&self) {
        self.evict_soon(self.settings.disk_bytes);
    }

    /// Marks recovered `.up` pack `key` as confirmed present in a durable bucket manifest during
    /// startup `bootstrap`, verifying the manifest's `remote_table` matches the local `.up`
    /// pack's entries before marking the local pack verified and evictable. If the local `.up`
    /// pack has a corrupt table or different entries (a replacement pack lives at `key`), discards
    /// the stale local `.up` pack without marking it verified so evicted-index lookups can never
    /// resurrect false remote coordinates (board 16051, review 595 #3765/#3768, review 612 #3860).
    pub(crate) async fn mark_up_manifested(&self, key: &str, remote_table: &format::Table) {
        if *self.up_reconciled.borrow() {
            return;
        }
        let (removed, now_empty) = {
            let mut unverified = self.unverified_up.lock().unwrap();
            let removed = unverified.remove(key);
            (removed, unverified.is_empty())
        };
        if let Some(pack) = removed {
            if pack.has_corrupt_local_table() || pack.entries() != remote_table.entries {
                log::warn!(
                    "cladefsd: CAS: manifest for {key} does not match recovered local .up table: \
                     discarding stale local .up pack"
                );
                let key_arc: Arc<str> = Arc::from(key);
                self.replace_pack_entries_from_manifest(&key_arc, remote_table);
                {
                    let _unlink = self.unlink_lock.lock().await;
                    self.store.discard(&pack).await;
                    self.forget_local(std::slice::from_ref(&pack));
                }
            } else {
                let allow_local = {
                    let retired_packs = self.retired_packs.lock().unwrap();
                    let mut pending = self.pending_reconcile_packs.lock().unwrap();
                    let quarantined = self.conflict_quarantined_packs.lock().unwrap();
                    let is_quarantined = quarantined.keys.contains_key(key);
                    if !is_quarantined {
                        pending.remove(key);
                    }
                    !is_quarantined && retired_packs.peek(&Arc::<str>::from(key)).is_none()
                };
                // File is already named `.up`; `manifested` flips it out of `pending_manifest` into
                // `evictable` without any filesystem rename, and only now do we index its local
                // copy (review 622 #3924).
                let _ = self.store.manifested(&pack).await;
                if allow_local {
                    self.learn_pack(&pack);
                }
                self.evict_soon(self.settings.disk_bytes);
            }
            if now_empty {
                self.mark_up_reconciled();
            }
        }
    }

    /// Snapshot of recovered `.up` packs still not observed in any bucket manifest (board 16051).
    pub(crate) fn unverified_up_packs(&self) -> Vec<(Arc<str>, Arc<store::Pack>)> {
        self.unverified_up
            .lock()
            .unwrap()
            .iter()
            .map(|(k, p)| (Arc::clone(k), Arc::clone(p)))
            .collect()
    }

    /// Discards a recovered `.up` pack whose bucket object is missing (`404`), corrupt, or
    /// replaced with different content/size so subsequent `FindMissingBlobs` / `PutBlob` /
    /// `PutActionResult` treat its blobs as absent locally and write durably. Only adds `key` to
    /// `retired_packs` when `retire_remote_key` is `true` (missing or corrupt remote object), so a
    /// valid replacement object at `key` stays discoverable (review 595 #3765/#3766/#3767, review
    /// 605 #3831).
    pub(crate) async fn retire_recovered_up(
        &self,
        key: &Arc<str>,
        pack: &Arc<store::Pack>,
        retire_remote_key: bool,
    ) {
        self.unverified_up.lock().unwrap().remove(key.as_ref());
        {
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if !quarantined.keys.contains_key(key.as_ref()) {
                pending.remove(key.as_ref());
            }
        }
        if retire_remote_key {
            self.retire_pack(key);
        }
        let _unlink = self.unlink_lock.lock().await;
        self.store.discard(pack).await;
        self.forget_local(std::slice::from_ref(pack));
    }

    /// Commits one bounded reconciled batch of verified unmanifested legacy `.up` packs: removes
    /// them from `unverified_up` (preserving progress across retries while `pending_manifest`
    /// keeps their `.up` files pinned on disk and `pending_reconcile_packs` keeps them out of
    /// authoritative remote deduplication until `write_manifests` succeeds), and queues
    /// lightweight pack metadata (never cloning or retaining full remote tables in
    /// `progress.listed`; board 16051, review 595 #3765/#3766/#3767, review 605 #3832, review 612
    /// #3861, board 16140 / review 620 #3910).
    pub(crate) fn enqueue_reconciled_up_batch(
        &self,
        batch: Vec<(Arc<str>, Arc<store::Pack>, (u64, [u8; 32], bool), u64)>,
    ) {
        if batch.is_empty() {
            return;
        }
        {
            let mut unverified = self.unverified_up.lock().unwrap();
            for (key, _, _, _) in &batch {
                unverified.remove(key.as_ref());
            }
        }
        self.uploads.queue_pending_manifests(batch);
    }

    /// Marks startup legacy `.up` reconciliation complete once `unverified_up` is empty,
    /// unblocking `Flush` and allowing `uploads.manifests` to advance past `0` (board 16051,
    /// review 595 #3768, review 691 #4321).
    pub(crate) fn mark_up_reconciled(&self) {
        self.uploads.mark_up_reconciled();
        self.up_reconciled.send_replace(true);
    }

    /// Effective live CAS disk cap for durable puts (`enforce_zero = true, enforce_cas_cap = true`),
    /// best-effort cache fills (`enforce_zero = false, enforce_cas_cap = true`), or corruption
    /// repair repacks (`enforce_cas_cap = false`, which still enforces `spare_for_cas()`; review
    /// 605 #3840).
    pub(super) fn write_disk_cap(&self, enforce_zero: bool, enforce_cas_cap: bool) -> u64 {
        let spare = self.store.disk().spare_for_cas();
        if !enforce_cas_cap || (!enforce_zero && self.settings.disk_bytes == 0) {
            spare
        } else {
            self.settings.disk_bytes.min(spare)
        }
    }

    /// Whether physical disk commitment (`evictable_bytes + non_evictable`) currently exceeds the
    /// live CAS disk cap while evictable packs occupy disk space (board 16099).
    pub(super) fn needs_evict_for_write(&self) -> bool {
        self.needs_evict_for_write_with(true, true)
    }

    pub(super) fn needs_evict_for_write_with(
        &self,
        enforce_zero: bool,
        enforce_cas_cap: bool,
    ) -> bool {
        let (evictable, non_evictable) = self.store.committed_parts();
        if evictable == 0 {
            return false;
        }
        evictable.saturating_add(non_evictable) > self.write_disk_cap(enforce_zero, enforce_cas_cap)
    }

    /// Async implementation of write-time physical eviction shared by async puts/cache fills,
    /// pack-rollover trailer reservations (review 605 #3835), and repair repacks (review 605
    /// #3840).
    pub(crate) async fn evict_for_write_locked(
        &self,
        enforce_zero: bool,
        enforce_cas_cap: bool,
    ) -> Result<(), Status> {
        if !self.needs_evict_for_write_with(enforce_zero, enforce_cas_cap) {
            return Ok(());
        }
        let _unlink = self.unlink_lock.lock().await;
        let mut failed_unlinks = 0usize;
        loop {
            let cap = self.write_disk_cap(enforce_zero, enforce_cas_cap);
            let chosen = self.store.select_for_committed(cap);
            if chosen.is_empty() {
                break;
            }
            self.forget_local(&chosen);
            failed_unlinks = self.store.remove(chosen).await;
            if failed_unlinks > 0 {
                break;
            }
        }
        let (evictable, non_evictable) = self.store.committed_parts();
        let live_cap = self.write_disk_cap(enforce_zero, enforce_cas_cap);
        let total = evictable.saturating_add(non_evictable);
        if failed_unlinks > 0 && evictable > 0 && total > live_cap {
            Err(Status::resource_exhausted(format!(
                "CAS failed to reclaim evictable packs to fit {total} committed bytes within \
                 {live_cap} byte disk allowance ({evictable} evictable bytes remain on disk)"
            )))
        } else {
            Ok(())
        }
    }

    /// Unlinks evictable cache/uploaded packs until `evictable_bytes + non_evictable <= cap`,
    /// accounting for ALL concurrent admitted writes and failing with `RESOURCE_EXHAUSTED` if
    /// required unlinks fail to free physical headroom (review 578 #3718, board 16099 / review
    /// 582 #3730).
    pub(super) async fn evict_for_write(self: &Arc<Self>) -> Result<(), Status> {
        self.evict_for_write_with(true).await
    }

    pub(super) async fn evict_for_write_with(
        self: &Arc<Self>,
        enforce_zero: bool,
    ) -> Result<(), Status> {
        self.evict_for_write_locked(enforce_zero, true).await
    }

    /// Gives back packs until all take `most` of the disk at most, oldest first, with no lock held
    /// as their files are removed (review 501 finding 3146): one eviction at a time, which leaves
    /// the least asked of it meanwhile.
    pub(super) fn evict_soon(&self, most: u64) {
        let most = most.min(self.store.disk().spare_for_cas());
        if self.store.bytes() <= most && self.store.cache_pinned() <= most {
            return;
        }
        if self.store.cache_pinned() > 0 {
            self.writer.seal_cache_soon();
        }
        if self.store.bytes() <= most {
            return;
        }
        self.evicting.asked.fetch_min(most, Ordering::SeqCst);
        if self.evicting.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(cas) = self.me.upgrade() else { return };
        self.runtime.spawn(async move { cas.evict_asked().await });
    }

    /// Gives back what was asked ([`Cas::evict_soon`]) until nothing more is.
    pub(super) async fn evict_asked(&self) {
        loop {
            let most = self.evicting.asked.swap(u64::MAX, Ordering::SeqCst);
            if most != u64::MAX {
                let _unlink = self.unlink_lock.lock().await;
                let chosen = self.store.select(most);
                // Out of the store, then forgotten: a place of one of them being noted meanwhile
                // finds it gone, or is forgotten here ([`Cas::place`]).
                self.forget_local(&chosen);
                self.store.remove(chosen).await;
                continue;
            }
            self.evicting.running.store(false, Ordering::SeqCst);
            if self.evicting.asked.load(Ordering::SeqCst) == u64::MAX
                || self.evicting.running.swap(true, Ordering::SeqCst)
            {
                return;
            }
        }
    }

    /// Keeps `blob` in memory, if small: a blob as large as a pack of its own isn't.
    pub(super) fn remember(&self, sha: Sha, blob: &Arc<[u8]>) {
        if (blob.len() as u64) < self.settings.large_blob_bytes {
            self.memory.lock().unwrap().insert(sha, Arc::clone(blob));
        }
    }

    /// Gives back memory past `room`, as the daemon's governor asks (`memory::trim_derived_caches`):
    /// its blobs' first, then its actions' results'.
    pub(crate) fn trim_memory(&self, room: u64) {
        bucket_cell::buggify::probe("cas_trim_memory");
        let mut memory = self.memory.lock().unwrap();
        memory.evict_to(room.min(self.settings.memory_bytes));
        let left = room.saturating_sub(memory.weight);
        drop(memory);
        self.actions.lock().unwrap().evict_to(left.min(ACTIONS_BYTES));
    }

    /// The memory it holds: its blobs' and its actions' results'.
    pub(crate) fn memory_bytes(&self) -> u64 {
        let blobs = self.memory.lock().unwrap().weight;
        blobs.saturating_add(self.actions.lock().unwrap().weight)
    }
}
