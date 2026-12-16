// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pack discovery, retirement and reconciliation.

use super::*;

impl Cas {
    /// Whether the bounded in-memory digest index has evicted at least one entry (boards 15954,
    /// 15979). When false, incremental `Refresher` scans cover the entire bucket index.
    pub(super) fn index_has_evictions(&self) -> bool {
        self.index.lock().unwrap().evictions() > 0
    }
    /// Notes what `pack`'s table says: each blob on this host's disk there, and, uploaded, in the
    /// bucket at its key. Nothing if the pack was given back meanwhile.
    pub(crate) fn learn_pack(&self, pack: &store::Pack) {
        // Only install remote coordinates and Bloom bits once a pack's bucket presence is
        // confirmed by a durable manifest (recovered `.up` packs remain unverified until
        // startup reconciliation completes; review 595 #3766).
        let remote = pack.is_manifested().then(|| pack.uploaded_key(&self.settings)).flatten();
        let own = pack.kind() == store::Kind::Own;
        let mut index = self.index.lock().unwrap();
        if !self.store.holds(pack.id) {
            return;
        }
        let retired = self.retired.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced_packs = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let remote = remote
            .filter(|key| retired_packs.peek(key).is_none() && !pending_reconcile.contains(key));
        let entries = pack.entries();
        let mut any_remote = false;
        for &(sha, stored) in &entries {
            // Respect per-coordinate payload-corruption retirements (`retired` / `entry.retired`)
            // while still learning `entry.local` (review 656 #4142).
            let entry_remote =
                remote.as_ref().map(|key| Remote { key: Arc::clone(key), stored }).filter(|r| {
                    retired.peek(&(sha, r.clone())).is_none() && !replaced_packs.rejects(sha, r)
                });
            let mut installed_remote = false;
            index.update(sha, |entry| {
                entry.size = stored.raw_len;
                entry.local = Some(Local { pack: pack.id, stored, own });
                if let Some(r) = entry_remote
                    && !entry.is_retired_coord(&r)
                {
                    if entry.hinted.as_ref() == Some(&r) {
                        entry.hinted = None;
                    }
                    entry.set_remote(r, false);
                    installed_remote = true;
                }
            });
            if installed_remote {
                any_remote = true;
                self.refresher.note_bucket_digest(Digest { sha, size: stored.raw_len });
            }
        }
        if any_remote && let Some(key) = remote.as_ref() {
            index.set_pack_fingerprint(key, remote::table_fingerprint_entries(&entries));
        }
    }

    /// Places `sha`, `size` bytes, on this host's disk at `stored` of pack `pack` (its own blobs'
    /// if `own`), as the writer answered: unless the pack was given back or the specific
    /// `(pack, sha, stored)` coordinate was concurrently marked corrupt by [`Self::forget_placed`],
    /// under `index -> store.packs -> pack.corrupt` lock order (review 501 finding 3176, review 563
    /// #3618, review 564 #3631). Returns `true` if the placement was still live and recorded. A
    /// cache's place never takes a blob given's.
    pub(super) fn place(
        &self,
        sha: Sha,
        size: u64,
        pack: store::PackId,
        stored: Stored,
        own: bool,
    ) -> bool {
        let mut index = self.index.lock().unwrap();
        if !self.store.holds_live_entry(pack, &sha, stored) {
            return false;
        }
        index.update(sha, |entry| {
            entry.size = size;
            if own || entry.local.is_none_or(|local| !local.own) {
                entry.local = Some(Local { pack, stored, own });
            }
        });
        true
    }

    /// Whether `(sha, remote)` or its pack key has been retired by a failed/corrupt/404 bucket
    /// read, excluded by a verified pack replacement, or held out of authoritative remote
    /// deduplication while awaiting startup `.up` manifest reconciliation (review 562 #3607,
    /// review 563 #3623, board 16140 / review 620 #3910/#3911, review 622 #3922).
    pub(crate) fn is_retired(&self, sha: &Sha, remote: &Remote) -> bool {
        self.retired.lock().unwrap().peek(&(*sha, remote.clone())).is_some()
            || self.retired_packs.lock().unwrap().peek(&remote.key).is_some()
            || self.replaced_packs.lock().unwrap().rejects(*sha, remote)
            || self.pending_reconcile_packs.lock().unwrap().contains(&remote.key)
    }

    /// Like [`Self::is_retired`], but for coordinates just read directly from the live bucket pack
    /// suffix in `lookup_evicted` Phase 2 so valid blobs in a >65,536-entry `RejectAll`
    /// replacement pack remain readable (review 623 #3929).
    pub(crate) fn is_retired_pack_direct(&self, sha: &Sha, remote: &Remote) -> bool {
        self.retired.lock().unwrap().peek(&(*sha, remote.clone())).is_some()
            || self.retired_packs.lock().unwrap().peek(&remote.key).is_some()
            || self.replaced_packs.lock().unwrap().rejects_direct(*sha, remote)
            || self.pending_reconcile_packs.lock().unwrap().contains(&remote.key)
    }

    /// Whether `pack_key` is currently tracked as a large `RejectAll` replacement pack whose live
    /// suffix must be read directly instead of trusting manifests (review 623 #3929).
    pub(crate) fn is_replaced_reject_all(&self, pack_key: &str) -> bool {
        self.replaced_packs.lock().unwrap().is_reject_all(pack_key)
    }

    pub(super) fn has_reject_all_replaced_packs(&self) -> bool {
        self.replaced_packs.lock().unwrap().has_reject_all()
    }

    /// Whether `pack_key` is a recovered `.up` pack still awaiting reconciliation or manifest
    /// publication (board 16140, review 620 #3910).
    pub(crate) fn is_pending_reconcile(&self, pack_key: &str) -> bool {
        self.pending_reconcile_packs.lock().unwrap().contains(pack_key)
    }

    /// Current monotonic pack-state generation: capture BEFORE starting a live bucket read so
    /// [`Self::replace_pack_entries_if_current`], [`Self::retire_pack_if_current`], and
    /// [`Self::confirm_reconciled_pack_if_current`] can detect and reject results superseded by a
    /// newer quarantine, replacement, or pack retirement — even after that quarantine has already
    /// resolved (review 645 #4048, board 16235 / review 648 #4054, board 16236 / review 648
    /// #4055).
    pub(crate) fn quarantine_gen(&self) -> u64 {
        self.conflict_quarantined_packs.lock().unwrap().next_gen
    }

    /// Whether `pack_key` is currently quarantined due to a manifest fingerprint conflict whose live
    /// bucket verification has not yet succeeded (board 16174, review 630 #3992).
    pub(crate) fn is_conflict_quarantined(&self, pack_key: &str) -> bool {
        self.conflict_quarantined_packs.lock().unwrap().keys.contains_key(pack_key)
    }

    /// Snapshot of all pack keys currently in `conflict_quarantined_packs` so discovery retries
    /// reconcile them independently of day digests or deleted manifests (review 641 #4033).
    pub(crate) fn conflict_quarantined_snapshot(&self) -> Vec<Arc<str>> {
        self.conflict_quarantined_packs.lock().unwrap().keys.keys().cloned().collect()
    }

    /// Atomically validates `pack_key`'s live fingerprint/quarantine/replacement state under the
    /// standard lock order and learns every accepted `(sha, stored)` entry of `table` in bounded
    /// batches (`LEARN_BATCH`), pinning `fp` on `DigestIndex` without buffering a full second copy
    /// of large tables under global locks (board 16219, review 702 #4359, review 705 #4376/#4380).
    pub(crate) fn learn_table(
        &self,
        pack_key: &Arc<str>,
        table: format::Table,
        fp: [u8; 32],
        live_verified: bool,
    ) -> LearnOutcome {
        const LEARN_BATCH: usize = 512;
        if table.entries.is_empty() {
            let index = self.index.lock().unwrap();
            let _retired = self.retired.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            let replaced_packs = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            let quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(pack_key.as_ref()) {
                return LearnOutcome::Conflict;
            }
            if retired_packs.peek(pack_key).is_some() || pending_reconcile.contains(pack_key) {
                return LearnOutcome::Applied;
            }
            if replaced_packs.differs_from_exact(pack_key.as_ref(), &table)
                || replaced_packs.is_reject_all(pack_key.as_ref())
                || index.pack_table_conflicts_locked(pack_key.as_ref(), fp, &table)
                || self.uploads.has_waiting_mismatch(pack_key.as_ref(), &table.entries)
            {
                return LearnOutcome::Conflict;
            }
            return LearnOutcome::Applied;
        }
        let mut batch: Vec<(Digest, Remote)> =
            Vec::with_capacity(table.entries.len().min(LEARN_BATCH));
        let mut start_pack_gen: Option<u64> = None;
        for chunk in table.entries.chunks(LEARN_BATCH) {
            {
                let mut index = self.index.lock().unwrap();
                let retired = self.retired.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                let replaced_packs = self.replaced_packs.lock().unwrap();
                let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
                let quarantined = self.conflict_quarantined_packs.lock().unwrap();
                if quarantined.keys.contains_key(pack_key.as_ref()) {
                    return LearnOutcome::Conflict;
                }
                if retired_packs.peek(pack_key).is_some() || pending_reconcile.contains(pack_key) {
                    return LearnOutcome::Applied;
                }
                match start_pack_gen {
                    None => {
                        if replaced_packs.differs_from_exact(pack_key.as_ref(), &table)
                            || replaced_packs.is_reject_all(pack_key.as_ref())
                            || index.pack_table_conflicts_locked(pack_key.as_ref(), fp, &table)
                            || self.uploads.has_waiting_mismatch(pack_key.as_ref(), &table.entries)
                        {
                            return LearnOutcome::Conflict;
                        }
                        start_pack_gen = Some(quarantined.pack_gen(pack_key.as_ref()));
                    }
                    Some(seen_gen) => {
                        if quarantined.pack_gen(pack_key.as_ref()) != seen_gen
                            || index.pack_fingerprint(pack_key.as_ref()).is_some_and(|p| p != fp)
                        {
                            return LearnOutcome::Conflict;
                        }
                    }
                }
                for &(sha, stored) in chunk {
                    let remote = Remote { key: Arc::clone(pack_key), stored };
                    if retired.peek(&(sha, remote.clone())).is_some()
                        || replaced_packs.rejects(sha, &remote)
                    {
                        continue;
                    }
                    let mut accepted = false;
                    index.update(sha, |entry| {
                        if entry.is_retired_coord(&remote)
                            || !entry.sized(remote.stored.raw_len, &retired_packs)
                        {
                            return;
                        }
                        if entry.hinted.as_ref() == Some(&remote) {
                            entry.hinted = None;
                        }
                        entry.set_remote(remote.clone(), live_verified);
                        accepted = true;
                    });
                    if accepted {
                        batch.push((Digest { sha, size: stored.raw_len }, remote));
                    }
                }
                index.set_pack_fingerprint(pack_key, fp);
            }
            for (digest, remote) in batch.drain(..) {
                self.refresher.note_bucket_digest(digest);
                if live_verified {
                    // Only capture live-verified pack coordinates into `evicted_progress` so
                    // unverified manifests can never bypass Phase 1 live verification (board
                    // 16446).
                    self.refresher.capture_discovered(digest, &remote);
                }
            }
        }
        LearnOutcome::Applied
    }

    /// Whether `self.index` currently holds a conflicting fingerprint or coordinate for `pack_key`
    /// relative to `(fp, table)` — catching a first manifest/pack conflict (including delayed
    /// stale superset manifests) even after `known.packs` has evicted `pack_key`'s fingerprint
    /// (board 16219, review 702 #4359/#4360, review 705 #4381).
    pub(crate) fn pack_table_conflicts(
        &self,
        pack_key: &str,
        fp: [u8; 32],
        table: &format::Table,
    ) -> bool {
        self.index.lock().unwrap().pack_table_conflicts_locked(pack_key, fp, table)
            || self.uploads.has_waiting_mismatch(pack_key, &table.entries)
    }

    /// Atomically clears `pack_key` from `pending_reconcile_packs` and confirms all verified
    /// `table.entries` into `index` and waiting uploads under strict `index -> retired ->
    /// retired_packs -> replaced_packs -> pending_reconcile_packs -> conflict_quarantined_packs ->
    /// progress` lock order (board 16236, review 648 #4055).
    ///
    /// - Returns `false` without mutating state if an active conflict quarantine is held on
    ///   `pack_key` or if any quarantine, replacement, or pack retirement advanced
    ///   `conflict_quarantined_packs.next_gen` past `seen_gen`.
    /// - If `pack_key` was previously whole-pack retired in `retired_packs` OR disagrees with an
    ///   obsolete `Exact` allowlist in `replaced_packs`, reconciles `table` as a live replacement
    ///   in the same generation-fenced commit — stripping stale siblings before lifting the
    ///   whole-pack retirement mask and updating the obsolete allowlist so `Flush` never stalls
    ///   (review 656 #4143, #4144).
    /// - If `replaced_packs` holds a compact `RejectAll` marker for `pack_key` (and `pack_key` was
    ///   not whole-pack retired), clears `pending_reconcile_packs` and updates the Bloom filter
    ///   while keeping `RejectAll`'s restrictions on indexing and waiting outputs (review 652
    ///   #4077).
    /// - Never clears per-coordinate payload-corruption retirements (`retired` / `entry.retired`),
    ///   because a suffix match verifies table metadata only and not blob payloads (review 652
    ///   #4079).
    pub(crate) fn confirm_reconciled_pack_if_current(
        &self,
        pack_key: &Arc<str>,
        table: &format::Table,
        seen_gen: u64,
    ) -> bool {
        let mut discovered: Vec<(Digest, Remote)> = Vec::new();
        let reject_all = {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let mut replaced = self.replaced_packs.lock().unwrap();
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(pack_key.as_ref())
                || quarantined.pack_gen(pack_key.as_ref()) > seen_gen
            {
                return false;
            }
            let was_retired_pack = retired_packs.peek(pack_key).is_some();
            let replaced_reject_all = replaced.is_reject_all(pack_key.as_ref());
            let replaced_disagrees =
                !replaced_reject_all && replaced.differs_from_exact(pack_key.as_ref(), table);
            let actual_fp = remote::table_fingerprint(table);
            let table_conflicts = !replaced_reject_all
                && (index.pack_table_conflicts_locked(pack_key.as_ref(), actual_fp, table)
                    || self.uploads.has_waiting_mismatch(pack_key.as_ref(), &table.entries));
            if was_retired_pack || replaced_disagrees || table_conflicts {
                let mut stripped = Vec::new();
                let exact = self
                    .apply_replacement_locked(
                        pack_key,
                        table,
                        true,
                        &mut index,
                        &mut retired,
                        &mut retired_packs,
                        &mut replaced,
                        &mut pending,
                        &mut quarantined,
                        &mut discovered,
                        &mut stripped,
                    )
                    .0;
                self.mark_pending_alternate_lookup(stripped);
                drop((quarantined, pending, replaced, retired_packs, retired, index));
                !exact
            } else if replaced_reject_all {
                pending.remove(pack_key.as_ref());
                Self::clear_replaced_retirements_locked(
                    pack_key,
                    &table.entries,
                    &mut index,
                    &mut retired,
                );
                // Advance this pack's fence epoch so delayed 404/corrupt GETs from before this
                // live reconciliation cannot retire the restored pack (review 678 #4261).
                quarantined.bump_pack(pack_key);
                true
            } else {
                pending.remove(pack_key.as_ref());
                // Advance this pack's fence epoch under the locks so delayed 404/corrupt GETs
                // cannot undo this verified confirmation (review 678 #4261).
                quarantined.bump_pack(pack_key);
                discovered.reserve(table.entries.len());
                for &(sha, stored) in &table.entries {
                    let remote = Remote { key: Arc::clone(pack_key), stored };
                    if retired.peek(&(sha, remote.clone())) == Some(&RetireReason::PayloadCorrupt) {
                        continue;
                    }
                    let mut accepted = false;
                    index.update(sha, |entry| {
                        if entry.is_retired_corrupt(&remote)
                            || !entry.sized(stored.raw_len, &retired_packs)
                        {
                            return;
                        }
                        entry.clear_replaced_retirement(&remote);
                        if entry.hinted.as_ref() == Some(&remote) {
                            entry.hinted = None;
                        }
                        entry.set_remote(remote.clone(), true);
                        accepted = true;
                    });
                    if accepted {
                        retired.remove(&(sha, remote.clone()));
                        self.uploads.confirm_output(&sha, &remote);
                        discovered.push((Digest { sha, size: stored.raw_len }, remote));
                    }
                }
                index.set_pack_fingerprint(pack_key, remote::table_fingerprint(table));
                false
            }
        };
        if reject_all {
            for &(sha, stored) in &table.entries {
                self.refresher.note_bucket_digest(Digest { sha, size: stored.raw_len });
            }
        } else {
            for (digest, remote) in discovered {
                self.refresher.note_bucket_digest(digest);
                self.refresher.capture_discovered(digest, &remote);
            }
        }
        true
    }

    /// Whether `pack_key` was retired as a missing (`404 NotFound`) or corrupt bucket pack
    /// (review 563 #3623).
    pub(crate) fn is_pack_retired(&self, pack_key: &str) -> bool {
        self.retired_packs.lock().unwrap().peek(&Arc::<str>::from(pack_key)).is_some()
    }

    /// Whether `pack_key` is currently retired specifically as missing (`404 NotFound`, non-corrupt)
    /// (board 16551, review 787 #4686).
    pub(super) fn is_pack_not_found_retired(&self, pack_key: &str) -> bool {
        self.retired_packs
            .lock()
            .unwrap()
            .peek(&Arc::<str>::from(pack_key))
            .is_some_and(|info| !info.corrupt_object)
    }

    pub(super) fn pending_alternate_lookup_gen(&self) -> u64 {
        self.pending_alternate_lookup.lock().unwrap().next_gen
    }

    pub(super) fn mark_pending_alternate_lookup(&self, digests: impl IntoIterator<Item = Digest>) {
        let mut iter = digests.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let mut pending = self.pending_alternate_lookup.lock().unwrap();
        pending.next_gen = pending.next_gen.saturating_add(1);
        let mark_gen = pending.next_gen;
        for digest in iter {
            pending.digests.insert(digest, mark_gen);
        }
    }

    pub(super) fn clear_pending_alternate_lookup(&self, digest: &Digest) {
        self.pending_alternate_lookup.lock().unwrap().digests.remove(digest);
    }

    pub(super) fn clear_pending_alternate_lookup_if_before(
        &self,
        digest: &Digest,
        before_gen: u64,
    ) {
        let mut pending = self.pending_alternate_lookup.lock().unwrap();
        if pending.digests.peek(digest).is_some_and(|&mark_gen| mark_gen <= before_gen) {
            pending.digests.remove(digest);
        }
    }

    pub(super) fn pending_alternate_lookup_overflowed(&self) -> bool {
        self.pending_alternate_lookup.lock().unwrap().digests.evictions() > 0
    }

    pub(super) fn needs_alternate_lookup(&self, digest: &Digest) -> bool {
        self.pending_alternate_lookup.lock().unwrap().digests.peek(digest).is_some()
            || self.refresher.has_evicted_progress_for(digest)
    }

    /// Collects pack keys referenced by unverified manifest-only `entry.remote` coordinates for
    /// `digests` (excluding retired, pending-reconcile, and conflict-quarantined packs) (board
    /// 16446, review 787 #4690, review 790 #4717).
    pub(crate) fn unverified_manifest_pack_keys_for(&self, digests: &[Digest]) -> Vec<Arc<str>> {
        let index = self.index.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for digest in digests {
            if let Some(entry) = index.peek(&digest.sha)
                && !entry.remote_verified
                && entry.size == digest.size
                && let Some(remote) = entry.live_remote(&retired_packs)
                && !pending_reconcile.contains(&remote.key)
                && !quarantined.keys.contains_key(remote.key.as_ref())
                && seen.insert(Arc::clone(&remote.key))
            {
                out.push(Arc::clone(&remote.key));
            }
        }
        out
    }

    /// Collects pack keys referenced by unverified manifest-only `entry.remote` coordinates for
    /// `digests` and verifies each against its live bucket object within `REFRESH_WAIT` (board
    /// 16446, review 787 #4690, review 790 #4717).
    pub(crate) async fn verify_unverified_manifest_packs(
        &self,
        digests: &[Digest],
    ) -> Result<(), String> {
        let keys = self.unverified_manifest_pack_keys_for(digests);
        if keys.is_empty() {
            return Ok(());
        }
        let (_, err) = remote::verify_manifest_packs_within(self, keys, remote::REFRESH_WAIT).await;
        match err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Monotonic counter incremented whenever a pack is retired as missing (`404 NotFound`), so
    /// `read_unlisted_packs` invalidates cached `pack_day_digests` and re-checks restored packs
    /// even when they reappear with the same size and ETag (review 769 #4620).
    pub(crate) fn not_found_retire_gen(&self) -> u64 {
        self.not_found_retire_gen.load(Ordering::Acquire)
    }

    /// Snapshot of pack keys retired due to `404 NotFound` (non-corrupt) that are not currently
    /// pending startup reconciliation or conflict-quarantined, so `poll_recent_packs` can directly
    /// probe restored historical packs outside the today/yesterday listing window without
    /// re-listing old day directories (review 776 #4634).
    pub(crate) fn not_found_retired_pack_keys(&self) -> Vec<Arc<str>> {
        let retired_packs = self.retired_packs.lock().unwrap();
        if retired_packs.is_empty() {
            return Vec::new();
        }
        let pending = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        retired_packs
            .keys()
            .filter(|key| {
                retired_packs.peek(key).is_some_and(|info| !info.corrupt_object)
                    && !pending.contains(*key)
                    && !quarantined.keys.contains_key(key.as_ref())
            })
            .cloned()
            .collect()
    }

    /// Whether `pack_key` is retired and a valid live read with `meta_hash` proves it was either
    /// recreated after a `404 NotFound` retirement or repaired in place after a corrupt-object
    /// retirement (even after `Known::packs` eviction or on weak backends lacking ETags; review
    /// 724 #4463, review 765).
    pub(crate) fn is_repaired_retired_pack(&self, pack_key: &str, meta_hash: Option<u64>) -> bool {
        self.retired_packs.lock().unwrap().peek(&Arc::<str>::from(pack_key)).is_some_and(
            |retired| {
                !retired.corrupt_object
                    || retired.meta_hash.is_none()
                    || meta_hash != retired.meta_hash
            },
        )
    }

    /// Records a whole pack key proved absent (`404 NotFound`) in the bucket so a missing pack
    /// with tens of thousands of entries consumes one retirement slot instead of overflowing
    /// `retired`, and strips sibling outputs referencing `pack_key` from pending/waiting actions
    /// under strict `index -> retired_packs -> replaced_packs -> pending_reconcile_packs ->
    /// progress` lock order (review 563 #3623, review 564 #3628).
    pub(crate) fn retire_pack(&self, pack_key: &Arc<str>) {
        // Unconditional update. No generation comparison result is needed.
        let _ = self.retire_pack_if_current(pack_key, u64::MAX);
    }

    /// Generation-checked variant of [`Self::retire_pack`]: refuses to apply a retirement
    /// superseded by a newer quarantine, replacement, or retirement after `seen_gen` — even if
    /// that quarantine has already resolved — and advances `conflict_quarantined_packs.next_gen`
    /// on commit so any concurrent confirmation or stale read is rejected (review 645 #4048,
    /// board 16235 / review 648 #4054, board 16236 / review 648 #4055).
    pub(crate) fn retire_pack_if_current(&self, pack_key: &Arc<str>, seen_gen: u64) -> bool {
        self.retire_pack_if_current_with(pack_key, seen_gen, RetiredPack::NOT_FOUND)
    }

    /// Like [`Self::retire_pack_if_current`], recording that `pack_key` was retired because of a
    /// corrupt bucket object (with optional `meta_hash`) so a subsequent repair can unmask it even
    /// after `Known::packs` eviction or on weak backends (review 724 #4463).
    pub(crate) fn retire_corrupt_pack_if_current(
        &self,
        pack_key: &Arc<str>,
        seen_gen: u64,
        meta_hash: Option<u64>,
    ) -> bool {
        self.retire_pack_if_current_with(pack_key, seen_gen, RetiredPack::corrupt(meta_hash))
    }

    pub(super) fn retire_pack_if_current_with(
        &self,
        pack_key: &Arc<str>,
        seen_gen: u64,
        info: RetiredPack,
    ) -> bool {
        bucket_cell::buggify::probe("cas_retire_pack");
        {
            let index = self.index.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let mut replaced_packs = self.replaced_packs.lock().unwrap();
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.pack_gen(pack_key.as_ref()) > seen_gen
                || quarantined.keys.get(pack_key.as_ref()).is_some_and(|&q_gen| q_gen > seen_gen)
            {
                return false;
            }
            let affected: Vec<Digest> = index
                .shas_for_pack(pack_key)
                .into_iter()
                .filter_map(|sha| {
                    index
                        .peek(&sha)
                        .and_then(|entry| entry.remote.as_ref())
                        .filter(|r| r.key == *pack_key)
                        .map(|r| Digest { sha, size: r.stored.raw_len })
                })
                .collect();
            retired_packs.insert(Arc::clone(pack_key), info);
            replaced_packs.remove(pack_key);
            pending.remove(pack_key.as_ref());
            quarantined.keys.remove(pack_key.as_ref());
            quarantined.bump_pack(pack_key);
            self.uploads.retire_pack(pack_key);
            if !info.corrupt_object {
                self.not_found_retire_gen.fetch_add(1, Ordering::Release);
            }
            self.mark_pending_alternate_lookup(affected);
        }
        self.refresher.uncertify_pack(pack_key);
        true
    }

    /// Quarantines `pack_key` immediately when a manifest table-fingerprint conflict is observed
    /// (BEFORE awaiting live bucket verification): atomically inserts `pack_key` into both
    /// `pending_reconcile_packs` and `conflict_quarantined_packs` with a fresh monotonic
    /// generation under strict `index -> retired_packs -> replaced_packs ->
    /// pending_reconcile_packs -> conflict_quarantined_packs -> progress` lock order, strips
    /// cached `entry.remote` and `entry.hinted` coordinates pointing at `pack_key` (without
    /// permanently inserting them into `retired`), and strips queued/waiting action outputs
    /// referencing `pack_key` (board 16174, review 626 #3957, review 645 #4047/#4048).
    pub(crate) fn quarantine_pack(&self, pack_key: &Arc<str>) -> u64 {
        let mut index = self.index.lock().unwrap();
        let _retired_packs = self.retired_packs.lock().unwrap();
        let _replaced_packs = self.replaced_packs.lock().unwrap();
        let q_gen = {
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            let q_gen = quarantined.bump_pack(pack_key);
            pending.insert(Arc::clone(pack_key));
            quarantined.keys.insert(Arc::clone(pack_key), q_gen);
            q_gen
        };
        let affected = index.shas_for_pack(pack_key);
        let mut stripped: Vec<Digest> = Vec::new();
        for sha in affected {
            index.edit(&sha, |entry| {
                if let Some(old) = entry.take_remote_if(|r| r.key == *pack_key) {
                    stripped.push(Digest { sha, size: old.stored.raw_len });
                }
                entry.hinted.take_if(|r| r.key == *pack_key);
            });
        }
        self.uploads.retire_pack(pack_key);
        // Preserve duplicate-pack recovery eligibility atomically under `index` before
        // releasing the lock so a concurrent GET confirmation cannot erase this marker
        // (review 790 #4715, board 16607).
        self.mark_pending_alternate_lookup(stripped);
        q_gen
    }

    /// Invalidates cached remote or hinted coordinates pointing at `pack_key` whose `(sha, stored)`
    /// does not appear in `replacement`, records the replacement's allowed coordinate set (or a
    /// compact `RejectAll` marker when `replacement` exceeds the exact-entry budget) in
    /// `replaced_packs` so cleared hints or evicted digests from stale manifests/action wrappers
    /// Manifest-driven variant of `replace_pack_entries_inner`: atomically checks that
    /// `pack_key` is neither actively conflict-quarantined nor already whole-pack retired before
    /// clearing `pending_reconcile_packs` and installing `replacement` (review 652 #4080).
    pub(super) fn replace_pack_entries_from_manifest(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
    ) {
        // Unconditional update. No generation comparison result is needed.
        let _ = self.replace_pack_entries_inner(pack_key, replacement, u64::MAX, false);
    }

    /// Generation-checked variant of [`Self::replace_pack_entries`] for live bucket pack suffix
    /// reads: if any quarantine, replacement, or pack retirement advanced
    /// `conflict_quarantined_packs.next_gen` past `seen_gen` (even after a newer quarantine
    /// already resolved), leaves current state intact without installing `replacement` and returns
    /// `false` (review 645 #4048, board 16235 / review 648 #4054).
    pub(crate) fn replace_pack_entries_if_current(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
        seen_gen: u64,
    ) -> bool {
        self.replace_pack_entries_inner(pack_key, replacement, seen_gen, true).is_some()
    }

    /// Like [`Self::replace_pack_entries_if_current`], returning the exact new quarantine
    /// generation installed by this replacement so live-suffix callers can preserve provenance
    /// (review 719 #4435).
    pub(crate) fn replace_pack_entries_if_current_gen(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
        seen_gen: u64,
    ) -> Option<u64> {
        self.replace_pack_entries_inner(pack_key, replacement, seen_gen, true)
    }

    pub(super) fn replace_pack_entries_inner(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
        seen_gen: u64,
        live_pack_verified: bool,
    ) -> Option<u64> {
        let mut discovered: Vec<(Digest, Remote)> = Vec::new();
        let mut stripped: Vec<Digest> = Vec::new();
        let (installed_exact, installed_gen) = {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let mut replaced = self.replaced_packs.lock().unwrap();
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if live_pack_verified {
                if quarantined.pack_gen(pack_key.as_ref()) > seen_gen
                    || quarantined
                        .keys
                        .get(pack_key.as_ref())
                        .is_some_and(|&q_gen| q_gen > seen_gen)
                {
                    return None;
                }
            } else {
                // An unverified manifest must never clear an active conflict quarantine or undo a
                // whole-pack retirement recorded by a 404 (review 652 #4080).
                if quarantined.keys.contains_key(pack_key.as_ref()) {
                    return None;
                }
                if retired_packs.peek(pack_key).is_some() {
                    pending.remove(pack_key.as_ref());
                    return None;
                }
            }
            let res = self.apply_replacement_locked(
                pack_key,
                replacement,
                live_pack_verified,
                &mut index,
                &mut retired,
                &mut retired_packs,
                &mut replaced,
                &mut pending,
                &mut quarantined,
                &mut discovered,
                &mut stripped,
            );
            self.mark_pending_alternate_lookup(stripped);
            res
        };
        if installed_exact {
            for (digest, remote) in discovered {
                self.refresher.note_bucket_digest(digest);
                if live_pack_verified {
                    self.refresher.capture_discovered(digest, &remote);
                }
            }
        } else {
            // Keep the Bloom filter aware of valid blobs in a large `RejectAll` replacement pack
            // so `GetBlob` can still recover them from the live pack suffix via `lookup_evicted`
            // without trusting stale manifests/wrappers (review 623 #3929).
            for &(sha, stored) in &replacement.entries {
                self.refresher.note_bucket_digest(Digest { sha, size: stored.raw_len });
            }
        }
        Some(installed_gen)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_replacement_locked(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
        live_pack_verified: bool,
        index: &mut DigestIndex,
        retired: &mut Bounded<(Sha, Remote), RetireReason>,
        retired_packs: &mut RetiredPacks,
        replaced: &mut ReplacedPacks,
        pending: &mut HashSet<Arc<str>>,
        quarantined: &mut ConflictQuarantine,
        discovered: &mut Vec<(Digest, Remote)>,
        stripped: &mut Vec<Digest>,
    ) -> (bool, u64) {
        let installed_exact = replaced.insert(Arc::clone(pack_key), replacement);
        if live_pack_verified {
            retired_packs.remove(pack_key);
            quarantined.keys.remove(pack_key.as_ref());
        }
        pending.remove(pack_key.as_ref());
        let installed_gen = quarantined.bump_pack(pack_key);
        let stale_shas = index.shas_for_pack(pack_key);
        for sha in stale_shas {
            let mut stripped_digest: Option<Digest> = None;
            index.edit(&sha, |entry| {
                if let Some(old) =
                    entry.take_remote_if(|r| r.key == *pack_key && replaced.rejects(sha, r))
                {
                    stripped_digest = Some(Digest { sha, size: old.stored.raw_len });
                    // Record membership invalidation as `RetireReason::Replaced` (never downgrading a
                    // `PayloadCorrupt` record) when `installed_exact` proved `(sha, old)` absent from
                    // `replacement`: stale manifests stay blocked even if `replaced_packs` evicts
                    // `pack_key`, while a later live verified pack restoring `(sha, old)` can
                    // supersede it (board 16175 / review 626 #3958, review 661 #4157).
                    if installed_exact {
                        if !entry.is_retired_corrupt(&old)
                            && retired.peek(&(sha, old.clone()))
                                != Some(&RetireReason::PayloadCorrupt)
                        {
                            retired.insert((sha, old.clone()), RetireReason::Replaced);
                        }
                        entry.retire_coord(old, RetireReason::Replaced);
                    }
                }
                if let Some(old_hint) =
                    entry.hinted.take_if(|r| r.key == *pack_key && replaced.rejects(sha, r))
                {
                    if installed_exact
                        && !entry.is_retired_corrupt(&old_hint)
                        && retired.peek(&(sha, old_hint.clone()))
                            != Some(&RetireReason::PayloadCorrupt)
                    {
                        retired.insert((sha, old_hint), RetireReason::Replaced);
                    }
                }
            });
            if let Some(digest) = stripped_digest {
                stripped.push(digest);
            }
        }
        self.uploads.retire_pack(pack_key);
        if installed_exact {
            discovered.reserve(replacement.entries.len());
            for &(sha, stored) in &replacement.entries {
                let remote = Remote { key: Arc::clone(pack_key), stored };
                match retired.peek(&(sha, remote.clone())).copied() {
                    Some(RetireReason::PayloadCorrupt) => continue,
                    Some(RetireReason::Replaced) if !live_pack_verified => continue,
                    Some(RetireReason::Replaced) | None => {}
                }
                let mut accepted = false;
                index.update(sha, |entry| {
                    if !entry.sized(remote.stored.raw_len, retired_packs) {
                        return;
                    }
                    if live_pack_verified {
                        if entry.is_retired_corrupt(&remote) {
                            return;
                        }
                        entry.clear_replaced_retirement(&remote);
                    } else if entry.is_retired_coord(&remote) {
                        return;
                    }
                    if entry.hinted.as_ref() == Some(&remote) {
                        entry.hinted = None;
                    }
                    entry.set_remote(remote.clone(), live_pack_verified);
                    accepted = true;
                });
                if accepted {
                    if live_pack_verified {
                        retired.remove(&(sha, remote.clone()));
                        // Only attach coordinates to waiting actions when backed by live bucket
                        // verification, never from unverified manifest replacements (review 790
                        // #4712).
                        self.uploads.confirm_output(&sha, &remote);
                    }
                    discovered.push((Digest { sha, size: stored.raw_len }, remote.clone()));
                }
            }
            index.set_pack_fingerprint(pack_key, remote::table_fingerprint(replacement));
        } else if live_pack_verified {
            // A generation-checked verified `RejectAll` table cannot populate `index` (keeping
            // unverified metadata blocked), but must clear earlier `RetireReason::Replaced`
            // entries for coordinates restored in the live pack so `lookup_evicted` Phase 2
            // (`is_retired_pack_direct`) can recover them while preserving `PayloadCorrupt`
            // (board 16272, review 669 #4204).
            Self::clear_replaced_retirements_locked(pack_key, &replacement.entries, index, retired);
        }
        (installed_exact, installed_gen)
    }

    /// Clears `RetireReason::Replaced` markers in `retired` and `index` for coordinates verified
    /// present in a live `RejectAll` pack table, while never clearing `RetireReason::PayloadCorrupt`
    /// or indexing coordinates into `entry.remote` (board 16272, review 669 #4204).
    pub(super) fn clear_replaced_retirements_locked(
        pack_key: &Arc<str>,
        entries: &[(Sha, format::Stored)],
        index: &mut DigestIndex,
        retired: &mut Bounded<(Sha, Remote), RetireReason>,
    ) {
        for &(sha, stored) in entries {
            let remote = Remote { key: Arc::clone(pack_key), stored };
            if retired.peek(&(sha, remote.clone())) == Some(&RetireReason::PayloadCorrupt) {
                continue;
            }
            let mut skipped_corrupt = false;
            index.edit(&sha, |entry| {
                if entry.is_retired_corrupt(&remote) {
                    skipped_corrupt = true;
                    return;
                }
                entry.clear_replaced_retirement(&remote);
            });
            if skipped_corrupt {
                continue;
            }
            if retired.peek(&(sha, remote.clone())) == Some(&RetireReason::Replaced) {
                retired.remove(&(sha, remote));
            }
        }
    }

    pub(crate) fn forget_local_pack(&self, pack: &Arc<store::Pack>) {
        self.forget_local(std::slice::from_ref(pack));
    }

    /// Whether any bounded retirement/replacement cache has evicted an older invalidation,
    /// requiring conservative bucket revalidation of manifest coordinates recovered after index
    /// eviction (review 563 #3623, board 16140 / review 620 #3911).
    pub(super) fn retirement_overflowed(&self) -> bool {
        self.retired.lock().unwrap().evictions() > 0
            || self.retired_packs.lock().unwrap().evictions() > 0
            || self.replaced_packs.lock().unwrap().evictions() > 0
    }

    /// Notes that the blob `sha` is in the bucket at `remote`, as the bucket says: a manifest, a
    /// pack's table, an action's wrapper. Not a place a read found it isn't at since (review 509
    /// finding 3224, review 562 #3607), nor one of a length other than what this host knows
    /// (finding 3225), nor a stale coordinate of a replaced pack or a pending recovered `.up` pack
    /// (board 16140, review 620 #3910/#3911).
    pub(crate) fn learn_remote(&self, sha: Sha, remote: Remote) {
        self.learn_remote_with(sha, remote, true);
    }

    /// Like [`Self::learn_remote`], preserving whether `remote` was live-verified against the
    /// bucket (`live_verified == true`) or came only from a manifest/unverified recovered `.up`
    /// pack (`live_verified == false`; board 16446, review 787 #4691).
    pub(crate) fn learn_remote_with(&self, sha: Sha, remote: Remote, live_verified: bool) {
        let digest = Digest { sha, size: remote.stored.raw_len };
        let mut accepted = false;
        {
            let mut index = self.index.lock().unwrap();
            let retired = self.retired.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            let replaced_packs = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            if retired.peek(&(sha, remote.clone())).is_some()
                || retired_packs.peek(&remote.key).is_some()
                || replaced_packs.rejects(sha, &remote)
                || pending_reconcile.contains(&remote.key)
            {
                return;
            }
            index.update(sha, |entry| {
                if entry.is_retired_coord(&remote)
                    || !entry.sized(remote.stored.raw_len, &retired_packs)
                {
                    return;
                }
                if entry.hinted.as_ref() == Some(&remote) {
                    entry.hinted = None;
                }
                entry.set_remote(remote.clone(), live_verified);
                accepted = true;
            });
        }
        if accepted {
            self.refresher.note_bucket_digest(digest);
            if live_verified {
                // Only capture accepted, live-verified coordinates into `evicted_progress` so
                // rejected stale refresh metadata or manifest-only recovered `.up` packs can never
                // bypass Phase 1 live verification (review 567 #3646, board 16446, review 787
                // #4691).
                self.refresher.capture_discovered(digest, &remote);
            }
        }
    }

    /// Captures the global mutation generation BEFORE `put_pack` begins so a concurrent post-PUT
    /// 404, corruption retirement, quarantine, or replacement cannot be silently erased by delayed
    /// upload confirmation, while unrelated uploads evicting older map entries (`<= started_gen`)
    /// never trigger spurious retries (review 685 #4304, review 688 #4313, board 16309).
    pub(crate) fn pack_upload_fence(&self) -> UploadFence {
        UploadFence { started_gen: self.quarantine_gen() }
    }

    /// Read-only pre-check of [`UploadFence`] used inside `upload()` after `put_pack` (and any
    /// inline manifest write) to detect intervening retirements or replacements immediately before
    /// returning to the uploader loop (board 16309).
    pub(crate) fn check_upload_fence(
        &self,
        pack_key: &str,
        entries: &[(Sha, format::Stored)],
        fence: UploadFence,
    ) -> ConfirmUpload {
        let key: Arc<str> = Arc::from(pack_key);
        let replaced = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        Self::upload_fence_status(&replaced, &pending_reconcile, &quarantined, &key, entries, fence)
    }

    pub(super) fn upload_fence_status(
        replaced: &ReplacedPacks,
        pending_reconcile: &HashSet<Arc<str>>,
        quarantined: &ConflictQuarantine,
        pack_key: &Arc<str>,
        entries: &[(Sha, format::Stored)],
        fence: UploadFence,
    ) -> ConfirmUpload {
        if replaced.is_reject_all(pack_key)
            || entries.iter().any(|&(sha, stored)| {
                let remote = Remote { key: Arc::clone(pack_key), stored };
                replaced.rejects(sha, &remote)
            })
        {
            return ConfirmUpload::Repack;
        }
        if pending_reconcile.contains(pack_key.as_ref())
            || quarantined.keys.contains_key(pack_key.as_ref())
            || quarantined.pack_gen(pack_key) > fence.started_gen
        {
            return ConfirmUpload::Retry;
        }
        for &(sha, stored) in entries {
            let remote = Remote { key: Arc::clone(pack_key), stored };
            if quarantined.coord_gen(sha, &remote) > fence.started_gen {
                return ConfirmUpload::Retry;
            }
        }
        ConfirmUpload::Confirmed(fence.started_gen)
    }

    /// Atomically publishes every entry of a pack this host just uploaded to the bucket under one
    /// lock acquisition and a single pack-epoch bump (`quarantined.bump_pack`), fenced against
    /// `fence` captured before `put_pack`, and performs the in-memory `store.mark_manifested` (for
    /// inline-manifested packs) or `store.in_bucket` transition BEFORE releasing the metadata locks
    /// so no post-confirm 404 can race between confirmation and marking the pack evictable (review
    /// 680 #4290, review 683 #4302, review 685 #4304, review 688 #4311/#4313, board 16309).
    pub(crate) fn try_confirm_uploaded_pack(
        &self,
        pack_key: &Arc<str>,
        pack: Option<&Arc<store::Pack>>,
        entries: &[(Sha, format::Stored)],
        fence: UploadFence,
        manifested: bool,
    ) -> ConfirmUpload {
        let confirmed_gen = {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let replaced = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            let status = Self::upload_fence_status(
                &replaced,
                &pending_reconcile,
                &quarantined,
                pack_key,
                entries,
                fence,
            );
            if !matches!(status, ConfirmUpload::Confirmed(_)) {
                return status;
            }
            retired_packs.remove(pack_key);
            let confirmed_gen = quarantined.bump_pack(pack_key);
            for &(sha, stored) in entries {
                let remote = Remote { key: Arc::clone(pack_key), stored };
                retired.remove(&(sha, remote.clone()));
                index.update(sha, |entry| {
                    if entry.is_retired_coord(&remote) {
                        entry.retired = None;
                    }
                    entry.size = stored.raw_len;
                    if entry.hinted.as_ref() == Some(&remote) {
                        entry.hinted = None;
                    }
                    entry.set_remote(remote.clone(), true);
                });
                self.uploads.confirm_output(&sha, &remote);
            }
            index.set_pack_fingerprint(pack_key, remote::table_fingerprint_entries(entries));
            if let Some(pack) = pack {
                pack.mark_remote_verified();
                if manifested {
                    self.store.mark_manifested(pack);
                } else {
                    self.store.in_bucket(pack);
                }
            }
            confirmed_gen
        };
        for &(sha, stored) in entries {
            let digest = Digest { sha, size: stored.raw_len };
            let remote = Remote { key: Arc::clone(pack_key), stored };
            self.refresher.note_bucket_digest(digest);
            self.refresher.capture_discovered(digest, &remote);
        }
        ConfirmUpload::Confirmed(confirmed_gen)
    }

    /// Checks whether a previously confirmed `LocalUpload` pack is still unretired and unreplaced
    /// at `confirmed_gen` before listing it in a batched manifest (review 688 #4311).
    pub(crate) fn check_local_upload_current(
        &self,
        pack_key: &Arc<str>,
        entries: &[(Sha, format::Stored)],
        confirmed_gen: u64,
    ) -> ConfirmUpload {
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        Self::local_upload_manifest_status(
            &retired_packs,
            &replaced,
            &pending_reconcile,
            &quarantined,
            pack_key,
            entries,
            confirmed_gen,
        )
    }

    /// Atomically marks a batched-manifested `LocalUpload` pack evictable in memory under the CAS
    /// metadata locks ONLY if no 404, corruption retirement, quarantine, or replacement occurred
    /// since `confirmed_gen` (review 688 #4311). If a conflict occurred, leaves the local `.pack`
    /// file non-evictable so the caller re-uploads or repacks it.
    pub(crate) fn try_manifest_uploaded_pack(
        &self,
        pack_key: &Arc<str>,
        pack: &Arc<store::Pack>,
        entries: &[(Sha, format::Stored)],
        confirmed_gen: u64,
    ) -> ConfirmUpload {
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        let status = Self::local_upload_manifest_status(
            &retired_packs,
            &replaced,
            &pending_reconcile,
            &quarantined,
            pack_key,
            entries,
            confirmed_gen,
        );
        if matches!(status, ConfirmUpload::Confirmed(_)) {
            self.store.mark_manifested(pack);
        }
        status
    }

    pub(super) fn local_upload_manifest_status(
        retired_packs: &RetiredPacks,
        replaced: &ReplacedPacks,
        pending_reconcile: &HashSet<Arc<str>>,
        quarantined: &ConflictQuarantine,
        pack_key: &Arc<str>,
        entries: &[(Sha, format::Stored)],
        confirmed_gen: u64,
    ) -> ConfirmUpload {
        if replaced.is_reject_all(pack_key)
            || entries.iter().any(|&(sha, stored)| {
                let remote = Remote { key: Arc::clone(pack_key), stored };
                replaced.rejects(sha, &remote)
            })
        {
            return ConfirmUpload::Repack;
        }
        if retired_packs.peek(pack_key).is_some()
            || pending_reconcile.contains(pack_key.as_ref())
            || quarantined.keys.contains_key(pack_key.as_ref())
            || quarantined.pack_gen(pack_key) > confirmed_gen
        {
            return ConfirmUpload::Retry;
        }
        for &(sha, stored) in entries {
            let remote = Remote { key: Arc::clone(pack_key), stored };
            if quarantined.coord_gen(sha, &remote) > confirmed_gen {
                return ConfirmUpload::Retry;
            }
        }
        ConfirmUpload::Confirmed(confirmed_gen)
    }

    /// Notes that the blob `sha` is in the bucket at `remote`, as a read of it there, checked, or
    /// this host's upload of it, says, and directly attaches it to any queued/pending action
    /// Attaches a manifest/pack-recovered bucket coordinate to any queued action waiting on `sha`
    /// unless `(sha, remote)` is retired, under strict `index -> retired -> retired_packs ->
    /// replaced_packs -> pending_reconcile_packs -> progress` lock order (review 563 #3620).
    pub(crate) fn attach_waiting_output(&self, sha: Sha, remote: Remote) {
        let _index = self.index.lock().unwrap();
        if self.is_retired(&sha, &remote) {
            return;
        }
        self.uploads.confirm_output(&sha, &remote);
    }

    /// Notes that a peer says the blob `sha` is in the bucket at `remote`.
    pub(super) fn learn_hint(&self, sha: Sha, remote: Remote) {
        let mut index = self.index.lock().unwrap();
        let retired = self.retired.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced_packs = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        if retired.peek(&(sha, remote.clone())).is_some()
            || retired_packs.peek(&remote.key).is_some()
            || replaced_packs.rejects(sha, &remote)
            || pending_reconcile.contains(&remote.key)
        {
            return;
        }
        index.update(sha, |entry| {
            if entry.sized(remote.stored.raw_len, &retired_packs) {
                entry.hint(remote, &retired_packs);
            }
        });
    }

    /// Generation-checked variant of [`Self::confirm_remote`] for ordinary bucket range GETs
    /// (board 16259, review 652 #4081): refuses to mutate metadata if `remote.key` is currently
    /// conflict-quarantined, if any quarantine/replacement/retirement advanced
    /// `conflict_quarantined_packs.next_gen` past `seen_gen`, or if `remote.key` is already
    /// whole-pack retired in `retired_packs` (a single-blob GET must never unmask stale sibling
    /// entries). Returns whether metadata was updated; callers may still return already-verified
    /// payload bytes to the requesting reader.
    pub(crate) fn confirm_remote_if_current(
        &self,
        sha: Sha,
        remote: Remote,
        seen_gen: u64,
    ) -> ConfirmOutcome {
        let digest = Digest { sha, size: remote.stored.raw_len };
        let outcome = {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            let replaced = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(remote.key.as_ref())
                || quarantined.pack_gen(remote.key.as_ref()) > seen_gen
                || quarantined.coord_gen(sha, &remote) > seen_gen
                || retired_packs.peek(&remote.key).is_some()
                || pending_reconcile.contains(&remote.key)
            {
                ConfirmOutcome { confirmed: false, verified_direct: false }
            } else if replaced.rejects(sha, &remote) {
                // `RejectAll` packs cannot be indexed or promoted from unverified hints, but a
                // live-suffix-discovered coordinate whose payload just passed SHA-256 at the
                // current generation (and is not coordinate-retired) stays valid for direct
                // verification (review 680 #4288).
                let verified_direct = !replaced.rejects_direct(sha, &remote)
                    && retired.peek(&(sha, remote.clone())).is_none()
                    && !index.peek(&sha).is_some_and(|entry| entry.is_retired_coord(&remote));
                ConfirmOutcome { confirmed: false, verified_direct }
            } else {
                let mut cleared_retirement = retired.remove(&(sha, remote.clone())).is_some();
                index.update(sha, |entry| {
                    if entry.is_retired_coord(&remote) {
                        entry.retired = None;
                        cleared_retirement = true;
                    }
                    entry.size = remote.stored.raw_len;
                    if entry.hinted.as_ref() == Some(&remote) {
                        entry.hinted = None;
                    }
                    entry.set_remote(remote.clone(), true);
                });
                if cleared_retirement {
                    // Advance this coordinate's fence epoch on a positive state transition
                    // clearing a prior retirement so a delayed earlier corrupt/416 read cannot
                    // undo this newer revalidation, without bumping on repeated reads of an
                    // unchanged live coordinate (review 680 #4290).
                    quarantined.bump_coord(sha, &remote);
                }
                self.uploads.confirm_output(&sha, &remote);
                // Clear `pending_alternate_lookup` atomically under the same `index`/quarantine
                // lock block as the positive index update so a concurrent `quarantine_pack`
                // cannot have its newer marker erased after lock release (board 16607).
                self.clear_pending_alternate_lookup(&digest);
                ConfirmOutcome { confirmed: true, verified_direct: true }
            }
        };
        if outcome.confirmed {
            self.refresher.note_bucket_digest(digest);
            self.refresher.capture_discovered(digest, &remote);
        }
        outcome
    }

    /// Generation-checked whole-pack + coordinate retirement for ordinary bucket range GET 404s
    /// (board 16259, review 652 #4081): refuses to retire a newer replacement or actively
    /// quarantined pack if `conflict_quarantined_packs.next_gen` advanced past `seen_gen`, and
    /// advances `next_gen` on commit so older in-flight GETs cannot undo the retirement.
    pub(crate) fn retire_pack_and_coord_if_current(
        &self,
        pack_key: &Arc<str>,
        sha: &Sha,
        remote: &Remote,
        seen_gen: u64,
    ) -> bool {
        bucket_cell::buggify::probe("cas_retire_pack");
        {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let mut replaced_packs = self.replaced_packs.lock().unwrap();
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(pack_key.as_ref())
                || quarantined.pack_gen(pack_key.as_ref()) > seen_gen
            {
                return false;
            }
            let mut affected: Vec<Digest> = index
                .shas_for_pack(pack_key)
                .into_iter()
                .filter_map(|s| {
                    index
                        .peek(&s)
                        .and_then(|entry| entry.remote.as_ref())
                        .filter(|r| r.key == *pack_key)
                        .map(|r| Digest { sha: s, size: r.stored.raw_len })
                })
                .collect();
            affected.push(Digest { sha: *sha, size: remote.stored.raw_len });
            // A pack `404 NotFound` proves the pack object was absent, NOT that its payload was
            // corrupt: record `RetireReason::Replaced` (never downgrading an existing
            // `PayloadCorrupt`) so a later verified live pack restoration at `pack_key` can
            // unretire and re-index this coordinate while unverified manifests/hints stay blocked
            // (review 769 #4620).
            index.edit(sha, |entry| {
                if entry.remote.as_ref() == Some(remote) {
                    entry.clear_remote();
                }
                if entry.hinted.as_ref() == Some(remote) {
                    entry.hinted = None;
                }
                entry.retire_coord(remote.clone(), RetireReason::Replaced);
            });
            if retired.peek(&(*sha, remote.clone())) != Some(&RetireReason::PayloadCorrupt) {
                retired.insert((*sha, remote.clone()), RetireReason::Replaced);
            }
            retired_packs.insert(Arc::clone(pack_key), RetiredPack::NOT_FOUND);
            replaced_packs.remove(pack_key);
            pending.remove(pack_key.as_ref());
            quarantined.bump_pack(pack_key);
            self.uploads.retire_pack(pack_key);
            self.uploads.retire(sha, remote);
            self.not_found_retire_gen.fetch_add(1, Ordering::Release);
            self.mark_pending_alternate_lookup(affected);
        }
        self.refresher.uncertify_pack(pack_key);
        true
    }

    /// Generation-checked per-coordinate payload retirement for ordinary bucket range GET 416 /
    /// corruption failures (board 16259, review 652 #4081): refuses to mark a coordinate corrupt
    /// if `remote.key` is quarantined or either the pack or this specific coordinate was
    /// superseded after `seen_gen`, and advances ONLY this coordinate's epoch so sibling
    /// coordinates or a concurrent whole-pack 404 in the same pack are never masked (review 680
    /// #4289).
    pub(crate) fn retire_if_current(&self, sha: &Sha, remote: &Remote, seen_gen: u64) -> bool {
        {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(remote.key.as_ref())
                || quarantined.pack_gen(remote.key.as_ref()) > seen_gen
                || quarantined.coord_gen(*sha, remote) > seen_gen
            {
                return false;
            }
            index.edit(sha, |entry| {
                if entry.remote.as_ref() == Some(remote) {
                    entry.clear_remote();
                }
                if entry.hinted.as_ref() == Some(remote) {
                    entry.hinted = None;
                }
                entry.retire_coord(remote.clone(), RetireReason::PayloadCorrupt);
            });
            retired.insert((*sha, remote.clone()), RetireReason::PayloadCorrupt);
            quarantined.bump_coord(*sha, remote);
            self.uploads.retire(sha, remote);
            self.mark_pending_alternate_lookup(std::iter::once(Digest {
                sha: *sha,
                size: remote.stored.raw_len,
            }));
        }
        true
    }

    /// Forgets that `holder` holds the blob `sha`: it said it doesn't.
    pub(super) fn forget_holder(&self, sha: &Sha, holder: &str) {
        let mut index = self.index.lock().unwrap();
        index.edit(sha, |entry| {
            entry.holders.retain(|known| **known != *holder);
        });
    }

    /// Forgets the blobs of `packs`, given back or dropped, as on this host's disk.
    pub(super) fn forget_local(&self, packs: &[Arc<store::Pack>]) {
        let mut index = self.index.lock().unwrap();
        for pack in packs {
            for (sha, _) in pack.entries() {
                index.edit(&sha, |entry| {
                    if entry.local.is_some_and(|local| local.pack == pack.id) {
                        entry.local = None;
                    }
                });
            }
        }
    }

    /// Forgets that the blob `sha` is on this host's disk at `(pack, stored)`: it isn't the blob
    /// there. Acquires `self.index` BEFORE marking `(pack, sha, stored)` corrupt in `self.store`
    /// (`index -> store.packs -> pack.corrupt`) so concurrent `lookup_local_batch` + `Cas::place`
    /// snapshots can never reinstall the corrupt placement while `Pack.entries` stays intact for
    /// `upload::check` `DATA_LOSS` reporting AND a repair `PutBlob` appended at a fresh offset in
    /// the same open pack remains visible (review 562 #3606, review 563 #3617/#3618, review 564
    /// #3631).
    pub(super) fn forget_placed(&self, sha: &Sha, pack: store::PackId, stored: Stored) {
        let mut index = self.index.lock().unwrap();
        self.store.forget_entry(pack, sha, stored);
        index.edit(sha, |entry| {
            if entry.local.is_some_and(|local| local.pack == pack && local.stored == stored) {
                entry.local = None;
            }
        });
    }
}
