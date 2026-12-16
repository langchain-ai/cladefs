// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Finding missing blobs.

use super::*;
use futures::StreamExt as _;

impl Cas {
    /// Those of `wanted` no host has, nor the bucket, as far as this host and their owners know;
    /// never the empty blob, which every host has. If `confirm`, what a peer says alone counts
    /// only once checked (review 509 finding 3224): bytes it gave, against their digest, then kept
    /// here; a place in the bucket it named, read there; and a blob held by peers alone, as far as
    /// this host knows, only if one of them says it holds it still (review 501 finding 3175): a
    /// host gone since it said so holds nothing. Each blob looked at once, however many times it
    /// is wanted (review 509 finding 3232). Returns `UNAVAILABLE` if on-demand bucket discovery
    /// fails or times out so durable blobs are not falsely reported missing (review 517 finding
    /// 3312).
    pub(crate) async fn find_missing(
        &self,
        wanted: &[Digest],
        confirm: bool,
    ) -> Result<Vec<Digest>, Status> {
        self.find_missing_with_remotes(wanted, confirm).await.map(|(missing, _)| missing)
    }

    /// Implementation of [`Self::find_missing`] that also returns any authoritative bucket
    /// coordinates recovered directly during this call so [`Self::resolve_and_admit`] preserves
    /// them even when `wanted.len() > index_entries` (review 562 #3611).
    pub(super) async fn find_missing_with_remotes(
        &self,
        wanted: &[Digest],
        confirm: bool,
    ) -> Result<(Vec<Digest>, HashMap<Sha, Remote>), Status> {
        let mut recovered_remotes: HashMap<Sha, Remote> = HashMap::new();
        let known = |index: &mut DigestIndex,
                     retired_packs: &RetiredPacks,
                     recovered: &mut HashMap<Sha, Remote>,
                     digest: &Digest| {
            if digest.intrinsic() {
                return true;
            }
            let Some(entry) = index.get(&digest.sha) else {
                return false;
            };
            if entry.size != digest.size {
                return false;
            }
            let live_remote = match confirm {
                false => entry.live_remote(retired_packs),
                true => entry.live_verified_remote(retired_packs),
            };
            if let Some(remote) = live_remote {
                recovered.entry(digest.sha).or_insert_with(|| remote.clone());
            }
            match confirm {
                false => entry.live_anywhere(retired_packs),
                true => entry.local.is_some() || live_remote.is_some(),
            }
        };
        let all_known = {
            let mut index = self.index.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            wanted
                .iter()
                .all(|digest| known(&mut index, &retired_packs, &mut recovered_remotes, digest))
        };
        if !all_known {
            self.indexed().await;
        }
        let unknown: Vec<usize> = {
            let mut index = self.index.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            (0..wanted.len())
                .filter(|at| {
                    !known(&mut index, &retired_packs, &mut recovered_remotes, &wanted[*at])
                })
                .collect()
        };
        let located = self.locate(unknown.iter().map(|at| wanted[*at].sha).collect()).await;
        let mut missing: Vec<usize> = Vec::new();
        // What a peer says alone of each blob, to check: where it says it is, who holds it, and
        // where it is wanted.
        let mut checks: HashMap<Sha, (Option<Remote>, Vec<Arc<str>>, Vec<usize>)> = HashMap::new();
        // Those whose bytes a peer gave, checked.
        let mut given: HashSet<Sha> = HashSet::new();
        for (at, location) in unknown.into_iter().zip(located) {
            let digest = wanted[at];
            let Some(location) = location.filter(|location| location.size == digest.size) else {
                missing.push(at);
                continue;
            };
            if !confirm {
                let anywhere = location.remote.is_some()
                    || location.data.is_some()
                    || !location.holders.is_empty();
                if !anywhere {
                    missing.push(at);
                }
                continue;
            }
            // Each blob looked at once, however many times wanted: its bytes checked, and kept,
            // once (review 527 finding 3396).
            if given.contains(&digest.sha) {
                continue;
            }
            if let Some(check) = checks.get_mut(&digest.sha) {
                check.2.push(at);
                continue;
            }
            if let Some(blob) = location.data.filter(|blob| check_found(&digest, blob)) {
                self.cache(&digest, &blob);
                given.insert(digest.sha);
                continue;
            }
            checks.insert(digest.sha, (location.remote, location.holders, vec![at]));
        }
        if !checks.is_empty() {
            let mut reading = Vec::new();
            for (sha, (remote, _, ats)) in &checks {
                let Some(remote) = remote.clone() else { continue };
                let digest = Digest { sha: *sha, size: wanted[ats[0]].size };
                reading.push(async move {
                    let verified = remote::verify(self, &digest, &remote).await;
                    matches!(verified, Ok(Some(true))).then_some((digest.sha, remote))
                });
            }
            let read_map: HashMap<Sha, Remote> = futures::stream::iter(reading)
                .buffer_unordered(HINTS_AT_ONCE)
                .filter_map(|read| async move { read })
                .collect()
                .await;
            for (sha, remote) in &read_map {
                recovered_remotes.insert(*sha, remote.clone());
            }
            let held_alone: Vec<(Sha, Vec<Arc<str>>)> = checks
                .iter()
                .filter(|(sha, (_, holders, _))| {
                    !read_map.contains_key(*sha) && !holders.is_empty()
                })
                .map(|(sha, (_, holders, _))| (*sha, holders.clone()))
                .collect();
            let confirmed = match held_alone.is_empty() {
                true => HashSet::new(),
                false => self.confirm_held(&held_alone).await,
            };
            for (sha, (_, _, ats)) in checks {
                if !read_map.contains_key(&sha) && !confirmed.contains(&sha) {
                    missing.extend(ats);
                }
            }
            missing.sort_unstable();
        }
        let mut missing: Vec<Digest> = missing.into_iter().map(|at| wanted[at]).collect();
        if !missing.is_empty() {
            let mut refresh_err: Option<String> = None;
            if confirm {
                if let Err(err) = self.verify_unverified_manifest_packs(&missing).await {
                    refresh_err.get_or_insert(err);
                }
                let mut index = self.index.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                missing.retain(|digest| {
                    !known(&mut index, &retired_packs, &mut recovered_remotes, digest)
                });
            }
            if !missing.is_empty() && refresh_err.is_none() {
                refresh_err = self.refresher.refresh_manifests().await.err();
                if confirm && refresh_err.is_none() {
                    if let Err(err) = self.verify_unverified_manifest_packs(&missing).await {
                        refresh_err.get_or_insert(err);
                    }
                }
                let mut index = self.index.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                missing.retain(|digest| {
                    !known(&mut index, &retired_packs, &mut recovered_remotes, digest)
                });
            }
            // Match `get()`: discover packs uploaded after `flush_ms` before their host writes a
            // periodic index manifest when a peer is unreachable or crashed (board 16031), and
            // advance through bounded retired-pack probe passes so large batches (> 32 retired
            // historical packs) always make forward progress to completion (review 799 #4757).
            let mut prioritized_retired: HashMap<Sha, Vec<Arc<str>>> = HashMap::new();
            let mut retired_baseline = 0u64;
            if !missing.is_empty() && refresh_err.is_none() {
                retired_baseline = self.refresher.retired_probe_pass();
                prioritized_retired =
                    self.collect_retired_pack_keys_for_digests(missing.iter().copied());
                let mut last_progress = Instant::now();
                let mut passes = 0usize;
                loop {
                    let mut unproved_keys: Vec<Arc<str>> = Vec::new();
                    let mut seen_keys: HashSet<Arc<str>> = HashSet::new();
                    for &digest in &missing {
                        if let Some(keys) = prioritized_retired.get(&digest.sha) {
                            for key in keys {
                                if self.is_pack_not_found_retired(key)
                                    && !self
                                        .refresher
                                        .was_retired_pack_proved_absent_since(key, retired_baseline)
                                    && seen_keys.insert(Arc::clone(key))
                                {
                                    unproved_keys.push(Arc::clone(key));
                                }
                            }
                        }
                    }
                    if passes > 0 && unproved_keys.is_empty() {
                        break;
                    }
                    let unproved_before = unproved_keys.len();
                    if !unproved_keys.is_empty() {
                        self.refresher.prioritize_retired_probes(unproved_keys);
                    }
                    refresh_err = self.refresher.refresh_packs().await.err();
                    passes += 1;
                    {
                        let mut index = self.index.lock().unwrap();
                        let retired_packs = self.retired_packs.lock().unwrap();
                        missing.retain(|digest| {
                            !known(&mut index, &retired_packs, &mut recovered_remotes, digest)
                        });
                    }
                    if refresh_err.is_some() || missing.is_empty() || unproved_before == 0 {
                        break;
                    }
                    let mut unproved_after = 0usize;
                    let mut real_io_err = false;
                    let mut counted = HashSet::new();
                    for &digest in &missing {
                        if let Some(keys) = prioritized_retired.get(&digest.sha) {
                            for key in keys {
                                if self.is_pack_not_found_retired(key)
                                    && !self
                                        .refresher
                                        .was_retired_pack_proved_absent_since(key, retired_baseline)
                                    && counted.insert(Arc::clone(key))
                                {
                                    unproved_after += 1;
                                    if self
                                        .refresher
                                        .retired_probe_error_info(key)
                                        .is_some_and(|(_, deferred)| !deferred)
                                    {
                                        real_io_err = true;
                                    }
                                }
                            }
                        }
                    }
                    if unproved_after < unproved_before {
                        last_progress = Instant::now();
                    }
                    // Continue as long as the finite `unproved` set strictly shrinks (bounded
                    // termination: at most `initial_unproved + 1` passes) and halt promptly on
                    // any stall or I/O error (review 834 #4914).
                    if unproved_after == 0
                        || real_io_err
                        || (unproved_after >= unproved_before && passes > 1)
                        || Instant::now() >= last_progress + remote::REFRESH_WAIT / 2
                    {
                        break;
                    }
                }
            }
            // If the bounded digest index has evicted entries, scan durable local pack tables in
            // ONE batched pass off the worker thread, then run a bounded targeted bucket scan for
            // only the remaining digests so evicted coordinates remain discoverable even when
            // `missing.len() > index_entries` (boards 15954, 15979, review 562 #3605/#3610/#3611).
            if !missing.is_empty() && self.index_has_evictions() {
                let missed: HashSet<Sha> = missing.iter().map(|d| d.sha).collect();
                let hits = host_fs::blocking_async(|| {
                    self.store.lookup_local_batch(&missed, &self.settings)
                })
                .await;
                if !hits.is_empty() {
                    bucket_cell::buggify::probe("cas_local_batch_fallback");
                    missing.retain(|digest| {
                        let Some(&(pack, stored, own, ref remote_key)) = hits.get(&digest.sha)
                        else {
                            return true;
                        };
                        if stored.raw_len != digest.size {
                            return true;
                        }
                        let placed = self.place(digest.sha, stored.raw_len, pack, stored, own);
                        let mut has_remote = false;
                        if let Some((key, remote_verified)) = remote_key {
                            let remote = Remote { key: Arc::clone(key), stored };
                            if !self.is_retired(&digest.sha, &remote) {
                                self.learn_remote_with(
                                    digest.sha,
                                    remote.clone(),
                                    *remote_verified,
                                );
                                if *remote_verified || !confirm {
                                    if *remote_verified {
                                        recovered_remotes.insert(digest.sha, remote);
                                    }
                                    has_remote = true;
                                }
                            }
                        }
                        !(placed || has_remote)
                    });
                }
            }
            let scan_all_evicted = self.index_has_evictions()
                || self.has_reject_all_replaced_packs()
                || self.pending_alternate_lookup_overflowed();
            if !missing.is_empty()
                && refresh_err.is_none()
                && (scan_all_evicted || missing.iter().any(|d| self.needs_alternate_lookup(d)))
            {
                let alt_gen = self.pending_alternate_lookup_gen();
                let mut still_wanted: HashSet<Digest> = HashSet::new();
                for &digest in &missing {
                    if !(scan_all_evicted || self.needs_alternate_lookup(&digest)) {
                        continue;
                    }
                    if self.refresher.might_be_in_bucket(&digest) {
                        still_wanted.insert(digest);
                    } else {
                        bucket_cell::buggify::probe("cas_bloom_reject");
                        self.clear_pending_alternate_lookup_if_before(&digest, alt_gen);
                    }
                }
                if !still_wanted.is_empty() {
                    let empty_exclude = HashSet::new();
                    let mut remaining = still_wanted.clone();
                    let mut verified: HashMap<Digest, Remote> = HashMap::new();
                    let mut last_err: Option<String> = None;
                    for attempt in 0..2 {
                        let (recovered, err) = remote::lookup_evicted_with_provenance(
                            self,
                            &remaining,
                            &empty_exclude,
                        )
                        .await;
                        if let Some(err) = err {
                            last_err.get_or_insert(err);
                        }
                        // If either bounded retirement map has ever overflowed, conservatively
                        // revalidate recovered coordinates via `remote::read` / `read_at_gen` before
                        // trusting them as present so overflowed negative history can never
                        // resurrect known-bad coordinates (review 563 #3623). Phase 2 live-suffix
                        // coordinates carry the generation captured BEFORE reading the pack suffix
                        // so a replacement reconciled between suffix discovery and payload GET is
                        // rejected rather than combining two pack versions, and triggers one retry
                        // of discovery (review 680 #4288, review 683 #4303).
                        let mut retry_stale: HashSet<Digest> = HashSet::new();
                        if self.retirement_overflowed() {
                            let mut checks = Vec::with_capacity(recovered.len());
                            for (digest, (remote, live_suffix_gen)) in recovered {
                                checks.push(async move {
                                    let seen_gen =
                                        live_suffix_gen.unwrap_or_else(|| self.quarantine_gen());
                                    match remote::verify_at_gen(self, &digest, &remote, seen_gen)
                                        .await
                                    {
                                        Ok(remote::VerifyAtGen::Found {
                                            confirmed,
                                            verified_direct,
                                        }) if confirmed
                                            || (live_suffix_gen.is_some() && verified_direct) =>
                                        {
                                            Ok((digest, Some(remote), false))
                                        }
                                        Ok(remote::VerifyAtGen::Found { .. })
                                            if live_suffix_gen.is_some() =>
                                        {
                                            Ok((digest, None, true))
                                        }
                                        Ok(remote::VerifyAtGen::Superseded) => {
                                            Ok((digest, None, true))
                                        }
                                        Ok(
                                            remote::VerifyAtGen::Found { .. }
                                            | remote::VerifyAtGen::Missing,
                                        ) => Ok((digest, None, false)),
                                        Err(err) => Err(err),
                                    }
                                });
                            }
                            let results: Vec<Result<(Digest, Option<Remote>, bool), String>> =
                                futures::stream::iter(checks)
                                    .buffer_unordered(HINTS_AT_ONCE)
                                    .collect()
                                    .await;
                            for res in results {
                                match res {
                                    Ok((digest, Some(remote), _)) => {
                                        verified.insert(digest, remote);
                                    }
                                    Ok((digest, None, true)) => {
                                        retry_stale.insert(digest);
                                    }
                                    Ok((_, None, false)) => {}
                                    Err(read_err) => {
                                        refresh_err.get_or_insert(read_err);
                                    }
                                }
                            }
                        } else {
                            for (d, (r, _)) in recovered {
                                verified.insert(d, r);
                            }
                        }
                        if retry_stale.is_empty() {
                            break;
                        }
                        if attempt == 1 {
                            // If a concurrent pack replacement superseded revalidation a second
                            // time, surface a retriable UNAVAILABLE error rather than falsely
                            // reporting a durable output as missing (review 685 #4305, board
                            // 16310).
                            refresh_err.get_or_insert_with(|| {
                                "pack metadata superseded concurrently during revalidation"
                                    .to_owned()
                            });
                            break;
                        }
                        remaining = retry_stale;
                    }
                    for (digest, remote) in &verified {
                        self.learn_remote(digest.sha, remote.clone());
                        self.clear_pending_alternate_lookup_if_before(digest, alt_gen);
                        recovered_remotes.insert(digest.sha, remote.clone());
                    }
                    missing.retain(|digest| !verified.contains_key(digest));
                    if last_err.is_none() && refresh_err.is_none() {
                        for digest in &still_wanted {
                            if !verified.contains_key(digest) {
                                self.clear_pending_alternate_lookup_if_before(digest, alt_gen);
                            }
                        }
                    } else if still_wanted.iter().any(|digest| !verified.contains_key(digest))
                        && let Some(err) = last_err
                    {
                        refresh_err.get_or_insert(err);
                    }
                }
            }
            if !missing.is_empty() && refresh_err.is_none() {
                for digest in &missing {
                    if let Some(keys) = prioritized_retired.get(&digest.sha) {
                        for key in keys {
                            if self.is_pack_not_found_retired(key)
                                && !self
                                    .refresher
                                    .was_retired_pack_proved_absent_since(key, retired_baseline)
                            {
                                refresh_err = Some(
                                    self.refresher.retired_probe_error(key).unwrap_or_else(|| {
                                        format!(
                                            "checking retired pack {key}: not conclusively probed \
                                             during refresh"
                                        )
                                    }),
                                );
                                break;
                            }
                        }
                    }
                    if refresh_err.is_some() {
                        break;
                    }
                }
            }
            if !missing.is_empty()
                && let Some(why) = refresh_err
            {
                return Err(Status::unavailable(format!("the bucket: {why}")));
            }
        }
        Ok((missing, recovered_remotes))
    }

    /// Of `held`, blobs and the peers said to hold them, those one of them says it holds now, as
    /// its answer to `CasLocate` names itself among their holders: a peer that answers it doesn't
    /// forgotten as one.
    pub(super) async fn confirm_held(&self, held: &[(Sha, Vec<Arc<str>>)]) -> HashSet<Sha> {
        let mut by_holder: HashMap<Arc<str>, Vec<Sha>> = HashMap::new();
        for (sha, holders) in held {
            for holder in holders {
                by_holder.entry(Arc::clone(holder)).or_default().push(*sha);
            }
        }
        let asked = by_holder.into_iter().map(|(holder, shas)| async move {
            let mut held = HashSet::new();
            let Some(mut guard) = self.admit_peer(&holder) else {
                return held;
            };
            if let Err(err) = self.ensure_peer_site(&holder, &mut guard).await {
                guard.failed(self, err);
                return held;
            }
            for chunk in shas.chunks(MOST_PEER_DIGESTS) {
                match peer::locate(self, &holder, guard.peer_gen(), chunk).await {
                    Ok((answers, verified_inc)) => {
                        if verified_inc.is_some() {
                            guard.mark_site_verified(verified_inc);
                        }
                        // Answers of blobs asked alone (`peer::locate`).
                        for (sha, location) in answers {
                            let holds = location.data.is_some()
                                || location.holders.iter().any(|named| *named == holder);
                            if holds {
                                held.insert(sha);
                            }
                        }
                        for sha in chunk.iter().filter(|sha| !held.contains(*sha)) {
                            self.forget_holder(sha, &holder);
                        }
                    }
                    Err(err) => {
                        guard.failed(self, err);
                        return held;
                    }
                }
            }
            guard.succeeded();
            held
        });
        futures::future::join_all(asked).await.into_iter().flatten().collect()
    }

    /// Resolves `outputs` and registers the resulting [`ActionResult`] in [`Uploads`] atomically
    /// under `index` -> `retired` -> `progress` lock order so any subsequent [`Cas::retire`]
    /// directly strips matching output locations without replay logs or overflow, while preserving
    /// coordinates recovered directly during `find_missing_with_remotes` even when
    /// `outputs.len() > index_entries` (board 15996, review 554 #3575/#3578, review 562
    /// #3607/#3611). FAILED_PRECONDITION if an output is found nowhere.
    pub(super) async fn resolve_and_admit(
        &self,
        outputs: &[Digest],
        result: Vec<u8>,
    ) -> Result<(upload::PublishAdmission<'_>, Arc<ActionResult>), Status> {
        let (missing, recovered) = self.find_missing_with_remotes(outputs, true).await?;
        if let Some(first) = missing.first() {
            return Err(Status::failed_precondition(format!(
                "{} of its outputs found nowhere, {} among them: put them first",
                missing.len(),
                format::hex(&first.sha)
            )));
        }
        let unplaced: Vec<Output> = outputs
            .iter()
            .map(|digest| {
                let at = recovered
                    .get(&digest.sha)
                    .filter(|remote| remote.stored.raw_len == digest.size)
                    .map(|remote| (Arc::clone(&remote.key), remote.stored));
                Output { sha: digest.sha, size: digest.size, at }
            })
            .collect();
        let index = self.index.lock().unwrap();
        let retired = self.retired.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced_packs = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let resolved = Self::outputs_known_in(
            &index,
            &retired,
            &retired_packs,
            &replaced_packs,
            &pending_reconcile,
            &unplaced,
        );
        let kept = Arc::new(ActionResult { result, outputs: resolved });
        // Hold `index`, `retired`, `retired_packs`, `replaced_packs`, and
        // `pending_reconcile_packs` across `admit_resolved` (strict lock order) so no retirement
        // or pack replacement can slip between reading them and indexing the admission in
        // `Uploads` (review 622 #3923).
        let admission = self.uploads.admit_resolved(Arc::clone(&kept));
        drop(pending_reconcile);
        drop(replaced_packs);
        drop(retired_packs);
        drop(retired);
        drop(index);
        let admission = admission?;
        Ok((admission, kept))
    }
}
