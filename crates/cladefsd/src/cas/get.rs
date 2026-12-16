// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Reading and streaming blobs.

use super::*;
use futures::StreamExt as _;

impl Cas {
    /// Streams a blob (or byte range `[offset .. offset + limit]`) in `<= STREAM_CHUNK` (1 MiB)
    /// responses without holding large blobs whole in memory (board 15908, hotbed question 710):
    /// local memory/disk -> hinted peer -> owner-located holders -> bucket ranged GETs.
    pub(crate) async fn get_stream(
        self: &Arc<Self>,
        digest: Digest,
        hint: String,
        offset: u64,
        limit: u64,
    ) -> Result<service::GetBlobStream, Status> {
        if offset > digest.size {
            return Err(Status::out_of_range(format!(
                "{}: offset {offset} past blob size {}",
                format::hex(&digest.sha),
                digest.size
            )));
        }
        let want = if limit == 0 { digest.size - offset } else { limit.min(digest.size - offset) };
        if digest.intrinsic() {
            let chunk = proto::GetBlobResponse { data: Vec::new(), offset };
            return Ok(Box::pin(futures::stream::iter([Ok(chunk)])));
        }
        // Small/medium full reads (`<= MAX_UNARY_BLOB`): reuse the full hardened `get()` path
        // (including caching, batch discovery, and retired-pack probing) and stream the result in
        // `<= STREAM_CHUNK` frames.
        if digest.size <= format::MAX_UNARY_BLOB && offset == 0 && want == digest.size {
            let found = self.get(&[digest], &hint).await.into_iter().next();
            let blob = found.unwrap_or_else(|| Err(Status::internal("no answer for the blob")))?;
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<proto::GetBlobResponse, Status>>(4);
            self.spawn(async move {
                let mut pos = 0usize;
                while pos < blob.len() {
                    let take = (blob.len() - pos).min(format::STREAM_CHUNK);
                    if tx
                        .send(Ok(proto::GetBlobResponse {
                            data: blob[pos..pos + take].to_vec(),
                            offset: pos as u64,
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    pos += take;
                }
            });
            return Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)));
        }
        // Large blobs (`> MAX_UNARY_BLOB`) or ranged reads: stream end-to-end without buffering
        // the blob whole in memory.
        let cas = Arc::clone(self);
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<proto::GetBlobResponse, Status>>(4);
        self.spawn(async move {
            cas.stream_large_or_ranged(digest, &hint, offset, want, &tx).await;
        });
        Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }

    /// Streams `want` bytes starting at `offset` of `digest` into `tx` from local disk, peers, or
    /// the bucket without buffering large blobs whole in memory (board 15908).
    pub(super) async fn stream_large_or_ranged(
        self: &Arc<Self>,
        digest: Digest,
        hint: &str,
        offset: u64,
        want: u64,
        tx: &tokio::sync::mpsc::Sender<Result<proto::GetBlobResponse, Status>>,
    ) {
        use sha2::Digest as _;
        let req_end = offset.saturating_add(want);
        // 1. Local memory hit.
        let mem_blob = self.memory.lock().unwrap().get(&digest.sha).cloned();
        if let Some(blob) = mem_blob
            && blob.len() as u64 == digest.size
        {
            bucket_cell::buggify::probe("cas_hit_memory");
            self.counts.from_memory.fetch_add(1, Ordering::Relaxed);
            if want == 0 {
                // A closed channel means the receiver has gone.
                let _ = tx.send(Ok(proto::GetBlobResponse { data: Vec::new(), offset })).await;
                return;
            }
            let mut pos = 0u64;
            while pos < want {
                let take = (want - pos).min(format::STREAM_CHUNK as u64) as usize;
                let off = offset + pos;
                if tx
                    .send(Ok(proto::GetBlobResponse {
                        data: blob[off as usize..off as usize + take].to_vec(),
                        offset: off,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
                pos += take as u64;
            }
            return;
        }
        // 2. Local disk hit (index, plus batched fallback if index evicted).
        let mut local = self.index.lock().unwrap().get(&digest.sha).and_then(|entry| entry.local);
        if local.is_none() && self.index_has_evictions() {
            let missed = HashSet::from([digest.sha]);
            let hits =
                host_fs::blocking_async(|| self.store.lookup_local_batch(&missed, &self.settings))
                    .await;
            if let Some(&(pack, stored, own, ref remote_key)) = hits.get(&digest.sha) {
                self.place(digest.sha, stored.raw_len, pack, stored, own);
                if let Some((key, remote_verified)) = remote_key {
                    self.learn_remote_with(
                        digest.sha,
                        Remote { key: Arc::clone(key), stored },
                        *remote_verified,
                    );
                }
                local = Some(Local { pack, stored, own });
            }
        }
        if let Some(local) = local
            && local.stored.raw_len == digest.size
        {
            if local.stored.encoding == format::Encoding::Raw {
                // Keep raw reads strictly on the bounded streaming path (never fall back to
                // `here_with` whole-blob allocation; review 861 #5044), read via per-slice
                // `Pack::read_slice` so no FD is pinned across `.await` (#5048), and verify
                // full-blob CRC32C + SHA-256 even for ranged/zero-length reads (#5039/#5040).
                if local.stored.len == local.stored.raw_len
                    && let Some(pack) = self.store.pack(local.pack)
                {
                    let mut crc = extent_frame::Crc::new();
                    let mut hasher = sha2::Sha256::new();
                    let mut sent_any = false;
                    let mut pos = 0u64;
                    let mut held_final: Option<(u64, Vec<u8>)> = None;
                    let mut ok = true;
                    while pos < digest.size {
                        if tx.is_closed() {
                            return;
                        }
                        let take = (digest.size - pos).min(format::STREAM_CHUNK as u64) as usize;
                        let Some(file_off) = local.stored.offset.checked_add(pos) else {
                            if sent_any {
                                // A closed channel means the receiver has gone.
                                let _ = tx
                                    .send(Err(Status::data_loss("local pack offset overflow")))
                                    .await;
                                return;
                            }
                            ok = false;
                            break;
                        };
                        let read = pack.read_slice(file_off, take).await;
                        let buf = match read {
                            Ok(buf) => buf,
                            Err(err) => {
                                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                                    self.forget_placed(&digest.sha, local.pack, local.stored);
                                }
                                if sent_any {
                                    // A closed channel means the receiver has gone.
                                    let _ = tx
                                        .send(Err(Status::unavailable(format!(
                                            "reading local pack mid-stream: {err}"
                                        ))))
                                        .await;
                                    return;
                                }
                                ok = false;
                                break;
                            }
                        };
                        crc.update(&buf);
                        hasher.update(&buf);
                        let slice_end = pos + take as u64;
                        let emit_start = pos.max(offset);
                        let emit_end = slice_end.min(req_end);
                        if emit_start < emit_end {
                            let sub_start = (emit_start - pos) as usize;
                            let sub_end = (emit_end - pos) as usize;
                            let data = if sub_start == 0 && sub_end == buf.len() {
                                buf
                            } else {
                                buf[sub_start..sub_end].to_vec()
                            };
                            if emit_end == req_end {
                                held_final = Some((emit_start, data));
                            } else {
                                sent_any = true;
                                if tx
                                    .send(Ok(proto::GetBlobResponse { data, offset: emit_start }))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                        pos += take as u64;
                    }
                    if ok {
                        let actual_crc = crc.finish();
                        let actual_sha: Sha = hasher.finalize().into();
                        if actual_crc != local.stored.crc || actual_sha != digest.sha {
                            bucket_cell::buggify::probe("cas_corrupt_detected");
                            self.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                            self.forget_placed(&digest.sha, local.pack, local.stored);
                            if sent_any {
                                // A closed channel means the receiver has gone.
                                let _ = tx
                                    .send(Err(Status::data_loss(format!(
                                        "{}: corrupt local pack",
                                        format::hex(&digest.sha)
                                    ))))
                                    .await;
                                return;
                            }
                        } else {
                            if want == 0 {
                                // A closed channel means the receiver has gone.
                                let _ = tx
                                    .send(Ok(proto::GetBlobResponse { data: Vec::new(), offset }))
                                    .await;
                            } else if let Some((chunk_off, buf)) = held_final {
                                // A closed channel means the receiver has gone.
                                let _ = tx
                                    .send(Ok(proto::GetBlobResponse {
                                        data: buf,
                                        offset: chunk_off,
                                    }))
                                    .await;
                            }
                            bucket_cell::buggify::probe("cas_hit_disk");
                            self.counts.from_disk.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            } else if let Some(blob) = self.here_with(&digest, Some(local)).await {
                if want == 0 {
                    // A closed channel means the receiver has gone.
                    let _ = tx.send(Ok(proto::GetBlobResponse { data: Vec::new(), offset })).await;
                    return;
                }
                let mut pos = 0u64;
                while pos < want {
                    let take = (want - pos).min(format::STREAM_CHUNK as u64) as usize;
                    let off = offset + pos;
                    if tx
                        .send(Ok(proto::GetBlobResponse {
                            data: blob[off as usize..off as usize + take].to_vec(),
                            offset: off,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    pos += take as u64;
                }
                return;
            }
        }
        // 3. Hinted peer (streaming `Peer.CasRead`).
        if !hint.is_empty() {
            match self.stream_from_peer(hint, &digest, offset, want, tx).await {
                PeerStreamAttempt::Streamed => {
                    bucket_cell::buggify::probe("cas_hit_peer_hint");
                    self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                PeerStreamAttempt::Cancelled | PeerStreamAttempt::FailedAfterPartial => return,
                PeerStreamAttempt::NotFound => {}
            }
        }
        // 4. Owner-located holders (streaming `Peer.CasRead`) and remote hint.
        let located = self.locate(vec![digest.sha]).await.into_iter().next().flatten();
        let mut remote_hint: Option<Remote> = None;
        if let Some(location) = located {
            if let Some(blob) = location.data.filter(|blob| check_found(&digest, blob)) {
                bucket_cell::buggify::probe("cas_hit_peer_inline");
                self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                if want == 0 {
                    // A closed channel means the receiver has gone.
                    let _ = tx.send(Ok(proto::GetBlobResponse { data: Vec::new(), offset })).await;
                    return;
                }
                let mut pos = 0u64;
                while pos < want {
                    let take = (want - pos).min(format::STREAM_CHUNK as u64) as usize;
                    let off = offset + pos;
                    if tx
                        .send(Ok(proto::GetBlobResponse {
                            data: blob[off as usize..off as usize + take].to_vec(),
                            offset: off,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    pos += take as u64;
                }
                return;
            }
            remote_hint = location.remote;
            for holder in location.holders {
                match self.stream_from_peer(&holder, &digest, offset, want, tx).await {
                    PeerStreamAttempt::Streamed => {
                        bucket_cell::buggify::probe("cas_hit_peer_holder");
                        self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    PeerStreamAttempt::Cancelled | PeerStreamAttempt::FailedAfterPartial => return,
                    PeerStreamAttempt::NotFound => {}
                }
            }
        }
        // 5. Bucket fallback (streaming ranged GETs via `remote::read_stream`, sharing `get()`'s
        //    targeted retired-pack absence proofs and bounded alternate-pack recovery; review 861
        //    #5041).
        bucket_cell::buggify::probe("cas_peer_miss_bucket_fallback");
        self.indexed().await;
        let mut last_err: Option<String> = None;
        let mut failed_coord = false;
        let initial_remote = {
            let index = self.index.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            remote_hint.filter(|r| retired_packs.peek(&r.key).is_none()).or_else(|| {
                index.peek(&digest.sha).and_then(|e| e.live_in_bucket(&retired_packs).cloned())
            })
        };
        if let Some(remote) = initial_remote {
            let seen_gen = self.quarantine_gen();
            match remote::read_stream(self, &digest, &remote, seen_gen, offset, want, tx).await {
                remote::StreamReadOutcome::Streamed => return,
                remote::StreamReadOutcome::Failed(err) => last_err = Some(err),
                remote::StreamReadOutcome::Missing | remote::StreamReadOutcome::Superseded => {
                    failed_coord = true;
                }
            }
        }
        if last_err.is_none() {
            if let Err(err) = self.refresher.refresh_manifests().await {
                last_err = Some(err);
            }
            let auth_remote = {
                let index = self.index.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                index.peek(&digest.sha).and_then(|e| e.live_remote(&retired_packs).cloned())
            };
            if let Some(remote) = auth_remote {
                let seen_gen = self.quarantine_gen();
                match remote::read_stream(self, &digest, &remote, seen_gen, offset, want, tx).await
                {
                    remote::StreamReadOutcome::Streamed => return,
                    remote::StreamReadOutcome::Failed(err) => last_err = Some(err),
                    remote::StreamReadOutcome::Missing | remote::StreamReadOutcome::Superseded => {
                        failed_coord = true;
                    }
                }
            }
        }
        let mut prioritized_retired: HashMap<Sha, Vec<Arc<str>>> = HashMap::new();
        let mut retired_baseline = 0u64;
        if last_err.is_none() {
            retired_baseline = self.refresher.retired_probe_pass();
            prioritized_retired = self.collect_retired_pack_keys_for_digests([digest]);
            let mut last_progress = Instant::now();
            let mut passes = 0usize;
            loop {
                let mut unproved_keys: Vec<Arc<str>> = Vec::new();
                if let Some(keys) = prioritized_retired.get(&digest.sha) {
                    for key in keys {
                        if self.is_pack_not_found_retired(key)
                            && !self
                                .refresher
                                .was_retired_pack_proved_absent_since(key, retired_baseline)
                        {
                            unproved_keys.push(Arc::clone(key));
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
                if let Err(err) = self.refresher.refresh_packs().await {
                    last_err.get_or_insert(err);
                }
                passes += 1;
                let auth_remote = {
                    let index = self.index.lock().unwrap();
                    let retired_packs = self.retired_packs.lock().unwrap();
                    index.peek(&digest.sha).and_then(|e| e.live_remote(&retired_packs).cloned())
                };
                if let Some(remote) = auth_remote {
                    let seen_gen = self.quarantine_gen();
                    match remote::read_stream(self, &digest, &remote, seen_gen, offset, want, tx)
                        .await
                    {
                        remote::StreamReadOutcome::Streamed => return,
                        remote::StreamReadOutcome::Failed(err) => {
                            last_err = Some(err);
                            break;
                        }
                        remote::StreamReadOutcome::Missing
                        | remote::StreamReadOutcome::Superseded => {
                            failed_coord = true;
                        }
                    }
                }
                if last_err.is_some() || unproved_before == 0 {
                    break;
                }
                let mut unproved_after = 0usize;
                let mut real_io_err = false;
                if let Some(keys) = prioritized_retired.get(&digest.sha) {
                    for key in keys {
                        if self.is_pack_not_found_retired(key)
                            && !self
                                .refresher
                                .was_retired_pack_proved_absent_since(key, retired_baseline)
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
                if unproved_after < unproved_before {
                    last_progress = Instant::now();
                }
                if unproved_after == 0
                    || real_io_err
                    || (unproved_after >= unproved_before && passes > 1)
                    || Instant::now() >= last_progress + remote::REFRESH_WAIT / 2
                {
                    break;
                }
            }
        }
        let scan_all_evicted = self.index_has_evictions()
            || self.has_reject_all_replaced_packs()
            || self.pending_alternate_lookup_overflowed();
        if last_err.is_none()
            && (scan_all_evicted || failed_coord || self.needs_alternate_lookup(&digest))
        {
            let mut tried: HashSet<(Sha, Remote)> = HashSet::new();
            for round in 0..MAX_EVICTED_RETRIES {
                if last_err.is_some() {
                    break;
                }
                let alt_gen = self.pending_alternate_lookup_gen();
                if !self.refresher.might_be_in_bucket(&digest) {
                    bucket_cell::buggify::probe("cas_bloom_reject");
                    self.clear_pending_alternate_lookup_if_before(&digest, alt_gen);
                    break;
                }
                let wanted_set = HashSet::from([digest]);
                let (recovered, err) = remote::lookup_evicted(self, &wanted_set, &tried).await;
                if let Some(err) = err {
                    last_err.get_or_insert(err);
                    break;
                }
                let Some(remote) = recovered.get(&digest).cloned() else {
                    self.clear_pending_alternate_lookup_if_before(&digest, alt_gen);
                    break;
                };
                self.learn_remote(digest.sha, remote.clone());
                tried.insert((digest.sha, remote.clone()));
                let seen_gen = self.quarantine_gen();
                match remote::read_stream(self, &digest, &remote, seen_gen, offset, want, tx).await
                {
                    remote::StreamReadOutcome::Streamed => return,
                    remote::StreamReadOutcome::Failed(err) => {
                        last_err = Some(err);
                        break;
                    }
                    remote::StreamReadOutcome::Missing | remote::StreamReadOutcome::Superseded => {
                        if round + 1 == MAX_EVICTED_RETRIES {
                            last_err = Some(format!(
                                "evicted coordinate recovery exhausted {MAX_EVICTED_RETRIES} \
                                 stale-candidate retries"
                            ));
                        }
                    }
                }
            }
        }
        if last_err.is_none()
            && let Some(keys) = prioritized_retired.get(&digest.sha)
        {
            for key in keys {
                if self.is_pack_not_found_retired(key)
                    && !self.refresher.was_retired_pack_proved_absent_since(key, retired_baseline)
                {
                    let err = self.refresher.retired_probe_error(key).unwrap_or_else(|| {
                        format!(
                            "checking retired pack {key}: not conclusively probed during refresh"
                        )
                    });
                    last_err = Some(err);
                    break;
                }
            }
        }
        let sha = format::hex(&digest.sha);
        let status = match last_err {
            Some(why) => Status::unavailable(format!("{sha}: the bucket: {why}")),
            None => {
                self.counts.missing.fetch_add(1, Ordering::Relaxed);
                Status::not_found(format!("{sha}: no host has it, nor the bucket"))
            }
        };
        // A closed channel means the receiver has gone.
        let _ = tx.send(Err(status)).await;
    }

    /// Streams `want` bytes starting at `offset` of `digest` from peer `address` into `tx`.
    pub(super) async fn stream_from_peer(
        &self,
        address: &str,
        digest: &Digest,
        offset: u64,
        want: u64,
        tx: &tokio::sync::mpsc::Sender<Result<proto::GetBlobResponse, Status>>,
    ) -> PeerStreamAttempt {
        let Some(mut guard) = self.admit_peer(address) else {
            return PeerStreamAttempt::NotFound;
        };
        if let Err(err) = self.ensure_peer_site(address, &mut guard).await {
            guard.failed(self, err);
            return PeerStreamAttempt::NotFound;
        }
        match peer::read_blob_stream(self, address, guard.peer_gen(), digest, offset, want, tx)
            .await
        {
            Ok(peer::PeerStreamOutcome::Streamed) => {
                guard.succeeded();
                PeerStreamAttempt::Streamed
            }
            Ok(peer::PeerStreamOutcome::Missing) => {
                guard.succeeded();
                PeerStreamAttempt::NotFound
            }
            Ok(peer::PeerStreamOutcome::Cancelled) => {
                // Drop `guard` without calling `succeeded()` or `failed()` so a half-open probe
                // slot is released without marking an unverified peer healthy (review 861 #5047).
                drop(guard);
                PeerStreamAttempt::Cancelled
            }
            Ok(peer::PeerStreamOutcome::FailedAfterPartial(err)) => {
                guard.failed(self, err);
                PeerStreamAttempt::FailedAfterPartial
            }
            Err(err) => {
                guard.failed(self, err);
                PeerStreamAttempt::NotFound
            }
        }
    }

    /// Tells each blob's owner, if another host, what `located` says of it: that this host holds
    /// it, where in the bucket it is once it is, and its bytes if small; waiting for their
    /// answers, a peer's deadline at most. A failure is counted, logged, and kept to be told again
    /// ([`Cas::reannounce`]), not the caller's: the blob is found through this host, or the
    /// bucket, all the same.
    pub(super) async fn announce(&self, located: Vec<(Sha, peer::proto::CasLocation)>) {
        let Some((me, addresses)) = self.peers() else { return };
        let mut by_owner: HashMap<&str, Vec<(Sha, peer::proto::CasLocation)>> = HashMap::new();
        for (sha, location) in located {
            match Self::owner_of(&addresses, &sha) {
                Some(owner) if owner != me => {
                    by_owner.entry(owner).or_default().push((sha, location))
                }
                _ => {}
            }
        }
        let told = by_owner.into_iter().map(|(owner, located)| async move {
            let remember_failed = |located: Vec<(Sha, peer::proto::CasLocation)>| {
                let mut again = self.announcing.failed.lock().unwrap();
                for (sha, mut location) in located {
                    // Its bytes not kept: its owner told where it is, and by whom.
                    location.data = Vec::new();
                    location.has_data = false;
                    again.insert(sha, location);
                }
            };
            let Some(mut guard) = self.admit_peer(owner) else {
                self.counts.announces_failed.fetch_add(1, Ordering::Relaxed);
                remember_failed(located);
                return;
            };
            let has_inline = located.iter().any(|(_, loc)| loc.has_data);
            if has_inline && let Err(err) = self.ensure_peer_site(owner, &mut guard).await {
                if !matches!(err, peer::CallError::Removed) {
                    self.counts.announces_failed.fetch_add(1, Ordering::Relaxed);
                }
                let foreign = matches!(err, peer::CallError::Foreign(_));
                guard.failed(self, err);
                if !foreign {
                    remember_failed(located);
                }
                return;
            }
            let locations = located.iter().map(|(_, location)| location.clone()).collect();
            match peer::announce(self, owner, guard.peer_gen(), locations).await {
                Ok(()) => guard.succeeded(),
                Err(err) => {
                    if !matches!(err, peer::CallError::Removed) {
                        self.counts.announces_failed.fetch_add(1, Ordering::Relaxed);
                    }
                    let foreign = matches!(err, peer::CallError::Foreign(_));
                    guard.failed(self, err);
                    if !foreign {
                        remember_failed(located);
                    }
                }
            }
        });
        futures::future::join_all(told).await;
    }

    /// Tells the owners of the blobs found through this host alone, those not in the bucket yet,
    /// what they may not know: all of them, to their owners now, once the hosts sharing the bucket
    /// change (and as the CAS starts, those it recovered); those whose telling failed, otherwise
    /// (review 501 finding 3164). In the background, one telling at a time.
    pub(super) fn reannounce(&self) {
        let Some((_, addresses)) = self.peers() else { return };
        let changed = {
            let mut members = self.announcing.members.lock().unwrap();
            let changed = members.as_ref() != Some(&addresses);
            *members = Some(addresses);
            changed
        };
        if !changed && self.announcing.failed.lock().unwrap().is_empty() {
            return;
        }
        if self.announcing.running.swap(true, Ordering::SeqCst) {
            // Told as the next looks.
            if changed {
                *self.announcing.members.lock().unwrap() = None;
            }
            return;
        }
        let Some(cas) = self.me.upgrade() else { return };
        self.spawn(async move {
            let again = std::mem::take(&mut *cas.announcing.failed.lock().unwrap());
            let located: Vec<(Sha, peer::proto::CasLocation)> = match changed {
                true => {
                    let dirty = host_fs::blocking_async(|| cas.store.dirty_entries()).await;
                    let digests =
                        dirty.into_iter().map(|(sha, stored)| Digest { sha, size: stored.raw_len });
                    digests
                        .map(|digest| (digest.sha, peer::location(&digest, None, None)))
                        .collect()
                }
                false => again.into_iter().collect(),
            };
            cas.announce(located).await;
            cas.announcing.running.store(false, Ordering::SeqCst);
        });
    }

    /// The blobs `wanted`, each from wherever it is (the .proto's order: this host, the hinted
    /// peer, its owner and the peers it names, the bucket), checked; NOT_FOUND for each found
    /// nowhere, UNAVAILABLE for one the bucket may hold and didn't answer for.
    pub(crate) async fn get(
        self: &Arc<Self>,
        wanted: &[Digest],
        hint: &str,
    ) -> Vec<Result<Arc<[u8]>, Status>> {
        let mut found: Vec<Option<Arc<[u8]>>> = Vec::with_capacity(wanted.len());
        for digest in wanted {
            let blob = match digest.intrinsic() {
                true => Some(Arc::from(Vec::new())),
                false => self.here_with(digest, None).await,
            };
            found.push(blob);
        }
        // If any digests missed memory and the bounded index and evictions have occurred, scan
        // durable local pack tables in ONE batched pass off the async runtime worker (review 562
        // #3605/#3610).
        if self.index_has_evictions() && found.iter().any(Option::is_none) {
            let missed: HashSet<Sha> = (0..wanted.len())
                .filter(|at| found[*at].is_none())
                .map(|at| wanted[at].sha)
                .collect();
            let hits =
                host_fs::blocking_async(|| self.store.lookup_local_batch(&missed, &self.settings))
                    .await;
            if !hits.is_empty() {
                bucket_cell::buggify::probe("cas_local_batch_fallback");
                for (&sha, &(pack, stored, own, ref remote_key)) in &hits {
                    self.place(sha, stored.raw_len, pack, stored, own);
                    if let Some((key, remote_verified)) = remote_key {
                        self.learn_remote_with(
                            sha,
                            Remote { key: Arc::clone(key), stored },
                            *remote_verified,
                        );
                    }
                }
                for (at, digest) in wanted.iter().enumerate() {
                    if found[at].is_none()
                        && let Some(&(pack, stored, own, _)) = hits.get(&digest.sha)
                    {
                        found[at] = self.here_with(digest, Some(Local { pack, stored, own })).await;
                    }
                }
            }
        }
        // The hinted peer, if one of the active same-site hosts sharing the bucket, and not this
        // one (`read_from` enforces membership and circuit breaking via `admit_peer`).
        if !hint.is_empty() && found.iter().any(Option::is_none) {
            self.read_from(hint, wanted, &mut found).await;
        }
        // What each blob's owner knows of it, or this host's index.
        let mut remotes: HashMap<usize, Remote> = HashMap::new();
        let mut holders: HashMap<Arc<str>, Vec<usize>> = HashMap::new();
        let missing: Vec<usize> = (0..wanted.len()).filter(|at| found[*at].is_none()).collect();
        let located = self.locate(missing.iter().map(|at| wanted[*at].sha).collect()).await;
        for (at, location) in missing.iter().zip(located) {
            let digest = &wanted[*at];
            let Some(location) = location else { continue };
            if let Some(blob) = location.data.filter(|blob| check_found(digest, blob)) {
                bucket_cell::buggify::probe("cas_hit_peer_inline");
                self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                self.cache(digest, &blob);
                found[*at] = Some(blob);
                continue;
            }
            if let Some(remote) = location.remote {
                remotes.insert(*at, remote);
            }
            for holder in location.holders {
                holders.entry(holder).or_default().push(*at);
            }
        }
        // The same-site peers holding them, queried concurrently via `FuturesUnordered`: track
        // remaining candidate holders per digest so exhausted digests and already-found digests
        // stop waiting immediately without stalling on redundant holders (review 517 #3319,
        // review 526 #3390).
        if !holders.is_empty() {
            let mut remaining: HashMap<usize, usize> = HashMap::new();
            let mut in_flight = futures::stream::FuturesUnordered::new();
            for (holder, ats) in holders {
                let ats: Vec<usize> = ats.into_iter().filter(|at| found[*at].is_none()).collect();
                if ats.is_empty() {
                    continue;
                }
                for &at in &ats {
                    *remaining.entry(at).or_default() += 1;
                }
                let asked: Vec<Digest> = ats.iter().map(|at| wanted[*at]).collect();
                let cas = Arc::clone(self);
                in_flight.push(async move {
                    let got = cas.fetch_from(&holder, &asked).await;
                    ats.into_iter().zip(got).collect::<Vec<_>>()
                });
            }
            while let Some(batch) = in_flight.next().await {
                for (at, blob) in batch {
                    if found[at].is_none()
                        && let Some(blob) = blob
                    {
                        bucket_cell::buggify::probe("cas_hit_peer_holder");
                        self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                        self.cache(&wanted[at], &blob);
                        found[at] = Some(blob);
                        remaining.remove(&at);
                    } else if let Some(left) = remaining.get_mut(&at) {
                        *left = left.saturating_sub(1);
                        if *left == 0 {
                            remaining.remove(&at);
                        }
                    }
                }
                if remaining.is_empty() {
                    break;
                }
            }
        }
        // The bucket, once this host knows what it holds.
        // 1. Try any coordinates already known (from owner hints or local index) first so normal
        //    reads do 0 R2 LIST calls, and any stale/deleted/out-of-range peer hint is retired
        //    before discovery (review 517 #3320, review 526 #3392).
        // 2. If any blob is still unresolved, run a coalesced, linearizable on-demand R2
        //    `_cas/index/` refresh and retry authoritative reads even after a partial scan failure
        //    so newly learned blobs still succeed (review 526 #3387); if still unresolved, scan
        //    unlisted `_cas/packs/` suffix tables and retry once more.
        // 3. Propagate any bucket/discovery error only to blobs that remain unresolved as
        //    UNAVAILABLE rather than NOT_FOUND (review 517 #3312).
        let mut unavailable: HashMap<usize, String> = HashMap::new();
        let mut failed_coords: HashSet<usize> = HashSet::new();
        let mut discovery_err: Option<String> = None;
        if found.iter().any(Option::is_none) {
            bucket_cell::buggify::probe("cas_peer_miss_bucket_fallback");
            self.indexed().await;
            let initial_reads: Vec<(usize, Remote)> = {
                let index = self.index.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                (0..wanted.len())
                    .filter(|at| found[*at].is_none())
                    .filter_map(|at| {
                        let remote = remotes
                            .remove(&at)
                            .filter(|remote| retired_packs.peek(&remote.key).is_none())
                            .or_else(|| {
                                index
                                    .peek(&wanted[at].sha)
                                    .and_then(|entry| entry.live_in_bucket(&retired_packs).cloned())
                            })?;
                        Some((at, remote))
                    })
                    .collect()
            };
            self.read_bucket_batch(
                wanted,
                initial_reads,
                &mut found,
                &mut unavailable,
                &mut failed_coords,
            )
            .await;
            let needs_discovery =
                |found: &[Option<Arc<[u8]>>], unavailable: &HashMap<usize, String>| {
                    (0..wanted.len())
                        .any(|at| found[at].is_none() && !unavailable.contains_key(&at))
                };
            if needs_discovery(&found, &unavailable) {
                if let Err(err) = self.refresher.refresh_manifests().await {
                    discovery_err.get_or_insert(err);
                }
                let reads = self.authoritative_reads(wanted, &found, &unavailable);
                self.read_bucket_batch(
                    wanted,
                    reads,
                    &mut found,
                    &mut unavailable,
                    &mut failed_coords,
                )
                .await;
            }
            let mut prioritized_retired: HashMap<Sha, Vec<Arc<str>>> = HashMap::new();
            let mut retired_baseline = 0u64;
            if discovery_err.is_none() && needs_discovery(&found, &unavailable) {
                retired_baseline = self.refresher.retired_probe_pass();
                prioritized_retired = self.collect_retired_pack_keys_for_digests(
                    (0..wanted.len())
                        .filter(|at| found[*at].is_none() && !unavailable.contains_key(at))
                        .map(|at| wanted[at]),
                );
                let mut last_progress = Instant::now();
                let mut passes = 0usize;
                loop {
                    let mut unproved_keys: Vec<Arc<str>> = Vec::new();
                    let mut seen_keys: HashSet<Arc<str>> = HashSet::new();
                    for (at, &digest) in wanted.iter().enumerate() {
                        if found[at].is_some() || unavailable.contains_key(&at) {
                            continue;
                        }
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
                    if let Err(err) = self.refresher.refresh_packs().await {
                        discovery_err.get_or_insert(err);
                    }
                    passes += 1;
                    let reads = self.authoritative_reads(wanted, &found, &unavailable);
                    self.read_bucket_batch(
                        wanted,
                        reads,
                        &mut found,
                        &mut unavailable,
                        &mut failed_coords,
                    )
                    .await;
                    if discovery_err.is_some()
                        || !needs_discovery(&found, &unavailable)
                        || unproved_before == 0
                    {
                        break;
                    }
                    let mut unproved_after = 0usize;
                    let mut real_io_err = false;
                    let mut counted = HashSet::new();
                    for (at, &digest) in wanted.iter().enumerate() {
                        if found[at].is_some() || unavailable.contains_key(&at) {
                            continue;
                        }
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
            // If the bounded digest index has evicted entries, a `RejectAll` replacement exists,
            // a bucket read failed and retired a coordinate during this call, OR a prior call
            // retired a coordinate without yet completing an error-free alternate-pack scan
            // (board 16481, review 787 #4689), run a bounded, targeted on-demand scan for ONLY the
            // still-missing digests, retrying up to `MAX_EVICTED_RETRIES` times if a newer
            // candidate was stale/retired so an alternate intact copy is still discovered.
            let scan_all_evicted = self.index_has_evictions()
                || self.has_reject_all_replaced_packs()
                || self.pending_alternate_lookup_overflowed();
            let any_pending_alt = (0..wanted.len()).any(|at| {
                found[at].is_none()
                    && !unavailable.contains_key(&at)
                    && (failed_coords.contains(&at) || self.needs_alternate_lookup(&wanted[at]))
            });
            if discovery_err.is_none()
                && needs_discovery(&found, &unavailable)
                && (scan_all_evicted || any_pending_alt)
            {
                let mut tried: HashSet<(Sha, Remote)> = HashSet::new();
                for round in 0..MAX_EVICTED_RETRIES {
                    if discovery_err.is_some() || !needs_discovery(&found, &unavailable) {
                        break;
                    }
                    let alt_gen = self.pending_alternate_lookup_gen();
                    let mut still_wanted: HashSet<Digest> = HashSet::new();
                    for at in 0..wanted.len() {
                        if found[at].is_some() || unavailable.contains_key(&at) {
                            continue;
                        }
                        if !(scan_all_evicted
                            || failed_coords.contains(&at)
                            || self.needs_alternate_lookup(&wanted[at]))
                        {
                            continue;
                        }
                        let digest = wanted[at];
                        if self.refresher.might_be_in_bucket(&digest) {
                            still_wanted.insert(digest);
                        } else {
                            bucket_cell::buggify::probe("cas_bloom_reject");
                            self.clear_pending_alternate_lookup_if_before(&digest, alt_gen);
                        }
                    }
                    if still_wanted.is_empty() {
                        break;
                    }
                    let (recovered, err) =
                        remote::lookup_evicted(self, &still_wanted, &tried).await;
                    if let Some(err) = err {
                        discovery_err.get_or_insert(err);
                    } else {
                        for digest in &still_wanted {
                            if !recovered.contains_key(digest) {
                                self.clear_pending_alternate_lookup_if_before(digest, alt_gen);
                            }
                        }
                    }
                    for (digest, remote) in &recovered {
                        self.learn_remote(digest.sha, remote.clone());
                    }
                    let reads: Vec<(usize, Remote)> = (0..wanted.len())
                        .filter(|at| found[*at].is_none() && !unavailable.contains_key(at))
                        .filter_map(|at| {
                            let remote = recovered.get(&wanted[at])?;
                            Some((at, remote.clone()))
                        })
                        .collect();
                    if reads.is_empty() {
                        break;
                    }
                    let attempted: Vec<usize> = reads.iter().map(|(at, _)| *at).collect();
                    for (at, remote) in &reads {
                        tried.insert((wanted[*at].sha, remote.clone()));
                    }
                    self.read_bucket_batch(
                        wanted,
                        reads,
                        &mut found,
                        &mut unavailable,
                        &mut failed_coords,
                    )
                    .await;
                    if round + 1 == MAX_EVICTED_RETRIES {
                        for at in attempted {
                            if found[at].is_none() {
                                unavailable.entry(at).or_insert_with(|| {
                                    format!(
                                        "evicted coordinate recovery exhausted \
                                         {MAX_EVICTED_RETRIES} stale-candidate retries"
                                    )
                                });
                            }
                        }
                    }
                }
            }
            for (at, blob) in found.iter().enumerate() {
                if blob.is_none()
                    && discovery_err.is_none()
                    && !unavailable.contains_key(&at)
                    && let Some(keys) = prioritized_retired.get(&wanted[at].sha)
                {
                    for key in keys {
                        if self.is_pack_not_found_retired(key)
                            && !self
                                .refresher
                                .was_retired_pack_proved_absent_since(key, retired_baseline)
                        {
                            let err = self.refresher.retired_probe_error(key).unwrap_or_else(|| {
                                format!(
                                    "checking retired pack {key}: not conclusively probed during \
                                     refresh"
                                )
                            });
                            unavailable.insert(at, err);
                            break;
                        }
                    }
                }
            }
        }
        found
            .into_iter()
            .zip(wanted)
            .enumerate()
            .map(|(at, (blob, digest))| {
                blob.ok_or_else(|| {
                    let sha = format::hex(&digest.sha);
                    match unavailable.remove(&at).or_else(|| discovery_err.clone()) {
                        Some(why) => Status::unavailable(format!("{sha}: the bucket: {why}")),
                        None => {
                            self.counts.missing.fetch_add(1, Ordering::Relaxed);
                            Status::not_found(format!("{sha}: no host has it, nor the bucket"))
                        }
                    }
                })
            })
            .collect()
    }

    /// Collects authoritative (`entry.remote`) bucket coordinates for still-unresolved blobs,
    /// skipping any pack proved missing (`404`) in the bucket (review 564 #3628).
    pub(super) fn authoritative_reads(
        &self,
        wanted: &[Digest],
        found: &[Option<Arc<[u8]>>],
        unavailable: &HashMap<usize, String>,
    ) -> Vec<(usize, Remote)> {
        let index = self.index.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        (0..wanted.len())
            .filter(|at| found[*at].is_none() && !unavailable.contains_key(at))
            .filter_map(|at| {
                let remote = index
                    .peek(&wanted[at].sha)
                    .and_then(|entry| entry.live_remote(&retired_packs).cloned())?;
                Some((at, remote))
            })
            .collect()
    }

    /// Collects historical `404 NotFound`-retired pack keys previously known to hold any digest in
    /// `digests` (from `entry.retired`, `entry.remote`, or `entry.hinted`, so sibling digests in a
    /// pack retired by another digest's 404 also prioritize it) without mutating the priority queue
    /// yet (board 16551, review 781 #4657, review 787 #4686/#4688, review 799 #4757).
    pub(super) fn collect_retired_pack_keys_for_digests(
        &self,
        digests: impl IntoIterator<Item = Digest>,
    ) -> HashMap<Sha, Vec<Arc<str>>> {
        let index = self.index.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        if retired_packs.is_empty() {
            return HashMap::new();
        }
        let mut by_sha: HashMap<Sha, Vec<Arc<str>>> = HashMap::new();
        for digest in digests {
            let Some(entry) = index.peek(&digest.sha) else { continue };
            let candidates = [
                entry
                    .retired
                    .as_ref()
                    .filter(|(_, reason)| *reason == RetireReason::Replaced)
                    .map(|(remote, _)| &remote.key),
                entry.remote.as_ref().map(|remote| &remote.key),
                entry.hinted.as_ref().map(|remote| &remote.key),
            ];
            for key in candidates.into_iter().flatten() {
                if retired_packs.peek(key).is_some_and(|info| !info.corrupt_object) {
                    let sha_keys = by_sha.entry(digest.sha).or_default();
                    if !sha_keys.iter().any(|existing| existing == key) {
                        sha_keys.push(Arc::clone(key));
                    }
                }
            }
        }
        by_sha
    }

    /// Reads `reads` from the bucket up to 32 at a time, caching successful blobs, recording
    /// per-digest bucket outages in `unavailable`, and noting indexes whose coordinate failed
    /// verification or returned 404 in `failed_coords` (board 16481).
    pub(super) async fn read_bucket_batch(
        self: &Arc<Self>,
        wanted: &[Digest],
        reads: Vec<(usize, Remote)>,
        found: &mut [Option<Arc<[u8]>>],
        unavailable: &mut HashMap<usize, String>,
        failed_coords: &mut HashSet<usize>,
    ) {
        if reads.is_empty() {
            return;
        }
        // Made first, then polled 32 at once: a stream mapping a closure that borrows is no
        // future a `Send` service's can hold (rust-lang/rust#102211).
        let mut reading = Vec::with_capacity(reads.len());
        for (at, remote) in reads {
            let digest = wanted[at];
            reading.push(async move {
                let blob = remote::read(self, &digest, &remote)
                    .await
                    .map(|opt| opt.map(|outcome| outcome.bytes));
                if let Ok(Some(blob)) = &blob {
                    self.cache(&digest, blob);
                }
                (at, blob)
            });
        }
        let read: Vec<(usize, Result<Option<Arc<[u8]>>, String>)> =
            futures::stream::iter(reading).buffer_unordered(32).collect().await;
        for (at, blob) in read {
            match blob {
                Ok(Some(blob)) => found[at] = Some(blob),
                Ok(None) => {
                    failed_coords.insert(at);
                }
                Err(why) => drop(unavailable.insert(at, why)),
            }
        }
    }

    /// Fetches `wanted` from `address`, checking digests without caching (callers deduplicate and
    /// cache the winning reply once; review 517 finding 3319).
    pub(super) async fn fetch_from(
        &self,
        address: &str,
        wanted: &[Digest],
    ) -> Vec<Option<Arc<[u8]>>> {
        let mut got = vec![None; wanted.len()];
        let Some(mut guard) = self.admit_peer(address) else {
            return got;
        };
        if let Err(err) = self.ensure_peer_site(address, &mut guard).await {
            guard.failed(self, err);
            return got;
        }
        let mut asking: BTreeMap<Sha, Vec<usize>> = BTreeMap::new();
        for at in 0..wanted.len() {
            asking.entry(wanted[at].sha).or_default().push(at);
        }
        let shas: Vec<Sha> = asking.keys().copied().collect();
        for chunk in shas.chunks(MOST_PEER_DIGESTS) {
            let given = match peer::read(self, address, guard.peer_gen(), chunk).await {
                Ok(given) => given,
                Err(err) => {
                    guard.failed(self, err);
                    return got;
                }
            };
            for (sha, blob) in given {
                for at in asking.get(&sha).into_iter().flatten() {
                    let digest = &wanted[*at];
                    if got[*at].is_none() && check_found(digest, &blob) {
                        got[*at] = Some(Arc::clone(&blob));
                    }
                }
            }
        }
        guard.succeeded();
        got
    }

    /// Reads those of `wanted` not `found` yet from the peer at `address`, each checked, then kept
    /// in memory and on this host's disk as a cache: each blob asked once, however many times it
    /// is wanted.
    pub(super) async fn read_from(
        self: &Arc<Self>,
        address: &str,
        wanted: &[Digest],
        found: &mut [Option<Arc<[u8]>>],
    ) {
        let missing: Vec<usize> = (0..wanted.len()).filter(|at| found[*at].is_none()).collect();
        if missing.is_empty() {
            return;
        }
        let asked: Vec<Digest> = missing.iter().map(|at| wanted[*at]).collect();
        let got = self.fetch_from(address, &asked).await;
        for (at, blob) in missing.into_iter().zip(got) {
            if let Some(blob) = blob {
                bucket_cell::buggify::probe("cas_hit_peer_hint");
                self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                self.cache(&wanted[at], &blob);
                found[at] = Some(blob);
            }
        }
    }

    /// Keeps a blob read from elsewhere, checked: in memory, and on this host's disk as a cache
    /// (best-effort, bounded by disk write policy/allowance and detached cache-fill memory and
    /// concurrency caps; boards 15951, 15952).
    pub(super) fn cache(&self, digest: &Digest, blob: &Arc<[u8]>) {
        self.remember(digest.sha, blob);
        let needed_kib = bytes_to_kib(blob.len() as u64);
        if needed_kib > self.cache_fill_limit_kib {
            return;
        }
        let Ok(byte_permit) = self.cache_fill_kib.clone().try_acquire_many_owned(needed_kib) else {
            return;
        };
        let Ok(slot_permit) = self.cache_fill_slots.clone().try_acquire_owned() else {
            return;
        };
        let packed_upper = format::HEADER
            .saturating_add(blob.len() as u64)
            .saturating_add(format::ENTRY)
            .saturating_add(format::TRAILER);
        let Some(disk_reservation) = self.store.reserve_cache(packed_upper) else {
            return;
        };
        let local = self.index.lock().unwrap().peek(&digest.sha).is_some_and(|e| e.local.is_some());
        if local || !self.caching.lock().unwrap().insert(digest.sha) {
            return;
        }
        let Some(cas) = self.me.upgrade() else {
            self.caching.lock().unwrap().remove(&digest.sha);
            return;
        };
        let (digest, blob) = (*digest, Arc::clone(blob));
        self.spawn(async move {
            let _byte_permit = byte_permit;
            let _slot_permit = slot_permit;
            let record = {
                let Ok(_compress) = cas.cache_compress.acquire().await else {
                    cas.caching.lock().unwrap().remove(&digest.sha);
                    return;
                };
                let level = cas.settings.level;
                host_fs::blocking_async(|| format::Record::of(digest.sha, &blob, level)).await
            };
            // Synchronously reclaim sealed evictable packs if needed so best-effort cache fills
            // never combine with sealed packs and concurrent puts to exceed `disk_bytes` or
            // `spare_for_cas()` (review 595 #3775).
            if cas.evict_for_write_with(false).await.is_err() {
                drop(disk_reservation);
                cas.caching.lock().unwrap().remove(&digest.sha);
                return;
            }
            match cas.writer.cache(record, disk_reservation).await {
                Ok((pack, stored)) => {
                    cas.place(digest.sha, digest.size, pack, stored, false);
                    bucket_cell::buggify::probe("cas_cache_disk");
                    cas.counts.cached.fetch_add(1, Ordering::Relaxed);
                }
                Err(err) => log::warn!("cladefsd: CAS: caching a blob on the host's disk: {err}"),
            }
            cas.caching.lock().unwrap().remove(&digest.sha);
        });
    }
}
