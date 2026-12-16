// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Receiving blobs.

use super::*;

impl Cas {
    /// Keeps blobs given: each checked against its digest, kept on this host's disk durably,
    /// noted, and its owner told, before it answers; for each, whether it was kept. One kept
    /// already counts only if in a pack of this host's own blobs, or in the bucket as the bucket
    /// says: one cached from elsewhere is kept again as given (review 501 finding 3148).
    pub(crate) async fn put(
        self: &Arc<Self>,
        blobs: Vec<(Digest, Vec<u8>)>,
    ) -> Vec<Result<(), Status>> {
        self.put_with_permit(blobs, None).await
    }

    /// Implementation of [`Self::put`] that optionally adopts an already-acquired writer memory
    /// permit (used by streaming `PutBlob` so small-blob buffering stays charged to the writer's
    /// budget with zero gap; review 861 #5045).
    pub(super) async fn put_with_permit(
        self: &Arc<Self>,
        blobs: Vec<(Digest, Vec<u8>)>,
        mut pre_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Vec<Result<(), Status>> {
        let total: u64 = blobs.iter().map(|(_, data)| data.len() as u64).sum();
        let check = || blobs.iter().map(check_blob).collect::<Vec<_>>();
        let mut answers = match total >= 1 << 20 {
            true => host_fs::blocking_async(check).await,
            false => check(),
        };
        let push_below = self.settings.push_below_bytes;
        let mut small = Vec::new();
        let mut large = Vec::new();
        let mut told = Vec::new();
        for (at, (digest, data)) in blobs.into_iter().enumerate() {
            if answers[at].is_err() {
                continue;
            }
            let (kept, dirty) = {
                let index = self.index.lock().unwrap();
                let entry = index.peek(&digest.sha).filter(|entry| entry.size == digest.size);
                let local_own_pack =
                    entry.and_then(|entry| entry.local).filter(|local| local.own).map(|l| l.pack);
                let remote = {
                    let retired_packs = self.retired_packs.lock().unwrap();
                    // Only live-verified bucket coordinates authorize durable deduplication:
                    // unverified manifest-only entries must never cause `PutBlob` to discard
                    // supplied bytes (board 16453).
                    entry.is_some_and(|entry| entry.live_verified_remote(&retired_packs).is_some())
                };
                // Deduplicate on `local.own` ONLY while that own pack is still dirty/pinned and
                // scheduled to upload on `Flush`: an already-uploaded evictable `.up` pack whose
                // bucket key was retired will not be re-uploaded and can be evicted (board 16053 /
                // review 565 #3632). Lock order: `retired_packs` dropped before `store.packs`.
                let own_dirty = !remote
                    && local_own_pack.is_some_and(|pack| self.store.is_dirty_own_pack(pack));
                (own_dirty || remote, own_dirty)
            };
            if kept {
                bucket_cell::buggify::probe("cas_put_dedup");
                self.counts.kept_already.fetch_add(1, Ordering::Relaxed);
                // Found through this host alone still: its owner told again, as it may have
                // failed to be (review 501 finding 3164).
                if dirty {
                    let small = digest.size < push_below;
                    told.push((digest.sha, peer::location(&digest, None, small.then_some(&*data))));
                }
                continue;
            }
            match data.len() as u64 >= self.settings.large_blob_bytes {
                true => large.push((at, digest, data)),
                false => small.push((at, digest, data)),
            }
        }
        let level = self.settings.level;
        // Process `large` blobs FIRST and release their raw payload buffers before awaiting the
        // small-blob writer queue so mixed batches never hold uncharged multi-MiB large blobs on
        // the suspended future's stack (review 571 #3676).
        let mut large = std::collections::VecDeque::from(large);
        while let Some((at, digest, data)) = large.pop_front() {
            if let Err(refused) = self.store.check_writable() {
                answers[at] = Err(refused);
                continue;
            }
            let record =
                host_fs::blocking_async(|| format::Record::of(digest.sha, &data, level)).await;
            let packed = store::packed_bytes(std::slice::from_ref(&record));
            let retained_large =
                || {
                    (data.capacity() as u64)
                        .saturating_add(record.stored.capacity() as u64)
                        .saturating_add(format::HEADER)
                        .saturating_add(
                            large.iter().fold(0u64, |acc, (_, _, d)| {
                                acc.saturating_add(d.capacity() as u64)
                            }),
                        )
                        .saturating_add(
                            small.iter().fold(0u64, |acc, (_, _, d)| {
                                acc.saturating_add(d.capacity() as u64)
                            }),
                        )
                        .saturating_add(told.iter().fold(0u64, |acc, (_, loc)| {
                            acc.saturating_add(loc.data.capacity() as u64)
                        }))
                };
            let reservation = match self.store.admit(packed) {
                Ok(reservation) => reservation,
                // Reclaim pinned cache space before retrying admission.
                Err(_) if self.store.cache_pinned() > 0 => {
                    // Charge EVERY buffer still retained on this future's stack before awaiting
                    // `reclaim_cache` / `evict_for_write` so stalled writers cannot accumulate
                    // uncharged put batches (review 578 #3716).
                    let _mem_permit = match self.writer.try_reserve_memory(retained_large()) {
                        Ok(permit) => permit,
                        Err(err) => {
                            answers[at] = Err(Status::resource_exhausted(err.to_string()));
                            continue;
                        }
                    };
                    self.writer.reclaim_cache().await;
                    match self.store.admit(packed) {
                        Ok(reservation) => reservation,
                        Err(refused) => {
                            answers[at] = Err(refused);
                            continue;
                        }
                    }
                }
                Err(refused) => {
                    answers[at] = Err(refused);
                    continue;
                }
            };
            // Ensure sealed evictable cache packs are physically unlinked before writing `pack_of`
            // across all concurrent admitted puts while holding a bounded memory permit across the
            // await (review 578 #3716, #3718, board 16099).
            if self.needs_evict_for_write() {
                let _mem_permit = match self.writer.try_reserve_memory(retained_large()) {
                    Ok(permit) => permit,
                    Err(err) => {
                        drop(reservation);
                        answers[at] = Err(Status::resource_exhausted(err.to_string()));
                        continue;
                    }
                };
                if let Err(refused) = self.evict_for_write().await {
                    drop(reservation);
                    answers[at] = Err(refused);
                    continue;
                }
            }
            let written = self.store.pack_of(std::slice::from_ref(&record), reservation).await;
            match written {
                Ok(pack) => {
                    self.learn_pack(&pack);
                    self.uploads.sealed(pack);
                    self.counts.puts.fetch_add(1, Ordering::Relaxed);
                    self.counts.put_bytes.fetch_add(digest.size, Ordering::Relaxed);
                    let inline = (digest.size < push_below).then_some(data.as_slice());
                    told.push((digest.sha, peer::location(&digest, None, inline)));
                }
                Err(err) => {
                    log::error!("cladefsd: CAS: keeping {}: {err}", format::hex(&digest.sha));
                    answers[at] = Err(Status::unavailable(format!(
                        "keeping the blob on the host's disk: {err}"
                    )));
                }
            }
        }
        let mut kept: Vec<(Digest, Arc<[u8]>)> = Vec::new();
        if !small.is_empty() {
            let written = match self.store.check_writable() {
                Err(refused) => Err(refused),
                Ok(()) => {
                    let records = host_fs::blocking_async(|| {
                        small
                            .iter()
                            .map(|(_, digest, data)| format::Record::of(digest.sha, data, level))
                            .collect::<Vec<_>>()
                    })
                    .await;
                    let records_bytes = store::records_disk_bytes(&records);
                    // Charge EVERY buffer retained across both `reclaim_cache().await` and
                    // `writer.append_with_permit(...).await` BEFORE awaiting the writer (review
                    // 570 #3663, review 571 #3676, review 578 #3716).
                    let raw_retained: u64 = small
                        .iter()
                        .fold(0u64, |acc, (_, _, data)| acc.saturating_add(data.capacity() as u64));
                    let records_retained: u64 = records.iter().fold(0u64, |acc, record| {
                        acc.saturating_add(
                            (record.stored.capacity() as u64).saturating_add(format::HEADER),
                        )
                    });
                    let told_retained: u64 = told
                        .iter()
                        .fold(0u64, |acc, (_, loc)| acc.saturating_add(loc.data.capacity() as u64));
                    let retained_bytes =
                        raw_retained.saturating_add(records_retained).saturating_add(told_retained);
                    let reserved_permit = match pre_permit.take() {
                        Some(existing) => {
                            self.writer.upgrade_memory_permit(existing, retained_bytes)
                        }
                        None => self.writer.try_reserve_memory(retained_bytes),
                    };
                    match reserved_permit {
                        Err(err) => Err(Status::resource_exhausted(err.to_string())),
                        Ok(mem_permit) => {
                            let admitted = match self.store.admit_for_open(
                                records_bytes,
                                records.len(),
                                self.settings.pack_bytes,
                            ) {
                                Ok(reservation) => Ok(reservation),
                                // Reclaim pinned cache space before retrying admission.
                                Err(_) if self.store.cache_pinned() > 0 => {
                                    // Reclaim space pinned by partial `.copen` cache packs before
                                    // retrying admission (review 571 #3672, review 578 #3718).
                                    self.writer.reclaim_cache().await;
                                    self.store.admit_for_open(
                                        records_bytes,
                                        records.len(),
                                        self.settings.pack_bytes,
                                    )
                                }
                                Err(refused) => Err(refused),
                            };
                            match admitted {
                                Err(refused) => Err(refused),
                                Ok(reservation) => match self.evict_for_write().await {
                                    Err(refused) => {
                                        drop(reservation);
                                        Err(refused)
                                    }
                                    Ok(()) => {
                                        // `reservation` and `mem_permit` move into
                                        // `Command::Append` so canceling this future or failing in
                                        // the writer releases both disk and memory reservations
                                        // automatically (review 570 #3664, review 578 #3716).
                                        self.writer
                                            .append_with_permit(records, reservation, mem_permit)
                                            .await
                                            .map_err(|err| {
                                                if err.kind() == std::io::ErrorKind::WouldBlock {
                                                    Status::resource_exhausted(err.to_string())
                                                } else {
                                                    log::error!(
                                                        "cladefsd: CAS: keeping blobs on the \
                                                         host's disk: {err}"
                                                    );
                                                    Status::unavailable(format!(
                                                        "keeping blobs on the host's disk: {err}"
                                                    ))
                                                }
                                            })
                                    }
                                },
                            }
                        }
                    }
                }
            };
            match written {
                Ok(placed) => {
                    for ((_, digest, data), (pack, stored)) in small.into_iter().zip(placed) {
                        self.place(digest.sha, digest.size, pack, stored, true);
                        kept.push((digest, data.into()));
                    }
                }
                Err(refused) => {
                    for (at, ..) in &small {
                        answers[*at] = Err(refused.clone());
                    }
                }
            }
        }
        for (digest, blob) in &kept {
            self.counts.puts.fetch_add(1, Ordering::Relaxed);
            self.counts.put_bytes.fetch_add(digest.size, Ordering::Relaxed);
            self.remember(digest.sha, blob);
            let small = digest.size < push_below;
            told.push((digest.sha, peer::location(digest, None, small.then_some(&**blob))));
        }
        self.announce(told).await;
        answers
    }

    /// Streams a single blob of arbitrary size (up to [`MAX_BLOB`]) from a client-streaming
    /// `PutBlob` RPC (board 15908, hotbed question 710): small blobs (`< large_blob_bytes`) are
    /// collected into the group-commit `put()` path; large blobs stream directly to a standalone
    /// pack on disk while hashing SHA-256 and CRC32C so the blob is never held whole in memory.
    pub(crate) async fn put_stream(
        self: &Arc<Self>,
        mut stream: tonic::Streaming<proto::PutBlobRequest>,
    ) -> Result<(), Status> {
        use sha2::Digest as _;
        let Some(first) = stream.message().await? else {
            return Err(Status::invalid_argument("empty PutBlob stream"));
        };
        let digest = Digest::of(first.digest.as_ref())?;
        if first.offset != 0 {
            return Err(Status::invalid_argument(format!(
                "{}: first PutBlob chunk offset {} != 0",
                format::hex(&digest.sha),
                first.offset
            )));
        }
        if first.data.len() > format::STREAM_CHUNK {
            return Err(Status::out_of_range(format!(
                "{}: PutBlob chunk {} bytes past {}",
                format::hex(&digest.sha),
                first.data.len(),
                format::STREAM_CHUNK
            )));
        }
        if (first.data.len() as u64) > digest.size {
            return Err(Status::invalid_argument(format!(
                "{}: chunk exceeds declared size {}",
                format::hex(&digest.sha),
                digest.size
            )));
        }
        let check_next = |chunk: &proto::PutBlobRequest, expected_off: u64| -> Result<(), Status> {
            if let Some(d) = chunk.digest.as_ref() {
                let next_digest = Digest::of(Some(d))?;
                if next_digest != digest {
                    return Err(Status::invalid_argument(format!(
                        "{}: PutBlob stream changed digest mid-stream",
                        format::hex(&digest.sha)
                    )));
                }
            }
            if chunk.data.len() > format::STREAM_CHUNK {
                return Err(Status::out_of_range(format!(
                    "{}: PutBlob chunk {} bytes past {}",
                    format::hex(&digest.sha),
                    chunk.data.len(),
                    format::STREAM_CHUNK
                )));
            }
            if chunk.offset != expected_off {
                return Err(Status::invalid_argument(format!(
                    "{}: PutBlob chunk offset {} != expected {expected_off}",
                    format::hex(&digest.sha),
                    chunk.offset
                )));
            }
            if expected_off.checked_add(chunk.data.len() as u64).is_none_or(|end| end > digest.size)
            {
                return Err(Status::invalid_argument(format!(
                    "{}: PutBlob stream exceeded declared size {}",
                    format::hex(&digest.sha),
                    digest.size
                )));
            }
            Ok(())
        };
        // Small blobs (`< large_blob_bytes`, default 2 MiB): reserve writer backlog memory upfront
        // so slow/overlapping streams cannot hold uncharged buffers outside the writer's memory
        // limit, then transfer the permit directly into `put_with_permit` (review 861 #5045).
        if digest.size < self.settings.large_blob_bytes {
            let stream_permit = self
                .writer
                .try_reserve_memory(digest.size)
                .map_err(|err| Status::resource_exhausted(err.to_string()))?;
            let mut buf = Vec::with_capacity(digest.size as usize);
            buf.extend_from_slice(&first.data);
            while let Some(chunk) = stream.message().await? {
                check_next(&chunk, buf.len() as u64)?;
                buf.extend_from_slice(&chunk.data);
            }
            let answer = self
                .put_with_permit(vec![(digest, buf)], Some(stream_permit))
                .await
                .into_iter()
                .next();
            return answer.unwrap_or_else(|| Err(Status::internal("no answer for the blob")));
        }
        // Large blobs (`>= large_blob_bytes`): check whether already durably kept first. If so,
        // still drain and verify the incoming stream's length + SHA-256 in O(1) RAM before
        // deduplicating so corrupt bytes are always refused, then re-verify durability after drain
        // so a concurrent retirement cannot lose the only copy (review 861 #5050).
        let is_durably_kept = || {
            let index = self.index.lock().unwrap();
            let entry = index.peek(&digest.sha).filter(|entry| entry.size == digest.size);
            let local_own_pack =
                entry.and_then(|entry| entry.local).filter(|local| local.own).map(|l| l.pack);
            let remote = {
                let retired_packs = self.retired_packs.lock().unwrap();
                entry.is_some_and(|entry| entry.live_verified_remote(&retired_packs).is_some())
            };
            let own_dirty =
                !remote && local_own_pack.is_some_and(|pack| self.store.is_dirty_own_pack(pack));
            (own_dirty || remote, own_dirty)
        };
        let (kept, _) = is_durably_kept();
        if kept {
            let mut hasher = sha2::Sha256::new();
            let mut written = first.data.len() as u64;
            hasher.update(&first.data);
            while let Some(chunk) = stream.message().await? {
                check_next(&chunk, written)?;
                hasher.update(&chunk.data);
                written += chunk.data.len() as u64;
            }
            if written != digest.size {
                return Err(Status::invalid_argument(format!(
                    "{}: {written} bytes given, not {}",
                    format::hex(&digest.sha),
                    digest.size
                )));
            }
            let actual: Sha = hasher.finalize().into();
            if actual != digest.sha {
                return Err(Status::invalid_argument(format!(
                    "{}: the bytes given are {}, not it",
                    format::hex(&digest.sha),
                    format::hex(&actual)
                )));
            }
            let (kept_still, dirty_still) = is_durably_kept();
            if !kept_still {
                return Err(Status::aborted(format!(
                    "{}: existing durable copy disappeared during streaming PutBlob; retry",
                    format::hex(&digest.sha)
                )));
            }
            bucket_cell::buggify::probe("cas_put_dedup");
            self.counts.kept_already.fetch_add(1, Ordering::Relaxed);
            if dirty_still {
                self.announce(vec![(digest.sha, peer::location(&digest, None, None))]).await;
            }
            return Ok(());
        }
        self.store.check_writable()?;
        let packed = format::HEADER
            .saturating_add(digest.size)
            .saturating_add(format::ENTRY)
            .saturating_add(format::TRAILER);
        let reservation = match self.store.admit(packed) {
            Ok(reservation) => reservation,
            // Reclaim pinned cache space before retrying admission.
            Err(_) if self.store.cache_pinned() > 0 => {
                self.writer.reclaim_cache().await;
                self.store.admit(packed)?
            }
            Err(refused) => return Err(refused),
        };
        if self.needs_evict_for_write()
            && let Err(refused) = self.evict_for_write().await
        {
            drop(reservation);
            return Err(refused);
        }
        let mut streaming_pack =
            self.store.begin_stream_pack(digest.size, reservation).await.map_err(|err| {
                Status::unavailable(format!("keeping the blob on the host's disk: {err}"))
            })?;
        let mut written = first.data.len() as u64;
        if !first.data.is_empty()
            && let Err(err) = streaming_pack.write_chunk(&first.data).await
        {
            streaming_pack.abort().await;
            return Err(Status::unavailable(format!("keeping the blob on the host's disk: {err}")));
        }
        loop {
            let next = match stream.message().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(status) => {
                    streaming_pack.abort().await;
                    return Err(status);
                }
            };
            if let Err(status) = check_next(&next, written) {
                streaming_pack.abort().await;
                return Err(status);
            }
            if !next.data.is_empty() {
                if let Err(err) = streaming_pack.write_chunk(&next.data).await {
                    streaming_pack.abort().await;
                    return Err(Status::unavailable(format!(
                        "keeping the blob on the host's disk: {err}"
                    )));
                }
                written += next.data.len() as u64;
            }
        }
        let pack = match streaming_pack.finish(digest.sha).await {
            Ok(pack) => pack,
            Err(store::StreamFinishError::Mismatch(msg)) => {
                return Err(Status::invalid_argument(msg));
            }
            Err(store::StreamFinishError::Io(err)) => {
                log::error!("cladefsd: CAS: keeping {}: {err}", format::hex(&digest.sha));
                return Err(Status::unavailable(format!(
                    "keeping the blob on the host's disk: {err}"
                )));
            }
        };
        self.learn_pack(&pack);
        self.uploads.sealed(pack);
        self.counts.puts.fetch_add(1, Ordering::Relaxed);
        self.counts.put_bytes.fetch_add(digest.size, Ordering::Relaxed);
        self.announce(vec![(digest.sha, peer::location(&digest, None, None))]).await;
        Ok(())
    }
}
