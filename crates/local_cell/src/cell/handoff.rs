// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Handing closed segments to the uploader and acknowledging them.

use super::*;

impl<D: Dir> LocalCell<D> {
    /// cladefs: the segments of the write-ahead log not yet taken, oldest first, `limit` of them at
    /// most, for the uploader, which has them until it says they are acknowledged
    /// ([`LocalCell::acknowledged`]): the rest it takes later, their files not opened meanwhile.
    /// Only those whose commits are durable ([`LocalCell::uploadable`]). Those being framed it
    /// waits for, holding no lock: each framing ends itself, whatever comes next, which may be
    /// nothing, as after a write that closed one for want of room (TASK-150.2, TASK-153.8).
    /// cladefs: until it wrote their framed files, not until it made them durable, which their raw
    /// files and logs stand for meanwhile, until the commits their footers name are (TASK-384).
    pub async fn closed(&self, limit: usize) -> Result<Vec<Closed<D::File>>, Error> {
        let to_wait: Vec<SegmentId> = {
            let state = self.state()?;
            let durable = self.uploadable();
            let segments = &state.segments;
            let deferred = &state.deferred;
            state
                .wal
                .pending_writing(durable, limit, |number| {
                    // When Shuttle tests turn `framings_end_themselves` off (board 13424),
                    // segments in `state.deferred` have not started framing yet; waiting on
                    // them would deadlock instead of surfacing the missing segment to the
                    // caller.
                    let segment = SegmentId { cell: self.cell.id, number };
                    segments.is_writing(segment) && !deferred.iter().any(|u| u.number() == segment)
                })
                .into_iter()
                .map(|number| SegmentId { cell: self.cell.id, number })
                .collect()
        };
        if !to_wait.is_empty() {
            self.wait_for_writings(to_wait).await?;
        }
        self.take_closed(limit)
    }

    /// Atomically takes up to `limit` ready durable WAL segments and reports whether an untaken
    /// durable segment is still being framed in the background or deferred on the caller-thread
    /// path (review 250 #1343, review 255 #1389).
    ///
    /// Checking `pending_writing` under the same `state` lock as `wal.take` eliminates any wakeup
    /// race with `Framer::wrote` notifying `segment_written`: if `waiting_for_background_framer`
    /// is `true`, a background framer thread is running and will notify `segment_written` when it
    /// finishes (or fails). If caller-thread framing deferred an error, `deferred_retry` is set so
    /// the uploader schedules a retry timer independently of admitting any ready prefix.
    pub(crate) async fn take_closed_or_pending(
        &self,
        limit: usize,
    ) -> Result<ClosedForUpload<D::File>, Error> {
        crate::upload::blocking(|| {
            let mut state = self.state()?;
            let state = &mut *state;
            let deferred_err = self.kick_framing(state);
            let durable = self.uploadable();
            let segments = &state.segments;
            let writing = |number| segments.is_writing(SegmentId { cell: self.cell.id, number });
            let taken: Vec<(u64, Option<Footer>, bool, u64)> =
                (state.wal.take(durable, writing, limit))
                    .into_iter()
                    .map(|queued| {
                        (queued.number, queued.footer.clone(), queued.restamped, queued.data_len())
                    })
                    .collect();
            let taken_numbers: Vec<u64> = taken.iter().map(|(number, ..)| *number).collect();
            let mut closed = Vec::with_capacity(taken.len());
            let mut open_deferred = false;
            for (i, (number, footer, restamped, data_len)) in taken.into_iter().enumerate() {
                let opened_one = (|| -> Result<Closed<D::File>, Error> {
                    let segment = SegmentId { cell: self.cell.id, number };
                    let file = state.segments.framed_file(&*self.dir, segment)?.file.clone();
                    let footer = match footer {
                        Some(footer) => footer,
                        None => {
                            let Some((_, raw_footer)) =
                                crate::framed::read_frame(&*file, &self.keys.of(self.cell.id))?
                            else {
                                bail!("segment {} framed file tail unreadable", Short(number));
                            };
                            crate::segments::segment_footer(&raw_footer)?
                                .ok_or_else(|| anyhow!("segment {} has no footer", Short(number)))?
                        }
                    };
                    let mut own = Vec::with_capacity(footer.contents.own.len());
                    for (extent, location) in footer.own(self.paths) {
                        let path = extent_path(extent);
                        let size = match state.own_files.size(extent) {
                            Some(size) => size,
                            None => state.own_files.file(&*self.dir, extent)?.size(),
                        };
                        let dir = self.dir.clone();
                        own.push(crate::uploads::ClosedOwn::new(
                            location.key.to_string(),
                            size,
                            move || {
                                let file = dir.open(&path, true)?;
                                crate::framed::read_object_exact(&file, size)
                            },
                        ));
                    }
                    let keys = self.keys.clone();
                    let bucket_format =
                        bucket_layout_format(self.dir.host(), self.bucket_ratchet.as_deref())?;
                    let unchecked_sectors = state.segments.is_unchecked_sectors(segment);
                    Ok(Closed {
                        number,
                        footer,
                        file,
                        own,
                        restamped,
                        keys,
                        data_len,
                        bucket_format,
                        unchecked_sectors,
                    })
                })();
                match opened_one {
                    Ok(item) => closed.push(item),
                    Err(err) if !closed.is_empty() && is_transient_io(&err) => {
                        // Keep the already-opened prefix and untake only the unopened suffix so
                        // descriptor exhaustion on a later segment cannot prevent uploading and
                        // releasing earlier segments (review 257 #1406).
                        log::warn!(
                            "extent store: opening WAL segment {} failed transiently ({err:#}); \
                             uploading {} already-opened segment(s) first",
                            Short(number),
                            closed.len()
                        );
                        state.wal.untake(&taken_numbers[i..]);
                        open_deferred = true;
                        break;
                    }
                    Err(err) => {
                        state.wal.untake(&taken_numbers);
                        return Err(err);
                    }
                }
            }
            if open_deferred {
                return Ok(ClosedForUpload {
                    closed,
                    waiting_for_background_framer: false,
                    deferred_retry: true,
                });
            }
            let remaining = limit.saturating_sub(closed.len());
            let has_pending_writing = if remaining > 0 {
                let segments = &state.segments;
                let deferred = &state.deferred;
                !state
                    .wal
                    .pending_writing(durable, remaining, |number| {
                        let segment = SegmentId { cell: self.cell.id, number };
                        segments.is_writing(segment)
                            && !deferred.iter().any(|u| u.number() == segment)
                    })
                    .is_empty()
            } else {
                false
            };
            if !has_pending_writing {
                return Ok(ClosedForUpload {
                    closed,
                    waiting_for_background_framer: false,
                    deferred_retry: false,
                });
            }
            if state.framing.running || state.framing.syncing {
                return Ok(ClosedForUpload {
                    closed,
                    waiting_for_background_framer: true,
                    deferred_retry: false,
                });
            }
            // No background framer is running: caller-thread framing deferred a transient error.
            if closed.is_empty()
                && let Some(err) = deferred_err
            {
                return Err(err);
            }
            Ok(ClosedForUpload {
                closed,
                waiting_for_background_framer: false,
                deferred_retry: true,
            })
        })
    }

    fn take_closed(&self, limit: usize) -> Result<Vec<Closed<D::File>>, Error> {
        crate::upload::blocking(|| {
            let mut state = self.state()?;
            let state = &mut *state;
            // cladefs: and framed: its framed file is what is uploaded.
            let segments = &state.segments;
            let writing = |number| segments.is_writing(SegmentId { cell: self.cell.id, number });
            let taken: Vec<(u64, Option<Footer>, bool, u64)> =
                (state.wal.take(self.uploadable(), writing, limit))
                    .into_iter()
                    .map(|queued| {
                        (queued.number, queued.footer.clone(), queued.restamped, queued.data_len())
                    })
                    .collect();
            let taken_numbers: Vec<u64> = taken.iter().map(|(number, ..)| *number).collect();
            let opened = (|| -> Result<Vec<Closed<D::File>>, Error> {
                let mut closed = Vec::with_capacity(taken.len());
                for (number, footer, restamped, data_len) in taken {
                    let segment = SegmentId { cell: self.cell.id, number };
                    let file = state.segments.framed_file(&*self.dir, segment)?.file.clone();
                    let footer = match footer {
                        Some(footer) => footer,
                        None => {
                            let Some((_, raw_footer)) =
                                crate::framed::read_frame(&*file, &self.keys.of(self.cell.id))?
                            else {
                                bail!("segment {} framed file tail unreadable", Short(number));
                            };
                            crate::segments::segment_footer(&raw_footer)?
                                .ok_or_else(|| anyhow!("segment {} has no footer", Short(number)))?
                        }
                    };
                    let mut own = Vec::with_capacity(footer.contents.own.len());
                    for (extent, location) in footer.own(self.paths) {
                        let path = extent_path(extent);
                        let size = match state.own_files.size(extent) {
                            Some(size) => size,
                            None => state.own_files.file(&*self.dir, extent)?.size(),
                        };
                        let dir = self.dir.clone();
                        own.push(crate::uploads::ClosedOwn::new(
                            location.key.to_string(),
                            size,
                            move || {
                                let file = dir.open(&path, true)?;
                                crate::framed::read_object_exact(&file, size)
                            },
                        ));
                    }
                    let keys = self.keys.clone();
                    let bucket_format =
                        bucket_layout_format(self.dir.host(), self.bucket_ratchet.as_deref())?;
                    let unchecked_sectors = state.segments.is_unchecked_sectors(segment);
                    closed.push(Closed {
                        number,
                        footer,
                        file,
                        own,
                        restamped,
                        keys,
                        data_len,
                        bucket_format,
                        unchecked_sectors,
                    });
                }
                Ok(closed)
            })();
            if opened.is_err() {
                // Restore `taken` flags if opening any framed or own-extent file failed
                // transiently so the next gather does not skip these WAL segments (review 245).
                state.wal.untake(&taken_numbers);
            }
            opened
        })
    }

    /// Restores WAL segments in `numbers` to untaken when `upload::Shared::gather` fails before
    /// handing them to the bucket writer (board 15015, review 245).
    pub(crate) fn untake_closed(&self, numbers: &[u64]) {
        if !numbers.is_empty() {
            self.lock().wal.untake(numbers);
        }
    }

    /// cladefs: segment `number`, which [`LocalCell::closed`] gave, the first of the write-ahead
    /// log, is acknowledged in the bucket: the extents sealed in it, and those stored on their own
    /// its footer names, are read there from now on ([`BucketData`]), and their files leave the
    /// cell for the host's cache, or go: the extents' own files, and the segment's, once no
    /// extent's data is in it here (TASK-165.8). The frees of its commits are the bucket's to keep.
    /// The log's start, its last commit from now on, is durable first, so that the cell opened
    /// again puts what is left of the log after the cell (TASK-165.9).
    ///
    /// cladefs: once its framing ended, its framed file durable, which its upload waited for no
    /// more, but for its framed file written (TASK-384): its upload and the syncs making it
    /// durable here go on at once, the bucket's round trip mostly the longer; and once it is
    /// acknowledged, its files leave as before, its framed file named its own, into the host's
    /// cache, where reads of its extents in the bucket find it, and its raw file and log go.
    pub async fn acknowledged(&self, number: u64) -> Result<(), Error> {
        self.acknowledged_batch(&[number]).await
    }

    /// Acknowledges a contiguous prefix `numbers` of the write-ahead log with a single durable
    /// WAL start-file update instead of one `fsync` per segment.
    pub async fn acknowledged_batch(&self, numbers: &[u64]) -> Result<(), Error> {
        let Some(&last) = numbers.last() else {
            return Ok(());
        };
        self.wait_framed_through(last).await?;
        self.finish_acknowledged_batch(numbers).await
    }

    /// Non-blocking acknowledgement for a batch of [`AckSpec`]s (supporting verbatim, shifted, and
    /// coalesced multi-segment upload groups; board 17309).
    ///
    /// Returns `(specs_acknowledged, background_worker_running)`.
    pub(crate) async fn try_acknowledged_specs(
        &self,
        specs: &[&AckSpec],
    ) -> Result<(usize, bool), Error> {
        if specs.is_empty() {
            return Ok((0, false));
        }
        let (ready_specs, ready_numbers, worker_running) =
            crate::upload::blocking(|| -> Result<(usize, Vec<u64>, bool), Error> {
                let mut state = self.lock();
                let deferred_err = self.kick_framing(&mut state);
                for spec in specs {
                    for &number in spec.numbers() {
                        let segment = SegmentId { cell: self.cell.id, number };
                        if let Some(error) = state.segments.framing_failure(segment) {
                            bail!("framing segment {}: {error}", Short(number));
                        }
                    }
                }
                let mut ready_specs = 0usize;
                let mut ready_numbers = Vec::new();
                for spec in specs {
                    let max_num = spec.numbers().iter().copied().max();
                    if let Some(max_num) = max_num
                        && state
                            .segments
                            .framings()
                            .iter()
                            .any(|s| s.cell == self.cell.id && s.number <= max_num)
                    {
                        break;
                    }
                    ready_specs += 1;
                    ready_numbers.extend_from_slice(spec.numbers());
                }
                // Never split a local multi-segment continuation when only a partial prefix is
                // ready, and never acknowledge a leading `Continued` spec without its ending
                // `Coalesced` spec.
                if ready_specs < specs.len() {
                    let complete_nums = state.wal.complete_prefix(ready_numbers.len());
                    while ready_numbers.len() > complete_nums && ready_specs > 0 {
                        ready_specs -= 1;
                        let drop_n = specs[ready_specs].numbers().len();
                        ready_numbers.truncate(ready_numbers.len().saturating_sub(drop_n));
                    }
                    while ready_specs > 0 && matches!(specs[ready_specs - 1], AckSpec::Continued) {
                        ready_specs -= 1;
                    }
                }
                let worker_running = state.framing.running || state.framing.syncing;
                if ready_specs == 0 && !worker_running {
                    let last =
                        specs.iter().rev().find_map(|s| s.numbers().last().copied()).unwrap_or(0);
                    let err = deferred_err
                        .unwrap_or_else(|| anyhow!("deferred framing for segment {}", Short(last)));
                    return Err(err.context(format!("framing segment {}", Short(last))));
                }
                Ok((ready_specs, ready_numbers, worker_running))
            })?;
        if ready_specs == 0 {
            return Ok((0, worker_running));
        }
        if !ready_numbers.is_empty() {
            self.finish_acknowledged_specs(&specs[..ready_specs], &ready_numbers).await?;
        }
        Ok((ready_specs, worker_running))
    }

    async fn finish_acknowledged_specs(
        &self,
        specs: &[&AckSpec],
        numbers: &[u64],
    ) -> Result<(), Error> {
        let leaving = host_fs::blocking_async(|| {
            let mut start = self.start.with(Mutex::lock);
            let after = {
                let state = self.state()?;
                match state.wal.start_after(numbers) {
                    Some(after) => after,
                    None => bail!(
                        "segment {} is not the next of the write-ahead log",
                        Short(numbers[0])
                    ),
                }
            };
            let span = trace::Span::start("wal.start");
            span.run(|| start.write(&*self.dir, after).context("recording an acknowledgement"))?;
            let (leaving, raw, clear_punch) =
                {
                    let mut state = self.state()?;
                    let state = &mut *state;
                    let mut leaving = Vec::new();
                    for spec in specs {
                        match spec {
                            AckSpec::Continued => {}
                            AckSpec::Single { number, shifted, reencoded } => {
                                if let Some((seg, epoch)) = *shifted {
                                    state.wal.set_shifted(*number, seg, epoch);
                                }
                                let whole =
                                    state.wal.acknowledge(*number).expect("the first, as found");
                                for queued in &whole {
                                    state.release_kept(queued.last_commit);
                                }
                                for queued in whole {
                                    let key = self.paths.segment(
                                        self.cell,
                                        queued.bucket_segment,
                                        queued.bucket_epoch,
                                    );
                                    let own = queued.own_locations(self.cell, self.paths);
                                    let segment =
                                        SegmentId { cell: self.cell.id, number: queued.number };
                                    let was_reencoded = reencoded.as_ref().is_some_and(|flag| {
                                        flag.load(std::sync::atomic::Ordering::Acquire)
                                    });
                                    let at = (key.as_str(), !queued.restamped && !was_reencoded);
                                    leaving.extend(state.acknowledge(
                                        segment,
                                        at,
                                        &own,
                                        queued.data_len(),
                                    ));
                                }
                            }
                            AckSpec::Coalesced { numbers, overrides, own, elided_own, sizes } => {
                                let mut seg_ids = Vec::with_capacity(numbers.len());
                                for &number in numbers {
                                    let whole =
                                        state.wal.acknowledge(number).expect("the first, as found");
                                    for queued in whole {
                                        state.release_kept(queued.last_commit);
                                        seg_ids.push(SegmentId {
                                            cell: self.cell.id,
                                            number: queued.number,
                                        });
                                    }
                                }
                                leaving.extend(state.acknowledge_repacked(
                                    &seg_ids, overrides, own, elided_own, sizes,
                                ));
                            }
                        }
                    }
                    state.trim_kept(state.epoch);
                    let reaped = state.segments.reap().into_iter();
                    leaving.extend(reaped.map(|(number, key)| (segment_path(number), key)));
                    let raw = state.segments.raw(self.durability.with(Mutex::lock).local());
                    let clear_punch = self.acknowledge_punch(state, numbers, after);
                    (leaving, raw, clear_punch)
                };
            if clear_punch {
                self.remove_punch_tail();
            }
            self.remove_raw(raw);
            Ok::<_, Error>(leaving)
        })
        .await?;
        leave_async(&*self.dir, self.cache.as_deref(), leaving).await;
        self.let_logs_go(&mut *self.flushing.lock().await);
        Ok(())
    }

    /// Writes and syncs the WAL start file for `numbers` (whose framings are already durable) and
    /// releases their raw files, logs, and acknowledged segments into the cache.
    async fn finish_acknowledged_batch(&self, numbers: &[u64]) -> Result<(), Error> {
        // cladefs: writes and syncs the WAL start once for the batch, removes raw files and logs,
        // and moves acknowledged segments to the part cache off the bucket runtime's workers
        // (board 10824).
        let leaving = host_fs::blocking_async(|| {
            let mut start = self.start.with(Mutex::lock);
            let after = {
                let state = self.state()?;
                match state.wal.start_after(numbers) {
                    Some(after) => after,
                    None => bail!(
                        "segment {} is not the next of the write-ahead log",
                        Short(numbers[0])
                    ),
                }
            };
            // cladefs: failing, it leaves the record before it whole, which the cell goes on with:
            // the uploader tries again (TASK-539.12). Before, a full disk failed the cell here.
            // cladefs: in a span of its own, as a commit's upload waits for it (board 16616).
            let span = trace::Span::start("wal.start");
            span.run(|| start.write(&*self.dir, after).context("recording an acknowledgement"))?;
            let (leaving, raw, clear_punch) = {
                let mut state = self.state()?;
                let state = &mut *state;
                let mut leaving = Vec::new();
                for &number in numbers {
                    // cladefs: those whose acknowledgements are whole, of a commit spanning
                    // segments all once its last is acknowledged (`Queue::acknowledge`, TASK-338).
                    let whole = state.wal.acknowledge(number).expect("the first, as found");
                    for queued in &whole {
                        state.release_kept(queued.last_commit);
                    }
                    for queued in whole {
                        let key = self.paths.segment(
                            self.cell,
                            queued.bucket_segment,
                            queued.bucket_epoch,
                        );
                        let own = queued.own_locations(self.cell, self.paths);
                        let segment = SegmentId { cell: self.cell.id, number: queued.number };
                        let at = (key.as_str(), !queued.restamped);
                        leaving.extend(state.acknowledge(segment, at, &own, queued.data_len()));
                    }
                }
                state.trim_kept(state.epoch);
                // Those no extent's data is in here any more leave now.
                let reaped = state.segments.reap().into_iter();
                leaving.extend(reaped.map(|(number, key)| (segment_path(number), key)));
                // cladefs: and the raw files and logs of the segments framed whose commits are
                // durable, as those acknowledged are, which no flush may come to remove
                // (TASK-165.9).
                let raw = state.segments.raw(self.durability.with(Mutex::lock).local());
                let clear_punch = self.acknowledge_punch(state, numbers, after);
                (leaving, raw, clear_punch)
            };
            if clear_punch {
                self.remove_punch_tail();
            }
            self.remove_raw(raw);
            Ok::<_, Error>(leaving)
        })
        .await?;
        leave_async(&*self.dir, self.cache.as_deref(), leaving).await;
        // cladefs: the logs that went let go of at once, as no flush may follow (board 14305).
        self.let_logs_go(&mut *self.flushing.lock().await);
        Ok(())
    }
}
