// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Selecting closed WAL segments and preparing their upload bodies and acknowledgements.

use super::*;
use crate::File;
use crate::uploads::{Closed, ClosedOwn};
use bucket_cell::{Body, Objects};
use extent_device::ExtentId;
use extent_frame::segment::{Footer, Location};
use std::collections::BTreeMap;

// The group limit is fixed. The budget and BUGGIFY only reduce the chunk size
// within a repacked group, never the set of commits gathered together.
const COALESCE_SEGMENT_BYTES: u64 = 32 << 20;
const COALESCE_PACK_LIMIT: u64 = 32 << 20;

type ChunkRun = (ExtentId, usize, u64, u64);
type Prepared = (Objects, crate::cell::AckSpec, u64, bool, bool);

struct Selection<F> {
    groups: Vec<(Vec<Closed<F>>, bool)>,
    deferred_numbers: Vec<u64>,
    force_verbatim_cont: bool,
    deferred_retry: bool,
}

fn select_groups<F: File>(
    closed: Vec<Closed<F>>,
    mut force_verbatim_cont: bool,
    cover_punched: bool,
    punched_through: impl Fn(u64) -> Option<u64>,
    punched: impl Fn(u64) -> bool,
) -> Selection<F> {
    let mut deferred_retry = false;
    let seg_total_bytes = |s: &Closed<F>| -> u64 {
        s.data_len.saturating_add(s.own.iter().fold(0u64, |acc, o| acc.saturating_add(o.size)))
    };

    // Build complete tumbling groups over `closed`. If a trailing partial continuation or an
    // incomplete punched range cannot be submitted yet, leave it untaken for the next pass.
    let mut groups: Vec<(Vec<Closed<F>>, bool)> = Vec::new();
    let mut deferred_numbers: Vec<u64> = Vec::new();
    let mut iter = closed.into_iter().peekable();
    while let Some(first) = iter.next() {
        let mut group = vec![first];
        // Extend through any multi-segment continuation.
        while group.last().is_some_and(|s| s.footer.contents.continued.is_some()) {
            match iter.next() {
                Some(next) => group.push(next),
                None => break,
            }
        }
        let incomplete_continuation =
            group.last().is_some_and(|s| s.footer.contents.continued.is_some());
        if incomplete_continuation {
            if !groups.is_empty() {
                // Defer trailing partial continuation behind already-complete groups so
                // coalescing can absorb the whole commit once its ender arrives.
                deferred_numbers.extend(group.iter().map(|s| s.number));
                break;
            }
            // Leading partial continuation (e.g. a commit spanning > `IN_FLIGHT` segments):
            // submit verbatim so forward progress never deadlocks, and force the remaining
            // segments of this continuation onto the verbatim path too (High #9).
            force_verbatim_cont = true;
            groups.push((group, true));
            break;
        }
        if force_verbatim_cont {
            // This group finishes an earlier split continuation submitted verbatim: upload its
            // segments verbatim so `Queue::acknowledge` sees uniform `AckSpec::Single` entries
            // across the entire split commit (High #9).
            force_verbatim_cont = false;
            groups.push((group, true));
            continue;
        }
        let mut group_bytes: u64 = group.iter().map(seg_total_bytes).sum();
        let mut group_punched_through: u64 =
            group.iter().filter_map(|s| punched_through(s.number)).max().unwrap_or(0);
        let mut has_punched = group_punched_through > 0 || group.iter().any(|s| punched(s.number));
        // Coalesce subsequent complete segments into this tumbling group while:
        // - current tail has no `MakeVersion` cut, AND
        // - either we still must reach this group's `group_punched_through` OR total bytes
        //   (including own extents) stay within budget.
        while group.last().is_some_and(|s| s.footer.contents.versions.is_empty()) {
            let need_more_for_punch = cover_punched
                && has_punched
                && group_punched_through > 0
                && group.last().is_some_and(|s| s.last() < group_punched_through);
            let Some(next_peek) = iter.peek() else { break };
            if !cover_punched && has_punched {
                // Negative-rule test (`NoCoalesceCoversPunched`): stop before covering the
                // freeing commit so the violation is immediately observable.
                break;
            }
            if !need_more_for_punch
                && (punched_through(next_peek.number).is_some()
                    || punched(next_peek.number)
                    || group_bytes.saturating_add(seg_total_bytes(next_peek))
                        > COALESCE_SEGMENT_BYTES * 2)
            {
                break;
            }
            // Only pull in the next commit unit if it completes inside `iter`.
            let next = iter.next().unwrap();
            let mut unit = vec![next];
            while unit.last().is_some_and(|s| s.footer.contents.continued.is_some()) {
                match iter.next() {
                    Some(more) => unit.push(more),
                    None => break,
                }
            }
            if unit.last().is_some_and(|s| s.footer.contents.continued.is_some()) {
                deferred_numbers.extend(unit.iter().map(|s| s.number));
                break;
            }
            group_bytes = group_bytes.saturating_add(unit.iter().map(seg_total_bytes).sum::<u64>());
            for s in &unit {
                if let Some(pt) = punched_through(s.number) {
                    group_punched_through = group_punched_through.max(pt);
                    has_punched = true;
                } else if punched(s.number) {
                    has_punched = true;
                }
            }
            group.extend(unit);
        }
        // Never upload a punched segment without covering its freeing commit.
        if cover_punched
            && has_punched
            && group_punched_through > 0
            && group.last().is_some_and(|s| s.last() < group_punched_through)
        {
            deferred_numbers.extend(group.iter().map(|s| s.number));
            deferred_retry = true;
            break;
        }
        groups.push((group, false));
    }
    Selection { groups, deferred_numbers, force_verbatim_cont, deferred_retry }
}

#[derive(Default)]
struct Folded {
    sealed_runs: BTreeMap<ExtentId, (usize, u64, u64)>,
    run_order: Vec<ExtentId>,
    sealed_own: BTreeMap<ExtentId, (usize, usize, u64, u64)>,
    own_order: Vec<ExtentId>,
    all_frees: Vec<ExtentId>,
    elided_runs: usize,
    elided_own: Vec<ExtentId>,
    final_root: Option<Vec<u8>>,
    final_capacity: Option<u64>,
    max_next_sequence: u64,
}

fn fold<F>(cell_id: CellId, group: &[Closed<F>]) -> Folded {
    // Fold seals + frees across the tumbling group in pure metadata.
    let mut folded = Folded::default();
    for (seg_idx, seg) in group.iter().enumerate() {
        for &(ext, off, len) in seg.footer.contents.runs() {
            folded.sealed_runs.insert(ext, (seg_idx, off, len));
            folded.run_order.push(ext);
        }
        for (own_idx, &(seq, len)) in seg.footer.contents.own.iter().enumerate() {
            let ext = ExtentId::new(cell_id.id, seq);
            folded.sealed_own.insert(ext, (seg_idx, own_idx, seq, len));
            folded.own_order.push(ext);
        }
        for &freed in &seg.footer.contents.frees {
            folded.all_frees.push(freed);
            if folded.sealed_runs.remove(&freed).is_some() {
                folded.elided_runs += 1;
            }
            if folded.sealed_own.remove(&freed).is_some() {
                folded.elided_own.push(freed);
            }
        }
        if seg.footer.contents.root.is_some() {
            folded.final_root.clone_from(&seg.footer.contents.root);
        }
        if seg.footer.contents.capacity.is_some() {
            folded.final_capacity = seg.footer.contents.capacity;
        }
        folded.max_next_sequence = folded.max_next_sequence.max(seg.footer.contents.next_sequence);
    }
    folded
}

/// Re-encodes an authenticated in-memory `Encryption::Sectors` segment object into Zstd-compressed
/// `Encryption::Encrypted` when its payload compresses (same `framing::Look` heuristic as
/// `frame_segment`), returning `(bytes, did_reencode)` — with `(object, false)` when it is already
/// compressed, incompressible, or compression does not shrink it (board 19224).
///
/// Runs inside `dense()`'s lazy governed `Body` closure so the segment file is read from local
/// disk at most once, under `writer.budget()`, and handles `force_verbatim` / continuation
/// segments uniformly without changing the segment key, footer, or extent offsets.
fn maybe_compress_sectors(
    object: Vec<u8>,
    keys: &dyn extent_frame::Keys,
    encrypting: (&extent_keys::Secret, extent_frame::KeyId),
) -> std::io::Result<(Vec<u8>, bool)> {
    let parts = extent_frame::Parts::of(&object, keys).map_err(std::io::Error::other)?;
    if !matches!(parts.frame.encryption, extent_frame::Encryption::Sectors { .. })
        || parts.frame.data_len == 0
    {
        return Ok((object, false));
    }
    let footer_range = parts.frame.footer();
    let f_start = usize::try_from(footer_range.start).map_err(std::io::Error::other)?;
    let f_end = usize::try_from(footer_range.end).map_err(std::io::Error::other)?;
    let footer_slice = object.get(f_start..f_end).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "footer past object end")
    })?;
    let raw_footer = parts.check_footer(footer_slice).map_err(std::io::Error::other)?;
    let num_parts = parts.frame.parts();
    let mut part_packer = extent_frame::PartPacker::new();
    let mut look = crate::framing::Look::default();
    let mut part_buf = Vec::with_capacity(
        usize::try_from(parts.frame.data_len.min(extent_frame::PART)).expect("PART fits in usize"),
    );
    let open_part = |idx: u64, buf: &mut Vec<u8>| -> std::io::Result<()> {
        let part = parts.part(idx).map_err(std::io::Error::other)?;
        let start = usize::try_from(part.stored.offset).map_err(std::io::Error::other)?;
        let len = usize::try_from(part.stored.len).map_err(std::io::Error::other)?;
        let end = start.checked_add(len).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "part offset overflow")
        })?;
        let slice = object.get(start..end).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "part past object end")
        })?;
        buf.clear();
        buf.extend_from_slice(slice);
        let checked = part.stored.check_mut(buf).map_err(std::io::Error::other)?;
        part.open(checked).map_err(std::io::Error::other)?;
        Ok(())
    };
    for idx in 0..num_parts {
        open_part(idx, &mut part_buf)?;
        look = look.plus(crate::framing::Look::at(&part_buf, &mut part_packer));
    }
    if look.saves_little() {
        return Ok((object, false));
    }
    let mut packer = extent_frame::Packer::new(encrypting);
    // Preallocate to `object.len()` so `out` never reallocates by doubling past `budget_len`.
    let mut out = Vec::with_capacity(object.len());
    for idx in 0..num_parts {
        open_part(idx, &mut part_buf)?;
        let packed = part_packer.pack(idx, &part_buf, packer.key());
        packer.push_part(&mut out, &part_buf, &packed);
        if out.len() >= object.len() {
            return Ok((object, false));
        }
    }
    out.extend_from_slice(&packer.finish(raw_footer));
    if out.len() < object.len() { Ok((out, true)) } else { Ok((object, false)) }
}

fn own_body(reader: ClosedOwn, stop_token: Option<std::sync::Weak<RunningUploader>>) -> Body {
    Body::new_async(reader.size, move || {
        let reader = reader.clone();
        let stop_token = stop_token.clone();
        async move {
            let _running = hold_running_for_body(&stop_token)?;
            host_fs::blocking_async(|| reader.bytes()).await
        }
    })
}

fn chunk_runs(chunk: &[ChunkRun], mut next_sequence: u64) -> (Vec<(ExtentId, u64, u64)>, u64, u64) {
    let mut offset = 0u64;
    let mut runs = Vec::with_capacity(chunk.len());
    for &(ext, _, _, len) in chunk {
        runs.push((ext, offset, len));
        offset = offset.saturating_add(len);
        next_sequence = next_sequence.max(ext.sequence.saturating_add(1));
    }
    (runs, offset, next_sequence)
}

fn record_runs(
    overrides: &mut std::collections::HashMap<ExtentId, Location>,
    footer: &Footer,
    seg_key: &str,
) {
    let key_arc: Arc<str> = Arc::from(seg_key);
    for &(ext, off, len) in footer.contents.runs() {
        overrides.insert(
            ext,
            extent_frame::segment::Location { key: Arc::clone(&key_arc), offset: off, len },
        );
    }
}

struct Batch<'a> {
    cell_id: CellId,
    writer_epoch: u64,
    paths: layout::Paths,
    cache: &'a Option<Arc<Cache>>,
    cross_device_cache: bool,
    next_seg: u64,
    data: u64,
    prepared: Vec<Prepared>,
}

impl<D: Dir, B: bucket_cell::Bucket> Shared<D, B> {
    /// Adds the segments of the cell's write-ahead log whose commits are durable to the writer, to
    /// be uploaded as they are, after those uploading (`in_flight`), as many as may upload at once
    /// with them: the rest stay in the cell, unread, until those are uploaded. If `close`, the
    /// cell closes its open segment first if fewer wait: for a commit waiting for its upload, a
    /// fork, the interval up, or the uploader stopping; for no other, as the commits no one waits
    /// for wait in it for those, rather than each go in a segment of its own (TASK-92.15).
    /// cladefs: if not `urgent`, the interval's, the open segment the guest is filling stays open
    /// for its next commit, up to `Options::filling_wait` (TASK-92.41).
    pub(super) async fn gather(
        &self,
        writer: &Arc<Writer<B>>,
        in_flight: &mut InFlight,
        (close, urgent): (bool, bool),
    ) -> Result<Gathered, Failure> {
        // Restores any WAL segments taken from `cell` if a later step in `gather` fails (or is
        // cancelled) before handing them to `writer` (board 15015, review 245).
        struct UntakeOnDrop<'a, D: Dir> {
            cell: &'a LocalCell<D>,
            numbers: Vec<u64>,
        }
        impl<D: Dir> Drop for UntakeOnDrop<'_, D> {
            fn drop(&mut self) {
                if !self.numbers.is_empty() {
                    self.cell.untake_closed(&self.numbers);
                }
            }
        }

        failing!("upload::gather");
        let cell = self.cell();
        let mut untake = UntakeOnDrop { cell, numbers: Vec::new() };
        let room = in_flight.room();
        // What a waiter wants is durable; then closed, if fewer segments wait than may upload, and
        // what the closing closed durable too. Skip when nothing is pending so the uploader's
        // startup probe (`upload_closed = true`) does not immediately settle a freshly restored
        // fork's deferred durability (board 7420). If flushing a newer commit fails transiently,
        // still try taking any already-durable earlier WAL prefix first so uploads can release
        // local storage before retrying the flush (review 257 #1405).
        let mut flush_err: Option<Failure> = None;
        let pre_flush_res: Option<Result<(), anyhow::Error>> =
            if cell.flush_pending() { Some(cell.flush().await) } else { None };
        if let Some(Err(err)) = pre_flush_res {
            if transient_resource(&err) || is_eio(&err) {
                flush_err = Some(err.into());
            } else {
                return Err(err.into());
            }
        }
        // Take ready segments without blocking inside `wait_for_writings` so the uploader run loop
        // keeps polling in-flight uploads and acknowledgements while a background framer retries
        // transient disk errors (review 250 #1343, review 255 #1389).
        let crate::cell::ClosedForUpload {
            mut closed,
            mut waiting_for_background_framer,
            mut deferred_retry,
        } = cell.take_closed_or_pending(room).await?;
        if let Some(err) = flush_err {
            if closed.is_empty() {
                return Err(err);
            }
            log::warn!(
                "cladefs: deferring flush error for cell {} while uploading {} already-durable \
                 WAL segment(s): {err}",
                cell.description().cell,
                closed.len()
            );
            deferred_retry = true;
        }
        untake.numbers.extend(closed.iter().map(|seg| seg.number));
        let mut closing =
            close && closed.len() < room && !waiting_for_background_framer && !deferred_retry;
        if closing {
            let waited = {
                let progress = self.progress();
                // A clock gone back: nothing waited yet.
                let oldest = progress.seen.front().and_then(|(_, seen)| seen.elapsed().ok());
                oldest.is_some_and(|waited| waited >= self.options.filling_wait)
            };
            // cladefs: kick closing the open segment without blocking on its background framer
            // (TASK-384, review 250 #1343). If we already hold a ready WAL prefix and rotating
            // the open segment fails with a transient OS error (e.g. ENOSPC creating the next
            // raw segment), keep and submit the ready prefix rather than unwinding it so older
            // segments can upload and free local storage (review 256 #1400).
            let rotated = async {
                let closed_now = match urgent || waited {
                    true => {
                        let _closed: bool = cell.start_close_for_upload(false).await?;
                        true
                    }
                    false => cell.start_close_for_upload(true).await?,
                };
                cell.flush().await?;
                let more_ready = cell.take_closed_or_pending(room - closed.len()).await?;
                Ok::<_, anyhow::Error>((closed_now, more_ready))
            }
            .await;
            match rotated {
                Ok((closed_now, more_ready)) => {
                    closing = closed_now;
                    untake.numbers.extend(more_ready.closed.iter().map(|seg| seg.number));
                    closed.extend(more_ready.closed);
                    waiting_for_background_framer = more_ready.waiting_for_background_framer;
                    deferred_retry |= more_ready.deferred_retry;
                }
                Err(err) if !closed.is_empty() && (transient_resource(&err) || is_eio(&err)) => {
                    log::warn!(
                        "cladefs: deferring segment rotation for cell {} while uploading {} \
                         ready WAL segment(s): {err:#}",
                        cell.description().cell,
                        closed.len()
                    );
                    closing = false;
                    deferred_retry = true;
                }
                Err(err) => return Err(err.into()),
            }
        }
        // Complete all fallible local file sizing before mutating `writer`'s segment chain so a
        // transient local error never leaves a half-admitted prefix in `writer` (review 245).
        // Partition `closed` into tumbling upload groups (board 17309):
        // - Never split a multi-segment continuation (`continued.is_some()`).
        // - Always stop a group at a `MakeVersion` cut (`!versions.is_empty()`).
        // - When any segment has punched dead 1 MiB parts (v21 `local-punch`, board 17310), extend
        //   the group at least through that group's per-segment `segment_punched_through`
        //   watermark (deferring cleanly if `closed` has not yet reached it).
        // - Single-segment dense groups with no elided or punched extents (or segments finishing a
        //   split verbatim continuation) take the zero-copy verbatim fast path (restamping
        //   `footer.segment` AND recomputing `own` keys from the stamped footer if an earlier
        //   coalesced group shifted `in_flight.next_bucket_segment`).
        // - Multi-segment or sparse/punched groups fold seals + frees in pure metadata and create
        //   lazy `Body` closures so `Writer::upload` acquires `writer.budget()` BEFORE reading or
        //   framing any surviving extent bytes, seeding NVMe `part-cache` without cloning.
        // Under MadSim BUGGIFY, drop the repacked chunk limit to 32 KiB so small simulation
        // bursts exercise multi-segment `Continued` + ending `Coalesced` upload groups.
        let budget_chunk_cap = (writer.budget().limits().bytes / 3).max(64 << 10);
        let coalesce_segment_bytes = if upload_site(5695, 0.25) {
            32 << 10
        } else {
            COALESCE_SEGMENT_BYTES.min(budget_chunk_cap)
        };
        let cover_punched = bucket_cell::rules().wal_coalesce_covers_punched;

        let cell_id = writer.cell();
        let writer_epoch = writer.epoch();
        let paths = writer.framing().paths;
        let cache = self.options.cache.clone();
        let cross_device_cache = cache.as_ref().is_some_and(|c| {
            let cell_dev = cell.dir().disk().and_then(|d| d.dev());
            c.allows_cross_device() && !cell_dev.is_some_and(|dev| c.has_disk(dev))
        });
        let Selection { groups, deferred_numbers, force_verbatim_cont, deferred_retry: retry } =
            select_groups(
                closed,
                in_flight.verbatim_continuation,
                cover_punched,
                |number| cell.segment_punched_through(number),
                |number| cell.is_segment_punched(number),
            );
        deferred_retry |= retry;
        if !deferred_numbers.is_empty() {
            cell.untake_closed(&deferred_numbers);
            untake.numbers.retain(|n| !deferred_numbers.contains(n));
        }

        let mut batch = Batch {
            cell_id,
            writer_epoch,
            paths,
            cache: &cache,
            cross_device_cache,
            next_seg: in_flight.next_bucket_segment,
            data: 0,
            prepared: Vec::new(),
        };
        for (group, force_verbatim) in groups {
            let group_numbers: Vec<u64> = group.iter().map(|s| s.number).collect();
            let any_punched = group.iter().any(|s| cell.is_segment_punched(s.number));
            let is_complete_commit =
                group.last().is_some_and(|s| s.footer.contents.continued.is_none());

            let folded = fold(cell_id, &group);
            let surviving_bytes: u64 = folded.sealed_runs.values().map(|&(_, _, len)| len).sum();
            let total_raw_data: u64 = group.iter().map(|s| s.data_len).sum();
            // Also detect intra-segment overwrites already elided from `footer.contents.extents`
            // by `Window::try_fold` while the segment was still open: when the framed file holds
            // >= 25% dead bytes (and >= 64 KiB wasted), repack to upload only live runs (board 17309).
            let dead_min = if upload_site(5880, 0.25) { 4 << 10 } else { 64 << 10 };
            let dead_intra_segment = total_raw_data.saturating_sub(surviving_bytes) >= dead_min
                && surviving_bytes.saturating_mul(4) <= total_raw_data.saturating_mul(3);
            let must_repack = any_punched
                || folded.elided_runs > 0
                || !folded.elided_own.is_empty()
                || dead_intra_segment;
            let want_repack = !force_verbatim
                && is_complete_commit
                && (must_repack || (group.len() >= 2 && surviving_bytes <= COALESCE_PACK_LIMIT));

            if !want_repack {
                self.dense(writer, &mut batch, group).await?;
            } else {
                self.repack(
                    writer,
                    &mut batch,
                    group,
                    group_numbers,
                    folded,
                    coalesce_segment_bytes,
                )?;
            }
        }
        // All fallible local work succeeded; hand segments to `writer` and disarm rollback.
        bucket_cell::buggify::maybe_yield("upload::coalesce_before_submit").await;
        untake.numbers.clear();
        let Batch { next_seg, prepared, data, .. } = batch;
        in_flight.next_bucket_segment = next_seg;
        in_flight.verbatim_continuation = force_verbatim_cont;
        let mut segments = Vec::with_capacity(prepared.len());
        let mut freed = None;
        for (objects, spec, tag, continues, frees) in prepared {
            let segment = writer.add_segment(objects)?;
            if frees {
                freed = Some(segment);
            }
            segments.push(Uploading { segment, spec, tag, continues });
        }
        let took = !segments.is_empty();
        in_flight.upload(writer, &self.spawn, &self.stop_token, segments);
        Ok(Gathered {
            took,
            data,
            closed: closing,
            freed,
            waiting_for_framing: waiting_for_background_framer,
            deferred_retry,
        })
    }

    async fn dense(
        &self,
        writer: &Writer<B>,
        batch: &mut Batch<'_>,
        group: Vec<Closed<D::File>>,
    ) -> Result<(), Failure> {
        let Batch { cell_id, writer_epoch, paths, cache, cross_device_cache, .. } = *batch;
        let local_punch_enabled = self.cell().local_punch_enabled();
        let zstd_enabled = extent_frame::zstd_level() != 0;
        // Dense fast path: upload each segment directly with zero extent repacking.
        for mut closed in group {
            let (number, tag) = (closed.number, closed.tag());
            let continues = closed.footer.contents.continued.is_some();
            let frees = !closed.footer.contents.frees.is_empty();
            let shifted =
                if closed.footer.segment != batch.next_seg || closed.footer.epoch != writer_epoch {
                    closed.footer.segment = batch.next_seg;
                    closed.footer.epoch = writer_epoch;
                    closed.restamped = true;
                    Some((batch.next_seg, writer_epoch))
                } else {
                    None
                };
            let seg_key = paths.segment(cell_id, batch.next_seg, writer_epoch);
            batch.next_seg += 1;
            // Derive own-extent keys from the FINAL stamped footer so renumbered dense
            // segments never retain stale pre-shift segment numbers in `own.key` (High #10).
            let own_keys: Vec<String> =
                closed.footer.own(paths).map(|(_, loc)| loc.key.to_string()).collect();
            if own_keys.len() != closed.own.len() {
                return Err(Failure::msg(format!(
                    "segment {} own extent count {} != stamped footer {}",
                    closed.number,
                    closed.own.len(),
                    own_keys.len(),
                )));
            }
            let stop_token = self.stop_token.get().cloned();
            let (own, size) = host_fs::blocking_async(|| -> Result<_, Failure> {
                let own = closed
                    .own
                    .iter()
                    .zip(own_keys)
                    .map(|(own, key)| {
                        let reader = own.clone();
                        let stop_token = stop_token.clone();
                        let body = own_body(reader, stop_token);
                        Ok((key, body))
                    })
                    .collect::<Result<_, Failure>>()?;
                let size = closed.file.size().map_err(|err| Failure::local(err, "a segment"))?;
                Ok((own, size))
            })
            .await?;
            let (footer, data_len) = (closed.footer.clone(), closed.data_len);
            batch.data = batch.data.saturating_add(data_len);
            let maybe_compress =
                local_punch_enabled && zstd_enabled && closed.unchecked_sectors && data_len > 0;
            let compress_key = if maybe_compress {
                Some(writer.keys().try_encrypting().map_err(Failure::from)?)
            } else {
                None
            };
            // Reserve peak RAM when `maybe_compress_sectors` may hold the raw object, one 1 MiB
            // part scratch buffer, and the compressed output simultaneously (board 19224).
            let budget_len = if maybe_compress {
                size.saturating_mul(2).saturating_add(extent_frame::PART.saturating_mul(2))
            } else {
                size
            };
            let reencoded =
                maybe_compress.then(|| Arc::new(std::sync::atomic::AtomicBool::new(false)));
            let base_need_seed = cross_device_cache || shifted.is_some() || closed.restamped;
            let seed_cache = if base_need_seed || maybe_compress { cache.clone() } else { None };
            let closed = Arc::new(closed);
            let reencoded_body = reencoded.clone();
            let body = Body::new_async(budget_len, move || {
                let closed = Arc::clone(&closed);
                let seed_cache = seed_cache.clone();
                let seg_key = seg_key.clone();
                let stop_token = stop_token.clone();
                let compress_key = compress_key.clone();
                let reencoded_body = reencoded_body.clone();
                async move {
                    let _running = hold_running_for_body(&stop_token)?;
                    let (bytes, did_reencode) = host_fs::blocking_async(move || {
                        let object = closed.bytes()?;
                        if let Some((secret, key_id)) = compress_key {
                            maybe_compress_sectors(
                                object,
                                &closed.keys.of(cell_id.id),
                                (&*secret, key_id),
                            )
                        } else {
                            Ok((object, false))
                        }
                    })
                    .await?;
                    if let Some(flag) = &reencoded_body {
                        flag.store(did_reencode, std::sync::atomic::Ordering::Release);
                    }
                    if (base_need_seed || did_reencode)
                        && let Some(cache) = &seed_cache
                        && let Err(err) = cache.keep_framed_object(&seg_key, &bytes).await
                    {
                        log::debug!("cladefs: seeding part-cache for {seg_key}: {err}");
                    }
                    Ok(bytes)
                }
            });
            batch.prepared.push((
                Objects { footer, segment: body, own, data_len },
                crate::cell::AckSpec::Single { number, shifted, reencoded },
                tag,
                continues,
                frees,
            ));
        }
        Ok(())
    }

    fn repack(
        &self,
        writer: &Writer<B>,
        batch: &mut Batch<'_>,
        group: Vec<Closed<D::File>>,
        group_numbers: Vec<u64>,
        folded: Folded,
        coalesce_segment_bytes: u64,
    ) -> Result<(), Failure> {
        let Batch { cell_id, writer_epoch, paths, cache, .. } = *batch;
        let Folded {
            sealed_runs,
            run_order,
            sealed_own,
            own_order,
            all_frees,
            elided_own,
            final_root,
            final_capacity,
            max_next_sequence,
            ..
        } = folded;
        // Coalesced repack path: build `Continued` + ending `Footer`s in pure metadata and
        // attach lazy `Body` closures so `Writer::upload` acquires `writer.budget()`
        // BEFORE reading or framing any surviving extent or own-extent bytes (boards
        // 17309, High #11).
        let last_tag = group.last().expect("non-empty group").tag();
        let versions = group.last().expect("non-empty group").footer.contents.versions.clone();
        let (enc_secret, enc_key_id) = writer.keys().try_encrypting().map_err(Failure::from)?;
        let framing = writer.framing();

        // Partition surviving extent metadata (ZERO payload reads yet!) into bounded chunks.
        let mut chunks: Vec<Vec<ChunkRun>> = Vec::new();
        let mut cur_chunk: Vec<ChunkRun> = Vec::new();
        let mut cur_bytes: u64 = 0;
        for ext in &run_order {
            let Some(&(seg_idx, offset, len)) = sealed_runs.get(ext) else {
                continue;
            };
            if !cur_chunk.is_empty() && cur_bytes.saturating_add(len) > coalesce_segment_bytes {
                chunks.push(std::mem::take(&mut cur_chunk));
                cur_bytes = 0;
            }
            cur_bytes = cur_bytes.saturating_add(len);
            cur_chunk.push((*ext, seg_idx, offset, len));
        }
        let final_chunk = cur_chunk;

        let group_files: Arc<Vec<Arc<D::File>>> =
            Arc::new(group.iter().map(|s| Arc::clone(&s.file)).collect());
        let group_numbers_arc: Arc<Vec<u64>> = Arc::new(group_numbers.clone());
        let group_keys = Arc::clone(&group[0].keys);

        // Collect surviving own-extent metadata + lazy readers (ZERO disk reads yet!).
        let mut surviving_own_meta: Vec<(u64, u64)> = Vec::with_capacity(sealed_own.len());
        let mut surviving_own_readers: Vec<crate::uploads::ClosedOwn> =
            Vec::with_capacity(sealed_own.len());
        for ext in &own_order {
            let Some(&(seg_idx, own_idx, seq, logical_len)) = sealed_own.get(ext) else {
                continue;
            };
            surviving_own_meta.push((seq, logical_len));
            surviving_own_readers.push(group[seg_idx].own[own_idx].clone());
        }

        let group_footers: Arc<Vec<extent_frame::segment::Footer>> =
            Arc::new(group.iter().map(|s| s.footer.clone()).collect());

        // Helper to build a lazy governed `Body` that reads ONLY one chunk's surviving
        // runs (streaming 1 decoded 1 MiB part at a time with full HMAC-SHA256
        // verification + authenticated footer match; C2, H5), frames the segment, and seeds
        // `part-cache` by reference without cloning.
        let make_repack_body = |chunk_plan: Vec<ChunkRun>,
                                footer: Footer,
                                data_len: u64,
                                seg_key: String| {
            let files = Arc::clone(&group_files);
            let seg_nums = Arc::clone(&group_numbers_arc);
            let expected_footers = Arc::clone(&group_footers);
            let ring = Arc::clone(&group_keys);
            let secret = Arc::clone(&enc_secret);
            let seed_cache = cache.clone();
            let format = framing.format;
            let stop_token = self.stop_token.get().cloned();
            // Reserve full peak RAM without pre-budget allocation (H5):
            // - allocation-free upper bound on `Footer::encode` (256B fixed headers/lens +
            //   exact per-entry bincode bounds) × 4 for concurrent footer clone, serialized
            //   footer, framing tail, and final output;
            // - `3 * data_len` for plaintext `payload` + `Packer` Vec-doubling output;
            // - `2 * PART` for simultaneous aligned stored part + decoded copy in
            //   `framed::read_closed_run`;
            // - Never clamp below true peak (`Budget::admit` admits oversized single bodies
            //   exclusively when `requests == 0` while charging their full bytes).
            let c = &footer.contents;
            let cont_extents = c.continued.as_ref().map_or(0usize, |ct| ct.extents.len());
            let footer_bytes = 256u64
                .saturating_add((c.commits.len() as u64).saturating_mul(8))
                .saturating_add((c.extents.len() as u64).saturating_mul(32))
                .saturating_add((c.own.len() as u64).saturating_mul(16))
                .saturating_add((c.frees.len() as u64).saturating_mul(16))
                .saturating_add(c.root.as_ref().map_or(0, |r| r.len() as u64))
                .saturating_add((c.versions.len() as u64).saturating_mul(16))
                .saturating_add((cont_extents as u64).saturating_mul(32));
            let part_working =
                if chunk_plan.is_empty() { 0 } else { extent_frame::PART.saturating_mul(2) };
            let budget_len = data_len
                .saturating_mul(3)
                .saturating_add(footer_bytes.saturating_mul(4))
                .saturating_add(part_working)
                .saturating_add(64 << 10);
            Body::new_async(budget_len, move || {
                let ring = Arc::clone(&ring);
                let files = Arc::clone(&files);
                let seg_nums = Arc::clone(&seg_nums);
                let expected_footers = Arc::clone(&expected_footers);
                let chunk_plan = chunk_plan.clone();
                let footer = footer.clone();
                let secret = Arc::clone(&secret);
                let seed_cache = seed_cache.clone();
                let seg_key = seg_key.clone();
                let stop_token = stop_token.clone();
                async move {
                    let _running = hold_running_for_body(&stop_token)?;
                    let encoded = host_fs::blocking_async(move || {
                        let ring_view = ring.of(cell_id.id);
                        let mut seg_parts: Vec<Option<extent_frame::Parts>> =
                            (0..files.len()).map(|_| None).collect();
                        let mut last_part: Option<(usize, u64, Vec<u8>)> = None;
                        let cap = usize::try_from(data_len).map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "repacked segment exceeds usize",
                            )
                        })?;
                        let mut payload = Vec::with_capacity(cap);
                        for &(_, seg_idx, offset, len) in &chunk_plan {
                            if seg_parts[seg_idx].is_none() {
                                let Some((parts, raw_footer)) =
                                    crate::framed::read_frame(&*files[seg_idx], &ring_view)
                                        .map_err(std::io::Error::other)?
                                else {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        format!(
                                            "segment {} framed tail unreadable during coalescing",
                                            seg_nums[seg_idx]
                                        ),
                                    ));
                                };
                                let authenticated =
                                    crate::segments::segment_footer(&raw_footer)
                                        .map_err(std::io::Error::other)?;
                                // `Wal::rebase` (`Chain::try_close`) restamps `(epoch, segment)`
                                // and floors `contents.next_sequence` after crash recovery
                                // without rewriting immutable local framed files, while
                                // preserving `cell` and all other `contents` fields verbatim.
                                let expected = &expected_footers[seg_idx];
                                let matches_expected =
                                    authenticated.as_ref().is_some_and(|f| {
                                        f.cell == expected.cell
                                            && f.contents.commits == expected.contents.commits
                                            && f.contents.extents == expected.contents.extents
                                            && f.contents.own == expected.contents.own
                                            && f.contents.frees == expected.contents.frees
                                            && f.contents.root == expected.contents.root
                                            && f.contents.capacity == expected.contents.capacity
                                            && f.contents.continued
                                                == expected.contents.continued
                                            && f.contents.versions == expected.contents.versions
                                            && f.contents.next_sequence
                                                <= expected.contents.next_sequence
                                            && f.validate_runs_within(parts.frame.data_len)
                                                .is_ok()
                                    });
                                if !matches_expected {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        format!(
                                            "segment {} authenticated footer mismatch during coalescing",
                                            seg_nums[seg_idx]
                                        ),
                                    ));
                                }
                                seg_parts[seg_idx] = Some(parts);
                            }
                            let parts = seg_parts[seg_idx].as_ref().unwrap();
                            let bytes = crate::framed::read_closed_run(
                                &files[seg_idx],
                                parts,
                                offset,
                                len,
                                seg_idx,
                                &mut last_part,
                            )
                            .map_err(std::io::Error::other)?;
                            payload.extend_from_slice(&bytes);
                        }
                        drop(last_part);
                        Ok(bucket_cell::layout::Segment {
                            data: payload,
                            footer: footer.clone(),
                        }
                        .encode_as((&*secret, enc_key_id), format))
                    })
                    .await?;
                    if let Some(cache) = &seed_cache
                        && let Err(err) = cache.keep_framed_object(&seg_key, &encoded).await
                    {
                        log::debug!("cladefs: seeding part-cache for {seg_key}: {err}");
                    }
                    Ok(encoded)
                }
            })
        };

        let mut chain = Chain::new(cell_id, writer_epoch, batch.next_seg, max_next_sequence);
        let mut overrides: std::collections::HashMap<
            extent_device::ExtentId,
            extent_frame::segment::Location,
        > = std::collections::HashMap::new();
        let mut sizes: Vec<(String, u64)> = Vec::new();

        for chunk in chunks {
            let (runs, chunk_data_len, chunk_next_seq) = chunk_runs(&chunk, 0);
            let contents = extent_frame::segment::Contents {
                next_sequence: chunk_next_seq,
                continued: Some(extent_frame::segment::Continued {
                    commit: last_tag,
                    extents: runs,
                }),
                ..Default::default()
            };
            let footer = chain.close(contents);
            let seg_key = paths.segment(cell_id, footer.segment, writer_epoch);
            record_runs(&mut overrides, &footer, &seg_key);
            sizes.push((seg_key.clone(), chunk_data_len));
            batch.data = batch.data.saturating_add(chunk_data_len);
            let body = make_repack_body(chunk, footer.clone(), chunk_data_len, seg_key);
            let objects =
                Objects { footer, segment: body, own: Vec::new(), data_len: chunk_data_len };
            batch.prepared.push((objects, crate::cell::AckSpec::Continued, last_tag, true, false));
        }

        let has_frees = !all_frees.is_empty();
        let (final_runs, final_data_len, final_next_seq) =
            chunk_runs(&final_chunk, max_next_sequence);
        let final_contents = extent_frame::segment::Contents {
            commits: vec![last_tag],
            extents: final_runs,
            own: surviving_own_meta,
            frees: all_frees,
            root: final_root,
            capacity: final_capacity,
            next_sequence: final_next_seq,
            versions,
            continued: None,
        };
        let footer = chain.close(final_contents);
        let seg_key = paths.segment(cell_id, footer.segment, writer_epoch);
        record_runs(&mut overrides, &footer, &seg_key);
        let own_locs: Vec<(extent_device::ExtentId, extent_frame::segment::Location)> =
            footer.own(paths).collect();
        let own_stop_token = self.stop_token.get().cloned();
        let own_bodies: Vec<(String, Body)> = own_locs
            .iter()
            .zip(surviving_own_readers)
            .map(|((_, loc), reader)| {
                let body = own_body(reader, own_stop_token.clone());
                (loc.key.to_string(), body)
            })
            .collect();
        sizes.push((seg_key.clone(), final_data_len));
        batch.data = batch.data.saturating_add(final_data_len);
        let body = make_repack_body(final_chunk, footer.clone(), final_data_len, seg_key);
        let objects = Objects { footer, segment: body, own: own_bodies, data_len: final_data_len };
        batch.next_seg = chain.next_segment();
        batch.prepared.push((
            objects,
            crate::cell::AckSpec::Coalesced {
                numbers: group_numbers,
                overrides,
                own: own_locs,
                elided_own,
                sizes,
            },
            last_tag,
            false,
            has_frees,
        ));
        Ok(())
    }
}
