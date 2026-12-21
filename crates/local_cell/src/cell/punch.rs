// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Read pins, local punch planning, recovery and acknowledgement.

use super::*;

/// Maximum segment span (`f_idx - s_idx + 1 <= MAX_PUNCH_SPAN_SEGMENTS`) across which v21
/// local hole-punching may punch a dead 1 MiB part in segment `S` based on a free in segment `F`.
/// Strictly bounded below the uploader's `IN_FLIGHT` (32) window so the coalescer can always
/// gather `[S ..= F]` in a single pass without deadlocking (High #8).
const MAX_PUNCH_SPAN_SEGMENTS: usize = 16;

/// In-memory mirror of `<cell_dir>/local-punch` (`crate::layout::LocalPunchTail`, v21, board
/// 17310).
#[derive(Default)]
pub(super) struct LocalPunchState {
    punched_through_commit: u64,
    /// Exact minimum commit epoch each punched local segment must cover atomically when
    /// coalesced, derived from authenticated segment footers so independent punched ranges (e.g.
    /// separated by a `MakeVersion` cut or spanning > 32 segments) never block one another.
    punched_through_by_seg: BTreeMap<u64, u64>,
    punched_extents: BTreeSet<ExtentId>,
    punched_segments: BTreeSet<u64>,
    /// Whole-part byte ranges whose `FALLOC_FL_PUNCH_HOLE` failed transiently or was deferred by
    /// a read pin; retried on the next wake so transient errors never disable reclamation.
    pending_reclaim: BTreeSet<(u64, u64, u64)>,
    /// Highest `local_durable` already scanned by `punch_dead_local_segments`.
    last_scanned_durable: u64,
}

/// Active read pins per ephemeral segment number, shared across all openings of a cell directory
/// so recovery after reopen never punches a segment still held by an outstanding reader or
/// [`LocatedParts`] (board 15828, review 477 #3012).
#[derive(Default)]
pub struct PunchPins {
    active: Mutex<BTreeMap<u64, usize>>,
}

impl PunchPins {
    pub(crate) fn is_pinned(&self, segment: u64) -> bool {
        self.active.lock().unwrap().get(&segment).copied().unwrap_or(0) > 0
    }

    fn pin(&self, segment: u64) {
        *self.active.lock().unwrap().entry(segment).or_default() += 1;
    }

    fn unpin(&self, segment: u64) {
        let mut active = self.active.lock().unwrap();
        if let Some(count) = active.get_mut(&segment) {
            *count -= 1;
            if *count == 0 {
                active.remove(&segment);
            }
        }
    }
}

/// RAII guard holding read pins acquired while locating ephemeral segment extents under
/// `LocalCell::state` until `read_parts` completes (board 15828).
pub(super) struct ReadPins {
    pins: Arc<PunchPins>,
    segments: Vec<u64>,
}

impl ReadPins {
    pub(super) fn new(pins: Arc<PunchPins>) -> Self {
        Self { pins, segments: Vec::new() }
    }

    pub(super) fn pin(&mut self, segment: u64) {
        if !self.segments.contains(&segment) {
            self.pins.pin(segment);
            self.segments.push(segment);
        }
    }
}

impl Drop for ReadPins {
    fn drop(&mut self) {
        for &segment in &self.segments {
            self.pins.unpin(segment);
        }
    }
}

/// Seal-to-free dependencies in WAL order. Recovery checks the sorted spans once;
/// planning also has to consider dependencies on either side of a proposed span.
#[derive(Default)]
struct PunchSpans(BTreeMap<usize, usize>);

impl PunchSpans {
    fn record(&mut self, seal: usize, free: usize) {
        self.0.entry(seal).and_modify(|e| *e = (*e).max(free)).or_insert(free);
    }

    fn fits(start: usize, end: usize) -> bool {
        end.saturating_sub(start).saturating_add(1) <= MAX_PUNCH_SPAN_SEGMENTS
    }

    fn permits(&self, s_idx: usize, f_idx: usize) -> bool {
        let mut start = s_idx;
        let mut end = f_idx;
        loop {
            let mut expanded = false;
            for (&i, &t) in &self.0 {
                if i <= end && t >= start {
                    if i < start {
                        start = i;
                        expanded = true;
                    }
                    if t > end {
                        end = t;
                        expanded = true;
                    }
                }
            }
            if !expanded {
                break;
            }
        }
        Self::fits(start, end)
    }

    fn validate(self) -> Result<(), Error> {
        let mut cur_span: Option<(usize, usize)> = None;
        for (s_idx, f_idx) in self.0 {
            match cur_span {
                Some((start, end)) if s_idx <= end => {
                    let new_end = end.max(f_idx);
                    ensure!(
                        Self::fits(start, new_end),
                        "recovered local-punch dependency chain [{start}..={new_end}] \
                         exceeds MAX_PUNCH_SPAN_SEGMENTS ({MAX_PUNCH_SPAN_SEGMENTS})"
                    );
                    cur_span = Some((start, new_end));
                }
                _ => {
                    ensure!(
                        Self::fits(s_idx, f_idx),
                        "recovered local-punch dependency [{s_idx}..={f_idx}] exceeds \
                         MAX_PUNCH_SPAN_SEGMENTS ({MAX_PUNCH_SPAN_SEGMENTS})"
                    );
                    cur_span = Some((s_idx, f_idx));
                }
            }
        }
        Ok(())
    }
}

impl LocalPunchState {
    pub(super) fn recover<D: Dir>(
        dir: &D,
        wal: &Wal<u64>,
        found: Option<&bucket_cell::TakenCell>,
        cell: CellId,
        extents: &Extents,
        segments: &mut Segments<D::File>,
    ) -> Result<Self, Error> {
        // Load persisted v21 `local-punch` tail (if present), cross-checking every recorded extent
        // against the HMAC-SHA256-authenticated `wal.segments()` footers and computing exact
        // per-segment covering commits `punched_through_by_seg` (board 17310).
        let mut local_punch = LocalPunchState::default();
        match dir.open(crate::layout::LOCAL_PUNCH, false) {
            Ok(file) => {
                let raw = crate::dir::read_file(&file, crate::layout::MAX_LOCAL_PUNCH_BYTES as u64)
                    .context("reading local-punch tail")?;
                let tail = crate::layout::LocalPunchTail::decode(&raw)
                    .context("decoding local-punch tail")?;
                let cold_acked = found.and_then(|s| s.last_commit).map_or(0, epoch_of);
                if cold_acked >= tail.punched_through_commit || wal.segments().len() == 0 {
                    // Cold object storage already acknowledged past `punched_through_commit`;
                    // remove the obsolete `local-punch` tail cleanly.
                    let _ = dir.remove(crate::layout::LOCAL_PUNCH);
                } else {
                    // Build authenticated seal -> free map across `wal.segments()` respecting
                    // `MakeVersion` cuts and continuation boundaries (H1a) so tampered or
                    // un-gatherable `local-punch` entries are refused on recovery.
                    let wal_segs: Vec<_> = wal.segments().collect();
                    let mut sealed_in: HashMap<ExtentId, (usize, u64)> = HashMap::new();
                    let mut freed_after: HashMap<ExtentId, (usize, u64, usize, u64)> =
                        HashMap::new();
                    let mut prev_continued = false;
                    for (idx, (footer, number)) in wal_segs.iter().enumerate() {
                        let seg_last = crate::segments::footer_last(footer);
                        let is_cont = prev_continued || footer.contents.continued.is_some();
                        prev_continued = footer.contents.continued.is_some();
                        if is_cont {
                            // Never anchor or bridge a persisted punch across a multi-segment
                            // continuation (H1a).
                            sealed_in.clear();
                            continue;
                        }
                        for &freed in &footer.contents.frees {
                            if let Some((seal_idx, seal_seg)) = sealed_in.remove(&freed) {
                                freed_after.insert(freed, (seal_idx, seal_seg, idx, seg_last));
                            }
                        }
                        if footer.contents.versions.is_empty() {
                            for &(ext, _, _) in footer.contents.runs() {
                                sealed_in.insert(ext, (idx, *number));
                            }
                        } else {
                            sealed_in.clear();
                        }
                    }
                    let mut unuploaded_runs: HashSet<ExtentId> = HashSet::new();
                    for (footer, _) in &wal_segs {
                        for &(ext, _, _) in footer.contents.runs() {
                            unuploaded_runs.insert(ext);
                        }
                    }
                    let mut recovered_deps = PunchSpans::default();
                    for &ext in &tail.punched_extents {
                        ensure!(
                            ext.cell == cell.id,
                            "local-punch names foreign cell extent {ext:?} in cell {}",
                            cell.id
                        );
                        ensure!(
                            extents.get(&ext).is_none(),
                            "local-punch names still-live extent {ext:?}"
                        );
                        if unuploaded_runs.contains(&ext) {
                            let Some(&(seal_idx, seal_seg, free_idx, free_commit)) =
                                freed_after.get(&ext)
                            else {
                                bail!(
                                    "local-punch names unfreed, continuation-crossing, or \
                                     version-pinned extent {ext:?}"
                                );
                            };
                            ensure!(
                                free_commit <= tail.punched_through_commit,
                                "local-punch extent {ext:?} freed at {free_commit} past \
                                 punched_through_commit {}",
                                tail.punched_through_commit
                            );
                            recovered_deps.record(seal_idx, free_idx);
                            local_punch.punched_segments.insert(seal_seg);
                            local_punch
                                .punched_through_by_seg
                                .entry(seal_seg)
                                .and_modify(|m| *m = (*m).max(free_commit))
                                .or_insert(free_commit);
                            segments.mark_punched(SegmentId { cell: cell.id, number: seal_seg });
                        }
                    }
                    // Verify recovered transitive punch chains respect `MAX_PUNCH_SPAN_SEGMENTS`
                    // (16 <= IN_FLIGHT/2) so recovery can never restore an un-gatherable chain
                    // (H1a).
                    recovered_deps.validate()?;
                    local_punch.punched_through_commit = tail.punched_through_commit;
                    local_punch.punched_extents = tail.punched_extents;
                }
            }
            Err(err) if not_found(&err) => {}
            Err(err) => return Err(Error::new(err).context("opening local-punch tail")),
        }
        Ok(local_punch)
    }
}

impl<D: Dir> LocalCell<D> {
    pub(super) fn acknowledge_punch(
        &self,
        state: &mut State<D::File>,
        numbers: &[u64],
        after: Option<u64>,
    ) -> bool {
        let wal_empty = state.wal.is_empty();
        if self.local_punch_enabled && wal_empty {
            state.segments.set_sector_in_place(false);
        }
        let mut punch = self.local_punch.lock().unwrap();
        let acked_epoch = after.map_or(0, epoch_of);
        for &n in numbers {
            punch.punched_segments.remove(&n);
            punch.punched_through_by_seg.remove(&n);
            punch.pending_reclaim.retain(|&(seg, _, _)| seg != n);
        }
        if punch.punched_through_commit > 0
            && (acked_epoch >= punch.punched_through_commit
                || punch.punched_segments.is_empty()
                || wal_empty)
        {
            *punch = LocalPunchState::default();
            true
        } else {
            false
        }
    }

    pub(super) fn remove_punch_tail(&self) {
        // Best-effort cleanup of obsolete `local-punch` once cold ack passes it; any
        // leftover file is also pruned on next open.
        let _ = self.dir.remove(crate::layout::LOCAL_PUNCH);
    }

    /// Whether closed local segment `number` has had dead 1 MiB parts punched out via v21
    /// `local-punch` (board 17310) and therefore MUST be repacked by the pre-upload coalescer.
    pub(crate) fn is_segment_punched(&self, number: u64) -> bool {
        self.local_punch.lock().unwrap().punched_segments.contains(&number)
    }

    /// Per-segment minimum commit epoch that a coalesced upload group containing punched segment
    /// `number` must cover atomically (returns `None` when `number` is not punched).
    pub(crate) fn segment_punched_through(&self, number: u64) -> Option<u64> {
        self.local_punch.lock().unwrap().punched_through_by_seg.get(&number).copied()
    }

    /// Whether v21 (`storage >= 9`) local EBS/PVC hole-punching is enabled for this cell
    /// (board 17310).
    pub(crate) fn local_punch_enabled(&self) -> bool {
        self.local_punch_enabled
    }

    /// Reclaims local EBS/PVC blocks on v21 (`storage >= 9`) bucket-backed cells by punching
    /// whole 1 MiB `extent_frame::PART` parts (or an entire `< 1 MiB` final part) whose
    /// overlapping runs are 100% dead inside closed, untaken, non-continuation
    /// `Encryption::Sectors` segments, freed by a locally durable commit within
    /// `MAX_PUNCH_SPAN_SEGMENTS` with no intervening `MakeVersion` cut (board 17310).
    ///
    /// Every surviving extent remains inside an untouched 1 MiB part with its full HMAC-SHA256
    /// part MAC intact. Always persists `<cell_dir>/local-punch` atomically via `Dir::replace`
    /// (bounded by `MAX_LOCAL_PUNCH_BYTES`) BEFORE punching any bytes, and runs disk I/O strictly
    /// outside `self.state()` and off the guest `fsync` reply path.
    ///
    /// Returns the total bytes punched on disk.
    pub async fn punch_dead_local_segments(&self) -> Result<u64, Error> {
        if !self.local_punch_enabled {
            return Ok(0);
        }
        let Some(ratchet) = &self.bucket_ratchet else {
            return Ok(0);
        };
        let storage = ratchet.storage();
        if storage < bucket_cell::layout::STORAGE_LOCAL_PUNCH_TAIL {
            return Ok(0);
        }
        crate::upload::blocking(|| -> Result<u64, Error> {
            let local_durable = self.durability.with(Mutex::lock).local();
            // Step 0: Retry any previously deferred/failed punch ranges outside `self.state()`.
            let mut punched_bytes: u64 = 0;
            let retry_ranges: Vec<(SegmentId, u64, u64)> = {
                let mut punch = self.local_punch.lock().unwrap();
                if local_durable <= punch.last_scanned_durable && punch.pending_reclaim.is_empty() {
                    return Ok(0);
                }
                std::mem::take(&mut punch.pending_reclaim)
                    .into_iter()
                    .map(|(seg, off, len)| {
                        (SegmentId { cell: self.cell.id, number: seg }, off, len)
                    })
                    .collect()
            };
            if !retry_ranges.is_empty() {
                let attempted: u64 = retry_ranges.iter().map(|&(_, _, len)| len).sum();
                let still_deferred = self.give_back(retry_ranges);
                let deferred_bytes: u64 = still_deferred.iter().map(|&(_, _, len)| len).sum();
                punched_bytes =
                    punched_bytes.saturating_add(attempted.saturating_sub(deferred_bytes));
                if !still_deferred.is_empty() {
                    let mut punch = self.local_punch.lock().unwrap();
                    for (seg_id, off, len) in still_deferred {
                        punch.pending_reclaim.insert((seg_id.number, off, len));
                    }
                }
            }
            let (already_punched, skip_scan) = {
                let punch = self.local_punch.lock().unwrap();
                if local_durable <= punch.last_scanned_durable {
                    (BTreeSet::new(), true)
                } else {
                    (punch.punched_extents.clone(), false)
                }
            };
            if skip_scan {
                return Ok(punched_bytes);
            }

            // Step 1: Under `state` lock (microseconds, ZERO disk I/O), snapshot up to
            // `MAX_PUNCH_SCAN_SEGMENTS` durable closed segments starting at the first untaken
            // segment, and enable in-place `Encryption::Sectors` framing while a backlog exists.
            const MAX_PUNCH_SCAN_SEGMENTS: usize = 64;
            let (queued_meta, truncated_scan, initial_prev_cont): (
                Vec<(u64, u64, bool, bool, Option<Footer>)>,
                bool,
                bool,
            ) = {
                let mut state = self.state()?;
                let mut iter = state
                    .wal
                    .queued_segments()
                    .iter()
                    .take_while(|q| q.last_commit <= local_durable)
                    .peekable();
                // Preserve continuation state across any skipped taken prefix so the untaken
                // ending segment of a split continuation is NEVER eligible for punching (H1).
                let mut prev_taken_cont = false;
                while let Some(q) = iter.peek() {
                    if !q.is_taken() {
                        break;
                    }
                    prev_taken_cont =
                        q.footer.as_ref().is_none_or(|f| f.contents.continued.is_some());
                    iter.next();
                }
                let mut meta = Vec::new();
                for q in iter.by_ref().take(MAX_PUNCH_SCAN_SEGMENTS) {
                    let seg_id = SegmentId { cell: self.cell.id, number: q.number };
                    let framing = state.segments.is_framing(seg_id);
                    meta.push((q.number, q.last_commit, q.is_taken(), framing, q.footer.clone()));
                }
                let truncated = iter.next().is_some();
                if !meta.is_empty() {
                    state.segments.set_sector_in_place(true);
                }
                (meta, truncated, prev_taken_cont)
            };

            // Step 2: Outside `state` lock, load any evicted footers and inspect `Encryption::Sectors`
            // `data_len` for untaken closed segments.
            let keys = self.keys.of(self.cell.id);
            let mut segs: Vec<(u64, u64, bool, Footer, Option<u64>)> = Vec::new();
            let mut incomplete_scan = truncated_scan;
            for (seg_num, last_commit, taken, framing, cached_footer) in queued_meta {
                if framing {
                    incomplete_scan = true;
                    break;
                }
                let seg_id = SegmentId { cell: self.cell.id, number: seg_num };
                let need_frame = !taken || cached_footer.is_none();
                let (footer, sector_data_len) = if need_frame {
                    let path = segment_path(seg_id);
                    let file = match self.dir.open(&path, true) {
                        Ok(f) => f,
                        Err(err) if not_found(&err) => {
                            incomplete_scan = true;
                            break;
                        }
                        Err(err) => {
                            return Err(Error::new(err).context(format!("opening {path}")));
                        }
                    };
                    let Some((parts, raw_footer)) = crate::framed::read_frame(&file, &keys)? else {
                        incomplete_scan = true;
                        break;
                    };
                    let footer = match cached_footer {
                        Some(f) => f,
                        None => match crate::segments::segment_footer(&raw_footer)? {
                            Some(f) => f,
                            None => {
                                incomplete_scan = true;
                                break;
                            }
                        },
                    };
                    let sector_len = match parts.frame.encryption {
                        extent_frame::Encryption::Sectors { .. } => Some(parts.frame.data_len),
                        _ => None,
                    };
                    (footer, sector_len)
                } else {
                    (cached_footer.unwrap(), None)
                };
                segs.push((seg_num, last_commit, taken, footer, sector_data_len));
            }
            if segs.len() < 2 {
                if !incomplete_scan {
                    self.local_punch.lock().unwrap().last_scanned_durable = local_durable;
                }
                return Ok(punched_bytes);
            }

            // Identify segments that belong to multi-segment continuations so we NEVER punch them.
            let mut in_continuation = vec![false; segs.len()];
            let mut prev_cont = initial_prev_cont;
            for (i, (_, _, _, footer, _)) in segs.iter().enumerate() {
                let cont = footer.contents.continued.is_some();
                if prev_cont || cont {
                    in_continuation[i] = true;
                }
                prev_cont = cont;
            }

            // Track transitive punched-dependency chains `[seg_idx ..= covering_free_idx]` seeded
            // from any already-punched segments in `segs`, so overlapping chains NEVER exceed
            // `MAX_PUNCH_SPAN_SEGMENTS` (16 <= IN_FLIGHT/2) and gathering can NEVER deadlock (H1).
            let mut spans = PunchSpans::default();
            {
                let punch = self.local_punch.lock().unwrap();
                for (i, &(seg_num, _, _, _, _)) in segs.iter().enumerate() {
                    if let Some(&pt) = punch.punched_through_by_seg.get(&seg_num) {
                        let target_idx = segs
                            .iter()
                            .enumerate()
                            .find(|(_, (_, lc, _, _, _))| *lc >= pt)
                            .map_or(segs.len().saturating_sub(1), |(idx, _)| idx);
                        spans.record(i, target_idx.max(i));
                    }
                }
            }
            // Step 3: For each untaken, non-continuation, version-free `Encryption::Sectors`
            // segment `s_idx`, find whole 1 MiB parts (`extent_frame::PART`) whose overlapping
            // runs are 100% dead within `[s_idx + 1 ..= window_end]` (capped by
            // `MAX_PUNCH_SPAN_SEGMENTS` transitively across overlapping chains and stopping at any
            // `MakeVersion` cut).
            struct PartPunch {
                seg_num: u64,
                offset: u64,
                len: u64,
                free_commit: u64,
                new_extents: Vec<ExtentId>,
            }
            let mut part_punches: Vec<PartPunch> = Vec::new();
            for s_idx in 0..segs.len().saturating_sub(1) {
                let (seg_num, _, taken, ref footer, sector_data_len) = segs[s_idx];
                if taken
                    || in_continuation[s_idx]
                    || !footer.contents.versions.is_empty()
                    || self.punch_pins.is_pinned(seg_num)
                {
                    continue;
                }
                let Some(data_len) = sector_data_len else { continue };
                if data_len < crate::raw::SECTOR {
                    continue;
                }
                // Build map of extents freed in `(s_idx + 1 ..= max_f_idx)` before any version cut,
                // recording both `(free_commit, f_idx)` so we can enforce transitive chain bounds.
                let max_f_idx = (s_idx + MAX_PUNCH_SPAN_SEGMENTS - 1).min(segs.len() - 1);
                let mut freed_in_window: HashMap<ExtentId, (u64, usize)> = HashMap::new();
                for f_idx in (s_idx + 1)..=max_f_idx {
                    if in_continuation[f_idx] {
                        // Never anchor or bridge a punch dependency across a multi-segment
                        // continuation: gather requires the full continuation commit unit before
                        // submitting the punched group, which could push it past `IN_FLIGHT` (H1).
                        break;
                    }
                    let (_, f_last, _, ref f_footer, _) = segs[f_idx];
                    for &freed in &f_footer.contents.frees {
                        freed_in_window.entry(freed).or_insert((f_last, f_idx));
                    }
                    if !f_footer.contents.versions.is_empty() {
                        // Never cross a `MakeVersion` cut when authorizing a punch.
                        break;
                    }
                }
                if freed_in_window.is_empty() {
                    continue;
                }
                let runs: Vec<_> = footer.contents.runs().copied().collect();
                let part_size = extent_frame::PART;
                let part_count = data_len.div_ceil(part_size);
                for part_idx in 0..part_count {
                    let part_start = part_idx.saturating_mul(part_size);
                    let part_end = part_start.saturating_add(part_size).min(data_len);
                    let part_len = part_end.saturating_sub(part_start);
                    if part_len < crate::raw::SECTOR
                        || !part_start.is_multiple_of(crate::raw::SECTOR)
                        || !part_len.is_multiple_of(crate::raw::SECTOR)
                    {
                        continue;
                    }
                    let mut any_overlap = false;
                    let mut all_dead = true;
                    let mut new_extents = Vec::new();
                    let mut max_part_free_commit: u64 = 0;
                    let mut max_part_free_idx: usize = s_idx;
                    for &(ext, off, len) in &runs {
                        let run_end = off.saturating_add(len);
                        if off < part_end && run_end > part_start {
                            any_overlap = true;
                            if already_punched.contains(&ext) {
                                continue;
                            }
                            if let Some(&(f_commit, f_idx)) = freed_in_window.get(&ext) {
                                new_extents.push(ext);
                                max_part_free_commit = max_part_free_commit.max(f_commit);
                                max_part_free_idx = max_part_free_idx.max(f_idx);
                            } else {
                                all_dead = false;
                                break;
                            }
                        }
                    }
                    if any_overlap
                        && all_dead
                        && !new_extents.is_empty()
                        && spans.permits(s_idx, max_part_free_idx)
                    {
                        spans.record(s_idx, max_part_free_idx);
                        part_punches.push(PartPunch {
                            seg_num,
                            offset: part_start,
                            len: part_len,
                            free_commit: max_part_free_commit,
                            new_extents,
                        });
                    }
                }
            }
            if part_punches.is_empty() {
                if !incomplete_scan {
                    self.local_punch.lock().unwrap().last_scanned_durable = local_durable;
                }
                return Ok(punched_bytes);
            }

            // Step 4: Enforce the shared `MAX_LOCAL_PUNCH_BYTES` bound before persisting so a long
            // overwrite backlog can never produce a journal larger than recovery accepts.
            let (accepted_punches, encoded) = {
                let punch = self.local_punch.lock().unwrap();
                let mut merged_extents = punch.punched_extents.clone();
                let mut merged_through = punch.punched_through_commit;
                let mut accepted = Vec::new();
                // Each `ExtentId` serializes as 16 bytes in fixint bincode; reserve 1 KiB headroom
                // for header/length/CRC.
                const EXTENT_WIRE_BYTES: usize = 16;
                const HEADER_HEADROOM: usize = 1024;
                let max_extents = crate::layout::MAX_LOCAL_PUNCH_BYTES
                    .saturating_sub(HEADER_HEADROOM)
                    / EXTENT_WIRE_BYTES;
                for pp in part_punches {
                    if merged_extents.len().saturating_add(pp.new_extents.len()) > max_extents {
                        break;
                    }
                    for &ext in &pp.new_extents {
                        merged_extents.insert(ext);
                    }
                    merged_through = merged_through.max(pp.free_commit);
                    accepted.push(pp);
                }
                if accepted.is_empty() {
                    return Ok(punched_bytes);
                }
                let encoded = crate::layout::LocalPunchTail {
                    punched_through_commit: merged_through,
                    punched_extents: merged_extents,
                }
                .encode_for_storage(storage)?;
                if encoded.len() > crate::layout::MAX_LOCAL_PUNCH_BYTES {
                    return Ok(punched_bytes);
                }
                (accepted, encoded)
            };

            // Step 5: Persist updated `local-punch` tail atomically via `Dir::replace` BEFORE
            // punching any part on disk (avoids stale `local-punch.tmp` on crash/transient error).
            self.dir
                .replace(crate::layout::LOCAL_PUNCH, &encoded)
                .context("publishing local-punch tail")?;
            self.dir.sync_dir("").context("syncing cell dir for local-punch tail")?;
            bucket_cell::buggify::maybe_yield_sync("local_cell::punch_after_persist");

            // Step 6: Under `state` lock, filter out any segment the uploader raced to take, mark
            // surviving targets punched in `segments` + `local_punch`, and collect their 1 MiB
            // part ranges.
            let mut to_punch: Vec<(SegmentId, u64, u64)> = Vec::new();
            let mut newly_attempted: u64 = 0;
            {
                let mut state = self.state()?;
                let taken_set: BTreeSet<u64> = state
                    .wal
                    .queued_segments()
                    .iter()
                    .filter(|q| q.is_taken())
                    .map(|q| q.number)
                    .collect();
                let mut punch = self.local_punch.lock().unwrap();
                if !incomplete_scan {
                    punch.last_scanned_durable = local_durable;
                }
                for pp in accepted_punches {
                    if taken_set.contains(&pp.seg_num) || self.punch_pins.is_pinned(pp.seg_num) {
                        continue;
                    }
                    let seg_id = SegmentId { cell: self.cell.id, number: pp.seg_num };
                    punch.punched_through_commit = punch.punched_through_commit.max(pp.free_commit);
                    punch
                        .punched_through_by_seg
                        .entry(pp.seg_num)
                        .and_modify(|m| *m = (*m).max(pp.free_commit))
                        .or_insert(pp.free_commit);
                    for ext in pp.new_extents {
                        punch.punched_extents.insert(ext);
                    }
                    punch.punched_segments.insert(pp.seg_num);
                    state.segments.mark_punched(seg_id);
                    to_punch.push((seg_id, pp.offset, pp.len));
                    newly_attempted = newly_attempted.saturating_add(pp.len);
                }
            }
            if !to_punch.is_empty() {
                let deferred = self.give_back(to_punch);
                let deferred_bytes: u64 = deferred.iter().map(|&(_, _, len)| len).sum();
                punched_bytes =
                    punched_bytes.saturating_add(newly_attempted.saturating_sub(deferred_bytes));
                if !deferred.is_empty() {
                    let mut punch = self.local_punch.lock().unwrap();
                    for (seg_id, off, len) in deferred {
                        punch.pending_reclaim.insert((seg_id.number, off, len));
                    }
                }
            }
            Ok(punched_bytes)
        })
    }
}
