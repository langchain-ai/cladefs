// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Arithmetic on sorted, disjoint byte ranges and runs.

use super::*;

/// Inserts `add` into sorted, disjoint `ranges`, merging overlapping or adjacent ranges.
pub(super) fn add_range(ranges: &mut Vec<Range<u64>>, add: Range<u64>) {
    if add.is_empty() {
        return;
    }
    ranges.push(add);
    ranges.sort_by_key(|r| r.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    *ranges = merged;
}

/// Removes `sub` from sorted, disjoint `ranges`, splitting any range that straddles it.
pub(super) fn sub_range(ranges: &mut Vec<Range<u64>>, sub: Range<u64>) {
    if sub.is_empty() || ranges.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(ranges.len() + 1);
    for r in ranges.drain(..) {
        if r.end <= sub.start || r.start >= sub.end {
            out.push(r);
        } else {
            if r.start < sub.start {
                out.push(r.start..sub.start);
            }
            if r.end > sub.end {
                out.push(sub.end..r.end);
            }
        }
    }
    *ranges = out;
}

/// Zeroes any subranges of `buf` (representing `[start, start + buf.len())`) covered by sorted,
/// disjoint uncommitted `discards` (board 15661).
#[cfg(target_os = "linux")]
pub(super) fn zero_discarded_bytes(start: u64, buf: &mut [u8], discards: &[Range<u64>]) {
    if discards.is_empty() || buf.is_empty() {
        return;
    }
    let end = start.saturating_add(buf.len() as u64);
    let first = discards.partition_point(|d| d.end <= start);
    for d in &discards[first..] {
        if d.start >= end {
            break;
        }
        let z_start = (d.start.max(start) - start) as usize;
        let z_end = (d.end.min(end) - start) as usize;
        buf[z_start..z_end].fill(0);
    }
}

/// Overlays sorted, disjoint uncommitted discard ranges `discards` onto `(run, contents)`,
/// replacing discarded subranges of an extent with `Some(Contents::Zeros)` so lazy disk faults
/// see uncommitted `discard_disk` calls without flushing `disk.blocks` (review 265 finding 1462).
pub(super) fn overlay_discards(
    run: Range<u64>,
    contents: Option<Contents>,
    discards: &[Range<u64>],
) -> Vec<(Range<u64>, Option<Contents>)> {
    let Some(Contents::Extent { extent, offset }) = contents else {
        return vec![(run, contents)];
    };
    if discards.is_empty() {
        return vec![(run, contents)];
    }
    let mut out = Vec::new();
    let mut at = run.start;
    let first = discards.partition_point(|d| d.end <= run.start);
    for d in &discards[first..] {
        if d.start >= run.end {
            break;
        }
        if d.start > at {
            out.push((
                at..d.start,
                Some(Contents::Extent { extent, offset: offset + (at - run.start) }),
            ));
        }
        let hole_start = d.start.max(at);
        let hole_end = d.end.min(run.end);
        if hole_end > hole_start {
            out.push((hole_start..hole_end, Some(Contents::Zeros)));
        }
        at = hole_end;
        if at >= run.end {
            break;
        }
    }
    if at < run.end {
        out.push((
            at..run.end,
            Some(Contents::Extent { extent, offset: offset + (at - run.start) }),
        ));
    }
    out
}

/// Lazy spans, protected ranges and pending discards coalesce adjacent intervals.
#[cfg(target_os = "linux")]
pub(super) fn covers(sorted_disjoint: &[Range<u64>], needle: Range<u64>) -> bool {
    let idx = sorted_disjoint.partition_point(|r| r.end <= needle.start);
    !needle.is_empty()
        && sorted_disjoint.get(idx).is_some_and(|r| r.start <= needle.start && r.end >= needle.end)
}

#[cfg(target_os = "linux")]
pub(super) fn ranges_overlap(sorted_disjoint: &[Range<u64>], needle: Range<u64>) -> bool {
    if sorted_disjoint.is_empty() || needle.is_empty() {
        return false;
    }
    let idx = sorted_disjoint.partition_point(|r| r.end <= needle.start);
    sorted_disjoint.get(idx).is_some_and(|r| r.start < needle.end)
}

/// Sorts and merges overlapping or adjacent byte ranges in place.
#[cfg(target_os = "linux")]
pub(super) fn merge_ranges_in_place(ranges: &mut Vec<Range<u64>>) {
    if ranges.len() <= 1 {
        if ranges.first().is_some_and(Range::is_empty) {
            ranges.clear();
        }
        return;
    }
    ranges.sort_unstable_by_key(|r| r.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        if r.is_empty() {
            continue;
        }
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    *ranges = merged;
}

/// Unions `add` into sorted, disjoint `dst` in O(dst.len() + add.len()) when both slices are
/// already sorted and disjoint, falling back to a single sort-merge otherwise (review 857 #5009).
#[cfg(target_os = "linux")]
pub(super) fn union_ranges_bulk(dst: &mut Vec<Range<u64>>, add: &[Range<u64>]) {
    if add.is_empty() {
        return;
    }
    let sorted_disjoint = |rs: &[Range<u64>]| {
        rs.iter().all(|r| r.start < r.end) && rs.windows(2).all(|w| w[0].end < w[1].start)
    };
    if sorted_disjoint(dst) && sorted_disjoint(add) {
        let mut merged = Vec::with_capacity(dst.len() + add.len());
        let (mut i, mut j) = (0usize, 0usize);
        let push = |out: &mut Vec<Range<u64>>, r: Range<u64>| match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        };
        while i < dst.len() && j < add.len() {
            if dst[i].start <= add[j].start {
                push(&mut merged, dst[i].clone());
                i += 1;
            } else {
                push(&mut merged, add[j].clone());
                j += 1;
            }
        }
        while i < dst.len() {
            push(&mut merged, dst[i].clone());
            i += 1;
        }
        while j < add.len() {
            push(&mut merged, add[j].clone());
            j += 1;
        }
        *dst = merged;
    } else {
        dst.extend(add.iter().filter(|r| r.start < r.end).cloned());
        merge_ranges_in_place(dst);
    }
}

/// Subtracts `sub` ranges from sorted, disjoint `dst` in O(dst.len() + sub.len()) when `sub` is
/// sorted (review 857 #5009).
#[cfg(target_os = "linux")]
pub(super) fn subtract_ranges_bulk(dst: &mut Vec<Range<u64>>, sub: &[Range<u64>]) {
    if dst.is_empty() || sub.is_empty() {
        return;
    }
    let sorted_sub: std::borrow::Cow<'_, [Range<u64>]> =
        if sub.windows(2).all(|w| w[0].start <= w[1].start) {
            std::borrow::Cow::Borrowed(sub)
        } else {
            let mut v: Vec<Range<u64>> = sub.iter().filter(|r| r.start < r.end).cloned().collect();
            merge_ranges_in_place(&mut v);
            std::borrow::Cow::Owned(v)
        };
    // Fast-path O(1) skip when every subtracted range begins at or after the highest discard end
    // (common for later monotonically increasing chunks of a streamed commit; review 858 #5018).
    if let (Some(first_sub), Some(last_dst)) = (sorted_sub.first(), dst.last())
        && first_sub.start >= last_dst.end
    {
        return;
    }
    let mut out = Vec::with_capacity(dst.len());
    let mut j = 0usize;
    for r in dst.iter() {
        if r.start >= r.end {
            continue;
        }
        let mut cur = r.start;
        while j < sorted_sub.len() && sorted_sub[j].end <= cur {
            j += 1;
        }
        let mut k = j;
        while k < sorted_sub.len() && sorted_sub[k].start < r.end {
            let s = &sorted_sub[k];
            if s.start >= s.end {
                k += 1;
                continue;
            }
            if s.start > cur {
                out.push(cur..s.start);
            }
            if s.end >= r.end {
                cur = r.end;
                break;
            }
            cur = cur.max(s.end);
            k += 1;
        }
        if cur < r.end {
            out.push(cur..r.end);
        }
    }
    *dst = out;
}

/// Splits sorted, disjoint, page-aligned `runs` into chunks whose total byte length is at most
/// `max_chunk_bytes` (aligned to `page_size`) so arbitrarily large `Ordered` commits stream
/// through `CommitWorker` within bounded memory and flush atomically in one `BlockDevice::flush()`
/// (board 16673).
#[cfg(target_os = "linux")]
pub(super) fn split_runs_into_chunks(
    runs: &[Range<u64>],
    max_chunk_bytes: u64,
) -> Vec<Vec<Range<u64>>> {
    let cap = max_chunk_bytes.max(page_size());
    let mut chunks: Vec<Vec<Range<u64>>> = Vec::new();
    let mut cur: Vec<Range<u64>> = Vec::new();
    let mut cur_bytes = 0u64;
    for r in runs {
        let mut at = r.start;
        while at < r.end {
            let room = cap - cur_bytes;
            if room == 0 {
                chunks.push(std::mem::take(&mut cur));
                cur_bytes = 0;
                continue;
            }
            let take = (r.end - at).min(room);
            cur.push(at..at + take);
            cur_bytes += take;
            at += take;
            if cur_bytes == cap {
                chunks.push(std::mem::take(&mut cur));
                cur_bytes = 0;
            }
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    const DOMAIN: usize = 128;

    fn assert_canonical(ranges: &[Range<u64>]) -> Result<(), TestCaseError> {
        for r in ranges {
            prop_assert!(r.start < r.end, "non-empty invariant violated: {r:?} in {ranges:?}");
        }
        for w in ranges.windows(2) {
            prop_assert!(
                w[0].end < w[1].start,
                "strictly sorted, non-overlapping, maximally coalesced invariant violated: \
                 {:?} followed by {:?} in {ranges:?}",
                w[0],
                w[1],
            );
        }
        Ok(())
    }

    fn contains_point(ranges: &[Range<u64>], x: u64) -> bool {
        let idx = ranges.partition_point(|r| r.end <= x);
        ranges.get(idx).is_some_and(|r| r.start <= x && x < r.end)
    }

    fn dense_coord() -> impl Strategy<Value = u64> + Clone {
        prop_oneof![
            3 => prop_oneof![
                Just(0u64),
                Just(1u64),
                Just(2u64),
                Just((DOMAIN as u64) - 2),
                Just((DOMAIN as u64) - 1),
                Just(DOMAIN as u64),
            ],
            7 => 0u64..=(DOMAIN as u64),
        ]
    }

    fn dense_range() -> impl Strategy<Value = Range<u64>> + Clone {
        prop_oneof![
            // Empty (start == end) and inverted (start > end) ranges.
            1 => dense_coord().prop_map(|a| a..a),
            1 => (dense_coord(), dense_coord()).prop_map(|(a, b)| a..b),
            // Single-byte ranges.
            2 => (0u64..(DOMAIN as u64)).prop_map(|a| a..a + 1),
            // General non-empty ranges (overlapping/adjacent/straddling).
            6 => (dense_coord(), dense_coord()).prop_map(|(a, b)| a.min(b)..a.max(b)),
        ]
    }

    fn u64_edge_coord() -> impl Strategy<Value = u64> + Clone {
        prop_oneof![
            4 => prop_oneof![
                Just(0u64),
                Just(1u64),
                Just(2u64),
                Just(4095u64),
                Just(4096u64),
                Just(4097u64),
                Just(u64::MAX - 2),
                Just(u64::MAX - 1),
                Just(u64::MAX),
            ],
            2 => any::<u64>(),
            2 => (0u64..=8).prop_map(|d| u64::MAX - d),
            2 => 0u64..=16,
        ]
    }

    fn u64_edge_range() -> impl Strategy<Value = Range<u64>> + Clone {
        prop_oneof![
            1 => u64_edge_coord().prop_map(|a| a..a),
            1 => (u64_edge_coord(), u64_edge_coord()).prop_map(|(a, b)| a..b),
            2 => u64_edge_coord().prop_map(|a| a..a.saturating_add(1)),
            6 => (u64_edge_coord(), u64_edge_coord()).prop_map(|(a, b)| a.min(b)..a.max(b)),
        ]
    }

    #[derive(Clone, Debug)]
    enum RangeOp {
        Add(Range<u64>),
        Sub(Range<u64>),
        #[cfg(target_os = "linux")]
        UnionBulk {
            ranges: Vec<Range<u64>>,
            pre_canonicalize: bool,
        },
        #[cfg(target_os = "linux")]
        SubtractBulk {
            ranges: Vec<Range<u64>>,
            sort_only: bool,
            pre_canonicalize: bool,
        },
        #[cfg(target_os = "linux")]
        MergeInPlace(Vec<Range<u64>>),
    }

    fn range_ops(
        range_strat: impl Strategy<Value = Range<u64>> + Clone,
    ) -> impl Strategy<Value = Vec<RangeOp>> {
        #[cfg(target_os = "linux")]
        let op = prop_oneof![
            4 => range_strat.clone().prop_map(RangeOp::Add),
            4 => range_strat.clone().prop_map(RangeOp::Sub),
            2 => (prop::collection::vec(range_strat.clone(), 0..8), any::<bool>())
                .prop_map(|(ranges, pre_canonicalize)| RangeOp::UnionBulk {
                    ranges,
                    pre_canonicalize,
                }),
            2 => (prop::collection::vec(range_strat.clone(), 0..8), any::<bool>(), any::<bool>())
                .prop_map(|(ranges, sort_only, pre_canonicalize)| RangeOp::SubtractBulk {
                    ranges,
                    sort_only,
                    pre_canonicalize,
                }),
            1 => prop::collection::vec(range_strat, 0..8).prop_map(RangeOp::MergeInPlace),
        ];
        #[cfg(not(target_os = "linux"))]
        let op = prop_oneof![
            1 => range_strat.clone().prop_map(RangeOp::Add),
            1 => range_strat.prop_map(RangeOp::Sub),
        ];
        prop::collection::vec(op, 1..=48)
    }

    /// Coordinate-compressed exact reference model over the full `0..=u64::MAX` address space.
    struct CompressedModel {
        /// Sorted, deduplicated endpoints covering every boundary referenced in the test case.
        pts: Vec<u64>,
        /// `bits[i]` is true iff the entire elementary half-open interval `[pts[i], pts[i + 1])`
        /// is present in the set.
        bits: Vec<bool>,
    }

    impl CompressedModel {
        fn new(mut endpoints: Vec<u64>) -> Self {
            endpoints.push(0);
            endpoints.push(u64::MAX);
            endpoints.sort_unstable();
            endpoints.dedup();
            let bits = vec![false; endpoints.len().saturating_sub(1)];
            Self { pts: endpoints, bits }
        }

        fn set_range(&mut self, r: &Range<u64>, val: bool) {
            if r.start >= r.end {
                return;
            }
            let lo = self.pts.binary_search(&r.start).expect("start endpoint registered");
            let hi = self.pts.binary_search(&r.end).expect("end endpoint registered");
            for b in &mut self.bits[lo..hi] {
                *b = val;
            }
        }

        fn assert_matches(&self, ranges: &[Range<u64>]) -> Result<(), TestCaseError> {
            assert_canonical(ranges)?;
            for (i, &expected) in self.bits.iter().enumerate() {
                let start = self.pts[i];
                let end = self.pts[i + 1];
                // Elementary interval [start, end) is non-empty and uniform; test both edges.
                prop_assert_eq!(
                    contains_point(ranges, start),
                    expected,
                    "membership mismatch at start={} of [{}..{}) in {:?}",
                    start,
                    start,
                    end,
                    ranges,
                );
                let last = end - 1;
                if last != start {
                    prop_assert_eq!(
                        contains_point(ranges, last),
                        expected,
                        "membership mismatch at end-1={} of [{}..{}) in {:?}",
                        last,
                        start,
                        end,
                        ranges,
                    );
                }
            }
            Ok(())
        }
    }

    fn canonicalize_for_test(raw: &[Range<u64>]) -> Vec<Range<u64>> {
        let mut out = Vec::new();
        for r in raw {
            add_range(&mut out, r.clone());
        }
        out
    }

    proptest! {
        #[test]
        fn dense_range_ops_match_boolean_model_and_canonical_invariants(
            ops in range_ops(dense_range()),
            probes in prop::collection::vec(dense_range(), 1..=12),
        ) {
            let mut ranges: Vec<Range<u64>> = Vec::new();
            let mut model = [false; DOMAIN];

            for op in ops {
                match op {
                    RangeOp::Add(r) => {
                        add_range(&mut ranges, r.clone());
                        if r.start < r.end {
                            for b in &mut model[r.start as usize..r.end as usize] {
                                *b = true;
                            }
                        }
                    }
                    RangeOp::Sub(r) => {
                        sub_range(&mut ranges, r.clone());
                        if r.start < r.end {
                            for b in &mut model[r.start as usize..r.end as usize] {
                                *b = false;
                            }
                        }
                    }
                    #[cfg(target_os = "linux")]
                    RangeOp::UnionBulk { ranges: raw, pre_canonicalize } => {
                        let arg = if pre_canonicalize { canonicalize_for_test(&raw) } else { raw };
                        union_ranges_bulk(&mut ranges, &arg);
                        for r in &arg {
                            if r.start < r.end {
                                for b in &mut model[r.start as usize..r.end as usize] {
                                    *b = true;
                                }
                            }
                        }
                    }
                    #[cfg(target_os = "linux")]
                    RangeOp::SubtractBulk { ranges: mut raw, sort_only, pre_canonicalize } => {
                        let arg = if pre_canonicalize {
                            canonicalize_for_test(&raw)
                        } else if sort_only {
                            raw.sort_by_key(|r| r.start);
                            raw
                        } else {
                            raw
                        };
                        subtract_ranges_bulk(&mut ranges, &arg);
                        for r in &arg {
                            if r.start < r.end {
                                for b in &mut model[r.start as usize..r.end as usize] {
                                    *b = false;
                                }
                            }
                        }
                    }
                    #[cfg(target_os = "linux")]
                    RangeOp::MergeInPlace(extra) => {
                        ranges.extend(extra.iter().cloned());
                        merge_ranges_in_place(&mut ranges);
                        for r in &extra {
                            if r.start < r.end {
                                for b in &mut model[r.start as usize..r.end as usize] {
                                    *b = true;
                                }
                            }
                        }
                    }
                }

                assert_canonical(&ranges)?;
                for (x, &expected) in model.iter().enumerate() {
                    prop_assert_eq!(
                        contains_point(&ranges, x as u64),
                        expected,
                        "mismatch at x={} for ranges={:?}",
                        x,
                        ranges,
                    );
                }

                #[cfg(target_os = "linux")]
                for p in &probes {
                    let expected_covers = p.start < p.end
                        && model[p.start as usize..p.end as usize].iter().all(|&b| b);
                    let expected_overlap = p.start < p.end
                        && model[p.start as usize..p.end as usize].iter().any(|&b| b);
                    prop_assert_eq!(covers(&ranges, p.clone()), expected_covers, "covers({:?})", p);
                    prop_assert_eq!(
                        ranges_overlap(&ranges, p.clone()),
                        expected_overlap,
                        "ranges_overlap({:?})",
                        p,
                    );
                }
                #[cfg(not(target_os = "linux"))]
                let _ = &probes;
            }
        }

        #[test]
        fn u64_max_boundary_range_ops_never_overflow_and_match_compressed_model(
            ops in range_ops(u64_edge_range()),
        ) {
            let mut endpoints = Vec::new();
            for op in &ops {
                match op {
                    RangeOp::Add(r) | RangeOp::Sub(r) => {
                        endpoints.push(r.start);
                        endpoints.push(r.end);
                    }
                    #[cfg(target_os = "linux")]
                    RangeOp::UnionBulk { ranges, .. }
                    | RangeOp::SubtractBulk { ranges, .. }
                    | RangeOp::MergeInPlace(ranges) => {
                        for r in ranges {
                            endpoints.push(r.start);
                            endpoints.push(r.end);
                        }
                    }
                }
            }
            let mut model = CompressedModel::new(endpoints);
            let mut ranges: Vec<Range<u64>> = Vec::new();

            for op in ops {
                match op {
                    RangeOp::Add(r) => {
                        add_range(&mut ranges, r.clone());
                        model.set_range(&r, true);
                    }
                    RangeOp::Sub(r) => {
                        sub_range(&mut ranges, r.clone());
                        model.set_range(&r, false);
                    }
                    #[cfg(target_os = "linux")]
                    RangeOp::UnionBulk { ranges: raw, pre_canonicalize } => {
                        let arg = if pre_canonicalize { canonicalize_for_test(&raw) } else { raw };
                        union_ranges_bulk(&mut ranges, &arg);
                        for r in &arg {
                            model.set_range(r, true);
                        }
                    }
                    #[cfg(target_os = "linux")]
                    RangeOp::SubtractBulk { ranges: mut raw, sort_only, pre_canonicalize } => {
                        let arg = if pre_canonicalize {
                            canonicalize_for_test(&raw)
                        } else if sort_only {
                            raw.sort_by_key(|r| r.start);
                            raw
                        } else {
                            raw
                        };
                        subtract_ranges_bulk(&mut ranges, &arg);
                        for r in &arg {
                            model.set_range(r, false);
                        }
                    }
                    #[cfg(target_os = "linux")]
                    RangeOp::MergeInPlace(extra) => {
                        ranges.extend(extra.iter().cloned());
                        merge_ranges_in_place(&mut ranges);
                        for r in &extra {
                            model.set_range(r, true);
                        }
                    }
                }
                model.assert_matches(&ranges)?;
            }
        }

        #[test]
        fn overlay_discards_partitions_run_with_exact_offsets_and_zeros(
            a in dense_coord(),
            b in dense_coord(),
            base_offset in prop_oneof![
                Just(0u64),
                Just(4096u64),
                Just(u64::MAX - (DOMAIN as u64)),
                0u64..=(u64::MAX - (DOMAIN as u64)),
            ],
            kind in 0u8..3,
            raw_discards in prop::collection::vec(dense_range(), 0..16),
        ) {
            let run = if a == b {
                let s = a.min((DOMAIN as u64) - 1);
                s..s + 1
            } else {
                a.min(b)..a.max(b)
            };
            let discards = canonicalize_for_test(&raw_discards);
            let extent = ExtentId::new(3, 9);
            let contents = match kind {
                0 => Some(Contents::Extent { extent, offset: base_offset }),
                1 => Some(Contents::Zeros),
                _ => None,
            };

            let pieces = overlay_discards(run.clone(), contents, &discards);
            // Non-empty `run` must be partitioned contiguously with no gaps or overlaps.
            prop_assert!(!pieces.is_empty());
            let mut cursor = run.start;
            for (seg, seg_contents) in &pieces {
                prop_assert_eq!(seg.start, cursor);
                prop_assert!(seg.start < seg.end);
                for x in seg.start..seg.end {
                    let discarded = contains_point(&discards, x);
                    match (contents, seg_contents) {
                        (Some(Contents::Extent { .. }), Some(Contents::Zeros)) => {
                            prop_assert!(discarded, "non-discarded byte {x} turned into Zeros");
                        }
                        (
                            Some(Contents::Extent { extent: orig_ext, offset: orig_off }),
                            Some(Contents::Extent { extent: got_ext, offset: got_off }),
                        ) => {
                            prop_assert!(!discarded, "discarded byte {x} kept as Extent");
                            prop_assert_eq!(*got_ext, orig_ext);
                            prop_assert_eq!(
                                got_off + (x - seg.start),
                                orig_off + (x - run.start),
                                "extent offset drifted at byte {}",
                                x,
                            );
                        }
                        (Some(Contents::Zeros), Some(Contents::Zeros))
                        | (None, None) => {}
                        other => prop_assert!(false, "unexpected contents transition: {other:?}"),
                    }
                }
                cursor = seg.end;
            }
            prop_assert_eq!(cursor, run.end);
        }

        #[test]
        fn normalize_guest_dirty_runs_matches_set_algebra_across_edges(
            ps in prop_oneof![Just(1u64), Just(4u64), Just(4096u64)],
            disk_size in u64_edge_coord(),
            raw_runs in prop::collection::vec(u64_edge_range(), 0..24),
            extra_vec in prop::collection::vec(u64_edge_coord(), 0..16),
            raw_lazy in prop::collection::vec(u64_edge_range(), 0..16),
        ) {
            let extra_pages: BTreeSet<u64> = extra_vec.into_iter().collect();
            let lazy_ranges = canonicalize_for_test(&raw_lazy);

            let mut endpoints = vec![0u64, disk_size];
            for r in &raw_runs {
                endpoints.push(r.start);
                endpoints.push(r.end);
            }
            for &ep in &extra_pages {
                endpoints.push(ep);
                endpoints.push(ep.saturating_add(ps));
            }
            for l in &lazy_ranges {
                endpoints.push(l.start);
                endpoints.push(l.end);
            }

            let mut model = CompressedModel::new(endpoints);
            for r in &raw_runs {
                model.set_range(r, true);
            }
            for &ep in &extra_pages {
                model.set_range(&(ep..ep.saturating_add(ps)), true);
            }
            // Clamp to 0..disk_size.
            model.set_range(&(disk_size..u64::MAX), false);
            // Subtract lazy_ranges.
            for l in &lazy_ranges {
                model.set_range(l, false);
            }

            let mut out = vec![123..456];
            normalize_guest_dirty_runs(raw_runs, &extra_pages, &lazy_ranges, disk_size, ps, &mut out);
            for r in &out {
                prop_assert!(r.end <= disk_size, "normalized run {r:?} exceeds disk_size={disk_size}");
            }
            model.assert_matches(&out)?;
        }
    }

    #[cfg(target_os = "linux")]
    proptest! {
        #[test]
        fn zero_discarded_bytes_zeroes_exact_discard_intersection_including_u64_max(
            start in prop_oneof![
                3 => 0u64..=64,
                3 => (0u64..=128).prop_map(|d| u64::MAX - d),
                2 => Just(u64::MAX),
                2 => any::<u64>(),
            ],
            len in prop_oneof![Just(0usize), Just(1usize), Just(64usize), 0usize..=128],
            raw_discards in prop::collection::vec(u64_edge_range(), 0..16),
        ) {
            let mut extra_discards = raw_discards;
            // Also inject discards relative to `start` so hits occur near arbitrary `start` values.
            extra_discards.push(start.saturating_add(3)..start.saturating_add(17));
            extra_discards.push(start.saturating_sub(4)..start.saturating_add(2));
            let discards = canonicalize_for_test(&extra_discards);

            let orig: Vec<u8> = (0..len).map(|i| ((i % 251) + 1) as u8).collect();
            let mut buf = orig.clone();
            zero_discarded_bytes(start, &mut buf, &discards);

            for (i, (&got, &was)) in buf.iter().zip(orig.iter()).enumerate() {
                let discarded = start
                    .checked_add(i as u64)
                    .is_some_and(|addr| contains_point(&discards, addr));
                if discarded {
                    prop_assert_eq!(
                        got,
                        0,
                        "byte at start+{} (addr={:?}) must be zeroed",
                        i,
                        start.checked_add(i as u64),
                    );
                } else {
                    prop_assert_eq!(got, was, "non-discarded byte at start+{} was corrupted", i);
                }
            }
        }

        #[test]
        fn split_runs_into_chunks_preserves_runs_and_enforces_exact_chunk_cap(
            raw_runs in prop::collection::vec(0u64..=64, 0..32),
            max_chunk_mult in prop_oneof![
                Just(0u64),
                Just(1u64),
                Just(2u64),
                Just(3u64),
                Just(7u64),
                Just(u64::MAX),
            ],
            sub_page_delta in prop_oneof![Just(0u64), Just(1u64), Just(512u64)],
        ) {
            let ps = page_size();
            let mut runs = Vec::new();
            for pair in raw_runs.chunks_exact(2) {
                let lo = pair[0].min(pair[1]) * ps;
                let hi = pair[0].max(pair[1]) * ps;
                add_range(&mut runs, lo..hi);
            }
            let max_chunk_bytes = if max_chunk_mult == u64::MAX {
                u64::MAX
            } else {
                max_chunk_mult.saturating_mul(ps).saturating_add(sub_page_delta)
            };
            let cap = max_chunk_bytes.max(ps);

            let chunks = split_runs_into_chunks(&runs, max_chunk_bytes);
            if runs.is_empty() {
                prop_assert!(chunks.is_empty());
                return Ok(());
            }

            let expected_total: u64 = runs.iter().map(|r| r.end - r.start).sum();
            let mut actual_total = 0u64;
            let mut flattened: Vec<Range<u64>> = Vec::new();
            let mut prev_end = 0u64;

            for (idx, chunk) in chunks.iter().enumerate() {
                prop_assert!(!chunk.is_empty(), "chunk {idx} must be non-empty");
                let mut chunk_bytes = 0u64;
                for r in chunk {
                    prop_assert!(r.start < r.end);
                    prop_assert!(r.start >= prev_end, "chunks must stay strictly ordered");
                    prev_end = r.end;
                    chunk_bytes += r.end - r.start;
                    add_range(&mut flattened, r.clone());
                }
                prop_assert!(chunk_bytes <= cap, "chunk {idx} bytes {chunk_bytes} > cap {cap}");
                if idx + 1 < chunks.len() {
                    prop_assert_eq!(chunk_bytes, cap, "non-final chunk {} must fill cap", idx);
                }
                actual_total += chunk_bytes;
            }
            prop_assert_eq!(actual_total, expected_total);
            prop_assert_eq!(flattened, runs);
        }
    }
}
