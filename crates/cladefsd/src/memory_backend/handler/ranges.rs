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
