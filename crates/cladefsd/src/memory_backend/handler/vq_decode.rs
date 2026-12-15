// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Decoders of what the guest puts on the commit virtqueue, untrusted: descriptor chains, commit
//! requests and their dirty runs, and guest-physical addresses.

use super::*;

/// One validated, non-pmem guest RAM span for lock-free GPA->HVA translation on `CommitVqWorker`.
#[derive(Clone, Copy)]
pub(in crate::memory_backend) struct RamSpan {
    pub(in crate::memory_backend) gpa: u64,
    pub(in crate::memory_backend) hva: u64,
    pub(in crate::memory_backend) len: u64,
}

/// Translates `[gpa, gpa + len)` within validated non-pmem guest RAM spans into a host virtual
/// address (checked arithmetic, no wrap or split across regions).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(in crate::memory_backend) fn translate_ram_gpa(
    spans: &[RamSpan],
    gpa: u64,
    len: u64,
) -> Option<u64> {
    if len == 0 {
        return None;
    }
    let end = gpa.checked_add(len)?;
    for span in spans {
        let span_end = span.gpa.checked_add(span.len)?;
        if gpa >= span.gpa && end <= span_end {
            let off = gpa.checked_sub(span.gpa)?;
            return span.hva.checked_add(off);
        }
    }
    None
}

pub(in crate::memory_backend) struct VqCommitChain {
    pub(in crate::memory_backend) out_descs: Vec<(u64, usize)>,
    pub(in crate::memory_backend) out_total: usize,
    pub(in crate::memory_backend) resp_gpa: u64,
}

/// Walks and validates one Virtio 1.0 split-virtqueue descriptor chain for a direct `F_DISK`
/// `COMMIT_DIRTY` request (`F_COMMIT_VQ`). Untrusted guest descriptor table: checked arithmetic
/// and slice indexing only.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(in crate::memory_backend) fn parse_vq_commit_chain(
    desc_bytes: &[u8],
    size: u16,
    head: u16,
) -> Result<VqCommitChain, Errno> {
    const VRING_DESC_F_NEXT: u16 = 1;
    const VRING_DESC_F_WRITE: u16 = 2;
    const ALLOWED_DESC_FLAGS: u16 = VRING_DESC_F_NEXT | VRING_DESC_F_WRITE;
    const MAX_CHAIN_LEN: usize = 32;
    const REQ_HDR_LEN: usize = 8;
    const MAX_OUT_LEN: usize =
        REQ_HDR_LEN + cladefs_core::extent_requests::protocol::MAX_COMMIT_DIRTY_DATA;

    let mut out_descs: Vec<(u64, usize)> = Vec::new();
    let mut out_total = 0usize;
    let mut resp_gpa: Option<u64> = None;
    let mut idx = head;
    let mut steps = 0usize;
    loop {
        if steps >= MAX_CHAIN_LEN || idx >= size {
            return Err(Errno::EINVAL);
        }
        steps = steps.checked_add(1).ok_or(Errno::EINVAL)?;
        let byte_off = usize::from(idx).checked_mul(16).ok_or(Errno::EINVAL)?;
        let byte_end = byte_off.checked_add(16).ok_or(Errno::EINVAL)?;
        let entry = desc_bytes.get(byte_off..byte_end).ok_or(Errno::EINVAL)?;
        let addr = u64::from_le_bytes(
            entry.get(0..8).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        let len = u32::from_le_bytes(
            entry.get(8..12).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        let flags = u16::from_le_bytes(
            entry.get(12..14).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        let next = u16::from_le_bytes(
            entry.get(14..16).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );

        if (flags & !ALLOWED_DESC_FLAGS) != 0 || len == 0 {
            return Err(Errno::EINVAL);
        }
        let len_usize = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        if flags & VRING_DESC_F_WRITE != 0 {
            if resp_gpa.is_some() || len_usize < 4 {
                return Err(Errno::EINVAL);
            }
            resp_gpa = Some(addr);
        } else {
            if resp_gpa.is_some() {
                return Err(Errno::EINVAL);
            }
            out_total = out_total.checked_add(len_usize).ok_or(Errno::EINVAL)?;
            if out_total > MAX_OUT_LEN {
                return Err(Errno::EINVAL);
            }
            out_descs.push((addr, len_usize));
        }
        if flags & VRING_DESC_F_NEXT == 0 {
            break;
        }
        idx = next;
    }
    let resp_gpa = resp_gpa.ok_or(Errno::EINVAL)?;
    if out_total < REQ_HDR_LEN {
        return Err(Errno::EINVAL);
    }
    Ok(VqCommitChain { out_descs, out_total, resp_gpa })
}

/// Validates and decodes an untrusted `F_COMMIT_VQ` OUT payload (`VqCommitReq` + `nr_runs`
/// `DirtyRun` entries) into `out_runs`, matching the vsock stream decoder's trust-boundary checks
/// (`len > 0`, host-page alignment, no overflow, and `end <= disk_size`).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(in crate::memory_backend) fn parse_vq_commit_req(
    bytes: &[u8],
    disk_size: u64,
    ps: u64,
    out_runs: &mut Vec<Range<u64>>,
) -> Result<(), Errno> {
    if ps == 0 {
        return Err(Errno::EINVAL);
    }
    let (hdr, body) = bytes.split_at_checked(8).ok_or(Errno::EINVAL)?;
    let flags = u32::from_le_bytes(
        hdr.get(0..4).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
    );
    let nr_runs = u32::from_le_bytes(
        hdr.get(4..8).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
    );
    if flags != cladefs_core::extent_requests::protocol::VIRTIO_EXTENT_COMMIT_DIRTY {
        return Err(Errno::EINVAL);
    }
    let expected_body = usize::try_from(nr_runs)
        .map_err(|_| Errno::EINVAL)?
        .checked_mul(16)
        .ok_or(Errno::EINVAL)?;
    if expected_body != body.len()
        || expected_body > cladefs_core::extent_requests::protocol::MAX_COMMIT_DIRTY_DATA
    {
        return Err(Errno::EINVAL);
    }
    out_runs.reserve(usize::try_from(nr_runs).map_err(|_| Errno::EINVAL)?);
    for chunk in body.chunks_exact(16) {
        let offset = u64::from_le_bytes(
            chunk.get(0..8).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        let len = u64::from_le_bytes(
            chunk.get(8..16).ok_or(Errno::EINVAL)?.try_into().map_err(|_| Errno::EINVAL)?,
        );
        if len == 0 || !offset.is_multiple_of(ps) || !len.is_multiple_of(ps) {
            return Err(Errno::EINVAL);
        }
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if end > disk_size {
            return Err(Errno::EINVAL);
        }
        out_runs.push(offset..end);
    }
    Ok(())
}

/// Sorts, coalesces, clamps to `0..disk_size`, and subtracts `lazy_ranges` from `raw_runs` +
/// `extra_pages` so a hostile guest naming untouched `Entry::Lazy` ranges cannot trigger
/// page-ins during `commit_disk`.
pub(in crate::memory_backend) fn normalize_guest_dirty_runs(
    mut raw_runs: Vec<Range<u64>>,
    extra_pages: &BTreeSet<u64>,
    lazy_ranges: &[Range<u64>],
    disk_size: u64,
    ps: u64,
    out: &mut Vec<Range<u64>>,
) {
    raw_runs.sort_unstable_by_key(|r| r.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(raw_runs.len());
    for r in raw_runs {
        let end = r.end.min(disk_size);
        if r.start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && r.start <= last.end
        {
            last.end = last.end.max(end);
        } else {
            merged.push(r.start..end);
        }
    }
    let mut combined = Vec::new();
    merge_dirty_runs(&merged, extra_pages, disk_size, ps, &mut combined);
    out.clear();
    let mut li = 0usize;
    for r in combined {
        let mut at = r.start;
        while li < lazy_ranges.len() && lazy_ranges[li].end <= at {
            li += 1;
        }
        let mut j = li;
        while at < r.end && j < lazy_ranges.len() && lazy_ranges[j].start < r.end {
            if at < lazy_ranges[j].start {
                let end = lazy_ranges[j].start.min(r.end);
                match out.last_mut() {
                    Some(last) if last.end == at => last.end = end,
                    _ => out.push(at..end),
                }
            }
            at = at.max(lazy_ranges[j].end);
            j += 1;
        }
        if at < r.end {
            match out.last_mut() {
                Some(last) if last.end == at => last.end = r.end,
                _ => out.push(at..r.end),
            }
        }
    }
}

/// Merges sorted non-overlapping `runs` and sorted `extra_pages` into coalesced runs clamped
/// to `0..disk_size`.
pub(super) fn merge_dirty_runs(
    runs: &[Range<u64>],
    extra_pages: &BTreeSet<u64>,
    disk_size: u64,
    ps: u64,
    out: &mut Vec<Range<u64>>,
) {
    out.clear();
    let push = |out: &mut Vec<Range<u64>>, start: u64, end: u64| {
        let end = end.min(disk_size);
        if start >= end {
            return;
        }
        if let Some(last) = out.last_mut()
            && start <= last.end
        {
            last.end = last.end.max(end);
        } else {
            out.push(start..end);
        }
    };
    let mut ki = runs.iter().peekable();
    let mut ei = extra_pages.iter().copied().peekable();
    loop {
        match (ki.peek(), ei.peek()) {
            (Some(kr), Some(&ep)) => {
                if kr.start <= ep {
                    let kr = ki.next().unwrap();
                    push(out, kr.start, kr.end);
                } else {
                    let ep = ei.next().unwrap();
                    push(out, ep, ep.saturating_add(ps));
                }
            }
            (Some(_), None) => {
                let kr = ki.next().unwrap();
                push(out, kr.start, kr.end);
            }
            (None, Some(_)) => {
                let ep = ei.next().unwrap();
                push(out, ep, ep.saturating_add(ps));
            }
            (None, None) => break,
        }
    }
}
