// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Peer WAL takeover preflight and authenticated recovery staging (`docs/design/peer-wal.md`):
//! - [`preflight_peer`] verifies the attached backup peer is live with matching `incarnation`
//!   **before** `head::take` bumps `<C>head.epoch` (`check_peer_before_take`).
//! - [`fence_and_stage`] calls `PeerWalFenceAndRead`, verifies every segment log header and
//!   record MAC under the cell's `keys::Ring`, and stages reconstructed `open-segments/<cell>/<seg>`,
//!   `logs/<cell>/<seg>`, `extents/<cell>/<seq>`, and `wal` start files into `dir` so
//!   `wal::recover` + `Uploader` upload them to S3 before clearing `<C>head.wal_peer`
//!   (`upload_before_clear`).

use super::{PeerWalClient, PeerWalError, ReplicaRecord};
use crate::dir::{Dir, File as _};
use crate::layout::{
    EXTENTS, LOGS, OPEN_SEGMENTS, SegmentId, extent_path, log_path, open_segment_path,
};
use crate::wal::{LogHeader, LogRecord, StartFile};
use anyhow::{Context as _, Error, ensure};
use bucket_cell::keys::Ring;
use bucket_cell::layout::{CellId, WalPeer};
use extent_frame::segment::epoch_of;
use std::collections::BTreeMap;
use std::path::Path;

/// Preflights `peer` (`PeerWalCheck`) before bumping `<C>head.epoch` (`check_peer_before_take`).
///
/// Fails with [`PeerWalError::WrongIncarnation`] if `peer` restarted or [`PeerWalError::Unavailable`]
/// if unreachable, leaving `<C>head` untouched so a still-live writer is never fenced.
pub async fn preflight_peer(
    client: &dyn PeerWalClient,
    cell: CellId,
    peer: &WalPeer,
) -> Result<(), PeerWalError> {
    let ok = client.check_peer(cell, peer).await?;
    if bucket_cell::buggify!(0.25) {
        bucket_cell::buggify::hold(std::time::Duration::from_millis(500)).await;
    }
    if ok { Ok(()) } else { Err(PeerWalError::WrongIncarnation) }
}

/// Fences `peer` at `new_epoch`, reads all stored [`ReplicaRecord`]s, authenticates every header
/// and record MAC under `keys`, and stages reconstructed segment logs and own extents into `dir`.
///
/// `cold_last_commit` is the cell's latest commit already acknowledged in object storage
/// (`state.last_commit`): any segment whose records are all `<= epoch_of(cold_last_commit)` is
/// already in S3 and skipped cleanly (covering untrimmed segments from a `B1 -> B2` handoff).
///
/// Returns the highest recovered commit number (`0` if `peer` held no commits past
/// `cold_last_commit`).
pub async fn fence_and_stage<D: Dir>(
    client: &dyn PeerWalClient,
    cell: CellId,
    new_epoch: u64,
    peer: &WalPeer,
    dir: &D,
    keys: &Ring,
    cold_last_commit: Option<u64>,
) -> Result<u64, Error> {
    if bucket_cell::buggify!(0.25) {
        bucket_cell::buggify::hold(std::time::Duration::from_millis(500)).await;
    }
    let records = client
        .fence_and_read(cell, new_epoch, peer)
        .await
        .with_context(|| format!("fencing and reading peer WAL {} for {cell}", peer.addr))?;
    stage_recovered_records(cell, &records, dir, keys, cold_last_commit)
}

/// Authenticates `records` under `keys` and writes reconstructed segment logs and own extents into
/// `dir` (so `local_cell::wal::recover` recovers and uploads them).
pub fn stage_recovered_records<D: Dir>(
    cell: CellId,
    records: &[ReplicaRecord],
    dir: &D,
    keys: &Ring,
    cold_last_commit: Option<u64>,
) -> Result<u64, Error> {
    let cold_acked = cold_last_commit.map_or(0, epoch_of);
    if records.is_empty() {
        return Ok(0);
    }

    // Group by segment in order, keeping the first header per segment, all framed records,
    // own extents, and the segment's highest commit number.
    struct SegGroup<'a> {
        max_commit: u64,
        header: &'a [u8],
        framed: Vec<&'a [u8]>,
        own_extents: Vec<(u64, &'a [u8])>,
    }

    let mut by_segment: BTreeMap<u64, SegGroup<'_>> = BTreeMap::new();
    for record in records {
        record.check_bounds().map_err(|e| anyhow::anyhow!("{e}"))?;
        let entry = by_segment.entry(record.segment).or_insert_with(|| SegGroup {
            max_commit: 0,
            header: &[],
            framed: Vec::new(),
            own_extents: Vec::new(),
        });
        entry.max_commit = entry.max_commit.max(record.commit_seq);
        if !record.log_header.is_empty() && entry.header.is_empty() {
            entry.header = record.log_header.as_slice();
        }
        entry.framed.push(record.framed_record.as_slice());
        for (seq, bytes) in &record.own_extents {
            entry.own_extents.push((*seq, bytes.as_slice()));
        }
    }

    // Filter out segments already completely acknowledged in object storage (including any
    // untrimmed partial segment captured during a `B1 -> B2` make-before-break handoff).
    by_segment.retain(|_, group| group.max_commit > cold_acked);
    if by_segment.is_empty() {
        return Ok(0);
    }

    // Authenticate every remaining segment's log header + framed records under `keys` BEFORE
    // writing anything to `dir`.
    let mut verified_logs: Vec<(u64, Vec<u8>)> = Vec::with_capacity(by_segment.len());
    let mut own_extents: BTreeMap<u64, &[u8]> = BTreeMap::new();
    let mut max_recovered: u64 = 0;
    let mut first_commit_epoch: Option<u64> = None;

    for (seg_num, group) in by_segment {
        let seg_id = SegmentId { cell: cell.id, number: seg_num };
        ensure!(
            group.header.len() == crate::wal::LOG_RECORDS as usize,
            "peer WAL segment {seg_id:?} missing 4 KiB log header"
        );
        let header = LogHeader::of(group.header, seg_id)
            .ok_or_else(|| anyhow::anyhow!("peer WAL segment {seg_id:?} has corrupt log header"))?;
        let encryption = header
            .encryption(seg_id, keys)
            .with_context(|| format!("authenticating peer WAL segment {seg_id:?} header"))?;

        let total_len: usize =
            group.header.len() + group.framed.iter().map(|r| r.len()).sum::<usize>();
        let mut assembled = Vec::with_capacity(total_len);
        assembled.extend_from_slice(group.header);
        for rec in group.framed {
            assembled.extend_from_slice(rec);
        }
        // Verifies every record's salted framing and MAC under `encryption`.
        let decoded = LogRecord::decode(&assembled, seg_id, Some(&encryption))
            .with_context(|| format!("authenticating peer WAL segment {seg_id:?} records"))?;
        ensure!(!decoded.is_empty(), "peer WAL segment {seg_id:?} decoded zero authentic records");
        for rec in &decoded {
            if let Some(&first) = rec.contents.commits.first() {
                first_commit_epoch.get_or_insert(epoch_of(first));
            }
            if let Some(&last) = rec.contents.commits.last() {
                max_recovered = max_recovered.max(epoch_of(last));
            }
            if let Some(cont) = &rec.contents.continued {
                max_recovered = max_recovered.max(epoch_of(cont.commit));
            }
        }
        for (seq, bytes) in group.own_extents {
            own_extents.insert(seq, bytes);
        }
        verified_logs.push((seg_num, assembled));
    }
    bucket_cell::buggify::probe("peer_wal.recovery_staged");
    bucket_cell::buggify::probe_max("peer_wal.recovery_segments", verified_logs.len() as u64);
    bucket_cell::buggify::probe_max("peer_wal.recovery_own_extents", own_extents.len() as u64);
    bucket_cell::buggify::sometimes("peer_wal.recovery_with_own_extents", !own_extents.is_empty());

    // Verify contiguity with object storage (`cold_acked`): refuse a gap between S3 and the peer.
    if let Some(first_epoch) = first_commit_epoch {
        ensure!(
            first_epoch <= cold_acked.saturating_add(1),
            "peer WAL gap for cell {cell}: cold_acked={cold_acked}, first recovered commit={first_epoch}"
        );
    }

    // Authenticate own extents under `keys` before staging them.
    let cell_keys = keys.of(cell.id);
    for (&seq, &bytes) in &own_extents {
        extent_frame::footer(bytes, &cell_keys)
            .with_context(|| format!("authenticating peer WAL own extent {cell}/{seq}"))?;
    }

    // Stage verified own extents, empty raw segment files (required by `wal::recover` to inspect
    // `logs/<cell>/<seg>` and restore `Runs::Held`), and segment logs into `dir`.
    if !own_extents.is_empty() {
        ensure_dir(dir, EXTENTS)?;
    }
    for (seq, bytes) in own_extents {
        let path = extent_path(extent_device::ExtentId { cell: cell.id, sequence: seq });
        if let Some(parent) = Path::new(&path).parent().and_then(|p| p.to_str()) {
            ensure_dir(dir, parent)?;
        }
        let f = create_file(dir, &path, true)?;
        f.write_at(bytes, 0)?;
    }
    ensure_dir(dir, OPEN_SEGMENTS)?;
    ensure_dir(dir, LOGS)?;
    for (seg_num, assembled) in verified_logs {
        let seg_id = SegmentId { cell: cell.id, number: seg_num };
        let raw_path = open_segment_path(seg_id);
        if let Some(parent) = Path::new(&raw_path).parent().and_then(|p| p.to_str()) {
            ensure_dir(dir, parent)?;
        }
        let _raw = create_file(dir, &raw_path, true)?;

        let path = log_path(seg_id);
        if let Some(parent) = Path::new(&path).parent().and_then(|p| p.to_str()) {
            ensure_dir(dir, parent)?;
        }
        let f = create_file(dir, &path, false)?;
        f.write_at(&assembled, 0)?;
    }

    // Write the WAL start file matching `cold_last_commit` so `Wal::rebase` matches `heads[0]`.
    let (mut start_file, _) = StartFile::read(dir)?;
    start_file.write(dir, cold_last_commit)?;

    Ok(max_recovered)
}

fn create_file<D: Dir>(dir: &D, path: &str, data: bool) -> Result<D::File, Error> {
    match dir.remove(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(dir.create(path, data)?)
}

fn ensure_dir<D: Dir>(dir: &D, path: &str) -> Result<(), Error> {
    match dir.create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err.into()),
    }
}
