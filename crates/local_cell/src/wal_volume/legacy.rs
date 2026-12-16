// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The retired ring reclaimed only closed segments. Even a clean shutdown left uploaded
//! commits in the active segment (board 17689). Verify the whole ring under both locks
//! before moving any segment out of the old writer's namespace.

use super::{CachingKms, RoutedBucket};
use crate::posix_wal::format::{
    BatchHeader, ChunkKind, EntryWire, PredecessorInfo, SECTOR_SIZE, SegmentHeader, Superblock,
    decode_batch_frame, open_entry_chunk, parse_segment_filename, segment_filename,
};
use anyhow::{Context as _, Result, ensure};
use bucket_cell::direct::{Buffer, aio::bypass};
use bucket_cell::keys::{self, CellKeys, Ring};
use bucket_cell::layout::{CellId, format_wal_uuid, new_wal_uuid_v7};
use extent_frame::Keys as _;
use host_fs::aio;
use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;

struct Coverage {
    epoch: u64,
    uploaded: u64,
    ring: Arc<Ring>,
}

impl Coverage {
    async fn read(bucket: &RoutedBucket, kms: &Arc<CachingKms>, cell: CellId) -> Result<Self> {
        let read = bucket_cell::states::read_trusted(bucket, cell).await?;
        let head = read.head()?.context("missing bucket head")?;
        ensure!(!head.deleted() && !head.shredded && head.forking().is_none(), "cell unavailable");
        // An attached WAL may still be the only copy. Legacy replay could renumber its
        // commits, so comparing commit numbers alone cannot discharge that attachment.
        ensure!(head.wal.is_none(), "cell still has a WAL attachment");
        let keys = CellKeys::fresh(cell, &head, Arc::clone(kms));
        let ring = keys::ring(bucket, &keys, cell, &head, true).await?;
        let recovered = bucket_cell::recovery::recover_under_from(
            bucket,
            cell,
            head.origin(),
            Some(head.clone()),
            &ring,
        )
        .await?;
        // As in closed-cell inspection, recovery can walk past the last state or restart
        // from a newer taking. Keep the proof tied to the record that supplied the keys.
        let version = read.version().context("missing taking record version")?;
        ensure!(
            bucket_cell::head::unchanged(Some(&head), recovered.head.as_ref())
                && bucket_cell::states::unchanged(bucket, cell, version).await?,
            "cell changed during legacy WAL verification"
        );
        let uploaded = recovered.state.last_commit.map_or(0, extent_frame::segment::epoch_of);
        Ok(Self { epoch: head.epoch, uploaded, ring })
    }

    fn verify(&self, wal_id: [u8; 16], entry: &EntryWire) -> Result<()> {
        let keys = self.ring.of(entry.cell.id);
        let dek = keys.dek(entry.key_id).context("missing legacy WAL key")?;
        let plain = open_entry_chunk(wal_id, entry, dek)?;
        // A newer taking can have superseded an Ordered branch at the same
        // sequence. The old drainer skipped foreign epochs as well as covered commits.
        ensure!(entry.head_epoch <= self.epoch, "WAL epoch ahead of the bucket");
        if entry.kind == ChunkKind::Reset {
            // A reset starts an attachment. It never excuses an earlier uncovered commit.
            ensure!(plain.is_empty(), "nonempty WAL reset");
        } else {
            ensure!(
                entry.commit_seq <= self.uploaded,
                "commit {} exceeds uploaded commit {}",
                entry.commit_seq,
                self.uploaded
            );
        }
        Ok(())
    }
}

// A segment name is canonical. Count the names before walking the range so a sparse
// directory cannot force either an enormous allocation or a walk to u64::MAX.
async fn segments(dir: &Path) -> Result<Option<RangeInclusive<u64>>> {
    let mut entries = aio::read_dir(dir).await?;
    let (mut first, mut last, mut count) = (u64::MAX, 0, 0u64);
    while let Some(entry) = entries.next_entry().await? {
        tokio::task::yield_now().await;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(seq) = parse_segment_filename(name) else {
            ensure!(
                !(name.starts_with("seg-") && name.ends_with(".wal")),
                "invalid legacy WAL segment name {name}"
            );
            continue;
        };
        first = first.min(seq);
        last = last.max(seq);
        count = count.checked_add(1).context("legacy WAL segment count overflow")?;
    }
    if count == 0 {
        return Ok(None);
    }
    ensure!(
        last.checked_sub(first).and_then(|n| n.checked_add(1)) == Some(count),
        "gap in legacy WAL segments {first}..={last}"
    );
    Ok(Some(first..=last))
}

struct Scan<F> {
    resolve: Option<F>,
    source: Option<(Arc<RoutedBucket>, Arc<CachingKms>)>,
    cells: HashMap<CellId, Coverage>,
    previous: Option<PredecessorInfo>,
    batch: Option<u64>,
}

impl<F: FnOnce() -> Result<(Arc<RoutedBucket>, Arc<CachingKms>)>> Scan<F> {
    async fn verify(&mut self, wal_id: [u8; 16], entry: &EntryWire) -> Result<()> {
        if let Some(resolve) = self.resolve.take() {
            self.source = Some(resolve()?);
        }
        let (bucket, kms) = self.source.as_ref().context("no legacy WAL bucket")?;
        // Bound retained key rings even if every frame names a different cell. Recovery
        // state is dropped before reading the next cell.
        if self.cells.len() >= 64 && !self.cells.contains_key(&entry.cell) {
            self.cells.clear();
        }
        let coverage = match self.cells.entry(entry.cell) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                // A bucket GET can otherwise retry forever. Bound the whole lookup
                // (including KMS and recovery), not the scan of a large healthy ring.
                let lookup = Coverage::read(bucket, kms, entry.cell);
                let coverage = tokio::time::timeout(std::time::Duration::from_secs(30), lookup)
                    .await
                    .context("legacy WAL bucket verification timed out")??;
                e.insert(coverage)
            }
        };
        coverage.verify(wal_id, entry)
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    async fn segment(&mut self, path: &Path, seq: u64, sb: Superblock) -> Result<()> {
        let file = aio::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .await?;
        let meta = file.metadata().await?;
        ensure!(
            meta.is_file() && meta.len() == sb.segment_bytes,
            "legacy WAL segment {} has unexpected size {} or type",
            path.display(),
            meta.len()
        );
        bypass(&file, path).await?;
        let mut sector = Buffer::new(SECTOR_SIZE);
        file.read_exact_at(sector.bytes_mut(), 0).await?;
        let header = SegmentHeader::decode(sector.bytes())?;
        ensure!(
            header.wal_id == sb.wal_id
                && header.segment_seq == seq
                && header.segment_bytes == sb.segment_bytes,
            "legacy WAL segment header mismatch"
        );
        if let Some(previous) = self.previous {
            ensure!(header.predecessor == previous, "legacy WAL predecessor mismatch");
        }

        let mut offset = SECTOR_SIZE as u64;
        let mut last_crc = 0;
        while offset < sb.segment_bytes {
            // Real disk operations can all complete inline. Return to the daemon's
            // shutdown select between bounded reads even on a warm key cache.
            tokio::task::yield_now().await;
            file.read_exact_at(sector.bytes_mut(), offset).await?;
            if sector.bytes().iter().all(|b| *b == 0) {
                verify_tail(&file, offset, sb.segment_bytes, Tail::Zero).await?;
                break;
            }
            let bh = BatchHeader::decode(sector.bytes())
                .context("malformed or unverifiable batch header in legacy WAL segment")?;
            ensure!(
                bh.wal_id == sb.wal_id && bh.segment_seq <= seq,
                "unexpected WAL segment sequence or identity"
            );
            if bh.segment_seq < seq {
                verify_tail(&file, offset, sb.segment_bytes, Tail::Recycled(sb.wal_id, seq))
                    .await?;
                break;
            }
            if let Some(previous) = self.batch {
                ensure!(previous.checked_add(1) == Some(bh.batch_seq), "legacy WAL batch gap");
            }
            let size = bh.frame_bytes()?;
            let end = offset.checked_add(size as u64).context("legacy frame overflow")?;
            ensure!(end <= sb.segment_bytes, "legacy WAL batch exceeds segment bounds");
            let mut frame = Buffer::new(size);
            file.read_exact_at(frame.bytes_mut(), offset).await?;
            let (decoded, entries, _) = decode_batch_frame(frame.bytes())?;
            ensure!(decoded == bh, "legacy WAL batch changed during read");
            for entry in entries {
                self.verify(sb.wal_id, &entry).await.with_context(|| {
                    format!(
                        "legacy POSIX WAL segment {seq}, batch {}, cell {}: cannot verify upload; \
                     preserve the WAL and recover with the previous release",
                        bh.batch_seq, entry.cell
                    )
                })?;
            }
            self.batch = Some(bh.batch_seq);
            last_crc = bh.header_crc;
            offset = end;
        }
        self.previous = Some(PredecessorInfo {
            seq,
            end_sector: offset.checked_div(SECTOR_SIZE as u64).context("sector size")?,
            last_crc,
        });
        Ok(())
    }
}

enum Tail {
    Zero,
    Recycled([u8; 16], u64),
}

// A stale or zeroed sector ends the current generation, as it ends the old release's own
// replay (`scan_segments` in 885c509). What that release would still replay past it, and so
// what retiring here could lose, is bounded by its interior-damage check: a CRC-valid header of
// this segment past the end. Refuse every such header, at every sector boundary, inside old
// frames too, whose lengths prove nothing (stricter than the old check, which also wanted the
// frame intact). Stale payload can spell the magic (a tenant ID); a header whose CRC fails
// the old release takes for a torn tail, and one of another WAL it never replays: all are
// passed over. A header this WAL wrote whole must decode: an unknown version is refused by
// name (doc-28).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
async fn verify_tail(file: &aio::File, mut offset: u64, end: u64, tail: Tail) -> Result<()> {
    let mut buf = Buffer::new(64 << 10);
    while offset < end {
        tokio::task::yield_now().await;
        let take = usize::try_from(end.saturating_sub(offset).min(buf.bytes().len() as u64))?;
        let bytes = buf.bytes_mut().get_mut(..take).context("tail bounds")?;
        file.read_exact_at(bytes, offset).await?;
        match tail {
            Tail::Zero => ensure!(
                bytes.iter().all(|&b| b == 0),
                "legacy WAL segment has non-zero bytes past zeroed header at {offset}"
            ),
            Tail::Recycled(id, seq) => {
                for sector in bytes.chunks_exact(SECTOR_SIZE) {
                    if BatchHeader::written_by(sector, id) {
                        let header = BatchHeader::decode(sector)
                            .context("batch header in recycled tail of legacy WAL segment")?;
                        ensure!(
                            header.segment_seq < seq,
                            "unexpected batch in recycled tail of legacy WAL segment {seq}"
                        );
                    }
                }
            }
        }
        offset = offset.saturating_add(take as u64);
    }
    Ok(())
}

pub(super) async fn verify_and_retire(
    dir: &Path,
    sb: Superblock,
    resolve: impl FnOnce() -> Result<(Arc<RoutedBucket>, Arc<CachingKms>)>,
) -> Result<()> {
    let Some(range) = segments(dir).await? else { return Ok(()) };
    let mut scan = Scan {
        resolve: Some(resolve),
        source: None,
        cells: HashMap::new(),
        previous: None,
        batch: None,
    };
    for seq in range.clone() {
        let path = dir.join(segment_filename(seq));
        scan.segment(&path, seq, sb)
            .await
            .with_context(|| format!("checking {}", path.display()))?;
    }
    if scan.batch.is_none() {
        return Ok(());
    }

    // Keep the original bytes for operators. A distinct directory per upgrade avoids
    // collisions after rollback. Retire in durable FIFO order like the old reclaimer:
    // after any crash, either release can open the remaining contiguous suffix.
    let archive = dir.join(format!("retired-{}", format_wal_uuid(new_wal_uuid_v7())));
    aio::create_dir(&archive).await?;
    aio::sync_dir(dir).await?;
    for seq in range {
        let name = segment_filename(seq);
        aio::rename(dir.join(&name), archive.join(&name)).await?;
        aio::sync_dir(&archive).await?;
        aio::sync_dir(dir).await?;
        tokio::task::yield_now().await;
    }
    log::info!("cladefs: retired legacy WAL segments to {}", archive.display());
    Ok(())
}
