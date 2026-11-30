// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Fuchsia's `src/storage/fxfs/src/object_store/journal/checksum_list.rs`. cladefs: ranges are within
// extents of the extent store (backlog doc-4), so entries are found by extent and offset, not by
// device offset.

use crate::checksum::{Checksum, fletcher64};
use crate::errors::FxfsError;
use crate::filesystem::MAX_BLOCK_SIZE;
use crate::range::RangeExt;
use anyhow::{Error, anyhow, ensure};
use std::collections::BTreeMap;
use std::ops::Range;
use storage_device::{Device, ExtentId, ExtentRange};

#[derive(Clone, Debug, Eq, PartialEq)]
enum ChecksumState {
    Unverified(Vec<Checksum>),
    Valid,
    Invalid,
}

impl ChecksumState {
    fn checksum(&mut self) -> Option<&mut Vec<Checksum>> {
        if let ChecksumState::Unverified(c) = self { Some(c) } else { None }
    }
}

/// A block of a `ChecksumEntry`.
#[derive(Clone, Debug)]
struct Block {
    state: ChecksumState,
    /// The journal offset at which the block was deallocated, which it holds valid until:
    /// u64::MAX, until it is.
    end_journal_offset: u64,
    /// cladefs: the references it has that a reflink added, each of which goes before the block does.
    shared: u64,
}

impl Block {
    fn new(checksum: Checksum) -> Self {
        Self {
            state: ChecksumState::Unverified(vec![checksum]),
            end_journal_offset: u64::MAX,
            shared: 0,
        }
    }

    /// One of the block's references goes: the block with its last.
    fn release(&mut self, journal_offset: u64) {
        match self.shared {
            0 => self.end_journal_offset = journal_offset,
            _ => self.shared -= 1,
        }
    }

    /// The block has one more reference. One deallocated already, which is dead otherwise, was
    /// deallocated in the same transaction as this, which replay gives in the mutations' order.
    fn reference(&mut self) {
        if self.end_journal_offset == u64::MAX {
            self.shared += 1;
        } else {
            self.end_journal_offset = u64::MAX;
        }
    }
}

#[derive(Clone, Debug)]
struct ChecksumEntry {
    // |start| is the journal_offset at which this range was written.
    start_journal_offset: u64,
    extent: ExtentId,
    device_range: Range<u64>,
    // Holds checksums that cover |device_range| that should hold valid from
    // start_journal_offset..end_journal_offset.
    // |end_journal_offset| is the journal_offset at which the checksum range was deallocated.
    // |end_journal_offset| defaults to u64::MAX but may be lowered if a range is deallocated.
    checksums: Vec<Block>,
}

#[derive(Clone, Default)]
pub struct ChecksumList {
    // The offset that is known to have been flushed to the device.  Any entries in the journal that
    // are prior to this point are ignored since there is no need to verify those checksums.
    flushed_offset: u64,

    // This is a list of checksums that we might need to verify, in journal order.
    checksum_entries: Vec<ChecksumEntry>,

    // Records a mapping from the extent and *ending* offset of the range, to the entry index.
    device_offset_to_checksum_entry: BTreeMap<(ExtentId, u64), usize>,

    // The maximum chunk size within checksum_entries which determines the size of the buffer we
    // need to allocate during verification.
    max_chunk_size: u64,
}

impl ChecksumList {
    pub fn new(flushed_offset: u64) -> Self {
        ChecksumList { flushed_offset, ..Default::default() }
    }

    /// Adds an extent that might need its checksum verifying.  Extents must be pushed in
    /// journal-offset order.
    pub fn push(
        &mut self,
        journal_offset: u64,
        device_range: ExtentRange,
        mut checksums: &[u64],
        first_write: bool,
    ) -> Result<(), Error> {
        if journal_offset < self.flushed_offset {
            // Ignore anything that was prior to being flushed.
            return Ok(());
        }
        let ExtentRange { extent, range: mut device_range } = device_range;
        // cladefs: as a journal record says, which may be anything: they must divide the range into
        // chunks no larger than a block may be.
        let len = device_range.length()?;
        ensure!(
            !checksums.is_empty()
                && len >= checksums.len() as u64
                && len % checksums.len() as u64 == 0
                && len / checksums.len() as u64 <= MAX_BLOCK_SIZE.get(),
            anyhow!(FxfsError::Inconsistent).context("Bad checksums for a device range")
        );
        let chunk_size = len / checksums.len() as u64;
        if chunk_size > self.max_chunk_size {
            self.max_chunk_size = chunk_size;
        }

        // Copy on write extents will always write to new device ranges. However, overwrite extents
        // will continue to write to the same device range repeatedly. On every write, a new
        // checksum is emitted for each block in the range.
        //
        // When replaying the journal, it's valid for any of the possible checksums to match,
        // because any or all of the future writes to the range may have gone through. The only
        // time that matters is when the first write to that block has happened during this replay,
        // since that's the only thing we can actually roll back. On the first write, we create the
        // checksum entry, and if any further checksums come in, we add them to the existing list.
        //
        // cladefs: a reflink's extents share a block and never write it, so they add no checksums.
        // What they change is when it dies (`mark_referenced`).
        let mut gap_entries = Vec::new();
        let mut r = self
            .device_offset_to_checksum_entry
            .range((extent, device_range.start + 1)..=(extent, u64::MAX));
        while let Some((_, index)) = r.next() {
            let entry = &mut self.checksum_entries[*index];
            if entry.device_range.start >= device_range.end {
                break;
            }

            // Put the gap aside for later.
            let gap = device_range.start..entry.device_range.start;
            let gap_checksums = if gap.is_empty() {
                &[]
            } else {
                let (head, tail) =
                    checksums.split_at(((gap.end - gap.start) / chunk_size) as usize);
                checksums = tail;
                head
            };

            // Check that the checksums match.
            ensure!(
                (entry.device_range.end - entry.device_range.start) / entry.checksums.len() as u64
                    == chunk_size,
                anyhow!(FxfsError::Inconsistent)
                    .context("Wrong number of checksums for device range"),
            );

            let overlap = std::cmp::max(device_range.start, entry.device_range.start)
                ..std::cmp::min(device_range.end, entry.device_range.end);
            let entry_checksums = &mut entry.checksums[((overlap.start - entry.device_range.start)
                / chunk_size) as usize
                ..((overlap.end - entry.device_range.start) / chunk_size) as usize];

            let (head, tail) = checksums.split_at(entry_checksums.len());
            checksums = tail;
            for (block, new_checksum) in entry_checksums.iter_mut().zip(head.iter()) {
                block.state.checksum().unwrap().push(*new_checksum);
            }
            device_range.start = overlap.end;

            // Now that we no longer need entry, we can insert the gap into checksum_entries, but we
            // can't touch device_offset_to_checksum_entry until after the loop.
            if !gap.is_empty() && first_write {
                gap_entries.push(((extent, gap.end), self.checksum_entries.len()));
                self.checksum_entries.push(ChecksumEntry {
                    start_journal_offset: journal_offset,
                    extent,
                    device_range: gap,
                    checksums: gap_checksums.iter().map(|c| Block::new(*c)).collect(),
                });
            }

            if device_range.is_empty() {
                break;
            }
        }

        // Add the gap entries we couldn't add earlier.
        self.device_offset_to_checksum_entry.extend(gap_entries);

        // Add any remainder.
        if !device_range.is_empty() && first_write {
            self.device_offset_to_checksum_entry
                .insert((extent, device_range.end), self.checksum_entries.len());
            self.checksum_entries.push(ChecksumEntry {
                start_journal_offset: journal_offset,
                extent,
                device_range,
                checksums: checksums.iter().map(|c| Block::new(*c)).collect(),
            });
        }

        Ok(())
    }

    /// Marks an extent as deallocated.  If this journal-offset ends up being replayed, it means
    /// that we can skip a previously queued checksum: cladefs, of the blocks with no other reference.
    pub fn mark_deallocated(&mut self, journal_offset: u64, device_range: ExtentRange) {
        self.for_each_block(journal_offset, device_range, |block| block.release(journal_offset));
    }

    /// cladefs: marks an extent as referenced `delta` times more, or fewer: a reflink. A block a file
    /// still holds must be right, whichever of its references went: skipping its checksum for the
    /// first to go, a write the crash lost was replayed, and the other reference read what the
    /// device held.
    pub fn mark_referenced(&mut self, journal_offset: u64, device_range: ExtentRange, delta: i64) {
        self.for_each_block(journal_offset, device_range, |block| {
            for _ in 0..delta.unsigned_abs() {
                if delta > 0 { block.reference() } else { block.release(journal_offset) }
            }
        });
    }

    /// Calls `each` for the blocks of the entries in `device_range`, unless what's at
    /// `journal_offset` was flushed.
    fn for_each_block(
        &mut self,
        journal_offset: u64,
        device_range: ExtentRange,
        mut each: impl FnMut(&mut Block),
    ) {
        if journal_offset < self.flushed_offset {
            // Ignore anything that was prior to being flushed.
            return;
        }
        let ExtentRange { extent, range: mut device_range } = device_range;
        let mut r = self
            .device_offset_to_checksum_entry
            .range((extent, device_range.start + 1)..=(extent, u64::MAX));
        while let Some((_, index)) = r.next() {
            let entry = &mut self.checksum_entries[*index];
            if entry.device_range.start >= device_range.end {
                break;
            }
            let chunk_size =
                (entry.device_range.length().unwrap() / entry.checksums.len() as u64) as usize;
            let checksum_index_start = if device_range.start < entry.device_range.start {
                0
            } else {
                (device_range.start - entry.device_range.start) as usize / chunk_size
            };
            // Figure out the overlap.
            if entry.device_range.end >= device_range.end {
                let checksum_index_end =
                    (device_range.end - entry.device_range.start) as usize / chunk_size;
                // This entry covers the remainder.
                entry.checksums[checksum_index_start..checksum_index_end]
                    .iter_mut()
                    .for_each(&mut each);
                break;
            }
            entry.checksums[checksum_index_start..].iter_mut().for_each(&mut each);
            device_range.start = entry.device_range.end;
        }
    }

    /// Verifies the checksums in the list.  `journal_offset` should indicate the last journal
    /// offset read and verify will return the journal offset that it is safe to replay up to.
    /// `flushed_offset` indicates the offset that we know to have been flushed and so we don't need
    /// to perform verification.
    pub async fn verify(
        &mut self,
        device: &dyn Device,
        mut journal_offset: u64,
    ) -> Result<u64, Error> {
        let mut buf = device.allocate_buffer(self.max_chunk_size as usize).await;
        'try_again: loop {
            for e in &mut self.checksum_entries {
                if e.start_journal_offset >= journal_offset {
                    break;
                }
                let chunk_size =
                    (e.device_range.length().unwrap() / e.checksums.len() as u64) as usize;
                let mut offset = e.device_range.start;
                for block in e.checksums.iter_mut() {
                    // We only need to verify the checksum if we know the dependency isn't going to
                    // be replayed and we can skip verifications that we know were done on the
                    // previous iteration of the loop.
                    if block.end_journal_offset >= journal_offset {
                        if let Some(checksums) = block.state.checksum() {
                            device.read(e.extent, offset, buf.subslice_mut(0..chunk_size)).await?;
                            let found_checksum =
                                fletcher64(buf.subslice(0..chunk_size).as_slice(), 0);
                            if checksums
                                .iter()
                                .find(|&&checksum| checksum == found_checksum)
                                .is_some()
                            {
                                block.state = ChecksumState::Valid;
                            } else {
                                block.state = ChecksumState::Invalid;
                            }
                        }
                        if block.state == ChecksumState::Invalid {
                            // Verification failed, so we need to reset the journal_offset to
                            // before this entry and try again.
                            journal_offset = e.start_journal_offset;
                            continue 'try_again;
                        }
                    }
                    offset += chunk_size as u64;
                }
            }
            return Ok(journal_offset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ChecksumList;
    use crate::checksum::fletcher64;
    use storage_device::fake_device::{DEFAULT_CELL, FakeDevice};
    use storage_device::{Device, ExtentId, ExtentRange};

    /// The device's one extent.
    const E: ExtentId = ExtentId::new(DEFAULT_CELL, 0);

    /// A block a reflink shares is alive until its last reference goes, and a write of it the
    /// device lost is found until then, whichever reference went first.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_a_block_is_verified_until_its_last_reference_goes() {
        let device = FakeDevice::new(2048, 512);
        let mut buffer = device.allocate_buffer(512).await;
        buffer.as_mut().copy_from_slice(&[1; 512]);
        device.write(E, 0, buffer.as_ref()).await.expect("write failed");
        let range = ExtentRange::new(E, 0..512);
        let mut list = ChecksumList::new(0);
        // What the device was to hold, which it doesn't: the write was lost.
        list.push(1, range.clone(), &[fletcher64(&[2; 512], 0)], true).unwrap();
        list.mark_referenced(2, range.clone(), 1);

        // A reference goes, and the block stays: replay stops before its write.
        list.mark_deallocated(3, range.clone());
        assert_eq!(list.clone().verify(&device, 10).await.expect("verify failed"), 1);

        // The last goes, and if that's replayed nothing holds the block: if not, it stops.
        list.mark_referenced(4, range.clone(), -1);
        assert_eq!(list.clone().verify(&device, 10).await.expect("verify failed"), 10);
        assert_eq!(list.clone().verify(&device, 4).await.expect("verify failed"), 1);
    }

    /// A transaction that deallocates a block of one extent and references it for another, as a
    /// reflink over a reflink of the same block does, leaves it alive.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_a_block_referenced_as_it_is_deallocated_stays() {
        let device = FakeDevice::new(2048, 512);
        let mut buffer = device.allocate_buffer(512).await;
        buffer.as_mut().copy_from_slice(&[1; 512]);
        device.write(E, 0, buffer.as_ref()).await.expect("write failed");
        let range = ExtentRange::new(E, 0..512);
        let mut list = ChecksumList::new(0);
        list.push(1, range.clone(), &[fletcher64(&[2; 512], 0)], true).unwrap();
        list.mark_deallocated(2, range.clone());
        list.mark_referenced(2, range.clone(), 1);
        assert_eq!(list.clone().verify(&device, 10).await.expect("verify failed"), 1);
    }

    /// cladefs: a journal record's checksums say what chunks its range is in, which may be anything.
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_checksums_that_do_not_divide_a_range() {
        let mut list = ChecksumList::new(0);
        list.push(1, ExtentRange::new(E, 0..4096), &[], true).expect_err("no checksums");
        list.push(1, ExtentRange::new(E, 0..1), &[1, 2], true).expect_err("more than bytes");
        list.push(1, ExtentRange::new(E, 0..4097), &[1, 2], true).expect_err("uneven chunks");
        list.push(1, ExtentRange::new(E, 0..1 << 40), &[1], true).expect_err("a huge chunk");
        list.push(1, ExtentRange::new(E, 0..8192), &[1, 2], true).expect("good checksums");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_verify() {
        let device = FakeDevice::new(2048, 512);
        let mut buffer = device.allocate_buffer(2048).await;
        let mut list = ChecksumList::new(0);

        buffer.as_mut().subslice_mut(0..512).copy_from_slice(&[1; 512]);
        buffer.as_mut().subslice_mut(512..1024).copy_from_slice(&[2; 512]);
        buffer.as_mut().subslice_mut(1024..1536).copy_from_slice(&[3; 512]);
        buffer.as_mut().subslice_mut(1536..2048).copy_from_slice(&[4; 512]);
        device.write(E, 512, buffer.as_ref()).await.expect("write failed");
        list.push(
            1,
            ExtentRange::new(E, 512..2048),
            &[fletcher64(&[1; 512], 0), fletcher64(&[2; 512], 0), fletcher64(&[3; 512], 0)],
            true,
        )
        .unwrap();

        // All entries should pass.
        assert_eq!(list.clone().verify(&device, 10).await.expect("verify failed"), 10);

        // Corrupt the middle of the three 512 byte blocks.
        buffer.as_mut().subslice_mut(512..513).copy_from_slice(&[0]);
        device.write(E, 512, buffer.as_ref()).await.expect("write failed");

        // Verification should fail now.
        assert_eq!(list.clone().verify(&device, 10).await.expect("verify failed"), 1);

        // Mark the middle block as deallocated and then it should pass again.
        list.mark_deallocated(2, ExtentRange::new(E, 1024..1536));
        assert_eq!(list.clone().verify(&device, 10).await.expect("verify failed"), 10);

        // Add another entry followed by a deallocation.
        list.push(3, ExtentRange::new(E, 2048..2560), &[fletcher64(&[4; 512], 0)], true).unwrap();
        list.mark_deallocated(4, ExtentRange::new(E, 1536..2048));

        // All entries should validate.
        assert_eq!(list.clone().verify(&device, 10).await.expect("verify failed"), 10);

        // Now corrupt the block at 2048.
        buffer.as_mut().subslice_mut(1536..1537).copy_from_slice(&[0]);
        device.write(E, 512, buffer.as_ref()).await.expect("write failed");

        // This should only validate up to journal offset 3.
        assert_eq!(list.clone().verify(&device, 10).await.expect("verify failed"), 3);

        // Corrupt the block that was marked as deallocated in #4.
        buffer.as_mut().subslice_mut(1024..1025).copy_from_slice(&[0]);
        device.write(E, 512, buffer.as_ref()).await.expect("write failed");

        // The deallocation in #4 should be ignored and so validation should only succeed up
        // to offset 1.
        assert_eq!(list.verify(&device, 10).await.expect("verify failed"), 1);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_verify_entry_prior_to_flushed_offset_is_ignored() {
        let device = FakeDevice::new(2048, 512);
        let mut buffer = device.allocate_buffer(2048).await;
        let mut list = ChecksumList::new(2);

        buffer.as_mut().subslice_mut(0..512).copy_from_slice(&[1; 512]);
        buffer.as_mut().subslice_mut(512..1024).copy_from_slice(&[2; 512]);
        device.write(E, 512, buffer.as_ref()).await.expect("write failed");

        // This entry has the wrong checksum will fail, but it should be ignored anyway because it
        // is prior to the flushed offset.
        list.push(1, ExtentRange::new(E, 512..1024), &[fletcher64(&[2; 512], 0)], true).unwrap();

        list.push(2, ExtentRange::new(E, 1024..1536), &[fletcher64(&[2; 512], 0)], true).unwrap();

        assert_eq!(list.verify(&device, 10).await.expect("verify failed"), 10);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_deallocate_overlap() {
        let device = FakeDevice::new(2048, 512);
        let mut buffer = device.allocate_buffer(512).await;
        let mut list = ChecksumList::new(1);

        buffer.copy_from_slice(&[2; 512]);
        device.write(E, 2560, buffer.as_ref()).await.expect("write failed");

        list.push(2, ExtentRange::new(E, 512..1024), &[fletcher64(&[1; 512], 0)], true).unwrap();
        list.mark_deallocated(3, ExtentRange::new(E, 0..1024));
        list.push(4, ExtentRange::new(E, 2048..3072), &[fletcher64(&[2; 512], 0); 2], true)
            .unwrap();
        list.mark_deallocated(5, ExtentRange::new(E, 1536..2560));

        assert_eq!(list.verify(&device, 10).await.expect("verify failed"), 10);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_different_chunk_size() {
        let device = FakeDevice::new(2048, 512);
        let mut buffer = device.allocate_buffer(1024).await;
        let mut list = ChecksumList::new(1);

        buffer.copy_from_slice(&[2; 1024]);
        device.write(E, 1024, buffer.as_ref()).await.expect("write failed");

        let c0 = fletcher64(&[0; 512], 0);
        let c2 = fletcher64(&[2; 512], 0);

        list.push(1, ExtentRange::new(E, 1024..2048), &[c2, c2], true).unwrap();

        list.push(2, ExtentRange::new(E, 1024..2048), &[c0], false)
            .expect_err("Expected failure due to different chunk size");
        assert_eq!(list.verify(&device, 2).await.expect("verify failed"), 2);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_drop_unneeded_checksums_after_first_write() {
        let device = FakeDevice::new(2048, 512);
        let mut buffer = device.allocate_buffer(1024).await;
        let mut list = ChecksumList::new(1);

        buffer.copy_from_slice(&[2; 1024]);
        device.write(E, 1024, buffer.as_ref()).await.expect("write failed");

        let c1 = fletcher64(&[1; 512], 0);
        let c2 = fletcher64(&[2; 512], 0);

        list.push(1, ExtentRange::new(E, 1024..2048), &[c2, c2], true).unwrap();
        list.push(2, ExtentRange::new(E, 0..1024), &[c2, c1], false).unwrap();
        assert_eq!(list.verify(&device, 2).await.expect("verify failed"), 2);
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_overlapping_checksums() {
        let device = FakeDevice::new(2048, 512);
        let mut buffer = device.allocate_buffer(1024).await;
        let mut list = ChecksumList::new(1);

        buffer.copy_from_slice(&[2; 1024]);
        device.write(E, 1024, buffer.as_ref()).await.expect("write failed");

        let c1 = fletcher64(&[1; 512], 0);
        let c2 = fletcher64(&[2; 512], 0);

        list.push(1, ExtentRange::new(E, 1024..2048), &[c2, c2], true).unwrap();

        list.push(2, ExtentRange::new(E, 512..2560), &[c1, c1, c1, c1], false).unwrap();
        assert_eq!(list.verify(&device, 2).await.expect("verify failed"), 2);

        // Changing the data to ones should be fine now because the other checksums will match.
        buffer.copy_from_slice(&[1; 1024]);
        device.write(E, 1024, buffer.as_ref()).await.expect("write failed");
        assert_eq!(list.verify(&device, 4).await.expect("verify failed"), 4);
    }

    /// board 15076: with `barriers_enabled = false`, a crash can leave a journal block on the device
    /// before its newly-minted data extent was ever written. `ChecksumList::verify` reads the
    /// extent via `device.read(...).await?` and propagates `NoExtent` instead of treating it as
    /// `ChecksumState::Invalid` and rewinding `journal_offset`, permanently bricking mount.
    #[fuchsia_async::run_singlethreaded(test)]
    #[ignore = "board 15076: ChecksumList::verify fails with NoExtent on unwritten data extent instead of rewinding"]
    async fn test_verify_unwritten_extent_rewinds_instead_of_erroring() {
        let device = FakeDevice::new(2048, 512);
        let mut list = ChecksumList::new(1);

        // Push a checksum for an extent that never landed on `device`.
        let c = fletcher64(&[1; 512], 0);
        list.push(2, ExtentRange::new(E, 0..512), &[c], true).unwrap();

        let verified_offset = list
            .verify(&device, 10)
            .await
            .expect("verify should rewind past unwritten extent, not fail with NoExtent");
        assert_eq!(verified_offset, 2);
    }

    /// board 15077: two 4 KiB-aligned overlapping `DataChecksums` records whose gap is smaller than
    /// their `chunk_size` (e.g. `4096..12288` and `0..8192`, each with 1 checksum so
    /// `chunk_size = 8192 <= MAX_BLOCK_SIZE`) cause `ChecksumList::push` to insert a
    /// `ChecksumEntry` with an empty `checksums` vec, which panics with divide-by-zero in
    /// `ChecksumList::verify` (and on any subsequent overlapping `push`) during mount.
    #[fuchsia_async::run_singlethreaded(test)]
    #[ignore = "board 15077: crafted overlapping DataChecksums causes divide-by-zero panic in ChecksumList::verify"]
    async fn test_overlapping_misaligned_chunk_checksums_do_not_panic() {
        let device = FakeDevice::new(2048, 4096);
        let mut buffer = device.allocate_buffer(12288).await;
        buffer.fill(0x22);
        device.write(E, 0, buffer.as_ref()).await.expect("write failed");

        let mut list = ChecksumList::new(1);
        let c = fletcher64(&[0x22; 8192], 0);
        // Two 4 KiB-aligned ranges with chunk_size = 8192 (<= MAX_BLOCK_SIZE), gap = 4096 < 8192.
        list.push(2, ExtentRange::new(E, 4096..12288), &[c], true).unwrap();
        let res = list.push(3, ExtentRange::new(E, 0..8192), &[c], true);
        if res.is_ok() {
            // Expected: either `push` rejects misaligned chunk overlap with Err(Inconsistent),
            // or `verify` returns Ok/Err cleanly — NEVER a divide-by-zero panic.
            let _ = list.verify(&device, 10).await;
        }
    }

    /// `ChecksumList::mark_referenced` executes `for _ in 0..delta.unsigned_abs()` per block,
    /// while `Journal::validate_mutation` accepts any non-zero `i64` for
    /// `AllocatorMutation::Reference { delta }`. A single crafted journal record with
    /// `delta = i64::MAX` spins for 2^63-1 iterations on one block during mount (uninterruptible
    /// CPU hang / soft-lockup in the guest kernel), and repeated large positive deltas can wrap
    /// `Block::shared` in release builds.
    #[fuchsia_async::run_singlethreaded(test)]
    #[ignore = "board 15276: ChecksumList::mark_referenced loops O(|delta|) on untrusted Reference delta, hanging mount"]
    async fn test_mark_referenced_large_delta_completes_in_constant_time() {
        let mut list = ChecksumList::new(0);
        let range = ExtentRange::new(E, 0..4096);
        list.push(1, range.clone(), &[fletcher64(&[1; 4096], 0)], true).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let range_clone = range.clone();
        std::thread::spawn(move || {
            list.mark_referenced(2, range_clone.clone(), i64::MAX);
            list.mark_referenced(3, range_clone.clone(), i64::MAX);
            list.mark_referenced(4, range_clone.clone(), 2);
            list.mark_deallocated(5, range_clone);
            let _ = tx.send(list);
        });
        let mut list = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("mark_referenced(delta = i64::MAX) hung instead of completing in O(1)");

        // Even if an optimizer collapsed the loop, `shared` must not wrap to 0 and skip
        // verifying an invalid block.
        let device = FakeDevice::new(64, 4096);
        let verified = list.verify(&device, 10).await.unwrap();
        assert_eq!(
            verified, 1,
            "large positive reference deltas must not wrap shared refcount to 0 and skip verify"
        );
    }
}
