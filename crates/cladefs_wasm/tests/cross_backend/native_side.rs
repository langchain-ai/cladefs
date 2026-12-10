// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Native `aws-lc-rs` + `bucket_cell/full` side of the cross-backend interop test (compiled with
//! native `BucketKms`, `CachingKms`, production `bucket_cell::Writer`, and `aws-lc-rs` crypto;
//! review 514 #3290; review 522 #3362).

mod dir_bucket;

use anyhow::{Error as AnyError, anyhow};
use block_device::{BlockDevice, Options};
use bucket_cell::batch::{Commit, SegmentBuilder};
use bucket_cell::bucket;
use bucket_cell::bucket_kms::BucketKms;
use bucket_cell::cell::Kind;
use bucket_cell::keys::{CachingKms, CellKeys};
use bucket_cell::layout::{self, CellId, Origin, PART};
use bucket_cell::object;
use bucket_cell::{Writer, checkpoint, head, lifecycle, recovery};
use dir_bucket::DirBucket;
use extent_frame::segment::{TAG_SHIFT, writer_of};
use extent_keys::Secret;
use extent_keys::kms::Kms as _;
use extent_keys::kms::master::MasterKeys;
use futures::executor::block_on;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use storage_device::buffer::{BufferFuture, BufferRef, MutableBufferRef, TransferBudget};
use storage_device::{Device, DeviceHolder, ExtentId, WriteFlags, WriteOptions};

const MASTER_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const BASE_CELL: CellId = CellId { tenant: 0, id: (1u64 << 48) | 10 };
const FORK_CELL: CellId = CellId { tenant: 7, id: (1u64 << 48) | 11 };

#[derive(Default)]
struct PendingWrites {
    extents: BTreeMap<ExtentId, Vec<u8>>,
    frees: Vec<ExtentId>,
    commit_seq: u64,
}

/// Minimal `storage_device::Device` directly driving production Linux `bucket_cell::Writer`
/// (`SegmentBuilder` -> `writer.chain()` -> `writer.add_segment` -> `writer.upload` ->
/// `writer.acknowledge`) with ZERO `CladefsCell` code on the write or read path (review 522 #3362).
struct NativeWriterDevice {
    bucket: Arc<DirBucket>,
    writer: Writer<DirBucket>,
    cell: CellId,
    allocator: TransferBudget,
    pending: Mutex<PendingWrites>,
}

impl NativeWriterDevice {
    fn new(bucket: Arc<DirBucket>, writer: Writer<DirBucket>, cell: CellId) -> Self {
        Self {
            bucket,
            writer,
            cell,
            allocator: TransferBudget::new(4096, 16 << 20),
            pending: Mutex::new(PendingWrites::default()),
        }
    }

    async fn flush_via_writer(
        &self,
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<(), AnyError> {
        let (extents, frees, seq) = {
            let mut p = self.pending.lock().unwrap();
            if p.extents.is_empty() && p.frees.is_empty() && root.is_none() {
                return Ok(());
            }
            p.commit_seq += 1;
            let extents: Vec<(ExtentId, Vec<u8>)> =
                std::mem::take(&mut p.extents).into_iter().collect();
            let frees = std::mem::take(&mut p.frees);
            (extents, frees, p.commit_seq)
        };
        let commit = Commit {
            tag: (self.writer.epoch() << TAG_SHIFT) | seq,
            root: root.map(|r| r.to_vec()),
            capacity,
            extents,
            frees,
            ..Commit::default()
        };
        let batch = SegmentBuilder::from(commit);
        let closed = batch.close(&mut self.writer.chain());
        let objects = closed.frame_as(self.writer.keys().encrypting(), self.writer.framing());
        let segment = self.writer.add_segment(objects).map_err(|e| anyhow!("{e}"))?;
        self.writer.upload(segment).await.map_err(|e| anyhow!("{e}"))?;
        self.writer.acknowledge().await.map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl Device for NativeWriterDevice {
    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
        self.allocator.allocate_buffer(size)
    }

    fn block_size(&self) -> u32 {
        4096
    }

    fn block_count(&self) -> u64 {
        1 << 20
    }

    fn storage_version(&self) -> Option<u32> {
        Some(4)
    }

    async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        mut buffer: MutableBufferRef<'_>,
    ) -> Result<(), AnyError> {
        let dst = buffer.as_mut_slice();
        if dst.is_empty() {
            return Ok(());
        }
        {
            let p = self.pending.lock().unwrap();
            if let Some(bytes) = p.extents.get(&extent) {
                let start = offset as usize;
                let end = start + dst.len();
                dst.copy_from_slice(&bytes[start..end]);
                return Ok(());
            }
        }
        let state = self.writer.state();
        let loc = state
            .extents
            .get(&extent)
            .cloned()
            .ok_or_else(|| anyhow!(storage_device::NoExtent(extent)))?;
        let obj = bucket::get(&*self.bucket, &loc.key)
            .await
            .map_err(|e| anyhow!("{e}"))?
            .ok_or_else(|| anyhow!("missing object {}", loc.key))?;
        let owner = layout::owner(&loc.key).ok_or_else(|| anyhow!("no owner for {}", loc.key))?;
        let tail = object::tail(&*self.bucket, &loc.key)
            .await
            .map_err(|e| anyhow!("{e}"))?
            .ok_or_else(|| anyhow!("missing object tail {}", loc.key))?;
        let parts = tail.open(&self.writer.keys().of(owner.id)).map_err(|e| anyhow!("{e}"))?;
        let abs_start = loc.offset + offset;
        let abs_end = abs_start + dst.len() as u64;
        let mut dst_pos = 0usize;
        for part_index in parts.frame.parts_of(abs_start..abs_end) {
            let part = parts.part(part_index).map_err(|e| anyhow!("{e}"))?;
            let p_start = part.stored.offset as usize;
            let p_end = (part.stored.offset + part.stored.len) as usize;
            let unpacked = part.unpack(&obj.bytes[p_start..p_end]).map_err(|e| anyhow!("{e}"))?;
            let part_base = part_index * PART;
            let c_start = (abs_start.max(part_base) - part_base) as usize;
            let c_end = (abs_end.min(part_base + unpacked.len() as u64) - part_base) as usize;
            let n = c_end - c_start;
            dst[dst_pos..dst_pos + n].copy_from_slice(&unpacked[c_start..c_end]);
            dst_pos += n;
        }
        Ok(())
    }

    async fn write_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'_>,
        write_opts: WriteOptions<'_>,
    ) -> Result<(), AnyError> {
        self.write_slices_with_opts(extent, offset, &[buffer.as_slice()], write_opts).await
    }

    async fn write_slices_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        slices: &[&[u8]],
        write_opts: WriteOptions<'_>,
    ) -> Result<(), AnyError> {
        let total: usize = slices.iter().map(|s| s.len()).sum();
        let start = offset as usize;
        let end = start + total;
        {
            let mut p = self.pending.lock().unwrap();
            let entry = p.extents.entry(extent).or_default();
            if entry.len() < end {
                entry.resize(end, 0);
            }
            let mut at = start;
            for slice in slices {
                entry[at..at + slice.len()].copy_from_slice(slice);
                at += slice.len();
            }
        }
        if write_opts.flags.contains(WriteFlags::POST_BARRIER) {
            self.flush_via_writer(write_opts.root, write_opts.capacity).await?;
        }
        Ok(())
    }

    fn cell(&self) -> u64 {
        self.cell.id
    }

    async fn next_sequence(&self) -> Result<u64, AnyError> {
        Ok(self.writer.state().next_sequence)
    }

    async fn free(&self, extent: ExtentId) -> Result<(), AnyError> {
        let mut p = self.pending.lock().unwrap();
        p.extents.remove(&extent);
        p.frees.push(extent);
        Ok(())
    }

    async fn root(&self) -> Result<Vec<u8>, AnyError> {
        Ok(self.writer.state().root.unwrap_or_default())
    }

    async fn commit_root(&self, root: &[u8]) -> Result<(), AnyError> {
        self.flush_via_writer(Some(root), None).await
    }

    async fn commit_root_with_capacity(&self, root: &[u8], capacity: u64) -> Result<(), AnyError> {
        self.flush_via_writer(Some(root), Some(capacity)).await
    }

    async fn close(&self) -> Result<(), AnyError> {
        self.flush_via_writer(None, None).await
    }

    async fn flush(&self) -> Result<(), AnyError> {
        self.flush_via_writer(None, None).await
    }

    fn is_read_only(&self) -> bool {
        false
    }

    fn atomic_commits(&self) -> bool {
        true
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let step = args.next().expect("usage: native_interop_bin <step2|step4> <bucket_dir>");
    let dir = PathBuf::from(args.next().expect("missing bucket_dir"));
    let bucket = Arc::new(dir_bucket::interop_bucket(dir.clone()));
    let master = MasterKeys::parse(MASTER_HEX, "native").unwrap();
    let bkms = Arc::new(BucketKms::new(bucket.clone(), master));
    let kms = CachingKms::new(bkms.clone());

    match step.as_str() {
        "step2" => {
            let ver_id: u64 = std::fs::read_to_string(dir.join("base_version_id.txt"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();

            // 1. Recover pure_side's BASE_CELL using native aws-lc-rs BucketKms + bucket_cell/full!
            let base_head = block_on(head::get(&*bucket, BASE_CELL)).unwrap().expect("base head");
            assert_eq!(base_head.kind, Some(Kind::Disk));
            let base_ver = base_head.version(ver_id).copied().expect("base version");
            let base_keys = CellKeys::of(BASE_CELL, &base_head, kms.clone());
            let base_ring = block_on(bucket_cell::keys::ring(
                &*bucket, &base_keys, BASE_CELL, &base_head, false,
            ))
            .unwrap();
            let recovered =
                block_on(recovery::recover_version(&*bucket, BASE_CELL, base_ver.at, &base_ring))
                    .unwrap();
            assert!(recovered.state.root.is_some(), "native recovery must see pure_side root");

            // Also verify pure_side's written checkpoint decodes cleanly under aws-lc-rs!
            let ckpt_key =
                layout::Keys::checkpoint(base_head.paths, BASE_CELL, base_ver.at, base_ver.epoch);
            let ckpt_obj =
                block_on(bucket::get(&*bucket, &ckpt_key)).unwrap().expect("pure_side checkpoint");
            let ckpt_state = checkpoint::decode_under(
                &ckpt_obj.bytes,
                &base_ring.of(BASE_CELL.id),
                base_head.paths,
            )
            .unwrap();
            assert_eq!(ckpt_state.through, Some(base_ver.at));

            // 2. Native bucket_cell::lifecycle forks BASE_CELL -> FORK_CELL using native aws-lc-rs
            //    BucketKms + keys::inherit.
            let origin = Origin { parent: BASE_CELL, at: base_ver.at, epoch: base_ver.epoch };
            let (keks, deks, inherited) = {
                let kek_secret = Secret::random();
                let wrapped = block_on(bkms.wrap(FORK_CELL.tenant, &kek_secret)).unwrap();
                let kek = bucket_cell::keys::Kek { generation: 1, wrapped };
                let own_dek = Secret::random();
                let dek = bucket_cell::keys::wrap_dek((&kek_secret, 1), FORK_CELL, 1, &own_dek);
                let inh = bucket_cell::keys::inherit(&base_ring, FORK_CELL, (&kek_secret, 1));
                (vec![kek], vec![dek], inh)
            };
            block_on(lifecycle::create_fork_head(
                &*bucket,
                origin,
                ver_id,
                FORK_CELL,
                501,
                Kind::Disk,
                keks,
                deks,
                inherited,
            ))
            .unwrap();

            // 3. Commit real Linux `bucket_cell::Writer` data segment + BlockDevice root (NO
            //    CladefsCell on the write path; review 522 #3362)!
            let native_writer =
                block_on(Writer::open_under(bucket.clone(), FORK_CELL, (300, 20), &kms)).unwrap();
            let native_dev = NativeWriterDevice::new(bucket.clone(), native_writer, FORK_CELL);
            let blocks = block_on(BlockDevice::open_async(
                DeviceHolder::new(native_dev),
                Options::default(),
            ))
            .unwrap();

            let mut got0 = vec![0u8; 8192];
            block_on(blocks.read_async(0, &mut got0)).unwrap();
            assert_eq!(got0, vec![0x5Au8; 8192], "native Linux Writer must read pure_side data");

            block_on(async {
                blocks.write_async(4096, &vec![0x77u8; 4096]).await.unwrap();
                blocks.flush_async().await.unwrap();
            });
            drop(blocks);
        }
        "step4" => {
            let fork_ver_id: u64 = std::fs::read_to_string(dir.join("fork_version_id.txt"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();

            // Verify pure_side's takeover, commit tag epoch (#3275), checkpoint, and written bytes
            // under native aws-lc-rs + production bucket_cell::Writer!
            let fork_head = block_on(head::get(&*bucket, FORK_CELL)).unwrap().expect("fork head");
            assert_eq!(fork_head.token, 50);
            let fork_ver = fork_head.version(fork_ver_id).copied().expect("fork version");

            let fork_keys = CellKeys::of(FORK_CELL, &fork_head, kms.clone());
            let fork_ring = block_on(bucket_cell::keys::ring(
                &*bucket, &fork_keys, FORK_CELL, &fork_head, false,
            ))
            .unwrap();
            let ckpt_key =
                layout::Keys::checkpoint(fork_head.paths, FORK_CELL, fork_ver.at, fork_ver.epoch);
            let ckpt_obj = block_on(bucket::get(&*bucket, &ckpt_key))
                .unwrap()
                .expect("pure_side fork checkpoint");
            let ckpt_state = checkpoint::decode_under(
                &ckpt_obj.bytes,
                &fork_ring.of(FORK_CELL.id),
                fork_head.paths,
            )
            .unwrap();
            assert_eq!(ckpt_state.through, Some(fork_ver.at));
            let last_commit = ckpt_state.last_commit.expect("pure_side commit tag");
            assert_eq!(
                writer_of(last_commit),
                fork_head.epoch,
                "pure_side commit tag must carry pure_side writer epoch (#3275)"
            );

            // Native Writer::open_under takes over cleanly from pure_side and reads all three layers!
            let writer =
                block_on(Writer::open_under(bucket.clone(), FORK_CELL, (302, 55), &kms)).unwrap();
            assert!(writer.state().root.is_some());
            let native_dev = NativeWriterDevice::new(bucket.clone(), writer, FORK_CELL);
            let blocks = block_on(BlockDevice::open_async(
                DeviceHolder::new(native_dev),
                Options::default(),
            ))
            .unwrap();

            let mut p0 = vec![0u8; 4096];
            let mut p1 = vec![0u8; 4096];
            let mut p2 = vec![0u8; 4096];
            let mut phi = vec![0u8; 8192];
            block_on(async {
                blocks.read_async(0, &mut p0).await.unwrap();
                blocks.read_async(4096, &mut p1).await.unwrap();
                blocks.read_async(2 * 4096, &mut p2).await.unwrap();
                blocks.read_async(64 * 4096, &mut phi).await.unwrap();
            });
            assert_eq!(p0, vec![0x5Au8; 4096], "base layer intact");
            assert_eq!(p1, vec![0x77u8; 4096], "native Linux Writer layer intact");
            assert_eq!(p2, vec![0x3Eu8; 4096], "pure-crypto browser takeover layer intact");
            assert_eq!(phi, vec![0xC3u8; 8192], "inherited base high sector intact");
        }
        other => panic!("unknown step {other}"),
    }
}
