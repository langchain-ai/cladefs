// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tier 2 persistent on-disk format fuzzer and Tier 3A stateful reference-model fuzzer for
//! `block_device`:
//! - Root (v2 & v3 delta-journal), radix-tree node, extent owners list, and dying-list decoding
//!   seeded from `formats/block-device`.
//! - Stateful write/read/discard/zero/resize/stage/abort_staged/flush/crash+reopen sequences
//!   (both unmapped and mapped with `CopyingWindow`, both v2 and v3 storage versions) verified
//!   byte-for-byte against an exact in-memory byte vector model.

use std::path::PathBuf;
use std::sync::Arc;

use block_device::testing::CopyingWindow;
use block_device::{BlockDevice, Options};
use extent_device::fake_device::FakeDevice;
use extent_device::{DeviceHolder, ExtentId};
use fuzz_engine::mutator::Rng;
use fuzz_engine::{FuzzConfig, InputCursor};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

const ROOT_MAGIC: &[u8; 8] = b"CLADEBLK";
const NODE_MAGIC: [u8; 4] = *b"FXSN";
const NODE_TRAILER_LEN: usize = 16;

fn formats_seed_dir(family: &str) -> PathBuf {
    PathBuf::from("formats").join(family)
}

/// Occasionally restores `CLADEBLK` root magic or `FXSN` node trailer magic on candidate buffers
/// so heavily mutated inputs continue reaching deeper v2/v3 root and node validation logic.
fn repair_block_device_headers(buf: &mut Vec<u8>, rng: &mut Rng) {
    if !rng.bool() {
        return;
    }
    if buf.len() >= 12 && !buf.starts_with(ROOT_MAGIC) && rng.below(4) == 0 {
        buf[0..8].copy_from_slice(ROOT_MAGIC);
        let ver = if rng.bool() { 3u32 } else { 2u32 };
        buf[8..12].copy_from_slice(&ver.to_le_bytes());
    } else if matches!(buf.len(), 512 | 4096) && rng.below(4) == 0 {
        let at = buf.len() - NODE_TRAILER_LEN;
        buf[at..at + 4].copy_from_slice(&NODE_MAGIC);
        let ver = if rng.bool() { 3u32 } else { 2u32 };
        buf[at + 4..at + 8].copy_from_slice(&ver.to_le_bytes());
    }
}

fn build_format_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for storage_version in [3u32, 4u32] {
        let dev = FakeDevice::new(4096, 512).with_storage_version(storage_version);
        let bd = BlockDevice::open(DeviceHolder::new(dev), Options { max_extent_blocks: 8 })
            .expect("open seed device");
        bd.write(0, &[0x11; 512]).expect("write 0");
        bd.write(1536, &[0x22; 1024]).expect("write 1");
        bd.flush().expect("flush 1");
        bd.write(512, &[0x33; 512]).expect("write 2");
        bd.flush().expect("flush 2");
        let root = futures::executor::block_on(bd.device().root()).expect("seed root");
        seeds.push(root);
        for extent in bd.device().extents().into_iter().take(4) {
            if let Some(len) = bd.device().extent_len(extent) {
                let mut buf =
                    futures::executor::block_on(bd.device().allocate_buffer(len as usize));
                if futures::executor::block_on(bd.device().read(extent, 0, buf.as_mut())).is_ok() {
                    seeds.push(buf.as_slice().to_vec());
                }
            }
        }
    }
    seeds
}

/// Encodes a minimal valid v3 root referencing `(top, dying_list, sparse)` so fuzz inputs can be
/// fed directly into node, owners-list, and dying-list decoders via `BlockDevice::open`.
fn synthetic_v3_root(
    minted: u64,
    dying_list: Option<(ExtentId, u64)>,
    size: u64,
    height: u32,
    top: Option<(ExtentId, u32, u32)>,
    sparse: &[(ExtentId, u32)],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ROOT_MAGIC);
    out.extend_from_slice(&3u32.to_le_bytes()); // version 3
    out.extend_from_slice(&minted.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // dying.len()
    let (dl_ext, dl_cnt) = dying_list.unwrap_or((ExtentId::new(0, 0), 0));
    out.extend_from_slice(&dl_ext.cell.to_le_bytes());
    out.extend_from_slice(&dl_ext.sequence.to_le_bytes());
    out.extend_from_slice(&dl_cnt.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    let (t_ext, t_blk, t_blks) = top.unwrap_or((ExtentId::new(0, 0), 0, 0));
    out.extend_from_slice(&t_ext.cell.to_le_bytes());
    out.extend_from_slice(&t_ext.sequence.to_le_bytes());
    out.extend_from_slice(&t_blk.to_le_bytes());
    out.extend_from_slice(&t_blks.to_le_bytes());
    out.extend_from_slice(&(sparse.len() as u64).to_le_bytes());
    for &(ext, blocks) in sparse {
        out.extend_from_slice(&ext.cell.to_le_bytes());
        out.extend_from_slice(&ext.sequence.to_le_bytes());
        out.extend_from_slice(&blocks.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // journal entries = 0
    out
}

fn pad_to_block(bytes: &[u8], block_size: usize) -> Vec<u8> {
    let len = bytes.len().max(block_size).next_multiple_of(block_size);
    let mut out = vec![0u8; len];
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

#[test]
fn fuzz_block_device_formats() {
    let cfg = FuzzConfig::new("block_device_formats")
        .max_len(16 * 1024)
        .seed_dir(formats_seed_dir("block-device"))
        .seeds(build_format_seeds())
        .dictionary([
            ROOT_MAGIC.to_vec(),
            NODE_MAGIC.to_vec(),
            2u32.to_le_bytes().to_vec(),
            3u32.to_le_bytes().to_vec(),
        ]);

    let opts = Options { max_extent_blocks: 16 };
    let stats = fuzz_engine::run_with_fixup(
        cfg,
        |input| {
            // 1. Direct root size decode.
            let _ = block_device::root_image_size(input);

            // 2. Untrusted root opened read-only and read-write (exercises Root::decode_with_version
            //    and journal validation across v2 and v3).
            let dev_ro = FakeDevice::new(4096, 512).with_storage_version(4);
            dev_ro.corrupt(|_, root| *root = input.to_vec());
            if let Ok(bd) = BlockDevice::open_read_only(DeviceHolder::new(dev_ro), opts) {
                let _ = bd.size();
                let _ = bd.extents();
                let mut buf = [0u8; 512];
                let _ = bd.read(0, &mut buf);
                let _ = bd.runs(0, 1024);
                let _ = bd.populated_ranges(0, 2048);
            }

            let dev_rw = FakeDevice::new(4096, 512).with_storage_version(4);
            dev_rw.corrupt(|_, root| *root = input.to_vec());
            if let Ok(bd) = BlockDevice::open(DeviceHolder::new(dev_rw), opts) {
                let _ = bd.size();
                let mut buf = [0u8; 512];
                let _ = bd.read(0, &mut buf);
            }

            // 3. Untrusted radix-tree node block (`validate_node_block` / `decode_ref`).
            let node_ext = ExtentId::new(1, 1);
            let mut node_block = vec![0u8; 512];
            let copy_len = input.len().min(512);
            node_block[..copy_len].copy_from_slice(&input[..copy_len]);
            let node_root = synthetic_v3_root(10, None, 512, 1, Some((node_ext, 0, 1)), &[]);
            let dev_node = FakeDevice::new(4096, 512).with_storage_version(4);
            dev_node.corrupt(|extents, root| {
                extents.insert(node_ext, node_block);
                *root = node_root;
            });
            if let Ok(bd) = BlockDevice::open_read_only(DeviceHolder::new(dev_node), opts) {
                let mut buf = [0u8; 512];
                let _ = bd.read(0, &mut buf);
                let _ = bd.check();
            }

            // 4. Untrusted dying-list extent (`decode_list`) via `BlockDevice::open`.
            let list_ext = ExtentId::new(1, 2);
            let list_count = ((input.len() / 16) as u64).clamp(1, 64);
            let list_root = synthetic_v3_root(10, Some((list_ext, list_count)), 0, 0, None, &[]);
            let dev_list = FakeDevice::new(4096, 512).with_storage_version(4);
            dev_list.corrupt(|extents, root| {
                extents.insert(list_ext, pad_to_block(input, 512));
                *root = list_root;
            });
            let _ = BlockDevice::open(DeviceHolder::new(dev_list), opts);

            // 5. Untrusted owners trailer (`decode_owners`) via sparse compaction on flush.
            let owners_ext = ExtentId::new(1, 3);
            let mut extent_bytes = vec![0u8; 512];
            extent_bytes.extend_from_slice(&pad_to_block(input, 512));
            let owners_root = synthetic_v3_root(10, None, 0, 0, None, &[(owners_ext, 1)]);
            let dev_owners = FakeDevice::new(4096, 512).with_storage_version(3);
            dev_owners.corrupt(|extents, root| {
                extents.insert(owners_ext, extent_bytes);
                *root = owners_root;
            });
            if let Ok(bd) = BlockDevice::open(DeviceHolder::new(dev_owners), opts) {
                let _ = bd.write(0, &[0x55; 64]);
                let _ = bd.flush();
            }
        },
        repair_block_device_headers,
    );

    assert!(stats.seeds_loaded >= 10, "expected golden seeds from formats/block-device");
    assert!(stats.executions > 0);
}

fn fill_pattern(cur: &mut InputCursor<'_>, len: usize) -> Vec<u8> {
    let seed = cur.u8();
    let mode = cur.u8() % 3;
    match mode {
        0 => vec![0u8; len],
        1 => vec![seed; len],
        _ => (0..len).map(|i| seed.wrapping_add((i as u8).wrapping_mul(29))).collect(),
    }
}

fn assert_full_image_eq(blocks: &BlockDevice, expected: &[u8], context: &str) {
    let actual_size = blocks.size().expect("size");
    assert_eq!(actual_size, expected.len() as u64, "{context}: size mismatch");
    if expected.is_empty() {
        let mut probe = [0xeeu8; 16];
        assert_eq!(blocks.read(0, &mut probe).expect("empty read"), 0, "{context}: non-empty read");
        return;
    }
    let mut got = vec![0xeeu8; expected.len()];
    let n = blocks.read(0, &mut got).expect("full read");
    assert_eq!(n, expected.len(), "{context}: short full read");
    assert_eq!(got.as_slice(), expected, "{context}: image contents diverged");
}

fn open_device(
    device: DeviceHolder,
    options: Options,
    mapped: bool,
    window_bytes: u64,
    block_size: u32,
) -> Arc<BlockDevice> {
    if mapped {
        let window = CopyingWindow::new(window_bytes, block_size);
        BlockDevice::open_mapped(device, Box::new(window), options)
            .expect("open mapped block device")
    } else {
        BlockDevice::open(device, options).expect("open block device")
    }
}

#[test]
fn fuzz_block_device_stateful_reference_model() {
    let seeds = vec![
        // Exercise v3 delta journal + write + read + discard + flush + crash + reopen.
        vec![0, 1, 0, 0, 0, 0, 10, 5, 1, 0, 5, 2, 0, 1, 5, 8, 1, 0, 3, 5],
        // Exercise v2 + stage + abort_staged + resize + flush + reopen.
        vec![1, 0, 0, 1, 0, 1, 8, 6, 0, 2, 7, 1, 0, 4, 20, 5, 8, 2],
        // Exercise mapped window + writes + discard + flush + fetch + reopen.
        vec![0, 1, 1, 0, 4, 16, 0, 0, 12, 5, 9, 2, 0, 2, 5, 8, 3],
    ];

    let cfg = FuzzConfig::new("block_device_stateful")
        .max_len(1024)
        .max_iters(if fuzz_engine::sancov_active() { None } else { Some(64) })
        .seeds(seeds);

    let stats = fuzz_engine::run(cfg, |input| {
        let mut cur = InputCursor::new(input);
        let block_size: u32 = if cur.bool() { 512 } else { 4096 };
        let storage_version: u32 = if cur.bool() { 4 } else { 3 };
        let mapped = cur.bool();
        let max_extent_blocks: u32 = match cur.u8() % 3 {
            0 => 4,
            1 => 8,
            _ => 16,
        };

        let block_usize = block_size as usize;
        let max_blocks: usize = 32;
        let max_size: usize = max_blocks * block_usize;
        let options = Options { max_extent_blocks };

        let device = FakeDevice::new(4096, block_size).with_storage_version(storage_version);
        let mut blocks =
            open_device(DeviceHolder::new(device), options, mapped, max_size as u64, block_size);

        let mut committed_model: Vec<u8> = Vec::new();
        let mut live_model: Vec<u8> = Vec::new();
        let mut dirty_since_flush = false;

        let max_ops = 36;
        for step in 0..max_ops {
            if cur.is_empty() {
                break;
            }
            let op = cur.u8() % 10;
            match op {
                // 0: Write (aligned or unaligned, may grow device).
                0 => {
                    let aligned = cur.bool();
                    let offset = if aligned {
                        cur.usize_below(max_blocks) * block_usize
                    } else {
                        cur.usize_below(max_size)
                    };
                    let room = max_size - offset;
                    if room == 0 {
                        continue;
                    }
                    let max_write = room.min(block_usize * 2);
                    let len = if aligned && max_write >= block_usize {
                        (1 + cur.usize_below(max_write / block_usize)) * block_usize
                    } else {
                        1 + cur.usize_below(max_write)
                    };
                    let data = fill_pattern(&mut cur, len);
                    blocks.write(offset as u64, &data).expect("write");
                    if live_model.len() < offset + len {
                        live_model.resize(offset + len, 0);
                    }
                    live_model[offset..offset + len].copy_from_slice(&data);
                    dirty_since_flush = true;
                }
                // 1: Read slice and verify against live model.
                1 => {
                    let offset = cur.usize_below(max_size.saturating_add(block_usize));
                    let len = 1 + cur.usize_below(block_usize * 2);
                    let mut buf = vec![0xcd; len];
                    let n = if cur.bool() {
                        blocks.read(offset as u64, &mut buf).expect("read")
                    } else {
                        blocks.read_no_fill(offset as u64, &mut buf).expect("read_no_fill")
                    };
                    let expected_slice = if offset >= live_model.len() {
                        &[][..]
                    } else {
                        let end = (offset + len).min(live_model.len());
                        &live_model[offset..end]
                    };
                    assert_eq!(n, expected_slice.len(), "step {step}: read length mismatch");
                    assert_eq!(
                        &buf[..n],
                        expected_slice,
                        "step {step}: read bytes mismatch at {offset}..{}",
                        offset + n
                    );
                }
                // 2: Discard (trim) aligned block range.
                2 => {
                    let start_blk = cur.usize_below(max_blocks);
                    let len_blks = 1 + cur.usize_below((max_blocks - start_blk).min(6));
                    let off = start_blk * block_usize;
                    let len = len_blks * block_usize;
                    blocks.discard(off as u64, len as u64).expect("discard");
                    let start = off.min(live_model.len());
                    let end = (off + len).min(live_model.len());
                    live_model[start..end].fill(0);
                    dirty_since_flush = true;
                }
                // 3: Write zeros preserving sparse holes.
                3 => {
                    let start_blk = cur.usize_below(max_blocks);
                    let len_blks = 1 + cur.usize_below((max_blocks - start_blk).min(4));
                    let off = start_blk * block_usize;
                    let len = len_blks * block_usize;
                    blocks
                        .write_zeros_preserving_holes(off as u64, len as u64)
                        .expect("write_zeros_preserving_holes");
                    let start = off.min(live_model.len());
                    let end = (off + len).min(live_model.len());
                    live_model[start..end].fill(0);
                    dirty_since_flush = true;
                }
                // 4: Resize (grow or shrink, aligned or unaligned).
                4 => {
                    let new_size = if cur.bool() {
                        cur.usize_below(max_blocks + 1) * block_usize
                    } else {
                        cur.usize_below(max_size + 1)
                    };
                    blocks.resize(new_size as u64).expect("resize");
                    live_model.resize(new_size, 0);
                    dirty_since_flush = true;
                }
                // 5: Flush (commit root durably).
                5 => {
                    blocks.flush().expect("flush");
                    committed_model = live_model.clone();
                    dirty_since_flush = false;
                    assert_eq!(blocks.size().expect("size"), committed_model.len() as u64);
                    if cur.bool() {
                        blocks.check().expect("check after flush");
                    }
                }
                // 6: Stage pending writes without committing root (unmapped only).
                6 if !mapped => {
                    let epoch_before = blocks.tree_epoch();
                    blocks.stage().expect("stage");
                    assert_eq!(blocks.tree_epoch(), epoch_before, "stage must not bump tree_epoch");
                    let span =
                        (committed_model.len() as u64).next_multiple_of(u64::from(block_size));
                    if span > 0 {
                        let sealed: std::collections::BTreeSet<_> = blocks
                            .device()
                            .snapshot()
                            .expect("snapshot sealed extents")
                            .extents()
                            .into_iter()
                            .collect();
                        let (runs, epoch, _lease) =
                            blocks.runs_pinned(0, span).expect("runs_pinned");
                        assert_eq!(epoch, epoch_before);
                        for (_, contents) in runs {
                            if let Some(block_device::Contents::Extent { extent, .. }) = contents {
                                assert!(
                                    sealed.contains(&extent),
                                    "step {step}: runs_pinned exposed open staged extent {extent:?}"
                                );
                            }
                        }
                    }
                }
                // 7: Abort uncommitted / staged changes back to last committed root.
                7 if !mapped => {
                    blocks.abort_staged().expect("abort_staged");
                    live_model = committed_model.clone();
                    dirty_since_flush = false;
                    assert_full_image_eq(&blocks, &live_model, "after abort_staged");
                }
                // 8: Crash + Reopen (loses uncommitted/staged changes, recovers committed_model).
                8 => {
                    let crashed = blocks.device().snapshot().expect("snapshot crashed device");
                    drop(blocks);
                    blocks = open_device(crashed, options, mapped, max_size as u64, block_size);
                    live_model = committed_model.clone();
                    dirty_since_flush = false;
                    assert_full_image_eq(&blocks, &committed_model, "after crash reopen");
                    assert_eq!(
                        blocks.device().extents(),
                        blocks.extents().expect("extents after reopen"),
                        "step {step}: leaked orphan extents after reopen"
                    );
                    blocks.check().expect("check after reopen");
                }
                // 9: Mapped window fetch/unfetch or extent runs query.
                _ => {
                    if mapped && !dirty_since_flush && committed_model.len() >= block_usize {
                        let max_blk = committed_model.len() / block_usize;
                        let blk = cur.usize_below(max_blk);
                        let off = blk * block_usize;
                        if let Some(ptr) =
                            blocks.fetch(off as u64, block_usize as u64).expect("fetch")
                        {
                            // SAFETY: `fetch` guarantees `ptr` is valid for `block_usize` bytes
                            // until `unfetch` is called below.
                            let slice = unsafe { std::slice::from_raw_parts(ptr, block_usize) };
                            assert_eq!(
                                slice,
                                &committed_model[off..off + block_usize],
                                "step {step}: mapped fetch diverged at block {blk}"
                            );
                            blocks.unfetch();
                        }
                    } else if !live_model.is_empty() {
                        let _ = blocks.populated_ranges(0, live_model.len() as u64);
                    }
                }
            }
        }

        // End-of-input full verification: live image, flush, check, crash+reopen, orphan check.
        assert_full_image_eq(&blocks, &live_model, "final live");
        blocks.flush().expect("final flush");
        committed_model = live_model;
        blocks.check().expect("final check");
        let reopened_dev = blocks.device().snapshot().expect("final snapshot");
        drop(blocks);

        let reopened = open_device(reopened_dev, options, mapped, max_size as u64, block_size);
        assert_full_image_eq(&reopened, &committed_model, "final reopen");
        assert_eq!(
            reopened.device().extents(),
            reopened.extents().expect("final extents"),
            "final leaked orphan extents"
        );
        reopened.check().expect("final reopen check");
    });

    assert!(stats.executions > 0);
}
