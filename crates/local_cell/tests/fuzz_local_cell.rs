// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tier 2 persistent on-disk format fuzzers and Tier 3A stateful crash-recovery reference-model
//! fuzzer for `local_cell`:
//! - POSIX WAL formats (`Superblock`, `SegmentHeader`, `BatchHeader`, `decode_batch_frame`,
//!   `scan_batch_frame_meta`, `EntryWire`, `WalCommitPayload`) seeded from `formats/local-wal`
//!   with CRC-repairing fixup.
//! - Cell directory, WAL start/log, local checkpoint, and framed file formats seeded from
//!   `formats/cell-directory`, `formats/cell-records`, and `formats/extent-frame`, with
//!   hash/CRC-repairing fixup.
//! - Tier 3A stateful crash-recovery reference-model fuzzing driving `LocalCell<MemDir>` through
//!   writes, overwrites, reads, frees, commits (durable & ordered), flushes, segment closes,
//!   version cuts, and clean/killed/power-loss/torn crashes + reopens against a `BTreeMap` model.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use base32_id::Padded;
use bucket_cell::layout::{CellId, NewVersion, test_cell};
use extent_device::{ExtentId, SealedExtent};
use extent_frame::NoKeys;
use extent_keys::{KeyId, MAC_LEN, SALT_LEN, Salt, Secret};
use fuzz_engine::mutator::Rng;
use fuzz_engine::{FuzzConfig, InputCursor};
use local_cell::posix_wal::format::{
    BATCH_HEADER_LEN, BATCH_MAGIC, BatchHeader, ChunkKind, EntryWire, MIN_SEGMENT_BYTES,
    PredecessorInfo, SECTOR_SIZE, SEGMENT_MAGIC, SUPERBLOCK_MAGIC, SegmentHeader, Superblock,
    WalCommitPayload, align_up_sector, decode_batch_frame, encode_batch_frame, open_entry_chunk,
    parse_segment_filename, scan_batch_frame_meta, seal_entry_chunks, seal_reset_entry,
    seal_stream_entry,
};
use local_cell::untrusted::Cursor;
use local_cell::{
    Description, Dir as _, File as _, LocalCell, LocalCheckpoint, MemDir, NotQuiescent, Options,
};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

const GOLDEN_UUID: [u8; 16] = [
    0x01, 0x95, 0xa3, 0xb2, 0xc4, 0xd5, 0x7a, 0xbc, 0x91, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];
const GOLDEN_CELL: CellId = CellId { tenant: 0x2f, id: (3 << 48) | 7 };
const GOLDEN_DEK: [u8; 32] = [0x42; 32];

// Mirrors `local_cell::layout::SEED` and `local_cell::wal::LOG_HEADER` for hash-aware mutation.
const RECORD_HASH_SEED: u64 = 0x6678_6461_7832_0001;
const LOG_FIELDS: usize = 8 + 3 * 8;
const LOG_HEADER_LEN: usize = LOG_FIELDS + 8 + 4 + SALT_LEN + MAC_LEN + 8;
const LOG_HASHED_LEN: usize = LOG_HEADER_LEN - 8;
const LOG_RECORDS_OFF: usize = 4096;

fn formats_seed_dir(family: &str) -> PathBuf {
    PathBuf::from("formats").join(family)
}

/// Repairs CRC32C checksums (and optionally zero padding) on candidate POSIX WAL sectors/frames
/// ~50% of the time so SanCov+CmpLog explores deep past CRC checks while still fuzzing corrupt
/// checksums on the other half.
fn repair_posix_wal_crcs(buf: &mut Vec<u8>, rng: &mut Rng) {
    if !rng.bool() {
        return;
    }
    if buf.len() == SECTOR_SIZE && buf.starts_with(&SUPERBLOCK_MAGIC) {
        if rng.bool() {
            buf[48..].fill(0);
        }
        let crc = extent_frame::crc(&buf[0..44]);
        buf[44..48].copy_from_slice(&crc.to_le_bytes());
        return;
    }
    if buf.len() == SECTOR_SIZE && buf.starts_with(&SEGMENT_MAGIC) {
        if rng.bool() {
            buf[76..].fill(0);
        }
        let crc = extent_frame::crc(&buf[0..72]);
        buf[72..76].copy_from_slice(&crc.to_le_bytes());
        return;
    }
    if buf.len() >= BATCH_HEADER_LEN && buf.starts_with(&BATCH_MAGIC) {
        let payload_len = u32::from_le_bytes(buf[52..56].try_into().expect("4 bytes")) as usize;
        if let Some(payload_end) = BATCH_HEADER_LEN.checked_add(payload_len)
            && payload_end <= buf.len()
        {
            let payload_crc = extent_frame::crc(&buf[BATCH_HEADER_LEN..payload_end]);
            buf[56..60].copy_from_slice(&payload_crc.to_le_bytes());
            if let Ok(aligned) = align_up_sector(payload_end)
                && aligned <= buf.len()
                && rng.bool()
            {
                buf[payload_end..aligned].fill(0);
            }
        }
        let header_crc = extent_frame::crc(&buf[0..60]);
        buf[60..64].copy_from_slice(&header_crc.to_le_bytes());
    }
}

fn build_posix_wal_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let sb = Superblock::new(GOLDEN_UUID, MIN_SEGMENT_BYTES).expect("valid superblock");
    seeds.push(sb.encode().to_vec());

    let seg = SegmentHeader {
        version: local_cell::posix_wal::FORMAT.current,
        sector_size: SECTOR_SIZE as u32,
        wal_id: GOLDEN_UUID,
        segment_seq: 2,
        segment_bytes: MIN_SEGMENT_BYTES,
        predecessor: PredecessorInfo { seq: 1, end_sector: 3, last_crc: 0xdead_beef },
        flags: 0,
    };
    seeds.push(seg.encode().to_vec());

    let dek = Secret::from_bytes(&GOLDEN_DEK);
    let key_id = KeyId { cell: GOLDEN_CELL.id, generation: 1 };
    let payloads = [
        WalCommitPayload::Data {
            extents: vec![(ExtentId::new(GOLDEN_CELL.id, 1), vec![0xaa; 32])],
            frees: vec![ExtentId::new(GOLDEN_CELL.id, 0)],
            root: Some(b"root".to_vec()),
            capacity: Some(1 << 20),
            next_sequence: 2,
        },
        WalCommitPayload::Version {
            cut: NewVersion { id: 7, keep_last: Some(2) },
            capacity: None,
            next_sequence: 3,
        },
        WalCommitPayload::ExtentSlice {
            extent: ExtentId::new(GOLDEN_CELL.id, 4),
            offset: 0,
            data: vec![0xbb; 16],
        },
        WalCommitPayload::CommitTail {
            frees: vec![],
            root: Some(b"tail".to_vec()),
            capacity: Some(2 << 20),
            next_sequence: 5,
        },
        WalCommitPayload::FreeSlice { frees: vec![ExtentId::new(GOLDEN_CELL.id, 1)] },
    ];
    for payload in &payloads {
        if let Ok(encoded) = payload.encode() {
            seeds.push(encoded);
        }
    }

    let data_bytes = payloads[0].encode().expect("encodes");
    let entries = seal_entry_chunks(
        GOLDEN_UUID,
        GOLDEN_CELL,
        1,
        1,
        (&dek, key_id),
        Salt([0x11; SALT_LEN]),
        &data_bytes,
        4096,
    )
    .expect("seals");
    let mut entry_wire = Vec::new();
    entries[0].encode_into(&mut entry_wire).expect("encodes entry");
    seeds.push(entry_wire);
    let (batch, _) = encode_batch_frame(GOLDEN_UUID, 1, 1, &entries).expect("encodes batch");
    seeds.push(batch);

    let reset = seal_reset_entry(GOLDEN_UUID, GOLDEN_CELL, 2, 1, (&dek, key_id), Salt([0x22; 32]))
        .expect("seals reset");
    let (reset_batch, _) = encode_batch_frame(GOLDEN_UUID, 1, 2, &[reset]).expect("encodes reset");
    seeds.push(reset_batch);

    let stream = seal_stream_entry(
        GOLDEN_UUID,
        GOLDEN_CELL,
        2,
        2,
        (&dek, key_id),
        Salt([0x33; 32]),
        ChunkKind::StreamPart,
        0,
        &payloads[2].encode().expect("encodes slice"),
        4096,
    )
    .expect("seals stream");
    let (stream_batch, _) =
        encode_batch_frame(GOLDEN_UUID, 1, 3, &[stream]).expect("encodes stream");
    seeds.push(stream_batch);
    seeds
}

#[test]
fn fuzz_posix_wal_formats() {
    let dek = Secret::from_bytes(&GOLDEN_DEK);
    let cfg = FuzzConfig::new("local_cell_posix_wal")
        .max_len(16 * 1024)
        .seed_dir(formats_seed_dir("local-wal"))
        .seeds(build_posix_wal_seeds())
        .dictionary([
            SUPERBLOCK_MAGIC.to_vec(),
            SEGMENT_MAGIC.to_vec(),
            BATCH_MAGIC.to_vec(),
            GOLDEN_UUID.to_vec(),
            1u32.to_le_bytes().to_vec(),
            (SECTOR_SIZE as u32).to_le_bytes().to_vec(),
        ]);

    let stats = fuzz_engine::run_with_fixup(
        cfg,
        |input| {
            let _ = Superblock::decode(input);
            let _ = SegmentHeader::decode(input);
            let _ = BatchHeader::decode(input);

            if let Ok((header, entries, consumed)) = decode_batch_frame(input) {
                assert!(consumed <= input.len());
                for entry in &entries {
                    if let Ok(plain) = open_entry_chunk(header.wal_id, entry, &dek) {
                        let _ = WalCommitPayload::decode(&plain);
                    }
                }
            }
            let _ = scan_batch_frame_meta(input);

            let mut cur = Cursor::new(input);
            if let Ok(entry) = EntryWire::decode_from(&mut cur) {
                let _ = open_entry_chunk(GOLDEN_UUID, &entry, &dek);
            }
            let mut cur_meta = Cursor::new(input);
            let _ = EntryWire::decode_meta_from(&mut cur_meta, 0);

            let _ = WalCommitPayload::decode(input);
            if let Ok(s) = std::str::from_utf8(input) {
                let _ = parse_segment_filename(s);
            }
        },
        repair_posix_wal_crcs,
    );

    assert!(stats.seeds_loaded >= 10, "expected golden seeds from formats/local-wal");
    assert!(stats.executions > 0);
}

fn repair_salted_records(slice: &mut [u8], salt: u64) {
    let mut at = 0usize;
    while at + 12 <= slice.len() {
        let len = u32::from_le_bytes(slice[at..at + 4].try_into().expect("4 bytes")) as usize;
        if len == 0 || at + 12 + len > slice.len() {
            break;
        }
        let payload = &slice[at + 12..at + 12 + len];
        let expected = rapidhash::rapidhash_seeded(payload, RECORD_HASH_SEED ^ len as u64) ^ salt;
        slice[at + 4..at + 12].copy_from_slice(&expected.to_le_bytes());
        at += 12 + len;
    }
}

/// Repairs rapidhash integrity hashes on candidate cell-directory log headers, log records, and
/// WAL start slots ~50% of the time so SanCov+CmpLog explores past hash verification gates.
fn repair_cell_dir_hashes(buf: &mut Vec<u8>, rng: &mut Rng) {
    if !rng.bool() {
        return;
    }
    if buf.starts_with(b"FXLG") && buf.len() >= LOG_HEADER_LEN {
        let header_hash = rapidhash::rapidhash(&buf[..LOG_HASHED_LEN]);
        buf[LOG_HASHED_LEN..LOG_HEADER_LEN].copy_from_slice(&header_hash.to_le_bytes());
        if buf.len() > LOG_RECORDS_OFF {
            let salt = u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes"));
            repair_salted_records(&mut buf[LOG_RECORDS_OFF..], salt);
        }
        return;
    }
    if buf.len() >= 12 {
        let first_slot = buf.len().min(4096);
        repair_salted_records(&mut buf[..first_slot], 0);
        if buf.len() > 4096 {
            let second_end = buf.len().min(8192);
            repair_salted_records(&mut buf[4096..second_end], 0);
        }
    }
}

fn write_mem_file(dir: &MemDir, path: &str, bytes: &[u8]) {
    if let Ok(file) = dir.create(path, false) {
        let _ = file.write_at(bytes, 0);
    }
}

#[test]
fn fuzz_cell_directory_and_framed_formats() {
    let valid_store = format!(
        "{}{}\nblock_size 4096\ncell {}/{}\ncapacity 1048576\n",
        local_cell::DESCRIPTION_HEADER,
        local_cell::FORMAT.current,
        base32_id::Short(0x2f),
        base32_id::Short(7),
    );

    let cfg = FuzzConfig::new("local_cell_directory")
        .max_len(16 * 1024)
        .seed_dir(formats_seed_dir("cell-directory"))
        .seed_dir(formats_seed_dir("cell-records"))
        .seed_bytes(valid_store.as_bytes().to_vec())
        .dictionary([
            local_cell::DESCRIPTION_HEADER.as_bytes().to_vec(),
            b"FXLG".to_vec(),
            b"FXLOG\0\0".to_vec(),
            b"cladefs3".to_vec(),
            b"block_size ".to_vec(),
            b"capacity ".to_vec(),
            b"ephemeral yes\n".to_vec(),
            b"kind disk\n".to_vec(),
        ]);

    let stats = fuzz_engine::run_with_fixup(
        cfg,
        |input| {
            // 1. Local checkpoint decoding (extent_frame::table + cell-directory rest).
            let _ = LocalCheckpoint::decode_unauthenticated(input);
            let _ = LocalCheckpoint::decode_under(input, &NoKeys);

            // 2. Cell description (`store`) parsing via `peek_bucket` and `recover`.
            let desc_dir = MemDir::serial();
            write_mem_file(&desc_dir, local_cell::DESCRIPTION, input);
            let _ = LocalCell::peek_bucket(&desc_dir);
            let _ = LocalCell::recover(desc_dir);

            // 3. WAL start (`wal`), segment log (`logs/<cell>/<seg>`), framed segment, and
            //    `read_whole` / `read_object` through `MemDir` + `LocalCell::recover`.
            let wal_dir = MemDir::serial();
            write_mem_file(&wal_dir, local_cell::DESCRIPTION, valid_store.as_bytes());
            let cell_pad = Padded(7u64).to_string();
            let seg_pad = Padded(3u64).to_string();
            for sub in [
                "segments".to_owned(),
                format!("segments/{cell_pad}"),
                "extents".to_owned(),
                format!("extents/{cell_pad}"),
                "logs".to_owned(),
                format!("logs/{cell_pad}"),
                "open-segments".to_owned(),
                format!("open-segments/{cell_pad}"),
                "open-extents".to_owned(),
                format!("open-extents/{cell_pad}"),
            ] {
                let _ = wal_dir.create_dir(&sub);
            }

            if input.starts_with(b"FXLG") || input.starts_with(b"FXLOG") {
                write_mem_file(&wal_dir, &format!("logs/{cell_pad}/{seg_pad}"), input);
                write_mem_file(&wal_dir, &format!("open-segments/{cell_pad}/{seg_pad}"), &[]);
            } else if input.ends_with(b"cladefs3") {
                let seg_path = format!("segments/{cell_pad}/{seg_pad}");
                write_mem_file(&wal_dir, &seg_path, input);
                if let Ok(file) = wal_dir.open(&seg_path, false) {
                    let _ = local_cell::read_whole(&file);
                    let _ = local_cell::read_object(&file);
                }
            } else {
                write_mem_file(&wal_dir, "wal", input);
            }
            let _ = LocalCell::recover(wal_dir);
        },
        repair_cell_dir_hashes,
    );

    assert!(stats.seeds_loaded >= 10, "expected golden seeds from formats/cell-directory");
    assert!(stats.executions > 0);
}

const BLOCK: usize = 4096;
const STATEFUL_CELL: CellId = test_cell(5);

const STATEFUL_OPTIONS: Options = Options {
    max_extent: 24 << 10,
    segment_size: 16 << 10,
    segment_age: Duration::from_secs(3600),
    large_extent: 12 << 10,
    open_files: 3,
    held_most: 4 << 10,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CellModel {
    extents: BTreeMap<ExtentId, Vec<u8>>,
    root: Vec<u8>,
}

fn snapshot_cell(cell: &LocalCell<MemDir>) -> CellModel {
    let mut extents = BTreeMap::new();
    for (extent, len) in cell.extents().expect("list extents") {
        let mut buf = vec![0u8; len as usize];
        cell.read(extent, 0, &mut buf).expect("read recovered extent");
        extents.insert(extent, buf);
    }
    let root = cell.root().expect("read root");
    CellModel { extents, root }
}

fn make_block_payload(cur: &mut InputCursor<'_>, blocks: usize) -> Vec<u8> {
    let byte = cur.u8();
    let incompressible = cur.bool();
    let total = blocks * BLOCK;
    if !incompressible {
        // Compressible pattern (exercises zstd framing).
        (0..total).map(|i| byte.wrapping_add((i / BLOCK) as u8)).collect()
    } else {
        // Pseudo-random incompressible bytes (exercises in-place raw sector framing).
        let mut state = u64::from(byte).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xa076_1d64_78bd_642f;
        (0..total)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }
}

fn verify_model_reads(cell: &LocalCell<MemDir>, model: &CellModel, cur: &mut InputCursor<'_>) {
    assert_eq!(cell.root().expect("read root"), model.root, "root mismatch against model");
    let live = cell.extents().expect("list extents");
    assert_eq!(live.len(), model.extents.len(), "extent count mismatch");
    if model.extents.is_empty() {
        return;
    }
    // Check one chosen extent (partial block slice + full read) so reads stay fast per step.
    let idx = cur.usize_below(model.extents.len());
    if let Some((&extent, expected)) = model.extents.iter().nth(idx) {
        let blocks = expected.len() / BLOCK;
        let start_block = cur.usize_below(blocks.max(1));
        let max_len_blocks = (blocks - start_block).max(1);
        let len_blocks = 1 + cur.usize_below(max_len_blocks);
        let offset = start_block * BLOCK;
        let len = len_blocks * BLOCK;
        let mut got = vec![0u8; len];
        cell.read(extent, offset as u64, &mut got).expect("read live extent");
        assert_eq!(
            got.as_slice(),
            &expected[offset..offset + len],
            "extent {extent:?} bytes diverged at {offset}..{}",
            offset + len
        );
    }
}

#[test]
fn fuzz_local_cell_stateful_crash_recovery() {
    let rt = tokio::runtime::Builder::new_current_thread().build().expect("tokio runtime");

    // Seed with structured operation sequences covering write/overwrite/read/free/commit/crash.
    let seeds = vec![
        vec![0, 1, 2, 1, 4, 3, 2, 7, 1, 0, 2, 5, 8, 1, 2],
        vec![0, 3, 0, 1, 1, 0, 4, 6, 7, 2, 0, 2, 3, 8, 3],
        vec![0, 2, 0, 2, 5, 9, 4, 8, 2, 0, 1, 4, 2, 8, 0],
    ];

    let cfg = FuzzConfig::new("local_cell_stateful_crash")
        .max_len(1024)
        .max_iters(if fuzz_engine::sancov_active() { None } else { Some(48) })
        .seeds(seeds);

    let stats = fuzz_engine::run(cfg, |input| {
        rt.block_on(async {
            let mut cur = InputCursor::new(input);
            let mut dir = MemDir::serial();
            let description =
                Description { block_size: BLOCK as u32, capacity: 4 << 20, cell: STATEFUL_CELL };
            let mut cell =
                LocalCell::create(dir.clone(), description, STATEFUL_OPTIONS).expect("create cell");

            let mut model = CellModel::default();
            let mut epochs: Vec<CellModel> = vec![model.clone()];
            let mut epoch_base: usize = cell.last_commit().expect("last_commit") as usize;
            let mut durable_epoch: usize = 0;
            let mut open_extents: Vec<ExtentId> = Vec::new();
            let mut next_sequence: u64 = 1;
            let mut version_id: u64 = 1;

            let max_ops = 28;
            for _ in 0..max_ops {
                if cur.is_empty() {
                    break;
                }
                let op = cur.u8() % 11;
                match op {
                    // 0: Write new extent (small or large -> exercises both segments & own files).
                    0 => {
                        let blocks = 1 + cur.usize_below(4);
                        let data = make_block_payload(&mut cur, blocks);
                        let extent = ExtentId::new(STATEFUL_CELL.id, next_sequence);
                        next_sequence += 1;
                        cell.write(extent, 0, &data).await.expect("write new extent");
                        model.extents.insert(extent, data);
                        open_extents.push(extent);
                    }
                    // 1: Overwrite or extend an open extent (multi-piece / in-place overwrite).
                    1 => {
                        if let Some(&extent) = cur.choose(&open_extents) {
                            let held_blocks = model.extents[&extent].len() / BLOCK;
                            let max_blocks = (STATEFUL_OPTIONS.max_extent as usize) / BLOCK;
                            let start_block = cur.usize_below(held_blocks.saturating_add(1));
                            let room = max_blocks.saturating_sub(start_block);
                            if room > 0 {
                                let write_blocks = 1 + cur.usize_below(room.min(2));
                                let data = make_block_payload(&mut cur, write_blocks);
                                let off = start_block * BLOCK;
                                cell.write(extent, off as u64, &data)
                                    .await
                                    .expect("write open extent");
                                let entry = model.extents.get_mut(&extent).expect("model extent");
                                if entry.len() < off + data.len() {
                                    entry.resize(off + data.len(), 0);
                                }
                                entry[off..off + data.len()].copy_from_slice(&data);
                            }
                        }
                    }
                    // 2: Read & verify against reference model.
                    2 => {
                        verify_model_reads(&cell, &model, &mut cur);
                    }
                    // 3: Discard / Free an open or sealed extent.
                    3 => {
                        if !model.extents.is_empty() {
                            let idx = cur.usize_below(model.extents.len());
                            let extent = *model.extents.keys().nth(idx).expect("extent");
                            cell.free(extent).expect("free extent");
                            model.extents.remove(&extent);
                            open_extents.retain(|&id| id != extent);
                        }
                    }
                    // 4: Durable commit (optional root update).
                    4 => {
                        let new_root = cur.bool().then(|| {
                            let len = cur.usize_below(24);
                            cur.take_exact_or_rest(len).to_vec()
                        });
                        if let Some(root) = &new_root {
                            model.root = root.clone();
                        }
                        epochs.push(model.clone());
                        open_extents.clear();
                        cell.commit(new_root.as_deref()).await.expect("durable commit");
                        durable_epoch = epochs.len() - 1;
                    }
                    // 5: Ordered (non-durable) commit (can be lost or kept across crash).
                    5 => {
                        let new_root = cur.bool().then(|| {
                            let len = cur.usize_below(16);
                            cur.take_exact_or_rest(len).to_vec()
                        });
                        if let Some(root) = &new_root {
                            model.root = root.clone();
                        }
                        epochs.push(model.clone());
                        open_extents.clear();
                        cell.commit_ordered(new_root.as_deref()).await.expect("ordered commit");
                    }
                    // 6: Flush pending ordered commits to durable.
                    6 => {
                        cell.flush().await.expect("flush");
                        durable_epoch = epochs.len() - 1;
                    }
                    // 7: Seal / close open segment (`close_segment` or `close_now`).
                    7 => {
                        if cur.bool() {
                            cell.close_segment().expect("close_segment");
                        } else {
                            let _ = cell.close_now().await.expect("close_now");
                        }
                    }
                    // 8: Crash + Reopen (clean close, process kill, power loss, or torn power loss).
                    8 => {
                        let mode = cur.u8() % 4;
                        let crash_seed = cur.u64();
                        let next_dir = match mode {
                            0 => {
                                // Clean close + reopen: must recover latest committed state.
                                cell.close().await.expect("clean close");
                                durable_epoch = epochs.len() - 1;
                                drop(cell);
                                dir.clone()
                            }
                            1 => {
                                drop(cell);
                                dir.killed()
                            }
                            2 => {
                                drop(cell);
                                dir.crash(crash_seed)
                            }
                            _ => {
                                drop(cell);
                                dir.crash_corrupting(crash_seed)
                            }
                        };
                        dir = next_dir;
                        cell = LocalCell::open(dir.clone(), STATEFUL_OPTIONS)
                            .expect("reopen after crash");
                        let recovered_abs = cell.last_commit().expect("last_commit") as usize;
                        assert!(
                            recovered_abs >= epoch_base + durable_epoch
                                && recovered_abs < epoch_base + epochs.len(),
                            "recovered commit {recovered_abs} outside durable..latest ({}..{})",
                            epoch_base + durable_epoch,
                            epoch_base + epochs.len()
                        );
                        let rel = recovered_abs - epoch_base;
                        let recovered = snapshot_cell(&cell);
                        assert_eq!(
                            recovered, epochs[rel],
                            "recovered cell state at epoch {rel} diverged from model"
                        );
                        // Sealed extents must refuse rewrites after recovery.
                        if let Some((&sealed_id, _)) = recovered.extents.iter().next() {
                            let err = cell
                                .write(sealed_id, 0, &[0u8; BLOCK])
                                .await
                                .expect_err("rewrote sealed extent");
                            assert_eq!(
                                err.downcast_ref::<SealedExtent>(),
                                Some(&SealedExtent(sealed_id))
                            );
                        }
                        model = recovered;
                        epochs = vec![model.clone()];
                        epoch_base = recovered_abs;
                        durable_epoch = 0;
                        open_extents.clear();
                        next_sequence = next_sequence.max(cell.info().expect("info").next_sequence);
                    }
                    // 9: Fork / version cut (`commit_version`).
                    9 => {
                        let cut = NewVersion { id: version_id, keep_last: None };
                        version_id += 1;
                        match cell.commit_version(cut, false).await {
                            Ok(_) => {
                                // Version commits snapshot the last committed epoch without sealing
                                // open extents (boards 14745, 14746).
                                let last_committed = epochs.last().expect("initial epoch").clone();
                                epochs.push(last_committed);
                                durable_epoch = epochs.len() - 1;
                            }
                            Err(err) if err.is::<NotQuiescent>() => {}
                            Err(err) => panic!("commit_version failed unexpectedly: {err:?}"),
                        }
                    }
                    // 10: Simulate write-then-discard (truncation/abort of uncommitted extent).
                    _ => {
                        if let Some(&extent) = cur.choose(&open_extents) {
                            cell.free(extent).expect("free open extent");
                            model.extents.remove(&extent);
                            open_extents.retain(|&id| id != extent);
                        }
                    }
                }
            }

            // Final consistency check before finishing this input.
            verify_model_reads(&cell, &model, &mut cur);
        });
    });

    assert!(stats.executions > 0);
}
