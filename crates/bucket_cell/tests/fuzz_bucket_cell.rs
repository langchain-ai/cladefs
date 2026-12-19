// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bazel-native coverage-guided fuzz tests for `bucket_cell` untrusted object decoders:
//! - `object_tail`: segment/object tails (`object::Tail::of`) with CRC-repairing fixup
//! - `checkpoint`: keyless checkpoint decoding (`checkpoint::decode`) with CRC-repairing fixup
//! - `small_objects`: all small bucket metadata decoders seeded from golden format corpora

use std::path::{Path, PathBuf};

use bucket_cell::layout::{self, CellId, Keys as _, Location};
use bucket_cell::recovery::State;
use extent_device::ExtentId;
use fuzz_engine::mutator::Rng;
use fuzz_engine::{FuzzConfig, run, run_with_fixup};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

const TRAILER_LEN: usize = extent_frame::TRAILER as usize;
const FOOTER_CRC_OFF: usize = 24;
const TABLE_CRC_OFF: usize = TRAILER_LEN - 16;
const ENTRY_LEN: usize = extent_frame::ENTRY as usize;

/// Repairs the `extent_frame` footer and table CRC32C fields (and keeps `footer_len` aligned with
/// the buffer length when structurally valid) on ~50% of mutated tails so SanCov + CmpLog explores
/// past CRC checks while still fuzzing corrupt CRCs on the remaining ~50%.
fn repair_tail_crcs(buf: &mut Vec<u8>, rng: &mut Rng) {
    if !rng.bool() {
        return;
    }
    repair_tail_crcs_unconditional(buf);
}

fn repair_tail_crcs_unconditional(buf: &mut [u8]) {
    if buf.len() < TRAILER_LEN {
        return;
    }
    let trailer_start = buf.len() - TRAILER_LEN;
    let Ok(data_len_bytes): Result<[u8; 8], _> = buf[trailer_start..trailer_start + 8].try_into()
    else {
        return;
    };
    let data_len = u64::from_le_bytes(data_len_bytes);
    let parts = data_len.div_ceil(extent_frame::PART);
    if parts > extent_frame::MAX_PARTS {
        return;
    }
    let Some(table_len_u64) = parts.checked_mul(extent_frame::ENTRY) else {
        return;
    };
    let Ok(table_len) = usize::try_from(table_len_u64) else {
        return;
    };
    let Some(table_start) = trailer_start.checked_sub(table_len) else {
        return;
    };

    // Keep `footer_len` consistent with `[0..table_start]` so length-changing mutations still
    // reach `Parts::of_suffix` and `check_footer`.
    buf[trailer_start + 16..trailer_start + 24]
        .copy_from_slice(&(table_start as u64).to_le_bytes());

    let footer_crc = extent_frame::crc(&buf[..table_start]);
    buf[trailer_start + FOOTER_CRC_OFF..trailer_start + FOOTER_CRC_OFF + 4]
        .copy_from_slice(&footer_crc.to_le_bytes());

    let table_crc = extent_frame::crc(&buf[table_start..trailer_start + TABLE_CRC_OFF]);
    buf[trailer_start + TABLE_CRC_OFF..trailer_start + TABLE_CRC_OFF + 4]
        .copy_from_slice(&table_crc.to_le_bytes());
}

/// Repairs part, footer, and table CRC32C fields on ~50% of mutated checkpoint buffers (skipping
/// the 1-byte layout selector prefix) so SanCov + CmpLog penetrates into `TableFooter`, `State`,
/// block entry, and appendix decoders while still exercising CRC rejections on the other ~50%.
fn repair_checkpoint_crcs(buf: &mut Vec<u8>, rng: &mut Rng) {
    if !rng.bool() {
        return;
    }
    repair_checkpoint_crcs_unconditional(buf);
}

fn repair_checkpoint_crcs_unconditional(buf: &mut [u8]) {
    if buf.len() < 1 + TRAILER_LEN {
        return;
    }
    let obj = &mut buf[1..];
    let trailer_start = obj.len() - TRAILER_LEN;
    let Ok(data_len_bytes): Result<[u8; 8], _> = obj[trailer_start..trailer_start + 8].try_into()
    else {
        return;
    };
    let Ok(stored_len_bytes): Result<[u8; 8], _> =
        obj[trailer_start + 8..trailer_start + 16].try_into()
    else {
        return;
    };
    let data_len = u64::from_le_bytes(data_len_bytes);
    let stored_len = u64::from_le_bytes(stored_len_bytes);
    let parts = data_len.div_ceil(extent_frame::PART);
    if parts > extent_frame::MAX_PARTS {
        return;
    }
    let Some(table_len_u64) = parts.checked_mul(extent_frame::ENTRY) else {
        return;
    };
    let Ok(table_len) = usize::try_from(table_len_u64) else {
        return;
    };
    let Some(table_start) = trailer_start.checked_sub(table_len) else {
        return;
    };
    let Ok(stored_len_usize) = usize::try_from(stored_len) else {
        return;
    };
    if stored_len_usize > table_start {
        return;
    }

    // Align `footer_len` to `[stored_len..table_start]` so mutated footers pass `Frame::of`.
    let footer_len = (table_start - stored_len_usize) as u64;
    obj[trailer_start + 16..trailer_start + 24].copy_from_slice(&footer_len.to_le_bytes());

    // Repair each part entry's stored-bytes CRC32C when its range sits within `0..stored_len`.
    for part_idx in 0..(parts as usize) {
        let entry_off = table_start + part_idx * ENTRY_LEN;
        let Ok(off_bytes): Result<[u8; 8], _> = obj[entry_off..entry_off + 8].try_into() else {
            break;
        };
        let Ok(len_bytes): Result<[u8; 4], _> = obj[entry_off + 8..entry_off + 12].try_into()
        else {
            break;
        };
        let Ok(part_off) = usize::try_from(u64::from_le_bytes(off_bytes)) else {
            continue;
        };
        let part_len = u32::from_le_bytes(len_bytes) as usize;
        if let Some(part_end) = part_off.checked_add(part_len)
            && part_end <= stored_len_usize
        {
            let part_crc = extent_frame::crc(&obj[part_off..part_end]);
            obj[entry_off + 12..entry_off + 16].copy_from_slice(&part_crc.to_le_bytes());
        }
    }

    let footer_crc = extent_frame::crc(&obj[stored_len_usize..table_start]);
    obj[trailer_start + FOOTER_CRC_OFF..trailer_start + FOOTER_CRC_OFF + 4]
        .copy_from_slice(&footer_crc.to_le_bytes());

    let table_crc = extent_frame::crc(&obj[table_start..trailer_start + TABLE_CRC_OFF]);
    obj[trailer_start + TABLE_CRC_OFF..trailer_start + TABLE_CRC_OFF + 4]
        .copy_from_slice(&table_crc.to_le_bytes());
}

fn collect_bin_files(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    let mut stack = vec![dir.to_path_buf()];
    let mut paths: Vec<PathBuf> = Vec::new();
    while let Some(cur) = stack.pop() {
        // Optional corpus subdirectories may not exist outside Bazel runfiles.
        let Ok(entries) = std::fs::read_dir(&cur) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|s| s.to_str()) == Some("bin") {
                paths.push(path);
            }
        }
    }
    paths.sort();
    for path in paths {
        // Unreadable optional seed files are skipped without aborting fuzzing.
        if let Ok(bytes) = std::fs::read(&path) {
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_owned();
            out.push((stem, bytes));
        }
    }
}

fn sample_checkpoint_state(extents: u64) -> State {
    let cell = layout::test_cell(3);
    let mut state = State::new(cell);
    for seq in 0..extents {
        let key: std::sync::Arc<str> =
            std::sync::Arc::from(layout::Paths::NEW.segment(cell, seq / 2, 1));
        state
            .extents
            .insert(ExtentId::new(cell.id, seq), Location { key, offset: seq * 4096, len: 4096 });
    }
    for seg in 0..extents.div_ceil(2) {
        state.lengths.insert(std::sync::Arc::from(layout::Paths::NEW.segment(cell, seg, 1)), 8192);
    }
    state.root = Some(b"root-seed".to_vec());
    state.through = Some(7);
    state.capacity = Some(1 << 24);
    state
}

#[test]
fn fuzz_object_tail() {
    let cell = layout::test_cell(1);
    let key = bucket_cell::testing::encrypting(cell);

    // Build valid framed object tails of varying data/footer sizes so fuzzing starts past magic
    // and CRC checks, and verify our CRC repair helper preserves a valid tail identically.
    let mut seeds = Vec::new();
    for (data, footer) in [
        (&[][..], &b""[..]),
        (&[1u8; 64][..], &b"footer"[..]),
        (&[0x5au8; 5000][..], &b"segment-footer-seed"[..]),
    ] {
        let framed = layout::with_footer(data, &footer.to_vec(), key);
        let tail_start = extent_frame::Frame::of(&framed).unwrap().tail().start as usize;
        let tail = framed[tail_start..].to_vec();
        let mut repaired = tail.clone();
        repair_tail_crcs_unconditional(&mut repaired);
        assert_eq!(repaired, tail, "CRC fixup must be a no-op on a valid tail");
        assert!(
            bucket_cell::object::Tail::of(
                "cells/0000000000001/segments/0000000000002",
                tail.clone()
            )
            .is_ok()
        );
        seeds.push(tail);
    }

    // Wrap golden segment/checkpoint footers from `formats/bucket-layout` into valid framed tails.
    let mut golden = Vec::new();
    collect_bin_files(Path::new("formats/bucket-layout"), &mut golden);
    let id = extent_frame::KeyId { cell: cell.id, generation: 0 };
    let dek = extent_frame::Secret::from_bytes(&[7; 32]);
    for (stem, bytes) in golden {
        if stem.contains("footer") {
            let framed = extent_frame::framed(&[0xabu8; 128], &bytes, (&dek, id));
            let tail_start = extent_frame::Frame::of(&framed).unwrap().tail().start as usize;
            seeds.push(framed[tail_start..].to_vec());
        }
    }

    seeds.push(Vec::new());
    seeds.push(vec![0u8; TRAILER_LEN]);

    let cfg = FuzzConfig::new("bucket_cell_object_tail")
        .max_len(16 * 1024)
        .seeds(seeds)
        .seed_dir("formats/bucket-layout")
        .dictionary([
            b"cladefs3".to_vec(),
            b"cladefs2".to_vec(),
            3u32.to_le_bytes().to_vec(),
            extent_frame::PART.to_le_bytes().to_vec(),
            extent_frame::ALIGN.to_le_bytes().to_vec(),
        ]);

    let stats = run_with_fixup(
        cfg,
        |input| {
            // Untrusted tail rejection is expected; exercise follow-up accessors on valid tails.
            if let Ok(tail) = bucket_cell::object::Tail::of(
                "cells/0000000000001/segments/0000000000002",
                input.to_vec(),
            ) {
                let _ = tail.footer();
                // Keyless open checks CRC/encryption handling without holding DEKs.
                let _ = tail.open(&extent_frame::NoKeys);
                for idx in 0..tail.parts.stored.len().min(64) as u64 {
                    // Bounds-checked part metadata accessor on valid parsed tail.
                    let _ = tail.parts.part(idx);
                }
            }
        },
        repair_tail_crcs,
    );

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}

#[test]
fn fuzz_checkpoint() {
    let key = bucket_cell::testing::encrypting(layout::test_cell(1));
    let mut seeds = Vec::new();
    for extents in [0u64, 1, 8] {
        let encoded = bucket_cell::checkpoint::encode(&sample_checkpoint_state(extents), key);
        for selector in [0u8, 1u8] {
            let mut seed = Vec::with_capacity(1 + encoded.len());
            seed.push(selector);
            seed.extend_from_slice(&encoded);
            let mut repaired = seed.clone();
            repair_checkpoint_crcs_unconditional(&mut repaired);
            assert_eq!(repaired, seed, "CRC fixup must be a no-op on a valid checkpoint");
            let paths = if selector & 1 == 1 {
                bucket_cell::layout::Paths::NEW
            } else {
                bucket_cell::layout::Paths::FLAT
            };
            assert!(bucket_cell::checkpoint::decode(&seed[1..], paths).is_ok());
            seeds.push(seed);
        }
    }
    seeds.push(Vec::new());
    seeds.push(vec![0u8; 1 + TRAILER_LEN]);

    let cfg =
        FuzzConfig::new("bucket_cell_checkpoint").max_len(32 * 1024).seeds(seeds).dictionary([
            b"cladefs3".to_vec(),
            3u32.to_le_bytes().to_vec(),
            layout::FORMAT.oldest.to_le_bytes().to_vec(),
            layout::FORMAT.current.to_le_bytes().to_vec(),
        ]);

    let stats = run_with_fixup(
        cfg,
        |input| {
            let (paths, bytes) = match input.split_first() {
                Some((&layout, rest)) if layout & 1 == 1 => (bucket_cell::layout::Paths::NEW, rest),
                Some((_, rest)) => (bucket_cell::layout::Paths::FLAT, rest),
                None => (bucket_cell::layout::Paths::FLAT, input),
            };
            // Fuzz target: decoder refusal on corrupted/mutated checkpoints is expected.
            let _ = bucket_cell::checkpoint::decode(bytes, paths);
        },
        repair_checkpoint_crcs,
    );

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}

#[test]
fn fuzz_small_objects() {
    // Load every golden `.bin` case from `formats/bucket-layout`, `formats/bucket-events`, and
    // `formats/format-gates`, prepending the selector byte that routes it to its matching decoder.
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    let mut push_prefixed = |selector: u8, bytes: &[u8]| {
        let mut s = Vec::with_capacity(1 + bytes.len());
        s.push(selector);
        s.extend_from_slice(bytes);
        seeds.push(s);
    };

    let mut layout_bins = Vec::new();
    collect_bin_files(Path::new("formats/bucket-layout"), &mut layout_bins);
    for (stem, bytes) in &layout_bins {
        if stem.starts_with("head") {
            push_prefixed(0, bytes);
            push_prefixed(7, bytes);
        } else if stem == "reference" {
            push_prefixed(1, bytes);
        } else if stem.starts_with("mirror") {
            push_prefixed(2, bytes);
        } else if stem == "retired" {
            push_prefixed(3, bytes);
        } else if stem == "collector-lease" {
            push_prefixed(4, bytes);
        } else if stem == "identity" {
            push_prefixed(5, bytes);
        } else if stem.starts_with("state") {
            push_prefixed(8, bytes);
        } else if stem == "registry" {
            push_prefixed(9, bytes);
        } else if stem == "segment-footer" {
            push_prefixed(10, bytes);
        } else if stem == "own-extent-footer" {
            push_prefixed(11, bytes);
        } else {
            push_prefixed(0, bytes);
        }
    }

    let mut event_bins = Vec::new();
    collect_bin_files(Path::new("formats/bucket-events"), &mut event_bins);
    for (_, bytes) in &event_bins {
        push_prefixed(6, bytes);
    }

    let mut gate_bins = Vec::new();
    collect_bin_files(Path::new("formats/format-gates"), &mut gate_bins);
    for (_, bytes) in &gate_bins {
        push_prefixed(12, bytes);
    }

    // Synthetic seeds covering empty payloads and current-version format gates for every selector.
    for selector in 0u8..13 {
        push_prefixed(selector, &[]);
    }
    push_prefixed(12, &formats::Gates::current().encode());

    assert!(
        !layout_bins.is_empty() && !event_bins.is_empty() && !gate_bins.is_empty(),
        "expected golden corpora in formats/{{bucket-layout,bucket-events,format-gates}}"
    );

    let cfg =
        FuzzConfig::new("bucket_cell_small_objects").max_len(16 * 1024).seeds(seeds).dictionary([
            b"fxev".to_vec(),
            b"cladefs format 1\n".to_vec(),
            layout::FORMAT.oldest.to_le_bytes().to_vec(),
            39u32.to_le_bytes().to_vec(),
            40u32.to_le_bytes().to_vec(),
            layout::FORMAT.current.to_le_bytes().to_vec(),
            bucket_cell::events::FORMAT.current.to_le_bytes().to_vec(),
        ]);

    let stats = run(cfg, |input| {
        let Some((&which, bytes)) = input.split_first() else { return };
        let cell = CellId { tenant: 1, id: (2 << 48) | 5 };
        // Fuzz target: malformed metadata objects are expected to return Err cleanly.
        match which % 13 {
            0 => {
                let _ = layout::Head::decode(cell, bytes);
            }
            1 => {
                let _ = layout::Reference::decode(bytes);
            }
            2 => {
                let _ = layout::Mirror::decode(bytes);
            }
            3 => {
                let _ = layout::Retired::decode(bytes);
            }
            4 => {
                let _ = bucket_cell::passed::CollectorLease::decode(cell, bytes);
            }
            5 => {
                let _ = bucket_cell::identity::parse(bytes);
            }
            6 => {
                let _ = bucket_cell::events::decode(bytes);
            }
            7 => {
                let _ = layout::Record::decode(cell, bytes);
            }
            8 => {
                let _ = layout::EpochState::decode(cell, 5, 0, bytes);
            }
            9 => {
                let _ = bucket_cell::identity::parse_registry(bytes);
            }
            10 => {
                let _ = layout::decode_segment_footer(bytes);
            }
            11 => {
                let _ = layout::decode_own_extent_footer(bytes);
            }
            _ => {
                let _ = formats::Gates::decode(bytes);
            }
        }
    });

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}
