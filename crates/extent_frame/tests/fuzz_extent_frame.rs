// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tier 2 coverage-guided fuzzers for `extent_frame`:
//! - Whole-frame, trailer, part-table, and part-unpack decoding (with CRC-repairing fixup).
//! - Segment footer (`segment::Footer`) and checkpoint table (`table::TableFooter`, `table::decode`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use extent_device::ExtentId;
use extent_frame::segment::{CellId, Chain, Contents, Continued, Footer, NewVersion, Paths};
use extent_frame::table::{self, Appendix, Block, TableFooter};
use extent_frame::{
    ENTRY, FORMAT, Frame, KeyId, Keyed, NoKeys, ObjectKey, Packer, Parts, RawPart, SECTOR, Salt,
    Secret, TRAILER, crc,
};
use extent_keys::{KEY_LEN, MAC_LEN, SALT_LEN};
use fuzz_engine::mutator::Rng;
use fuzz_engine::{FuzzConfig, InputCursor};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

const MAGIC: &[u8; 8] = b"cladefs3";
const ENCRYPTION_LEN: usize = 1 + 8 + 4 + SALT_LEN;
const AT_STORED_LEN: usize = 8;
const AT_FOOTER_LEN: usize = 16;
const AT_FOOTER_CRC: usize = 24;
const AT_ENCRYPTION: usize = 28;
const AT_FOOTER_MAC: usize = AT_ENCRYPTION + ENCRYPTION_LEN;
const AT_MAC: usize = AT_FOOTER_MAC + MAC_LEN;
const AT_TABLE_CRC: usize = AT_MAC + MAC_LEN;
const AT_VERSION: usize = AT_TABLE_CRC + 4;
const AT_MAGIC: usize = AT_VERSION + 4;
const COMPUTED_TRAILER_LEN: usize = AT_MAGIC + MAGIC.len();

const _: () = assert!(COMPUTED_TRAILER_LEN == TRAILER as usize);

const GOLDEN_KEY_ID: KeyId = KeyId { cell: 0x7b, generation: 2 };
const TABLE_KEY_ID: KeyId = KeyId { cell: 3, generation: 0 };

const TEST_FOOTER_FORMAT: formats::Format =
    formats::Format { name: "fuzz footer", oldest: 1, current: 40 };

fn golden_keys() -> HashMap<KeyId, Secret> {
    HashMap::from([
        (GOLDEN_KEY_ID, Secret::from_bytes(&[0x5a; KEY_LEN])),
        (TABLE_KEY_ID, Secret::from_bytes(&[0x01; KEY_LEN])),
    ])
}

struct StrictKeys<'a>(&'a HashMap<KeyId, Secret>);

impl extent_frame::Keys for StrictKeys<'_> {
    fn dek(&self, id: KeyId) -> Option<&Secret> {
        self.0.get(&id)
    }

    fn encrypted(&self) -> bool {
        true
    }
}

fn formats_seed_dir(family: &str) -> PathBuf {
    PathBuf::from("formats").join(family)
}

/// Repairs part CRCs, footer CRC, and table CRC in place roughly 50% of the time when the buffer
/// looks like a candidate frame, allowing SanCov+CmpLog to explore past checksum gates while
/// keeping corrupted-CRC coverage on the remaining ~50% of executions.
fn repair_extent_frame_crcs(buf: &mut Vec<u8>, rng: &mut Rng) {
    if !rng.bool() {
        return;
    }
    let trailer_len = TRAILER as usize;
    if buf.len() < trailer_len {
        return;
    }
    let trailer_start = buf.len() - trailer_len;

    // Occasionally re-stamp the magic and current version so heavily mutated inputs can re-enter
    // structural parsing.
    if !buf.ends_with(MAGIC) && rng.below(4) == 0 {
        buf[trailer_start + AT_VERSION..trailer_start + AT_VERSION + 4]
            .copy_from_slice(&FORMAT.current.to_le_bytes());
        buf[trailer_start + AT_MAGIC..trailer_start + AT_MAGIC + MAGIC.len()]
            .copy_from_slice(MAGIC);
    }
    if !buf.ends_with(MAGIC) {
        return;
    }

    let stored_len = u64::from_le_bytes(
        buf[trailer_start + AT_STORED_LEN..trailer_start + AT_STORED_LEN + 8]
            .try_into()
            .expect("8 bytes"),
    );
    let footer_len = u64::from_le_bytes(
        buf[trailer_start + AT_FOOTER_LEN..trailer_start + AT_FOOTER_LEN + 8]
            .try_into()
            .expect("8 bytes"),
    );
    let Ok(stored_len) = usize::try_from(stored_len) else {
        return;
    };
    let Ok(footer_len) = usize::try_from(footer_len) else {
        return;
    };
    let Some(footer_end) = stored_len.checked_add(footer_len) else {
        return;
    };
    if footer_end > trailer_start {
        return;
    }

    // Recompute footer CRC.
    let footer_crc = crc(&buf[stored_len..footer_end]);
    buf[trailer_start + AT_FOOTER_CRC..trailer_start + AT_FOOTER_CRC + 4]
        .copy_from_slice(&footer_crc.to_le_bytes());

    // Recompute per-part CRCs in the part table when aligned to ENTRY.
    let table_len = trailer_start - footer_end;
    let entry_len = ENTRY as usize;
    if table_len.is_multiple_of(entry_len) {
        let mut cursor = footer_end;
        while cursor + entry_len <= trailer_start {
            let part_off = u64::from_le_bytes(buf[cursor..cursor + 8].try_into().expect("8 bytes"));
            let part_len =
                u32::from_le_bytes(buf[cursor + 8..cursor + 12].try_into().expect("4 bytes"));
            if let (Ok(off), Ok(len)) = (usize::try_from(part_off), usize::try_from(part_len))
                && let Some(end) = off.checked_add(len)
                && end <= stored_len
            {
                let part_crc = crc(&buf[off..end]);
                buf[cursor + 12..cursor + 16].copy_from_slice(&part_crc.to_le_bytes());
            }
            cursor += entry_len;
        }
    }

    // Recompute table+trailer CRC covering `table .. trailer_start + AT_TABLE_CRC`.
    let table_crc = crc(&buf[footer_end..trailer_start + AT_TABLE_CRC]);
    buf[trailer_start + AT_TABLE_CRC..trailer_start + AT_TABLE_CRC + 4]
        .copy_from_slice(&table_crc.to_le_bytes());
}

fn build_frame_seeds(keys: &HashMap<KeyId, Secret>) -> Vec<Vec<u8>> {
    let dek = &keys[&GOLDEN_KEY_ID];
    let table_dek = &keys[&TABLE_KEY_ID];

    let mut seeds = Vec::new();
    // Encrypted raw & zstd frames.
    seeds.push(extent_frame::framed(b"hello extent frame", b"small-footer", (dek, GOLDEN_KEY_ID)));
    seeds.push(extent_frame::framed(&vec![0x42u8; 4096], b"zstd-footer", (dek, GOLDEN_KEY_ID)));
    seeds.push(extent_frame::framed(&[], b"", (dek, GOLDEN_KEY_ID)));
    // Authenticated frame.
    seeds.push(extent_frame::framed_keyed(
        &vec![0x11u8; 2048],
        b"auth-footer",
        (dek, GOLDEN_KEY_ID, Keyed::Authenticated),
    ));
    // Sectors frame (in-place XTS raw file).
    let sector_key = Arc::new(ObjectKey::sectors(dek, GOLDEN_KEY_ID, Salt([0x33; SALT_LEN])));
    let mut sector_buf = vec![0x7au8; SECTOR * 2];
    sector_key.encrypt_sectors(0, &mut sector_buf);
    let raw_part = RawPart::of(0, &sector_buf, &sector_key);
    let mut packer = Packer::in_place(sector_key);
    packer.push_raw_parts([raw_part]);
    sector_buf.extend_from_slice(&packer.finish(b"sectors-footer"));
    seeds.push(sector_buf);
    // Encoded checkpoint table frame (authenticated).
    let entries = [
        (
            ExtentId::new(3, 1),
            "tenants/0000000000001/cells/0000000000003/segments/0",
            0u64,
            4096u64,
        ),
        (
            ExtentId::new(3, 2),
            "tenants/0000000000001/cells/0000000000003/segments/1",
            4096u64,
            8192u64,
        ),
    ];
    seeds.push(table::encode(
        entries,
        b"rest-bytes".to_vec(),
        b"appendix-bytes",
        (table_dek, TABLE_KEY_ID),
        TEST_FOOTER_FORMAT.current,
    ));
    seeds
}

#[test]
fn fuzz_extent_frame_decode() {
    let keys = golden_keys();
    let strict = StrictKeys(&keys);

    let cfg = FuzzConfig::new("extent_frame_decode")
        .max_len(32 * 1024)
        .seed_dir(formats_seed_dir("extent-frame"))
        .seeds(build_frame_seeds(&keys))
        .dictionary([
            MAGIC.to_vec(),
            b"cladefs2".to_vec(),
            b"cladefs1".to_vec(),
            b"cladefs".to_vec(),
            FORMAT.current.to_le_bytes().to_vec(),
            0xfd2f_b528u32.to_le_bytes().to_vec(),
        ]);

    let stats = fuzz_engine::run_with_fixup(
        cfg,
        |input| {
            let _ = extent_frame::refused(input);
            let _ = extent_frame::trailer_of(input);
            let _ = extent_frame::in_the_clear(input);
            let _ = Frame::of_trailer(input);
            let _ = Frame::of(input);
            let _ = Parts::of_suffix(input, &NoKeys);
            let _ = Parts::of_suffix(input, &keys);
            let _ = extent_frame::check(input);

            if let Ok(parts) = Parts::of(input, &NoKeys) {
                let _ = parts.opens();
                let _ = extent_frame::footer(input, &NoKeys);
                if parts.frame.data_len <= 4 * 1024 * 1024 {
                    let _ = extent_frame::data(input, &NoKeys);
                }
                if let Ok(footer_bytes) = extent_frame::footer(input, &NoKeys) {
                    if let Ok(seg_footer) = Footer::decode(footer_bytes, TEST_FOOTER_FORMAT) {
                        let _ = seg_footer.validate_runs_within(parts.frame.data_len);
                    }
                    let _ = TableFooter::decode(footer_bytes, TEST_FOOTER_FORMAT);
                }
            }

            if let Ok(parts) = Parts::of(input, &keys) {
                let _ = extent_frame::footer(input, &keys);
                let _ = extent_frame::footer(input, &strict);
                if parts.frame.data_len <= 4 * 1024 * 1024 {
                    let _ = extent_frame::check_under(input, &keys);
                    let _ = extent_frame::check_under(input, &strict);
                    let _ = extent_frame::data(input, &keys);
                    let _ = extent_frame::restamp(input, b"restamped", &keys);
                }
            }

            let _ = table::decode(input, &NoKeys, TEST_FOOTER_FORMAT);
            let _ = table::decode(input, &keys, TEST_FOOTER_FORMAT);
            let _ = table::decode_with_key(input, &strict, TEST_FOOTER_FORMAT);
        },
        repair_extent_frame_crcs,
    );

    assert!(stats.seeds_loaded >= 5, "expected golden seeds from formats/extent-frame");
    assert!(stats.executions > 0);
}

fn build_footer_seeds() -> Vec<Vec<u8>> {
    let cell = CellId { tenant: 1, id: 7 };
    let mut chain = Chain::new(cell, 2, 0, 10);
    let seg_footer = chain.close(Contents {
        commits: vec![chain.tag(1), chain.tag(2)],
        extents: vec![(ExtentId::new(7, 10), 0, 4096)],
        own: vec![(11, 8192)],
        frees: vec![ExtentId::new(7, 5)],
        root: Some(b"root-payload".to_vec()),
        next_sequence: 12,
        capacity: Some(1 << 20),
        continued: Some(Continued {
            commit: chain.tag(3),
            extents: vec![(ExtentId::new(7, 12), 4096, 4096)],
        }),
        versions: vec![NewVersion { id: 99, keep_last: Some(4) }],
    });

    let tbl_footer = TableFooter {
        rest: b"rest".to_vec(),
        keys: vec![
            Arc::from("tenants/0000000000001/cells/0000000000007/segments/0000000000000"),
            Arc::from("tenants/0000000000001/cells/0000000000007/segments/0000000000001"),
        ],
        blocks: vec![Block { first: ExtentId::new(7, 1), offset: 0, len: 36, crc: 0 }],
        appendix: Appendix { offset: 36, len: 4, crc: 0 },
    };

    vec![
        seg_footer.encode(TEST_FOOTER_FORMAT.current),
        table::encode_footer(&tbl_footer, TEST_FOOTER_FORMAT.current),
    ]
}

#[test]
fn fuzz_segment_and_table_footers() {
    let cfg = FuzzConfig::new("extent_frame_footers")
        .max_len(16 * 1024)
        .seeds(build_footer_seeds())
        .dictionary([TEST_FOOTER_FORMAT.current.to_le_bytes().to_vec()]);

    let stats = fuzz_engine::run(cfg, |input| {
        // Fuzz segment::Footer decoding and chain admission.
        if let Ok(footer) = Footer::decode(input, TEST_FOOTER_FORMAT) {
            let _ = footer.validate_runs_within(1 << 20);
            let _ = footer.own(Paths::FLAT).count();
            let _ = footer.own(Paths::NEW).count();
            let _ = footer.own_extents().count();
            let chain = Chain::new(footer.cell, footer.epoch, footer.segment, 0);
            let _ = chain.admit(&footer);
            let _ = footer.contents.ends(0);
            let _ = footer.contents.continues(0);
        }

        // Fuzz table::TableFooter decoding and block lookup/entry parsing.
        if let Ok(tf) = TableFooter::decode(input, TEST_FOOTER_FORMAT) {
            let _ = tf.block(ExtentId::new(0, 0));
            let _ = tf.block(ExtentId::new(7, 1));
            let _ = tf.block(ExtentId::new(u64::MAX, u64::MAX));
            if let Some(first_block) = tf.blocks.first() {
                // Feed raw bytes and CRC-repaired bytes into block decoders.
                let _ = tf.entries(input, first_block);
                let mut visited = 0usize;
                let _ = tf.visit_block(input, first_block, |_, _| visited += 1);
                let mut cursor = InputCursor::new(input);
                let block_len = (cursor.usize_below(8) * 36).min(input.len());
                let slice = &input[..block_len];
                let patched =
                    Block { len: slice.len() as u32, crc: crc(slice), ..first_block.clone() };
                let _ = tf.entries(slice, &patched);
                let _ = tf.visit_block(slice, &patched, |_, _| visited += 1);
            }
        }
    });

    assert!(stats.executions > 0);
}
