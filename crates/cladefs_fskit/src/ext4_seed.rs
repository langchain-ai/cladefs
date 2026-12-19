// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Minimal embedded ext4 filesystem seed formatter.
//!
//! Writes a clean, `e2fsck -fn`-verified 32 MiB ext4 (`-b 4096 -O
//! 64bit,extents,flex_bg,meta_bg,^resize_inode,metadata_csum,metadata_csum_seed -E
//! lazy_itable_init=0,lazy_journal_init=0`) image directly onto any [`BlockBacking`] of at least
//! [`EXT4_SEED_MIN_BYTES`] bytes, stamping a fresh random RFC 4122 v4 UUID into `s_uuid` while
//! preserving `s_checksum_seed` (`EXT4_FEATURE_INCOMPAT_CSUM_SEED`) and recomputing the primary
//! superblock's raw CRC32C `s_checksum`.
//!
//! Because `meta_bg` + `^resize_inode` removes the fixed online-resize reservation ceiling,
//! mounting once with `cladefs-lisafsd --init-dev /dev/wda --grow` executes `EXT4_IOC_RESIZE_FS`
//! (`fs/ext4/resize.c`) to expand the 32 MiB seed online to any target capacity (verified through
//! 64 GiB with `e2fsck -fn`).

use crate::backing::BlockBacking;
use crate::fs_seed::{crc32c_raw, decode_seed_blocks};
use anyhow::{Context as _, Result, ensure};
use std::collections::BTreeMap;

/// Minimum disk capacity supported by the embedded ext4 seed (32 MiB = 8,192 × 4 KiB blocks,
/// single block group with 1 MiB journal).
pub const EXT4_SEED_MIN_BYTES: u64 = 32 * 1024 * 1024;

/// Block size of the embedded ext4 seed (4 KiB).
const EXT4_BLOCK_SIZE: usize = 4096;

/// Primary ext4 superblock byte offset inside block 0 (`1024..2048`).
const EXT4_SB_OFFSET: usize = 1024;
const EXT4_SB_SIZE: usize = 1024;

/// Ext4 superblock field offsets relative to `EXT4_SB_OFFSET` (Linux `fs/ext4/ext4.h`).
const EXT4_SB_MAGIC_RANGE: std::ops::Range<usize> = 0x38..0x3a;
const EXT4_SB_INCOMPAT_RANGE: std::ops::Range<usize> = 0x60..0x64;
const EXT4_SB_RO_COMPAT_RANGE: std::ops::Range<usize> = 0x64..0x68;
const EXT4_SB_UUID_RANGE: std::ops::Range<usize> = 0x68..0x78;
const EXT4_SB_CSUM_SEED_RANGE: std::ops::Range<usize> = 0x270..0x274;
const EXT4_SB_CHECKSUM_RANGE: std::ops::Range<usize> = 0x3fc..0x400;

const EXT4_SUPER_MAGIC: [u8; 2] = 0xef53_u16.to_le_bytes();
const EXT4_FEATURE_INCOMPAT_META_BG: u32 = 0x0010;
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_FEATURE_INCOMPAT_CSUM_SEED: u32 = 0x2000;
const EXT4_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;

/// Sparse RLE-encoded 32 MiB ext4 seed (`mkfs.ext4 -b 4096 -O
/// 64bit,extents,flex_bg,meta_bg,^resize_inode,metadata_csum,metadata_csum_seed -E
/// lazy_itable_init=0,lazy_journal_init=0`, `e2fsck -fn` verified; 8,036 bytes across 43 blocks).
const EXT4_SEED_RLE: &[u8] = include_bytes!("ext4_seed.bin");

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn stamp_uuid_and_checksum(
    blocks: &mut BTreeMap<u32, [u8; EXT4_BLOCK_SIZE]>,
    uuid: [u8; 16],
) -> Result<()> {
    // 32 MiB with 32,768 blocks/group (128 MiB/group) has only group 0, so the primary superblock
    // at byte offset 1024 inside block 0 is the sole superblock in the seed.
    let blk0 = blocks.get_mut(&0).context("missing ext4 primary superblock at block 0")?;
    let sb = blk0
        .get_mut(EXT4_SB_OFFSET..EXT4_SB_OFFSET + EXT4_SB_SIZE)
        .context("ext4 superblock slice out of range")?;

    ensure!(
        sb.get(EXT4_SB_MAGIC_RANGE) == Some(EXT4_SUPER_MAGIC.as_slice()),
        "corrupt ext4 superblock magic at block 0"
    );

    let incompat_bytes: [u8; 4] = sb
        .get(EXT4_SB_INCOMPAT_RANGE)
        .context("s_feature_incompat out of range")?
        .try_into()
        .context("s_feature_incompat length mismatch")?;
    let incompat = u32::from_le_bytes(incompat_bytes);
    let required_incompat = EXT4_FEATURE_INCOMPAT_META_BG
        | EXT4_FEATURE_INCOMPAT_64BIT
        | EXT4_FEATURE_INCOMPAT_CSUM_SEED;
    ensure!(
        (incompat & required_incompat) == required_incompat,
        "ext4 seed missing required incompat features (got {incompat:#x}, need {required_incompat:#x})"
    );

    let ro_compat_bytes: [u8; 4] = sb
        .get(EXT4_SB_RO_COMPAT_RANGE)
        .context("s_feature_ro_compat out of range")?
        .try_into()
        .context("s_feature_ro_compat length mismatch")?;
    let ro_compat = u32::from_le_bytes(ro_compat_bytes);
    ensure!(
        (ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) != 0,
        "ext4 seed missing EXT4_FEATURE_RO_COMPAT_METADATA_CSUM"
    );

    let csum_seed_bytes: [u8; 4] = sb
        .get(EXT4_SB_CSUM_SEED_RANGE)
        .context("s_checksum_seed out of range")?
        .try_into()
        .context("s_checksum_seed length mismatch")?;
    let csum_seed = u32::from_le_bytes(csum_seed_bytes);
    ensure!(csum_seed != 0, "ext4 seed has zero s_checksum_seed");

    let orig_csum_bytes: [u8; 4] = sb
        .get(EXT4_SB_CHECKSUM_RANGE)
        .context("s_checksum out of range")?
        .try_into()
        .context("s_checksum length mismatch")?;
    let orig_csum = u32::from_le_bytes(orig_csum_bytes);
    let body_before = sb.get(0..EXT4_SB_CHECKSUM_RANGE.start).context("sb prefix out of range")?;
    ensure!(
        orig_csum == crc32c_raw(body_before),
        "ext4 seed superblock checksum mismatch before UUID stamp"
    );

    // Stamp `s_uuid` while leaving `s_checksum_seed` unchanged so all group descriptor, inode,
    // extent, directory, and journal checksums remain valid without touching any other block.
    sb.get_mut(EXT4_SB_UUID_RANGE).context("s_uuid out of range")?.copy_from_slice(&uuid);
    let new_csum =
        crc32c_raw(sb.get(0..EXT4_SB_CHECKSUM_RANGE.start).context("sb prefix out of range")?);
    sb.get_mut(EXT4_SB_CHECKSUM_RANGE)
        .context("s_checksum out of range")?
        .copy_from_slice(&new_csum.to_le_bytes());
    Ok(())
}

/// Decodes a sparse RLE ext4 seed image, validates its primary superblock magic, required feature
/// flags, checksum seed, and raw CRC32C checksum, stamps `uuid`, and recomputes `s_checksum`.
pub fn parse_and_stamp_ext4_seed(
    rle: &[u8],
    uuid: [u8; 16],
) -> Result<BTreeMap<u32, [u8; EXT4_BLOCK_SIZE]>> {
    let mut blocks = decode_seed_blocks::<EXT4_BLOCK_SIZE>("ext4", rle)?;
    stamp_uuid_and_checksum(&mut blocks, uuid)?;
    Ok(blocks)
}

/// Formats `backing` with a clean ext4 filesystem stamped with `uuid`, flushing durably before
/// returning. `backing` must be writable and have capacity `>= EXT4_SEED_MIN_BYTES`.
pub fn format_ext4_backing(backing: &dyn BlockBacking, uuid: [u8; 16]) -> Result<()> {
    ensure!(!backing.read_only(), "cannot format a read-only backing as ext4");
    let disk_size = backing.disk_size();
    ensure!(
        disk_size >= EXT4_SEED_MIN_BYTES,
        "ext4 requires at least {} MiB (got {} bytes)",
        EXT4_SEED_MIN_BYTES / (1024 * 1024),
        disk_size
    );

    let blocks = parse_and_stamp_ext4_seed(EXT4_SEED_RLE, uuid)?;

    for (&blk_idx, data) in &blocks {
        let offset = u64::from(blk_idx)
            .checked_mul(EXT4_BLOCK_SIZE as u64)
            .context("ext4 block offset overflow")?;
        backing
            .write_at(offset, data)
            .with_context(|| format!("writing ext4 seed block {blk_idx} at {offset:#x}"))?;
    }
    backing.flush().context("flushing ext4 seed blocks")?;
    Ok(())
}
