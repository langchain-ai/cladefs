// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Minimal embedded XFS v5 filesystem seed formatter.
//!
//! Writes a clean, `xfs_repair -n`-verified 300 MiB XFS v5 (`-b size=4096 -m reflink=1,metadir=0`)
//! image directly onto any [`BlockBacking`] of at least [`XFS_SEED_MIN_BYTES`] bytes, stamping a
//! fresh random RFC 4122 v4 UUID into every allocation-group superblock (`XFS_SB_FEAT_INCOMPAT_META_UUID`)
//! and into the clean-unmount log record header, recomputing their little-endian CRC32C checksums.
//! [`make_xfs`] is how every new XFS of FSKit's is made, a cell's or a local image's: the seed,
//! then, on a device larger than [`XFS_SEED_MIN_BYTES`], one boot of the fused guest with
//! `lisafsd --init-dev /dev/wda --grow`, whose `XFS_IOC_FSGROWFSDATA` grows it to fill the device.
//! No `mkfs` runs anywhere.

use crate::backing::BlockBacking;
use crate::fs_seed::{crc32c, decode_seed_blocks};
use crate::volume::{MountConfig, MountedVolume};
use anyhow::{Context as _, Result, ensure};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// Minimum disk capacity supported by the embedded XFS v5 seed (300 MiB, matching Linux's
/// `mkfs.xfs` minimum volume size for 4 KiB blocks).
pub const XFS_SEED_MIN_BYTES: u64 = 300 * 1024 * 1024;

/// Largest XFS [`make_xfs`] grows the seed to (64 GiB).
///
/// The seed uses 75 MiB allocation groups (`agblocks = 19,200`), and growing keeps the seed's
/// `agsize`. Capping at 64 GiB keeps the AG count bounded (~873 AGs) so mounting and growing stay
/// fast and well within the 256 MiB guest RAM budget.
pub const XFS_SEED_MAX_BYTES: u64 = 64 << 30;

/// Block size of the embedded XFS v5 seed (4 KiB).
const XFS_BLOCK_SIZE: usize = 4096;

/// Allocation-group superblock indices in the 300 MiB (76,800 × 4 KiB block, 4 AG × 19,200 blocks)
/// seed image.
const AG_SUPERBLOCK_INDICES: [u32; 4] = [0, 19_200, 38_400, 57_600];

/// Block index containing the single clean-unmount `xlog_rec_header` (`XLOG_HEADER_MAGIC_NUM`).
const LOG_HEADER_BLOCK_INDEX: u32 = 38_407;

const XFS_SB_MAGIC: &[u8; 4] = b"XFSB";
const XFS_SB_SIZE: usize = 512;
const XFS_SB_UUID_RANGE: std::ops::Range<usize> = 32..48;
const XFS_SB_CRC_RANGE: std::ops::Range<usize> = 224..228;

const XLOG_HEADER_MAGIC: [u8; 4] = 0xfeed_babe_u32.to_be_bytes();
/// `struct xlog_rec_header` byte offsets (Linux `fs/xfs/libxfs/xfs_log_format.h`):
/// `h_magicno` (0..4), `h_cycle` (4..8), `h_version` (8..12), `h_len` (12..16),
/// `h_lsn` (16..24), `h_tail_lsn` (24..32), `h_crc` (32..36), ..., `h_fs_uuid` (304..320).
const XLOG_HLSN_RANGE: std::ops::Range<usize> = 16..24;
const XLOG_HTAIL_LSN_RANGE: std::ops::Range<usize> = 24..32;
const XLOG_HCRC_RANGE: std::ops::Range<usize> = 32..36;
const XLOG_FS_UUID_RANGE: std::ops::Range<usize> = 304..320;

/// Sparse RLE-encoded 300 MiB XFS v5 seed (`mkfs.xfs -b size=4096 -m reflink=1,metadir=0` with
/// `XFS_SB_FEAT_INCOMPAT_META_UUID` set and `xfs_repair -n` verified).
const XFS_SEED_RLE: &[u8] = include_bytes!("xfs_seed.bin");

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn stamp_uuid_and_crcs(
    blocks: &mut BTreeMap<u32, [u8; XFS_BLOCK_SIZE]>,
    uuid: [u8; 16],
) -> Result<()> {
    // 1. Update `sb_uuid` and little-endian CRC32C `sb_crc` in every AG superblock.
    for ag_blk in AG_SUPERBLOCK_INDICES {
        let blk = blocks
            .get_mut(&ag_blk)
            .with_context(|| format!("missing AG superblock at block {ag_blk}"))?;
        let sb = blk.get_mut(0..XFS_SB_SIZE).context("superblock slice out of range")?;
        ensure!(
            sb.get(0..4) == Some(XFS_SB_MAGIC.as_slice()),
            "corrupt XFS superblock magic at block {ag_blk}"
        );
        sb.get_mut(XFS_SB_UUID_RANGE).context("sb_uuid slice out of range")?.copy_from_slice(&uuid);
        sb.get_mut(XFS_SB_CRC_RANGE).context("sb_crc slice out of range")?.fill(0);
        let cksum = crc32c(sb);
        sb.get_mut(XFS_SB_CRC_RANGE)
            .context("sb_crc slice out of range")?
            .copy_from_slice(&cksum.to_le_bytes());
    }

    // 2. Update `h_fs_uuid` in the clean-unmount log record (`mkfs.xfs` writes `h_lsn == h_tail_lsn`
    //    and `h_crc == 0`; fail hard if a future seed ever carries a non-zero log record CRC).
    let log_blk = blocks
        .get_mut(&LOG_HEADER_BLOCK_INDEX)
        .with_context(|| format!("missing XFS log record at block {LOG_HEADER_BLOCK_INDEX}"))?;
    ensure!(
        log_blk.get(0..4) == Some(XLOG_HEADER_MAGIC.as_slice()),
        "corrupt XFS log header magic at block {LOG_HEADER_BLOCK_INDEX}"
    );
    ensure!(
        log_blk.get(XLOG_HLSN_RANGE) == log_blk.get(XLOG_HTAIL_LSN_RANGE),
        "XFS seed log record at block {LOG_HEADER_BLOCK_INDEX} is not a clean unmount record"
    );
    let existing_crc = log_blk.get(XLOG_HCRC_RANGE).context("h_crc slice out of range")?;
    ensure!(
        existing_crc == [0u8; 4],
        "XFS seed log record at block {LOG_HEADER_BLOCK_INDEX} has unexpected non-zero h_crc"
    );
    log_blk
        .get_mut(XLOG_FS_UUID_RANGE)
        .context("h_fs_uuid slice out of range")?
        .copy_from_slice(&uuid);

    Ok(())
}

/// Decodes a sparse RLE XFS v5 seed image, validates all 4 AG superblocks and the clean-unmount
/// log header, stamps `uuid`, and recomputes little-endian CRC32C checksums.
pub fn parse_and_stamp_xfs_seed(
    rle: &[u8],
    uuid: [u8; 16],
) -> Result<BTreeMap<u32, [u8; XFS_BLOCK_SIZE]>> {
    let mut blocks = decode_seed_blocks::<XFS_BLOCK_SIZE>("XFS", rle)?;
    stamp_uuid_and_crcs(&mut blocks, uuid)?;
    Ok(blocks)
}

/// Formats `backing` with a clean XFS v5 filesystem stamped with `uuid`, flushing durably before
/// returning. `backing` must be writable and have capacity `>= XFS_SEED_MIN_BYTES`.
pub fn format_xfs_backing(backing: &dyn BlockBacking, uuid: [u8; 16]) -> Result<()> {
    ensure!(!backing.read_only(), "cannot format a read-only backing as XFS");
    let disk_size = backing.disk_size();
    ensure!(
        disk_size >= XFS_SEED_MIN_BYTES,
        "XFS requires at least {} MiB (got {} bytes)",
        XFS_SEED_MIN_BYTES / (1024 * 1024),
        disk_size
    );

    let blocks = parse_and_stamp_xfs_seed(XFS_SEED_RLE, uuid)?;

    for (&blk_idx, data) in &blocks {
        let offset = u64::from(blk_idx)
            .checked_mul(XFS_BLOCK_SIZE as u64)
            .context("XFS block offset overflow")?;
        backing
            .write_at(offset, data)
            .with_context(|| format!("writing XFS seed block {blk_idx} at {offset:#x}"))?;
    }
    backing.flush().context("flushing XFS seed blocks")?;
    Ok(())
}

/// Refuses a size [`make_xfs`] can't make an XFS of: outside
/// `XFS_SEED_MIN_BYTES..=XFS_SEED_MAX_BYTES`, or not a multiple of 4 KiB.
pub fn check_xfs_size(size: u64) -> Result<()> {
    ensure!(
        (XFS_SEED_MIN_BYTES..=XFS_SEED_MAX_BYTES).contains(&size),
        "an XFS must be between {} MiB and {} GiB (got {size} bytes)",
        XFS_SEED_MIN_BYTES >> 20,
        XFS_SEED_MAX_BYTES >> 30
    );
    ensure!(size.is_multiple_of(XFS_BLOCK_SIZE as u64), "an XFS's size must be 4 KiB aligned");
    Ok(())
}

/// Makes a new XFS filling `backing`, stamped with a fresh UUID: the seed, grown in the guest
/// (`kernel_path`, the fused `unkernel-fs-hardened`) when `backing` is larger than it. Refuses
/// what [`check_xfs_size`] refuses. Returns once the grown XFS is synced, unmounted and flushed to
/// `backing`.
pub fn make_xfs(backing: Arc<dyn BlockBacking>, kernel_path: &Path) -> Result<()> {
    let size = backing.disk_size();
    check_xfs_size(size)?;
    let needs_grow = size > XFS_SEED_MIN_BYTES;
    if needs_grow {
        // Checked before the seed is written, so that a missing guest leaves the device as it was.
        ensure!(
            kernel_path.is_file(),
            "missing the fused guest unkernel-fs-hardened at {}",
            kernel_path.display()
        );
    }

    format_xfs_backing(backing.as_ref(), crate::fs_seed::random_uuid_v4()?)?;
    if needs_grow {
        let mut config = MountConfig::new(kernel_path.to_path_buf());
        config.grow_fs = true;
        let volume = MountedVolume::mount_in_process(Arc::clone(&backing), &config)
            .with_context(|| format!("growing the XFS seed to {size} bytes"))?;
        volume.sync().map_err(|errno| {
            anyhow::anyhow!("syncing the grown XFS: {}", std::io::Error::from_raw_os_error(errno))
        })?;
        volume.unmount().map_err(|errno| {
            anyhow::anyhow!(
                "unmounting the grown XFS: {}",
                std::io::Error::from_raw_os_error(errno)
            )
        })?;
    }
    backing.flush().context("flushing the new XFS")
}
