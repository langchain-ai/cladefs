// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-guest gVisor LISAFS server (`cladefs-lisafsd`, board 16864).
//!
//! Runs inside an `unkernel` guest Linux VM on a mounted XFS cell (`/mnt/cell`), speaking
//! gVisor's LISAFS wire protocol over `AF_VSOCK` (or Unix/TCP sockets for testing) to a
//! per-sandbox host `cladefs-gofer` process.

#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod reflink_stress;
#[cfg(target_os = "linux")]
pub mod server;
#[cfg(target_os = "linux")]
mod sys;
pub mod wire;

/// Default `AF_VSOCK` port on which `cladefs-lisafsd` listens inside the `unkernel` guest.
pub const DEFAULT_VSOCK_PORT: u32 = 5641;

/// Minimum XFS allocation group size in filesystem blocks (`XFS_MIN_AG_BLOCKS` in Linux XFS).
pub const XFS_MIN_AG_BLOCKS: u64 = 64;

/// Computes the target `newblocks` argument for `XFS_IOC_FSGROWFSDATA` given a block device's
/// byte size and the mounted XFS geometry (board 17006).
///
/// Returns `Ok(Some(newblocks))` when the filesystem should grow, `Ok(None)` when the device is
/// already at or below `datablocks` (after clamping any trailing runt allocation group smaller
/// than [`XFS_MIN_AG_BLOCKS`]), and `Err(libc::EINVAL)` if `blocksize == 0`.
pub fn compute_growfs_target_blocks(
    dev_bytes: u64,
    blocksize: u32,
    datablocks: u64,
    agblocks: u32,
) -> Result<Option<u64>, i32> {
    if blocksize == 0 {
        return Err(libc::EINVAL);
    }
    let mut newblocks = dev_bytes / u64::from(blocksize);
    let ag = u64::from(agblocks);
    if ag > 0 {
        let rem = newblocks % ag;
        if rem > 0 && rem < XFS_MIN_AG_BLOCKS {
            // Linux XFS refuses a trailing allocation group smaller than XFS_MIN_AG_BLOCKS.
            newblocks -= rem;
        }
    }
    if newblocks <= datablocks {
        return Ok(None);
    }
    Ok(Some(newblocks))
}

/// Ext4 superblock magic (`EXT4_SUPER_MAGIC`), little-endian at offset `0x38` inside the 1024-byte
/// primary superblock (byte offset `1024` on disk).
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;

/// Ext4 `s_feature_incompat` flag indicating 64-bit block counts (`s_blocks_count_hi` at `0x150`).
pub const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;

/// Maximum valid ext4 `s_log_block_size` (`1024 << 6 = 65536` bytes, Linux `EXT4_MAX_BLOCK_SIZE`).
const EXT4_MAX_LOG_BLOCK_SIZE: u32 = 6;

/// Parses `(block_size, total_blocks)` from a 1024-byte ext4 primary superblock slice.
///
/// Enforces checked indexing and arithmetic on untrusted disk bytes.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn parse_ext4_superblock_geometry(sb: &[u8]) -> Result<(u32, u64), i32> {
    if sb.len() < 1024 {
        return Err(libc::EINVAL);
    }
    let magic =
        u16::from_le_bytes(sb.get(0x38..0x3a).and_then(|s| s.try_into().ok()).ok_or(libc::EINVAL)?);
    if magic != EXT4_SUPER_MAGIC {
        return Err(libc::EINVAL);
    }
    let log_block_size =
        u32::from_le_bytes(sb.get(0x18..0x1c).and_then(|s| s.try_into().ok()).ok_or(libc::EINVAL)?);
    if log_block_size > EXT4_MAX_LOG_BLOCK_SIZE {
        return Err(libc::EINVAL);
    }
    let block_size = 1024u32.checked_shl(log_block_size).ok_or(libc::EINVAL)?;
    let blocks_lo =
        u32::from_le_bytes(sb.get(0x04..0x08).and_then(|s| s.try_into().ok()).ok_or(libc::EINVAL)?);
    let incompat =
        u32::from_le_bytes(sb.get(0x60..0x64).and_then(|s| s.try_into().ok()).ok_or(libc::EINVAL)?);
    let blocks_hi = if (incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0 {
        u32::from_le_bytes(
            sb.get(0x150..0x154).and_then(|s| s.try_into().ok()).ok_or(libc::EINVAL)?,
        )
    } else {
        0
    };
    let total_blocks = (u64::from(blocks_hi) << 32) | u64::from(blocks_lo);
    if total_blocks == 0 {
        return Err(libc::EINVAL);
    }
    Ok((block_size, total_blocks))
}

/// Computes the target `newblocks` argument for `EXT4_IOC_RESIZE_FS` given a block device's byte
/// capacity and the mounted ext4 superblock's `(block_size, current_blocks)`.
///
/// Returns `Ok(Some(newblocks))` when the device is larger than `current_blocks`, `Ok(None)` when
/// already at or below capacity, and `Err(libc::EINVAL)` if `block_size` is invalid.
/// Note that Linux's `ext4_resize_fs` handles any trailing partial block group smaller than group
/// metadata overhead cleanly (clamping down to the last usable block group).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn compute_ext4_growfs_target_blocks(
    dev_bytes: u64,
    block_size: u32,
    current_blocks: u64,
) -> Result<Option<u64>, i32> {
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(libc::EINVAL);
    }
    let newblocks = dev_bytes.checked_div(u64::from(block_size)).ok_or(libc::EINVAL)?;
    if newblocks <= current_blocks {
        return Ok(None);
    }
    Ok(Some(newblocks))
}

#[cfg(test)]
mod tests {
    use super::{
        EXT4_FEATURE_INCOMPAT_64BIT, EXT4_SUPER_MAGIC, XFS_MIN_AG_BLOCKS,
        compute_ext4_growfs_target_blocks, compute_growfs_target_blocks,
        parse_ext4_superblock_geometry,
    };

    #[test]
    fn growfs_target_blocks_handles_boundaries_and_runt_ags() {
        let bs = 4096u32;
        let ag = 16_384u32; // 64 MiB AG

        // Zero blocksize is rejected cleanly (no division by zero).
        assert_eq!(compute_growfs_target_blocks(64 * 1024 * 1024, 0, 1000, ag), Err(libc::EINVAL));

        // Device equal to or smaller than current datablocks: no-op.
        assert_eq!(compute_growfs_target_blocks(64 * 1024 * 1024, bs, 16_384, ag), Ok(None));
        assert_eq!(compute_growfs_target_blocks(32 * 1024 * 1024, bs, 16_384, ag), Ok(None));

        // Exact AG multiple grows to full capacity.
        let two_ags = 2 * u64::from(ag);
        assert_eq!(
            compute_growfs_target_blocks(two_ags * u64::from(bs), bs, u64::from(ag), ag),
            Ok(Some(two_ags))
        );

        // Trailing runt AG (1..=63 blocks) clamps down to exact AG boundary.
        for rem in [1u64, 31, XFS_MIN_AG_BLOCKS - 1] {
            let dev_bytes = (two_ags + rem) * u64::from(bs);
            assert_eq!(
                compute_growfs_target_blocks(dev_bytes, bs, u64::from(ag), ag),
                Ok(Some(two_ags)),
                "rem={rem} should clamp"
            );
        }

        // Exact XFS_MIN_AG_BLOCKS (64) trailing AG is kept.
        let with_min_ag = two_ags + XFS_MIN_AG_BLOCKS;
        assert_eq!(
            compute_growfs_target_blocks(with_min_ag * u64::from(bs), bs, u64::from(ag), ag),
            Ok(Some(with_min_ag))
        );

        // Growth of only a runt AG past current datablocks clamps back to current -> no-op.
        let runt_only = (u64::from(ag) + XFS_MIN_AG_BLOCKS - 1) * u64::from(bs);
        assert_eq!(compute_growfs_target_blocks(runt_only, bs, u64::from(ag), ag), Ok(None));

        // Zero agblocks skips AG clamping without panicking.
        assert_eq!(compute_growfs_target_blocks(100 * u64::from(bs), bs, 50, 0), Ok(Some(100)));
    }

    #[test]
    fn ext4_superblock_geometry_and_growfs_target_edges() {
        // Short buffer and bad magic rejected.
        assert_eq!(parse_ext4_superblock_geometry(&[0u8; 512]), Err(libc::EINVAL));
        let mut sb = [0u8; 1024];
        assert_eq!(parse_ext4_superblock_geometry(&sb), Err(libc::EINVAL));

        sb[0x38..0x3a].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
        // Zero block count rejected.
        assert_eq!(parse_ext4_superblock_geometry(&sb), Err(libc::EINVAL));

        // 4 KiB blocks (s_log_block_size = 2), 8192 blocks (32 MiB), 32-bit.
        sb[0x18..0x1c].copy_from_slice(&2u32.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&8192u32.to_le_bytes());
        // High bits ignored unless EXT4_FEATURE_INCOMPAT_64BIT is set.
        sb[0x150..0x154].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(parse_ext4_superblock_geometry(&sb), Ok((4096, 8192)));

        // Enable 64-bit feature -> combines s_blocks_count_hi.
        sb[0x60..0x64].copy_from_slice(&EXT4_FEATURE_INCOMPAT_64BIT.to_le_bytes());
        assert_eq!(parse_ext4_superblock_geometry(&sb), Ok((4096, (3u64 << 32) | 8192)));

        // Excessive s_log_block_size rejected (no shift overflow).
        sb[0x18..0x1c].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(parse_ext4_superblock_geometry(&sb), Err(libc::EINVAL));
        sb[0x18..0x1c].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_ext4_superblock_geometry(&sb), Err(libc::EINVAL));

        // Target block calculation edge cases.
        assert_eq!(compute_ext4_growfs_target_blocks(64 << 20, 0, 8192), Err(libc::EINVAL));
        assert_eq!(compute_ext4_growfs_target_blocks(64 << 20, 3000, 8192), Err(libc::EINVAL));
        assert_eq!(compute_ext4_growfs_target_blocks(32 << 20, 4096, 8192), Ok(None));
        assert_eq!(compute_ext4_growfs_target_blocks(16 << 20, 4096, 8192), Ok(None));
        assert_eq!(compute_ext4_growfs_target_blocks(512 << 20, 4096, 8192), Ok(Some(131_072)));
        assert_eq!(compute_ext4_growfs_target_blocks(64 << 30, 4096, 8192), Ok(Some(16_777_216)));
    }
}
