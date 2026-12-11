// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-guest gVisor LISAFS server (`cladefs-lisafsd`, board 16864).
//!
//! Runs inside an `unkernel` guest Linux VM on a mounted XFS cell (`/mnt/cell`), speaking
//! gVisor's LISAFS wire protocol over `AF_VSOCK` (or Unix/TCP sockets for testing) to a
//! per-sandbox host `cladefs-gofer` process.

#[cfg(target_os = "linux")]
pub mod server;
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

#[cfg(test)]
mod tests {
    use super::{XFS_MIN_AG_BLOCKS, compute_growfs_target_blocks};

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
}
