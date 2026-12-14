// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Shared sparse filesystem seed utilities (RLE block decoder, Castagnoli CRC32C, and RFC 4122 v4
//! UUID generation) used by [`crate::xfs_seed`] and [`crate::ext4_seed`].

use anyhow::{Context as _, Result, ensure};
use std::collections::BTreeMap;

/// Pure-Rust Castagnoli CRC32C WITHOUT final inversion (polynomial `0x82F6_3B78`, initial
/// `0xFFFF_FFFF`), matching Linux kernel `crc32c_le(~0, ...)` used by ext4 `metadata_csum`.
pub(crate) fn crc32c_raw(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    crc
}

/// Pure-Rust Castagnoli CRC32C (polynomial `0x82F6_3B78`, initial `0xFFFF_FFFF`, final XOR
/// `0xFFFF_FFFF`), matching Linux `xfs_cksum` (`crc32c`).
pub(crate) fn crc32c(data: &[u8]) -> u32 {
    !crc32c_raw(data)
}

/// Generates a random RFC 4122 version 4 UUID using OS cryptographic entropy.
pub(crate) fn random_uuid_v4() -> Result<[u8; 16]> {
    let mut uuid = [0u8; 16];
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        // SAFETY: `uuid` is a valid 16-byte stack buffer (well under macOS's 256-byte `getentropy` limit).
        let rc = unsafe { libc::getentropy(uuid.as_mut_ptr().cast::<libc::c_void>(), uuid.len()) };
        ensure!(rc == 0, "getentropy failed: {}", std::io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    {
        let mut filled = 0;
        while filled < uuid.len() {
            // SAFETY: `uuid[filled..]` is a valid writable slice.
            let n = unsafe {
                libc::getrandom(
                    uuid.as_mut_ptr().add(filled).cast::<libc::c_void>(),
                    uuid.len() - filled,
                    0,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("getrandom failed");
            }
            filled += n as usize;
        }
    }
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    Ok(uuid)
}

/// Decodes a sparse RLE-encoded filesystem seed into a map of `block_index -> [u8; BLOCK_SIZE]`.
///
/// Each record is `(blk_idx: u32 LE, off: u16 LE, len: u16 LE, payload: [u8; len])`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn decode_seed_blocks<const BLOCK_SIZE: usize>(
    label: &str,
    rle: &[u8],
) -> Result<BTreeMap<u32, [u8; BLOCK_SIZE]>> {
    let mut blocks: BTreeMap<u32, [u8; BLOCK_SIZE]> = BTreeMap::new();
    let mut rest = rle;
    while !rest.is_empty() {
        let (hdr, after_hdr) = rest
            .split_at_checked(8)
            .with_context(|| format!("truncated {label} seed chunk header"))?;
        let blk_bytes: [u8; 4] = hdr
            .get(0..4)
            // An invalid field width fails the header check below.
            .and_then(|s| s.try_into().ok())
            .with_context(|| format!("invalid {label} seed block index"))?;
        let off_bytes: [u8; 2] = hdr
            .get(4..6)
            // An invalid field width fails the header check below.
            .and_then(|s| s.try_into().ok())
            .with_context(|| format!("invalid {label} seed offset"))?;
        let len_bytes: [u8; 2] = hdr
            .get(6..8)
            // An invalid field width fails the header check below.
            .and_then(|s| s.try_into().ok())
            .with_context(|| format!("invalid {label} seed length"))?;

        let blk_idx = u32::from_le_bytes(blk_bytes);
        let off = usize::from(u16::from_le_bytes(off_bytes));
        let len = usize::from(u16::from_le_bytes(len_bytes));
        let end =
            off.checked_add(len).with_context(|| format!("{label} seed chunk offset overflow"))?;
        ensure!(end <= BLOCK_SIZE, "{label} seed chunk past {BLOCK_SIZE}-byte block boundary");

        let (payload, next) = after_hdr
            .split_at_checked(len)
            .with_context(|| format!("truncated {label} seed chunk payload"))?;
        let blk = blocks.entry(blk_idx).or_insert([0u8; BLOCK_SIZE]);
        let dst = blk
            .get_mut(off..end)
            .with_context(|| format!("{label} seed destination out of range"))?;
        dst.copy_from_slice(payload);
        rest = next;
    }
    Ok(blocks)
}
