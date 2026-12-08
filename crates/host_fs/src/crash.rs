// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what a power loss leaves of a write made since its file's last sync, as the file system
//! in memory has it ([`crate::mem`]), which each simulated host's disk and the cells' own crash
//! tests' directories are (board 5748, as FoundationDB's `AsyncFileNonDurable` has it).
//!
//! A write lands in sectors of [`SECTOR`] bytes at the file's offsets, as a drive writes them, a
//! write's first and last sectors partial if it is unaligned. Each sector is kept or not, at
//! random; and, corrupting, also garbage or torn: cut at a random offset, its left part or its
//! right part written, the rest as it was or garbage. Garbage is only ever in the bytes the write
//! changes: a crash damages no byte a write leaves as it is, the sector's others included
//! (powersafe overwrite, which cladefs assumes of its disks as SQLite does of Linux's by default:
//! board 5890, decision-3).

/// The bytes a drive writes whole or not, at the file's offsets that are multiples of it: a
/// crash keeps each sector of a write, or not, or, corrupting, tears it.
pub const SECTOR: usize = 512;

/// Applies to `data`, a file's bytes as a crash leaves them so far, what the crash leaves of
/// `bytes`, written at `at` since the file's last sync: each sector of it kept, or not, and, if
/// `corrupting`, garbage or torn too ([`self`]). `draw(n)` draws a number below `n`: the crash's
/// seed's.
pub fn write(
    data: &mut Vec<u8>,
    at: usize,
    bytes: &[u8],
    corrupting: bool,
    draw: &mut dyn FnMut(u64) -> u64,
) {
    let mut start = at;
    while start < at + bytes.len() {
        let end = ((start / SECTOR + 1) * SECTOR).min(at + bytes.len());
        let written = &bytes[start - at..end - at];
        let fate = draw(if corrupting { 4 } else { 2 });
        if fate != 0 {
            if data.len() < end {
                crate::mem::grow(data, end);
            }
            let on = &mut data[start..end];
            match fate {
                1 => on.copy_from_slice(written),
                2 => garbled(on, written, draw),
                _ => torn(on, written, draw),
            }
        }
        start = end;
    }
}

/// `on`, the disk's bytes of a sector a crash cut `written` short in, torn: cut at a random
/// offset, its left part or its right part written, the other as it was or garbage.
fn torn(on: &mut [u8], written: &[u8], draw: &mut dyn FnMut(u64) -> u64) {
    if on.len() < 2 {
        return garbled(on, written, draw);
    }
    let cut = 1 + draw(on.len() as u64 - 1) as usize;
    let (left, right) = on.split_at_mut(cut);
    let (left_written, right_written) = written.split_at(cut);
    let (new, new_written, other, other_written) = match draw(2) {
        0 => (left, left_written, right, right_written),
        _ => (right, right_written, left, left_written),
    };
    new.copy_from_slice(new_written);
    if draw(2) == 1 {
        garbled(other, other_written, draw);
    }
}

/// `on`, the disk's bytes of a sector a crash cut `written` short over, as garbage: those `written`
/// changes, at random; those it writes as they were, as they were. Always consumes one `draw(256)`
/// per byte so the crash PRNG stream never depends on file contents (e.g. encrypted sectors with
/// random nonces under `MADSIM_TEST_CHECK_DETERMINISM=1`).
pub fn garbled(on: &mut [u8], written: &[u8], draw: &mut dyn FnMut(u64) -> u64) {
    for (byte, &new) in on.iter_mut().zip(written) {
        let noise = draw(256) as u8;
        if *byte != new {
            *byte = noise;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression for `MADSIM_TEST_CHECK_DETERMINISM=1`: `crash::write` must draw the exact same
    /// number of PRNG values (and therefore decide identical sector fates and resulting lengths)
    /// regardless of whether random ciphertext happens to match existing bytes on disk.
    #[test]
    fn write_draw_count_and_length_ignore_payload_contents() {
        for seed in 0u64..64 {
            let run = |payload: &[u8]| {
                let mut state = seed.wrapping_add(1);
                let mut draws = 0u64;
                let mut draw = |n: u64| {
                    draws += 1;
                    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    (z ^ (z >> 31)) % n
                };
                let mut data = vec![0u8; SECTOR];
                write(&mut data, 0, payload, true, &mut draw);
                (data.len(), draws)
            };
            let zeros = vec![0u8; 4 * SECTOR];
            let ones = vec![0xA5u8; 4 * SECTOR];
            assert_eq!(run(&zeros), run(&ones), "seed {seed}");
        }
    }
}
