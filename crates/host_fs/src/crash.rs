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

    mod proptests {
        use super::*;
        use crate::mem::Fs;
        use proptest::prelude::*;
        use std::collections::{BTreeMap, BTreeSet};
        use std::path::Path;

        fn splitmix64(state: &mut u64, n: u64) -> u64 {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % n
        }

        const HOLE_BLOCK: usize = 4096;

        fn edge_offset() -> impl Strategy<Value = usize> {
            prop_oneof![
                1 => Just(0usize),
                1 => Just(1usize),
                1 => (SECTOR - 1)..=(SECTOR + 1),
                1 => (2 * SECTOR - 1)..=(2 * SECTOR + 1),
                1 => (HOLE_BLOCK - 1)..=(HOLE_BLOCK + 1),
                1 => (2 * HOLE_BLOCK - 1)..=(2 * HOLE_BLOCK + 1),
                3 => 0usize..=(3 * HOLE_BLOCK),
            ]
        }

        fn edge_write_len() -> impl Strategy<Value = usize> {
            prop_oneof![
                1 => Just(0usize),
                1 => Just(1usize),
                1 => (SECTOR - 1)..=(SECTOR + 1),
                1 => (2 * SECTOR - 1)..=(2 * SECTOR + 1),
                1 => Just(HOLE_BLOCK),
                1 => Just(2 * HOLE_BLOCK),
                3 => 0usize..=2048,
            ]
        }

        fn edge_punch_len() -> impl Strategy<Value = usize> {
            prop_oneof![
                1 => Just(0usize),
                1 => Just(1usize),
                1 => (HOLE_BLOCK - 1)..=(HOLE_BLOCK + 1),
                1 => (2 * HOLE_BLOCK - 1)..=(2 * HOLE_BLOCK + 1),
                2 => HOLE_BLOCK..=(2 * HOLE_BLOCK),
                1 => 0usize..=2048,
            ]
        }

        fn make_bytes(len: usize, seed: u8, mode: u8) -> Vec<u8> {
            match mode % 3 {
                0 => vec![0u8; len],
                1 => vec![seed; len],
                _ => (0..len).map(|i| seed.wrapping_add((i * 131 + i / 17) as u8)).collect(),
            }
        }

        proptest! {
            /// Direct oracle for `crash::write`: verifies powersafe-overwrite (unchanged bytes are
            /// never damaged), zero-filled sparse gaps (no uninitialized/phantom bytes), atomic
            /// sector fate under `corrupting = false`, and content-independent PRNG determinism.
            #[test]
            fn crash_write_powersafe_and_extent_bounds(
                init_len in edge_offset(),
                at in edge_offset(),
                write_len in edge_write_len(),
                init_seed in any::<u8>(),
                init_mode in any::<u8>(),
                write_seed in any::<u8>(),
                write_mode in any::<u8>(),
                corrupting in any::<bool>(),
                seed in any::<u64>(),
            ) {
                let initial = make_bytes(init_len, init_seed, init_mode);
                let written = make_bytes(write_len, write_seed, write_mode);

                let mut data = initial.clone();
                let mut state = seed;
                let mut draws = 0u64;
                write(&mut data, at, &written, corrupting, &mut |n| {
                    draws += 1;
                    splitmix64(&mut state, n)
                });

                let write_end = at + written.len();
                let max_len = initial.len().max(write_end);
                prop_assert!(data.len() >= initial.len());
                prop_assert!(data.len() <= max_len);

                // Every byte outside `[at, write_end)` is either its prior value (for `< init_len`)
                // or strictly zero (sparse gap in `[init_len, at)`).
                for (i, &byte) in data.iter().enumerate() {
                    if i < at || i >= write_end {
                        let expected = initial.get(i).copied().unwrap_or(0);
                        prop_assert_eq!(byte, expected, "phantom mutation at offset {}", i);
                    } else {
                        let prior = initial.get(i).copied().unwrap_or(0);
                        let new_byte = written[i - at];
                        // Powersafe overwrite: unchanged bytes are never corrupted.
                        if prior == new_byte {
                            prop_assert_eq!(byte, prior, "powersafe overwrite violated at {}", i);
                        }
                    }
                }

                // Under `corrupting = false`, every sector slice of `[at, write_end)` is either
                // wholly written or wholly untouched.
                if !corrupting && !written.is_empty() {
                    let mut start = at;
                    while start < write_end {
                        let end = ((start / SECTOR + 1) * SECTOR).min(write_end);
                        let slice_written = &written[start - at..end - at];
                        if end <= data.len() {
                            let on_disk = &data[start..end];
                            let prior: Vec<u8> = (start..end)
                                .map(|i| initial.get(i).copied().unwrap_or(0))
                                .collect();
                            prop_assert!(
                                on_disk == slice_written || on_disk == prior.as_slice(),
                                "non-corrupting sector [{}..{}] was torn",
                                start,
                                end
                            );
                        } else {
                            // Sector was dropped (not written); any prefix within `data.len()`
                            // must stay equal to `prior`.
                            for i in start..end.min(data.len()) {
                                let expected = initial.get(i).copied().unwrap_or(0);
                                prop_assert_eq!(data[i], expected);
                            }
                        }
                        start = end;
                    }
                }

                // Content-independent determinism: keeping `initial` fixed, an identical overwrite
                // and a guaranteed-differing overwrite must consume the exact same PRNG draws and
                // produce the exact same file length (including partial/unaligned sectors).
                let same_written: Vec<u8> = (0..written.len())
                    .map(|k| initial.get(at + k).copied().unwrap_or(0))
                    .collect();
                let diff_written: Vec<u8> = same_written.iter().map(|b| !b).collect();
                for candidate in [&same_written, &diff_written] {
                    let mut alt_data = initial.clone();
                    let mut alt_state = seed;
                    let mut alt_draws = 0u64;
                    write(&mut alt_data, at, candidate, corrupting, &mut |n| {
                        alt_draws += 1;
                        splitmix64(&mut alt_state, n)
                    });
                    prop_assert_eq!(alt_draws, draws);
                    prop_assert_eq!(alt_data.len(), data.len());
                }
            }
        }

        const FILES: [&str; 5] = ["a", "b", "c", "d", "e"];

        #[derive(Clone, Debug)]
        enum FsOp {
            Write { file: usize, offset: usize, len: usize, fill: u8, mode: u8 },
            Truncate { file: usize, len: usize },
            Punch { file: usize, offset: usize, len: usize },
            Rename { from: usize, to: usize, probe_seed: u64, probe_corrupt: bool },
            Unlink { file: usize },
            SyncFile { file: usize },
            SyncDir,
            FsyncBarrier { probe_seed: u64, probe_corrupt: bool },
            CrashCheck { seed: u64, corrupting: bool },
        }

        fn fs_op_strategy() -> impl Strategy<Value = FsOp> {
            prop_oneof![
                4 => (0usize..FILES.len(), edge_offset(), edge_write_len(), any::<u8>(), any::<u8>())
                    .prop_map(|(file, offset, len, fill, mode)| FsOp::Write {
                        file,
                        offset,
                        len,
                        fill,
                        mode,
                    }),
                2 => (0usize..FILES.len(), edge_offset())
                    .prop_map(|(file, len)| FsOp::Truncate { file, len }),
                2 => (0usize..FILES.len(), edge_offset(), edge_punch_len())
                    .prop_map(|(file, offset, len)| FsOp::Punch { file, offset, len }),
                3 => (0usize..FILES.len(), 0usize..FILES.len(), any::<u64>(), any::<bool>())
                    .prop_map(|(from, to, probe_seed, probe_corrupt)| FsOp::Rename {
                        from,
                        to,
                        probe_seed,
                        probe_corrupt,
                    }),
                2 => (0usize..FILES.len()).prop_map(|file| FsOp::Unlink { file }),
                2 => (0usize..FILES.len()).prop_map(|file| FsOp::SyncFile { file }),
                2 => Just(FsOp::SyncDir),
                2 => (any::<u64>(), any::<bool>()).prop_map(|(probe_seed, probe_corrupt)| {
                    FsOp::FsyncBarrier { probe_seed, probe_corrupt }
                }),
                3 => (any::<u64>(), any::<bool>())
                    .prop_map(|(seed, corrupting)| FsOp::CrashCheck { seed, corrupting }),
            ]
        }

        #[derive(Clone, Default)]
        struct FileTrack {
            durable: Vec<u8>,
            durable_allocated: u64,
            durable_ranges: Vec<std::ops::Range<u64>>,
            unsynced_writes: Vec<(usize, Vec<u8>)>,
            unsynced_set_lens: Vec<usize>,
        }

        impl FileTrack {
            fn is_clean(&self) -> bool {
                self.unsynced_writes.is_empty() && self.unsynced_set_lens.is_empty()
            }

            fn min_possible_len(&self) -> usize {
                self.unsynced_set_lens.iter().copied().fold(self.durable.len(), usize::min)
            }

            fn max_possible_len(&self) -> usize {
                let mut max_len = self.durable.len();
                for (at, bytes) in &self.unsynced_writes {
                    max_len = max_len.max(*at + bytes.len());
                }
                for &len in &self.unsynced_set_lens {
                    max_len = max_len.max(len);
                }
                max_len
            }

            fn sync(&mut self, fs: &Fs, inode: u64) {
                let current = fs.data(inode).unwrap();
                self.durable = current.to_vec();
                self.durable_allocated = fs.stat(inode).unwrap().allocated;
                self.durable_ranges = fs.data_ranges(inode, self.durable.len() as u64).unwrap();
                self.unsynced_writes.clear();
                self.unsynced_set_lens.clear();
            }
        }

        fn allocated_from_ranges(ranges: &[std::ops::Range<u64>]) -> u64 {
            let block = HOLE_BLOCK as u64;
            ranges
                .iter()
                .map(|r| {
                    let start_blk = r.start / block;
                    let end_blk = r.end.div_ceil(block);
                    end_blk.saturating_sub(start_blk) * block
                })
                .sum()
        }

        fn verify_crash_snapshot(
            crashed: &Fs,
            corrupting: bool,
            durable_dir: &BTreeMap<String, u64>,
            dirty_names: &BTreeSet<String>,
            files: &BTreeMap<u64, FileTrack>,
        ) -> Result<(), TestCaseError> {
            // 1. Committed state before fsync survives every subsequent crash.
            for (name, &inode) in durable_dir {
                if !dirty_names.contains(name) {
                    let found = crashed.lookup(Path::new(name));
                    prop_assert_eq!(
                        found.ok(),
                        Some(inode),
                        "durable entry {:?} lost or redirected after crash",
                        name
                    );
                    if let Some(track) = files.get(&inode)
                        && track.is_clean()
                    {
                        let data = crashed.data(inode).unwrap();
                        prop_assert_eq!(
                            data,
                            track.durable.as_slice(),
                            "synced file {:?} corrupted after crash",
                            name
                        );
                        prop_assert_eq!(
                            crashed.stat(inode).unwrap().allocated,
                            track.durable_allocated,
                            "synced file {:?} allocated bytes changed after crash",
                            name
                        );
                        prop_assert_eq!(
                            crashed.data_ranges(inode, data.len() as u64).unwrap(),
                            track.durable_ranges.as_slice(),
                            "synced file {:?} data_ranges changed after crash",
                            name
                        );
                    }
                }
            }

            // 2. Every reachable file in the crashed snapshot satisfies extent bounds,
            //    no-phantom-bytes, and sparse-hole integrity.
            for (path, stat) in crashed.walk() {
                let resolved = crashed.lookup(&path).unwrap();
                prop_assert_eq!(resolved, stat.inode);
                prop_assert_eq!(crashed.stat(resolved).unwrap().len, stat.len);
                if stat.dir {
                    continue;
                }
                let data = crashed.data(stat.inode).unwrap();
                prop_assert_eq!(data.len() as u64, stat.len);

                // Every non-zero byte must fall inside a reported `data_ranges` extent, and
                // `stat.allocated` must match the block count implied by `data_ranges`.
                let ranges = crashed.data_ranges(stat.inode, stat.len).unwrap();
                prop_assert_eq!(
                    stat.allocated,
                    allocated_from_ranges(&ranges),
                    "crashed allocated {} disagrees with data_ranges {:?} in {:?}",
                    stat.allocated,
                    ranges,
                    path
                );
                for (i, &b) in data.iter().enumerate() {
                    if b != 0 {
                        let off = i as u64;
                        prop_assert!(
                            ranges.iter().any(|r| r.contains(&off)),
                            "non-zero byte at {} outside data_ranges {:?} in {:?}",
                            off,
                            ranges,
                            path
                        );
                    }
                }

                if let Some(track) = files.get(&stat.inode) {
                    prop_assert!(
                        data.len() >= track.min_possible_len(),
                        "crashed len {} below min possible {} for {:?}",
                        data.len(),
                        track.min_possible_len(),
                        path
                    );
                    prop_assert!(
                        data.len() <= track.max_possible_len(),
                        "crashed len {} exceeds max possible {} for {:?}",
                        data.len(),
                        track.max_possible_len(),
                        path
                    );
                    let min_trunc = track.unsynced_set_lens.iter().copied().min();
                    for (i, &byte) in data.iter().enumerate() {
                        let prior = track.durable.get(i).copied().unwrap_or(0);
                        let covering: Vec<u8> = track
                            .unsynced_writes
                            .iter()
                            .filter(|(at, w)| i >= *at && i < *at + w.len())
                            .map(|(at, w)| w[i - *at])
                            .collect();
                        if covering.is_empty() {
                            // Outside all written extents: only prior durable byte (or zero if an
                            // unsynced truncate could have shrunk below `i`) may appear.
                            let zero_allowed = min_trunc.is_some_and(|t| t <= i);
                            prop_assert!(
                                byte == prior || (zero_allowed && byte == 0),
                                "phantom byte {:#x} outside written extents at {} (prior={:#x})",
                                byte,
                                i,
                                prior
                            );
                        } else if !corrupting {
                            let zero_allowed = min_trunc.is_some_and(|t| t <= i);
                            prop_assert!(
                                byte == prior
                                    || (zero_allowed && byte == 0)
                                    || covering.contains(&byte),
                                "unexpected byte {:#x} under non-corrupting crash at {}",
                                byte,
                                i
                            );
                        }
                    }
                }
            }
            Ok(())
        }

        proptest! {
            /// Stateful crash-consistency oracle over `host_fs::mem::Fs`: executes arbitrary
            /// sequences of writes, truncates, hole punches, atomic renames, unlinks, and fsync
            /// barriers, asserting durability of committed state, atomic rename visibility (never
            /// exposing neither old nor new), and zero phantom bytes outside written extents.
            #[test]
            fn fs_crash_consistency_oracle(
                ops in proptest::collection::vec(fs_op_strategy(), 1..=48),
            ) {
                let mut fs = Fs::new();
                let root = fs.lookup(Path::new("")).unwrap();
                let mut durable_dir: BTreeMap<String, u64> = BTreeMap::new();
                let mut dirty_names: BTreeSet<String> = BTreeSet::new();
                let mut files: BTreeMap<u64, FileTrack> = BTreeMap::new();

                for op in ops {
                    match op {
                        FsOp::Write { file, offset, len, fill, mode } => {
                            let name = FILES[file];
                            let path = Path::new(name);
                            let inode = match fs.lookup(path) {
                                Ok(ino) => ino,
                                Err(_) => {
                                    let ino = fs.create(path).unwrap();
                                    dirty_names.insert(name.to_owned());
                                    files.insert(ino, FileTrack::default());
                                    ino
                                }
                            };
                            let payload = make_bytes(len, fill, mode);
                            let predicted_alloc =
                                fs.allocated_after_write(inode, offset as u64, len as u64).unwrap();
                            fs.write(inode, offset as u64, &payload).unwrap();
                            prop_assert_eq!(fs.stat(inode).unwrap().allocated, predicted_alloc);
                            if !payload.is_empty() {
                                files
                                    .get_mut(&inode)
                                    .unwrap()
                                    .unsynced_writes
                                    .push((offset, payload));
                            }
                        }
                        FsOp::Truncate { file, len } => {
                            let path = Path::new(FILES[file]);
                            if let Ok(inode) = fs.lookup(path) {
                                fs.set_len(inode, len as u64).unwrap();
                                files.get_mut(&inode).unwrap().unsynced_set_lens.push(len);
                            }
                        }
                        FsOp::Punch { file, offset, len } => {
                            let path = Path::new(FILES[file]);
                            if let Ok(inode) = fs.lookup(path) {
                                let cur_len = fs.data(inode).unwrap().len();
                                let end = offset.saturating_add(len).min(cur_len);
                                fs.punch(inode, offset as u64, len as u64).unwrap();
                                if offset < end {
                                    // Any full HOLE_BLOCK inside [offset, end) must be reported as
                                    // a hole (absent from `data_ranges`).
                                    let first_block = (offset as u64).div_ceil(HOLE_BLOCK as u64);
                                    let last_block = (end as u64) / (HOLE_BLOCK as u64);
                                    let ranges = fs.data_ranges(inode, cur_len as u64).unwrap();
                                    prop_assert_eq!(
                                        fs.stat(inode).unwrap().allocated,
                                        allocated_from_ranges(&ranges),
                                        "live allocated disagrees with data_ranges after punch"
                                    );
                                    for blk in first_block..last_block {
                                        let blk_start = blk * HOLE_BLOCK as u64;
                                        let blk_end = blk_start + HOLE_BLOCK as u64;
                                        prop_assert!(
                                            ranges
                                                .iter()
                                                .all(|r| r.end <= blk_start || r.start >= blk_end),
                                            "punched block [{}..{}) still in data_ranges {:?}",
                                            blk_start,
                                            blk_end,
                                            ranges
                                        );
                                    }
                                    files
                                        .get_mut(&inode)
                                        .unwrap()
                                        .unsynced_writes
                                        .push((offset, vec![0u8; end - offset]));
                                }
                            }
                        }
                        FsOp::Rename { from, to, probe_seed, probe_corrupt } => {
                            if from == to {
                                continue;
                            }
                            let from_name = FILES[from];
                            let to_name = FILES[to];
                            let from_path = Path::new(from_name);
                            let to_path = Path::new(to_name);
                            let Ok(from_ino) = fs.lookup(from_path) else { continue };

                            // Check if both names were clean (committed) before this rename so we
                            // can directly assert the atomic-rename visibility invariant on crash.
                            let clean_atomic = !dirty_names.contains(from_name)
                                && !dirty_names.contains(to_name)
                                && durable_dir.get(from_name) == Some(&from_ino)
                                && files.get(&from_ino).is_some_and(FileTrack::is_clean);
                            let old_to = durable_dir.get(to_name).copied();
                            let old_to_clean = old_to
                                .is_none_or(|ino| files.get(&ino).is_some_and(FileTrack::is_clean));

                            fs.rename(from_path, to_path).unwrap();
                            dirty_names.insert(from_name.to_owned());
                            dirty_names.insert(to_name.to_owned());

                            if clean_atomic && old_to_clean {
                                let crashed = fs.crashed(probe_seed, probe_corrupt);
                                let from_after = crashed.lookup(from_path).ok();
                                let to_after = crashed.lookup(to_path).ok();
                                match old_to {
                                    Some(old_ino) => {
                                        // Target existed durably: must expose either old or new,
                                        // never absent, with exact synced contents.
                                        prop_assert!(
                                            (from_after == Some(from_ino) && to_after == Some(old_ino))
                                                || (from_after.is_none() && to_after == Some(from_ino)),
                                            "atomic overwrite rename exposed invalid state: from={:?} to={:?}",
                                            from_after,
                                            to_after
                                        );
                                        let to_ino = to_after.unwrap();
                                        prop_assert_eq!(
                                            crashed.data(to_ino).unwrap(),
                                            files[&to_ino].durable.as_slice()
                                        );
                                    }
                                    None => {
                                        // Target was absent: must expose old name XOR new name,
                                        // never neither and never both.
                                        prop_assert!(
                                            (from_after == Some(from_ino) && to_after.is_none())
                                                || (from_after.is_none() && to_after == Some(from_ino)),
                                            "atomic rename exposed neither or both: from={:?} to={:?}",
                                            from_after,
                                            to_after
                                        );
                                        let surviving = from_after.or(to_after).unwrap();
                                        prop_assert_eq!(
                                            crashed.data(surviving).unwrap(),
                                            files[&from_ino].durable.as_slice()
                                        );
                                    }
                                }
                            }
                        }
                        FsOp::Unlink { file } => {
                            let name = FILES[file];
                            let path = Path::new(name);
                            if fs.lookup(path).is_ok() {
                                fs.remove(path, false).unwrap();
                                dirty_names.insert(name.to_owned());
                            }
                        }
                        FsOp::SyncFile { file } => {
                            let path = Path::new(FILES[file]);
                            if let Ok(inode) = fs.lookup(path) {
                                fs.sync(inode).unwrap();
                                files.get_mut(&inode).unwrap().sync(&fs, inode);
                            }
                        }
                        FsOp::SyncDir => {
                            fs.sync(root).unwrap();
                            durable_dir.clear();
                            for (name, stat) in fs.list(Path::new("")).unwrap() {
                                durable_dir.insert(name.to_string_lossy().into_owned(), stat.inode);
                            }
                            dirty_names.clear();
                        }
                        FsOp::FsyncBarrier { probe_seed, probe_corrupt } => {
                            for (name, stat) in fs.list(Path::new("")).unwrap() {
                                if !stat.dir {
                                    fs.sync(stat.inode).unwrap();
                                    files.get_mut(&stat.inode).unwrap().sync(&fs, stat.inode);
                                }
                                let _ = name;
                            }
                            fs.sync(root).unwrap();
                            durable_dir.clear();
                            for (name, stat) in fs.list(Path::new("")).unwrap() {
                                durable_dir.insert(name.to_string_lossy().into_owned(), stat.inode);
                            }
                            dirty_names.clear();

                            // Immediately after an fsync barrier, EVERY crash must reproduce the
                            // entire committed directory, file bytes, allocation, and sparse
                            // ranges verbatim.
                            let crashed = fs.crashed(probe_seed, probe_corrupt);
                            verify_crash_snapshot(
                                &crashed,
                                probe_corrupt,
                                &durable_dir,
                                &dirty_names,
                                &files,
                            )?;
                            let live_list = fs.list(Path::new("")).unwrap();
                            let crashed_list = crashed.list(Path::new("")).unwrap();
                            prop_assert_eq!(crashed_list.len(), live_list.len());
                            for (name, stat) in &live_list {
                                let c_ino = crashed.lookup(Path::new(name)).unwrap();
                                prop_assert_eq!(c_ino, stat.inode);
                                prop_assert_eq!(
                                    crashed.data(c_ino).unwrap(),
                                    fs.data(stat.inode).unwrap()
                                );
                            }
                        }
                        FsOp::CrashCheck { seed, corrupting } => {
                            let crashed = fs.crashed(seed, corrupting);
                            verify_crash_snapshot(
                                &crashed,
                                corrupting,
                                &durable_dir,
                                &dirty_names,
                                &files,
                            )?;
                        }
                    }
                }
            }
        }

        #[test]
        fn synced_partial_eof_hole_survives_crash() {
            let mut fs = Fs::new();
            let root = fs.lookup(Path::new("")).unwrap();
            let ino = fs.create(Path::new("sparse")).unwrap();
            fs.write(ino, 0, &[0x5a]).unwrap();
            fs.set_len(ino, (HOLE_BLOCK + 1) as u64).unwrap();
            fs.sync(ino).unwrap();
            fs.sync(root).unwrap();

            assert_eq!(fs.stat(ino).unwrap().allocated, HOLE_BLOCK as u64);
            assert_eq!(
                fs.data_ranges(ino, (HOLE_BLOCK + 1) as u64).unwrap(),
                vec![0..HOLE_BLOCK as u64]
            );

            for corrupting in [false, true] {
                let crashed = fs.crashed(7, corrupting);
                let c_ino = crashed.lookup(Path::new("sparse")).unwrap();
                assert_eq!(crashed.stat(c_ino).unwrap().len, (HOLE_BLOCK + 1) as u64);
                assert_eq!(crashed.stat(c_ino).unwrap().allocated, HOLE_BLOCK as u64);
                assert_eq!(
                    crashed.data_ranges(c_ino, (HOLE_BLOCK + 1) as u64).unwrap(),
                    vec![0..HOLE_BLOCK as u64]
                );
            }
        }
    }
}
