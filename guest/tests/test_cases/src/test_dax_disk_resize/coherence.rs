// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Two writers race flushes on the same XFS reflink. Their ranges are disjoint
//! so replaying their operations after reboot gives one exact byte oracle.

use super::{FIRST_LEN, MIB, SOURCE_SEED, chunk_pattern};
use crate::guest_dax::SharedMapping;
use std::fs::File;
use std::os::unix::fs::FileExt;

const SEEDS: [u64; 2] = [0x73a9_21c5, 0xb841_d23f];
const LANE: usize = FIRST_LEN / SEEDS.len();
const PAGE: usize = 4096;

struct Patch {
    at: usize,
    data: Vec<u8>,
    mapped: bool,
}

fn patches(seed: u64) -> impl Iterator<Item = Patch> {
    // Keep the original unaligned positional CoW, then cross page and PMD
    // boundaries in both directions, including the last byte of the file.
    let edges = [0, PAGE - 1, 64 * PAGE - 1, (2 << 20) - 1, LANE - 1];
    let mut state = seed;
    std::iter::once(Patch { at: 16 * PAGE + 73, data: vec![0xe7; 512], mapped: false }).chain(
        (0..64).map(move |i| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let at = edges.get(i / 2).copied().unwrap_or(state as usize % LANE);
            let len = (2 + (state >> 32) as usize % (2 * PAGE)).min(LANE - at);
            let data = (0..len).map(|j| (state as u8).wrapping_add(j as u8)).collect();
            Patch { at, data, mapped: i % 2 == 0 }
        }),
    )
}

fn original(base: usize) -> Vec<u8> {
    let mib = MIB as usize;
    (base / mib..(base + LANE) / mib).flat_map(|chunk| chunk_pattern(SOURCE_SEED, chunk)).collect()
}

fn check(actual: &[u8], expected: &[u8], at: usize, action: &str) {
    assert_eq!(actual.len(), expected.len());
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        panic!("{action} byte {:#x}: got {}, expected {}", at + i, actual[i], expected[i]);
    }
}

pub(super) fn exercise(file: &File) {
    std::thread::scope(|scope| {
        for (lane, seed) in SEEDS.into_iter().enumerate() {
            scope.spawn(move || {
                let base = lane * LANE;
                let mut view = SharedMapping::new(file, base, LANE);
                let mut expected = original(base);
                for (step, patch) in patches(seed).enumerate() {
                    let pos = (base + patch.at) as u64;
                    let mut seen = vec![0; patch.data.len()];
                    // Pre-fault the old bytes. The next access must see the update
                    // even when XFS had to break a shared extent for it.
                    let range = patch.at..patch.at + patch.data.len();
                    view.read(patch.at, &mut seen);
                    check(&seen, &expected[range.clone()], base + patch.at, "before write");
                    if patch.mapped {
                        view.write(patch.at, &patch.data);
                        file.read_exact_at(&mut seen, pos).unwrap();
                    } else {
                        file.write_all_at(&patch.data, pos).unwrap();
                        view.read(patch.at, &mut seen);
                    }
                    check(&seen, &patch.data, base + patch.at, "read through opposite path");
                    expected[range].copy_from_slice(&patch.data);
                    match step % 16 {
                        0 => file.sync_data().unwrap(),
                        8 => view.sync(),
                        _ => {}
                    }
                }
                view.sync();
            });
        }
    });
    file.sync_all().unwrap();
    verify(file);
}

pub(super) fn verify(file: &File) {
    assert_eq!(file.metadata().unwrap().len(), FIRST_LEN as u64);
    let mut seen = vec![0; LANE];
    for (lane, seed) in SEEDS.into_iter().enumerate() {
        let base = lane * LANE;
        let mut expected = original(base);
        for patch in patches(seed) {
            expected[patch.at..patch.at + patch.data.len()].copy_from_slice(&patch.data);
        }
        file.read_exact_at(&mut seen, base as u64).unwrap();
        check(&seen, &expected, base, "replayed clone");
    }
}
