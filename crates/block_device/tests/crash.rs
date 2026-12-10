// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A block device used as a VM's memory is (TASK-456.2): batches of pages written and discarded,
//! each flushed at once, crashed at every barrier.

use block_device::{BlockDevice, Options};
use extent_device::DeviceHolder;
use extent_device::fake_device::{Crashes, FakeDevice};
use rand::{RngExt as _, SeedableRng as _};

const PAGE: usize = 4096;
const PAGES: usize = 300;

/// The bytes of a memory of `PAGES` pages, page `page` of `round`.
fn page(round: u64, page: usize) -> Vec<u8> {
    let mut bytes = vec![(round as u8).wrapping_mul(31) ^ page as u8; PAGE];
    bytes[..8].copy_from_slice(&(page as u64).to_le_bytes());
    bytes
}

fn read_image(blocks: &BlockDevice) -> Vec<u8> {
    let mut image = vec![0xee; PAGES * PAGE];
    assert_eq!(blocks.read(0, &mut image).unwrap(), PAGES * PAGE);
    image
}

/// A crash at any barrier of a run of commits, each of pages written and discarded, leaves
/// the memory as one commit made it, whole, and the device holding what it names alone.
#[test]
fn a_crash_leaves_the_memory_as_a_commit_made_it() {
    for seed in 0..4 {
        let crashes = Crashes::new(seed, 1);
        let device = FakeDevice::new(1 << 18, PAGE as u32).record_crashes(crashes.clone());
        let options = Options { max_extent_blocks: 64 };
        let blocks = BlockDevice::open(DeviceHolder::new(device), options).unwrap();
        blocks.resize((PAGES * PAGE) as u64).unwrap();
        blocks.flush().unwrap();
        let mut model = vec![0; PAGES * PAGE];
        let mut committed = vec![model.clone()];
        crashes.mark(0);
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        for round in 1..=30u64 {
            for _ in 0..rng.random_range(1..40) {
                let at = rng.random_range(0..PAGES);
                let bytes = page(round, at);
                blocks.write((at * PAGE) as u64, &bytes).unwrap();
                model[at * PAGE..][..PAGE].copy_from_slice(&bytes);
            }
            let start = rng.random_range(0..PAGES);
            let end = (start + rng.random_range(1..30)).min(PAGES);
            blocks.discard((start * PAGE) as u64, ((end - start) * PAGE) as u64).unwrap();
            model[start * PAGE..end * PAGE].fill(0);
            blocks.flush().unwrap();
            assert_eq!(read_image(&blocks), model, "seed {seed}, round {round}");
            committed.push(model.clone());
            crashes.mark(round);
        }

        let mut recovered = 0;
        for (mark, device) in crashes.take() {
            let reopened = BlockDevice::open(DeviceHolder::new(device), options).unwrap();
            assert_eq!(reopened.device().extents(), reopened.extents().unwrap(), "seed {seed}");
            let image = read_image(&reopened);
            assert!(image == committed[mark as usize], "seed {seed}, mark {mark}: another image");
            recovered += 1;
        }
        assert_eq!(recovered, 30, "seed {seed}");
    }
}
