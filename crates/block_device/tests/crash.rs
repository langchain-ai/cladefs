// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A VM's memory (TASK-456.2) and sparse disk, crashed at each commit barrier.

use std::collections::BTreeSet;

use block_device::{BlockDevice, Contents, Options};
use extent_device::DeviceHolder;
use extent_device::fake_device::{Crashes, FakeDevice};
use futures::executor::block_on;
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

/// Keep only the probes in memory. The first page above 16 TiB and page zero
/// alias if a page index ever narrows to 32 bits. The 10 TiB boundary goes
/// from end of disk to a pair of neighbours that we discard together.
#[test]
fn sparse_disk_recovers_growth_and_discard_across_wide_page_indices() {
    const P: u64 = PAGE as u64;
    const INITIAL: u64 = 10 << 40;
    const WRAP: u64 = (1 << 32) * P;
    const GROWN: u64 = WRAP + 2 * P;
    let offsets = [0, P, INITIAL - P, INITIAL, WRAP - P, WRAP, WRAP + P];
    let check = |disk: &BlockDevice, size: u64, tags: &[u8]| {
        assert_eq!(disk.size().unwrap(), size);
        assert_eq!(tags.len(), offsets.iter().filter(|&&at| at < size).count());
        for (&at, &tag) in offsets.iter().zip(tags) {
            let mut data = [!tag; PAGE];
            assert_eq!(disk.read(at, &mut data).unwrap(), PAGE);
            if let Some(i) = data.iter().position(|&b| b != tag) {
                panic!("byte {:#x}: got {}, expected {tag}", at + i as u64, data[i]);
            }
        }
    };

    let crashes = Crashes::every(0, 6);
    let device = FakeDevice::new(4096, PAGE as u32).record_crashes(crashes.clone());
    let options = Options { max_extent_blocks: 64 };
    let disk = BlockDevice::open(DeviceHolder::new(device), options).unwrap();
    disk.resize(INITIAL).unwrap();
    disk.write(0, &[1; PAGE]).unwrap();
    disk.write(INITIAL - P, &[2; PAGE]).unwrap();
    disk.flush().unwrap();

    crashes.mark(0);
    disk.resize(GROWN).unwrap();
    check(&disk, GROWN, &[1, 0, 2, 0, 0, 0, 0]);
    disk.write(INITIAL, &[3; PAGE]).unwrap();
    disk.write(WRAP - P, &[[4; PAGE], [5; PAGE], [6; PAGE]].concat()).unwrap();
    disk.flush().unwrap();

    crashes.mark(1);
    disk.discard(INITIAL - P, 2 * P).unwrap();
    disk.discard(WRAP, P).unwrap();
    disk.flush().unwrap();

    crashes.mark(2);
    disk.write(WRAP, &[7; PAGE]).unwrap();
    disk.flush().unwrap();
    check(&disk, GROWN, &[1, 0, 0, 0, 4, 7, 6]);

    let mut seen = [false; 3];
    for (mark, device) in crashes.take() {
        let reopened = BlockDevice::open(DeviceHolder::new(device), options).unwrap();
        assert_eq!(reopened.device().extents(), reopened.extents().unwrap());
        match mark {
            0 => check(&reopened, INITIAL, &[1, 0, 2]),
            1 => check(&reopened, GROWN, &[1, 0, 2, 3, 4, 5, 6]),
            2 => check(&reopened, GROWN, &[1, 0, 0, 0, 4, 0, 6]),
            _ => unreachable!(),
        }
        seen[mark as usize] = true;
    }
    assert_eq!(seen, [true; 3]);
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

/// Regression test for board #16700: `BlockDevice::stage()` writes uncommitted, open (unsealed)
/// extents. Concurrent DAX mappers (`runs*`, `try_runs_cached*`, `warm_tree*`,
/// `resolve_extents_async`) must continue seeing only the last committed, sealed extents until
/// `flush()` seals the staged batch (while `read` / `read_unlocked` still see staged writes),
/// and `flush()` after a `stage()` with no further writes must still bump `tree_epoch`.
#[test]
fn staged_writes_never_expose_open_extents_to_runs_or_warmers() {
    let device = FakeDevice::new(1 << 16, PAGE as u32);
    let options = Options { max_extent_blocks: 8 };
    let blocks = BlockDevice::open(DeviceHolder::new(device), options).unwrap();
    let len = (32 * PAGE) as u64;
    blocks.resize(len).unwrap();

    // Commit initial data across multiple extents so later staging triggers both sibling-page
    // updates and sparse-extent compaction.
    let initial: Vec<u8> = (0..len as usize).map(|i| ((i / PAGE) as u8).wrapping_add(1)).collect();
    blocks.write(0, &initial).unwrap();
    blocks.flush().unwrap();

    let committed_epoch = blocks.tree_epoch();
    // Snapshot captures only sealed extents (open extents are excluded on crash recovery).
    let sealed_before: BTreeSet<_> =
        blocks.device().snapshot().unwrap().extents().into_iter().collect();
    assert!(!sealed_before.is_empty());

    let assert_all_sealed = |label: &str, runs: &[(std::ops::Range<u64>, Option<Contents>)]| {
        let mut saw_extent = false;
        for (_, contents) in runs {
            if let Some(Contents::Extent { extent, .. }) = contents {
                saw_extent = true;
                assert!(
                    sealed_before.contains(extent),
                    "{label}: exposed unsealed/staged extent {extent:?} (sealed={sealed_before:?})"
                );
            }
        }
        assert!(saw_extent, "{label}: expected at least one committed extent");
    };

    // Stage two chunks (overwriting pages 0..12 and discarding 12..16 to force compaction).
    let staged_a = vec![0xaa; 6 * PAGE];
    blocks.write(0, &staged_a).unwrap();
    blocks.stage().unwrap();

    let staged_b = vec![0xbb; 6 * PAGE];
    blocks.write((6 * PAGE) as u64, &staged_b).unwrap();
    blocks.discard((12 * PAGE) as u64, (4 * PAGE) as u64).unwrap();
    blocks.stage().unwrap();

    // `tree_epoch` must not change on `stage()` because the committed view is unchanged.
    assert_eq!(blocks.tree_epoch(), committed_epoch);

    // Every `runs*` / `warm_tree*` / `resolve_extents_async` query must return ONLY sealed extents
    // from before `stage()`.
    let runs = blocks.runs(0, len).unwrap();
    assert_all_sealed("runs", &runs);

    let (runs_pinned, epoch_pinned, _lease1) = blocks.runs_pinned(0, len).unwrap();
    assert_eq!(epoch_pinned, committed_epoch);
    assert_all_sealed("runs_pinned", &runs_pinned);

    let (runs_async, epoch_async, _lease2) = block_on(blocks.runs_async_pinned(0, len)).unwrap();
    assert_eq!(epoch_async, committed_epoch);
    assert_all_sealed("runs_async_pinned", &runs_async);

    if let Some((hot, epoch_hot, _lease3)) = blocks.try_runs_cached_pinned(0, len).unwrap() {
        assert_eq!(epoch_hot, committed_epoch);
        assert_all_sealed("try_runs_cached_pinned", &hot);
    }
    if let Some(hot) = blocks.try_runs_cached(0, len).unwrap() {
        assert_all_sealed("try_runs_cached", &hot);
    }

    let runs_with = block_on(blocks.runs_async_with(0, len, |eid, _, _| {
        assert!(
            sealed_before.contains(&eid),
            "runs_async_with read_node saw unsealed/staged extent {eid:?}"
        );
        async { Ok(None) }
    }))
    .unwrap();
    if let Some(runs_with) = runs_with {
        assert_all_sealed("runs_async_with", &runs_with);
    }

    let _ = block_on(blocks.warm_tree_async_with(
        64,
        || true,
        |eid, _, _| {
            assert!(
                sealed_before.contains(&eid),
                "warm_tree_async_with read_node saw unsealed/staged extent {eid:?}"
            );
            async { Ok(None) }
        },
    ))
    .unwrap();

    let resolved = block_on(blocks.resolve_extents_async(&[(0, len)], || true)).unwrap();
    assert!(!resolved.is_empty());
    for (eid, _, _) in &resolved {
        assert!(
            sealed_before.contains(eid),
            "resolve_extents_async returned unsealed/staged extent {eid:?}"
        );
    }

    // `read` and `read_unlocked` still see the staged writes (used by nested backing-page faults),
    // and `read_unlocked` must not pollute `committed_pages()` with staged nodes.
    let mut buf = vec![0u8; len as usize];
    assert_eq!(blocks.read(0, &mut buf).unwrap(), len as usize);
    assert_eq!(&buf[..6 * PAGE], staged_a.as_slice());
    assert_eq!(&buf[6 * PAGE..12 * PAGE], staged_b.as_slice());
    assert!(buf[12 * PAGE..16 * PAGE].iter().all(|&b| b == 0));
    assert_eq!(&buf[16 * PAGE..], &initial[16 * PAGE..]);

    let mut unlocked_buf = vec![0u8; len as usize];
    assert_eq!(block_on(blocks.read_async(0, &mut unlocked_buf)).unwrap(), len as usize);
    assert_eq!(unlocked_buf, buf);

    // Re-check `try_runs_cached_pinned` after `read_unlocked` to confirm no staged nodes leaked
    // into `staged.committed`.
    if let Some((hot, _, _lease4)) = blocks.try_runs_cached_pinned(0, len).unwrap() {
        assert_all_sealed("try_runs_cached_pinned after read_unlocked", &hot);
    }

    // Flush with NO further writes after `stage()`: must seal all staged extents, bump
    // `tree_epoch`, and expose the newly sealed extents to `runs_pinned`.
    blocks.flush().unwrap();
    assert!(blocks.tree_epoch() > committed_epoch);
    let sealed_after: BTreeSet<_> =
        blocks.device().snapshot().unwrap().extents().into_iter().collect();
    let (runs_after, _, _lease5) = blocks.runs_pinned(0, len).unwrap();
    assert!(runs_after.iter().any(|(_, c)| matches!(
        c,
        Some(Contents::Extent { extent, .. }) if sealed_after.contains(extent) && !sealed_before.contains(extent)
    )));
}
