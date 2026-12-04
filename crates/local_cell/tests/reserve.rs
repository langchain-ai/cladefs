// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-539.7: what a cell's own work, never refused, adds to its directory for what its guest
//! wrote is within what its footprint reserves for it (`local_cell::footprint::Reserve`, backlog
//! doc-22): at any point of a cell's life, its guest's writes stopped there, its commits, closings,
//! framings, flushes and, of an ephemeral cell, checkpoints, run to their end, take its directory
//! past what it took by no more than its reserve. And a disk the admission weighs writes against,
//! as full as it lets it be, refuses only guests' writes: its cells' own work always finds room.
//! Both kinds of cell: one kept in the bucket, which frames in copies, and an ephemeral one, which
//! frames in place and so reserves next to nothing for its unframed bytes (board 14868).

mod common;

use bucket_cell::keys::Ring;
use common::noise;
use local_cell::footprint::{DiskFull, Reserve};
use local_cell::{
    Description, EphemeralOpening, LocalCell, LocalCheckpoint, MemDir, Options, UNKEPT_DEK,
};
use rand::rngs::StdRng;
use rand::{RngExt as _, SeedableRng as _};
use std::collections::BTreeMap;
use storage_device::ExtentId;

const BLOCK: u64 = 4096;
const CELL: bucket_cell::layout::CellId = bucket_cell::layout::test_cell(7);

/// Small segments and large extents, as the cell's tests have them, so that a workload makes
/// several of each: framed in place and in copies, own extents, commits copying pieces, held runs.
const OPTIONS: Options = Options {
    max_extent: 64 << 20,
    segment_size: 64 << 10,
    segment_age: std::time::Duration::from_secs(3600),
    large_extent: 32 << 10,
    open_files: 2,
    held_most: 256 << 10,
};

/// `len` bytes at random: noise, which no framing compresses, or a pattern, which compresses and
/// is framed in a copy.
fn data(rng: &mut StdRng, len: u64) -> Vec<u8> {
    match rng.random() {
        true => noise(rng.random(), len as usize),
        false => (0..len).map(|at| (at % 7) as u8).collect(),
    }
}

/// A cell's guest, at random: the extents it has open, each as far as it wrote it, and those
/// sealed.
struct Guest {
    rng: StdRng,
    next: u64,
    open: BTreeMap<u64, u64>,
    sealed: Vec<u64>,
}

impl Guest {
    fn new(seed: u64) -> Self {
        Self {
            rng: StdRng::seed_from_u64(seed),
            next: 1,
            open: BTreeMap::new(),
            sealed: Vec::new(),
        }
    }

    /// Does a guest's next thing to `cell`: writes small and large, sparse or not, to a new extent
    /// or one open; commits, durable or ordered; frees; closes the open segment. Returns what a write was refused by.
    async fn step(&mut self, cell: &LocalCell<MemDir>) -> Option<DiskFull> {
        let rng = &mut self.rng;
        match rng.random_range(0..10) {
            0..6 => {
                let sequence = match self.open.is_empty() || rng.random() {
                    true => (self.next, self.next += 1).0,
                    false => *self.open.keys().nth(rng.random_range(0..self.open.len())).unwrap(),
                };
                let blocks = match rng.random_range(0..4) {
                    0 => rng.random_range(8..24),
                    _ => rng.random_range(1..4),
                };
                let offset = rng.random_range(0..8) * BLOCK;
                let written = data(rng, blocks * BLOCK);
                if let Err(err) =
                    cell.write(ExtentId::new(CELL.id, sequence), offset, &written).await
                {
                    return Some(*err.downcast_ref::<DiskFull>().expect("refused for room alone"));
                }
                let end = self.open.entry(sequence).or_insert(0);
                *end = (*end).max(offset + blocks * BLOCK);
            }
            6 | 7 => self.commit(cell).await,
            8 if !self.sealed.is_empty() => {
                let sequence = self.sealed.swap_remove(rng.random_range(0..self.sealed.len()));
                cell.free(ExtentId::new(CELL.id, sequence)).unwrap();
            }
            _ => cell.close_segment().unwrap(),
        }
        None
    }

    /// Commits, made durable at once, or ordered alone, its flush to come later: what that flush
    /// may hold in its log's records reserved until then (board 14868).
    async fn commit(&mut self, cell: &LocalCell<MemDir>) {
        match self.rng.random() {
            true => cell.commit(None).await.unwrap(),
            false => cell.commit_ordered(None).await.unwrap(),
        }
        self.sealed.extend(std::mem::take(&mut self.open).into_keys());
    }
}

/// The kinds of cell, as they frame.
#[derive(Clone, Copy, Debug)]
enum Kept {
    /// In the bucket: framed in copies.
    Bucket,
    /// Ephemeral, on its host's disk alone: framed in place (doc-25).
    Ephemeral,
}

/// A cell in `dir` of the tests' options, kept as `kept` says.
fn new_cell(dir: &MemDir, kept: Kept) -> LocalCell<MemDir> {
    new_cell_of(dir, kept, OPTIONS)
}

/// A cell in `dir` of `options`, kept as `kept` says.
fn new_cell_of(dir: &MemDir, kept: Kept, options: Options) -> LocalCell<MemDir> {
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    let Kept::Ephemeral = kept else {
        return LocalCell::create(dir.clone(), description, options).unwrap();
    };
    let keys = Ring::writing_under(CELL, extent_frame::Secret::from_bytes(&UNKEPT_DEK));
    let checkpoint = LocalCheckpoint::root(description.capacity, Vec::new());
    LocalCell::make_ephemeral(dir, description, None, None, &checkpoint, keys.encrypting(), |_| {
        Ok(())
    })
    .unwrap();
    let opening = EphemeralOpening { parent: None, keys, cache: None, held: None };
    let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
    let cell = recovering.open_ephemeral(options, opening).unwrap();
    cell.made().unwrap();
    cell
}

/// Runs a cell's own work to its end, as if its guest wrote nothing more: what it took at its
/// peak past what it took before.
async fn drain(cell: &LocalCell<MemDir>, dir: &MemDir) -> u64 {
    let footprint = dir.footprint();
    let before = footprint.bytes();
    footprint.take_peak();
    cell.commit(None).await.unwrap();
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    cell.wait_framed().await.unwrap();
    cell.flush().await.unwrap();
    cell.checkpoint(true).await.unwrap();
    footprint.take_peak() - before
}

/// A cell's own work grows it within its reserve, measured at random points of random lives:
/// sparse extents, which a commit copies whole, holes and all, compressible data framed in copies,
/// large extents in raw files of their own; and its footprint counts its open extents as its guest
/// wrote them. Returns the most it took of its reserve.
async fn grows_within_its_reserve(kept: Kept) -> f64 {
    let mut worst: f64 = 0.0;
    for seed in 0..100 {
        let dir = MemDir::new();
        let cell = new_cell(&dir, kept);
        let mut guest = Guest::new(seed);
        for at in 0..200 {
            assert_eq!(guest.step(&cell).await, None);
            let footprint = dir.footprint();
            assert_eq!(footprint.open(), guest.open.values().sum::<u64>(), "seed {seed}, {at}");
            if guest.rng.random_range(0..8) == 0 {
                let reserved = footprint.reserved();
                let grew = drain(&cell, &dir).await;
                assert!(grew <= reserved, "{kept:?}, seed {seed}, {at}: grew {grew} of {reserved}");
                worst = worst.max(grew as f64 / reserved as f64);
                guest.sealed.extend(std::mem::take(&mut guest.open).into_keys());
            }
        }
    }
    eprintln!("the most a {kept:?} cell's own work took of its reserve: {:.0}%", worst * 100.0);
    worst
}

/// A cell kept in the bucket reserves `Reserve::bucket`'s, enough for its own work.
#[tokio::test(flavor = "multi_thread")]
async fn a_cells_own_work_grows_it_within_its_reserve() {
    let dir = MemDir::new();
    new_cell(&dir, Kept::Bucket);
    assert_eq!(dir.footprint().reserve(), Reserve::bucket(OPTIONS.held_most));
    grows_within_its_reserve(Kept::Bucket).await;
}

/// An ephemeral cell reserves `Reserve::ephemeral`'s, enough for its own work, which frames in
/// place: and a write of a new extent's, of the daemon's options, is charged about twice itself
/// until its commit, and once and a sixteenth after, not seven and four times as both kinds once
/// were (board 14868).
#[tokio::test(flavor = "multi_thread")]
async fn an_ephemeral_cells_own_work_grows_it_within_its_reserve() {
    let dir = MemDir::new();
    let options = Options::default();
    let cell = new_cell_of(&dir, Kept::Ephemeral, options);
    let footprint = dir.footprint();
    assert_eq!(footprint.reserve(), Reserve::ephemeral(options.held_most));
    let (len, before) = (4 << 20, footprint.charged());
    cell.write(ExtentId::new(CELL.id, 1), 0, &noise(1, len as usize)).await.unwrap();
    let open = footprint.charged() - before;
    assert_eq!(open, len + len / 16 + len + options.held_most, "open");
    cell.commit(None).await.unwrap();
    cell.flush().await.unwrap();
    let committed = footprint.charged() - before;
    assert!(committed <= len + len / 8, "committed: charged {committed} for {len}");
    grows_within_its_reserve(Kept::Ephemeral).await;
}

/// What each commit's records add to its open segment's log, as measured: 115 bytes or so, about
/// 120 KiB for 1,000 commits, then its framed footer's. No admission covers them: commits are never
/// refused, and a guest committing again and again on a full disk takes this much each time, which
/// the disk's headroom absorbs (TASK-539.15).
const RECORDS: u64 = 256 << 10;

/// A disk as full as admission lets its cells take it, its allowance its capacity less a headroom
/// for commits' records ([`RECORDS`]), refuses its guests' writes, with `DiskFull`, before its own
/// `ENOSPC`: every commit, closing, framing and flush finds room, and the cell goes on, over many
/// lives.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_refuses_guests_and_never_its_cells_own_work() {
    refuses_guests_alone(Kept::Bucket).await;
}

/// [`a_full_disk_refuses_guests_and_never_its_cells_own_work`], of an ephemeral cell.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_refuses_an_ephemeral_cells_guest_and_never_its_own_work() {
    refuses_guests_alone(Kept::Ephemeral).await;
}

/// A disk as full as admission lets a cell kept as `kept` take it refuses its guest alone.
async fn refuses_guests_alone(kept: Kept) {
    for seed in 0..40 {
        let capacity = 2 << 20;
        let dir = MemDir::with_capacity(capacity);
        dir.disk().disk().govern(capacity - RECORDS, RECORDS, false);
        let cell = new_cell(&dir, kept);
        let mut guest = Guest::new(seed);
        let mut refused = 0;
        for _ in 0..600 {
            if guest.step(&cell).await.is_some() {
                refused += 1;
                guest.commit(&cell).await;
                cell.flush().await.unwrap();
            }
        }
        drain(&cell, &dir).await;
        assert!(refused > 0, "seed {seed}: never full");
        assert!(dir.footprint().bytes() <= capacity, "seed {seed}");
    }
}

/// board 14982: a cell's grant is admitted as a write is, refused past its disk's allowance, the
/// grant as it was; its guest's writes within it are never refused, its disk as full as admission
/// lets it be, and charge the disk no more than the grant held for them; past it, a write is
/// refused; a free gives the grant's room back; and letting the grant go gives its disk's.
#[tokio::test(flavor = "multi_thread")]
async fn writes_within_a_grant_are_never_refused() {
    const MIB: u64 = 1 << 20;
    let dir = MemDir::with_capacity(1 << 30);
    let cell = new_cell_of(&dir, Kept::Ephemeral, Options::default());
    let (disk, footprint) = (dir.disk().disk().clone(), dir.footprint());
    // Room for a grant of 4 MiB, what four more MiB of new extents would charge, and no more.
    let allowance = disk.cells.charged() + footprint.admitted(4 * MIB, 4 * MIB);
    disk.govern(allowance, RECORDS, false);
    let refused = cell.grant(16 * MIB).unwrap_err();
    assert_eq!(refused.downcast_ref::<DiskFull>(), Some(&DiskFull::Disk), "{refused:#}");
    assert_eq!(cell.granted().unwrap(), None);
    cell.grant(4 * MIB).unwrap();
    assert_eq!(cell.granted().unwrap(), Some(4 * MIB));
    assert_eq!(disk.cells.charged(), allowance, "the grant holds the rest of the room");
    // Its writes within it, each a new extent's, refused never, the disk full all along.
    for sequence in 1..=4 {
        let data = noise(sequence, MIB as usize);
        cell.write(ExtentId::new(CELL.id, sequence), 0, &data).await.unwrap();
        let charged = disk.cells.charged();
        assert!(charged <= allowance, "extent {sequence}: charged {charged} of {allowance}");
    }
    // Past it, refused: its extents still open, which their commit's room the grant held.
    let past = cell.write(ExtentId::new(CELL.id, 5), 0, &noise(5, MIB as usize)).await;
    assert_eq!(past.unwrap_err().downcast_ref::<DiskFull>(), Some(&DiskFull::Disk));
    cell.commit(None).await.unwrap();
    cell.flush().await.unwrap();
    // A free gives its room back to the grant, whose writes are never refused again.
    cell.free(ExtentId::new(CELL.id, 1)).unwrap();
    cell.write(ExtentId::new(CELL.id, 6), 0, &noise(6, MIB as usize)).await.unwrap();
    // The grant let go, its room is the disk's.
    let held = footprint.pledged();
    cell.grant(0).unwrap();
    assert_eq!(cell.granted().unwrap(), None);
    assert_eq!(footprint.pledged(), 0, "{held} held for the grant, given back");
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_grant_free_inherited_bypasses_disk_cap_and_starves_disk() {
    use bucket_cell::layout::{Location, test_cell};
    use bucket_cell::recovery::State;
    use local_cell::Parent;
    use std::sync::Arc;

    const MIB: u64 = 1 << 20;
    let dir = MemDir::with_capacity(1 << 30);
    let parent_cell = test_cell(99);
    let mut parent_state = State::new(parent_cell);
    parent_state.capacity = Some(1 << 30);
    for seq in 1..=16u64 {
        parent_state.extents.insert(
            ExtentId::new(parent_cell.id, seq),
            Location { key: "seg0".into(), offset: (seq - 1) * MIB, len: MIB },
        );
    }
    let parent_state = Arc::new(parent_state);
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    let keys = Ring::writing_under(CELL, extent_frame::Secret::from_bytes(&UNKEPT_DEK));
    let checkpoint = LocalCheckpoint::fork(
        Parent { cell: parent_cell, version: 1, at: 0, epoch: 1 },
        &parent_state,
        Vec::new(),
    );
    LocalCell::make_ephemeral(
        &dir,
        description,
        None,
        None,
        &checkpoint,
        keys.encrypting(),
        |_| Ok(()),
    )
    .unwrap();
    let opening = EphemeralOpening { parent: Some(parent_state), keys, cache: None, held: None };
    let cell = LocalCell::recover_unmade(dir.clone())
        .unwrap()
        .open_ephemeral(Options::default(), opening)
        .unwrap();
    cell.made().unwrap();

    let (disk, footprint) = (dir.disk().disk().clone(), dir.footprint());
    // Host disk allows only 4 MiB of local data beyond the tiny empty cell directory.
    let allowance = disk.cells.charged() + 4 * MIB;
    disk.govern(allowance, RECORDS, false);

    // Granting 16 MiB succeeds with 0 bytes admitted because 16 MiB of parent extents live in the
    // bucket and count in `space.unavailable()`.
    cell.grant(16 * MIB).unwrap();
    assert!(
        disk.cells.charged() <= allowance,
        "initial grant should not exceed allowance: charged {} > {allowance}",
        disk.cells.charged()
    );

    // Freeing the 16 MiB of bucket-resident parent extents must NOT inflate host-disk charges past
    // the 4 MiB allowance nor let the cell write 16 MiB of new local data past the disk cap.
    for seq in 1..=16u64 {
        cell.free(ExtentId::new(parent_cell.id, seq)).unwrap();
    }
    let charged_after_free = disk.cells.charged();
    let pledged_after_free = footprint.pledged();
    // Attempt to write 16 MiB of brand-new local own extents on a 4 MiB allowance.
    let mut written_extents = 0u64;
    for seq in 1..=16u64 {
        if cell.write(ExtentId::new(CELL.id, seq), 0, &noise(seq, MIB as usize)).await.is_ok() {
            written_extents += 1;
        }
    }
    assert!(
        charged_after_free <= allowance && footprint.bytes() <= allowance,
        "freeing inherited bucket extents inflated disk.cells.charged() to {charged_after_free} (pledged={pledged_after_free}) > allowance {allowance}, and allowed {written_extents} MiB of new local writes (footprint.bytes()={})",
        footprint.bytes()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_grant_overwrite_open_extent_bypasses_disk_cap() {
    const MIB: u64 = 1 << 20;
    let dir = MemDir::with_capacity(1 << 30);
    let cell = new_cell_of(&dir, Kept::Ephemeral, Options::default());
    let (disk, footprint) = (dir.disk().disk().clone(), dir.footprint());
    let allowance = disk.cells.charged() + footprint.admitted(MIB, MIB);
    disk.govern(allowance, RECORDS, false);

    cell.grant(MIB).unwrap();
    let ext = ExtentId::new(CELL.id, 1);
    cell.write(ext, 0, &noise(1, MIB as usize)).await.unwrap();
    // Overwriting the open 1 MiB extent 8 times grows the open segment by 8 MiB while `grows == 0`.
    for i in 2..=9u64 {
        let _ = cell.write(ext, 0, &noise(i, MIB as usize)).await;
    }
    assert!(
        footprint.bytes() <= allowance && disk.cells.charged() <= allowance,
        "open-extent overwrites bypassed allowance {allowance}: bytes={}, charged={}",
        footprint.bytes(),
        disk.cells.charged()
    );
}

#[test]
fn audit_closed_cell_grant_leaks_allotment_pledge_across_remove() {
    use local_cell::{Host, HostDir, footprint, remove_cell_dir_on};
    use std::sync::Arc;

    const MIB: u64 = 1 << 20;
    let host = Host::new();
    let root = tempfile::tempdir().unwrap();
    let allotment = footprint::allotment_on(&host, root.path()).unwrap();
    let cell_path = root.path().join("cell");
    std::fs::create_dir(&cell_path).unwrap();

    let desc = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    let dir = HostDir::new_on(&host, &cell_path).unwrap();
    let cell = Arc::new(LocalCell::create(dir, desc, Options::default()).unwrap());
    cell.grant(4 * MIB).unwrap();
    let granted_pledge = allotment.pledged();
    assert!(granted_pledge >= 4 * MIB, "expected grant pledge, got {granted_pledge}");

    // Hold a stale Arc across close + remove (like a reader holding a closed LocalCell, board 5442).
    let stale = Arc::clone(&cell);
    futures::executor::block_on(cell.close()).unwrap();
    let after_close = allotment.pledged();

    remove_cell_dir_on(&host, &cell_path).unwrap();
    drop(cell);
    drop(stale);
    assert_eq!(
        (after_close, allotment.pledged(), footprint::total_on(&host).pledged()),
        (0, 0, 0),
        "close() leaked grant pledge ({after_close}) and remove_cell_dir permanently leaked allotment.pledged()={} and total.pledged()={}",
        allotment.pledged(),
        footprint::total_on(&host).pledged(),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grant_clamps_on_capacity_shrink() {
    const MIB: u64 = 1 << 20;
    let dir = MemDir::with_capacity(1 << 30);
    let cell = new_cell_of(&dir, Kept::Ephemeral, Options::default());
    let footprint = dir.footprint();
    cell.grant(16 * MIB).unwrap();
    let before = footprint.pledged();
    assert_eq!(cell.granted().unwrap(), Some(16 * MIB));
    cell.set_capacity(4 * MIB).await.unwrap();
    assert_eq!(cell.granted().unwrap(), Some(4 * MIB));
    let after = footprint.pledged();
    assert!(
        after < before && after <= footprint.admitted(4 * MIB, 4 * MIB),
        "capacity shrink should release excess grant pledge: before={before}, after={after}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grant_free_kept_churn_respects_allowance() {
    const MIB: u64 = 1 << 20;
    let dir = MemDir::with_capacity(1 << 30);
    // Bucket-kept cell: freed sealed extents remain on disk in `kept` until uploaded.
    let cell = new_cell_of(&dir, Kept::Bucket, Options::default());
    let (disk, footprint) = (dir.disk().disk().clone(), dir.footprint());
    let allowance = disk.cells.charged() + footprint.admitted(2 * MIB, 2 * MIB);
    disk.govern(allowance, RECORDS, false);

    cell.grant(2 * MIB).unwrap();
    for seq in 1..=12u64 {
        let ext = ExtentId::new(CELL.id, seq);
        let written = cell.write(ext, 0, &noise(seq, MIB as usize)).await;
        assert!(
            disk.cells.charged() <= allowance && footprint.bytes() <= allowance,
            "seq {seq}: charged={} bytes={} > allowance {allowance}",
            disk.cells.charged(),
            footprint.bytes(),
        );
        if written.is_ok() {
            cell.commit(None).await.unwrap();
            cell.flush().await.unwrap();
            cell.free(ext).unwrap();
            assert!(
                disk.cells.charged() <= allowance,
                "seq {seq} after free: charged={} > allowance {allowance}",
                disk.cells.charged(),
            );
        }
    }
}

/// board 14993 (AC #1): `Footprint` counts a `Dir::replace`'s new file alongside the existing file
/// while both exist so `take_peak` measures the transient copy.
#[test]
fn replace_counts_old_and_new_files_together_in_peak() {
    use local_cell::Dir as _;

    let dir = MemDir::new();
    let footprint = dir.footprint();
    let old = vec![0x11u8; 64 << 10];
    let new = vec![0x22u8; 96 << 10];
    dir.replace("table", &old).unwrap();
    let before = footprint.bytes();
    assert_eq!(before, 64 << 10);
    footprint.take_peak();

    dir.replace("table", &new).unwrap();
    let peak = footprint.take_peak();
    assert_eq!(
        peak,
        (64 << 10) + (96 << 10),
        "replace peak must include both old (64 KiB) and new (96 KiB) files together"
    );
    assert_eq!(footprint.bytes(), 96 << 10);
}

/// board 14993 (AC #2): an ephemeral cell with many small extents grows `local-checkpoint` well
/// past `RESERVE_PER_STORE`; rewriting it whole through `Dir::replace` stays within its footprint
/// reserve both when accumulating uncovered segments and when rewriting an already-large table.
#[tokio::test(flavor = "multi_thread")]
async fn ephemeral_checkpoint_rewrite_with_many_small_extents_stays_within_reserve() {
    let dir = MemDir::new();
    let cell = new_cell(&dir, Kept::Ephemeral);
    let footprint = dir.footprint();

    // Write 7,000 distinct 4 KiB extents with high-entropy sequence numbers so the compressed
    // `local-checkpoint` table exceeds `RESERVE_PER_STORE` (64 KiB).
    let mut count = 1u64;
    let next_seq = |n: u64| n.wrapping_mul(0x9e37_79b9_7f4a_7c15) & 0x7fff_ffff_ffff_ffff;
    for batch in 0..14 {
        for _ in 0..500 {
            let seq = next_seq(count);
            let block = [count as u8; BLOCK as usize];
            cell.write(ExtentId::new(CELL.id, seq), 0, &block).await.unwrap();
            count += 1;
            if count.is_multiple_of(64) {
                cell.commit(None).await.unwrap();
            }
        }
        cell.commit(None).await.unwrap();
        cell.close_segment().unwrap();
        cell.commit(None).await.unwrap();
        cell.wait_framed().await.unwrap();
        cell.flush().await.unwrap();
        // Raw files are gone (`unframed == 0`, `open == 0`), leaving only the checkpoint rewrite.
        let reserved = footprint.reserved();
        let grew = drain(&cell, &dir).await;
        assert!(
            grew <= reserved,
            "batch {batch}: checkpoint rewrite peak grew {grew} > reserved {reserved}"
        );
    }

    // One more small commit + checkpoint rewrites the already-large (> 64 KiB) table whole while
    // both old and new files exist on disk: peak must exceed RESERVE_PER_STORE and stay within
    // reserve.
    cell.write(ExtentId::new(CELL.id, next_seq(count)), 0, &[0x5a; BLOCK as usize]).await.unwrap();
    cell.commit(None).await.unwrap();
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    cell.wait_framed().await.unwrap();
    cell.flush().await.unwrap();
    let reserved = footprint.reserved();
    let grew = drain(&cell, &dir).await;
    assert!(
        grew > bucket_cell::host_disk::RESERVE_PER_STORE,
        "expected large table rewrite peak ({grew}) to exceed RESERVE_PER_STORE ({})",
        bucket_cell::host_disk::RESERVE_PER_STORE,
    );
    assert!(grew <= reserved, "final large checkpoint rewrite grew {grew} > reserved {reserved}");
}
