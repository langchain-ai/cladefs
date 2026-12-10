// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The cell's behaviour, in memory and in a directory of the host's.

mod common;

use base32_id::Padded;
#[allow(unused_imports)]
use bucket_cell::layout::Keys as _;
use common::noise;
use extent_device::{ExtentId, SealedExtent};
use local_cell::{
    Description, Dir, HostDir, LocalCell, MemDir, Opening, Options, SpentExtent, TooLong,
};
use std::sync::Arc;

const BLOCK: usize = 4096;
const CELL: bucket_cell::layout::CellId = bucket_cell::layout::test_cell(7);
/// The most bytes an extent holds: doc-4's `max_extent`, the cell's default.
const MAX_EXTENT: u64 = 64 << 20;

/// Small segments and large extents, so that tests make several of each.
const OPTIONS: Options = Options {
    max_extent: MAX_EXTENT,
    segment_size: 64 << 10,
    segment_age: std::time::Duration::from_secs(3600),
    large_extent: 32 << 10,
    open_files: 2,
    held_most: 256 << 10,
};

fn extent(sequence: u64) -> ExtentId {
    ExtentId::new(CELL.id, sequence)
}

/// The cell's directory of `kind` (`segments`, `extents`, `index`).
fn of(kind: &str, cell: u64) -> String {
    format!("{kind}/{}", Padded(cell))
}

/// Bytes each their offset modulo 251, from `offset`, plus `seed`.
fn pattern(seed: u8, offset: usize, len: usize) -> Vec<u8> {
    (offset..offset + len).map(|i| (i % 251) as u8 ^ seed).collect()
}

fn create<D: Dir>(dir: D, capacity: u64) -> LocalCell<D> {
    let description = Description { block_size: BLOCK as u32, capacity, cell: CELL };
    host_fs::may_block(|| LocalCell::create(dir, description, OPTIONS).unwrap())
}

fn read<D: Dir>(cell: &LocalCell<D>, extent: ExtentId, offset: u64, len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    host_fs::may_block(|| cell.read(extent, offset, &mut data).unwrap());
    data
}

fn error_is<E: std::error::Error + PartialEq + Send + Sync + 'static>(
    result: Result<(), anyhow::Error>,
    expected: E,
) {
    let error = result.expect_err("succeeded");
    assert_eq!(error.downcast_ref::<E>(), Some(&expected), "{error:?}");
}

/// Board 2762: no cell writes an extent of the last sequence, past which no next sequence is: a
/// write of one is refused, its next sequence as it was, and the cell goes on. Written, it wrapped
/// the next sequence to 0 (release) or panicked under the state lock (checked builds).
#[tokio::test(flavor = "multi_thread")]
async fn extents_of_the_last_sequence_are_refused() {
    let cell = create(MemDir::new(), 1 << 20);
    cell.write(extent(1), 0, &[1; BLOCK]).await.unwrap();
    let last = extent(u64::MAX);
    error_is(cell.write(last, 0, &[2; BLOCK]).await, local_cell::LastSequence(last));
    assert_eq!(cell.info().unwrap().next_sequence, 2);
    cell.commit(None).await.unwrap();
    assert_eq!(read(&cell, extent(1), 0, BLOCK), [1; BLOCK]);
}

/// cladefs: an extent freed once sealed is written no more, nor opened, though the cell holds it
/// no longer, nor once it opens again, from its deltas or its checkpoint: forks and caches
/// that hold it by its ID would take another's data for it (TASK-79.6). One freed while open,
/// which nothing but its writer saw, may be written again; and one never written, though below
/// the cell's next sequence number, as Fxfs's journal writes the tail it minted ahead in an
/// earlier mount.
#[tokio::test(flavor = "multi_thread")]
async fn freed_extents_are_written_no_more() {
    let dir = MemDir::new();
    let cell = create(dir.clone(), 1 << 20);
    cell.write(extent(1), 0, &[1; BLOCK]).await.unwrap();
    cell.write(extent(2), 0, &[2; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    cell.free(extent(1)).unwrap();
    error_is(cell.write(extent(1), 0, &[3; BLOCK]).await, SpentExtent(extent(1)));
    cell.commit(None).await.unwrap();
    error_is(cell.write(extent(1), 0, &[3; BLOCK]).await, SpentExtent(extent(1)));
    error_is(cell.write(extent(2), 0, &[3; BLOCK]).await, SealedExtent(extent(2)));

    cell.write(extent(4), 0, &[4; BLOCK]).await.unwrap();
    cell.free(extent(4)).unwrap();
    cell.write(extent(4), 0, &[5; BLOCK]).await.unwrap();
    cell.write(extent(5), 0, &[5; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();

    // From its deltas; then from the checkpoint that opening wrote.
    let cell = reopened(cell, &dir);
    error_is(cell.write(extent(1), 0, &[6; BLOCK]).await, SpentExtent(extent(1)));
    cell.free(extent(2)).unwrap();
    cell.commit(None).await.unwrap();
    let cell = reopened(cell, &dir);
    for sequence in [1, 2] {
        error_is(cell.write(extent(sequence), 0, &[6; BLOCK]).await, SpentExtent(extent(sequence)));
    }
    cell.write(extent(3), 0, &[7; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    assert_eq!(read(&cell, extent(3), 0, BLOCK), [7; BLOCK]);
    assert_eq!(read(&cell, extent(4), 0, BLOCK), [5; BLOCK]);
}

/// cladefs: `cell` once the segments its commits closed are framed, and the raw files and logs of
/// those whose commits are durable are gone: as a flush after their framings leaves it, none of
/// which a flush waits for (TASK-165.9).
async fn settled<D: Dir>(cell: &LocalCell<D>) {
    cell.wait_framed().await.unwrap();
    cell.flush().await.unwrap();
}

/// cladefs: a commit framing a large extent in place, its raw file renamed from one directory to
/// another (TASK-310), stopped after each of its operations, as by a crash: the cell opens, the
/// extent a commit before framed in place reading as written, and the commit's extent reading as
/// written exactly if the commit is durable.
#[tokio::test(flavor = "multi_thread")]
async fn extents_framed_in_place_survive_crashes_framing_them() {
    let len = 3 * OPTIONS.large_extent as usize + BLOCK;
    let (first, second) = (noise(1, len), noise(2, len));
    for operations in 0.. {
        let dir = MemDir::serial();
        let cell = create(dir.clone(), 4 << 20);
        cell.write(extent(1), 0, &first).await.unwrap();
        cell.commit(None).await.unwrap();
        cell.write(extent(2), 0, &second).await.unwrap();
        dir.fail_after(Some(operations));
        let committed = cell.commit(None).await;
        dir.fail_after(None);
        for seed in 0..4 {
            let reopened = LocalCell::open(dir.crash(seed), OPTIONS);
            let reopened = reopened.unwrap_or_else(|error| {
                panic!("stopped after {operations} operations, seed {seed}: {error:#}")
            });
            let at = format!("stopped after {operations} operations, seed {seed}");
            assert!(read(&reopened, extent(1), 0, len) == first, "{at}: extent 1");
            let mut read = vec![0; len];
            let intact = reopened.read(extent(2), 0, &mut read).is_ok() && read == second;
            assert_eq!(
                reopened.last_commit().unwrap() == 2,
                intact,
                "{at}: extent 2, durable or not"
            );
        }
        drop(cell);
        if committed.is_ok() {
            break;
        }
    }
}

/// cladefs: a commit closing segments filled since the commit before, sealing in them what is one
/// run there, each framed in place, none of its parts compressing, its raw file linked as its
/// framed file (TASK-310, TASK-92.41), stopped after each of its operations, as by a crash: the
/// cell opens, what the commit before made reading as written, and what the commit made reading
/// as written exactly if the commit is durable.
#[tokio::test(flavor = "multi_thread")]
async fn segments_framed_in_place_survive_crashes_framing_them() {
    let options = Options { max_extent: OPTIONS.segment_size, ..OPTIONS };
    let (extents, len) = (3 * OPTIONS.segment_size as usize / (2 * BLOCK), 2 * BLOCK);
    let first = noise(1, BLOCK);
    for operations in 0.. {
        let dir = MemDir::serial();
        let description = Description { block_size: BLOCK as u32, capacity: 4 << 20, cell: CELL };
        let cell = LocalCell::create(dir.clone(), description, options).unwrap();
        cell.write(extent(1), 0, &first).await.unwrap();
        cell.commit(None).await.unwrap();
        for sequence in 2..=extents as u64 {
            cell.write(extent(sequence), 0, &noise(sequence, len)).await.unwrap();
        }
        let framed = local_cell::segments_framed_in_place();
        dir.fail_after(Some(operations));
        cell.close_segment().unwrap();
        let committed = cell.commit(None).await;
        dir.fail_after(None);
        for seed in 0..4 {
            let reopened = LocalCell::open(dir.crash(seed), options);
            let reopened = reopened.unwrap_or_else(|error| {
                panic!("stopped after {operations} operations, seed {seed}: {error:#}")
            });
            let at = format!("stopped after {operations} operations, seed {seed}");
            assert!(read(&reopened, extent(1), 0, BLOCK) == first, "{at}: extent 1");
            let durable = reopened.last_commit().unwrap() == 2;
            for sequence in 2..=extents as u64 {
                let mut read = vec![0; len];
                let intact = reopened.read(extent(sequence), 0, &mut read).is_ok()
                    && read == noise(sequence, len);
                assert_eq!(durable, intact, "{at}: extent {sequence}, durable or not");
            }
        }
        drop(cell);
        if committed.is_ok() {
            assert!(local_cell::segments_framed_in_place() > framed, "none framed in place");
            break;
        }
    }
}

/// cladefs: segments one commit closes, framed one after another, then made durable together, their
/// framed files synced, then their directory, once
/// (`segments::make_durable`, TASK-310), stopped after each of the commit's operations, as by a
/// crash, which may keep any of the framed files whole and any torn, a later one's whole and an
/// earlier one's not: the cell opens, what the commit before made reading as written, and what
/// the commit made reading as written exactly if it is durable: an opening taking the last's
/// footer, whole, the commit's record, though a crash lost the first's, which it closed again
/// without the commit, whose record its log lacked, read the commit with its runs there lost; and
/// one taking a framed file whose raw file's entry was never durable, a crash keeping its entry,
/// as unchecked, read it torn (`wal::recover`, `Segments::unsynced_entries`). Whole, the
/// commit made its segments durable together, at once.
#[tokio::test(flavor = "multi_thread")]
async fn segments_made_durable_together_survive_crashes_making_them_durable() {
    let options = Options { max_extent: OPTIONS.segment_size, ..OPTIONS };
    let len = 2 * BLOCK;
    let per_segment = OPTIONS.segment_size as usize / len;
    // Six segments' worth, of bytes that compress: framed in copies of a few blocks each, which a
    // crash keeps whole, or not, as often (`MemDir::crash`), where a segment framed in place, a
    // segment's data unsynced, it never keeps whole (segments_framed_in_place_survive_...'s).
    let extents = 6 * per_segment as u64;
    let data = |sequence: u64| pattern(sequence as u8, 0, len);
    let first = noise(1, BLOCK);
    for operations in 0.. {
        let dir = MemDir::serial();
        let description = Description { block_size: BLOCK as u32, capacity: 4 << 20, cell: CELL };
        let cell = LocalCell::create(dir.clone(), description, options).unwrap();
        cell.write(extent(1), 0, &first).await.unwrap();
        cell.commit(None).await.unwrap();
        for sequence in 2..2 + extents {
            cell.write(extent(sequence), 0, &data(sequence)).await.unwrap();
        }
        let before = local_cell::timings();
        dir.fail_after(Some(operations));
        cell.close_segment().unwrap();
        let committed = cell.commit(None).await;
        dir.fail_after(None);
        for seed in 0..16 {
            let reopened = LocalCell::open(dir.crash(seed), options);
            let reopened = reopened.unwrap_or_else(|error| {
                panic!("stopped after {operations} operations, seed {seed}: {error:#}")
            });
            let at = format!("stopped after {operations} operations, seed {seed}");
            assert!(read(&reopened, extent(1), 0, BLOCK) == first, "{at}: extent 1");
            let durable = reopened.last_commit().unwrap() == 2;
            for sequence in 2..2 + extents {
                let mut read = vec![0; len];
                let intact =
                    reopened.read(extent(sequence), 0, &mut read).is_ok() && read == data(sequence);
                assert_eq!(durable, intact, "{at}: extent {sequence}, durable or not");
            }
        }
        drop(cell);
        if committed.is_ok() {
            let after = local_cell::timings();
            let batches = after.durable.count - before.durable.count;
            let segments = after.durable_segments - before.durable_segments;
            assert_eq!(batches, 1, "the commit's segments made durable apart");
            // Three filled, a segment and an extent each, then the open one.
            assert_eq!(segments, 4, "segments made durable");
            break;
        }
    }
}

/// cladefs: board 11709 (hotbed review 165): a spanning commit that closes multiple segments in a
/// single `make_durable` batch when NONE of those segments have durable log files yet recovers
/// cleanly across a crash after every filesystem operation inside that batch (`fail_after`),
/// verifying the intra-batch `SEGMENTS` directory sync + barrier between renames.
#[tokio::test(flavor = "multi_thread")]
async fn unlogged_multi_segment_batches_recover_across_crashes() {
    let options = Options { max_extent: OPTIONS.segment_size, ..OPTIONS };
    let len = 2 * BLOCK;
    let per_segment = OPTIONS.segment_size as usize / len;
    // Six segments' worth (`segment_limit() = 2 * segment_size`, so 3 filled + 1 open = 4
    // segments) of compressible extents written BEFORE any commit or flush, so zero segment log
    // files exist when the spanning commit closes and frames them in one batch.
    let extents = 6 * per_segment as u64;
    let data = |sequence: u64| pattern(sequence as u8, 0, len);
    for operations in 0.. {
        let dir = MemDir::serial();
        let description = Description { block_size: BLOCK as u32, capacity: 4 << 20, cell: CELL };
        let cell = LocalCell::create(dir.clone(), description, options).unwrap();
        for sequence in 1..=extents {
            cell.write(extent(sequence), 0, &data(sequence)).await.unwrap();
        }
        assert!(
            dir.list(&of("logs", CELL.id)).unwrap().is_empty(),
            "all closed segments must be unlogged before the spanning commit"
        );
        let before = local_cell::timings();
        dir.fail_after(Some(operations));
        cell.close_segment().unwrap();
        let committed = cell.commit(None).await;
        dir.fail_after(None);
        for seed in 0..16 {
            let reopened = LocalCell::open(dir.crash(seed), options).unwrap_or_else(|error| {
                panic!("stopped after {operations} operations, seed {seed}: {error:#}")
            });
            let at = format!("stopped after {operations} operations, seed {seed}");
            let durable = reopened.last_commit().unwrap() == 1;
            assert!(
                reopened.last_commit().unwrap() <= 1,
                "{at}: unexpected commit {}",
                reopened.last_commit().unwrap()
            );
            for sequence in 1..=extents {
                let mut buf = vec![0; len];
                let intact =
                    reopened.read(extent(sequence), 0, &mut buf).is_ok() && buf == data(sequence);
                assert_eq!(durable, intact, "{at}: extent {sequence}, durable or not");
            }
        }
        drop(cell);
        if committed.is_ok() {
            let after = local_cell::timings();
            let batches = after.durable.count - before.durable.count;
            let segments = after.durable_segments - before.durable_segments;
            assert_eq!(batches, 1, "all unlogged segments must enter one make_durable batch");
            assert!(segments >= 3, "expected multi-segment unlogged batch, got {segments}");
            break;
        }
    }
}

/// The host's page size.
#[cfg(target_os = "linux")]
fn page_size() -> usize {
    // SAFETY: Reads a configuration value.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// The pages of the file at `path` that the host's page cache holds.
#[cfg(target_os = "linux")]
fn cached_pages(path: &std::path::Path) -> usize {
    use std::os::fd::AsRawFd as _;
    let file = std::fs::File::open(path).unwrap();
    let len = file.metadata().unwrap().len() as usize;
    assert_ne!(len, 0, "{} holds nothing", path.display());
    let (prot, flags) = (libc::PROT_READ, libc::MAP_SHARED);
    // SAFETY: Maps the file, unread, to ask the kernel which of its pages it caches, into a byte
    // for each, and unmaps it.
    unsafe {
        let addr = libc::mmap(std::ptr::null_mut(), len, prot, flags, file.as_raw_fd(), 0);
        assert_ne!(addr, libc::MAP_FAILED, "{}", std::io::Error::last_os_error());
        let mut cached = vec![0u8; len.div_ceil(page_size())];
        assert_eq!(libc::mincore(addr, len, cached.as_mut_ptr()), 0);
        libc::munmap(addr, len);
        cached.iter().filter(|page| **page & 1 == 1).count()
    }
}

/// cladefs: on Linux, no file of a cell's holds pages in the host's page cache, its writes and its
/// reads going around it (`O_DIRECT`), what is held held in the process's own page cache
/// (`local_cell::pages`, TASK-433): the open segment's raw file as durable commits write it, its
/// log, and the segment's framed file once framed. Until TASK-433 the raw file's pages stayed in
/// the host's page cache through durable commits (TASK-92.23), which this tested.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn cell_files_hold_no_pages_in_the_hosts_page_cache() {
    let temp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let cell = create(host_fs::may_block(|| HostDir::new(temp.path()).unwrap()), 64 << 20);
    for sequence in 1..=8 {
        cell.write(extent(sequence), 0, &pattern(sequence as u8, 0, BLOCK)).await.unwrap();
        cell.commit(None).await.unwrap();
    }
    // Written back, so that the files hold what was written, written around the host's cache.
    host_fs::may_block(|| local_cell::pages::shared().write_back_all()).unwrap();
    let path = |kind| temp.path().join(of(kind, CELL.id)).join(Padded(0).to_string());
    assert_eq!(cached_pages(&path("open-segments")), 0, "the open segment's pages cached");
    assert_eq!(cached_pages(&path("logs")), 0, "the open segment's log's pages cached");
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    settled(&cell).await;
    assert_eq!(cached_pages(&path("segments")), 0, "the framed segment's pages cached");
}

/// The cell, reopened from `dir` once `cell` is gone: what it made durable.
fn reopened(cell: LocalCell<MemDir>, dir: &MemDir) -> LocalCell<MemDir> {
    drop(cell);
    LocalCell::open(dir.clone(), OPTIONS).unwrap()
}

/// Zero bytes are no write.
#[tokio::test(flavor = "multi_thread")]
async fn zero_byte_writes_are_refused() {
    let cell = create(MemDir::new(), 1 << 20);
    assert!(cell.write(extent(1), 0, &[]).await.is_err());
}

/// A write, or a read, ends within the most bytes an extent holds, doc-4's `max_extent`: one past
/// it, or so far that its end wraps, fails, and makes no extent, which its seal and its uploader
/// would hold whole in memory, however long the guest made it (TASK-79.2).
#[tokio::test(flavor = "multi_thread")]
async fn io_ends_within_the_most_an_extent_holds() {
    let cell = create(MemDir::new(), 1 << 40);
    let refused = |result: Result<(), anyhow::Error>| result.expect_err("succeeded").to_string();
    let past = refused(cell.write(extent(1), MAX_EXTENT, &[1; BLOCK]).await);
    assert_eq!(past, format!("{BLOCK} bytes at {MAX_EXTENT}: past the most an extent holds"));
    let too_long = TooLong { offset: MAX_EXTENT, len: BLOCK as u64 };
    error_is(cell.write(extent(1), MAX_EXTENT, &[1; BLOCK]).await, too_long);
    // Its end past the largest offset.
    let wrapping = u64::MAX - (BLOCK as u64 - 1);
    let wrapped = refused(cell.write(extent(1), wrapping, &[1; 2 * BLOCK]).await);
    let expected = format!("{} bytes at {wrapping}: past the most an extent holds", 2 * BLOCK);
    assert_eq!(wrapped, expected);
    assert_eq!(refused(cell.read(extent(1), wrapping, &mut [0; 2 * BLOCK])), expected);
    assert_eq!(cell.extents().unwrap(), []);
    // To its end, the most.
    cell.write(extent(1), MAX_EXTENT - BLOCK as u64, &[1; BLOCK]).await.unwrap();
    assert_eq!(cell.extents().unwrap(), [(extent(1), MAX_EXTENT)]);
}

/// A commit that fails part way, which leaves the cell's state ahead of its files, fails the cell:
/// it does nothing more, though its file system works again. Here the file system fails the
/// commit's first change to it: the creation of the next open segment's file as the commit closes
/// the last. cladefs: not that of the index file a checkpoint begins, which the commit's flush
/// makes (`checkpoints_failing_in_their_flushes_fail_the_cell`, TASK-92.56). Nor a seal's copy of
/// an extent written in two writes, its second block first, which are not one run: the copy lands
/// in the cell's page cache, the file system untouched, and the flush after fails (TASK-433).
#[tokio::test(flavor = "multi_thread")]
async fn commits_failing_part_way_fail_the_cell() {
    let created = || {
        let dir = MemDir::new();
        let description = Description { block_size: BLOCK as u32, capacity: 1 << 20, cell: CELL };
        let cell = LocalCell::create(dir.clone(), description, OPTIONS).unwrap();
        (dir, cell)
    };
    let sealing = async || {
        let (dir, cell) = created();
        cell.write(extent(1), BLOCK as u64, &[2; BLOCK]).await.unwrap();
        cell.write(extent(1), 0, &[1; BLOCK]).await.unwrap();
        (dir, cell)
    };
    let closing = || {
        let (dir, cell) = created();
        cell.close_segment().unwrap();
        (dir, cell)
    };
    let failure = |result: Result<(), anyhow::Error>| result.unwrap_err().to_string();
    let (dir, cell) = sealing().await;
    dir.fail_after(Some(0));
    cell.commit_ordered(None).await.unwrap();
    assert_eq!(failure(cell.flush().await), "committing the extent store");
    for budget in [Some(0), None] {
        dir.fail_after(budget);
        let failed = "the extent store failed: committing the extent store: appending commits' \
                      records: the file system crashed";
        assert_eq!(failure(cell.commit(None).await), failed);
        assert_eq!(failure(cell.read(extent(1), 0, &mut [0; BLOCK])), failed);
    }
    for (dir, cell) in [closing()] {
        dir.fail_after(Some(0));
        let failed = cell.commit_ordered(None).await.unwrap_err();
        assert_eq!(failed.to_string(), "committing the extent store");
        for budget in [Some(0), None] {
            dir.fail_after(budget);
            // cladefs: saying why (TASK-165.9).
            let failed = "the extent store failed: the file system crashed";
            assert_eq!(failure(cell.commit(None).await), failed);
            assert_eq!(failure(cell.read(extent(1), 0, &mut [0; BLOCK])), failed);
            assert_eq!(failure(cell.last_commit().map(drop)), failed);
        }
    }
}

/// cladefs: an ordered commit's record waits for its flush, which appends it to the open segment's
/// log: a crash before leaves the cell as of the commit before; its flush failing fails the
/// cell, as a flush failing does, its state ahead of its files (TASK-165.9).
#[tokio::test(flavor = "multi_thread")]
async fn logs_failing_in_their_flushes_fail_the_cell() {
    let dir = MemDir::new();
    let cell = create(dir.clone(), 1 << 20);
    cell.commit_ordered(Some(b"ordered")).await.unwrap();
    assert_eq!(LocalCell::open(dir.crash(0), OPTIONS).unwrap().last_commit().unwrap(), 0);
    dir.fail_after(Some(0));
    let failure = |result: Result<(), anyhow::Error>| result.unwrap_err().to_string();
    assert_eq!(failure(cell.flush().await), "committing the extent store");
    dir.fail_after(None);
    let failed = "the extent store failed: committing the extent store: appending commits' \
                  records: the file system crashed";
    assert_eq!(failure(cell.commit(None).await), failed);
    assert_eq!(failure(cell.flush().await), failed);
}

/// TASK-295: a write-ahead log dropped, as `cladefsctl take` drops one another writer's commits
/// moved the cell on from, stays dropped whatever a crash after it keeps: the cell is
/// what it committed since, and none of the log's.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_log_stays_dropped_through_a_crash() {
    for seed in 0..64 {
        let dir = MemDir::new();
        let cell = create(dir.clone(), 64 << 20);
        for sequence in 1..=2 {
            cell.write(extent(sequence), 0, &pattern(sequence as u8, 0, BLOCK)).await.unwrap();
            cell.close_segment().unwrap();
            cell.commit(None).await.unwrap();
        }
        drop(cell);
        let mut recovering = LocalCell::recover(dir.clone()).unwrap();
        recovering.drop_wal().unwrap();
        // Its commit in its open segment: no segment framed since, whose directory's sync would
        // make the drop's removals durable too.
        let cell = recovering.open(OPTIONS, Opening::new(CELL)).unwrap();
        cell.write(extent(3), 0, &pattern(3, 0, BLOCK)).await.unwrap();
        cell.commit(None).await.unwrap();
        let crashed = dir.crash(seed);
        drop(cell);
        let reopened = LocalCell::open(crashed, OPTIONS).unwrap();
        assert_eq!(reopened.extents().unwrap(), [(extent(3), BLOCK as u64)], "seed {seed}");
    }
}

/// TASK-359: a cell whose directory is on another filesystem than the host's cache is refused
/// as it opens: what the bucket acknowledged goes into the cache by renames, which can't cross
/// filesystems, and every read of it would go to the bucket. On Linux, /dev/shm (tmpfs) and the
/// target directory (on disk) are two.
#[cfg(target_os = "linux")]
#[test]
fn cells_elsewhere_than_the_hosts_cache_are_refused() {
    use std::os::unix::fs::MetadataExt as _;
    let cached = tempfile::tempdir_in("/dev/shm").unwrap();
    let temp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let device = |path: &std::path::Path| std::fs::metadata(path).unwrap().dev();
    assert_ne!(device(cached.path()), device(temp.path()), "two filesystems");
    let cache = Arc::new(bucket_cell::cache::Cache::open(cached.path(), 1 << 20).unwrap());
    let cache_dir = cache.dir().to_owned();
    let dir = HostDir::new(temp.path()).unwrap();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 20, cell: CELL };
    LocalCell::make(&dir, description, None, None).unwrap();
    let opening = Opening { cache: Some(cache), ..Opening::new(CELL) };
    let refused = LocalCell::recover_unmade(dir).unwrap().open(OPTIONS, opening).err().unwrap();
    assert_eq!(
        refused.to_string(),
        format!(
            "the cell is on another filesystem than the host's cache at {}: the cell's \
             segments go into the cache by renaming them",
            cache_dir.display()
        )
    );
}

/// Backing directory wrapper over [`local_cell::MemDisk`] that injects a transient `StorageFull`
/// error on `write_at` for configured paths while `fail_write` is armed.
#[derive(Clone)]
struct FailPathWriteDir {
    disk: local_cell::MemDisk,
    targets: Arc<Vec<String>>,
    fail_write: Arc<std::sync::atomic::AtomicBool>,
    failed_writes: Arc<std::sync::atomic::AtomicUsize>,
}

struct FailPathWriteFile {
    file: local_cell::MemDiskFile,
    fail: bool,
    fail_write: Arc<std::sync::atomic::AtomicBool>,
    failed_writes: Arc<std::sync::atomic::AtomicUsize>,
}

impl FailPathWriteDir {
    fn new(target: String) -> Self {
        Self::new_many(vec![target])
    }

    fn new_many(targets: Vec<String>) -> Self {
        Self {
            disk: local_cell::MemDisk::new(),
            targets: Arc::new(targets),
            fail_write: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            failed_writes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    fn wrap(&self, path: &str, file: local_cell::MemDiskFile) -> FailPathWriteFile {
        FailPathWriteFile {
            file,
            fail: self.targets.iter().any(|target| target == path),
            fail_write: Arc::clone(&self.fail_write),
            failed_writes: Arc::clone(&self.failed_writes),
        }
    }
}

impl local_cell::File for FailPathWriteFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
        self.file.read_at(buf, offset)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> std::io::Result<()> {
        if self.fail && self.fail_write.load(std::sync::atomic::Ordering::Acquire) {
            self.failed_writes.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            return Err(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "injected transient ENOSPC on backing write-back",
            ));
        }
        self.file.write_at(buf, offset)
    }

    fn size(&self) -> std::io::Result<u64> {
        self.file.size()
    }

    fn sync(&self) -> std::io::Result<()> {
        self.file.sync()
    }
}

impl Dir for FailPathWriteDir {
    type File = FailPathWriteFile;

    fn create(&self, path: &str, data: bool) -> std::io::Result<Self::File> {
        Ok(self.wrap(path, self.disk.create(path, data)?))
    }

    fn open(&self, path: &str, data: bool) -> std::io::Result<Self::File> {
        Ok(self.wrap(path, self.disk.open(path, data)?))
    }

    fn remove(&self, path: &str) -> std::io::Result<()> {
        self.disk.remove(path)
    }

    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.disk.rename(from, to)
    }

    fn link(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.disk.link(from, to)
    }

    fn replace(&self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        self.disk.replace(path, bytes)
    }

    fn create_dir(&self, path: &str) -> std::io::Result<()> {
        self.disk.create_dir(path)
    }

    fn list(&self, path: &str) -> std::io::Result<Vec<String>> {
        self.disk.list(path)
    }

    fn sync_dir(&self, path: &str) -> std::io::Result<()> {
        self.disk.sync_dir(path)
    }

    fn barrier(&self) -> std::io::Result<()> {
        self.disk.barrier()
    }
}

/// When `Segments::fill` evicts an unsynced full segment's raw handle past `FULL_OPEN_LIMIT`
/// (board 12887), `Cached::drop` calls `Shared::closed()`, which swallows write-back errors and
/// discards the segment's dirty pages from memory. `Syncs::sync_files` then reopens the empty
/// backing file by path, `sync()` succeeds, and `commit()` returns `Ok(())` while framing all
/// zeros into the committed segment.
#[tokio::test(flavor = "multi_thread")]
async fn evicted_segment_writeback_failure_does_not_silently_corrupt_committed_extent() {
    let seg0_path = format!("{}/0000000000000", of("open-segments", CELL.id));
    let backing = FailPathWriteDir::new(seg0_path);
    let cache =
        local_cell::pages::PageCache::without_flusher(local_cell::pages::Options::default());
    let dir = local_cell::CachedDir::over(backing.clone(), cache);
    // segment_limit() = segment_size + max_extent = 8 KiB (2 blocks per segment).
    let options = Options {
        max_extent: BLOCK as u64,
        segment_size: BLOCK as u64,
        large_extent: 32 << 10,
        open_files: 2,
        ..OPTIONS
    };
    let description = Description { block_size: BLOCK as u32, capacity: 64 << 20, cell: CELL };
    let cell = LocalCell::create(dir, description, options).unwrap();

    // Fill segments 0 and 1, and fill segment 2 up to segment_limit() without committing yet.
    for seq in 1..=6u64 {
        cell.write(extent(seq), 0, &pattern(seq as u8, 0, BLOCK)).await.unwrap();
    }

    // Arm transient ENOSPC on segment 0's raw file right before the write that fills segment 2
    // (making `full.len() == 3 > FULL_OPEN_LIMIT == 2`) and evicts segment 0's raw handle.
    backing.fail_write.store(true, std::sync::atomic::Ordering::Release);
    cell.write(extent(7), 0, &pattern(7, 0, BLOCK)).await.unwrap();
    backing.fail_write.store(false, std::sync::atomic::Ordering::Release);
    assert!(
        backing.failed_writes.load(std::sync::atomic::Ordering::Acquire) > 0,
        "segment 0 eviction must trigger backing write-back failure"
    );

    // Either commit must report the failure, or every committed extent must read back intact.
    if cell.commit(None).await.is_ok() {
        assert_eq!(
            read(&cell, extent(1), 0, BLOCK),
            pattern(1, 0, BLOCK),
            "commit succeeded after evicted segment write-back failure, but extent 1 is silently corrupted"
        );
    }
}

/// Companion reproducer for the `OwnFiles::sealed` LRU eviction path (board 12887): when a single
/// commit seals more large extents than `Options::open_files`, `OwnFiles::open` evicts earlier
/// unsynced framed own-extent handles while `OwnFiles::unsynced` holds only `Weak<F>`. If
/// `Shared::closed()` hits a transient write-back error, dirty pages are discarded, `Syncs` syncs
/// the 0-byte backing file with `Ok(())`, and `commit()` succeeds with a permanently lost extent.
#[tokio::test(flavor = "multi_thread")]
async fn evicted_own_extent_writeback_failure_does_not_silently_commit_empty_file() {
    let ext1_path = format!("{}/0000000000001", of("extents", CELL.id));
    let backing = FailPathWriteDir::new(ext1_path);
    let cache =
        local_cell::pages::PageCache::without_flusher(local_cell::pages::Options::default());
    let dir = local_cell::CachedDir::over(backing.clone(), cache);
    let options = Options { large_extent: BLOCK as u64, open_files: 1, ..OPTIONS };
    let description = Description { block_size: BLOCK as u32, capacity: 64 << 20, cell: CELL };
    let cell = LocalCell::create(dir, description, options).unwrap();

    // Two compressible large extents sealed in one commit; `open_files == 1` evicts extent 1's
    // framed file handle as soon as extent 2 is sealed, before `flush()` runs `Syncs`.
    let ext1_data = vec![0x5Au8; 2 * BLOCK];
    let ext2_data = vec![0x6Bu8; 2 * BLOCK];
    cell.write(extent(1), 0, &ext1_data).await.unwrap();
    cell.write(extent(2), 0, &ext2_data).await.unwrap();

    backing.fail_write.store(true, std::sync::atomic::Ordering::Release);
    let committed = cell.commit(None).await;
    backing.fail_write.store(false, std::sync::atomic::Ordering::Release);
    assert!(
        backing.failed_writes.load(std::sync::atomic::Ordering::Acquire) > 0,
        "own-extent LRU eviction must trigger backing write-back failure"
    );

    if committed.is_ok() {
        let mut got = vec![0u8; 2 * BLOCK];
        cell.read(extent(1), 0, &mut got).expect(
            "commit succeeded after evicted own-extent write-back failure, but extent 1 is unreadable",
        );
        assert_eq!(got, ext1_data);
    }
}

/// Directory wrapper over [`MemDir`] that pauses deterministically inside `Dir::settle()` when
/// armed, letting a test interleave a concurrent `commit_ordered()` between `LocalCell::close`'s
/// `flush_locked` and `standing.close()`.
#[derive(Clone)]
struct PauseSettleDir {
    dir: MemDir,
    pause: Arc<std::sync::atomic::AtomicBool>,
    entered: Arc<std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>>,
    resume: Arc<std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
}

impl Dir for PauseSettleDir {
    type File = <MemDir as Dir>::File;

    fn create(&self, path: &str, data: bool) -> std::io::Result<Self::File> {
        self.dir.create(path, data)
    }

    fn open(&self, path: &str, data: bool) -> std::io::Result<Self::File> {
        self.dir.open(path, data)
    }

    fn remove(&self, path: &str) -> std::io::Result<()> {
        self.dir.remove(path)
    }

    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.dir.rename(from, to)
    }

    fn link(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.dir.link(from, to)
    }

    fn replace(&self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        self.dir.replace(path, bytes)
    }

    fn create_dir(&self, path: &str) -> std::io::Result<()> {
        self.dir.create_dir(path)
    }

    fn list(&self, path: &str) -> std::io::Result<Vec<String>> {
        self.dir.list(path)
    }

    fn sync_dir(&self, path: &str) -> std::io::Result<()> {
        self.dir.sync_dir(path)
    }

    fn barrier(&self) -> std::io::Result<()> {
        self.dir.barrier()
    }

    fn settle(&self) -> std::io::Result<()> {
        if self.pause.swap(false, std::sync::atomic::Ordering::AcqRel) {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.resume.lock().unwrap().take() {
                let _ = rx.recv();
            }
        }
        self.dir.settle()
    }

    fn take(&self) -> std::io::Result<()> {
        self.dir.take()
    }

    fn let_go(&self) {
        self.dir.let_go();
    }

    fn claim(&self) -> std::io::Result<()> {
        self.dir.claim()
    }

    fn closing(&self) {
        self.dir.closing();
    }

    fn unclaim(&self) {
        self.dir.unclaim();
    }
}

/// `LocalCell::close` flushes pending commits and drops `self.flushing` before calling
/// `self.dir.settle()`, `checkpoint`, `wait_framed`, and `standing.close()`. A concurrent
/// `commit_ordered` arriving in that window succeeds (`Ok(())`), yet `close()` never flushes it
/// before releasing the directory claim and returning `Ok(())` — silently losing the acknowledged
/// commit on reopen (and leaving it pending for `Drop` to flush without holding the claim).
#[tokio::test(flavor = "multi_thread")]
async fn close_does_not_lose_concurrent_commit_ordered() {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let mem = MemDir::new();
    let dir = PauseSettleDir {
        dir: mem.clone(),
        pause: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        entered: Arc::new(std::sync::Mutex::new(Some(entered_tx))),
        resume: Arc::new(std::sync::Mutex::new(Some(resume_rx))),
    };
    let cell = Arc::new(create(dir.clone(), 64 << 20));
    cell.write(extent(1), 0, &pattern(1, 0, BLOCK)).await.unwrap();
    cell.commit(Some(b"v1")).await.unwrap();

    // Pause `close()` right after its flush, inside `self.dir.settle()`, before `standing.close()`.
    dir.pause.store(true, std::sync::atomic::Ordering::Release);
    let closer = {
        let cell = Arc::clone(&cell);
        tokio::spawn(async move { cell.close().await })
    };
    entered_rx.recv().unwrap();

    // A concurrent write + ordered commit arrives while `close()` is past its flush; closing must
    // either reject it with `Closed` or flush it durably before releasing the claim (board 15161).
    let concurrent = match cell.write(extent(2), 0, &pattern(2, 0, BLOCK)).await {
        Ok(()) => cell.commit_ordered(Some(b"v2")).await,
        Err(err) => Err(err),
    };

    resume_tx.send(()).unwrap();
    closer.await.unwrap().unwrap();

    // Reopen immediately while the closed `Arc<LocalCell>` is still alive (explicitly allowed by
    // `LocalCell::close`'s contract), then drop the closed handle while `reopened` owns the dir.
    let reopened = LocalCell::open(mem, OPTIONS).unwrap();
    drop(cell);
    if concurrent.is_ok() {
        assert_eq!(
            reopened.root().unwrap(),
            b"v2",
            "concurrent commit_ordered returned Ok(()) and close() returned Ok(()), yet reopened cell lost commit v2"
        );
        assert_eq!(read(&reopened, extent(2), 0, BLOCK), pattern(2, 0, BLOCK));
    } else {
        assert_eq!(reopened.root().unwrap(), b"v1");
        assert_eq!(read(&reopened, extent(1), 0, BLOCK), pattern(1, 0, BLOCK));
    }
    drop(reopened);
}

/// `Recovering::open_ephemeral` and `Recovering::open_ephemeral_delta` compute `next_sequence`
/// solely from live own extents, ignoring `replay.next_sequence` and `spent`. Because ephemeral
/// cells have no uploader/writer-epoch floor (`sequence_floor == 0`), freeing the highest-sequence
/// own extent and reopening causes `info().next_sequence` (and `EphemeralDelta::next_sequence`) to
/// regress into `spent`, causing subsequent writes using `info().next_sequence` to fail with
/// `SpentExtent`.
#[tokio::test(flavor = "multi_thread")]
async fn reopened_ephemeral_cell_does_not_regress_next_sequence_into_spent() {
    let child = bucket_cell::layout::test_cell(202);
    let keys = bucket_cell::keys::Ring::writing_under(
        child,
        extent_frame::Secret::from_bytes(&[0x42u8; 32]),
    );
    let dir = MemDir::new();
    let checkpoint = local_cell::LocalCheckpoint::root(1 << 30, b"wrapped".to_vec());
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: child };
    LocalCell::make_ephemeral(
        &dir,
        description,
        Some("memory:///p"),
        Some(local_cell::Kind::RemovedFxfs),
        &checkpoint,
        keys.encrypting(),
        |_| Ok(()),
    )
    .unwrap();

    let options = Options { segment_size: BLOCK as u64, ..Options::default() };
    let open_eph = || {
        let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
        let opening = local_cell::EphemeralOpening {
            parent: None,
            keys: Arc::clone(&keys),
            cache: None,
            held: None,
        };
        let cell = recovering.open_ephemeral(options, opening).unwrap();
        cell.made().unwrap();
        cell
    };

    let own = |seq: u64| ExtentId::new(child.id, seq);
    let cell = open_eph();
    cell.write(own(0), 0, &[1; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    cell.write(own(1), 0, &[2; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    assert_eq!(cell.info().unwrap().next_sequence, 2);

    // Free the highest-sequence own extent (1) and commit; sequence 1 is now spent.
    cell.free(own(1)).unwrap();
    cell.commit(None).await.unwrap();
    assert_eq!(cell.info().unwrap().next_sequence, 2);
    cell.close().await.unwrap();
    drop(cell);

    // Check promotion delta (`open_ephemeral_delta`): next_sequence must stay past spent.
    {
        let delta = LocalCell::recover_unmade(dir.clone())
            .unwrap()
            .open_ephemeral_delta(Arc::clone(&keys))
            .unwrap();
        assert!(
            delta.next_sequence() >= 2 && !delta.spent().contains(delta.next_sequence()),
            "EphemeralDelta::next_sequence() regressed to spent sequence {}",
            delta.next_sequence()
        );
    }

    // Check normal reopen (`open_ephemeral`): minting `info().next_sequence` must succeed.
    let reopened = open_eph();
    let next = reopened.info().unwrap().next_sequence;
    assert!(
        next >= 2,
        "reopened ephemeral cell returned spent next_sequence {next} (expected >= 2)"
    );
    reopened
        .write(own(next), 0, &[3; BLOCK])
        .await
        .expect("writing at reopened info().next_sequence must not fail with SpentExtent");
    reopened.commit(None).await.unwrap();
    assert_eq!(read(&reopened, own(next), 0, BLOCK), [3; BLOCK]);
}

/// Board 16815: a small commit with `hold = true` keeps its raw segment's dirty pages in
/// `PageCache` without syncing `raw_0` to disk. When segment 0 closes and frames out-of-place
/// during a transient `ENOSPC` window, `Phase::Framing` must keep `raw_0`'s cached handle alive
/// until the raw file retires; otherwise dropping `Unframed` after `frame_as` closes `raw_0`,
/// `Shared::closed()` discards its dirty pages on `ENOSPC`, and reads while stuck in
/// `Phase::Framing` reopen the empty backing file and silently return zeros.
#[tokio::test(flavor = "multi_thread")]
async fn held_commit_survives_enospc_during_out_of_place_framing() {
    let seg0_path = format!("{}/0000000000000", of("open-segments", CELL.id));
    let framing0_path = format!("{}/framing-0000000000000", of("segments", CELL.id));
    let backing = FailPathWriteDir::new_many(vec![seg0_path, framing0_path]);
    let cache =
        local_cell::pages::PageCache::without_flusher(local_cell::pages::Options::default());
    let dir = local_cell::CachedDir::over(backing.clone(), cache);
    let description = Description { block_size: BLOCK as u32, capacity: 64 << 20, cell: CELL };
    let cell = LocalCell::create(dir.clone(), description, OPTIONS).unwrap();

    // Compressible 4 KiB block: `hold = true` skips syncing `raw_0`, and closing segment 0 frames
    // it out-of-place into `framing-0000000000000`.
    let expected = vec![0x5Au8; BLOCK];
    cell.write(extent(1), 0, &expected).await.unwrap();
    cell.commit(None).await.unwrap();

    // Arm transient ENOSPC on both `raw_0` and `framing-0000000000000`, then close segment 0 so
    // background framing writes `framing-0000000000000` into PageCache, drops `Unframed`, and
    // stalls in `make_durable` retrying ENOSPC.
    backing.fail_write.store(true, std::sync::atomic::Ordering::Release);
    cell.commit_version(extent_frame::segment::NewVersion { id: 1, keep_last: None }, false)
        .await
        .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while backing.failed_writes.load(std::sync::atomic::Ordering::Acquire) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "background framing never hit injected ENOSPC on framing-0000000000000"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    assert_eq!(
        read(&cell, extent(1), 0, BLOCK),
        expected,
        "board 16815: held extent read back zeros while segment 0 was stuck in Phase::Framing"
    );

    // Clear ENOSPC, finish framing cleanly, and verify data survives close and reopen.
    backing.fail_write.store(false, std::sync::atomic::Ordering::Release);
    cell.close().await.unwrap();
    drop(cell);
    let reopened = LocalCell::open(dir, OPTIONS).unwrap();
    assert_eq!(read(&reopened, extent(1), 0, BLOCK), expected);
    reopened.close().await.unwrap();
}

/// Review 947 #5454: repeating `write + close_segment + commit_ordered + wait_framed` before
/// calling `flush()` must bound the open raw-segment handles retained in `Segments::raw` (by
/// writing back and releasing excess handles) while keeping every committed extent intact across
/// the delayed `flush()` and reopen.
#[tokio::test(flavor = "multi_thread")]
async fn framed_segments_before_flush_bound_open_raw_handles_and_preserve_data() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct CountingOpenRawDir {
        disk: local_cell::MemDisk,
        open_raw: Arc<AtomicUsize>,
        peak_open_raw: Arc<AtomicUsize>,
    }

    struct CountingFile {
        file: local_cell::MemDiskFile,
        open_raw: Option<Arc<AtomicUsize>>,
    }

    impl Drop for CountingFile {
        fn drop(&mut self) {
            if let Some(open_raw) = &self.open_raw {
                open_raw.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    impl local_cell::File for CountingFile {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
            self.file.read_at(buf, offset)
        }
        fn write_at(&self, buf: &[u8], offset: u64) -> std::io::Result<()> {
            self.file.write_at(buf, offset)
        }
        fn size(&self) -> std::io::Result<u64> {
            self.file.size()
        }
        fn sync(&self) -> std::io::Result<()> {
            self.file.sync()
        }
    }

    impl CountingOpenRawDir {
        fn wrap(&self, path: &str, file: local_cell::MemDiskFile) -> CountingFile {
            let open_raw = if path.starts_with("open-segments/") {
                let now = self.open_raw.fetch_add(1, Ordering::AcqRel) + 1;
                self.peak_open_raw.fetch_max(now, Ordering::AcqRel);
                Some(Arc::clone(&self.open_raw))
            } else {
                None
            };
            CountingFile { file, open_raw }
        }
    }

    impl Dir for CountingOpenRawDir {
        type File = CountingFile;
        fn create(&self, path: &str, data: bool) -> std::io::Result<Self::File> {
            Ok(self.wrap(path, self.disk.create(path, data)?))
        }
        fn open(&self, path: &str, data: bool) -> std::io::Result<Self::File> {
            Ok(self.wrap(path, self.disk.open(path, data)?))
        }
        fn remove(&self, path: &str) -> std::io::Result<()> {
            self.disk.remove(path)
        }
        fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
            self.disk.rename(from, to)
        }
        fn link(&self, from: &str, to: &str) -> std::io::Result<()> {
            self.disk.link(from, to)
        }
        fn replace(&self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
            self.disk.replace(path, bytes)
        }
        fn create_dir(&self, path: &str) -> std::io::Result<()> {
            self.disk.create_dir(path)
        }
        fn list(&self, path: &str) -> std::io::Result<Vec<String>> {
            self.disk.list(path)
        }
        fn sync_dir(&self, path: &str) -> std::io::Result<()> {
            self.disk.sync_dir(path)
        }
        fn barrier(&self) -> std::io::Result<()> {
            self.disk.barrier()
        }
    }

    let backing = CountingOpenRawDir {
        disk: local_cell::MemDisk::new(),
        open_raw: Arc::new(AtomicUsize::new(0)),
        peak_open_raw: Arc::new(AtomicUsize::new(0)),
    };
    let cache =
        local_cell::pages::PageCache::without_flusher(local_cell::pages::Options::default());
    let dir = local_cell::CachedDir::over(backing.clone(), cache);
    let description = Description { block_size: BLOCK as u32, capacity: 64 << 20, cell: CELL };
    let cell = LocalCell::create(dir.clone(), description, OPTIONS).unwrap();

    const ROUNDS: u64 = 16;
    for seq in 1..=ROUNDS {
        let data = vec![seq as u8; BLOCK];
        cell.write(extent(seq), 0, &data).await.unwrap();
        cell.close_segment().unwrap();
        cell.commit_ordered(None).await.unwrap();
        cell.wait_framed().await.unwrap();
    }

    // Open raw handles must remain bounded (1 open segment + at most FULL_OPEN_LIMIT=2 retained
    // in `Segments::raw`, plus at most 1 transient handle during framing), never growing with
    // ROUNDS.
    let peak = backing.peak_open_raw.load(Ordering::Acquire);
    assert!(
        peak <= 6,
        "review 947 #5454: open raw handles grew unboundedly before flush (peak={peak}, rounds={ROUNDS})"
    );

    cell.flush().await.unwrap();
    for seq in 1..=ROUNDS {
        assert_eq!(read(&cell, extent(seq), 0, BLOCK), vec![seq as u8; BLOCK]);
    }
    cell.close().await.unwrap();
    drop(cell);
    let reopened = LocalCell::open(dir, OPTIONS).unwrap();
    for seq in 1..=ROUNDS {
        assert_eq!(read(&reopened, extent(seq), 0, BLOCK), vec![seq as u8; BLOCK]);
    }
    reopened.close().await.unwrap();
}

/// Review 952 #5475: `Segments::fill` must not evict a full segment's owning raw handle while an
/// earlier `begin_write` reservation is still outstanding (`writers > 0`); otherwise the writer
/// finishing later drops the last handle, `Shared::closed()` discards its dirty page on a single
/// transient `ENOSPC`, and a later read/commit silently loses the written bytes.
#[tokio::test(flavor = "multi_thread")]
async fn held_reservation_survives_full_eviction_and_enospc_on_writeback() {
    let seg0_path = format!("{}/0000000000000", of("open-segments", CELL.id));
    let backing = FailPathWriteDir::new(seg0_path);
    let cache =
        local_cell::pages::PageCache::without_flusher(local_cell::pages::Options::default());
    let dir = local_cell::CachedDir::over(backing.clone(), cache);
    // segment_limit() = segment_size + max_extent = 8 KiB (2 blocks per segment).
    let options = Options {
        max_extent: BLOCK as u64,
        segment_size: BLOCK as u64,
        large_extent: 32 << 10,
        open_files: 2,
        ..OPTIONS
    };
    let description = Description { block_size: BLOCK as u32, capacity: 64 << 20, cell: CELL };
    let cell = LocalCell::create(dir.clone(), description, options.clone()).unwrap();

    // Hold an unfinished 4 KiB reservation in segment 0 (`writers == 1`).
    let reserved = cell.begin_write(extent(1), 0, BLOCK as u64).await.unwrap();
    // Fill segments 0, 1, and 2, pushing `full.len() == 3 > FULL_OPEN_LIMIT == 2` so `fill`
    // attempts to evict segment 0 while `reserved` is still outstanding.
    for seq in 2..=7u64 {
        cell.write(extent(seq), 0, &pattern(seq as u8, 0, BLOCK)).await.unwrap();
    }

    // Arm transient ENOSPC on segment 0, finish the reserved write (dropping its cloned handle),
    // then clear ENOSPC and commit. If `fill` evicted segment 0's owning handle, `reserved`'s
    // drop would be the last handle and `Shared::closed()` would discard the dirty page on ENOSPC.
    let expected = pattern(0xC3, 0, BLOCK);
    backing.fail_write.store(true, std::sync::atomic::Ordering::Release);
    reserved.write(&expected, 0).unwrap();
    reserved.finish();
    backing.fail_write.store(false, std::sync::atomic::Ordering::Release);

    cell.commit(None).await.unwrap();
    assert_eq!(
        read(&cell, extent(1), 0, BLOCK),
        expected,
        "review 952 #5475: reserved extent lost bytes across full-segment eviction + ENOSPC"
    );
    cell.close().await.unwrap();
    drop(cell);
    let reopened = LocalCell::open(dir, options).unwrap();
    assert_eq!(read(&reopened, extent(1), 0, BLOCK), expected);
    reopened.close().await.unwrap();
}
