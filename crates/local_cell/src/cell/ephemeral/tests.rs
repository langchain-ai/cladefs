// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! An ephemeral cell (doc-25, TASK-698.2): writes, frees, checkpoints, givings back,
//! reopenings and crashes, over a parent's version whose extents are read in the bucket.

use super::*;
use crate::MemDir;
use extent_device::NoExtent;
use extent_frame::segment::tag;

const BLOCK: usize = 4096;
const PARENT: CellId = bucket_cell::layout::test_cell(1);
const CHILD: CellId = bucket_cell::layout::test_cell(2);

/// The parent's extent, read in the bucket.
fn inherited() -> ExtentId {
    ExtentId::new(PARENT.id, 1)
}

/// The child's own extent `sequence`.
fn own(sequence: u64) -> ExtentId {
    ExtentId::new(CHILD.id, sequence)
}

/// The parent's state at the version: one extent of its own, its root and capacity, its last
/// commit its writer's.
fn parent() -> Arc<bucket_cell::State> {
    let mut state = bucket_cell::State::new(PARENT);
    let location = Location { key: "parent/segment".into(), offset: 0, len: BLOCK as u64 };
    state.extents.insert(inherited(), location);
    state.root = Some(b"parent's root".to_vec());
    state.capacity = Some(1 << 30);
    state.last_commit = Some(tag(3, 10));
    Arc::new(state)
}

/// Every commit with data closes its segment.
fn options() -> Options {
    Options { segment_size: BLOCK as u64, ..Options::default() }
}

fn keys() -> Arc<Ring> {
    Ring::writing_under(CHILD, extent_frame::Secret::from_bytes(&UNKEPT_DEK))
}

/// A new ephemeral cell in `dir`, of the child's, forked from the parent's version.
fn make(dir: &MemDir) {
    let checkpoint = LocalCheckpoint::fork(
        Parent { cell: PARENT, version: 7, at: 3, epoch: 1 },
        &parent(),
        b"wrapped".to_vec(),
    );
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CHILD };
    let ring = keys();
    LocalCell::make_ephemeral(
        dir,
        description,
        Some("memory:///p"),
        Some(Kind::RemovedFxfs),
        &checkpoint,
        ring.encrypting(),
        |_| Ok(()),
    )
    .unwrap();
}

/// The ephemeral cell in `dir`, opened.
fn open(dir: &MemDir) -> LocalCell<MemDir> {
    let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
    assert!(recovering.is_ephemeral());
    assert_eq!(recovering.local_checkpoint().unwrap().keys(), b"wrapped");
    let opening =
        EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
    let cell = recovering.open_ephemeral(options(), opening).unwrap();
    cell.made().unwrap();
    cell
}

/// Writes and commits the child's extent `sequence`, a block of `byte`s.
async fn commit<D: crate::Dir>(cell: &LocalCell<D>, sequence: u64, byte: u8) {
    cell.write(own(sequence), 0, &[byte; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
}

/// What the child's extent `sequence` holds: a block of one byte, or none.
fn byte_of<D: crate::Dir>(cell: &LocalCell<D>, sequence: u64) -> Option<u8> {
    let mut data = [0; BLOCK];
    match cell.read(own(sequence), 0, &mut data) {
        Ok(()) => {
            assert!(data.iter().all(|&byte| byte == data[0]), "extent {sequence} torn");
            Some(data[0])
        }
        Err(err) if err.is::<NoExtent>() => None,
        Err(err) => panic!("reading extent {sequence}: {err:#}"),
    }
}

/// The numbers of the files in `kind`'s directory of the child's.
fn numbers(dir: &MemDir, kind: &'static str) -> Vec<u64> {
    list_numbers(dir, &cell_dir(kind, CHILD.id)).unwrap()
}

/// The bytes the child's segment `number` takes of its disk.
fn allocated(dir: &MemDir, number: u64) -> u64 {
    let path = segment_path(SegmentId { cell: CHILD.id, number });
    dir.open(&path, true).unwrap().allocated().unwrap()
}

/// An ephemeral cell reads its parent's extents in the bucket, and its own here; its segments
/// frame in place as `Encryption::Sectors` in `segments/` (no `kept/`), and a checkpoint covers
/// them once eight are closed, its authenticated `extent_frame::table` local checkpoint naming
/// them; it reopens as it was and refuses tampered or legacy `cfsbase2` checkpoints.
#[tokio::test(flavor = "multi_thread")]
async fn an_ephemeral_cell_frames_segments_in_place_and_checkpoints_them() {
    let dir = MemDir::new();
    make(&dir);
    let cell = open(&dir);
    assert!(cell.is_ephemeral());
    assert_eq!(cell.root().unwrap(), b"parent's root");
    let mut data = [0; BLOCK];
    let read = cell.read(inherited(), 0, &mut data).unwrap_err();
    let in_bucket = read.downcast::<BucketData>().unwrap();
    assert_eq!(&*in_bucket.location.key, "parent/segment");
    for sequence in 0..7 {
        commit(&cell, sequence, sequence as u8 + 1).await;
    }
    cell.wait_framed().await.unwrap();
    assert_eq!(numbers(&dir, SEGMENTS), (0..7).collect::<Vec<_>>(), "framed in place");
    assert!(dir.list("kept").is_err(), "no kept/ directory");
    assert_eq!(
        LocalCheckpoint::read(&dir).unwrap().through,
        None,
        "seven closed: no checkpoint yet"
    );
    commit(&cell, 7, 8).await;
    assert_eq!(numbers(&dir, SEGMENTS), (0..8).collect::<Vec<_>>(), "eight closed: covered");
    assert_eq!(numbers(&dir, OPEN_SEGMENTS), vec![8], "only the open segment remains");
    assert_eq!(numbers(&dir, LOGS), Vec::<u64>::new(), "open segment's log is created lazily");
    let ring = keys();
    let checkpoint = LocalCheckpoint::read_under(&dir, &ring.of(CHILD.id)).unwrap();
    assert_eq!((checkpoint.through, checkpoint.own.len()), (Some(7), 8));
    assert_eq!(checkpoint.last_commit, Some(tag(0, 18)), "the parent's commit 10, then eight");
    // Every closed ephemeral segment is sector-encrypted.
    for number in 0..8 {
        let path = segment_path(SegmentId { cell: CHILD.id, number });
        let bytes = crate::framed::read_whole(&dir.open(&path, true).unwrap()).unwrap();
        assert!(matches!(
            extent_frame::Frame::of(&bytes).unwrap().encryption,
            extent_frame::Encryption::Sectors { .. }
        ));
    }
    for sequence in 0..8 {
        assert_eq!(byte_of(&cell, sequence), Some(sequence as u8 + 1));
    }
    drop(cell);

    // Tampered local checkpoint is refused when authenticated under keys, and legacy cfsbase2 is
    // refused outright.
    let wrong_ring = Ring::writing_under(CHILD, extent_frame::Secret::from_bytes(&[0x42; 32]));
    assert!(LocalCheckpoint::read_under(&dir, &wrong_ring.of(CHILD.id)).is_err());
    assert!(LocalCheckpoint::decode(b"cfsbase2\x00\x00\x00\x00", &extent_frame::NoKeys).is_err());

    let cell = open(&dir);
    for sequence in 0..8 {
        assert_eq!(byte_of(&cell, sequence), Some(sequence as u8 + 1));
    }
    assert_eq!(cell.read(inherited(), 0, &mut data).unwrap_err().is::<BucketData>(), true);
    assert_eq!(cell.last_commit().unwrap(), 18);
}

/// A crash at any step of the commits, closings and checkpoints keeps every commit made local:
/// the disk fails after `n` operations, for every `n` through a run of checkpoints, the directory
/// is left as a crash would leave it, and the cell opened again holds each extent whose commit
/// returned, and none torn.
#[tokio::test(flavor = "multi_thread")]
async fn crashes_at_every_step_keep_what_was_committed() {
    stops_at_every_step(false).await;
}

/// Board 5744: killed at any step, its host up, its unsynced writes left in the host's caches,
/// then opened again, which reads them, then the host losing power, it keeps every commit made
/// local: a local checkpoint renamed into place, its directory not yet synced, among them.
#[tokio::test(flavor = "multi_thread")]
async fn kills_at_every_step_then_a_power_loss_keep_what_was_committed() {
    stops_at_every_step(true).await;
}

/// The disk failing after `n` operations, for every `n` through a run of checkpoints, the cell
/// stopping there: its host losing power, or, if `killed`, its process killed, opened again, then
/// its host losing power; the cell opened again holds each extent whose commit returned.
async fn stops_at_every_step(killed: bool) {
    for fail_after in 1..400 {
        let dir = MemDir::new();
        make(&dir);
        let cell = open(&dir);
        dir.fail_after(Some(fail_after));
        let mut committed = BTreeMap::new();
        for sequence in 0..20u64 {
            let written = cell.write(own(sequence), 0, &[sequence as u8 + 1; BLOCK]).await;
            let freed = match sequence {
                12 => cell.free(own(3)),
                _ => Ok(()),
            };
            // A commit that failed may be local or not: what it changed is either way.
            if sequence == 12 {
                committed.remove(&3);
            }
            let changed = match written.and(freed) {
                Ok(()) => cell.commit(None).await,
                failed => failed,
            };
            if changed.is_err() {
                break;
            }
            committed.insert(sequence, sequence as u8 + 1);
        }
        drop(cell);
        let crashed = match killed {
            false => dir.crash(fail_after),
            true => {
                let killed = dir.killed();
                drop(open(&killed));
                killed.crash(fail_after)
            }
        };
        crashed.fail_after(None);
        let cell = open(&crashed);
        for (&sequence, &byte) in &committed {
            assert_eq!(byte_of(&cell, sequence), Some(byte), "after {fail_after}: {sequence}");
        }
        let mut data = [0; BLOCK];
        let parent = cell.read(inherited(), 0, &mut data).unwrap_err();
        assert!(parent.is::<BucketData>(), "after {fail_after}: {parent:#}");
    }
}

/// board 9316: `LocalCheckpoint::read` refuses a sparse oversized checkpoint file before
/// allocating memory for its declared size.
#[test]
fn oversized_local_checkpoint_is_refused_before_allocating() {
    struct SparseDir;
    struct SparseFile;
    impl crate::File for SparseFile {
        fn read_at(&self, _buf: &mut [u8], _offset: u64) -> io::Result<()> {
            panic!("read_at must not be called on an oversized file")
        }
        fn write_at(&self, _buf: &[u8], _offset: u64) -> io::Result<()> {
            unreachable!()
        }
        fn sync(&self) -> io::Result<()> {
            Ok(())
        }
        fn size(&self) -> io::Result<u64> {
            Ok(1u64 << 40) // 1 TiB sparse
        }
    }
    impl crate::Dir for SparseDir {
        type File = SparseFile;
        fn create(&self, _path: &str, _data: bool) -> io::Result<Self::File> {
            unreachable!()
        }
        fn open(&self, _path: &str, _data: bool) -> io::Result<Self::File> {
            Ok(SparseFile)
        }
        fn create_dir(&self, _path: &str) -> io::Result<()> {
            unreachable!()
        }
        fn remove(&self, _path: &str) -> io::Result<()> {
            unreachable!()
        }
        fn rename(&self, _from: &str, _to: &str) -> io::Result<()> {
            unreachable!()
        }
        fn link(&self, _from: &str, _to: &str) -> io::Result<()> {
            unreachable!()
        }
        fn list(&self, _path: &str) -> io::Result<Vec<String>> {
            unreachable!()
        }
        fn replace(&self, _path: &str, _bytes: &[u8]) -> io::Result<()> {
            unreachable!()
        }
        fn sync_dir(&self, _path: &str) -> io::Result<()> {
            Ok(())
        }
        fn barrier(&self) -> io::Result<()> {
            Ok(())
        }
    }
    let err = LocalCheckpoint::read(&SparseDir).unwrap_err();
    assert!(err.to_string().contains("exceeds limit"), "expected size limit error, got: {err:#}");
}

/// board 11649: `open_ephemeral` must return an error rather than panicking on arithmetic overflow
/// when a decoded `LocalCheckpoint` has `u64::MAX` for `through`, an own segment number, or an
/// own extent sequence.
#[test]
fn open_ephemeral_refuses_u64_max_sequence_and_segment_numbers() {
    let try_open = |mutate: fn(&mut LocalCheckpoint)| {
        let dir = MemDir::new();
        let mut checkpoint = LocalCheckpoint::fork(
            Parent { cell: PARENT, version: 7, at: 3, epoch: 1 },
            &parent(),
            b"wrapped".to_vec(),
        );
        mutate(&mut checkpoint);
        let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CHILD };
        let ring = keys();
        LocalCell::make_ephemeral(
            &dir,
            description,
            Some("memory:///p"),
            Some(Kind::RemovedFxfs),
            &checkpoint,
            ring.encrypting(),
            |_| Ok(()),
        )
        .unwrap();
        let recovering = LocalCell::recover_unmade(dir)?;
        let opening =
            EphemeralOpening { parent: Some(parent()), keys: ring, cache: None, held: None };
        recovering.open_ephemeral(options(), opening)
    };

    // 1. `checkpoint.through == Some(u64::MAX)`
    let err = try_open(|cp| {
        cp.through = Some(u64::MAX);
    })
    .err()
    .expect("through == u64::MAX must be refused");
    assert!(err.to_string().contains("overflows u64"), "unexpected error: {err:#}");

    // 2. Covered segment number == `u64::MAX`
    let err = try_open(|cp| {
        cp.own.push((
            own(1),
            Location { key: key(CHILD, u64::MAX).into(), offset: 0, len: BLOCK as u64 },
        ));
    })
    .err()
    .expect("segment number == u64::MAX must be refused");
    assert!(err.to_string().contains("overflows u64"), "unexpected error: {err:#}");

    // 3. Own extent sequence == `u64::MAX`
    let err = try_open(|cp| {
        cp.own.push((
            own(u64::MAX),
            Location { key: key(CHILD, 1).into(), offset: 0, len: BLOCK as u64 },
        ));
    })
    .err()
    .expect("extent sequence == u64::MAX must be refused");
    assert!(err.to_string().contains("overflows u64"), "unexpected error: {err:#}");
}

#[test]
fn adv_open_ephemeral_held_length_overflow_must_return_err_not_panic() {
    let dir = MemDir::new();
    let mut checkpoint = LocalCheckpoint::fork(
        Parent { cell: PARENT, version: 7, at: 3, epoch: 1 },
        &parent(),
        b"wrapped".to_vec(),
    );
    // Two own extents in the same segment whose lengths sum past u64::MAX.
    checkpoint
        .own
        .push((own(1), Location { key: key(CHILD, 1).into(), offset: 0, len: (u64::MAX / 2) + 1 }));
    checkpoint
        .own
        .push((own(2), Location { key: key(CHILD, 1).into(), offset: 0, len: (u64::MAX / 2) + 1 }));
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CHILD };
    let ring = keys();
    LocalCell::make_ephemeral(
        &dir,
        description,
        Some("memory:///p"),
        Some(Kind::RemovedFxfs),
        &checkpoint,
        ring.encrypting(),
        |_| Ok(()),
    )
    .unwrap();
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let opening = EphemeralOpening { parent: Some(parent()), keys: ring, cache: None, held: None };
    let err = recovering
        .open_ephemeral(options(), opening)
        .err()
        .expect("overflowing held extent lengths must be refused");
    assert!(err.to_string().contains("overflow"), "unexpected error: {err:#}");
}

/// Random crash rounds of an ephemeral cell (board 6905's kin): what its random workloads hold,
/// extents of one to three blocks, several a segment, written over and freed, its parent's extent
/// freed, commits durable or only ordered, flushes, closings between commits and drained
/// checkpoints, by commit.
mod rounds {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{RngExt as _, SeedableRng as _};

    /// Several extents a segment, so that checkpoints cover segments some of whose runs are freed;
    /// and extents small enough that a segment fills between commits, so that commits span
    /// segments (TASK-92.41), which checkpoints must cover whole.
    fn options() -> Options {
        Options {
            segment_size: 4 * BLOCK as u64,
            max_extent: 8 * BLOCK as u64,
            ..Options::default()
        }
    }

    /// The most blocks the workload grows an extent to, within `options().max_extent`.
    const MOST_BLOCKS: usize = 6;

    fn open_with(dir: &MemDir) -> LocalCell<MemDir> {
        let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
        let opening =
            EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
        let cell = recovering.open_ephemeral(options(), opening).unwrap();
        cell.made().unwrap();
        cell
    }

    /// What the cell holds: its own extents' bytes, whether its parent's is held still, its root.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct Model {
        own: BTreeMap<u64, Vec<u8>>,
        inherited: bool,
        root: Vec<u8>,
    }

    impl Model {
        fn new() -> Self {
            Self { own: BTreeMap::new(), inherited: true, root: b"parent's root".to_vec() }
        }
    }

    /// What `cell` holds, as a [`Model`].
    fn contents(cell: &LocalCell<MemDir>) -> Model {
        let mut model =
            Model { own: BTreeMap::new(), inherited: false, root: cell.root().unwrap() };
        for (extent, len) in cell.extents().unwrap() {
            if extent == inherited() {
                model.inherited = true;
                continue;
            }
            assert_eq!(extent.cell, CHILD.id, "{extent:?} of neither cell");
            let mut data = vec![0; len as usize];
            cell.read(extent, 0, &mut data).unwrap_or_else(|err| panic!("{extent:?}: {err:#}"));
            model.own.insert(extent.sequence, data);
        }
        model
    }

    fn blocks(rng: &mut StdRng, most: usize) -> Vec<u8> {
        let blocks = rng.random_range(1..=most);
        (0..blocks * BLOCK).map(|_| rng.random()).collect()
    }

    /// Runs a random workload on `cell` until it ends or fails, each commit's model pushed onto
    /// `epochs` as it begins: returns the index of the last made durable, and what it holds.
    async fn workload(
        rng: &mut StdRng,
        cell: &LocalCell<MemDir>,
        epochs: &mut Vec<Model>,
        mut model: Model,
        mut durable: usize,
    ) -> (usize, Model) {
        let mut next = cell.info().unwrap().next_sequence;
        let mut open: Vec<u64> = Vec::new();
        for _ in 0..150 {
            let result: Result<(), Error> = match rng.random_range(0..16) {
                0..=4 => {
                    let data = blocks(rng, 3);
                    let sequence = next;
                    next += 1;
                    let written = cell.write(own(sequence), 0, &data).await;
                    if written.is_ok() {
                        model.own.insert(sequence, data);
                        open.push(sequence);
                    }
                    written
                }
                5 if !open.is_empty() => {
                    let sequence = open[rng.random_range(0..open.len())];
                    let held = model.own[&sequence].len() / BLOCK;
                    let offset = rng.random_range(0..=held.min(MOST_BLOCKS - 2)) * BLOCK;
                    let data = blocks(rng, 2);
                    let written = cell.write(own(sequence), offset as u64, &data).await;
                    if written.is_ok() {
                        let extent = model.own.get_mut(&sequence).unwrap();
                        extent.resize(extent.len().max(offset + data.len()), 0);
                        extent[offset..offset + data.len()].copy_from_slice(&data);
                    }
                    written
                }
                6..=7 if !model.own.is_empty() => {
                    let keys: Vec<u64> = model.own.keys().copied().collect();
                    let sequence = keys[rng.random_range(0..keys.len())];
                    let freed = cell.free(own(sequence));
                    if freed.is_ok() {
                        model.own.remove(&sequence);
                        open.retain(|open| *open != sequence);
                    }
                    freed
                }
                8 if model.inherited && rng.random_ratio(1, 3) => {
                    let freed = cell.free(inherited());
                    if freed.is_ok() {
                        model.inherited = false;
                    }
                    freed
                }
                9..=11 => {
                    let ordered = rng.random_bool(0.5);
                    let root = rng.random_bool(0.5).then(|| format!("root {}", epochs.len()));
                    if let Some(root) = &root {
                        model.root = root.clone().into_bytes();
                    }
                    epochs.push(model.clone());
                    open.clear();
                    let root = root.as_deref().map(str::as_bytes);
                    let committed = match ordered {
                        true => cell.commit_ordered(root).await,
                        false => cell.commit(root).await,
                    };
                    if committed.is_ok() && !ordered {
                        durable = epochs.len() - 1;
                    }
                    committed
                }
                12 => {
                    let flushed = cell.flush().await;
                    if flushed.is_ok() {
                        durable = epochs.len() - 1;
                    }
                    flushed
                }
                13 => cell.close_now().await.map(drop),
                // A burst: more than two segments' worth written between two commits, the commit
                // after spanning the segments they filled.
                15 if rng.random_ratio(1, 3) => {
                    let mut burst = Ok(());
                    for _ in 0..8 {
                        let data = blocks(rng, 3);
                        let sequence = next;
                        next += 1;
                        burst = cell.write(own(sequence), 0, &data).await;
                        if burst.is_err() {
                            break;
                        }
                        model.own.insert(sequence, data);
                        open.push(sequence);
                    }
                    match burst {
                        Ok(()) => {
                            epochs.push(model.clone());
                            open.clear();
                            let committed = cell.commit(None).await;
                            if committed.is_ok() {
                                durable = epochs.len() - 1;
                            }
                            committed
                        }
                        failed => failed,
                    }
                }
                14 => {
                    let drained = cell.flush().await;
                    if drained.is_ok() {
                        durable = epochs.len() - 1;
                    }
                    match drained {
                        Ok(()) => cell.checkpoint(true).await.map(drop),
                        failed => failed,
                    }
                }
                _ => Ok(()),
            };
            if result.is_err() {
                break;
            }
        }
        (durable, model)
    }

    /// How a round's cell stops.
    #[derive(Clone, Copy, Debug)]
    pub(super) enum Stop {
        /// Its host losing power: its unsynced writes kept, or not, sector by sector.
        PowerLoss,
        /// Its host losing power, what it kept of its unsynced writes garbage or torn at times.
        TornPowerLoss,
        /// Its process killed, its host up, opened again and closed, then its host losing power.
        KillThenPowerLoss,
    }

    fn crash(dir: &MemDir, stop: Stop, seed: u64) -> MemDir {
        match stop {
            Stop::PowerLoss => dir.crash(seed),
            Stop::TornPowerLoss => dir.crash_corrupting(seed),
            Stop::KillThenPowerLoss => {
                let killed = dir.killed();
                drop(open_with(&killed));
                killed.crash(seed)
            }
        }
    }

    /// Round `round`: a random workload until its disk fails, the cell stopping as `stop` says;
    /// opened again, it holds the state of a commit at least as late as the last made durable;
    /// then another workload, a flush, a power loss, and it holds what it committed.
    pub(super) async fn round(round: u64, stop: Stop) {
        let mut rng = StdRng::seed_from_u64(round);
        let dir = MemDir::serial();
        make(&dir);
        let cell = open_with(&dir);
        let mut epochs = vec![Model::new()];
        let first = cell.last_commit().unwrap();
        dir.fail_after(Some(rng.random_range(0..800)));
        let (durable, _) = workload(&mut rng, &cell, &mut epochs, Model::new(), 0).await;
        std::mem::forget(cell);
        let crashed = crash(&dir, stop, round);
        crashed.fail_after(None);
        let cell = open_with(&crashed);
        let at = (cell.last_commit().unwrap() - first) as usize;
        assert!(
            (durable..epochs.len()).contains(&at),
            "round {round} ({stop:?}): recovered commit {at}, of {durable}..{}",
            epochs.len()
        );
        assert_eq!(contents(&cell), epochs[at], "round {round} ({stop:?}): commit {at}");

        let recovered = epochs[at].clone();
        let mut epochs = vec![recovered.clone()];
        let (_, model) = workload(&mut rng, &cell, &mut epochs, recovered, 0).await;
        cell.commit(None).await.unwrap_or_else(|e| panic!("round {round}: {e:#}"));
        std::mem::forget(cell);
        let crashed = crash(&crashed, stop, round + 1_000_000);
        let cell = open_with(&crashed);
        assert_eq!(contents(&cell), model, "round {round} ({stop:?}): carrying on");
    }

    /// The ephemeral cell in `dir`, opened, or why not.
    fn try_open(dir: &MemDir) -> Result<LocalCell<MemDir>, Error> {
        let recovering = LocalCell::recover_unmade(dir.clone())?;
        let opening =
            EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
        let cell = recovering.open_ephemeral(options(), opening)?;
        cell.made()?;
        Ok(cell)
    }

    /// Round `round` of the cut openings and closings: the cell a random round's first crash left
    /// opened again, its disk failing at each of the opening's writes in turn, the host losing
    /// power there; opened after, it holds a commit at least as late as its last made local. Then
    /// opened whole, carrying on, flushed, and closed, its disk failing at a random write of the
    /// closing's checkpoint, the host losing power: it holds all it committed. Returns how many
    /// writes the opening made.
    pub(super) async fn cut(round: u64) -> u64 {
        let mut rng = StdRng::seed_from_u64(round);
        let dir = MemDir::serial();
        make(&dir);
        let cell = open_with(&dir);
        let mut epochs = vec![Model::new()];
        let first = cell.last_commit().unwrap();
        dir.fail_after(Some(rng.random_range(0..800)));
        let (durable, _) = workload(&mut rng, &cell, &mut epochs, Model::new(), 0).await;
        std::mem::forget(cell);
        let crashed = dir.crash(round);
        crashed.fail_after(None);
        let check = |cell: &LocalCell<MemDir>, what: &str| {
            let at = (cell.last_commit().unwrap() - first) as usize;
            assert!(
                (durable..epochs.len()).contains(&at),
                "round {round} ({what}): recovered commit {at}, of {durable}..{}",
                epochs.len()
            );
            assert_eq!(contents(cell), epochs[at], "round {round} ({what}): commit {at}");
        };
        let mut writes = 0;
        loop {
            let copy = crashed.crash(0);
            copy.fail_after(Some(writes));
            let opened = try_open(&copy);
            let whole = opened.is_ok() && !copy.has_failed();
            std::mem::forget(opened);
            if whole {
                break;
            }
            let again = copy.crash(writes);
            let cell = try_open(&again).unwrap_or_else(|err| {
                panic!("round {round}: opening cut at write {writes} left no cell: {err:#}")
            });
            check(&cell, &format!("opening cut at write {writes}"));
            std::mem::forget(cell);
            writes += 1;
        }

        // Opened whole, carrying on, flushed, then closed: its closing's checkpoint cut.
        let cell = open_with(&crashed);
        check(&cell, "opened whole");
        let at = (cell.last_commit().unwrap() - first) as usize;
        let mut later = vec![epochs[at].clone()];
        let (_, model) = workload(&mut rng, &cell, &mut later, epochs[at].clone(), 0).await;
        cell.commit(None).await.unwrap_or_else(|e| panic!("round {round}: {e:#}"));
        crashed.fail_after(Some(rng.random_range(0..40)));
        let closed = cell.close().await;
        std::mem::forget(cell);
        let again = crashed.crash(round + 1_000_000);
        let cell = try_open(&again).unwrap_or_else(|err| {
            panic!("round {round}: a closing cut ({closed:?}) left no cell: {err:#}")
        });
        assert_eq!(contents(&cell), model, "round {round}: a closing cut ({closed:?})");
        writes
    }
}

/// An ephemeral cell crashing at random points of random workloads recovers the state of a commit
/// at least as late as the last made local, and keeps what it committed through a second crash.
#[tokio::test(flavor = "multi_thread")]
async fn random_crashes_recover_a_prefix_of_its_commits() {
    for round in 0..100 {
        rounds::round(round, rounds::Stop::PowerLoss).await;
    }
}

/// As [`random_crashes_recover_a_prefix_of_its_commits`], what the crashes keep of unsynced
/// writes garbage or torn at times (TASK-680).
#[tokio::test(flavor = "multi_thread")]
async fn random_torn_crashes_recover_a_prefix_of_its_commits() {
    for round in 0..100 {
        rounds::round(round, rounds::Stop::TornPowerLoss).await;
    }
}

/// As [`random_crashes_recover_a_prefix_of_its_commits`], the cell killed first, opened again and
/// closed, then its host losing power (board 5744).
#[tokio::test(flavor = "multi_thread")]
async fn random_kills_then_power_losses_recover_a_prefix_of_its_commits() {
    for round in 0..100 {
        rounds::round(round, rounds::Stop::KillThenPowerLoss).await;
    }
}

/// An ephemeral cell's opening cut by a power loss at each of its writes in turn, and its closing
/// at a random one, leaves what opens again to at least what it made local.
#[tokio::test(flavor = "multi_thread")]
async fn openings_and_closings_cut_at_their_writes_open_again() {
    let mut writes = 0;
    for round in 0..100 {
        writes += rounds::cut(round).await;
    }
    assert!(writes > 100, "{writes} writes in 100 openings");
}

/// Review 402 #2451 & #2459: `required_segment_extents` preserves live `(ExtentId, offset, len)`
/// tuples sorted by offset and rejects overlapping live ranges within the same segment.
#[test]
fn required_segment_extents_rejects_overlapping_ranges() {
    let seg_key: Arc<str> = Arc::from(key(CHILD, 3));
    let mut ckpt = LocalCheckpoint::root(1 << 20, Vec::new());
    ckpt.own = vec![
        (ExtentId::new(CHILD.id, 2), Location { key: seg_key.clone(), offset: 4096, len: 4096 }),
        (ExtentId::new(CHILD.id, 1), Location { key: seg_key.clone(), offset: 0, len: 4096 }),
    ];
    let ok = ckpt.required_segment_extents(CHILD).unwrap();
    let (seg_num, tuples) = ok.values().next().unwrap();
    assert_eq!(*seg_num, 3);
    assert_eq!(
        tuples,
        &vec![(ExtentId::new(CHILD.id, 1), 0, 4096), (ExtentId::new(CHILD.id, 2), 4096, 4096),]
    );

    // Overlap: extent 1 covers 0..8192 while extent 2 starts at 4096.
    ckpt.own = vec![
        (ExtentId::new(CHILD.id, 1), Location { key: seg_key.clone(), offset: 0, len: 8192 }),
        (ExtentId::new(CHILD.id, 2), Location { key: seg_key, offset: 4096, len: 4096 }),
    ];
    let err = ckpt
        .required_segment_extents(CHILD)
        .expect_err("overlapping live extents in a segment must be rejected");
    assert!(format!("{err:#}").contains("overlapping"), "expected overlapping error, got: {err:#}");
}

/// Board 15827 (review 460 #2929): `open_ephemeral` must validate every decoded `checkpoint.punch`
/// run (checked u64 end, `<= through`, disjoint from live extents, within segment `data_len`)
/// BEFORE performing any destructive punch I/O.
#[tokio::test(flavor = "multi_thread")]
async fn open_ephemeral_rejects_corrupt_punch_overlapping_live_extent_or_past_data_len() {
    let dir = MemDir::new();
    make(&dir);
    let options = Options { segment_size: 4 * BLOCK as u64, ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
    let opening =
        EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
    let cell = recovering.open_ephemeral(options.clone(), opening).unwrap();
    cell.made().unwrap();
    // 8 segments (32 extents) trigger a checkpoint covering segment 0 (live extents 0..4).
    for sequence in 0..32 {
        commit(&cell, sequence, sequence as u8).await;
    }
    drop(cell);

    let clean = LocalCheckpoint::read(&dir).unwrap();
    let alloc_before = allocated(&dir, 0);
    let try_reopen = |ckpt: LocalCheckpoint| {
        ckpt.write(&dir, bucket_cell::testing::encrypting(CHILD)).unwrap();
        let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
        let opening =
            EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
        recovering.open_ephemeral(options.clone(), opening).map(drop)
    };

    // 1. Punch overlapping a live extent in segment 0.
    let mut bad = clean.clone();
    bad.punch = vec![(0, 0, BLOCK as u64)];
    let err = try_reopen(bad).expect_err("punch overlapping live extent must be rejected");
    assert!(format!("{err:#}").contains("overlaps live extent"), "{err:#}");
    assert_eq!(allocated(&dir, 0), alloc_before, "rejected checkpoint must not punch segment 0");

    // 2. Punch extending past segment 0's plaintext data_len into frame metadata.
    let mut bad = clean.clone();
    bad.punch = vec![(0, 4 * BLOCK as u64, BLOCK as u64)];
    let err = try_reopen(bad).expect_err("punch past data_len must be rejected");
    assert!(format!("{err:#}").contains("exceeds segment data length"), "{err:#}");

    // 3. Punch overflowing u64.
    let mut bad = clean.clone();
    bad.punch = vec![(0, u64::MAX, 4096)];
    let err = try_reopen(bad).expect_err("overflowing punch range must be rejected");
    assert!(format!("{err:#}").contains("overflows u64"), "{err:#}");

    // 4. Punch naming a segment past `checkpoint.through`.
    let mut bad = clean.clone();
    bad.punch = vec![(clean.through.unwrap() + 1, 0, BLOCK as u64)];
    let err = try_reopen(bad).expect_err("punch past checkpoint.through must be rejected");
    assert!(format!("{err:#}").contains("exceeds through"), "{err:#}");

    // 5. Review 469 #2967 & review 470 #2976: a `pending_unlinks` segment (unreferenced, remove
    // failed on reopen) must NOT be punched during recovery even if `checkpoint.punch` carries an
    // out-of-bounds range for it; assert both zero `punch()` calls and byte-for-byte survival of
    // the segment file (including its trailing frame metadata).
    struct CountingPunchFile {
        inner: <MemDir as crate::Dir>::File,
        punches: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl crate::File for CountingPunchFile {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
            self.inner.read_at(buf, offset)
        }
        fn write_at(&self, buf: &[u8], offset: u64) -> std::io::Result<()> {
            self.inner.write_at(buf, offset)
        }
        fn size(&self) -> std::io::Result<u64> {
            self.inner.size()
        }
        fn sync(&self) -> std::io::Result<()> {
            self.inner.sync()
        }
        fn punch(&self, offset: u64, len: u64) -> std::io::Result<()> {
            self.punches.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.inner.punch(offset, len)
        }
        fn allocated(&self) -> std::io::Result<u64> {
            self.inner.allocated()
        }
    }

    #[derive(Clone)]
    struct FailRemoveSegDir {
        inner: MemDir,
        punches: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl crate::Dir for FailRemoveSegDir {
        type File = CountingPunchFile;
        fn create(&self, path: &str, data: bool) -> std::io::Result<Self::File> {
            Ok(CountingPunchFile {
                inner: self.inner.create(path, data)?,
                punches: Arc::clone(&self.punches),
            })
        }
        fn open(&self, path: &str, data: bool) -> std::io::Result<Self::File> {
            Ok(CountingPunchFile {
                inner: self.inner.open(path, data)?,
                punches: Arc::clone(&self.punches),
            })
        }
        fn create_dir(&self, path: &str) -> std::io::Result<()> {
            self.inner.create_dir(path)
        }
        fn remove(&self, path: &str) -> std::io::Result<()> {
            if path == segment_path(SegmentId { cell: CHILD.id, number: 0 }) {
                return Err(std::io::Error::other("injected segment 0 remove failure"));
            }
            self.inner.remove(path)
        }
        fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
            self.inner.rename(from, to)
        }
        fn link(&self, from: &str, to: &str) -> std::io::Result<()> {
            self.inner.link(from, to)
        }
        fn list(&self, path: &str) -> std::io::Result<Vec<String>> {
            self.inner.list(path)
        }
        fn replace(&self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
            self.inner.replace(path, bytes)
        }
        fn sync_dir(&self, path: &str) -> std::io::Result<()> {
            self.inner.sync_dir(path)
        }
        fn barrier(&self) -> std::io::Result<()> {
            self.inner.barrier()
        }
    }

    let read_seg0 = || {
        let f = dir.open(&segment_path(SegmentId { cell: CHILD.id, number: 0 }), false).unwrap();
        let mut buf = vec![0u8; f.size().unwrap() as usize];
        f.read_at(&mut buf, 0).unwrap();
        buf
    };
    let seg0_bytes_before = read_seg0();

    let mut pending_ckpt = clean.clone();
    // Free all extents of segment 0 in the checkpoint so `open_ephemeral` tries to unlink it
    // (failing under `FailRemoveSegDir`), placing segment 0 into `pending_unlinks`, while keeping
    // a punch past its data_len in `checkpoint.punch`.
    pending_ckpt.own.retain(|(id, _)| id.sequence >= 4);
    pending_ckpt.punch = vec![(0, 4 * BLOCK as u64, BLOCK as u64)];
    pending_ckpt.write(&dir, bucket_cell::testing::encrypting(CHILD)).unwrap();

    let punches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let recovering = LocalCell::recover_unmade(FailRemoveSegDir {
        inner: dir.clone(),
        punches: Arc::clone(&punches),
    })
    .unwrap();
    let opening =
        EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
    let reopened = recovering.open_ephemeral(options, opening).unwrap();
    assert_eq!(
        punches.load(std::sync::atomic::Ordering::Acquire),
        0,
        "pending_unlinks segment must not receive any punch calls during recovery"
    );
    assert_eq!(
        read_seg0(),
        seg0_bytes_before,
        "pending_unlinks segment bytes (including frame tail) must remain untouched on recovery"
    );
    drop(reopened);
}

/// Board 15828 (review 460 #2930): a read paused between `locate_entry` and `read_parts` must pin
/// its ephemeral segment against hole punching during concurrent `free` + `commit` + `flush` +
/// `checkpoint`, read the exact original extent bytes intact when resumed, and allow the deferred
/// punch to reclaim disk space on the next flush once the read finishes.
#[tokio::test(flavor = "multi_thread")]
async fn in_flight_read_pins_ephemeral_segment_against_hole_punch() {
    let dir = MemDir::new();
    make(&dir);
    let options = Options { segment_size: 4 * BLOCK as u64, ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
    let opening =
        EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
    let cell = Arc::new(recovering.open_ephemeral(options, opening).unwrap());
    cell.made().unwrap();

    // Write 8 segments (32 extents) so segment 0 (extents 0..4) is closed and checkpointed.
    for sequence in 0..32 {
        commit(&cell, sequence, sequence as u8).await;
    }
    let alloc_before = allocated(&dir, 0);

    // Gate a read of extent 1 (in partially live segment 0) between locate and file I/O.
    let (started_rx, release_tx, _clear_gate) = crate::test_hooks::on_read(own(1));

    let reader_cell = Arc::clone(&cell);
    let reader = std::thread::spawn(move || {
        let mut buf = vec![0u8; BLOCK];
        reader_cell.read(own(1), 0, &mut buf).unwrap();
        buf
    });
    started_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();

    // Free extent 1 and commit + flush + advance through a full checkpoint while the reader is
    // parked at the read gate: segment 0 must NOT be punched yet.
    cell.free(own(1)).unwrap();
    cell.commit(None).await.unwrap();
    for sequence in 32..64 {
        commit(&cell, sequence, sequence as u8).await;
    }
    assert_eq!(
        allocated(&dir, 0),
        alloc_before,
        "pinned segment 0 must not be punched while an in-flight read holds its pin"
    );

    // Release the reader: it must read the exact original bytes of extent 1 (byte 1u8), not zeros.
    let _ = release_tx.send(());
    let read_bytes = reader.join().unwrap();
    assert_eq!(
        read_bytes,
        vec![1u8; BLOCK],
        "in-flight read must observe original extent bytes rather than punched zeros"
    );

    // Now that the read pin has dropped, the next flush reclaims the deferred punch on segment 0.
    commit(&cell, 64, 64).await;
    assert!(
        allocated(&dir, 0) < alloc_before,
        "deferred punch on segment 0 must execute once the in-flight read drops its pin"
    );

    // Review 473 #2984: public `LocalCell::locate` must ALSO keep its referenced ephemeral segment
    // pinned against hole punching until the returned `LocatedParts` is dropped.
    let alloc_seg1 = allocated(&dir, 1);
    let located = cell.locate(own(5), 0, BLOCK as u64).unwrap();
    cell.free(own(5)).unwrap();
    cell.commit(None).await.unwrap();
    for sequence in 65..97 {
        commit(&cell, sequence, sequence as u8).await;
    }
    assert_eq!(
        allocated(&dir, 1),
        alloc_seg1,
        "LocatedParts returned by public LocalCell::locate must pin segment 1 against punching"
    );
    drop(located);
    commit(&cell, 97, 97).await;
    assert!(
        allocated(&dir, 1) < alloc_seg1,
        "deferred punch on segment 1 must execute once LocatedParts is dropped"
    );

    // Review 477 #3012: closing and reopening the cell while an earlier `LocatedParts` is still
    // held must NOT let recovery punch the pinned segment out from under the outstanding reader.
    let alloc_seg2 = allocated(&dir, 2);
    let located2 = cell.locate(own(9), 0, BLOCK as u64).unwrap();
    cell.free(own(9)).unwrap();
    cell.commit(None).await.unwrap();
    for sequence in 98..130 {
        commit(&cell, sequence, sequence as u8).await;
    }
    assert_eq!(
        allocated(&dir, 2),
        alloc_seg2,
        "segment 2 must stay unpunched before close while LocatedParts holds its pin"
    );
    cell.close().await.unwrap();
    drop(cell);

    let recovering2 = LocalCell::recover_unmade(dir.clone()).unwrap();
    let opening2 =
        EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
    let reopened = Arc::new(recovering2.open_ephemeral(options, opening2).unwrap());
    assert_eq!(
        allocated(&dir, 2),
        alloc_seg2,
        "reopen recovery must defer checkpoint punches on segments still pinned by LocatedParts"
    );
    let mut read_buf = vec![0u8; BLOCK];
    reopened.read_parts(&located2, &mut read_buf).unwrap();
    assert_eq!(
        read_buf,
        vec![9u8; BLOCK],
        "outstanding LocatedParts must still read intact bytes after close and reopen"
    );
    drop(located2);
    reopened.close().await.unwrap();
    drop(reopened);

    let recovering3 = LocalCell::recover_unmade(dir.clone()).unwrap();
    let opening3 =
        EphemeralOpening { parent: Some(parent()), keys: keys(), cache: None, held: None };
    let reopened2 = recovering3.open_ephemeral(options, opening3).unwrap();
    assert!(
        allocated(&dir, 2) < alloc_seg2,
        "deferred punch on segment 2 must execute on reopen once LocatedParts is dropped"
    );
    reopened2.close().await.unwrap();
}
