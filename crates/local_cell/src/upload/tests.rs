// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;
use crate::{Description, MemDir, Sparse};
use bucket_cell::fetch::Limits;
#[allow(unused_imports)]
use bucket_cell::layout::Keys as _;
use storage_device::ExtentId;

const CELL: bucket_cell::layout::CellId = bucket_cell::layout::test_cell(7);

/// TASK-449's review: a failed making of the bucket runtime, a thread not spawned as under a
/// limit of the process's threads, fails the call it was made for, not every call after for
/// the process's life: every fork, take and deletion of a host's until its daemon restarted.
/// The next call makes it anew. Its own process, as nextest runs each test, whose first call
/// makes the runtime.
#[test]
fn calls_after_a_failed_making_of_the_runtime_make_it_anew() {
    let scenario = fail::FailScenario::setup();
    fail::cfg("upload::bucket_runtime", "return").unwrap();
    let failed = block_on(async { 7 }).err().map(|err| err.to_string());
    fail::remove("upload::bucket_runtime");
    assert_eq!(failed.as_deref(), Some("failpoint upload::bucket_runtime"));
    assert_eq!(block_on(async { 7 }).ok(), Some(7));
    assert_eq!(block_on(async { 8 }).ok(), Some(8));
    scenario.teardown();
}

/// TASK-449's review: what a call from no runtime's task spawns, a bucket's connection as it
/// connects, runs on the bucket runtime, which the host's uploaders and fetches run on: so
/// the connections such calls leave in the bucket's pool, which the uploads take next, are
/// served by its threads, not by a runtime of the calls' own beside it, of fewer.
#[test]
fn calls_from_no_task_spawn_on_the_bucket_runtime() {
    let spawned = block_on(async {
        tokio::spawn(async { std::thread::current().name().map(str::to_owned) }).await.unwrap()
    });
    assert_eq!(spawned.unwrap().as_deref(), Some("cladefs bucket"));
}

/// TASK-92.52: a stall says what it waits for: the bytes past the lag bound, which a stall over
/// it waits on, and the commits not uploaded and the oldest's age, which a slow upload shows.
#[test]
fn a_stall_says_what_it_waits_for() {
    let over = stalled(5 << 20, 4 << 20, 3, Some(Duration::from_millis(250)));
    assert_eq!(
        over,
        "cladefs: commits wait for object storage: 5242880 bytes not uploaded, 1048576 past the \
         lag bound of 4194304; 3 commits not uploaded, the oldest seen 250 ms ago"
    );
    let slow = stalled(1 << 20, 4 << 20, 1, None);
    assert_eq!(
        slow,
        "cladefs: commits wait for object storage: 1048576 bytes not uploaded, 0 past the lag \
         bound of 4194304; 1 commits not uploaded, none seen yet"
    );
}

/// TASK-364: an opening takes its cell, making it for a new cell, whose cell it is from then on
/// (doc-20); its cell's head is taken with the cell's epoch. A later placement's taking of the
/// cell, and of the cell's head with the epoch it took it at, fences the cell's writer: its
/// next commit's upload fails, and a placement of a lower token takes the cell back no more.
#[tokio::test(flavor = "multi_thread")]
async fn open_cells_take_their_cells_and_are_fenced_with_them() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    let kind = bucket_cell::cell::Kind::RemovedFxfs;
    LocalCell::make(&dir, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options { token: 5, ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    assert_eq!((head.epoch, head.holder, head.token), (1, 1, 5));
    assert_eq!(head.kind, Some(bucket_cell::cell::Kind::RemovedFxfs));

    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    // Another placement takes the cell, fencing it (TASK-371).
    let taken = bucket_cell::testing::take(&*bucket, CELL, 0x66, 6).await;
    assert_eq!(taken.map(|held| held.head.epoch), Ok(2));
    cell.write(ExtentId::new(CELL.id, 2), 0, &[2; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let fenced = uploader.uploaded(cell.last_commit().unwrap()).await;
    assert!(matches!(fenced, Err(Failure::Bucket(bucket_cell::Error::Fenced))), "{fenced:?}");
    let back = bucket_cell::testing::take(&*bucket, CELL, 0x55, 5).await;
    assert_eq!(back.map(|held| held.head), Err(bucket_cell::Error::Stale));
}

/// cladefs: the blocks of the cells of [`Doc27`].
const BLOCK: usize = 4096;

/// cladefs: a cell made in a bucket in memory, opened with an uploader of `options`, its
/// extents of a block each, each segment of it uploaded as it is committed: doc-27's tests'
/// (board 6214).
struct Doc27 {
    host: Runtime,
    bucket: Arc<RoutedBucket>,
    dir: MemDir,
    cell: Arc<LocalCell<MemDir>>,
    uploader: Uploader<MemDir>,
}

impl Doc27 {
    async fn open(options: Options) -> Self {
        let host = Runtime {
            handle: tokio::runtime::Handle::current(),
            uploads: Budget::new(Limits::UNBOUNDED),
            keys: bucket_cell::keys::testing::host(),
        };
        let memory = object_store::memory::InMemory::new();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(memory), "").unrouted());
        let dir = MemDir::new();
        let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
        LocalCell::make(&dir, description, Some("memory:///doc-27"), None).unwrap();
        lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
        let opening = (1, Options { token: 5, ..options });
        let (cell, uploader) =
            open(recovering, crate::Options::default(), bucket.clone(), opening, &host)
                .await
                .unwrap();
        cell.made().unwrap();
        Self { host, bucket, dir, cell, uploader }
    }

    /// Opens the cell again, on what its bucket holds, by another holder: its uploader cut
    /// short first, writing no checkpoint.
    async fn reopen(self, options: Options) -> Self {
        let Self { host, bucket, dir, cell, uploader } = self;
        uploader.cut_short()();
        uploader.close().await;
        cell.close().await.unwrap();
        drop(cell);
        let recovering = LocalCell::recover(dir.clone()).unwrap();
        let opening = (2, Options { token: 6, ..options });
        let (cell, uploader) =
            open(recovering, crate::Options::default(), bucket.clone(), opening, &host)
                .await
                .unwrap();
        Self { host, bucket, dir, cell, uploader }
    }

    fn extent(sequence: u64) -> ExtentId {
        ExtentId::new(CELL.id, sequence)
    }

    /// A segment of its own, uploaded: the extents `write` writes, each a block of its
    /// number, and the frees of `free`.
    async fn segment(&self, write: std::ops::Range<u64>, free: &[u64]) {
        for sequence in write {
            let data = [sequence as u8; BLOCK];
            self.cell.write(Self::extent(sequence), 0, &data).await.unwrap();
        }
        for &sequence in free {
            self.cell.free(Self::extent(sequence)).unwrap();
        }
        self.cell.commit(None).await.unwrap();
        self.recorded().await;
    }

    /// Waits for the cell's commits uploaded, and their acknowledgement recorded, which a wait
    /// on their upload comes before (board 16616): the cell holds their extents in the bucket.
    async fn recorded(&self) {
        let last = self.cell.last_commit().unwrap();
        self.uploader.uploaded(last).await.unwrap();
        self.uploader.recorded(last).await.unwrap();
    }

    /// Waits until `holds` holds of the cell.
    async fn until(&self, what: &str, holds: impl Fn(&Self) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !holds(self) {
            assert!(std::time::Instant::now() < deadline, "never {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The head's checkpoint now.
    async fn checkpoint(&self) -> Option<(u64, u64)> {
        bucket_cell::head::get(&*self.bucket, CELL).await.unwrap().unwrap().checkpoint
    }

    /// Where `sequence`'s extent is in the bucket, if it is there.
    fn located(&self, sequence: u64) -> Option<bucket_cell::layout::Location> {
        match self.cell.place(Self::extent(sequence)).unwrap() {
            Some(crate::Place::Bucket(at)) => Some(at),
            _ => None,
        }
    }

    /// The key of the object `sequence`'s extent is in, in the bucket, if it is there.
    fn in_bucket(&self, sequence: u64) -> Option<String> {
        self.located(sequence).map(|at| at.key.to_string())
    }

    /// `sequence`'s extent's bytes, read where the cell holds it in the bucket, under its
    /// writer's keys.
    async fn read_in_bucket(&self, sequence: u64) -> Vec<u8> {
        let at = self.located(sequence).expect("in the bucket");
        let keys = self.uploader.shared.writer().unwrap().keys().clone();
        let extent = Self::extent(sequence);
        bucket_cell::fetch::read(&self.bucket, &keys, extent, &at).await.unwrap()
    }
}

/// cladefs: segment `segment` of [`CELL`]'s first writer's.
fn segment_key(segment: u64) -> String {
    bucket_cell::testing::paths().segment(CELL, segment, 1)
}

/// cladefs: doc-27 (board 6214): a cell opened again on what its bucket holds knows the length
/// of each of its segments' data, with no request of its own: those a checkpoint names, kept
/// in it, and those after it, from the trailers its recovery reads their footers by. So it
/// finds the segments sparse that the cell before it found, each its data's length as framed,
/// which its acknowledgements took from the write-ahead log's account of it.
#[tokio::test(flavor = "multi_thread")]
async fn cells_opened_again_know_their_segments_lengths() {
    let hour = Duration::from_secs(3600);
    let options = Options { interval: hour, checkpoint_every: 3, ..Options::default() };
    let cell = Doc27::open(options.clone()).await;
    cell.segment(0..8, &[]).await;
    cell.segment(8..16, &[]).await;
    // The second freed whole: its length goes.
    cell.segment(16..17, &(8..16).collect::<Vec<_>>()).await;
    // The checkpoint of those three landed, before what comes after.
    let mut checkpoint = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while checkpoint.is_none() {
        assert!(std::time::Instant::now() < deadline, "no checkpoint written");
        tokio::time::sleep(Duration::from_millis(10)).await;
        checkpoint = cell.checkpoint().await;
    }
    assert_eq!(checkpoint, Some((2, 1)), "the checkpoint of the first three");
    let block = BLOCK as u64;
    let key = bucket_cell::testing::paths().checkpoint(CELL, 2, 1);
    let checkpoint = bucket_cell::bucket::get(&*cell.bucket, &key).await.unwrap().unwrap();
    let lengths = bucket_cell::checkpoint::decode(&checkpoint.bytes, bucket_cell::testing::paths())
        .unwrap()
        .lengths;
    let named = [
        (std::sync::Arc::from(segment_key(0)), 8 * block),
        (std::sync::Arc::from(segment_key(2)), block),
    ];
    assert_eq!(lengths, named.into_iter().collect(), "the checkpoint's lengths");
    cell.segment(17..21, &[]).await;
    cell.segment(21..21, &[0, 1, 2, 3, 4, 17, 18, 19]).await;
    let sparse = [
        Sparse { key: segment_key(0), live: 3 * block, len: 8 * block },
        Sparse { key: segment_key(3), live: block, len: 4 * block },
    ];
    assert_eq!(cell.cell.sparse(|_| false).unwrap(), sparse, "as acknowledged");
    // Gone with no checkpoint more: what follows the first is read by its trailers.
    let cell = cell.reopen(options).await;
    let head = bucket_cell::head::get(&*cell.bucket, CELL).await.unwrap().unwrap();
    assert_eq!((head.checkpoint, head.end), (Some((2, 1)), 5), "no checkpoint more");
    assert_eq!(cell.cell.sparse(|_| false).unwrap(), sparse, "as recovered");
}

/// cladefs: doc-27 (board 6214): a relocation round copies the extents a cell holds still in
/// its sparse segments into its open segment, sparsest first, within what it is allowed, and
/// nothing of one a version the head names reads, which keeps it whole: once the version is
/// dropped, the next round relocates out of it. Its extents read as they were, where they went
/// once uploaded, and so does a cell opened on what the bucket holds; the segment they were in
/// holds nothing of the cell's then, for the collector to delete.
#[tokio::test(flavor = "multi_thread")]
async fn rounds_relocate_out_of_sparse_segments_no_kept_state_reads() {
    let hour = Duration::from_secs(3600);
    let options = Options { interval: hour, relocate: false, ..Options::default() };
    let cell = Doc27::open(options.clone()).await;
    let block = BLOCK as u64;
    cell.segment(0..8, &[]).await;
    let version = extent_frame::segment::NewVersion { id: 1, keep_last: None };
    cell.uploader.uploaded(cell.cell.commit_version(version, false).await.unwrap()).await.unwrap();
    cell.segment(8..9, &[0, 1, 2, 3, 4, 5]).await;
    let writer = cell.uploader.shared.writer().unwrap();
    let pins = relocations::Pins::default();
    let round = async |allowance| {
        // As a host's: its fetchers' budget and memory (`Options::fetching`).
        let fetching = Some(Fetching {
            budgets: Budget::new(Limits::UNBOUNDED).into(),
            memory: bucket_cell::fetch::Memory::new(),
        });
        let budgets = relocations::Budgets { uploads: &cell.host.uploads, fetching, cache: None };
        let places = (&cell.bucket, budgets);
        relocations::round(&cell.cell, &writer, places, &pins, allowance).await.unwrap().bytes
    };
    assert_eq!(round(u64::MAX).await, 0, "its version keeps the first segment whole");
    cell.uploader.drop_versions(&BTreeSet::from([1])).await.unwrap();
    assert_eq!(round(block).await, block, "a block allowed");
    assert_eq!(round(u64::MAX).await, block, "the rest");
    assert_eq!(round(u64::MAX).await, 0, "nothing sparse");
    cell.recorded().await;
    for sequence in [6, 7] {
        let key = cell.in_bucket(sequence).expect("in the bucket");
        assert!(
            key != segment_key(0)
                && matches!(
                    bucket_cell::layout::kind(&key),
                    bucket_cell::layout::Kind::Segment { .. }
                )
        );
        assert_eq!(cell.read_in_bucket(sequence).await, [sequence as u8; BLOCK]);
    }
    let cell = cell.reopen(options).await;
    for sequence in [6, 7, 8] {
        assert_ne!(cell.in_bucket(sequence), Some(segment_key(0)));
        let data = cell.read_in_bucket(sequence).await;
        assert_eq!(data, [sequence as u8; BLOCK], "{sequence}, opened again");
    }
}

/// cladefs: doc-27 (board 6214): a writer relocates at its checkpoint rounds unasked: a
/// segment mostly freed holds nothing of the cell's once the round after its frees' segment's
/// checkpoint is done.
#[tokio::test(flavor = "multi_thread")]
async fn writers_relocate_at_their_checkpoint_rounds() {
    let hour = Duration::from_secs(3600);
    let cell =
        Doc27::open(Options { interval: hour, checkpoint_every: 2, ..Options::default() }).await;
    cell.segment(0..8, &[]).await;
    cell.segment(8..9, &[0, 1, 2, 3, 4, 5]).await;
    let moved = |cell: &Doc27| [6, 7].iter().all(|&sequence| cell.in_bucket(sequence).is_none());
    cell.until("relocated", moved).await;
    cell.uploader.uploaded(cell.cell.last_commit().unwrap()).await.unwrap();
    for sequence in [6, 7] {
        assert_ne!(cell.in_bucket(sequence), Some(segment_key(0)), "{sequence}");
    }
    assert_eq!(cell.cell.sparse(|_| false).unwrap(), []);
}

/// cladefs: doc-27 (board 6214, AC #2): a cell freeing and writing at random holds less than
/// twice its live bytes in the bucket once its writer's rounds relocated out of its sparse
/// segments and the collector, which compacts nothing, deleted what no state reads: no segment
/// left under half live ([`LocalCell::sparse`]). Without relocations it held three times as
/// much by the end, its first segment never freed whole.
#[tokio::test(flavor = "multi_thread")]
async fn cells_freeing_and_writing_at_random_hold_under_twice_their_live_bytes() {
    use rand::{RngExt as _, SeedableRng as _};
    // Extents live, of a block each; freed and written at random each round, in a segment.
    const LIVE: u64 = 256;
    const CHURN: usize = 32;
    const ROUNDS: usize = 16;
    let interval = Duration::from_millis(20);
    let cell = Doc27::open(Options { interval, checkpoint_every: 1, ..Options::default() }).await;
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x6214);
    // Noise of its number, so that what the bucket holds is what the segments' data says,
    // not compressed.
    let noise = |sequence: u64| -> Vec<u8> {
        let mut rng = rand::rngs::StdRng::seed_from_u64(sequence);
        (0..BLOCK).map(|_| rng.random()).collect()
    };
    let write = async |sequences: std::ops::Range<u64>| {
        for sequence in sequences {
            cell.cell.write(Doc27::extent(sequence), 0, &noise(sequence)).await.unwrap();
        }
    };
    write(0..LIVE).await;
    cell.cell.commit(None).await.unwrap();
    let mut live: Vec<u64> = (0..LIVE).collect();
    let mut next = LIVE;
    let prefix = CELL.prefix();
    for round in 0..ROUNDS {
        for _ in 0..CHURN {
            let freed = live.swap_remove(rng.random_range(0..live.len()));
            cell.cell.free(Doc27::extent(freed)).unwrap();
        }
        write(next..next + CHURN as u64).await;
        live.extend(next..next + CHURN as u64);
        next += CHURN as u64;
        cell.cell.commit(None).await.unwrap();
        cell.uploader.uploaded(cell.cell.last_commit().unwrap()).await.unwrap();
        // Wait until relocations are quiescent AND every relocated extent is acknowledged in the
        // bucket and covered by `head.checkpoint` before collecting (board 16472, review 787
        // #4692): `relocate_in` clears `sparse()` before `flush()` publishes `last_commit()`, so
        // waiting on `sparse().is_empty()` alone can race ahead of the relocation segment's upload
        // and checkpoint.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let last = cell.cell.last_commit().unwrap();
            cell.uploader.uploaded(last).await.unwrap();
            let all_bucket = live.iter().all(|&seq| cell.in_bucket(seq).is_some());
            let no_sparse = cell.cell.sparse(|_| false).unwrap().is_empty();
            if all_bucket && no_sparse {
                let head = bucket_cell::head::get(&*cell.bucket, CELL).await.unwrap().unwrap();
                if head.checkpoint.is_some_and(|(at, _)| at + 1 == head.end) {
                    let listed = bucket_cell::Bucket::list(&*cell.bucket, &prefix).await.unwrap();
                    let has_unacked_seg = listed.iter().any(|meta| {
                        matches!(
                            bucket_cell::layout::kind(&meta.key),
                            bucket_cell::layout::Kind::Segment { segment, .. }
                                if segment >= head.end
                        )
                    });
                    if !has_unacked_seg
                        && cell.cell.last_commit().unwrap() == last
                        && cell.cell.sparse(|_| false).unwrap().is_empty()
                        && live.iter().all(|&seq| cell.in_bucket(seq).is_some())
                    {
                        break;
                    }
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "round {round}: relocations and checkpoint never reached quiescence"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        bucket_cell::testing::collect_until_quiet(&*cell.bucket).await.unwrap();
        let listed = bucket_cell::Bucket::list(&*cell.bucket, &prefix).await.unwrap();
        let held: u64 = listed.iter().map(|meta| meta.size).sum();
        let keys: Vec<&str> = listed.iter().map(|meta| meta.key.as_str()).collect();
        let bound = 2 * LIVE * BLOCK as u64;
        assert!(held < bound, "round {round}: {held} bytes held, of {bound} at most: {keys:?}");
    }
    // Each extent live reads as written, wherever the rounds put it.
    for &sequence in &live {
        assert_eq!(cell.read_in_bucket(sequence).await, noise(sequence), "{sequence}");
    }
}

/// cladefs: doc-27 (board 6214; the reviews of d33a6c360): a round whose relocation waits for
/// a guest's write in progress, holding the cell's commits back, holds back no upload: the
/// uploader, gathering what the guest commits after, waits for it in its own task, which goes
/// on once the write is done, the commit after it uploaded. Polled by the uploader's run, it
/// was never polled again once the run waited for the cell's commits in its gather.
#[tokio::test(flavor = "multi_thread")]
async fn rounds_waiting_for_writes_hold_no_upload_back() {
    let scenario = fail::FailScenario::setup();
    let interval = Duration::from_millis(20);
    let cell = Doc27::open(Options { interval, checkpoint_every: 1, ..Options::default() }).await;
    cell.segment(0..8, &[]).await;
    // The round after the next checkpoint waits until the write below is begun.
    fail::cfg("upload::relocating", "pause").unwrap();
    cell.segment(8..9, &[0, 1, 2, 3, 4, 5]).await;
    let write = cell.cell.begin_write(Doc27::extent(9), 0, BLOCK as u64).await.unwrap();
    write.write(&[9; BLOCK], 0).unwrap();
    fail::remove("upload::relocating");
    cell.until("the round waiting for the write", |cell| cell.cell.holding_writes()).await;
    // The interval runs out: the uploader gathers, closing the cell's open segment.
    tokio::time::sleep(10 * interval).await;
    write.finish();
    let committed = tokio::time::timeout(Duration::from_secs(10), cell.cell.commit(None));
    committed.await.expect("a commit held back").unwrap();
    let uploaded = cell.uploader.uploaded(cell.cell.last_commit().unwrap());
    tokio::time::timeout(Duration::from_secs(10), uploaded).await.expect("held back").unwrap();
    // With `interval = 20 ms`, the uploader may already have uploaded the relocated segment before
    // the poll runs, moving extents 6 and 7 from `None` (local) to a newer bucket segment rather
    // than `segment_key(0)` (board 11106).
    let first = segment_key(0);
    cell.until("relocated", |cell| {
        [6, 7].iter().all(|&at| cell.in_bucket(at).as_deref() != Some(first.as_str()))
    })
    .await;
    cell.recorded().await;
    assert_eq!(cell.cell.sparse(|_| false).unwrap(), []);
    for sequence in [6, 7] {
        assert_ne!(cell.in_bucket(sequence), Some(first.clone()), "{sequence}");
        assert_eq!(cell.read_in_bucket(sequence).await, [sequence as u8; BLOCK]);
    }
    scenario.teardown();
}

/// TASK-539.9: a cell's disk under pressure urges its uploader, which closes the open segment
/// its guest is filling and uploads it at once, rather than wait out its interval, and
/// `filling_wait` past it, so that what it held leaves the disk (doc-22).
#[tokio::test(flavor = "multi_thread")]
async fn a_disk_under_pressure_has_its_cells_uploaded_at_once() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let disk = dir.disk().disk().clone();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///urged"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    // Its uploader uploads nothing it is not asked to within the hour.
    let hour = Duration::from_secs(3600);
    let options = Options { interval: hour, filling_wait: hour, ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let epoch = cell.last_commit().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(uploader.last_uploaded() < epoch, "uploaded unasked");
    disk.urge();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while uploader.last_uploaded() < epoch {
        assert!(std::time::Instant::now() < deadline, "not uploaded as its disk urged it");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(cell.closed(usize::MAX).await.unwrap().len(), 0, "its segments left unuploaded");
}

/// A commit made after an idle interval is uploaded at the next interval, unasked (doc-12: a
/// segment's age bounds the lag): `Shared::upload` re-arms the interval only when `!close`, and an
/// interval sets `close`, which a gather that closes nothing (no commits since the segment
/// opened, or the guest filling) leaves set: one idle interval and the timer is gone for good,
/// the uploader woken only by asks, a segment filled, pressure or the lag bound (ea51cfc89). A
/// guest's few fsyncs (ordered, local) then wait unuploaded indefinitely, lost with the host.
#[tokio::test(flavor = "multi_thread")]
async fn commits_after_an_idle_interval_are_uploaded_unasked() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///idle"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options {
        interval: Duration::from_millis(50),
        ack_coalesce: Duration::ZERO,
        ..Options::default()
    };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    // Intervals run out with nothing to close.
    std::thread::sleep(Duration::from_millis(300));
    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let epoch = cell.last_commit().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while uploader.last_uploaded() < epoch {
        assert!(std::time::Instant::now() < deadline, "a commit not uploaded within 100 intervals");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Board 14752, filling: commits of a guest filling its segment ([`crate::segments::FILLING_BURST`]
/// written, writes within [`crate::segments::FILLING_ACTIVE`]) hold intervals' closes off, each
/// interval finding it filling; once it idles past that, the next interval closes and uploads the
/// segment, unasked, as the interval stays armed through the closes it was refused.
#[tokio::test(flavor = "multi_thread")]
async fn commits_of_a_filling_guest_are_uploaded_unasked_once_it_idles() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///filling"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options {
        interval: Duration::from_millis(50),
        ack_coalesce: Duration::ZERO,
        ..Options::default()
    };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    // 1.2 MiB in commits of 64 KiB, as a bulk write between fsyncs.
    let chunk = vec![7; 64 << 10];
    for sequence in 1..=19 {
        cell.write(ExtentId::new(CELL.id, sequence), 0, &chunk).await.unwrap();
        cell.commit(None).await.unwrap();
    }
    let epoch = cell.last_commit().unwrap();
    let deadline = std::time::Instant::now() + crate::segments::FILLING_ACTIVE * 3;
    while uploader.last_uploaded() < epoch {
        assert!(std::time::Instant::now() < deadline, "a filling guest's commits never uploaded");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// TASK-539.12: the cell's disk refusing the record of an acknowledgement, as a full one does,
/// fails neither the cell nor its uploader: the record before it whole, the cell writes and
/// commits on, its segments wait in it, and the uploader records them once it can, which lets
/// them go. Before, the cell failed for good.
#[tokio::test(flavor = "multi_thread")]
async fn acknowledgements_a_full_disk_refuses_wait_for_room() {
    let scenario = fail::FailScenario::setup();
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///full"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options { interval: Duration::from_millis(20), ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    fail::cfg("wal::start", "return").unwrap();
    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let epoch = cell.last_commit().unwrap();
    // Its interval's passes, 25 of them, each trying again.
    std::thread::sleep(Duration::from_millis(500));
    assert!(uploader.last_uploaded() < epoch, "counted uploaded, unrecorded");
    cell.write(ExtentId::new(CELL.id, 2), 0, &[2; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    fail::remove("wal::start");
    let last = cell.last_commit().unwrap();
    uploader.uploaded(last).await.unwrap();
    // Its waiter told at the bucket's acknowledgement, the record on the cell's disk after it
    // (board 16616).
    uploader.recorded(last).await.unwrap();
    assert_eq!(cell.closed(usize::MAX).await.unwrap().len(), 0, "its segments left in it");
    scenario.teardown();
}

/// board 5359: the cell's disk failing the record of an acknowledgement otherwise than a full
/// disk does (EIO) fails the uploader with it, which stops, and a wait on a later upload returns
/// that failure: before, the record was tried again for ever, as a full disk's is, and the wait
/// never ended. board 16616 (the user's decision, 2026-12-06): the wait on the commit the bucket
/// acknowledged is told `Ok` at that acknowledgement, which the record failing after takes
/// nothing from.
#[tokio::test(flavor = "multi_thread")]
async fn acknowledgements_a_failing_disk_refuses_fail_the_uploader() {
    let scenario = fail::FailScenario::setup();
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///failing"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options { interval: Duration::from_millis(20), ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    let mut running = uploaders();
    assert_eq!(*running.borrow(), 1);
    fail::cfg("wal::start", "return(eio)").unwrap();
    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let acknowledged = cell.last_commit().unwrap();
    uploader.uploaded(acknowledged).await.unwrap();
    // The uploader stops by itself, failed: nothing closed it.
    running.wait_for(|running| *running == 0).await.unwrap();
    cell.write(ExtentId::new(CELL.id, 2), 0, &[2; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let waited = uploader.uploaded(cell.last_commit().unwrap()).await;
    let failure = format!("{:#}", waited.unwrap_err());
    assert!(failure.contains("writing the WAL's start"), "{failure}");
    assert_eq!(uploader.failed().map(|failed| format!("{failed:#}")), Some(failure));
    assert!(uploader.last_uploaded() < acknowledged, "recorded on a failing disk");
    fail::remove("wal::start");
    scenario.teardown();
}

/// board 8507: an uploader whose task panics fails what waits for it, naming the panic, and
/// stops, as one failing does: a commit waiting for its upload fails, its close returns, and
/// it counts among the process's running uploaders no more. Before, nothing set its failure,
/// nor said it stopped: the commit waited for ever, as did its close, and a drain counted it
/// running until its bound.
#[tokio::test(flavor = "multi_thread")]
async fn uploaders_that_panic_fail_their_waiters_and_stop() {
    let scenario = fail::FailScenario::setup();
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///panicking"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options { interval: Duration::from_millis(20), ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    assert_eq!(*uploaders().borrow(), 1);
    fail::cfg("upload::turn", "panic").unwrap();
    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
    cell.commit(None).await.unwrap();
    let waited = uploader.uploaded(cell.last_commit().unwrap()).await;
    fail::remove("upload::turn");
    let failure = format!("{:#}", waited.unwrap_err());
    assert_eq!(failure, "its uploader panicked: failpoint upload::turn panic");
    uploader.close().await;
    assert_eq!(*uploaders().borrow(), 0);
    scenario.teardown();
}

/// board 9412: a panic on another thread holding an uploader's progress, as a bug's under it,
/// fails the uploader, naming it, for every user of the progress after: a commit waiting for its
/// upload fails, its failure and its uploads are read, and it closes, or drops, and stops. Before,
/// each of them found the lock poisoned and panicked in turn: a waiter instead of failing, and a
/// drop unwinding already aborted the process.
#[tokio::test(flavor = "multi_thread")]
async fn uploaders_whose_progress_a_panic_poisoned_fail_and_stop() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let poisoned = "a panic left its progress as it held it";
    for dropped in [false, true] {
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        let dir = MemDir::new();
        let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
        LocalCell::make(&dir, description, Some("memory:///poisoned"), None).unwrap();
        lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let recovering = LocalCell::recover_unmade(dir).unwrap();
        let options = (1, Options { interval: Duration::from_secs(3600), ..Options::default() });
        let (cell, uploader) =
            open(recovering, crate::Options::default(), bucket, options, &host).await.unwrap();
        cell.made().unwrap();
        let shared = uploader.shared.clone();
        let panicked = std::thread::spawn(move || {
            let _progress = shared.progress.lock();
            panic!("a bug holding the uploader's progress");
        });
        assert!(panicked.join().is_err());
        cell.write(ExtentId::new(CELL.id, 1), 0, &[1; 4096]).await.unwrap();
        cell.commit(None).await.unwrap();
        let waited = uploader.uploaded(cell.last_commit().unwrap()).await;
        assert_eq!(format!("{:#}", waited.unwrap_err()), poisoned);
        assert_eq!(
            uploader.failed().map(|failed| format!("{failed:#}")).as_deref(),
            Some(poisoned)
        );
        assert_eq!(uploader.last_uploaded(), 0);
        match dropped {
            false => uploader.close().await,
            true => tokio::task::spawn_blocking(move || drop(uploader)).await.unwrap(),
        }
    }
}

/// TASK-690: a cell's uploader swaps its cell's head no faster than a bucket of GCS's object
/// store takes it, however fast the cell commits: a guest waiting for each commit's upload,
/// then one closing segment after segment. Each swap names all uploaded since the last, the
/// uploads going on as it waits; the cell refuses no write of the head. doc-27 step 4 (board
/// 6220's AC #2): the head one object, swapped about once a second, as often as GCS takes it. Of
/// layout 38 (storage 5), whose heads are swapped; 39's commits swap none
/// (`commits_wait_for_no_head_on_gcs`).
#[tokio::test(flavor = "multi_thread")]
async fn heads_are_swapped_as_fast_as_gcs_takes_them() {
    use bucket_cell::object_bucket::Request;
    let second = Duration::from_secs(1);
    let (bucket, cell, uploader) = on_gcs(layout::STORAGE_SHARED_FAST_WAL, second).await;
    // Its updates from now on: the head's swaps, the bucket's probe and the taking done.
    let updates = || bucket.stats().requests(Request::Update);
    let opened = updates();
    let started = std::time::Instant::now();
    let mut sequence = 0;
    let mut write = async |close: bool| {
        sequence += 1;
        cell.write(ExtentId::new(CELL.id, sequence), 0, &[sequence as u8; 4096]).await.unwrap();
        if close {
            cell.close_segment().unwrap();
        }
        cell.commit(None).await.unwrap();
        sequence
    };
    let mut waits = Vec::new();
    while started.elapsed() < 3 * second {
        write(false).await;
        let waiting = std::time::Instant::now();
        uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
        waits.push(waiting.elapsed());
    }
    for _ in 0..3 * IN_FLIGHT {
        write(true).await;
    }
    let last = write(false).await;
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    let elapsed = started.elapsed();
    let stats = bucket.stats();
    assert_eq!(stats.failures(Request::Update), 0, "writes of the head refused");
    // Each swap a second after the last, and none of those seconds idle: the guest's commits
    // keep one waiting.
    let swaps = updates() - opened;
    let seconds = elapsed.as_secs();
    assert!(swaps <= seconds + 1, "{swaps} swaps of the head in {elapsed:?}");
    assert!(swaps + 1 >= seconds, "{swaps} swaps of the head in {elapsed:?}");
    // A commit waits for its swap's turn: up to a second, as this guest syncs faster than
    // one a second.
    let longest = waits.iter().max().unwrap();
    assert!(*longest < second + second / 2, "a commit waited {longest:?}: {waits:?}");
    drop(uploader);
    let state = bucket_cell::recover(&*bucket, CELL, None).await.unwrap().state;
    let sequences: Vec<u64> = state.extents.keys().map(|extent| extent.sequence).collect();
    assert_eq!(sequences, (1..=last).collect::<Vec<_>>());
}

/// doc-33 (Costs: "Uploaded commit, GCS | PUT, GET"; "Writes of a hot object | none"): of layout
/// 39 (storage 6), on the bucket of GCS's object store [`heads_are_swapped_as_fast_as_gcs_takes_them`]
/// commits on, a commit's upload is acknowledged by a GET of the cell's record, which no commit
/// writes: none waits for the head's next write, however fast the guest syncs.
#[tokio::test(flavor = "multi_thread")]
async fn commits_wait_for_no_head_on_gcs() {
    use bucket_cell::object_bucket::Request;
    let second = Duration::from_secs(1);
    let (bucket, cell, uploader) = on_gcs(layout::STORAGE_EPOCH_STATES, second).await;
    let updates = || bucket.stats().requests(Request::Update);
    let opened = updates();
    let mut waits = Vec::new();
    for sequence in 1..=20 {
        cell.write(ExtentId::new(CELL.id, sequence), 0, &[sequence as u8; 4096]).await.unwrap();
        cell.commit(None).await.unwrap();
        let waiting = std::time::Instant::now();
        uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
        waits.push(waiting.elapsed());
    }
    assert_eq!(updates() - opened, 0, "writes of the record by commits");
    let longest = waits.iter().max().unwrap();
    assert!(*longest < second / 2, "a commit waited {longest:?}: {waits:?}");
    drop(uploader);
    let state = bucket_cell::recover(&*bucket, CELL, None).await.unwrap().state;
    let sequences: Vec<u64> = state.extents.keys().map(|extent| extent.sequence).collect();
    assert_eq!(sequences, (1..=20).collect::<Vec<_>>());
}

/// [`CELL`] made and opened on a bucket of GCS's object store, which takes a write of an object
/// once every `spacing`, its hosts gated at `storage`: the bucket, the cell, and its uploader.
async fn on_gcs(
    storage: u32,
    spacing: Duration,
) -> (Arc<RoutedBucket>, Arc<LocalCell<MemDir>>, Uploader<MemDir>) {
    use bucket_cell::faults::{Fault, Faults, Faulty};
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let faults = Faults::new(Duration::ZERO, None);
    faults.set(Fault { rewrite_every: spacing, ..Fault::default() });
    let gcs = Faulty::new(Arc::new(object_store::memory::InMemory::new()), faults);
    let ratchet = bucket_cell::testing::ratchet_at(storage);
    let bucket =
        ObjectBucket::new(Arc::new(gcs), "").rewriting_every(spacing).with_ratchet(ratchet);
    let bucket = Arc::new(bucket.unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///gcs"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, Options::default()), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    (bucket, cell, uploader)
}

/// TASK-79.19: a gather takes no more of the segments the cell closed than may upload at once,
/// with those uploading; the rest it leaves in the cell, until those it took are uploaded.
#[tokio::test(flavor = "multi_thread")]
async fn gathers_take_what_may_upload_at_once() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///gathers"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    // Its uploader uploads nothing it is not asked to within the hour: the test gathers.
    let options =
        Options { interval: Duration::from_secs(3600), upload_closed: false, ..Options::default() };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    // Each commit closes its segment.
    let closed = 2 * IN_FLIGHT + 1;
    for sequence in 1..=closed as u64 {
        cell.write(ExtentId::new(CELL.id, sequence), 0, &[sequence as u8; 4096]).await.unwrap();
        cell.close_segment().unwrap();
        cell.commit(None).await.unwrap();
    }
    // Wait for background segment framing to finish before exercising `shared.gather` (board
    // 15537).
    cell.wait_framed().await.unwrap();
    let shared = &uploader.shared;
    let writer = shared.writer.lock().unwrap().clone().unwrap();
    let mut in_flight = InFlight::default();
    let mut taken = Vec::new();
    while shared.gather(&writer, &mut in_flight, (true, true)).await.unwrap().took {
        taken.push(in_flight.len());
        (async {
            while let Some(uploaded) = in_flight.next().await {
                uploaded.unwrap();
            }
            let through = writer.acknowledge().await.unwrap();
            shared.acknowledged(through, &mut in_flight, false).await.unwrap();
        })
        .await;
    }
    assert_eq!(taken, [IN_FLIGHT, IN_FLIGHT, 1]);
    assert_eq!(uploader.last_uploaded(), cell.last_commit().unwrap());
    drop(uploader);
    let state = bucket_cell::recover(&*bucket, CELL, None).await.unwrap().state;
    let sequences: Vec<u64> = state.extents.keys().map(|extent| extent.sequence).collect();
    assert_eq!(sequences, (1..=closed as u64).collect::<Vec<_>>());
}

/// Hotbed question 535: when no waiter is blocked on durability, segment uploads coalesce their
/// conditional head swaps over `Options::ack_coalesce`; an urgent durability waiter (`uploaded`)
/// still flushes immediately without waiting for the coalescing window.
#[tokio::test(flavor = "multi_thread")]
async fn head_swaps_coalesce_uploads_when_no_waiter_is_waiting() {
    use bucket_cell::object_bucket::Request;
    let options = Options {
        interval: Duration::from_millis(20),
        ack_coalesce: Duration::from_millis(300),
        relocate: false,
        ..Options::default()
    };
    let doc = Doc27::open(options).await;
    let updates_before = doc.bucket.stats().requests(Request::Update);
    // Close 4 segments back-to-back without calling uploaded(): all 4 upload quickly and should
    // coalesce into far fewer than 4 conditional head updates.
    for sequence in 1..=4u64 {
        doc.cell.write(Doc27::extent(sequence), 0, &[sequence as u8; BLOCK]).await.unwrap();
        doc.cell.close_segment().unwrap();
        doc.cell.commit(None).await.unwrap();
    }
    let last = doc.cell.last_commit().unwrap();
    doc.until("coalesced ack", |d| d.uploader.last_uploaded() >= last).await;
    let coalesced_updates = doc.bucket.stats().requests(Request::Update) - updates_before;
    assert!(
        coalesced_updates <= 2,
        "expected 4 back-to-back segments to coalesce head swaps, got {coalesced_updates} updates"
    );

    // Urgent waiter must bypass a long coalescing window immediately.
    let doc = doc
        .reopen(Options {
            interval: Duration::from_secs(3600),
            ack_coalesce: Duration::from_secs(30),
            relocate: false,
            ..Options::default()
        })
        .await;
    let start = std::time::Instant::now();
    doc.segment(10..11, &[]).await;
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "urgent uploaded() waited on ack_coalesce: {:?}",
        start.elapsed()
    );
    doc.uploader.close().await;
}

/// Hotbed question 535: a fresh cell writes its initial checkpoint on clean close so readers do
/// not replay trailers forever, while subsequent clean closes skip checkpointing when fewer than
/// `checkpoint_min_on_close` append-only segments were uploaded; freeing an extent or reaching
/// the threshold still checkpoints cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn clean_close_checkpoint_threshold_and_frees() {
    let base = Options {
        interval: Duration::from_secs(3600),
        ack_coalesce: Duration::ZERO,
        checkpoint_min_on_close: 4,
        relocate: false,
        ..Options::default()
    };

    // 1. Fresh cell with no checkpoint yet -> clean close writes initial checkpoint.
    let doc = Doc27::open(base.clone()).await;
    doc.segment(1..2, &[]).await;
    let bucket = doc.bucket.clone();
    let dir = doc.dir.clone();
    let host = doc.host.clone();
    doc.uploader.close().await;
    doc.cell.close().await.unwrap();
    drop(doc.cell);
    let initial = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().checkpoint;
    assert!(initial.is_some(), "fresh cell with no checkpoint must write initial checkpoint");

    // 2. Reopen and add 2 append-only segments (< 4) -> clean close skips advancing checkpoint.
    let reopen = |holder: u64, token: u64| {
        let dir = dir.clone();
        let bucket = bucket.clone();
        let host = host.clone();
        let opts = Options { token, ..base.clone() };
        async move {
            let recovering = LocalCell::recover(dir).unwrap();
            open(recovering, crate::Options::default(), bucket, (holder, opts), &host)
                .await
                .unwrap()
        }
    };
    let (cell, uploader) = reopen(2, 6).await;
    for seq in 2..4u64 {
        cell.write(Doc27::extent(seq), 0, &[seq as u8; BLOCK]).await.unwrap();
        cell.commit(None).await.unwrap();
        uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    }
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);
    let after_small = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().checkpoint;
    assert_eq!(after_small, initial, "small append-only delta should skip clean-close checkpoint");
    let recovered = bucket_cell::recover(&*bucket, CELL, None).await.unwrap().state;
    assert_eq!(recovered.extents.len(), 3);

    // 3. Reopen and free an extent (1 segment < 4) -> clean close checkpoints so GC can reclaim.
    let (cell, uploader) = reopen(3, 7).await;
    cell.free(Doc27::extent(1)).unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);
    let after_free = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().checkpoint;
    assert_ne!(after_free, initial, "clean close after freeing extents must advance checkpoint");

    // 4. Reopen and add 4 append-only segments (>= 4) -> clean close advances checkpoint.
    let (cell, uploader) = reopen(4, 8).await;
    for seq in 10..14u64 {
        cell.write(Doc27::extent(seq), 0, &[seq as u8; BLOCK]).await.unwrap();
        cell.commit(None).await.unwrap();
        uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    }
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);
    let after_threshold = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().checkpoint;
    assert_ne!(
        after_threshold, after_free,
        "clean close at checkpoint_min_on_close must advance checkpoint"
    );
}

/// Closed segments wake the uploader immediately even when `interval` is long (e.g. 15 s on base
/// builds), without prematurely closing the open segment.
#[tokio::test(flavor = "multi_thread")]
async fn closed_segments_upload_immediately_with_long_interval_without_closing_open_segment() {
    let options = Options {
        interval: Duration::from_secs(3600),
        upload_closed: true,
        ack_coalesce: Duration::ZERO,
        relocate: false,
        ..Options::default()
    };
    let doc = Doc27::open(options).await;
    for sequence in 1..=3u64 {
        doc.cell.write(Doc27::extent(sequence), 0, &[sequence as u8; BLOCK]).await.unwrap();
        doc.cell.close_segment().unwrap();
        doc.cell.commit(None).await.unwrap();
    }
    let closed_epoch = doc.cell.last_commit().unwrap();
    // Write a 4th commit into the open segment without closing it.
    doc.cell.write(Doc27::extent(4), 0, &[4u8; BLOCK]).await.unwrap();
    doc.cell.commit(None).await.unwrap();
    let open_epoch = doc.cell.last_commit().unwrap();

    // The 3 closed segments must upload and acknowledge promptly without waiting for `interval`.
    doc.until("closed segments uploaded", |d| d.uploader.last_uploaded() >= closed_epoch).await;
    assert_eq!(
        doc.uploader.last_uploaded(),
        closed_epoch,
        "open segment must not be closed early while interval has not elapsed"
    );
    assert!(open_epoch > closed_epoch);
    doc.uploader.close().await;
}

/// An object store in memory whose segment PUTs wait, in the order they start, for the gates
/// given them ([`GatedSegments::gate`]), each counted as it starts and, held, said held
/// ([`GatedSegments::held`]); those started past the gates go through at once: for tests of
/// uploads completing out of order.
#[derive(Debug)]
struct GatedSegments {
    inner: object_store::memory::InMemory,
    gates: std::sync::Mutex<std::collections::VecDeque<Arc<tokio::sync::Notify>>>,
    held: tokio::sync::Semaphore,
    started: std::sync::atomic::AtomicUsize,
}

impl GatedSegments {
    fn new() -> Self {
        Self {
            inner: object_store::memory::InMemory::new(),
            gates: Default::default(),
            held: tokio::sync::Semaphore::new(0),
            started: Default::default(),
        }
    }

    /// A gate for the next segment PUT to start, which waits until it is opened (`notify_one`).
    fn gate(&self) -> Arc<tokio::sync::Notify> {
        let gate = Arc::new(tokio::sync::Notify::new());
        self.gates.lock().unwrap().push_back(gate.clone());
        gate
    }

    /// Waits until another segment PUT is held at its gate.
    async fn held(&self) {
        self.held.acquire().await.unwrap().forget();
    }

    /// How many segment PUTs started.
    fn started(&self) -> usize {
        self.started.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl std::fmt::Display for GatedSegments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GatedSegments")
    }
}

impl object_store::ObjectStore for GatedSegments {
    fn put_opts<'life0, 'life1, 'async_trait>(
        &'life0 self,
        location: &'life1 object_store::path::Path,
        payload: object_store::PutPayload,
        opts: object_store::PutOptions,
    ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            if matches!(
                bucket_cell::layout::kind(location.as_ref()),
                bucket_cell::layout::Kind::Segment { .. }
            ) {
                self.started.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let gate = self.gates.lock().unwrap().pop_front();
                if let Some(gate) = gate {
                    self.held.add_permits(1);
                    gate.notified().await;
                }
            }
            self.inner.put_opts(location, payload, opts).await
        })
    }

    fn put_multipart_opts<'life0, 'life1, 'async_trait>(
        &'life0 self,
        location: &'life1 object_store::path::Path,
        opts: object_store::PutMultipartOptions,
    ) -> futures::future::BoxFuture<
        'async_trait,
        object_store::Result<Box<dyn object_store::MultipartUpload>>,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.put_multipart_opts(location, opts)
    }

    fn get_opts<'life0, 'life1, 'async_trait>(
        &'life0 self,
        location: &'life1 object_store::path::Path,
        options: object_store::GetOptions,
    ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.get_opts(location, options)
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<
            'static,
            object_store::Result<object_store::path::Path>,
        >,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
        self.inner.list(prefix)
    }

    fn list_with_delimiter<'life0, 'life1, 'async_trait>(
        &'life0 self,
        prefix: Option<&'life1 object_store::path::Path>,
    ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.list_with_delimiter(prefix)
    }

    fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        from: &'life1 object_store::path::Path,
        to: &'life2 object_store::path::Path,
        options: object_store::CopyOptions,
    ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.copy_opts(from, to, options)
    }
}

/// A cell made in `store`, a bucket in memory, opened with an uploader of `options`, each closed
/// segment uploaded at once, as [`GatedSegments`]'s tests want.
async fn open_gated(
    store: &Arc<GatedSegments>,
    url: &str,
    options: Options,
) -> (Arc<RoutedBucket>, Arc<LocalCell<MemDir>>, Uploader<MemDir>) {
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "").unrouted());
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some(url), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options {
        interval: Duration::from_secs(3600),
        upload_closed: true,
        ack_coalesce: Duration::ZERO,
        relocate: false,
        ..options
    };
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();
    (bucket, cell, uploader)
}

/// Out-of-order upload completions refill `IN_FLIGHT` slots immediately without head-of-line
/// blocking behind a slow earliest segment, while acknowledgements still advance strictly in order.
#[tokio::test(flavor = "multi_thread")]
async fn out_of_order_upload_completions_refill_slots_without_hol_blocking() {
    let store = Arc::new(GatedSegments::new());
    let first = store.gate();
    let (bucket, cell, uploader) = open_gated(&store, "memory:///hol", Options::default()).await;

    // Close more than IN_FLIGHT segments: with FuturesOrdered, holding segment 0 would freeze
    // the segments started at IN_FLIGHT forever; with FuturesUnordered, later completions
    // immediately refill slots until all total segments have started uploading.
    let total = IN_FLIGHT + 4;
    for sequence in 1..=total as u64 {
        cell.write(ExtentId::new(CELL.id, sequence), 0, &[sequence as u8; BLOCK]).await.unwrap();
        cell.close_segment().unwrap();
        cell.commit(None).await.unwrap();
    }
    store.held().await;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while store.started() < total && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        store.started(),
        total,
        "all {total} segments (> IN_FLIGHT={IN_FLIGHT}) must start uploading while segment 0 is held"
    );
    // Nothing may be acknowledged before segment 0 lands.
    assert_eq!(uploader.last_uploaded(), 0);

    // Releasing segment 0 lets the entire contiguous prefix acknowledge cleanly.
    first.notify_one();
    let last = cell.last_commit().unwrap();
    uploader.uploaded(last).await.unwrap();
    uploader.close().await;
    let state = bucket_cell::recover(&*bucket, CELL, None).await.unwrap().state;
    let sequences: Vec<u64> = state.extents.keys().map(|e| e.sequence).collect();
    assert_eq!(sequences, (1..=total as u64).collect::<Vec<_>>());
}

/// Board 13938 (hotbed review 144): a segment freeing an extent gathered, its upload slow, while
/// a periodic checkpoint, begun as the segment before it was acknowledged, covers it not: the
/// clean close still checkpoints the free, below `checkpoint_min_on_close`, so that
/// `cladefs-gc` can reclaim it. Before, the periodic checkpoint cleared the flag the free's
/// gathering set, and the close checkpointed nothing.
#[tokio::test(flavor = "multi_thread")]
async fn clean_close_checkpoints_a_free_a_periodic_checkpoint_missed() {
    let store = Arc::new(GatedSegments::new());
    let options = Options { checkpoint_every: 2, checkpoint_min_on_close: 4, ..Options::default() };
    let (bucket, cell, uploader) = open_gated(&store, "memory:///missed", options).await;

    // A, uploaded: the first segment.
    cell.write(ExtentId::new(CELL.id, 1), 0, &[1; BLOCK]).await.unwrap();
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();

    // B, then F, freeing A's extent, both held as they upload.
    let (b_gate, f_gate) = (store.gate(), store.gate());
    cell.write(ExtentId::new(CELL.id, 2), 0, &[2; BLOCK]).await.unwrap();
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    let b = cell.last_commit().unwrap();
    store.held().await;
    cell.free(ExtentId::new(CELL.id, 1)).unwrap();
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    let f = cell.last_commit().unwrap();
    store.held().await;

    // B lands and is acknowledged, the second segment uploaded beginning a periodic checkpoint,
    // of B: F gathered, not acknowledged. Then F lands, and the cell closes cleanly.
    b_gate.notify_one();
    uploader.uploaded(b).await.unwrap();
    f_gate.notify_one();
    uploader.uploaded(f).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();

    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    let checkpoint = head.checkpoint.map(|(segment, _)| segment);
    assert_eq!(checkpoint, Some(head.end - 1), "the clean close must checkpoint the free");
}

/// Board 14284: if an opening uploads a segment that frees extents and then stops uncleanly
/// (cut short before a checkpoint covers that segment), a later opening that replays the free
/// and closes cleanly below `checkpoint_min_on_close` still checkpoints the free so `cladefs-gc`
/// can reclaim it.
#[tokio::test(flavor = "multi_thread")]
async fn clean_close_checkpoints_frees_uploaded_before_cut_short() {
    let base = Options {
        interval: Duration::from_secs(3600),
        ack_coalesce: Duration::ZERO,
        checkpoint_min_on_close: 8,
        relocate: false,
        ..Options::default()
    };

    // 1. Opening 1 writes an extent, closes cleanly to establish an initial checkpoint at seg 0.
    let doc = Doc27::open(base.clone()).await;
    doc.segment(1..2, &[]).await;
    let bucket = doc.bucket.clone();
    let dir = doc.dir.clone();
    let host = doc.host.clone();
    doc.uploader.close().await;
    doc.cell.close().await.unwrap();
    drop(doc.cell);
    let initial = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().checkpoint;
    assert!(initial.is_some(), "expected initial checkpoint");

    let reopen = |holder: u64, token: u64| {
        let dir = dir.clone();
        let bucket = bucket.clone();
        let host = host.clone();
        let opts = Options { token, ..base.clone() };
        async move {
            let recovering = LocalCell::recover(dir).unwrap();
            open(recovering, crate::Options::default(), bucket, (holder, opts), &host)
                .await
                .unwrap()
        }
    };

    // 2. Opening 2 uploads a segment freeing extent 1, then stops cut short (no clean-close
    // checkpoint) so the head's checkpoint stays behind the free.
    let (cell, uploader) = reopen(2, 6).await;
    cell.free(Doc27::extent(1)).unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    let free_end = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().end;
    uploader.cut_short()();
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);
    let after_cut = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().checkpoint;
    assert_eq!(after_cut, initial, "cut-short opening must leave checkpoint before the free");

    // 3. Opening 3 replays the uncheckpointed free, uploads 1 append-only segment (< 8), and
    // closes cleanly: it must checkpoint past the recovered free segment.
    let (cell, uploader) = reopen(3, 7).await;
    cell.write(Doc27::extent(2), 0, &[2; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);

    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    let checkpoint = head.checkpoint.map(|(segment, _)| segment);
    assert!(
        checkpoint.is_some_and(|at| at >= free_end - 1),
        "clean close must checkpoint recovered free (free_end={free_end}, checkpoint={checkpoint:?})"
    );
}

/// Batched WAL acknowledgement updates the start file once for a contiguous prefix, rejects a
/// non-prefix batch, and recovers cleanly on reopen.
#[tokio::test(flavor = "multi_thread")]
async fn batched_acknowledge_updates_start_file_and_recovers_cleanly() {
    let options = Options {
        interval: Duration::from_secs(3600),
        upload_closed: false,
        ack_coalesce: Duration::ZERO,
        relocate: false,
        ..Options::default()
    };
    let doc = Doc27::open(options.clone()).await;
    for sequence in 1..=5u64 {
        doc.cell.write(Doc27::extent(sequence), 0, &[sequence as u8; BLOCK]).await.unwrap();
        doc.cell.close_segment().unwrap();
        doc.cell.commit(None).await.unwrap();
    }
    let closed = doc.cell.closed(usize::MAX).await.unwrap();
    assert_eq!(closed.len(), 5);
    // Non-prefix batch must fail without mutating the WAL.
    assert!(doc.cell.acknowledged_batch(&[closed[1].number, closed[2].number]).await.is_err());
    assert_eq!(doc.cell.wal_bytes().unwrap(), 5 * BLOCK as u64);

    // Upload and acknowledge only the first 3 segments in the bucket, then acknowledge all 3 on
    // the local cell in a single batched WAL start-file update.
    let writer = doc.uploader.shared.writer.lock().unwrap().clone().unwrap();
    for seg in &closed[..3] {
        let size = seg.file.size().unwrap();
        let seg_arc = Arc::new(seg.bytes().unwrap());
        let body = Body::new(size, move || Ok(seg_arc.as_ref().clone()));
        let id = writer
            .add_segment(Objects {
                footer: seg.footer.clone(),
                segment: body,
                own: Vec::new(),
                data_len: seg.data_len,
            })
            .unwrap();
        writer.upload(id).await.unwrap();
    }
    let through = writer.acknowledge().await.unwrap();
    assert!(through.is_some());
    doc.cell
        .acknowledged_batch(&[closed[0].number, closed[1].number, closed[2].number])
        .await
        .unwrap();
    assert_eq!(doc.cell.wal_bytes().unwrap(), 2 * BLOCK as u64);

    // Cut short (leaving segments 3..5 local-only) and reopen: recovery must reconcile cleanly
    // against the batched StartFile and keep only the 2 remaining segments in the local WAL.
    let dir = doc.dir.clone();
    let bucket = doc.bucket.clone();
    let host = doc.host.clone();
    doc.uploader.cut_short()();
    doc.uploader.close().await;
    doc.cell.close().await.unwrap();
    drop(doc.cell);

    let recovering = LocalCell::recover(dir).unwrap();
    let (reopened, uploader) = open(
        recovering,
        crate::Options::default(),
        bucket,
        (2, Options { token: 6, ..options }),
        &host,
    )
    .await
    .unwrap();
    assert_eq!(reopened.wal_bytes().unwrap(), 2 * BLOCK as u64);
    let remaining = reopened.closed(usize::MAX).await.unwrap();
    assert_eq!(remaining.len(), 2);
    assert_eq!(remaining[0].number, closed[3].number);
    assert_eq!(remaining[1].number, closed[4].number);
    uploader.cut_short()();
    uploader.close().await;
    reopened.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn adv_clean_close_skips_checkpoint_for_in_flight_named_version_after_periodic_checkpoint() {
    use object_store::ObjectStore;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct GateSegments {
        inner: Arc<object_store::memory::InMemory>,
        enabled: Arc<AtomicBool>,
        seg_a: u64,
        seg_b: u64,
        seg_b_started: Arc<tokio::sync::Notify>,
        release_a: Arc<tokio::sync::Notify>,
        release_b: Arc<tokio::sync::Notify>,
        cp_put_done: Arc<tokio::sync::Notify>,
    }

    impl std::fmt::Display for GateSegments {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "GateSegments")
        }
    }

    impl ObjectStore for GateSegments {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let key = location.as_ref().to_owned();
                let enabled = self.enabled.load(Ordering::SeqCst);
                // A segment's number, of either layout's keys (doc-33, Keys).
                if enabled
                    && let bucket_cell::layout::Kind::Segment { segment, .. } =
                        bucket_cell::layout::kind(&key)
                {
                    if segment == self.seg_a {
                        self.release_a.notified().await;
                    } else if segment == self.seg_b {
                        self.seg_b_started.notify_one();
                        self.release_b.notified().await;
                    }
                }
                let res = self.inner.put_opts(location, payload, opts).await;
                if enabled
                    && matches!(
                        bucket_cell::layout::kind(&key),
                        bucket_cell::layout::Kind::Checkpoint { .. }
                    )
                {
                    self.cp_put_done.notify_one();
                }
                res
            })
        }

        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }

        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }

        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }

        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }

        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let inner = Arc::new(object_store::memory::InMemory::new());
    let enabled = Arc::new(AtomicBool::new(false));
    let seg_b_started = Arc::new(tokio::sync::Notify::new());
    let release_a = Arc::new(tokio::sync::Notify::new());
    let release_b = Arc::new(tokio::sync::Notify::new());
    let cp_put_done = Arc::new(tokio::sync::Notify::new());
    let store = Arc::new(GateSegments {
        inner: inner.clone(),
        enabled: enabled.clone(),
        seg_a: 1,
        seg_b: 3,
        seg_b_started: seg_b_started.clone(),
        release_a: release_a.clone(),
        release_b: release_b.clone(),
        cp_put_done: cp_put_done.clone(),
    });
    let bucket = Arc::new(ObjectBucket::new(store, "").unrouted());
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///adv-v"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();

    // 1. Initial session: write 1 segment (seg 0) and clean close so cell has an initial checkpoint.
    let base_opts = Options {
        interval: Duration::from_secs(3600),
        upload_closed: true,
        ack_coalesce: Duration::ZERO,
        checkpoint_every: 2,
        checkpoint_min_on_close: 4,
        relocate: false,
        ..Options::default()
    };
    {
        let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
        let (cell, uploader) = open(
            recovering,
            crate::Options::default(),
            bucket.clone(),
            (1, base_opts.clone()),
            &host,
        )
        .await
        .unwrap();
        cell.made().unwrap();
        cell.write(ExtentId::new(CELL.id, 1), 0, &[1u8; BLOCK]).await.unwrap();
        cell.commit(None).await.unwrap();
        uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
        uploader.close().await;
        cell.close().await.unwrap();
    }
    let initial_cp = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().checkpoint;
    assert_eq!(initial_cp.map(|(s, _)| s), Some(0));

    // 2. Reopen with gating enabled: Segment A1/A2 (segs 1..=2) and Segment B (seg 3, version 99)
    // are gathered in flight; periodic checkpoint covers only segs 1..=2 while seg 3 is still in
    // flight. Clean close must still checkpoint version 99.
    enabled.store(true, Ordering::SeqCst);
    let recovering = LocalCell::recover(dir.clone()).unwrap();
    let opts2 = Options { token: 2, ..base_opts.clone() };
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (2, opts2), &host)
            .await
            .unwrap();

    cell.write(ExtentId::new(CELL.id, 2), 0, &[2u8; BLOCK]).await.unwrap();
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    cell.write(ExtentId::new(CELL.id, 3), 0, &[3u8; BLOCK]).await.unwrap();
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    let commit_a = cell.last_commit().unwrap();
    let commit_b = cell
        .commit_version(extent_frame::segment::NewVersion { id: 99, keep_last: None }, false)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), seg_b_started.notified())
        .await
        .expect("segment B did not start uploading");
    release_a.notify_one();
    tokio::time::timeout(Duration::from_secs(5), uploader.uploaded(commit_a))
        .await
        .expect("segment A did not ack")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), cp_put_done.notified())
        .await
        .expect("periodic checkpoint PUT did not complete");

    release_b.notify_one();
    tokio::time::timeout(Duration::from_secs(5), uploader.uploaded(commit_b))
        .await
        .expect("segment B did not ack")
        .unwrap();
    uploader.close().await;
    cell.close().await.unwrap();

    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    let ver = head.version(99).expect("version 99 must be in head");
    let cp_seg = head.checkpoint.expect("checkpoint must exist").0;
    assert!(
        cp_seg >= ver.at,
        "clean close skipped checkpoint for named version 99! version.at={}, head.checkpoint={:?}",
        ver.at,
        head.checkpoint
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn adv_clean_close_skips_checkpoint_when_periodic_checkpoint_failed_for_named_version() {
    use object_store::ObjectStore;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct FailNextCheckpoint {
        inner: Arc<object_store::memory::InMemory>,
        fail_active: Arc<AtomicBool>,
        failed_notify: Arc<tokio::sync::Notify>,
    }

    impl std::fmt::Display for FailNextCheckpoint {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "FailNextCheckpoint")
        }
    }

    impl ObjectStore for FailNextCheckpoint {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                if matches!(
                    bucket_cell::layout::kind(location.as_ref()),
                    bucket_cell::layout::Kind::Checkpoint { .. }
                ) && self.fail_active.load(Ordering::SeqCst)
                {
                    self.failed_notify.notify_one();
                    return Err(object_store::Error::PermissionDenied {
                        path: location.to_string(),
                        source: Box::new(std::io::Error::other("transient checkpoint PUT error")),
                    });
                }
                self.inner.put_opts(location, payload, opts).await
            })
        }

        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }

        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }

        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }

        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }

        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let fail_active = Arc::new(AtomicBool::new(false));
    let failed_notify = Arc::new(tokio::sync::Notify::new());
    let store = Arc::new(FailNextCheckpoint {
        inner: Arc::new(object_store::memory::InMemory::new()),
        fail_active: fail_active.clone(),
        failed_notify: failed_notify.clone(),
    });
    let bucket = Arc::new(ObjectBucket::new(store, "").unrouted());
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///adv-f"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();

    let base_opts = Options {
        interval: Duration::from_secs(3600),
        upload_closed: true,
        ack_coalesce: Duration::ZERO,
        checkpoint_every: 1,
        checkpoint_min_on_close: 4,
        relocate: false,
        ..Options::default()
    };
    {
        let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
        let (cell, uploader) = open(
            recovering,
            crate::Options::default(),
            bucket.clone(),
            (1, base_opts.clone()),
            &host,
        )
        .await
        .unwrap();
        cell.made().unwrap();
        cell.write(ExtentId::new(CELL.id, 1), 0, &[1u8; BLOCK]).await.unwrap();
        cell.commit(None).await.unwrap();
        uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
        uploader.close().await;
        cell.close().await.unwrap();
    }

    fail_active.store(true, Ordering::SeqCst);
    let recovering = LocalCell::recover(dir.clone()).unwrap();
    let opts2 = Options { token: 2, ..base_opts.clone() };
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (2, opts2), &host)
            .await
            .unwrap();
    let commit_v = cell
        .commit_version(extent_frame::segment::NewVersion { id: 77, keep_last: None }, false)
        .await
        .unwrap();
    uploader.uploaded(commit_v).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), failed_notify.notified())
        .await
        .expect("periodic checkpoint PUT was not attempted");
    tokio::time::sleep(Duration::from_millis(50)).await;
    fail_active.store(false, Ordering::SeqCst);
    uploader.close().await;
    cell.close().await.unwrap();

    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    let ver = head.version(77).expect("version 77 must be in head");
    let cp_seg = head.checkpoint.expect("checkpoint must exist").0;
    assert!(
        cp_seg >= ver.at,
        "clean close skipped checkpoint after failed periodic checkpoint for named version 77! \
         version.at={}, head.checkpoint={:?}",
        ver.at,
        head.checkpoint
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn adv_clean_close_skips_checkpoint_for_uncheckpointed_named_version_after_reopen() {
    let base = Options {
        interval: Duration::from_secs(3600),
        ack_coalesce: Duration::ZERO,
        checkpoint_min_on_close: 4,
        relocate: false,
        ..Options::default()
    };

    let doc = Doc27::open(base.clone()).await;
    doc.segment(1..2, &[]).await;
    let bucket = doc.bucket.clone();
    let dir = doc.dir.clone();
    let host = doc.host.clone();
    doc.uploader.close().await;
    doc.cell.close().await.unwrap();
    drop(doc.cell);

    let reopen = |holder: u64, token: u64| {
        let dir = dir.clone();
        let bucket = bucket.clone();
        let host = host.clone();
        let opts = Options { token, ..base.clone() };
        async move {
            let recovering = LocalCell::recover(dir).unwrap();
            open(recovering, crate::Options::default(), bucket, (holder, opts), &host)
                .await
                .unwrap()
        }
    };

    let (cell, uploader) = reopen(2, 6).await;
    let epoch = cell
        .commit_version(extent_frame::segment::NewVersion { id: 55, keep_last: None }, false)
        .await
        .unwrap();
    uploader.uploaded(epoch).await.unwrap();
    let cut = uploader.cut_short();
    cut();
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);

    let (cell, uploader) = reopen(3, 7).await;
    cell.write(Doc27::extent(10), 0, &[10u8; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);

    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    let ver = head.version(55).expect("version 55 must be in head");
    let cp_seg = head.checkpoint.expect("checkpoint must exist").0;
    assert!(
        cp_seg >= ver.at,
        "clean close after reopen skipped checkpoint for uncheckpointed named version 55! \
         version.at={}, head.checkpoint={:?}",
        ver.at,
        head.checkpoint
    );
}

/// Review 255 (finding 1388): with `upload_closed: false` on a concurrent directory (`HostDir`),
/// an urgent upload or graceful close that rotates a segment while background framing runs must
/// still receive `SegmentReady` and complete without hanging.
#[tokio::test(flavor = "multi_thread")]
async fn uploader_with_upload_closed_false_wakes_when_background_framing_completes() {
    let tmp = tempfile::tempdir().unwrap();
    let local_host = crate::Host::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    let dir = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::make(&dir, description, Some("memory:///upload-closed-false"), None).unwrap();
        dir
    });

    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let memory = object_store::memory::InMemory::new();
    let bucket = Arc::new(ObjectBucket::new(Arc::new(memory), "").unrouted());
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let recovering = blocking(|| LocalCell::recover_unmade(dir).unwrap());
    let options = Options {
        token: 5,
        interval: Duration::from_secs(3600),
        upload_closed: false,
        ack_coalesce: Duration::ZERO,
        relocate: false,
        ..Options::default()
    };
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    blocking(|| cell.made().unwrap());

    // Multiple rounds of commit + urgent upload on a concurrent `HostDir` where background
    // framing races with `gather` -> `take_closed_or_pending`.
    for i in 1u64..=8 {
        let data = vec![i as u8; 64 * 1024];
        cell.write(Doc27::extent(i), 0, &data).await.unwrap();
        cell.commit(None).await.unwrap();
        let epoch = cell.last_commit().unwrap();
        tokio::time::timeout(Duration::from_secs(10), uploader.uploaded(epoch))
            .await
            .expect("uploader with upload_closed=false must wake on SegmentReady")
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(10), uploader.close())
        .await
        .expect("uploader close must not hang with upload_closed=false");
    cell.close().await.unwrap();
}

/// Reproducer: `local_cell`'s `bucket_layout_format` (`cell.rs:1653`, `wal.rs:686`) reads
/// `h.bucket().ratchet().storage()` (the host's home bucket ratchet) instead of the cell's own
/// member bucket gate (`bucket.storage_for(cell)`). When the home bucket is at storage 2 (v36)
/// while a member bucket is gated at storage 1 (v35), `LocalCell` + `Uploader` frame and upload
/// v36 segment footers and v36 own-extent footers directly into the storage-1 member bucket,
/// violating doc-28's storage ratchet contract.
#[tokio::test(flavor = "multi_thread")]
async fn routed_member_cell_upload_must_respect_member_storage_gate() {
    use bucket_cell::bucket::Bucket as _;
    use bucket_cell::layout::{self, FORMAT_STORAGE_V1};
    use bucket_cell::object_bucket::{Resolve, RoutedBucket};
    use std::collections::BTreeMap;

    struct Members(BTreeMap<u16, Arc<ObjectBucket>>);
    impl Resolve<ObjectBucket> for Members {
        fn open<'a>(
            &'a self,
            _home: &'a ObjectBucket,
            number: u16,
        ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, bucket_cell::Error>> {
            let found = self.0.get(&number).cloned().ok_or(bucket_cell::Error::NoBucket(number));
            Box::pin(async move { found })
        }
    }

    const MEMBER_CELL: CellId = CellId { tenant: 7, id: (2u64 << 48) | 5 };

    // Home bucket (bucket 1) is on storage 2 (current); member bucket (bucket 2) is gated at
    // storage 1 (v35).
    let home = Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), ""));
    bucket_cell::identity::format(&*home, &Default::default()).await.unwrap();
    let member = Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), ""));
    let v1_gates =
        formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
    member
        .put(layout::FORMATS, v1_gates.encode().into(), bucket_cell::bucket::PutMode::Create)
        .await
        .unwrap();
    bucket_cell::gates::load_for_host(&*member, member.ratchet()).await.unwrap();
    lifecycle::create(&*member, MEMBER_CELL, 0).await.unwrap();

    let routed = Arc::new(RoutedBucket::new(
        home.clone(),
        Arc::new(Members(BTreeMap::from([(2, member.clone())]))),
    ));
    assert_eq!(
        routed.ratchet().storage(),
        formats::gates::CURRENT_STORAGE,
        "home bucket must be on current storage version"
    );
    assert_eq!(
        routed.storage_for(MEMBER_CELL).await.unwrap(),
        1,
        "member bucket 2 must be gated at storage 1"
    );

    let tmp = tempfile::tempdir().unwrap();
    let local_host = crate::Host::new();
    assert_eq!(local_host.bucket().ratchet().storage(), formats::gates::CURRENT_STORAGE);
    let description =
        Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: MEMBER_CELL };
    let dir = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::make(&dir, description, Some("memory:///member-ratchet"), None).unwrap();
        dir
    });

    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let recovering = blocking(|| LocalCell::recover_unmade(dir).unwrap());
    let cell_opts = crate::Options { large_extent: 2 * BLOCK as u64, ..crate::Options::default() };
    let upload_opts = Options {
        token: 5,
        interval: Duration::from_secs(3600),
        ack_coalesce: Duration::ZERO,
        relocate: false,
        ..Options::default()
    };
    let (cell, uploader) =
        open(recovering, cell_opts, routed.clone(), (1, upload_opts), &host).await.unwrap();
    blocking(|| cell.made().unwrap());

    // Write both a small extent (stored in a segment object) and a large extent (stored in an
    // own-extent object), commit, and upload both to the storage-1 member bucket.
    let small = ExtentId::new(MEMBER_CELL.id, 1);
    let large = ExtentId::new(MEMBER_CELL.id, 2);
    cell.write(small, 0, &[0x11u8; BLOCK]).await.unwrap();
    cell.write(large, 0, &[0x22u8; 3 * BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    let epoch = cell.last_commit().unwrap();
    uploader.uploaded(epoch).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();

    // Every segment footer and own-extent footer uploaded into the storage-1 member bucket must be
    // encoded at v35 (`FORMAT_STORAGE_V1`), not v36.
    let all = member.list(&MEMBER_CELL.prefix()).await.unwrap();
    let mut checked_segments = 0usize;
    let mut checked_own = 0usize;
    for meta in &all {
        match layout::kind(&meta.key) {
            layout::Kind::Segment { .. } => {
                let obj = member.get(&meta.key).await.unwrap();
                let frame = extent_frame::Frame::of(&obj.bytes).unwrap();
                let range = frame.footer();
                let footer = &obj.bytes[range.start as usize..range.end as usize];
                let version: u32 = layout::decode(&footer[..4]).unwrap();
                assert_eq!(
                    version, FORMAT_STORAGE_V1,
                    "segment {} uploaded into storage-1 member bucket has footer v{version} \
                     instead of v{FORMAT_STORAGE_V1}",
                    meta.key
                );
                checked_segments += 1;
            }
            layout::Kind::Extent { .. } => {
                let obj = member.get(&meta.key).await.unwrap();
                let frame = extent_frame::Frame::of(&obj.bytes).unwrap();
                let range = frame.footer();
                let footer = &obj.bytes[range.start as usize..range.end as usize];
                let version: u32 = layout::decode(&footer[..4]).unwrap();
                assert_eq!(
                    version, FORMAT_STORAGE_V1,
                    "own-extent {} uploaded into storage-1 member bucket has footer v{version} \
                     instead of v{FORMAT_STORAGE_V1}",
                    meta.key
                );
                checked_own += 1;
            }
            _ => {}
        }
    }
    assert!(checked_segments > 0, "expected at least one uploaded segment in member bucket");
    assert!(checked_own > 0, "expected at least one uploaded own-extent in member bucket");
}

/// Board 14867: cancelling `open_with_head_cancellable` before the cell opens returns
/// `Failure::Cancelled`, decrements `host.uploaders` back to 0, and releases the `HostDir` claim
/// so an immediate subsequent open of the same directory succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn open_with_head_cancellable_releases_claim_and_uploader_count() {
    let tmp = tempfile::tempdir().unwrap();
    let local_host = crate::Host::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    let dir = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::make(&dir, description, Some("memory:///cancel-open"), None).unwrap();
        dir
    });

    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let memory = object_store::memory::InMemory::new();
    let bucket = Arc::new(ObjectBucket::new(Arc::new(memory), "").unrouted());
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let recovering = blocking(|| LocalCell::recover_unmade(dir).unwrap());
    let options = Options { token: 5, relocate: false, ..Options::default() };

    let cancelled = open_with_head_cancellable(
        recovering,
        crate::Options::default(),
        bucket.clone(),
        (1, options.clone()),
        &host,
        None,
        Some(futures::future::ready(()).boxed()),
    )
    .await;
    assert_eq!(cancelled.err(), Some(Failure::Cancelled));
    assert_eq!(*local_host.uploaders().borrow(), 0, "cancelled open must release uploader count");

    // The HostDir claim must already be released so opening the same directory succeeds right away.
    let recovering = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::recover_unmade(dir).unwrap()
    });
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket, (2, options), &host).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();
    assert_eq!(*local_host.uploaders().borrow(), 0);
}

/// Board 14867 (hotbed review 261): if the bucket runtime shuts down before the spawned uploader
/// task runs to completion, `open_with_head_cancellable` does not strand on `stopped.stopped()`,
/// decrements `host.uploaders`, and releases the `HostDir` claim.
#[tokio::test(flavor = "multi_thread")]
async fn open_with_head_cancellable_runtime_shutdown_does_not_strand_opener() {
    let tmp = tempfile::tempdir().unwrap();
    let local_host = crate::Host::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    let dir = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::make(&dir, description, Some("memory:///shutdown-open"), None).unwrap();
        dir
    });

    let dead_rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let dead_host = Runtime {
        handle: dead_rt.handle().clone(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    tokio::task::spawn_blocking(move || dead_rt.shutdown_timeout(Duration::from_millis(10)))
        .await
        .unwrap();

    let memory = object_store::memory::InMemory::new();
    let bucket = Arc::new(ObjectBucket::new(Arc::new(memory), "").unrouted());
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let recovering = blocking(|| LocalCell::recover_unmade(dir).unwrap());
    let options = Options { token: 5, relocate: false, ..Options::default() };

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        open_with_head_cancellable(
            recovering,
            crate::Options::default(),
            bucket.clone(),
            (1, options.clone()),
            &dead_host,
            None,
            None,
        ),
    )
    .await
    .expect("open_with_head_cancellable must not strand when uploader runtime is shut down");
    assert!(res.is_err(), "opening on a shut-down runtime must fail");
    assert_eq!(
        *local_host.uploaders().borrow(),
        0,
        "failed open on shut-down runtime must release uploader count"
    );

    // The HostDir claim must already be released so opening on a live runtime succeeds at once.
    let live_host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let recovering = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::recover_unmade(dir).unwrap()
    });
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket, (2, options), &live_host)
            .await
            .unwrap();
    uploader.close().await;
    cell.close().await.unwrap();
    assert_eq!(*local_host.uploaders().borrow(), 0);
}

/// Board 14867 (hotbed review 264 #1450): if the bucket runtime shuts down *after* the uploader
/// has started while `uploader.uploaded(epoch)` is pending, abnormal task destruction publishes a
/// terminal failure to progress waiters (`Shared.changed`) so waiters wake up instead of hanging.
#[tokio::test(flavor = "multi_thread")]
async fn open_with_head_cancellable_runtime_shutdown_after_start_wakes_upload_waiters() {
    let tmp = tempfile::tempdir().unwrap();
    let local_host = crate::Host::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    let dir = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::make(&dir, description, Some("memory:///shutdown-mid-upload"), None).unwrap();
        dir
    });

    let upload_rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let upload_host = Runtime {
        handle: upload_rt.handle().clone(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let gated = Arc::new(GatedSegments::new());
    let bucket = Arc::new(ObjectBucket::new(gated.clone(), "").unrouted());
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let recovering = blocking(|| LocalCell::recover_unmade(dir).unwrap());
    let options = Options {
        token: 5,
        interval: Duration::from_secs(3600),
        relocate: true,
        ..Options::default()
    };

    let (cell, uploader) = open_with_head_cancellable(
        recovering,
        crate::Options::default(),
        bucket,
        (1, options),
        &upload_host,
        None,
        None,
    )
    .await
    .unwrap();
    blocking(|| cell.made().unwrap());

    let _gate = gated.gate();
    let extent = ExtentId::new(CELL.id, 1);
    cell.write(extent, 0, &[0xABu8; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    let epoch = cell.last_commit().unwrap();

    // Start `uploaded(epoch)` and wait until the segment PUT is actively parked at `gated`.
    let mut waiting = Box::pin(uploader.uploaded(epoch));
    let mut parked = Box::pin(gated.held());
    let reached_gate = futures::future::select(&mut waiting, &mut parked).await;
    assert!(
        matches!(reached_gate, futures::future::Either::Right(_)),
        "segment PUT must park at gate while uploaded(epoch) is pending"
    );

    // Shut down the bucket runtime while the uploader task is live and `waiting` is pending.
    std::thread::spawn(move || upload_rt.shutdown_timeout(Duration::from_millis(10)))
        .join()
        .unwrap();

    let waited = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("uploaded(epoch) must wake up on abnormal uploader shutdown, not hang");
    assert!(waited.is_err(), "abnormally destroyed uploader must fail pending progress waiters");
    tokio::time::timeout(Duration::from_secs(5), uploader.close())
        .await
        .expect("uploader.close() must return promptly after abnormal shutdown");
    cell.close().await.unwrap();
    assert_eq!(*local_host.uploaders().borrow(), 0);
}

/// Board 14867 (hotbed review 266 #1456, review 267 #1470): if the bucket runtime shuts down
/// while a real production relocation worker is executing, `host.uploaders` stays non-zero and
/// `uploader.close()` waits until that relocation worker releases its `ChildGuard` and `LocalCell`.
#[tokio::test(flavor = "multi_thread")]
async fn open_with_head_cancellable_runtime_shutdown_waits_for_real_relocation_worker() {
    let _scenario = fail::FailScenario::setup();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let entered_tx = std::sync::Mutex::new(Some(entered_tx));
    let release_rx = std::sync::Mutex::new(Some(release_rx));
    fail::cfg_callback("upload::relocating", move || {
        if let Some(tx) = entered_tx.lock().unwrap().take() {
            // Receiver may have timed out if the test aborted early.
            let _ = tx.send(());
        }
        if let Some(rx) = release_rx.lock().unwrap().take() {
            // Sender drops if the test unwinds; unblock the relocation worker either way.
            let _ = rx.recv();
        }
    })
    .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let local_host = crate::Host::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    let dir = blocking(|| {
        let dir = crate::HostDir::new_on(&local_host, tmp.path()).unwrap();
        LocalCell::make(&dir, description, Some("memory:///shutdown-relocate"), None).unwrap();
        dir
    });

    let upload_rt =
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let upload_host = Runtime {
        handle: upload_rt.handle().clone(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let memory = object_store::memory::InMemory::new();
    let bucket = Arc::new(ObjectBucket::new(Arc::new(memory), "").unrouted());
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let recovering = blocking(|| LocalCell::recover_unmade(dir).unwrap());
    let options = Options {
        token: 5,
        interval: Duration::from_millis(20),
        checkpoint_every: 1,
        ack_coalesce: Duration::ZERO,
        relocate: true,
        ..Options::default()
    };

    let (cell, uploader) = open_with_head_cancellable(
        recovering,
        crate::Options::default(),
        bucket,
        (1, options),
        &upload_host,
        None,
        None,
    )
    .await
    .unwrap();
    blocking(|| cell.made().unwrap());

    // Commit a segment so the first checkpoint triggers a real relocation worker.
    for seq in 1..=4u64 {
        cell.write(ExtentId::new(CELL.id, seq), 0, &[seq as u8; BLOCK]).await.unwrap();
    }
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();

    // Wait until the real production relocation worker enters `upload::relocating`.
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("real relocation worker must enter upload::relocating");

    // Shut down the bucket runtime while the real relocation worker is still blocked inside it.
    std::thread::spawn(move || upload_rt.shutdown_timeout(Duration::from_millis(50)))
        .join()
        .unwrap();

    // Without the test holding any token of its own, `host.uploaders` must stay 1 and
    // `uploader.close()` must wait until the real relocation worker drops its `ChildGuard`.
    assert_eq!(
        *local_host.uploaders().borrow(),
        1,
        "uploader count must stay 1 while the real relocation worker is still alive"
    );
    let mut closing = Box::pin(uploader.close());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut closing).await.is_err(),
        "uploader.close() must not return while the real relocation worker holds the cell"
    );

    // Release the relocation worker and verify teardown finishes cleanly.
    release_tx.send(()).unwrap();
    fail::remove("upload::relocating");
    tokio::time::timeout(Duration::from_secs(5), closing)
        .await
        .expect("uploader.close() must complete once the real relocation worker finishes");
    cell.close().await.unwrap();
    assert_eq!(*local_host.uploaders().borrow(), 0);
}

#[test]
fn bucket_runtime_threads_scale_with_cpus_and_override() {
    // Small hosts preserve legacy clamp(2, 8).
    assert_eq!(super::bucket_runtime_threads_for(1, None), 2);
    assert_eq!(super::bucket_runtime_threads_for(2, None), 2);
    assert_eq!(super::bucket_runtime_threads_for(4, None), 4);
    assert_eq!(super::bucket_runtime_threads_for(8, None), 8);
    // Larger hosts scale sublinearly up to 32 workers (board 15560).
    assert_eq!(super::bucket_runtime_threads_for(16, None), 12);
    assert_eq!(super::bucket_runtime_threads_for(32, None), 20);
    assert_eq!(super::bucket_runtime_threads_for(48, None), 28);
    assert_eq!(super::bucket_runtime_threads_for(64, None), 32);
    assert_eq!(super::bucket_runtime_threads_for(128, None), 32);
    // Env override respected and clamped to 1..=64; invalid values fall back.
    assert_eq!(super::bucket_runtime_threads_for(64, Some("10")), 10);
    assert_eq!(super::bucket_runtime_threads_for(4, Some("999")), 64);
    assert_eq!(super::bucket_runtime_threads_for(32, Some("0")), 20);
    assert_eq!(super::bucket_runtime_threads_for(32, Some("not-a-number")), 20);
}

/// board 16161 (doc-33 Take step 5, rule `wal_acks_after_state`): a host back with a WAL holding
/// some of the cell opens it eagerly, its first state counted before it serves, as its open
/// acknowledges and trims that WAL's prefix the cell holds; another host, holding none of it, the
/// migration, opens lazily, its first state counted after.
#[tokio::test(flavor = "multi_thread")]
async fn takes_open_lazily_only_on_hosts_holding_no_wal_of_the_cell() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let scenario = fail::FailScenario::setup();
    let lazy = Arc::new(AtomicU64::new(0));
    let opened_lazily = lazy.clone();
    fail::cfg_callback("writer::first_state", move || {
        opened_lazily.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    // Nothing uploaded but what a test waits for.
    let options = Options { interval: Duration::from_secs(3600), ..Options::default() };
    let doc = Doc27::open(options.clone()).await;
    doc.segment(1..2, &[]).await;
    doc.cell.write(Doc27::extent(2), 0, &[2; BLOCK]).await.unwrap();
    doc.cell.commit(None).await.unwrap();
    let Doc27 { host, bucket, dir, cell, uploader } = doc;
    uploader.cut_short()();
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);

    let recovering = LocalCell::recover(dir.clone()).unwrap();
    assert!(recovering.has_wal(), "its WAL holds the commit not uploaded");
    let opening = (2, Options { token: 6, ..options.clone() });
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), opening, &host).await.unwrap();
    let writer = uploader.shared.writer().unwrap();
    assert!(writer.counted(), "opened eagerly: its first state already counted");
    writer.settle().await.unwrap();
    assert_eq!(lazy.load(Ordering::SeqCst), 0, "opened eagerly: its WAL held some of the cell");
    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    assert_eq!(head.state.map(|(epoch, _)| epoch), Some(head.epoch), "its first state counted");
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);

    let elsewhere = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&elsewhere, description, Some("memory:///doc-27"), None).unwrap();
    let recovering = LocalCell::recover_unmade(elsewhere).unwrap();
    assert!(!recovering.has_wal());
    let opening = (3, Options { token: 7, ..options });
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), opening, &host).await.unwrap();
    cell.made().unwrap();
    let writer = uploader.shared.writer().unwrap();
    // Drive the lazy first-state PUT (`First::put` is a `Shared` future) before asserting the
    // failpoint fired; checking before `settle()` races the background settling task (board 16839).
    writer.settle().await.unwrap();
    assert_eq!(lazy.load(Ordering::SeqCst), 1, "opened lazily: its WAL holds nothing of it");
    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    assert_eq!(head.state.map(|(epoch, _)| epoch), Some(head.epoch), "its first state counted");
    for sequence in 1..3 {
        assert!(writer.location(Doc27::extent(sequence)).is_some(), "{sequence}, carried");
    }
    uploader.close().await;
    cell.close().await.unwrap();
    scenario.teardown();
}

/// Review 738 (doc-33 Take step 5): a lazy open tells nothing it recovered uploaded before its
/// first state counts, the segments its take walked being lost otherwise to a take going on from a
/// late state; and its first state's GET finding the cell taken over fails its uploader, which then
/// admits nothing more.
#[tokio::test(flavor = "multi_thread")]
async fn lazy_opens_tell_nothing_uploaded_before_their_first_state_counts() {
    let scenario = fail::FailScenario::setup();
    // The first state's PUT held while `held` says so.
    let held = Arc::new((std::sync::Mutex::new(true), std::sync::Condvar::new()));
    let holding = held.clone();
    fail::cfg_callback("writer::first_state", move || {
        let (lock, released) = &*holding;
        let mut on = lock.lock().unwrap();
        while *on {
            on = released.wait(on).unwrap();
        }
    })
    .unwrap();
    let release = |held: &Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>, on: bool| {
        *held.0.lock().unwrap() = on;
        held.1.notify_all();
    };
    let options = Options { interval: Duration::from_secs(3600), ..Options::default() };
    let doc = Doc27::open(options.clone()).await;
    doc.segment(1..3, &[]).await;
    let tip = doc.cell.last_commit().unwrap();
    let Doc27 { host, bucket, cell, uploader, .. } = doc;
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);
    let elsewhere = |holder: u64, token: u64| {
        let (bucket, host, options) = (bucket.clone(), host.clone(), options.clone());
        async move {
            let dir = MemDir::new();
            let description =
                Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
            LocalCell::make(&dir, description, Some("memory:///doc-27"), None).unwrap();
            let recovering = LocalCell::recover_unmade(dir).unwrap();
            let opening = (holder, Options { token, ..options });
            let (cell, uploader) =
                open(recovering, crate::Options::default(), bucket, opening, &host).await.unwrap();
            cell.made().unwrap();
            (cell, uploader)
        }
    };

    let (cell, uploader) = elsewhere(3, 7).await;
    assert_eq!(cell.last_commit().unwrap(), tip, "recovered");
    assert!(uploader.last_uploaded() < epoch_of(tip), "told uploaded before its state counts");
    release(&held, false);
    uploader.uploaded(tip).await.unwrap();
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);

    release(&held, true);
    let (cell, uploader) = elsewhere(4, 8).await;
    let taken = bucket_cell::testing::take(&*bucket, CELL, 0x55, 9).await;
    assert!(taken.is_ok(), "taken over while its first state's PUT is held");
    release(&held, false);
    let waited = uploader.uploaded(tip).await;
    assert!(waited.is_err(), "its first state's GET found the cell taken: {waited:?}");
    assert!(uploader.failed().is_some(), "its uploader failed, admitting nothing more");
    uploader.close().await;
    let _ = cell.close().await;
    scenario.teardown();
}

/// Review 740: a clean close waiting on a lazy open's first state gives it up once cut short,
/// so that a writer opening the cell again here waits for nothing the bucket holds up.
#[tokio::test(flavor = "multi_thread")]
async fn clean_closes_cut_short_give_up_counting_a_first_state() {
    let scenario = fail::FailScenario::setup();
    let held = Arc::new((std::sync::Mutex::new(true), std::sync::Condvar::new()));
    let holding = held.clone();
    fail::cfg_callback("writer::first_state", move || {
        let (lock, released) = &*holding;
        let mut on = lock.lock().unwrap();
        while *on {
            on = released.wait(on).unwrap();
        }
    })
    .unwrap();
    let options = Options { interval: Duration::from_secs(3600), ..Options::default() };
    let doc = Doc27::open(options.clone()).await;
    doc.segment(1..2, &[]).await;
    let Doc27 { host, bucket, cell, uploader, .. } = doc;
    uploader.close().await;
    cell.close().await.unwrap();
    drop(cell);
    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///doc-27"), None).unwrap();
    let recovering = LocalCell::recover_unmade(dir).unwrap();
    let opening = (3, Options { token: 7, ..options });
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), opening, &host).await.unwrap();
    cell.made().unwrap();
    // Cut short once its close waits on the first state, not before.
    let settling = Arc::new(tokio::sync::Notify::new());
    let waiting = settling.clone();
    fail::cfg_callback("upload::settling", move || waiting.notify_one()).unwrap();
    let cut_short = uploader.cut_short();
    let closing = tokio::spawn(async move { uploader.close().await });
    settling.notified().await;
    cut_short();
    closing.await.unwrap();
    assert!(!bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().trusted(), "mid-take");
    *held.0.lock().unwrap() = false;
    held.1.notify_all();
    let _ = cell.close().await;
    scenario.teardown();
}

/// Board 16540 (review 826 #4876, #4884, #4885): `Uploader::fork_version` reuses the writer's
/// in-memory `State` captured when the version's cutting segment was acknowledged
/// (`CheckpointHint::State`), reading neither checkpoints nor segment footers from the bucket even
/// when an earlier checkpoint exists and later commits advanced `writer.state()` past the version.
/// Also verifies that explicit `drop_versions` and rolling `keep_last` retention prune cached
/// writer snapshots so long-lived cells never leak historical states.
#[tokio::test(flavor = "multi_thread")]
async fn live_fork_version_reuses_writer_state_without_reading_checkpoints_or_segments() {
    #[derive(Debug)]
    struct RecordingStore {
        inner: object_store::memory::InMemory,
        ops: std::sync::Mutex<Vec<(&'static str, String)>>,
    }

    impl std::fmt::Display for RecordingStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "RecordingStore")
        }
    }

    impl object_store::ObjectStore for RecordingStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.ops.lock().unwrap().push(("PUT", location.to_string()));
            self.inner.put_opts(location, payload, opts)
        }

        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.ops.lock().unwrap().push(("PUT_MP", location.to_string()));
            self.inner.put_multipart_opts(location, opts)
        }

        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let kind = if options.head {
                "HEAD"
            } else if options.range.is_some() {
                "GET_RANGE"
            } else {
                "GET"
            };
            self.ops.lock().unwrap().push((kind, location.to_string()));
            self.inner.get_opts(location, options)
        }

        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.ops
                .lock()
                .unwrap()
                .push(("LIST", prefix.map_or_else(String::new, ToString::to_string)));
            self.inner.list(prefix)
        }

        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.ops
                .lock()
                .unwrap()
                .push(("LIST_DELIM", prefix.map_or_else(String::new, ToString::to_string)));
            self.inner.list_with_delimiter(prefix)
        }

        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let store = Arc::new(RecordingStore {
        inner: object_store::memory::InMemory::new(),
        ops: std::sync::Mutex::new(Vec::new()),
    });
    let bucket = Arc::new(ObjectBucket::new(store.clone(), "").unrouted());
    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///board-16540"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
    let options = Options {
        token: 5,
        interval: Duration::from_secs(3600),
        relocate: false,
        ..Options::default()
    };
    let (cell, uploader) =
        open(recovering, crate::Options::default(), bucket.clone(), (1, options), &host)
            .await
            .unwrap();
    cell.made().unwrap();

    // 1. Write segment 0 and checkpoint it so an earlier checkpoint exists in the bucket.
    cell.write(ExtentId { cell: CELL.id, sequence: 1 }, 0, &[1u8; BLOCK]).await.unwrap();
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();
    uploader.shared.writer().unwrap().checkpoint().await.unwrap();

    // 2. Write additional extents, commit them, and cut version 1.
    for seq in 2..4 {
        cell.write(ExtentId { cell: CELL.id, sequence: seq }, 0, &[seq as u8; BLOCK])
            .await
            .unwrap();
    }
    cell.commit(None).await.unwrap();
    let version = extent_frame::segment::NewVersion { id: 1, keep_last: None };
    let c1 = cell.commit_version(version, false).await.unwrap();
    uploader.uploaded(c1).await.unwrap();

    let writer = uploader.shared.writer().unwrap();
    let parent_head = writer.head().await;
    let v1_at =
        parent_head.versions.iter().find(|v| v.id == 1).expect("version 1 named in head").at;
    let v1_epoch = parent_head.epoch_of(v1_at).expect("epoch of v1_at");
    let expected_ckpt = parent_head.paths.checkpoint(CELL, v1_at, v1_epoch);
    let parent_head_key = bucket_cell::layout::head(CELL);
    assert!(
        v1_at > 0,
        "version 1 should be cut past segment 0 so segment-0 check cannot mask bugs"
    );

    // 3. Advance the writer with another committed & uploaded segment AFTER version 1 so
    //    `writer.state().through` is strictly past `v1_at`.
    for seq in 4..6 {
        cell.write(ExtentId { cell: CELL.id, sequence: seq }, 0, &[seq as u8; BLOCK])
            .await
            .unwrap();
    }
    cell.commit(None).await.unwrap();
    uploader.uploaded(cell.last_commit().unwrap()).await.unwrap();

    assert!(
        writer.version_state(1, v1_at).is_some(),
        "writer must retain version 1's snapshot at its real cutting segment v1_at={v1_at} after advancing"
    );

    // 4. Clear recorded operations, run live `fork_version`, and verify every bucket request:
    //    - 0 `GET_RANGE` (no segment footer reads)
    //    - 0 `LIST`/`LIST_DELIM` on any `ckpt` prefix (no checkpoint discovery listings)
    //    - 0 `GET` on any `ckpt` or `seg` key (no checkpoint or segment recovery reads)
    //    - Exactly 1 doc-18/doc-33 version-fencing parent scan (`states::trusted_waiting`: on
    //      layout 39, `head::read` brackets the epoch-state read with 2 parent head GETs + 1
    //      `e` delimiter list + 1 `e/*/state` list + 1 `e/*/state/*` GET; on layout 38, 1 parent
    //      head GET and 0 epoch-state reads)
    //    - Exactly 1 exact-key `HEAD` on `expected_ckpt` (for `CELL` at `v1_at`), followed by
    //      `PUT` of `expected_ckpt` built directly from `CheckpointHint::State` (review 834 #4919).
    store.ops.lock().unwrap().clear();
    let child_id = CellId { tenant: CELL.tenant, id: CELL.id + 1 };
    let child = bucket_cell::layout::Child { cell: child_id, owner: 0 };
    let inheriting = uploader.inheriting(child).await.unwrap();
    uploader.fork_version(1, child, inheriting).await.unwrap();
    let recorded = std::mem::take(&mut *store.ops.lock().unwrap());

    assert!(
        !recorded.iter().any(|(op, _)| *op == "GET_RANGE"),
        "board 16540: live fork_version must not read segment footers via GET_RANGE: {recorded:?}"
    );
    assert!(
        !recorded
            .iter()
            .any(|(op, key)| (*op == "LIST" || *op == "LIST_DELIM") && key.contains("ckpt")),
        "board 16540: live fork_version must not list ckpt prefixes: {recorded:?}"
    );
    assert!(
        !recorded
            .iter()
            .any(|(op, key)| *op == "GET" && (key.contains("ckpt") || key.contains("seg"))),
        "board 16540: live fork_version must not GET checkpoints or segments: {recorded:?}"
    );
    let state_lists = recorded
        .iter()
        .filter(|(op, key)| (*op == "LIST" || *op == "LIST_DELIM") && key.contains("/state"))
        .count();
    let state_gets =
        recorded.iter().filter(|(op, key)| *op == "GET" && key.contains("/state/")).count();
    assert!(
        state_lists <= 1 && state_gets <= 1,
        "board 16540: live fork_version must perform at most 1 epoch-state list+get for version fencing (got lists={state_lists}, gets={state_gets}): {recorded:?}"
    );
    let expected_head_gets = if state_lists > 0 { 2 } else { 1 };
    let parent_head_gets =
        recorded.iter().filter(|(op, key)| *op == "GET" && key == &parent_head_key).count();
    assert_eq!(
        parent_head_gets, expected_head_gets,
        "board 16540: live fork_version must perform exactly one trusted parent head read ({expected_head_gets} head GETs): {recorded:?}"
    );
    let ckpt_heads: Vec<&str> = recorded
        .iter()
        .filter(|(op, key)| *op == "HEAD" && key.contains("ckpt"))
        .map(|(_, key)| key.as_str())
        .collect();
    assert_eq!(
        ckpt_heads,
        vec![expected_ckpt.as_str()],
        "board 16540: checkpoint_at_with must exact-key HEAD only the target checkpoint {expected_ckpt}: {recorded:?}"
    );
    assert!(
        recorded.iter().any(|(op, key)| *op == "PUT" && key == &expected_ckpt),
        "board 16540: checkpoint_at_with must PUT the target checkpoint {expected_ckpt}: {recorded:?}"
    );

    // Recover the child cell from its fork origin and confirm it sees exactly version 1's extents
    // (1..4), not 4..6.
    let child_head = bucket_cell::head::get(&*bucket, child_id).await.unwrap().unwrap();
    let recovered =
        bucket_cell::recovery::recover_under(&*bucket, child_id, child_head.origin(), &cell.keys())
            .await
            .unwrap();
    assert!(recovered.state.extents.contains_key(&ExtentId { cell: CELL.id, sequence: 1 }));
    assert!(recovered.state.extents.contains_key(&ExtentId { cell: CELL.id, sequence: 3 }));
    assert!(!recovered.state.extents.contains_key(&ExtentId { cell: CELL.id, sequence: 4 }));

    // 5. Dropping version 1 must prune its cached snapshot at its real `v1_at` (review 826 #4884).
    uploader.drop_versions(&BTreeSet::from([1])).await.unwrap();
    assert!(
        writer.version_state(1, v1_at).is_none(),
        "dropped version 1 snapshot at v1_at={v1_at} must be removed from Writer"
    );

    // 6. Rolling retention (`keep_last = Some(1)`) must prune evicted snapshots without explicit
    //    `drop_versions` calls so long-lived writers never leak snapshots (review 826 #4876).
    let mut prev_id_and_at: Option<(u64, u64)> = None;
    for id in 2u64..=12 {
        cell.write(ExtentId { cell: CELL.id, sequence: 100 + id }, 0, &[id as u8; BLOCK])
            .await
            .unwrap();
        cell.commit(None).await.unwrap();
        let c = cell
            .commit_version(extent_frame::segment::NewVersion { id, keep_last: Some(1) }, false)
            .await
            .unwrap();
        uploader.uploaded(c).await.unwrap();
        let at = writer
            .head()
            .await
            .versions
            .iter()
            .find(|v| v.id == id)
            .expect("latest rolling version named")
            .at;
        assert!(writer.version_state(id, at).is_some(), "latest rolling version {id} cached");
        if let Some((old_id, old_at)) = prev_id_and_at {
            assert!(
                writer.version_state(old_id, old_at).is_none(),
                "rolling keep_last=1 must prune evicted version {old_id} snapshot"
            );
        }
        assert!(
            writer.version_state_count() <= 1,
            "keep_last=1 must retain at most 1 version snapshot, got {}",
            writer.version_state_count()
        );
        prev_id_and_at = Some((id, at));
    }

    uploader.close().await;
    cell.close().await.unwrap();
}

/// board 16717: end-to-end POSIX WAL (`Fsync::Wal`) lifecycle — commit synced to WAL +
/// `<C>head.wal = Some(W_A)` before ack, hard crash before cold upload, foreign host refused
/// with `Error::WalHeld { wal: W_A }`, read-only inspect still succeeds reporting `W_A`, same-WAL
/// reattach on a fresh host replays data + uploads to cold + detaches `<C>head.wal = None`, after
/// which the foreign host takes over and reads the recovered commits.
#[tokio::test(flavor = "multi_thread")]
async fn posix_wal_commit_crash_foreign_refusal_reattach_and_detach() {
    use crate::posix_wal::{PosixWal, WalOptions};
    use bucket_cell::layout::Fsync;

    let memory = bucket_cell::fetch::Memory::new();
    let runtime = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::Host::new(
            bucket_cell::keys::testing::host_kms(),
            memory.keys().clone(),
        ),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let wal_dir_a = tempfile::tempdir().unwrap();
    let wal_dir_b = tempfile::tempdir().unwrap();
    let wal_opts =
        WalOptions { segment_bytes: 256 * 1024, preallocate_segments: 1, max_bytes: None };
    let wal_a = PosixWal::open(wal_dir_a.path(), wal_opts).await.unwrap();
    let wal_id_a = wal_a.id();
    let wal_b = PosixWal::open(wal_dir_b.path(), wal_opts).await.unwrap();
    assert_ne!(wal_id_a, wal_b.id());

    let dir_a = MemDir::new();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    let kind = bucket_cell::cell::Kind::Disk;
    LocalCell::make(&dir_a, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();

    // Open with `interval = Duration::MAX` and `upload_closed = false` so cold uploads do not
    // run before our simulated host crash.
    let opts_a = Options {
        token: 5,
        interval: Duration::MAX,
        upload_closed: false,
        wal: Some(wal_a.clone()),
        fsync: Fsync::Wal,
        ..Options::default()
    };
    let (cell_a, uploader_a) = open(
        LocalCell::recover_unmade(dir_a.clone()).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, opts_a),
        &runtime,
    )
    .await
    .unwrap();
    cell_a.made().unwrap();
    assert!(uploader_a.waits_for_wal());

    let ext1 = ExtentId::new(CELL.id, 1);
    let payload1 = vec![0x5Au8; 8192];
    cell_a.write(ext1, 0, &payload1).await.unwrap();
    cell_a.commit_ordered(Some(b"wal-commit-1")).await.unwrap();
    let epoch1 = cell_a.last_commit().unwrap();
    uploader_a.make_wal_durable(epoch1).await.unwrap();

    // `<C>head.wal` must name `wal_id_a` and `<C>head.level` must be `Some(Fsync::Wal)` before ack,
    // while cold object storage still holds no uploaded commits.
    let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
    assert_eq!(head.wal, Some(wal_id_a));
    assert_eq!(head.level, Some(Fsync::Wal));
    assert_eq!(uploader_a.wal_id(), Some(wal_id_a));
    assert_eq!(uploader_a.status().unwrap().fsync, Fsync::Wal);
    assert_eq!(uploader_a.status().unwrap().wal, Some(wal_id_a));
    assert_eq!(uploader_a.last_uploaded(), 0);

    // Simulate a hard host crash: cut short without clean close and drop `wal_a` (releasing flock
    // as when a dead pod/node loses its lock and PVC detaches).
    (uploader_a.cut_short())();
    uploader_a.close().await;
    drop(cell_a);
    drop(wal_a);

    // Foreign host B (different WAL UUID `wal_b`) MUST be refused with `Error::WalHeld`.
    let dir_b = MemDir::new();
    LocalCell::make(&dir_b, description, Some("memory:///cells"), Some(kind)).unwrap();
    let opts_b =
        Options { token: 6, wal: Some(wal_b.clone()), fsync: Fsync::Ordered, ..Options::default() };
    let refused = open(
        LocalCell::recover_unmade(dir_b.clone()).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (2, opts_b.clone()),
        &runtime,
    )
    .await;
    match refused {
        Err(Failure::Bucket(bucket_cell::Error::WalHeld { cell, wal })) => {
            assert_eq!(cell, CELL);
            assert_eq!(wal, wal_id_a);
        }
        Ok(_) => panic!("foreign host B must not take over WAL-held cell"),
        Err(other) => panic!("expected WalHeld, got {other:?}"),
    }

    // Read-only inspection from foreign host B (on a previously-made local cell directory) MUST
    // still succeed even when `opts_b.wal != head.wal`, reporting `wal == Some(wal_id_a)` and
    // `fsync == Fsync::Wal` so operators can identify the owning StatefulSet PVC.
    let dir_a_ro = dir_a.clone();
    let claimed_ro = LocalCell::claim_read_only(dir_a_ro).unwrap();
    let inspected = inspect_cancellable(claimed_ro, bucket.clone(), opts_b.clone(), &runtime, None)
        .await
        .unwrap();
    let dur = inspected.durability.expect("bucket-backed cell has durability metadata");
    assert_eq!(dur.fsync, Fsync::Wal);
    assert_eq!(dur.wal, Some(wal_id_a));

    // Reattach the SAME WAL volume (`wal_dir_a`) on a fresh host C with empty local JBOD.
    let wal_a_reattached = PosixWal::open(wal_dir_a.path(), wal_opts).await.unwrap();
    assert_eq!(wal_a_reattached.id(), wal_id_a);
    assert_eq!(wal_a_reattached.recovered_cells(), vec![CELL]);

    let dir_c = MemDir::new();
    LocalCell::make(&dir_c, description, Some("memory:///cells"), Some(kind)).unwrap();
    let opts_c = Options {
        token: 6,
        interval: Duration::from_millis(50),
        wal: Some(wal_a_reattached.clone()),
        // Omit `fsync: Fsync::Wal`: persisted `head.level == Some(Fsync::Wal)` must re-activate it!
        fsync: Fsync::Ordered,
        ..Options::default()
    };
    let (cell_c, uploader_c) = open(
        LocalCell::recover_unmade(dir_c).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (3, opts_c),
        &runtime,
    )
    .await
    .unwrap();
    cell_c.made().unwrap();
    assert!(uploader_c.waits_for_wal(), "head.level == Some(Fsync::Wal) must persist across opens");
    assert_eq!(cell_c.root().unwrap(), b"wal-commit-1");
    let mut got = vec![0u8; payload1.len()];
    cell_c.read(ext1, 0, &mut got).unwrap();
    assert_eq!(got, payload1);

    // Wait for cold upload to catch up, then verify `<C>head.wal` detaches to `None`.
    uploader_c.uploaded(cell_c.last_commit().unwrap()).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let head = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap();
        if head.wal.is_none() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "head.wal did not detach after cold upload ack"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    uploader_c.close().await;
    cell_c.close().await.unwrap();

    // Now foreign host B (holding `wal_b`) takes over cleanly and reads the uploaded state!
    let dir_b2 = MemDir::new();
    LocalCell::make(&dir_b2, description, Some("memory:///cells"), Some(kind)).unwrap();
    let opts_b2 = Options { token: 7, wal: Some(wal_b.clone()), ..Options::default() };
    let (cell_b2, uploader_b2) = open(
        LocalCell::recover_unmade(dir_b2).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (4, opts_b2),
        &runtime,
    )
    .await
    .unwrap();
    cell_b2.made().unwrap();
    assert_eq!(cell_b2.root().unwrap(), b"wal-commit-1");
    let mut got_b2 = vec![0u8; payload1.len()];
    let got_b2 = match cell_b2.read(ext1, 0, &mut got_b2) {
        Ok(()) => got_b2,
        Err(err) => {
            let loc = err
                .downcast_ref::<crate::BucketData>()
                .unwrap_or_else(|| panic!("unexpected read error: {err:#}"))
                .location
                .clone();
            let fetcher = bucket_cell::fetch::Fetcher::new(
                bucket.clone(),
                Budget::new(Limits::UNBOUNDED),
                memory.clone(),
                None,
            );
            fetcher
                .read(ext1, &loc, 0, loc.len, bucket_cell::fetch::Priority::Demand)
                .await
                .unwrap()
        }
    };
    assert_eq!(got_b2, payload1);
    uploader_b2.close().await;
    cell_b2.close().await.unwrap();
}

/// board 16717: `force_drop_wal` explicitly clears a foreign POSIX WAL marker and takes over from
/// cold bucket state, discarding un-uploaded WAL commits.
#[tokio::test(flavor = "multi_thread")]
async fn posix_wal_force_drop_wal_clears_marker_and_takes_over() {
    use crate::posix_wal::{PosixWal, WalOptions};
    use bucket_cell::layout::Fsync;

    let memory = bucket_cell::fetch::Memory::new();
    let runtime = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::Host::new(
            bucket_cell::keys::testing::host_kms(),
            memory.keys().clone(),
        ),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let wal_dir_a = tempfile::tempdir().unwrap();
    let wal_dir_b = tempfile::tempdir().unwrap();
    let wal_opts =
        WalOptions { segment_bytes: 256 * 1024, preallocate_segments: 1, max_bytes: None };
    let wal_a = PosixWal::open(wal_dir_a.path(), wal_opts).await.unwrap();
    let wal_b = PosixWal::open(wal_dir_b.path(), wal_opts).await.unwrap();

    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    let kind = bucket_cell::cell::Kind::Disk;
    let dir_a = MemDir::new();
    LocalCell::make(&dir_a, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();

    let opts_a = Options {
        token: 5,
        interval: Duration::MAX,
        upload_closed: false,
        wal: Some(wal_a.clone()),
        fsync: Fsync::Wal,
        ..Options::default()
    };
    let (cell_a, uploader_a) = open(
        LocalCell::recover_unmade(dir_a.clone()).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, opts_a),
        &runtime,
    )
    .await
    .unwrap();
    cell_a.made().unwrap();
    cell_a.commit_ordered(Some(b"wal-only-lost")).await.unwrap();
    uploader_a.make_wal_durable(cell_a.last_commit().unwrap()).await.unwrap();
    assert_eq!(
        bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().wal,
        Some(wal_a.id())
    );
    (uploader_a.cut_short())();
    uploader_a.close().await;
    drop(cell_a);

    // Foreign host B takes over with `force_drop_wal: true`: succeeds and clears `head.wal`.
    let dir_b = MemDir::new();
    LocalCell::make(&dir_b, description, Some("memory:///cells"), Some(kind)).unwrap();
    let opts_b =
        Options { token: 6, wal: Some(wal_b.clone()), force_drop_wal: true, ..Options::default() };
    let (cell_b, uploader_b) = open(
        LocalCell::recover_unmade(dir_b).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (2, opts_b),
        &runtime,
    )
    .await
    .unwrap();
    cell_b.made().unwrap();
    assert_eq!(bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().wal, None);
    assert!(
        cell_b.root().unwrap().is_empty(),
        "un-uploaded WAL commit must be discarded on force drop"
    );
    uploader_b.close().await;
    cell_b.close().await.unwrap();
}

/// board 16717: `Fsync::Wal` is gated until `storage >= 7` (`STORAGE_WAL`), detaches
/// `Record::wal = None` while open when cold uploads catch up, and re-attaches on the next WAL
/// commit.
#[tokio::test(flavor = "multi_thread")]
async fn posix_wal_gated_until_storage_v7_and_detaches_while_open() {
    use crate::posix_wal::{PosixWal, WalOptions};
    use bucket_cell::layout::{Fsync, STORAGE_WAL};

    let memory = bucket_cell::fetch::Memory::new();
    let runtime = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::Host::new(
            bucket_cell::keys::testing::host_kms(),
            memory.keys().clone(),
        ),
    };
    let wal_dir = tempfile::tempdir().unwrap();
    let wal = PosixWal::open(
        wal_dir.path(),
        WalOptions { segment_bytes: 256 * 1024, preallocate_segments: 1, max_bytes: None },
    )
    .await
    .unwrap();
    let description = Description { block_size: 4096, capacity: 1 << 30, cell: CELL };
    let kind = bucket_cell::cell::Kind::Disk;

    // Storage gate pinned to 6 refuses `Fsync::Wal` with `FormatGated`.
    let bucket_v6 = Arc::new(
        ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "")
            .with_ratchet(Arc::new(
                formats::Ratchet::from_gates(formats::Gates {
                    storage: 6,
                    ..formats::Gates::current()
                })
                .unwrap(),
            ))
            .unrouted(),
    );
    let dir_v6 = MemDir::new();
    LocalCell::make(&dir_v6, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket_v6, CELL, 1).await.unwrap();
    let gated = open(
        LocalCell::recover_unmade(dir_v6).unwrap(),
        crate::Options::default(),
        bucket_v6,
        (1, Options { token: 1, wal: Some(wal.clone()), fsync: Fsync::Wal, ..Options::default() }),
        &runtime,
    )
    .await;
    let err = gated.err().expect("expected FormatGated at storage 6");
    assert!(
        matches!(
            err,
            Failure::Bucket(bucket_cell::Error::FormatGated { needed: STORAGE_WAL, gated: 6, .. })
        ),
        "expected FormatGated at storage 6, got {err:?}"
    );

    // Storage gate at 7 succeeds, detaches after cold ack while open, and re-attaches on next write.
    let bucket_v7 =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let dir_v7 = MemDir::new();
    LocalCell::make(&dir_v7, description, Some("memory:///cells"), Some(kind)).unwrap();
    lifecycle::create(&*bucket_v7, CELL, 1).await.unwrap();
    let (cell, uploader) = open(
        LocalCell::recover_unmade(dir_v7).unwrap(),
        crate::Options::default(),
        bucket_v7.clone(),
        (
            1,
            Options {
                token: 1,
                interval: Duration::MAX,
                upload_closed: false,
                wal: Some(wal.clone()),
                fsync: Fsync::Wal,
                ..Options::default()
            },
        ),
        &runtime,
    )
    .await
    .unwrap();
    cell.made().unwrap();

    cell.commit_ordered(Some(b"c1")).await.unwrap();
    let e1 = cell.last_commit().unwrap();
    uploader.make_wal_durable(e1).await.unwrap();
    assert_eq!(
        bucket_cell::head::get(&*bucket_v7, CELL).await.unwrap().unwrap().wal,
        Some(wal.id())
    );

    // Explicitly upload commit 1 while cell remains open -> `head.wal` must detach to `None`.
    uploader.uploaded(e1).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if bucket_cell::head::get(&*bucket_v7, CELL).await.unwrap().unwrap().wal.is_none() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "head.wal did not detach while open");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Second commit re-attaches `head.wal = Some(wal.id())`, then clean close detaches it again.
    cell.commit_ordered(Some(b"c2")).await.unwrap();
    let e2 = cell.last_commit().unwrap();
    uploader.make_wal_durable(e2).await.unwrap();
    assert_eq!(
        bucket_cell::head::get(&*bucket_v7, CELL).await.unwrap().unwrap().wal,
        Some(wal.id())
    );
    uploader.close().await;
    cell.close().await.unwrap();
    assert_eq!(bucket_cell::head::get(&*bucket_v7, CELL).await.unwrap().unwrap().wal, None);
}

/// Board 16434 + review 850 #4984: cancelling `open_first_cancellable` after the spawned uploader
/// task has ALREADY completed `started.send(Ok(open_cell))` (verified via a custom receiver waker)
/// and before `Uploader` is constructed must stop the spawned uploader task instead of stranding
/// it and leaking a real `HostDir` claim and running-uploader count on an isolated `Host`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_open_cancellable_after_started_send_stops_uploader_and_releases_claim() {
    use bucket_cell::lifecycle;
    use bucket_cell::object_bucket::ObjectBucket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Wake, Waker};

    struct WakeFlag(AtomicBool);
    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let host = crate::Host::new();
    let temp = tempfile::tempdir().unwrap();
    let memory = bucket_cell::fetch::Memory::new();
    let runtime = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::Host::new(
            bucket_cell::keys::testing::host_kms(),
            memory.keys().clone(),
        ),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let temp_path = temp.path().to_path_buf();
    let recovering = blocking(|| {
        let dir = crate::HostDir::new_on(&host, &temp_path).unwrap();
        let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
        LocalCell::make(&dir, description, Some("memory:///board-16434"), None).unwrap();
        LocalCell::recover_unmade(dir).unwrap()
    });
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options {
        token: 5,
        interval: Duration::from_secs(3600),
        relocate: false,
        ..Options::default()
    };

    {
        let mut fut = Box::pin(open_first_cancellable(
            recovering,
            crate::Options::default(),
            bucket.clone(),
            (1, options.clone()),
            &runtime,
            First::Read(None),
            None,
        ));
        // Poll once with a custom `WakeFlag` waker so the uploader task is spawned and
        // `open_first_cancellable` registers on `start.await`.
        let woken = Arc::new(WakeFlag(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(
            matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
            "initial poll must park on start.await"
        );
        // Wait until `started.send(Ok(...))` wakes our receiver waker WITHOUT polling `fut` again:
        // that guarantees the oneshot send already succeeded before `fut` is dropped (review 850
        // #4984).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !woken.0.load(Ordering::Acquire) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "spawned uploader task did not complete started.send() in time"
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(
            bucket_cell::head::get(&*bucket, CELL)
                .await
                .unwrap()
                .is_some_and(|head| head.epoch >= 1),
            "spawned uploader task must have succeeded in taking the head before handoff"
        );
        // Drop `fut` without polling again: `StopOnDrop` must stop the spawned uploader task.
    }

    // Both `host.uploaders()` reaching 0 and reopening the claim-enforcing `HostDir` must succeed
    // promptly (without `StopOnDrop`, `uploaders` stays at 1 forever and `HostDir` refuses reopen
    // with `EBUSY`).
    let mut uploaders = host.uploaders();
    tokio::time::timeout(Duration::from_secs(5), uploaders.wait_for(|&n| n == 0))
        .await
        .expect("board 16434: stranded uploader kept host.uploaders() > 0")
        .unwrap();
    let recovering = blocking(|| {
        let dir2 = crate::HostDir::new_on(&host, &temp_path).unwrap();
        LocalCell::recover_unmade(dir2)
            .expect("board 16434: HostDir claim must be released once cancelled uploader stops")
    });
    let (cell, uploader) = open_first_cancellable(
        recovering,
        crate::Options::default(),
        bucket.clone(),
        (2, options),
        &runtime,
        First::Read(None),
        None,
    )
    .await
    .unwrap();
    uploader.close().await;
    cell.close().await.unwrap();
}

/// Board 16813: when `checkpoint_every` more segments are acknowledged while a prior periodic
/// checkpoint is still in flight, finishing that checkpoint must immediately start the follow-up
/// checkpoint instead of stalling until another segment is later acknowledged.
#[tokio::test(flavor = "multi_thread")]
async fn periodic_checkpoint_fires_after_acknowledging_during_in_flight_checkpoint() {
    use object_store::ObjectStore;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct GateFirstCheckpoint {
        inner: Arc<object_store::memory::InMemory>,
        hits: Arc<AtomicUsize>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl std::fmt::Display for GateFirstCheckpoint {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "GateFirstCheckpoint")
        }
    }

    impl ObjectStore for GateFirstCheckpoint {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::PutResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                if matches!(
                    bucket_cell::layout::kind(location.as_ref()),
                    bucket_cell::layout::Kind::Checkpoint { .. }
                ) && self.hits.fetch_add(1, Ordering::AcqRel) == 0
                {
                    let wait = self.release.notified();
                    self.entered.notify_one();
                    wait.await;
                }
                self.inner.put_opts(location, payload, opts).await
            })
        }

        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> futures::future::BoxFuture<
            'async_trait,
            object_store::Result<Box<dyn object_store::MultipartUpload>>,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.put_multipart_opts(location, opts)
        }

        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 object_store::path::Path,
            options: object_store::GetOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::GetResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.get_opts(location, options)
        }

        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }

        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            prefix: Option<&'life1 object_store::path::Path>,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<object_store::ListResult>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.list_with_delimiter(prefix)
        }

        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            from: &'life1 object_store::path::Path,
            to: &'life2 object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.copy_opts(from, to, options)
        }
    }

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let store = Arc::new(GateFirstCheckpoint {
        inner: Arc::new(object_store::memory::InMemory::new()),
        hits: Arc::new(AtomicUsize::new(0)),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let bucket = Arc::new(ObjectBucket::new(store, "").unrouted());
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, Some("memory:///board-16813"), None).unwrap();
    lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let options = Options {
        token: 1,
        interval: Duration::from_secs(3600),
        checkpoint_every: 2,
        relocate: false,
        ..Options::default()
    };
    let (cell, uploader) = open(
        LocalCell::recover_unmade(dir).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, options),
        &host,
    )
    .await
    .unwrap();
    cell.made().unwrap();

    let upload_seg = |seq: u64| {
        let cell = Arc::clone(&cell);
        let uploader = &uploader;
        async move {
            cell.write(ExtentId::new(CELL.id, seq), 0, &[seq as u8; BLOCK]).await.unwrap();
            cell.commit(None).await.unwrap();
            let last = cell.last_commit().unwrap();
            uploader.uploaded(last).await.unwrap();
            uploader.recorded(last).await.unwrap();
        }
    };

    // First two segments trigger checkpoint #1 (covering segment 1), which pauses inside put_opts.
    let entered_wait = entered.notified();
    upload_seg(0).await;
    upload_seg(1).await;
    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("first periodic checkpoint never started");

    // Acknowledge two more segments while checkpoint #1 is still in flight.
    upload_seg(2).await;
    upload_seg(3).await;

    // Release checkpoint #1 and ensure checkpoint #2 (at segment 3) lands with no further uploads.
    release.notify_one();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let cp = bucket_cell::head::get(&*bucket, CELL).await.unwrap().unwrap().checkpoint;
        if cp == Some((3, 1)) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "board 16813: follow-up periodic checkpoint never landed (head checkpoint={cp:?})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    uploader.close().await;
    cell.close().await.unwrap();
}

/// Board 16816: when a local fork's background `fork_claimed_with_token` fails because its parent
/// cell or version is gone (`Error::Deleted`), the uploader must preserve the typed
/// `bucket_cell::Error` in its `Failure` chain so callers classify it as `EROFS` rather than
/// generic `EIO`.
#[tokio::test(flavor = "multi_thread")]
async fn failed_local_fork_preserves_deleted_bucket_error() {
    let host = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::testing::host(),
    };
    let memory = Arc::new(object_store::memory::InMemory::new());
    let bucket = Arc::new(ObjectBucket::new(memory, "").unrouted());

    // Create a parent cell, upload one block, and cut version 1.
    let parent = bucket_cell::layout::test_cell(10);
    let child = bucket_cell::layout::test_cell(11);
    let parent_dir = MemDir::new();
    let parent_desc = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: parent };
    LocalCell::make(&parent_dir, parent_desc, Some("memory:///fork-err"), None).unwrap();
    lifecycle::create(&*bucket, parent, 1).await.unwrap();
    let base_options = Options {
        token: 1,
        interval: Duration::from_secs(3600),
        relocate: false,
        ..Options::default()
    };
    let (parent_cell, parent_uploader) = open(
        LocalCell::recover_unmade(parent_dir).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, base_options.clone()),
        &host,
    )
    .await
    .unwrap();
    parent_cell.made().unwrap();
    parent_cell.write(ExtentId::new(parent.id, 1), 0, &[0xAB; BLOCK]).await.unwrap();
    let v_commit = parent_cell
        .commit_version(extent_frame::segment::NewVersion { id: 1, keep_last: None }, false)
        .await
        .unwrap();
    parent_uploader.uploaded(v_commit).await.unwrap();
    parent_uploader.recorded(v_commit).await.unwrap();

    // Open the version read-only and prepare a local fork, then drop version 1 before the child's
    // background fork protocol runs.
    let at_dir = MemDir::new();
    let at_desc = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: parent };
    LocalCell::make_copy(&at_dir, at_desc, Some("memory:///fork-err"), None, Some(1)).unwrap();
    let (at_cell, at_uploader) = open(
        LocalCell::recover_unmade(at_dir).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, base_options.clone()),
        &host,
    )
    .await
    .unwrap();
    let local_fork = at_uploader.local_fork(Child { cell: child, owner: 0x42 }).await.unwrap();

    // Drop version 1 from the parent so `fork_claimed_with_token` fails with `Error::Deleted`.
    parent_uploader.drop_versions(&BTreeSet::from([1])).await.unwrap();

    let child_dir = MemDir::new();
    let child_desc = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: child };
    LocalCell::make(&child_dir, child_desc, Some("memory:///fork-err"), None).unwrap();
    let (child_cell, child_uploader) = open_first_cancellable(
        LocalCell::recover_unmade(child_dir).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (2, base_options),
        &host,
        First::Fork(Box::new(local_fork)),
        None,
    )
    .await
    .unwrap();

    let err = child_uploader.born().await.expect_err("local fork of dropped version must fail");
    let has_deleted = match &err {
        Failure::Bucket(bucket_cell::Error::Deleted) => true,
        Failure::Local(inner) => inner.chain().any(|cause| {
            matches!(cause.downcast_ref::<bucket_cell::Error>(), Some(bucket_cell::Error::Deleted))
        }),
        _ => false,
    };
    assert!(
        has_deleted,
        "board 16816: expected typed Error::Deleted in failure chain, got: {err:?}"
    );

    child_uploader.close().await;
    child_cell.close().await.unwrap();
    at_uploader.close().await;
    at_cell.close().await.unwrap();
    parent_uploader.close().await;
    parent_cell.close().await.unwrap();
}

/// Review 947 #5455: `checkpoint_every: 0` must not spin an idle uploader re-scheduling
/// checkpoints when no fresh segments have been acknowledged since the previous checkpoint.
#[tokio::test(flavor = "multi_thread")]
async fn checkpoint_every_zero_does_not_spin_idle_uploader() {
    let options = Options {
        interval: Duration::from_secs(3600),
        checkpoint_every: 0,
        relocate: false,
        ..Options::default()
    };
    let cell = Doc27::open(options).await;

    cell.segment(0..1, &[]).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if cell.checkpoint().await == Some((0, 1)) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "first checkpoint never landed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Idle briefly, then verify a subsequent upload is not starved and lands the next checkpoint.
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::time::timeout(Duration::from_secs(5), cell.segment(1..2, &[]))
        .await
        .expect("review 947 #5455: uploader starved subsequent upload under checkpoint_every=0");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if cell.checkpoint().await == Some((1, 1)) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "second checkpoint never landed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    cell.uploader.close().await;
    cell.cell.close().await.unwrap();
}

/// Optional `[wal].max_bytes` end-to-end backpressure: when an idle cell A sits within a long
/// upload interval (`1 hour` / `filling_wait = 30s`) pinning WAL segment 1 and cell B rolls past
/// `max_bytes`, `PosixWal` proactively urges cell A's uploader (`Urge::urge`), causing cell A to
/// upload to cold storage, detach `<A>head.wal`, release segment 1, and unblock cell B cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn wal_max_bytes_nudges_idle_pinning_cell_uploader() {
    use crate::posix_wal::{PosixWal, WalOptions};
    use bucket_cell::layout::{CellId, Fsync};

    let memory = bucket_cell::fetch::Memory::new();
    let runtime = Runtime {
        handle: tokio::runtime::Handle::current(),
        uploads: Budget::new(Limits::UNBOUNDED),
        keys: bucket_cell::keys::Host::new(
            bucket_cell::keys::testing::host_kms(),
            memory.keys().clone(),
        ),
    };
    let bucket =
        Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted());
    let wal_dir = tempfile::tempdir().unwrap();
    let seg_bytes: u64 = 64 * 1024;
    let wal = PosixWal::open(
        wal_dir.path(),
        WalOptions {
            segment_bytes: seg_bytes,
            preallocate_segments: 0,
            max_bytes: Some(seg_bytes),
        },
    )
    .await
    .unwrap();

    let cell_id_a = CellId { tenant: 0, id: 101 };
    let cell_id_b = CellId { tenant: 0, id: 102 };
    let dir_a = MemDir::new();
    let dir_b = MemDir::new();
    let kind = bucket_cell::cell::Kind::Disk;
    LocalCell::make(
        &dir_a,
        Description { block_size: 4096, capacity: 1 << 30, cell: cell_id_a },
        Some("memory:///cells"),
        Some(kind),
    )
    .unwrap();
    LocalCell::make(
        &dir_b,
        Description { block_size: 4096, capacity: 1 << 30, cell: cell_id_b },
        Some("memory:///cells"),
        Some(kind),
    )
    .unwrap();
    lifecycle::create(&*bucket, cell_id_a, 1).await.unwrap();
    lifecycle::create(&*bucket, cell_id_b, 1).await.unwrap();

    // Long interval + filling_wait so cell A would NOT upload on its own without WAL urging!
    let opts = Options {
        token: 5,
        interval: Duration::from_secs(3600),
        filling_wait: Duration::from_secs(30),
        upload_closed: false,
        wal: Some(wal.clone()),
        fsync: Fsync::Wal,
        ..Options::default()
    };
    let (cell_a, uploader_a) = open(
        LocalCell::recover_unmade(dir_a).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (1, opts.clone()),
        &runtime,
    )
    .await
    .unwrap();
    let (cell_b, uploader_b) = open(
        LocalCell::recover_unmade(dir_b).unwrap(),
        crate::Options::default(),
        bucket.clone(),
        (2, opts),
        &runtime,
    )
    .await
    .unwrap();
    cell_a.made().unwrap();
    cell_b.made().unwrap();

    // Cell A writes 56 KiB to completely fill WAL segment 1 (leaving 0 free sectors so cell B's
    // initial Reset record cannot land in segment 1 and only cell A pins segment 1), then goes idle.
    let ext_a = ExtentId::new(cell_id_a.id, 1);
    cell_a.write(ext_a, 0, &vec![0xAAu8; 56 * 1024]).await.unwrap();
    cell_a.commit_ordered(Some(b"a1")).await.unwrap();
    uploader_a.make_wal_durable(cell_a.last_commit().unwrap()).await.unwrap();

    // Cell B writes 40 KiB -> rolls to segment 2 (now closed seg 1 pinned solely by cell A + 40 KiB
    // in seg 2 >= 64 KiB max_bytes), then writes a second 40 KiB commit that enters
    // `wait_for_budget()` and MUST complete promptly once the WAL nudges cell A to flush & detach!
    let ext_b1 = ExtentId::new(cell_id_b.id, 1);
    cell_b.write(ext_b1, 0, &vec![0xBBu8; 40 * 1024]).await.unwrap();
    cell_b.commit_ordered(Some(b"b1")).await.unwrap();
    uploader_b.make_wal_durable(cell_b.last_commit().unwrap()).await.unwrap();

    let ext_b2 = ExtentId::new(cell_id_b.id, 2);
    cell_b.write(ext_b2, 0, &vec![0xCCu8; 40 * 1024]).await.unwrap();
    cell_b.commit_ordered(Some(b"b2")).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        uploader_b.make_wal_durable(cell_b.last_commit().unwrap()),
    )
    .await
    .expect("wal.max_bytes backpressure must nudge idle cell A and unblock cell B promptly")
    .unwrap();

    // Confirm cell B unblocked strictly via WAL reclamation (never uploading itself) and cell A
    // actually flushed to cold storage and cleared `<A>head.wal = None`.
    assert_eq!(
        uploader_b.shared.head_acknowledged(),
        0,
        "cell B must not have been nudged to cold-upload; only pinning cell A should flush"
    );
    let head_a = bucket_cell::head::get(&*bucket, cell_id_a).await.unwrap().unwrap();
    assert_eq!(head_a.wal, None, "nudged idle cell A must have uploaded and detached WAL");

    uploader_b.close().await;
    cell_b.close().await.unwrap();
    uploader_a.close().await;
    cell_a.close().await.unwrap();
}
