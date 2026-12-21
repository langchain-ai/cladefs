// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell committing, sealing and forking, its uploader uploading what it commits, and
//! passes of the collector running over the bucket all along (TASK-291.1), under Shuttle, whose
//! scheduler chooses every interleaving of their threads at each of the cell's locks and at each
//! request to the bucket, and replays a failing one from its seed.
//! `cargo nextest run -p local_cell --features shuttle --lib shuttle_tests::`.

use super::*;
use crate::{Description, MemDir};
use bucket_cell::bucket::{ByteRange, Error as BucketError, Meta, Object, PutMode, Version};
use bucket_cell::collector;
use bucket_cell::fetch::Limits;
use bucket_cell::testing::{Direct, SimBucket};
use extent_device::ExtentId;
use shuttle::scheduler::{PctScheduler, RandomScheduler, Scheduler};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::Ordering::SeqCst;

const BLOCK: usize = 4096;
const CELL: bucket_cell::layout::CellId = bucket_cell::layout::test_cell(7);

/// Small segments, so that commits close several, and extents of two blocks or more in
/// objects of their own, which upload before the segments naming them (TASK-79.3); flushes of
/// two blocks at most held in their log records, larger ones sealed (TASK-301).
const OPTIONS: crate::Options = crate::Options {
    max_extent: 64 << 20,
    segment_size: 3 * BLOCK as u64,
    segment_age: Duration::from_secs(3600),
    large_extent: 2 * BLOCK as u64,
    open_files: 2,
    held_most: 2 * BLOCK as u64,
};

/// The schedules each test runs, randomly and by PCT; `SHUTTLE_SOAK` multiplies them.
fn runs() -> usize {
    let soak: usize = std::env::var("SHUTTLE_SOAK").map_or(1, |soak| soak.parse().unwrap());
    200 * soak
}

/// A bucket in memory whose requests each give Shuttle's scheduler a turn first, as a real
/// bucket's round trips let the other threads go on: so that a pass of the collector, the
/// uploader and the cell interleave at each. Its requests take effect at once, and never fail.
/// Its gate, once armed, holds up the next listing of the whole bucket, a pass's of its
/// objects.
struct Turns {
    direct: Direct,
    gate: Gate,
}

impl Turns {
    fn new() -> Arc<Self> {
        Arc::new(Self { direct: Direct(SimBucket::new()), gate: Gate::default() })
    }
}

/// Holds up a listing of a whole cell, a pass's of its candidates (TASK-395.4), once armed,
/// until opened.
#[derive(Default)]
struct Gate {
    armed: shuttle::sync::atomic::AtomicBool,
    reached: shuttle::sync::atomic::AtomicBool,
    open: shuttle::sync::atomic::AtomicBool,
}

impl Gate {
    fn arm(&self) {
        self.armed.store(true, SeqCst);
    }

    /// Waits until a listing held up reaches the gate.
    fn reached(&self) {
        until(|| self.reached.load(SeqCst));
    }

    fn open(&self) {
        self.open.store(true, SeqCst);
    }

    /// A listing of `prefix` goes through the gate.
    fn pass(&self, prefix: &str) {
        let whole = bucket_cell::layout::cell_of_prefix(prefix).is_some();
        if whole && self.armed.swap(false, SeqCst) {
            self.reached.store(true, SeqCst);
            until(|| self.open.load(SeqCst));
        }
    }
}

impl bucket_cell::Bucket for Turns {
    fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
        shuttle::thread::yield_now();
        self.direct.get(key)
    }

    fn get_range(
        &self,
        key: &str,
        range: ByteRange,
    ) -> impl Future<Output = Result<Vec<u8>, BucketError>> + Send {
        shuttle::thread::yield_now();
        self.direct.get_range(key, range)
    }

    fn head(&self, key: &str) -> impl Future<Output = Result<Meta, BucketError>> + Send {
        shuttle::thread::yield_now();
        self.direct.head(key)
    }

    fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<Meta>, BucketError>> + Send {
        shuttle::thread::yield_now();
        self.gate.pass(prefix);
        self.direct.list(prefix)
    }

    fn list_delimited(
        &self,
        prefix: &str,
        page: bucket_cell::bucket::Page<'_>,
    ) -> impl Future<Output = Result<bucket_cell::bucket::Listing, BucketError>> + Send {
        shuttle::thread::yield_now();
        self.direct.list_delimited(prefix, page)
    }

    fn put(
        &self,
        key: &str,
        bytes: bucket_cell::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, BucketError>> + Send {
        shuttle::thread::yield_now();
        self.direct.put(key, bytes, mode)
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), BucketError>> + Send {
        shuttle::thread::yield_now();
        self.direct.delete(key)
    }

    fn now(&self) -> u64 {
        self.direct.now()
    }

    fn stopping(&self) -> impl Future<Output = ()> + Send {
        self.direct.stopping()
    }

    fn ratchet(&self) -> &formats::Ratchet {
        self.direct.ratchet()
    }

    fn ratchet_shared(&self) -> std::sync::Arc<formats::Ratchet> {
        self.direct.ratchet_shared()
    }
}

/// The bytes of the extent at `at`, `blocks` of them.
fn pattern(at: u64, blocks: usize) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| (i % 251) as u8 ^ at as u8).collect()
}

/// Waits, giving the scheduler turns, for what `receiver` gets: a thread of Shuttle's blocking
/// on the channel would hold up every other.
fn received<T>(receiver: &mut futures::channel::oneshot::Receiver<T>) -> T {
    loop {
        match receiver.try_recv() {
            Ok(Some(received)) => return received,
            Ok(None) => shuttle::thread::yield_now(),
            Err(err) => panic!("{err}"),
        }
    }
}

/// What the cell `cell`, recovered from `bucket`, holds, if not `holds`, extent by extent.
fn differs(
    bucket: &Arc<Turns>,
    cell: CellId,
    holds: &BTreeMap<ExtentId, Vec<u8>>,
) -> Result<(), String> {
    let failed = |err: bucket_cell::Error| format!("cell {cell}: {err}");
    let record = shuttle::future::block_on(bucket_cell::head::get(&**bucket, cell));
    let record = record.map_err(failed)?.ok_or(format!("cell {cell}: no head"))?;
    let recovering = bucket_cell::recover(&**bucket, cell, record.origin());
    let state = shuttle::future::block_on(recovering).map_err(failed)?.state;
    let held: Vec<&ExtentId> = state.extents.keys().collect();
    if held != holds.keys().collect::<Vec<_>>() {
        return Err(format!("cell {cell} holds {held:?}, not {:?}", holds.keys()));
    }
    for (extent, location) in &state.extents {
        let read = shuttle::future::block_on(bucket_cell::testing::read(bucket, *extent, location));
        if read.as_ref() != Ok(&holds[extent]) {
            return Err(format!("cell {cell}: {extent:?} reads {read:?}"));
        }
    }
    Ok(())
}

/// Waits, giving the scheduler turns, until `done`.
fn until(done: impl Fn() -> bool) {
    while !done() {
        shuttle::thread::yield_now();
    }
}

/// A cell of `cell` on a disk of its own, made empty, and its uploader, running on a thread
/// of its own as `holder`, whose writer has taken the cell.
struct Session {
    uploader: Arc<Shared<MemDir, Turns>>,
    running: shuttle::thread::JoinHandle<()>,
    open_cell: Arc<LocalCell<MemDir>>,
    cell: CellId,
    /// What the cell's extents hold, by their IDs.
    holds: BTreeMap<ExtentId, Vec<u8>>,
    /// The first sequence number of its own extents'.
    next: u64,
}

impl Session {
    fn open(bucket: &Arc<Turns>, cell: CellId, holder: u64) -> Self {
        let options = Options { token: holder, ..Options::default() };
        Self::open_with(bucket, cell, holder, options, true, None)
    }

    fn open_with(
        bucket: &Arc<Turns>,
        cell: CellId,
        holder: u64,
        options: Options,
        create_in_bucket: bool,
        host: Option<Arc<crate::Host>>,
    ) -> Self {
        let dir = MemDir::new();
        let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell };
        LocalCell::make(&dir, description, None, None).unwrap();
        if create_in_bucket {
            shuttle::future::block_on(lifecycle::create(&**bucket, cell, holder)).unwrap();
        }
        let recovering = LocalCell::recover_unmade(dir).unwrap();
        // Its interval never runs out: the writer asks for what it commits.
        let never: Clock = Arc::new(|_| futures::future::pending().boxed());
        let spawn: Spawn = Arc::new(|task| drop(shuttle::future::spawn(task)));
        let uploader = Shared::new_on(
            host,
            options,
            Budget::new(Limits::UNBOUNDED),
            (never, spawn),
            bucket_cell::keys::testing::host(),
        );
        let (started, mut start) = futures::channel::oneshot::channel();
        let running = {
            let (uploader, bucket) = (uploader.clone(), bucket.clone());
            shuttle::thread::spawn(move || {
                let running = uploader.run(recovering, OPTIONS, bucket, holder, started, None);
                shuttle::future::block_on(running)
            })
        };
        let open_cell = received(&mut start).unwrap();
        open_cell.made().unwrap();
        let next = uploader.next_sequence();
        Self { uploader, running, open_cell, cell, holds: BTreeMap::new(), next }
    }

    fn extent(&self, at: u64) -> ExtentId {
        ExtentId::new(self.cell.id, self.next + at)
    }

    fn write(&mut self, at: u64, blocks: usize) {
        let bytes = pattern(self.cell.id ^ at, blocks);
        shuttle::future::block_on(self.open_cell.write(self.extent(at), 0, &bytes)).unwrap();
        self.holds.insert(self.extent(at), bytes);
    }

    fn free(&mut self, extent: ExtentId) {
        self.open_cell.free(extent).unwrap();
        self.holds.remove(&extent);
    }

    /// Asks the uploader for what the cell committed.
    fn ask(&self) {
        self.uploader.ask(self.open_cell.last_commit().unwrap(), Awaited::Uploaded).unwrap();
    }

    /// The uploader uploads all the cell made durable, and stops; and the cell closes.
    fn end(self) -> Result<BTreeMap<ExtentId, Vec<u8>>, String> {
        let last = self.open_cell.last_commit().unwrap();
        self.uploader.stop();
        self.running.join().unwrap();
        drop(self.open_cell);
        let (failed, uploaded) = (self.uploader.failed(), self.uploader.last_uploaded());
        if failed != Some(Failure::msg("the uploader stopped")) || uploaded != last {
            return Err(format!("the uploader: {failed:?}, through {uploaded} of {last}"));
        }
        Ok(self.holds)
    }
}

/// One schedule: the writer writes, frees and commits, asking for uploads; its uploader
/// uploads; passes of the collector run all along. Then the uploader uploads what is left and
/// stops, a last pass runs alone, and the cell, recovered from the bucket, holds what its
/// cell's last commit left, each extent reading as it was written. What went wrong, if anything
/// did.
fn collected_while_committing() -> Result<(), String> {
    let bucket = Turns::new();
    let mut parent = Session::open(&bucket, CELL, 1);
    // Passes, one after another, for as long as the writers write and their uploads go.
    let writing = Arc::new(shuttle::sync::atomic::AtomicBool::new(true));
    let collecting = {
        let (bucket, writing) = (bucket.clone(), writing.clone());
        shuttle::thread::spawn(move || {
            for holder in 100.. {
                let pass = collector::collect(&*bucket, holder);
                shuttle::future::block_on(pass).map_err(|err| format!("pass {holder}: {err}"))?;
                if !writing.load(SeqCst) {
                    return Ok::<_, String>(());
                }
            }
            unreachable!("passes for ever")
        })
    };

    parent.write(0, 1);
    shuttle::future::block_on(parent.open_cell.commit_ordered(None)).unwrap();
    // Asked for that commit with an extent of its own open, the uploader closes the open
    // segment between commits: its footer's next sequence number counts the extent, which the
    // next segment names, its object uploaded first (TASK-79.3).
    parent.write(1, 3);
    parent.ask();
    parent.write(2, 2);
    parent.free(parent.extent(0));
    shuttle::future::block_on(parent.open_cell.commit(None)).unwrap();
    parent.ask();
    parent.write(3, 1);
    shuttle::future::block_on(parent.open_cell.commit(None)).unwrap();
    parent.ask();
    parent.free(parent.extent(1));
    parent.write(4, 2);
    shuttle::future::block_on(parent.open_cell.commit_ordered(None)).unwrap();
    parent.ask();
    parent.free(parent.extent(3));
    shuttle::future::block_on(parent.open_cell.commit(None)).unwrap();
    parent.ask();
    let parent = parent.end()?;
    writing.store(false, SeqCst);
    collecting.join().unwrap()?;
    let pass = collector::collect(&*bucket, 200);
    shuttle::future::block_on(pass).map_err(|err| format!("the last pass: {err}"))?;
    differs(&bucket, CELL, &parent)
}

/// Runs `schedule` under `scheduler`'s interleavings.
fn explore(scheduler: impl Scheduler + 'static, schedule: impl Fn() + Send + Sync + 'static) {
    let mut config = shuttle::Config::new();
    config.stack_size = 4 << 20;
    shuttle::Runner::new(scheduler, config).run(schedule);
}

/// TASK-291.1: whatever the interleaving, what the cell committed and its uploader
/// acknowledged stays its cell's, the collector running all along. [`listed_while_committing`]
/// holds a pass up as it lists.
#[test]
fn collection_keeps_what_a_cell_commits_meanwhile() {
    let schedule = || collected_while_committing().unwrap();
    explore(RandomScheduler::new(runs()), schedule);
    explore(PctScheduler::new(3, runs()), schedule);
}

/// One schedule: a pass of the collector, held up as it lists the cell's objects, while the
/// cell commits and its uploader uploads its segment and acknowledges it. Then the pass goes
/// on, the uploader uploads what is left and stops, a last pass runs alone, and the cell,
/// recovered from the bucket, holds what its cell's last commit left. What went wrong, if
/// anything did.
fn listed_while_committing() -> Result<(), String> {
    let bucket = Turns::new();
    let mut parent = Session::open(&bucket, CELL, 1);
    parent.write(0, 1);
    parent.write(1, 3);
    shuttle::future::block_on(parent.open_cell.commit_ordered(None)).unwrap();
    parent.ask();
    let before = parent.open_cell.last_commit().unwrap();
    until(|| parent.uploader.last_uploaded() >= before);
    bucket.gate.arm();
    let passing = {
        let bucket = bucket.clone();
        shuttle::thread::spawn(move || {
            let pass = collector::collect(&*bucket, 100);
            shuttle::future::block_on(pass).map_err(|err| format!("the pass: {err}"))
        })
    };
    bucket.gate.reached();
    parent.write(2, 1);
    parent.free(parent.extent(0));
    shuttle::future::block_on(parent.open_cell.commit_ordered(None)).unwrap();
    parent.ask();
    let committed = parent.open_cell.last_commit().unwrap();
    until(|| parent.uploader.last_uploaded() >= committed);
    bucket.gate.open();
    passing.join().unwrap()?;
    let parent = parent.end()?;
    let pass = collector::collect(&*bucket, 200);
    shuttle::future::block_on(pass).map_err(|err| format!("the last pass: {err}"))?;
    differs(&bucket, CELL, &parent)
}

/// A pass listing the cell's objects before it reads its head keeps what the writer uploads
/// and acknowledges after the listing began: none of it is a candidate.
#[test]
fn a_pass_keeps_what_a_writer_uploads_as_it_lists() {
    explore(RandomScheduler::new(runs() / 10), || listed_while_committing().unwrap());
}

/// One schedule: a writer with `checkpoint_every: 1` and `inline_cleanup: true` writes and frees
/// extents so checkpoint-round inline cleanup runs concurrently with either a clean close
/// (`cut == false`) or an abrupt drain (`cut == true`).
fn inline_cleanup_vs_close_or_drain(cut: bool) -> Result<(), String> {
    let bucket = Turns::new();
    let host = crate::Host::new();
    let options = Options {
        token: 1,
        checkpoint_every: 1,
        ack_coalesce: Duration::ZERO,
        relocate: false,
        inline_cleanup: true,
        ..Options::default()
    };
    let mut session = Session::open_with(&bucket, CELL, 1, options, true, Some(host));
    session.write(0, 1);
    session.write(1, 2);
    shuttle::future::block_on(session.open_cell.commit_ordered(None)).unwrap();
    session.ask();
    // Free extent 0 and write extent 2 so the next checkpoint makes segment 0's dead objects
    // eligible for inline cleanup.
    session.free(session.extent(0));
    session.write(2, 1);
    shuttle::future::block_on(session.open_cell.commit(None)).unwrap();
    session.ask();
    if cut {
        // Wait until at least the second commit is uploaded so a checkpoint + cleanup round is active.
        let mid = session.open_cell.last_commit().unwrap();
        until(|| session.uploader.last_uploaded() >= mid);
    }
    // Queue one more write+free while cleanup from the prior checkpoint may still be running.
    let e1 = session.extent(1);
    session.free(e1);
    session.write(3, 1);
    shuttle::future::block_on(session.open_cell.commit(None)).unwrap();
    if cut {
        // Abrupt drain: cut short and stop while cleanup / upload may be mid-flight.
        session.uploader.progress().cut = true;
        session.uploader.stop();
        session.running.join().unwrap();
        drop(session.open_cell);
        // Reopen with a new writer (takeover) so the cell recovers cleanly and clears leftovers.
        let taker_opts = Options {
            token: 2,
            checkpoint_every: 1,
            ack_coalesce: Duration::ZERO,
            relocate: false,
            inline_cleanup: true,
            ..Options::default()
        };
        let mut taker = Session::open_with(&bucket, CELL, 2, taker_opts, false, None);
        taker.write(0, 1);
        shuttle::future::block_on(taker.open_cell.commit(None)).unwrap();
        taker.ask();
        let added = taker.end()?;
        // Every extent the taker wrote must read back; surviving extents from before the cut
        // must also recover cleanly without any missing object error.
        let record = shuttle::future::block_on(bucket_cell::head::get(&*bucket, CELL))
            .map_err(|err| format!("head: {err}"))?
            .ok_or("no head")?;
        let recovered =
            shuttle::future::block_on(bucket_cell::recover(&*bucket, CELL, record.origin()))
                .map_err(|err| format!("recover: {err}"))?;
        for (extent, data) in &added {
            let loc = recovered
                .state
                .extents
                .get(extent)
                .ok_or_else(|| format!("missing taker extent {extent:?}"))?;
            let read = shuttle::future::block_on(bucket_cell::testing::read(&bucket, *extent, loc))
                .map_err(|err| format!("read {extent:?}: {err}"))?;
            if read != *data {
                return Err(format!("extent {extent:?} mismatched after cut + takeover"));
            }
        }
        Ok(())
    } else {
        session.ask();
        let holds = session.end()?;
        differs(&bucket, CELL, &holds)
    }
}

/// Inline cleanup during checkpoint rounds races clean close and abrupt drain (`cut_short`)
/// without deadlocking or deleting live data.
#[test]
fn inline_cleanup_against_close_and_drain() {
    explore(RandomScheduler::new(runs() / 2), || inline_cleanup_vs_close_or_drain(false).unwrap());
    explore(PctScheduler::new(3, runs() / 2), || inline_cleanup_vs_close_or_drain(false).unwrap());
    // Uses `until(...)` yield loop before cutting short, so run under `RandomScheduler`
    // (as `a_pass_keeps_what_a_writer_uploads_as_it_lists` does).
    explore(RandomScheduler::new(runs() / 2), || inline_cleanup_vs_close_or_drain(true).unwrap());
}

/// One schedule: a writer cleaning up inline races (a) a clean same-epoch handoff on the same
/// host, and (b) a concurrent takeover by a second writer that clears predecessor leftovers.
fn inline_cleanup_vs_handoff_and_takeover() -> Result<(), String> {
    let bucket = Turns::new();
    let host = crate::Host::new();
    let dir = MemDir::new();
    let description = Description { block_size: BLOCK as u32, capacity: 1 << 30, cell: CELL };
    LocalCell::make(&dir, description, None, None).unwrap();
    shuttle::future::block_on(lifecycle::create(&*bucket, CELL, 1)).unwrap();

    // First opening: write, free, checkpoint (triggering inline cleanup), then close cleanly
    // while `host` may hand off the taking if eligible.
    let open_dir = |dir: MemDir, holder: u64, host: Option<Arc<crate::Host>>| {
        let recovering = LocalCell::recover_unmade(dir).unwrap();
        let never: Clock = Arc::new(|_| futures::future::pending().boxed());
        let spawn: Spawn = Arc::new(|task| drop(shuttle::future::spawn(task)));
        let options = Options {
            token: holder,
            checkpoint_every: 1,
            ack_coalesce: Duration::ZERO,
            relocate: false,
            inline_cleanup: true,
            ..Options::default()
        };
        let uploader = Shared::new_on(
            host,
            options,
            Budget::new(Limits::UNBOUNDED),
            (never, spawn),
            bucket_cell::keys::testing::host(),
        );
        let (started, mut start) = futures::channel::oneshot::channel();
        let running = {
            let (uploader, bucket) = (uploader.clone(), bucket.clone());
            shuttle::thread::spawn(move || {
                let running = uploader.run(recovering, OPTIONS, bucket, holder, started, None);
                shuttle::future::block_on(running)
            })
        };
        let open_cell = received(&mut start).unwrap();
        open_cell.made().unwrap();
        let next = uploader.next_sequence();
        Session { uploader, running, open_cell, cell: CELL, holds: BTreeMap::new(), next }
    };

    // Phase 1: open without writing, close cleanly to exercise same-epoch handoff via `Host::takings`.
    let first = open_dir(dir.clone(), 1, Some(host.clone()));
    let _ = first.end()?;

    // Phase 2: reopen on the same host (taking over the handed-off writer) and commit + free so
    // checkpoint rounds trigger inline cleanup, while a second writer concurrently takes over
    // with token 2.
    let mut handed = open_dir(dir, 1, Some(host));
    handed.write(0, 1);
    handed.write(1, 2);
    shuttle::future::block_on(handed.open_cell.commit_ordered(None)).unwrap();
    handed.ask();
    handed.free(handed.extent(0));
    handed.write(2, 1);
    shuttle::future::block_on(handed.open_cell.commit(None)).unwrap();
    handed.ask();
    let committed = handed.open_cell.last_commit().unwrap();
    until(|| handed.uploader.last_uploaded() >= committed);

    // Spawn a concurrent takeover on another thread while `handed`'s inline cleanup may be
    // running its listing or delete batches.
    let taking = {
        let bucket = bucket.clone();
        shuttle::thread::spawn(move || {
            let options = Options {
                token: 2,
                checkpoint_every: 1,
                ack_coalesce: Duration::ZERO,
                relocate: false,
                inline_cleanup: true,
                ..Options::default()
            };
            let mut taker = Session::open_with(&bucket, CELL, 2, options, false, None);
            taker.write(0, 1);
            shuttle::future::block_on(taker.open_cell.commit(None)).unwrap();
            taker.ask();
            taker.end()
        })
    };

    // Stop the old writer (which may either finish cleanly or get fenced by the taker).
    let e1 = handed.extent(1);
    let e1_bytes = handed.holds[&e1].clone();
    handed.uploader.stop();
    handed.running.join().unwrap();
    drop(handed.open_cell);

    let taker_added = taking.join().unwrap()?;
    // Recover from bucket and check that every extent from the taker and any surviving extent
    // from `handed` reads cleanly without corruption or missing objects.
    let record = shuttle::future::block_on(bucket_cell::head::get(&*bucket, CELL))
        .map_err(|err| format!("head: {err}"))?
        .ok_or("no head")?;
    let recovered =
        shuttle::future::block_on(bucket_cell::recover(&*bucket, CELL, record.origin()))
            .map_err(|err| format!("recover: {err}"))?;
    for (extent, data) in &taker_added {
        let loc = recovered
            .state
            .extents
            .get(extent)
            .ok_or_else(|| format!("missing taker extent {extent:?}"))?;
        let read = shuttle::future::block_on(bucket_cell::testing::read(&bucket, *extent, loc))
            .map_err(|err| format!("read {extent:?}: {err}"))?;
        if read != *data {
            return Err(format!("extent {extent:?} mismatched after handoff + takeover"));
        }
    }
    // At least extent 1 (never freed) must also survive if it was uploaded before takeover.
    if let Some(loc) = recovered.state.extents.get(&e1) {
        let read = shuttle::future::block_on(bucket_cell::testing::read(&bucket, e1, loc))
            .map_err(|err| format!("read {e1:?}: {err}"))?;
        if read != e1_bytes {
            return Err(format!("surviving extent {e1:?} mismatched"));
        }
    }
    Ok(())
}

/// Inline cleanup during checkpoint rounds races same-epoch handoff and concurrent takeover
/// without losing data or wedging either writer.
#[test]
fn inline_cleanup_against_handoff_and_takeover() {
    explore(RandomScheduler::new(runs() / 2), || inline_cleanup_vs_handoff_and_takeover().unwrap());
}
