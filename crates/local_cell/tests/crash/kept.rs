// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the kept rounds (TASK-165.9's AC #4): a cell keeping its cell in a bucket, its
//! uploader uploading and acknowledging on a runtime's threads as the workload goes, crashes at a
//! random version; then the cell is taken from the bucket alone, its disk lost, and the cell is
//! opened again from what the crash left. Taken from the bucket, it holds a prefix of the commits
//! at least as late as the last its uploader acknowledged; opened from its disk, one at least as
//! late as the last made durable, its write-ahead log following the cell, which the cell
//! taking it fenced. Not a function of its seed alone, as the rounds of `rounds` are: the
//! uploader's threads interleave with the workload as they will.
//!
//! cladefs: passes of the collector run over the bucket all along the workload, compacting, each
//! after the last, on the host's runtime, as its collector would; one is cut at a random request
//! of its, as the host dies under it ([`Cut`]); and a full pass runs after the crash, before the
//! cell is taken and the cell opened again (TASK-291.2). Once it was, passes run alone, and
//! leave nothing they should have collected (TASK-390).

use super::host_runtime::HostRuntime;
use super::rounds::{BLOCK, CELL, Model, OPTIONS, Uploading, workload_uploading};
use bucket_cell::bucket::{ByteRange, Error as BucketError, Meta, Object, PutMode, Version};
use bucket_cell::collector;
use bucket_cell::fetch::{Budget, Limits};
use bucket_cell::object_bucket::ObjectBucket;
use futures::FutureExt as _;
use local_cell::upload::{self, Runtime, Uploader};
use local_cell::{BucketData, Description, LocalCell, MemDir, Recovering};
use object_store::memory::InMemory;
use rand::rngs::StdRng;
use rand::{RngExt as _, SeedableRng as _};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::Duration;

/// How many kept rounds the test runs.
pub const KEPT_ROUNDS: u64 = 100;

/// How many rounds of cut openings the test runs.
pub const CUT_ROUNDS: u64 = 30;

/// How many segments go between checkpoints in [`Host::open`]: low enough that every burst (which
/// spans more than two segments by construction) triggers a checkpoint (board 5456, board 15492).
const CHECKPOINT_EVERY: u64 = 2;

/// What the bucket's URL is to the cell's description; the rounds hand the uploader the bucket.
const URL: &str = "memory:///kept";

/// A host's: its cells' uploaders' runtime, and the bucket their cells are kept in, as it
/// reaches it: since its last crash, a copy of what the bucket held then ([`Host::crash`]).
struct Host {
    runtime: HostRuntime,
    bucket: RefCell<Arc<ObjectBucket>>,
    memory: RefCell<Arc<InMemory>>,
    /// Whether its writers delete their cell's dead objects themselves
    /// (`upload::Options::inline_cleanup`), as a host does unless told not to, or leave them all
    /// to the collector's passes.
    inline_cleanup: bool,
}

impl Host {
    /// A host as one is by default: its writers clean up after themselves.
    fn new() -> Self {
        Self::cleaning(upload::Options::default().inline_cleanup)
    }

    /// A host whose writers delete their cell's dead objects themselves, if `inline_cleanup`.
    fn cleaning(inline_cleanup: bool) -> Self {
        let runtime = HostRuntime::new();
        let memory = Arc::new(InMemory::new());
        let bucket = Arc::new(ObjectBucket::new(memory.clone(), ""));
        Self { runtime, bucket: RefCell::new(bucket), memory: RefCell::new(memory), inline_cleanup }
    }

    /// The bucket, as the host reaches it now.
    fn bucket(&self) -> Arc<ObjectBucket> {
        self.bucket.borrow().clone()
    }

    /// The host crashes: what it had going reaches the bucket no more, as a dead host's work does
    /// not, but its writes landed so far. Its cells and uploaders, which go on until dropped,
    /// write to what it reached before; what opens on it from now on reaches a copy of that, as
    /// it is at one instant ([`InMemory::fork`], under its lock). Copied key by key, the uploader
    /// going on, a segment put after the listing and a state written before it was read left a
    /// copy whose state named a segment it lacked (TASK-432).
    fn crash(&self) {
        let copy = Arc::new(self.memory.borrow().fork());
        *self.bucket.borrow_mut() = Arc::new(ObjectBucket::new(copy.clone(), ""));
        *self.memory.borrow_mut() = copy;
    }

    /// The cell `recovering` recovered, opened by an uploader uploading every `interval`, as
    /// holder `holder` of its cell's head.
    async fn open(
        &self,
        recovering: Recovering<MemDir>,
        holder: u64,
        interval: Duration,
    ) -> Result<(Arc<LocalCell<MemDir>>, Uploader<MemDir>), upload::Failure> {
        let runtime = Runtime {
            handle: self.runtime.handle().clone(),
            uploads: Budget::new(Limits::UNBOUNDED),
            keys: bucket_cell::keys::testing::host(),
        };
        // Checkpoints often, so that the collector's passes find segments recoveries no longer
        // read, which they delete. cladefs: no relocation rounds (doc-27): their commits, which
        // change nothing a guest reads, take commit numbers the workload's model, by its own
        // commits' numbers, has no place for. The simulation's relocations profile crashes hosts
        // relocating, its oracle collapsing their commits (`sim`'s `applied`).
        let options = upload::Options {
            interval,
            checkpoint_every: CHECKPOINT_EVERY,
            relocate: false,
            inline_cleanup: self.inline_cleanup,
            ..upload::Options::default()
        };
        upload::open(recovering, OPTIONS, self.bucket(), (holder, options), &runtime).await
    }

    /// What `cell` holds, its extents whose data is in the bucket read there.
    async fn contents(&self, cell: &LocalCell<MemDir>) -> Model {
        let mut extents = BTreeMap::new();
        for (extent, len) in cell.extents().unwrap() {
            let mut data = vec![0; len as usize];
            if let Err(err) = cell.read(extent, 0, &mut data) {
                let BucketData { location, .. } =
                    err.downcast_ref::<BucketData>().cloned().unwrap_or_else(|| panic!("{err:#}"));
                let bucket = self.bucket();
                let read = bucket_cell::testing::read(&bucket, extent, &location);
                data = read.await.unwrap();
            }
            extents.insert(extent, data);
        }
        Model { extents, root: cell.root().unwrap() }
    }
}

/// Progress of the background collector passes, shared with [`Cut`] so waiters stop immediately
/// if a pass is cut or fails.
#[derive(Clone, Copy, Default)]
struct PassProgress {
    started: u64,
    completed: u64,
    deleted: u64,
    cut: bool,
    stopped: bool,
}

#[derive(Default)]
struct Wake {
    seq: u64,
    stop: bool,
}

/// The host's bucket, as its collector reaches it: once armed, so many requests go, and none after,
/// which never complete, as a dead host's do not. A failing request would be no cut: a pass
/// retries what fails for ever.
struct Cut {
    bucket: Arc<ObjectBucket>,
    after_deletion: bool,
    left: AtomicU64,
    progress: tokio::sync::watch::Sender<PassProgress>,
}

impl Cut {
    /// Whether the next request goes.
    fn goes(&self) -> bool {
        (self.after_deletion && self.progress.borrow().deleted == 0)
            || self.left.try_update(SeqCst, SeqCst, |left| left.checked_sub(1)).is_ok()
    }

    /// `request`, if it goes; one never completing, if not.
    fn request<T>(
        &self,
        request: impl Future<Output = T> + Send,
    ) -> impl Future<Output = T> + Send {
        let goes = self.goes();
        if !goes {
            self.progress.send_modify(|p| {
                p.cut = true;
                p.stopped = true;
            });
        }
        async move {
            if !goes {
                std::future::pending::<()>().await;
            }
            request.await
        }
    }
}

impl bucket_cell::Bucket for Cut {
    fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
        self.request(self.bucket.get(key))
    }

    fn get_range(
        &self,
        key: &str,
        range: ByteRange,
    ) -> impl Future<Output = Result<Vec<u8>, BucketError>> + Send {
        self.request(self.bucket.get_range(key, range))
    }

    fn head(&self, key: &str) -> impl Future<Output = Result<Meta, BucketError>> + Send {
        self.request(self.bucket.head(key))
    }

    fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<Meta>, BucketError>> + Send {
        self.request(self.bucket.list(prefix))
    }

    fn list_delimited(
        &self,
        prefix: &str,
        page: bucket_cell::bucket::Page<'_>,
    ) -> impl Future<Output = Result<bucket_cell::bucket::Listing, BucketError>> + Send {
        self.request(self.bucket.list_delimited(prefix, page))
    }

    fn put(
        &self,
        key: &str,
        bytes: bucket_cell::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, BucketError>> + Send {
        self.request(self.bucket.put(key, bytes, mode))
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), BucketError>> + Send {
        self.request(self.bucket.delete(key))
    }

    fn now(&self) -> u64 {
        self.bucket.now()
    }

    fn pause(&self, failures: u32) -> impl Future<Output = ()> + Send {
        self.bucket.pause(failures)
    }

    fn stopping(&self) -> impl Future<Output = ()> + Send {
        self.bucket.stopping()
    }

    fn ratchet(&self) -> &bucket_cell::gates::Ratchet {
        self.bucket.ratchet()
    }

    fn ratchet_shared(&self) -> std::sync::Arc<bucket_cell::gates::Ratchet> {
        self.bucket.ratchet_shared()
    }
}

/// Passes of the collector over `cut`, one every `interval` (or sooner when woken after an upload
/// supersedes a checkpoint, so `deleted` comes from what the rounds do rather than CPU speed
/// against wall-clock sleeps; board 5456, board 15492), on a thread of their own, as the host's
/// collector's, for as long as the host lives: until the pass going is cut, or the host crashes,
/// which aborts them ([`Passes::abort`]).
struct Passes {
    wake: Arc<(std::sync::Mutex<Wake>, std::sync::Condvar)>,
    progress: tokio::sync::watch::Receiver<PassProgress>,
    abort: futures::future::AbortHandle,
    thread: std::thread::JoinHandle<Result<Result<(), String>, futures::future::Aborted>>,
}

#[derive(Clone)]
struct PassWaiter {
    wake: Arc<(std::sync::Mutex<Wake>, std::sync::Condvar)>,
    progress: tokio::sync::watch::Receiver<PassProgress>,
}

impl PassWaiter {
    /// Wakes the collector and waits for one full pass started after this call to finish,
    /// returning immediately if `Cut` already stopped the collector or cuts that pass.
    async fn wait_pass(&self) {
        let mut rx = self.progress.clone();
        let target = rx.borrow().started + 1;
        {
            let (lock, cvar) = &*self.wake;
            lock.lock().unwrap().seq += 1;
            cvar.notify_all();
        }
        let _ = rx.wait_for(|p| p.stopped || p.completed >= target).await;
    }
}

impl Passes {
    fn start(cut: Arc<Cut>, interval: Duration) -> Self {
        let (abort, registration) = futures::future::AbortHandle::new_pair();
        let wake = Arc::new((std::sync::Mutex::new(Wake::default()), std::sync::Condvar::new()));
        let waiting = wake.clone();
        let progress_tx = cut.progress.clone();
        let progress = cut.progress.subscribe();
        // Made on its thread: the passes' future, which the thread alone polls, need not be Send.
        let thread = std::thread::spawn(move || {
            let passes = async move {
                for holder in 100.. {
                    let seen = {
                        let guard = waiting.0.lock().unwrap();
                        if guard.stop {
                            progress_tx.send_modify(|p| p.stopped = true);
                            return Ok(());
                        }
                        guard.seq
                    };
                    progress_tx.send_modify(|p| p.started += 1);
                    let pass = collector::collect(&*cut, holder).await;
                    let report = match pass {
                        Ok(report) => report,
                        Err(err) => {
                            progress_tx.send_modify(|p| p.stopped = true);
                            return Err(format!("pass {holder}: {err}"));
                        }
                    };
                    progress_tx.send_modify(|p| {
                        p.deleted += report.deleted as u64;
                        p.completed += 1;
                    });
                    let (lock, cvar) = &*waiting;
                    let guard = lock.lock().unwrap();
                    if !guard.stop && guard.seq == seen {
                        let _ = cvar.wait_timeout(guard, interval).unwrap();
                    }
                }
                unreachable!("passes for ever")
            };
            futures::executor::block_on(futures::future::Abortable::new(passes, registration))
        });
        Self { wake, progress, abort, thread }
    }

    fn waiter(&self) -> PassWaiter {
        PassWaiter { wake: self.wake.clone(), progress: self.progress.clone() }
    }

    /// The host dies with its collector: what its pass going did so far stays in the bucket.
    /// Returns the final progress, or how a pass failed.
    fn abort(self) -> Result<PassProgress, String> {
        {
            let (lock, cvar) = &*self.wake;
            let mut guard = lock.lock().unwrap();
            guard.stop = true;
            guard.seq += 1;
            cvar.notify_all();
        }
        self.abort.abort();
        if let Ok(failed) = self.thread.join().unwrap() {
            failed?;
        }
        Ok(*self.progress.borrow())
    }
}

/// What a round's first crash left: the directory, what each commit began with, the last made
/// durable, the last the uploader acknowledged, and the first of the workload's.
struct Crashed {
    dir: MemDir,
    epochs: Vec<Model>,
    durable: usize,
    acknowledged: usize,
    first: usize,
    /// Whether the host's collector was cut in a pass before the crash.
    cut: bool,
    /// How many objects its passes deleted before.
    collected: u64,
}

const DESCRIPTION: Description =
    Description { block_size: BLOCK as u32, capacity: 4 << 20, cell: CELL };

/// A cell made on `host`, kept in its bucket, its uploader uploading every `interval`, crashing
/// in a random workload, as `rng` says, as its file system fails from a random version on;
/// cladefs: what the crash keeps of its unsynced writes garbage or torn at times if `torn`
/// (TASK-680).
async fn crashed(
    host: &Host,
    round: u64,
    rng: &mut StdRng,
    interval: Duration,
    torn: bool,
) -> Crashed {
    let dir = MemDir::new();
    LocalCell::make(&dir, DESCRIPTION, Some(URL), None).unwrap();
    let bucket = host.bucket();
    bucket_cell::lifecycle::create(&*bucket, CELL, 1).await.unwrap();
    let (cell, uploader) =
        host.open(LocalCell::recover_unmade(dir.clone()).unwrap(), 1, interval).await.unwrap();
    let uploader = Arc::new(uploader);
    cell.made().unwrap();
    // The commits opening it made, the cell's capacity set, hold nothing.
    let first = cell.last_commit().unwrap() as usize;
    let mut epochs = vec![Model::default(); first + 1];
    // Board 17863: under load, periodic passes can spend the entire request budget
    // before the second checkpoint. Exercise both ends of the crash window. Cut one
    // third of plain rounds in the opening requests and arm the rest after a pass
    // deletes something. Torn rounds keep the unrestricted cut from the start.
    let requests = rng.random_range(0..401u64);
    let after_deletion = !torn && !round.is_multiple_of(3);
    let left = if torn || after_deletion { requests } else { requests % 4 };
    let (progress_tx, _) = tokio::sync::watch::channel(PassProgress::default());
    let cut = Arc::new(Cut {
        bucket: host.bucket(),
        after_deletion,
        left: left.into(),
        progress: progress_tx,
    });
    let passes = Passes::start(cut, interval);
    let waiter = passes.waiter();
    dir.fail_after(Some(rng.random_range(0..600)));
    // At two random steps early in the workload: a burst whose commit spans segments, waited for
    // until uploaded and checkpointed; after the second burst supersedes the first checkpoint,
    // wait for a collector pass (unless cut) so `deleted` comes from what the rounds do rather
    // than CPU speed against wall-clock sleeps (board 1738, board 1852, board 5456, board 15492).
    let first_at = rng.random_range(0..20);
    let second_at = first_at + rng.random_range(1..=10);
    let steps = [first_at, second_at];
    let seen_checkpoint = Arc::new(std::sync::Mutex::new(None::<(u64, u64)>));
    let bucket_for_ack = host.bucket();
    let (durable, _) = {
        let acknowledge = |epoch, burst_segments: BTreeSet<u64>| {
            let uploaded = uploader.uploaded(epoch);
            let uploader = Arc::clone(&uploader);
            let waiter = waiter.clone();
            let seen_checkpoint = seen_checkpoint.clone();
            let bucket = bucket_for_ack.clone();
            async move {
                let is_injected_disk_fault =
                    |err: &upload::Failure| format!("{err:#}").contains("the file system crashed");
                if let Err(err) = uploaded.await {
                    assert!(
                        is_injected_disk_fault(&err),
                        "round {round}: unexpected uploader failure awaiting burst upload: {err:#}"
                    );
                    return Err(err.into());
                }
                // Check unconditionally that this scheduled burst itself spanned at least
                // `CHECKPOINT_EVERY` segments before inspecting `head.checkpoint`, so an earlier
                // unrelated burst's checkpoint cannot mask an undersized burst (review 364 #2145).
                let burst_count = burst_segments.len() as u64;
                assert!(
                    burst_count >= CHECKPOINT_EVERY,
                    "round {round}: scheduled burst spanned only {burst_count} segments \
                     ({burst_segments:?}), below CHECKPOINT_EVERY={CHECKPOINT_EVERY}"
                );
                let prev = *seen_checkpoint.lock().unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let latest = loop {
                    // Since board 16616, `uploader.uploaded(epoch)` wakes on bucket-head
                    // acknowledgement before local WAL acknowledgement runs: an injected disk
                    // failure during `acknowledge_pending` stops the uploader before its periodic
                    // checkpoint runs (board 16813). Match the exact injected `MemDisk` failure
                    // cause so unrelated uploader errors panic immediately (review 949 #5465).
                    if let Some(err) = uploader.failed() {
                        assert!(
                            is_injected_disk_fault(&err),
                            "round {round}: unexpected uploader failure before checkpoint: {err:#}"
                        );
                        return Err(err.into());
                    }
                    // `InMemory` bucket head reads never fail; panic directly instead of returning
                    // `Err` through `workload_uploading` which treats wait errors as injected local
                    // disk failures (review 363 #2141-#2142).
                    let head = bucket_cell::head::get(&*bucket, CELL)
                        .await
                        .unwrap_or_else(|err| panic!("round {round}: reading cell head: {err}"));
                    let current = head.as_ref().and_then(|h| h.checkpoint);
                    if current.is_some_and(|(seg, _)| prev.is_none_or(|(p, _)| seg > p)) {
                        break current;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "round {round}: expected checkpoint did not land (prev={prev:?}, \
                         burst_segments={burst_segments:?}, head={head:?})"
                    );
                    tokio::time::sleep(Duration::from_millis(1)).await;
                };
                *seen_checkpoint.lock().unwrap() = latest;
                if prev.is_some() {
                    waiter.wait_pass().await;
                }
                Ok(())
            }
            .boxed()
        };
        let uploading: Uploading<'_> = (&steps, &acknowledge);
        workload_uploading(rng, &cell, &mut epochs, (Model::default(), first), Some(uploading))
            .await
    };
    let acknowledged = uploader.last_uploaded() as usize;
    let dir = match torn {
        true => dir.crash_corrupting(round),
        false => dir.crash(round),
    };
    let progress = passes.abort().unwrap_or_else(|err| panic!("round {round}: {err}"));
    host.crash();
    // The host is gone: its uploader, which stops at the cell's failure, or uploads what it
    // has left where none sees it, and its cell.
    drop(uploader);
    drop(cell);
    Crashed {
        dir,
        epochs,
        durable,
        acknowledged,
        first,
        cut: progress.cut,
        collected: progress.deleted,
    }
}

/// Opens the cell `crashed` left on `host`, as holder `holder`, and checks it holds a prefix of
/// its commits at least as late as `least`: returns that commit's epoch.
async fn reopened(
    host: &Host,
    round: u64,
    crashed: &Crashed,
    dir: MemDir,
    holder: u64,
    least: usize,
) -> usize {
    let recovering = LocalCell::recover(dir)
        .unwrap_or_else(|err| panic!("round {round}: the cell doesn't recover: {err:#}"));
    let (cell, uploader) = host
        .open(recovering, holder, HOUR)
        .await
        .unwrap_or_else(|err| panic!("round {round}: the cell doesn't open: {err}"));
    let epochs = &crashed.epochs;
    let epoch = cell.last_commit().unwrap() as usize;
    let Crashed { durable, acknowledged, .. } = crashed;
    assert!(
        (least..epochs.len()).contains(&epoch),
        "round {round}: opened at epoch {epoch}, of {least}..{}, {durable} durable, \
         {acknowledged} acknowledged",
        epochs.len()
    );
    assert_eq!(host.contents(&cell).await, epochs[epoch], "round {round}: at epoch {epoch}");
    drop(uploader);
    drop(cell);
    epoch
}

/// An uploader's interval that uploads nothing a test does not wait for.
const HOUR: Duration = Duration::from_secs(3600);

/// What a round of the kept rounds found: whether its uploader had acknowledged a commit of the
/// workload's when it crashed, whether the cell opened from its disk held commits the bucket
/// lacked, whether its collector was cut in a pass, and whether its passes deleted objects before
/// the crash; and whether its writer cleaned up after itself ([`inline_cleanup`]).
pub struct Found {
    pub acknowledged: bool,
    pub ahead: bool,
    pub cut: bool,
    pub deleted: bool,
    pub inline_cleanup: bool,
}

/// Whether round `round`'s writer deletes its cell's dead objects itself, as a host's does by
/// default, the collector's passes a backstop finding little to delete; or leaves them to the
/// passes, which then delete as the host crashes (TASK-291.2). Every other round each way, so
/// that the rounds crash both (board 19164).
pub fn inline_cleanup(round: u64) -> bool {
    round % 2 == 1
}

/// Round `round` of the kept rounds (see the module's docs).
pub async fn kept(round: u64) -> Found {
    kept_crashing(round, false).await
}

/// cladefs: round `round` of the kept rounds, its crash keeping garbage or torn sectors of what
/// its disk never synced, at times, if `torn` (TASK-680).
pub async fn kept_crashing(round: u64, torn: bool) -> Found {
    let host = Host::cleaning(inline_cleanup(round));
    let mut rng = StdRng::seed_from_u64(round);
    let interval = Duration::from_millis(rng.random_range(1..=20));
    let crashed = crashed(&host, round, &mut rng, interval, torn).await;
    let Crashed { epochs, acknowledged, durable, first, cut, collected, .. } = &crashed;

    // A pass after the crash, over what it left, completes, as the next host's collector's would.
    let bucket = host.bucket();
    let pass = collector::collect(&*bucket, 1 << 20);
    pass.await.unwrap_or_else(|err| panic!("round {round}: the pass: {err}"));

    // Its disk lost, another host takes the cell from the bucket.
    let elsewhere = MemDir::new();
    LocalCell::make(&elsewhere, DESCRIPTION, Some(URL), None).unwrap();
    let recovering = LocalCell::recover_unmade(elsewhere).unwrap();
    let (taken, uploader) = host.open(recovering, 2, interval).await.unwrap();
    taken.made().unwrap();
    let epoch = taken.last_commit().unwrap() as usize;
    assert!(
        (*acknowledged..epochs.len()).contains(&epoch),
        "round {round}: taken at epoch {epoch}, of {acknowledged}..{}",
        epochs.len()
    );
    assert_eq!(host.contents(&taken).await, epochs[epoch], "round {round}: taken at epoch {epoch}");
    drop(uploader);
    drop(taken);

    // Its disk kept, the cell opens again: its log follows the cell, which the taking fenced
    // past no commit, and what it made durable it holds.
    let reopened =
        reopened(&host, round, &crashed, crashed.dir.clone(), 3, (*durable).max(epoch)).await;
    collected_alone(&host, round).await;
    Found {
        acknowledged: acknowledged > first,
        ahead: reopened > epoch,
        cut: *cut,
        deleted: *collected > 0,
        inline_cleanup: host.inline_cleanup,
    }
}

/// How many passes, alone, [`collected_alone`] lets run before one does nothing.
const PASSES_ALONE: u64 = 8;

/// Runs passes over `host`'s bucket, alone, every cell gone, until one does nothing, and checks
/// they left nothing they should have collected: the space the round's commits freed comes back,
/// not only what they hold stays (TASK-390).
async fn collected_alone(host: &Host, round: u64) {
    let bucket = host.bucket();
    let mut quiet = false;
    for pass in 0..PASSES_ALONE {
        let pass = collector::collect(&*bucket, (2 << 20) + pass);
        let report = pass.await.unwrap_or_else(|err| panic!("round {round}: {err}"));
        if report == collector::Report::default() {
            quiet = true;
            break;
        }
    }
    assert!(quiet, "round {round}: {PASSES_ALONE} passes alone each did something");
    let left = bucket_cell::testing::uncollected(&*bucket);
    assert_eq!(left.await, Vec::<String>::new(), "round {round}");
}

/// Round `round` of the cut openings: the cell a kept round's first crash left opened again, its
/// file system failing at each of the opening's writes in turn, the host crashing there; opened
/// again after, it holds a prefix at least as late as its last durable commit, whatever the cut
/// opening wrote: a segment closed again from its log, the WAL's start moved on past what the
/// bucket acknowledged, the files that left for the bucket, a capacity restated. Returns how many
/// writes the opening made.
pub async fn cut(round: u64) -> u64 {
    let host = Host::new();
    let mut rng = StdRng::seed_from_u64(round);
    let interval = Duration::from_millis(rng.random_range(1..=20));
    let crashed = crashed(&host, round, &mut rng, interval, false).await;
    let mut holder = 10;
    for writes in 0.. {
        // A copy of what the crash left, which the opening cut at its write `writes` changes.
        let dir = crashed.dir.crash(0);
        dir.fail_after(Some(writes));
        let opening = LocalCell::recover(dir.clone()).map_err(upload::Failure::from);
        let opened = match opening {
            Ok(recovering) => host.open(recovering, holder, HOUR).await,
            Err(err) => Err(err),
        };
        let whole = opened.is_ok() && !dir.has_failed();
        drop(opened);
        if whole {
            return writes;
        }
        let epoch =
            reopened(&host, round, &crashed, dir.crash(writes), holder + 1, crashed.durable).await;
        assert!(epoch >= crashed.acknowledged, "round {round}: cut at {writes}");
        holder += 2;
    }
    unreachable!()
}

/// Board 19208: When an earlier opening's acknowledged `segments/<cell>/<n>` was unlinked without
/// syncing `SEGMENTS` (via `leave_async` or `wal::recover`), and a subsequent open starts with
/// empty directories (e.g. after a cancelled/aborted `LocalCell::recover` unlinked empty
/// `open-segments/` or acknowledged `segments/`), `wal::recover` resets `next = 0` and reuses
/// segment number `0`. `Segments::open` must sync `SEGMENTS`, `OPEN_SEGMENTS`, and `LOGS` before
/// any commit can land in segment `0`, so a power loss never resurrects the old acknowledged
/// `segments/<cell>/0` beside the new `open-segments/<cell>/0` + `logs/<cell>/0`.
pub async fn reused_segment_number_after_unsynced_unlink_survives_power_loss() {
    use extent_device::ExtentId;

    for resurrect_first in [false, true] {
        let host = Host::new();
        let dir = MemDir::new();
        LocalCell::make(&dir, DESCRIPTION, Some(URL), None).unwrap();
        bucket_cell::lifecycle::create(&*host.bucket(), CELL, 1).await.unwrap();
        let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
        let (cell, uploader) = host.open(recovering, 1, Duration::from_millis(5)).await.unwrap();
        cell.made().unwrap();

        let ext1 = ExtentId::new(CELL.id, cell.info().unwrap().next_sequence);
        let data1 = vec![0x11u8; BLOCK];
        cell.write(ext1, 0, &data1).await.unwrap();
        cell.commit(Some(b"r1")).await.unwrap();
        let ep1 = cell.last_commit().unwrap();
        uploader.uploaded(ep1).await.unwrap();
        // Clean stop drives `acknowledge_pending` (`StartFile::write` + `leave_async`, which
        // unlinks `segments/<cell>/0` without syncing `SEGMENTS`).
        uploader.stop().await;
        cell.close().await.unwrap();
        drop(uploader);
        drop(cell);

        // Variant A (`resurrect_first == false`): `leave_async` left `segments/<cell>/0` unlinked
        // unsynced in `dir`. An aborted `LocalCell::recover` unlinks empty `open-segments/<cell>/1`
        // and drops before `Segments::open`, leaving all three directories empty in memory.
        // Variant B (`resurrect_first == true`): a power loss resurrects `segments/<cell>/0`; an
        // aborted `LocalCell::recover` unlinks the acknowledged `segments/<cell>/0` unsynced and
        // drops before `Segments::open` (the exact seed 20261220001332 sequence).
        let dir = if resurrect_first {
            // Find a crash seed that resurrects the unsynced unlink of `segments/<cell>/0`.
            (0..64)
                .map(|seed| dir.crash(seed))
                .find(|crashed| {
                    crashed.files().iter().any(|(path, _)| path.starts_with("segments/"))
                })
                .expect("expected a crash seed that resurrects unsynced-unlinked segments/0")
        } else {
            dir
        };

        // Aborted recovery (e.g. cancelled drainer / failed take): runs `wal::recover` and drops
        // `Recovering` before `Segments::open` creates a new open segment.
        let aborted = LocalCell::recover(dir.clone()).unwrap();
        drop(aborted);

        // Next open sees empty `segments/`, `open-segments/`, `logs/` -> reuses segment `0`.
        let recovering = LocalCell::recover(dir.clone()).unwrap();
        let (cell, uploader) = host.open(recovering, 2, HOUR).await.unwrap();
        let ext2 = ExtentId::new(CELL.id, cell.info().unwrap().next_sequence);
        let data2 = vec![0x22u8; BLOCK];
        cell.write(ext2, 0, &data2).await.unwrap();
        cell.commit(Some(b"r2")).await.unwrap();
        let ep2 = cell.last_commit().unwrap();
        assert_eq!(ep2, ep1 + 1);

        // Sudden power loss BEFORE dropping `uploader`/`cell` so the live uploader's `Drop`
        // cannot frame or upload segment `0` into the post-crash snapshot (`kept::crashed`).
        let snapshots: Vec<MemDir> = (0..16).map(|seed| dir.crash(seed)).collect();
        host.crash();
        drop(uploader);
        drop(cell);
        for (seed, crashed) in snapshots.into_iter().enumerate() {
            let stale_framed: Vec<_> = crashed
                .files()
                .into_iter()
                .filter(|(path, _)| path.starts_with("segments/"))
                .map(|(path, _)| path)
                .collect();
            assert!(
                stale_framed.is_empty(),
                "resurrect_first={resurrect_first} seed={seed}: stale framed segment resurrected \
                 after Segments::open: {stale_framed:?}"
            );
            let recovering = LocalCell::recover(crashed).unwrap();
            let (reopened, uploader) = host.open(recovering, 3 + seed as u64, HOUR).await.unwrap();
            assert_eq!(
                reopened.last_commit().unwrap(),
                ep2,
                "resurrect_first={resurrect_first} seed={seed}: lost durable commit {ep2}"
            );
            let model = host.contents(&reopened).await;
            assert_eq!(model.extents.get(&ext1), Some(&data1));
            assert_eq!(model.extents.get(&ext2), Some(&data2));
            assert_eq!(model.root, b"r2");
            host.crash();
            drop(uploader);
            drop(reopened);
        }
    }
}

/// Board 19208 defense-in-depth: if a pre-fix binary crashed and resurrected an older
/// acknowledged `segments/<cell>/0` (`<= start`) alongside a reused `open-segments/<cell>/0` and
/// `logs/<cell>/0` holding durable commits past `start`, `wal::recover` must prefer the newer
/// segment log instead of discarding the durable commits.
pub async fn stale_acknowledged_framed_segment_does_not_shadow_newer_log() {
    use extent_device::ExtentId;
    use local_cell::{Dir as _, File as _};

    let host = Host::new();
    let dir = MemDir::new();
    LocalCell::make(&dir, DESCRIPTION, Some(URL), None).unwrap();
    bucket_cell::lifecycle::create(&*host.bucket(), CELL, 1).await.unwrap();
    let recovering = LocalCell::recover_unmade(dir.clone()).unwrap();
    let (cell, uploader) = host.open(recovering, 1, Duration::from_millis(5)).await.unwrap();
    cell.made().unwrap();

    let ext1 = ExtentId::new(CELL.id, cell.info().unwrap().next_sequence);
    let data1 = vec![0x33u8; BLOCK];
    cell.write(ext1, 0, &data1).await.unwrap();
    cell.commit(Some(b"r1")).await.unwrap();
    let ep1 = cell.last_commit().unwrap();
    uploader.uploaded(ep1).await.unwrap();
    uploader.stop().await;
    cell.close().await.unwrap();
    drop(uploader);
    drop(cell);

    // Capture the exact authenticated, acknowledged `segments/<cell>/0` bytes from a crash that
    // resurrects `leave_async`'s unsynced unlink.
    let (stale_path, stale_bytes) = (0..64)
        .find_map(|seed| {
            dir.crash(seed).files().into_iter().find(|(path, _)| path.starts_with("segments/"))
        })
        .expect("expected a crash seed that resurrects acknowledged segments/0");

    // Aborted recovery resets `next = 0`, then reopen commits `ext2` durably into segment `0`.
    drop(LocalCell::recover(dir.clone()).unwrap());
    let recovering = LocalCell::recover(dir.clone()).unwrap();
    let (cell, uploader) = host.open(recovering, 2, HOUR).await.unwrap();
    let ext2 = ExtentId::new(CELL.id, cell.info().unwrap().next_sequence);
    let data2 = vec![0x44u8; BLOCK];
    cell.write(ext2, 0, &data2).await.unwrap();
    cell.commit(Some(b"r2")).await.unwrap();
    let ep2 = cell.last_commit().unwrap();
    assert_eq!(ep2, ep1 + 1);

    // Crash BEFORE dropping `uploader`/`cell` so `ext2` is NOT uploaded to the bucket.
    let crashed = dir.crash(0);
    host.crash();
    drop(uploader);
    drop(cell);

    // Simulate a pre-fix crash that resurrected the older acknowledged `segments/<cell>/0`
    // alongside the newer `open-segments/<cell>/0` and `logs/<cell>/0`.
    // Tolerate `NotFound` after `Segments::open` prevents automatic resurrection.
    let _ = crashed.remove(&stale_path);
    let stale_file = crashed.create(&stale_path, true).unwrap();
    stale_file.write_at(&stale_bytes, 0).unwrap();
    stale_file.sync().unwrap();
    drop(stale_file);
    let seg_dir = stale_path.rsplit_once('/').unwrap().0;
    crashed.sync_dir(seg_dir).unwrap();

    let recovering = LocalCell::recover(crashed).unwrap();
    let (reopened, uploader) = host.open(recovering, 3, HOUR).await.unwrap();
    assert_eq!(
        reopened.last_commit().unwrap(),
        ep2,
        "durable commit {ep2} was shadowed by stale segment"
    );
    let model = host.contents(&reopened).await;
    assert_eq!(model.extents.get(&ext1), Some(&data1));
    assert_eq!(model.extents.get(&ext2), Some(&data2));
    assert_eq!(model.root, b"r2");
    host.crash();
    drop(uploader);
    drop(reopened);
}
