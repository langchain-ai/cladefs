// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell kept in object storage, and its uploader (backlog doc-7, Uploads;
//! doc-14; TASK-28.5, TASK-165.9), which runs on the host's runtime, its uploads within the host's
//! budget ([`Runtime`]). cladefs's `bucket` keeps the host's configuration, budgets, runtime and
//! errno mapping.
//!
//! **Opening a cell** ([`open`]) is the same whether its cell was here, elsewhere or never
//! anywhere (doc-14, Opening a cell): the cell's writer takes its head, with the epoch of
//! its cell's taking by the cell's placement, or the host's, recovers it and fences its end
//! (`bucket_cell::Writer`); the cell opens as the bucket holds the cell, its write-ahead log
//! put after the cell's end by its commits, what of it landed acknowledged and the rest stamped
//! anew on the writer's chain ([`Recovering::open`]). A log another writer's commits moved past
//! refuses to open (`bucket_cell::Error::Diverged`, `ESTALE`) until `cladefsctl take` drops it;
//! one that plainly diverged before the head is taken refuses before, fencing no writer. A cell
//! is made by its maker, a root, before its cell first opens (`bucket_cell::lifecycle::create`).
//!
//! **A cell at a version** takes no head (doc-20): it holds the version's state, recovered,
//! which nothing writes, and no log; nothing it does goes to the bucket but its forks' records
//! ([`Uploader::forked`], `bucket_cell::lifecycle::fork_version`). Any number of hosts hold one at
//! once.
//!
//! **The uploader** hands the cell's write-ahead log's segments, framed, whose commits are durable
//! ([`LocalCell::closed`]), to the writer (`Writer::add_segment`), each the object it is in the
//! bucket, or stamped anew after a takeover; uploads them, [`IN_FLIGHT`] at once at most, each read
//! only as its upload goes, within the host's budget; and acknowledges them in order once a read of
//! the head shows them the cell's ([`LocalCell::acknowledged`]): their extents are the bucket's
//! from then on, their files the host's cache's. The cell closes its open segment for the uploader
//! when a commit waits for its upload, at a fork, as its interval runs out, and as the uploader
//! stops: dropping it uploads what the cell made durable, its open segment's commits too
//! (TASK-192). Commits waiting to be durable (`COMMIT_UPLOADED`) complete once acknowledged.
//!
//! A fork the cell makes is a fork of the cell once the segment its commit ends is
//! acknowledged, which gives the child its record, and checkpointed ([`Uploader::forked`]): the
//! child's cell is made only then, opening it recovering the child from the bucket. A fork that
//! fails before is deleted in the bucket, as the fork's alone ([`Uploader::unfork`]).
//!
//! A failure of its writer's stops the uploader for good, and the commits waiting for uploads fail
//! with it from then on: its writer fenced, its swap of the cell's head refused as a later writer
//! took it, its cell deleted, or the log diverged, another writer's commits past it. Only opening
//! it anew takes the cell again then. (Until TASK-407, a writer displaced, an earlier
//! writer's segment landed late where its next went, took the cell again, TASK-204: no segment
//! lands where another's goes now, each at a key of its writer's epoch; doc-7, The head.)

#[cfg(test)]
mod encrypted;
#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests;

use crate::takings::{Kept, Plan, Unborn};
use crate::{Dir, DirHold, File, HeldParts, LocalCell, Opening, Recovering, relocations};
use bucket_cell::cache::Cache;
use bucket_cell::fetch::Budget;
use bucket_cell::keys::{self, CellKeys, Ring, RingHold};
use bucket_cell::layout::{self, CellId, Chain, Child, Head, Origin, epoch_of};
use bucket_cell::mirror::Mirrored;
#[cfg(test)]
use bucket_cell::object_bucket::ObjectBucket;
use bucket_cell::object_bucket::RoutedBucket;
use bucket_cell::wal::TakenCell;
use bucket_cell::{Body, Bucket as _, Objects, Recovered, Writer, head, lifecycle};
use event_listener::Event;
use formats::TypeFingerprint;
use futures::StreamExt as _;
use futures::future::{BoxFuture, FutureExt as _};
use futures::stream::FuturesUnordered;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use std::time::{Duration, SystemTime};

/// How many of a cell's segments upload at once. Compressed segments average ~7.5 MiB on build
/// workloads (~5x smaller than the 32 MiB raw `segment_size`), so 32 concurrent PUTs per cell
/// sustain full object-storage line rate across parallel HTTP/1.1 connections while the host's
/// `UPLOAD_BYTES` budget (`Writer::create`) still caps total bytes held in memory before reading
/// any body from disk (TASK-79.19).
pub const IN_FLIGHT: usize = 32;

/// Maximum segments held across active PUTs and completed-but-unacknowledged uploads per cell
/// (board 17272): bounds `InFlight::segments` / `Writer::pending` metadata when an early PUT or
/// head acknowledgement stalls while still leaving a full second `IN_FLIGHT` window for
/// coalesced acknowledgements.
pub const MAX_UNACKNOWLEDGED_SEGMENTS: usize = IN_FLIGHT * 2;

/// How many segments go between checkpoints, by default ([`Options::checkpoint_every`]).
pub const CHECKPOINT_EVERY: u64 = 64;

/// Minimum uncheckpointed segments uploaded before a clean shutdown writes a checkpoint when no
/// extents were freed since the last checkpoint ([`Options::checkpoint_min_on_close`], hotbed
/// question 535).
pub const CHECKPOINT_MIN_ON_CLOSE: u64 = 8;

/// Default window for coalescing S3/R2 head-swap acknowledgements when no waiter is blocked on
/// durability ([`Options::ack_coalesce`], hotbed question 535).
pub const ACK_COALESCE: Duration = Duration::from_millis(1500);

/// Default idle grace window after cold uploads catch up before detaching `<C>head.wal = None`
/// on an open cell ([`Options::wal_detach_idle`]): avoids paying a 1-RTT bucket `PUT head`
/// re-attach stall on bursty idle->write workloads while still detaching idle open cells cleanly.
pub const WAL_DETACH_IDLE: Duration = Duration::from_secs(2);

/// cladefs: the mirror in `bucket` of the version `origin` names, begun in the background on the
/// bucket runtime, its fork to `child` made (doc-23: the first fork of a version into a bucket
/// starts its mirror there; TASK-633.8): nothing unless `child` is of `bucket` and the version of
/// another's cell, nor for one mirrored there already ([`ObjectBucket::mirror_wanted`]), which
/// takes its turn before this returns. What it came to is logged.
fn mirror_wanted(spawn: &Spawn, bucket: &Arc<RoutedBucket>, child: CellId, origin: Origin) {
    let Origin { parent, at, .. } = origin;
    let mirroring = bucket.mirror_wanted(child, origin);
    spawn(async move { logged(mirroring.await, parent, at) }.boxed());
}

/// cladefs: the mirror in `bucket` of the version `cell` was forked from, if of another bucket's
/// cell, begun in the background on `runtime`, the cell's uploader's, as `cell` opens
/// ([`RoutedBucket::mirror_for`]): the host that forked it may have died before it began it. A
/// process that opens cells on a runtime of its own, as a VM's does, makes no other.
fn mirror_for(bucket: &Arc<RoutedBucket>, cell: CellId, runtime: &tokio::runtime::Handle) {
    let mirroring = bucket.clone().mirror_for(cell);
    runtime.spawn(async move {
        match mirroring.await {
            Ok(None) => {}
            Ok(Some((Origin { parent, at, .. }, mirrored))) => {
                logged(Ok(Some(mirrored)), parent, at)
            }
            Err(err) => log::warn!("cladefs: mirroring the version {cell} was forked from: {err}"),
        }
    });
}

/// cladefs: logs what a mirror of `parent`'s version at `at` came to, if one ran.
fn logged(mirrored: Result<Option<Mirrored>, bucket_cell::Error>, parent: CellId, at: u64) {
    match mirrored {
        Ok(None) => {}
        Ok(Some(mirrored)) => log::info!("cladefs: {parent}'s version at {at:x}: {mirrored:?}"),
        Err(err) => log::warn!("cladefs: mirroring {parent}'s version at {at:x}: {err}"),
    }
}

/// The most bytes of objects a host's uploads hold at once: its budget's ([`Runtime::uploads`]).
pub const UPLOAD_BYTES: u64 = 512 << 20;

/// A step of the uploader's, which the failpoint of its name fails (the `fail` crate's): the
/// function it is in returns a [`Failure`] there, or whatever a test set the failpoint to do
/// happens.
macro_rules! failing {
    // `upload::bucket_runtime` is unwrapped by `wait_on_host().expect("the bucket runtime")`:
    // keep it under explicit `fail` control only so RewindVM BUGGIFY never panics daemon startup.
    ("upload::bucket_runtime") => {
        fail::fail_point!("upload::bucket_runtime", |_| Err(Failure::msg(
            "failpoint upload::bucket_runtime"
        )))
    };
    ($name:literal) => {{
        fail::fail_point!($name, |_| Err(Failure::msg(concat!("failpoint ", $name))));
        #[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
        if bucket_cell::buggify::fires_named($name, 0.10) {
            return Err(Failure::msg(concat!("buggify failpoint ", $name)));
        }
    }};
}

/// What a host gives its cells' uploaders: the runtime they run on, sized by the host, not by
/// how many cells it serves, as each waits on object storage mostly, and does its disk work in
/// `block_in_place`, which leaves the runtime's threads to the others (TASK-34); and the budget of
/// the PUTs of objects they upload, each holding its object's bytes while it goes, bounded in
/// bytes, [`UPLOAD_BYTES`], so that a host whose cells are far behind holds no more than these
/// at once, whatever their number (TASK-79.19), and in number.
///
/// cladefs: and the keys it encrypts and reads under (TASK-411.3): its KMS, if it has one, and the
/// keys its fetchers share, which each cell's are held in while it is open.
#[derive(Clone)]
pub struct Runtime {
    pub handle: tokio::runtime::Handle,
    pub uploads: Arc<Budget>,
    pub keys: keys::Host,
}

/// How many cells' uploaders run on `host`, as it changes: what an extent daemon's drain
/// waits to see none of (cladefs TASK-141.4).
pub fn uploaders_on(host: &crate::Host) -> tokio::sync::watch::Receiver<usize> {
    host.uploaders.subscribe()
}

/// How many cells' uploaders run on the process's default host outside `madsim`
/// ([`uploaders_on`]).
#[cfg(not(madsim))]
pub fn uploaders() -> tokio::sync::watch::Receiver<usize> {
    uploaders_on(crate::Host::process())
}

/// Runs `future` to its end on the calling thread in the context of `host`'s bucket runtime
/// ([`bucket_runtime_on`]).
#[allow(clippy::disallowed_methods, reason = "an outermost entry's wait, as above")]
pub fn block_on_host<F: std::future::Future>(
    host: &crate::Host,
    future: F,
) -> Result<F::Output, Failure> {
    crate::blocks!("upload::block_on");
    let runtime = bucket_runtime_on(host)?;
    // Never reached under madsim, whose one thread `blocks!` refuses to block.
    #[cfg(madsim)]
    return Ok(runtime.block_on(future));
    #[cfg(not(madsim))]
    match tokio::runtime::Handle::try_current().map(|current| current.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => {
            Ok(tokio::task::block_in_place(|| runtime.block_on(future)))
        }
        _ => Ok(runtime.block_on(future)),
    }
}

/// Runs `future` to its end on the process's default host's bucket runtime outside `madsim`
/// ([`block_on_host`]).
#[cfg(not(madsim))]
pub fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, Failure> {
    block_on_host(crate::Host::process(), future)
}

/// Under `madsim`, [`block_on`] panics immediately via `crate::blocks!` (tested by
/// `local_cell/tests/madsim.rs`).
#[cfg(madsim)]
pub fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, Failure> {
    drop(future);
    crate::blocks!("upload::block_on");
    unreachable!()
}

/// cladefs: runs `future` to its end as [`block_on_host`] does, panicking if the runtime can't be
/// made.
pub fn wait_on_host<F: std::future::Future>(host: &crate::Host, future: F) -> F::Output {
    block_on_host(host, future).expect("the bucket runtime")
}

/// cladefs: runs `future` to its end on the process's default host's bucket runtime outside
/// `madsim` ([`wait_on_host`]).
#[cfg(not(madsim))]
pub fn wait_on<F: std::future::Future>(future: F) -> F::Output {
    wait_on_host(crate::Host::process(), future)
}

/// Built bucket runtime together with its test-only parked-worker counter.
struct BuiltRuntime {
    runtime: Option<tokio::runtime::Runtime>,
    #[cfg(all(not(madsim), any(test, feature = "testing")))]
    parked_workers: Arc<std::sync::atomic::AtomicUsize>,
}

impl BuiltRuntime {
    fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime.as_ref().expect("bucket runtime alive until drop")
    }
}

#[cfg(not(madsim))]
impl Drop for BuiltRuntime {
    fn drop(&mut self) {
        // Dropping a `Host` inside an async context (for example an embedded daemon dropped inside
        // a Tokio runtime or `#[tokio::test]`, board 15907 / review 503 #3187) must not panic in
        // `tokio::runtime::Runtime::drop`; outside a runtime, keep blocking shutdown.
        if tokio::runtime::Handle::try_current().is_ok()
            && let Some(runtime) = self.runtime.take()
        {
            runtime.shutdown_background();
        }
    }
}

/// Per-host bucket Tokio runtime holder, owned by [`crate::Host`].
pub(crate) struct BucketRuntime(Retried<BuiltRuntime>);

impl BucketRuntime {
    pub(crate) const fn new() -> Self {
        Self(Retried::new())
    }
}

/// Computes the worker thread count for the `cladefs bucket` Tokio runtime from host CPU count and
/// an optional `CLADEFSD_BUCKET_THREADS` override (board 15560).
///
/// Preserves the legacy `cpus.clamp(2, 8)` sizing on small hosts (<= 8 cores) so idle RSS and
/// thread budgets stay unchanged, and scales sublinearly (`8 + (cpus - 8) / 2`, capped at 32) on
/// larger multi-core hosts so parallel AEAD decryption, zstd decompression, and `block_in_place`
/// `PartCache` I/O do not starve async bucket/peer networking.
pub fn bucket_runtime_threads_for(cpus: usize, env_override: Option<&str>) -> usize {
    if let Some(raw) = env_override {
        match raw.trim().parse::<usize>() {
            Ok(n) if n >= 1 => return n.clamp(1, 64),
            _ => {
                log::warn!(
                    "cladefs: ignoring invalid CLADEFSD_BUCKET_THREADS={raw:?} (expected integer 1..=64)"
                );
            }
        }
    }
    if cpus <= 8 { cpus.clamp(2, 8) } else { (8 + (cpus - 8) / 2).clamp(2, 32) }
}

/// Worker thread count chosen for the `cladefs bucket` Tokio runtime on `host` (board 15560).
pub fn bucket_runtime_threads_on(host: &crate::Host) -> usize {
    let configured = host.bucket_threads.load(std::sync::atomic::Ordering::Relaxed);
    if configured > 0 {
        return configured.clamp(1, 64);
    }
    bucket_runtime_threads()
}

/// Worker thread count chosen for the `cladefs bucket` Tokio runtime on this host (board 15560).
pub fn bucket_runtime_threads() -> usize {
    let cpus = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    bucket_runtime_threads_for(cpus, None)
}

/// cladefs: `host`'s bucket runtime (TASK-34, TASK-449's review, board 15560): every cell's
/// uploader and fetches on `host`, so that one runtime serves every connection to `host`'s
/// buckets. Made at its first need; a making that fails, a thread not spawned, is made anew at the
/// next.
fn built_bucket_runtime_on(host: &crate::Host) -> Result<&BuiltRuntime, Failure> {
    host.bucket_runtime.0.get_or_make(|| {
        failing!("upload::bucket_runtime");
        let threads = bucket_runtime_threads_on(host);
        let mut building = tokio::runtime::Builder::new_multi_thread();
        building.worker_threads(threads).thread_name("cladefs bucket");
        // TASK-685.1: madsim's runtime starts no threads of its own.
        #[cfg(not(madsim))]
        building
            .max_blocking_threads(crate::host::FLUSH_TURNS)
            .on_thread_start(crate::shared::prepare_thread);
        #[cfg(all(not(madsim), any(test, feature = "testing")))]
        let parked_workers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        #[cfg(all(not(madsim), any(test, feature = "testing")))]
        {
            let park = Arc::clone(&parked_workers);
            let unpark = Arc::clone(&parked_workers);
            building
                .on_thread_park(move || {
                    park.fetch_add(1, std::sync::atomic::Ordering::Release);
                })
                .on_thread_unpark(move || {
                    unpark.fetch_sub(1, std::sync::atomic::Ordering::Acquire);
                });
        }
        let runtime = building
            .enable_all()
            .build()
            .map_err(|err| Failure::local(err, "the bucket runtime"))?;
        Ok(BuiltRuntime {
            runtime: Some(runtime),
            #[cfg(all(not(madsim), any(test, feature = "testing")))]
            parked_workers,
        })
    })
}

pub fn bucket_runtime_on(host: &crate::Host) -> Result<&tokio::runtime::Runtime, Failure> {
    Ok(built_bucket_runtime_on(host)?.runtime())
}

/// Waits until every task on the process's bucket runtime has completed AND every worker thread
/// has exited `run_task()` and entered `on_thread_park`, giving a release-acquire happens-before
/// guarantee that finished Tokio `RawTask` frames have been deallocated before heap sampling
/// (board 7078, review 499 #3129).
#[cfg(all(not(madsim), any(test, feature = "testing")))]
pub fn drain_bucket_runtime_idle(timeout: std::time::Duration) -> bool {
    let host = crate::Host::process();
    let Ok(built) = built_bucket_runtime_on(host) else {
        return true;
    };
    let workers = built.runtime().metrics().num_workers();
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if built.runtime().metrics().num_alive_tasks() == 0
            && built.parked_workers.load(std::sync::atomic::Ordering::Acquire) == workers
            && built.runtime().metrics().num_alive_tasks() == 0
        {
            return true;
        }
        std::thread::yield_now();
    }
    false
}

/// cladefs: the process's default host's bucket runtime outside `madsim` ([`bucket_runtime_on`]).
#[cfg(not(madsim))]
pub fn bucket_runtime() -> Result<&'static tokio::runtime::Runtime, Failure> {
    bucket_runtime_on(crate::Host::process())
}

/// cladefs: a value made at its first need and kept once made, a making that fails keeping
/// nothing: the next need makes it anew (TASK-449's review), one making at a time.
struct Retried<T> {
    made: std::sync::OnceLock<T>,
    making: Mutex<()>,
}

impl<T> Retried<T> {
    const fn new() -> Self {
        Self { made: std::sync::OnceLock::new(), making: Mutex::new(()) }
    }

    fn get_or_make<E>(&self, make: impl FnOnce() -> Result<T, E>) -> Result<&T, E> {
        if let Some(made) = self.made.get() {
            return Ok(made);
        }
        let _making = self.making.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(made) = self.made.get() {
            return Ok(made);
        }
        let made = make()?;
        Ok(self.made.get_or_init(|| made))
    }
}

/// Deletes `cell` in `bucket` (`bucket_cell::lifecycle::delete`), as the placement whose fencing
/// token is `token`: its writer stops at its next acknowledgement, no writer takes it again, and
/// the collector reclaims what no other cell inherited from it, as its forks' cells live on
/// (TASK-39.4). Deleting it again does nothing. A later placement's cell, whose token is higher,
/// is not deleted (`bucket_cell::Error::Stale`, TASK-45.1).
///
pub async fn delete_cell<B: bucket_cell::Bucket>(
    bucket: &B,
    cell: CellId,
    token: u64,
) -> Result<(), Failure> {
    Ok(lifecycle::delete(bucket, cell, bucket.random_u64(), token).await?)
}

/// Why uploading stopped, or a cell could not be uploaded to, or opened: the error as it was,
/// typed, which cladefs's `bucket` maps to its errno, in the one place.
#[derive(Clone, Debug, thiserror::Error)]
pub enum Failure {
    /// What object storage's protocol found of the cell, as `bucket_cell` says it: another
    /// writer took it (`Fenced`), it was deleted, a later placement holds it
    /// (`Stale`, TASK-39.7), another writer's commits moved it on from the cell's write-ahead log
    /// (`Diverged`), another cell has a fork's child's ID (`IdTaken`, TASK-79.82), or what it
    /// needs is gone or corrupt.
    #[error(transparent)]
    Bucket(#[from] bucket_cell::Error),
    /// The version a cell is of was deleted: it forks no more, and its forks live on.
    #[error("the version was dropped")]
    VersionDropped,
    /// The caller gave up before the cell finished opening (board 14867).
    #[error("the caller gave up")]
    Cancelled,
    /// A cell configured for `Fsync::Wal` was opened on a host without `[wal].dir` configured
    /// (board 16717).
    #[error("cell requires POSIX WAL (Fsync::Wal) but [wal].dir is not configured on this host")]
    WalUnavailable,
    /// This host's own: its files, a runtime, the uploader gone, as the error says.
    #[error("{0:#}")]
    Local(Arc<anyhow::Error>),
}

impl Failure {
    /// This host's failure, saying `message`.
    pub fn msg(message: impl std::fmt::Display + std::fmt::Debug + Send + Sync + 'static) -> Self {
        Self::Local(Arc::new(anyhow::Error::msg(message)))
    }

    /// This host's failure of `what`, with `error`.
    pub fn local(
        error: impl std::error::Error + Send + Sync + 'static,
        what: impl std::fmt::Display + Send + Sync + 'static,
    ) -> Self {
        Self::Local(Arc::new(anyhow::Error::new(error).context(what)))
    }
}

/// Failures are the same as they say, this host's own as their errors' messages do.
impl PartialEq for Failure {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bucket(error), Self::Bucket(other)) => error == other,
            (Self::VersionDropped, Self::VersionDropped) => true,
            (Self::Cancelled, Self::Cancelled) => true,
            (Self::WalUnavailable, Self::WalUnavailable) => true,
            (Self::Local(error), Self::Local(other)) => {
                format!("{error:#}") == format!("{other:#}")
            }
            (
                Self::Bucket(_)
                | Self::VersionDropped
                | Self::Cancelled
                | Self::WalUnavailable
                | Self::Local(_),
                _,
            ) => false,
        }
    }
}

impl Eq for Failure {}

/// The cell's errors are this host's, but what object storage's protocol found of the cell, as
/// a write-ahead log diverged from it.
impl From<anyhow::Error> for Failure {
    fn from(error: anyhow::Error) -> Self {
        match error.downcast::<bucket_cell::Error>() {
            Ok(error) => Self::Bucket(error),
            Err(error) => Self::Local(Arc::new(error)),
        }
    }
}

/// cladefs: a request the bucket refuses for good, as `bucket_cell` says it (board 5861).
impl From<bucket_cell::bucket::Refused> for Failure {
    fn from(refused: bucket_cell::bucket::Refused) -> Self {
        Self::Bucket(refused.into())
    }
}

/// How an uploader uploads.
#[derive(Clone, Debug)]
pub struct Options {
    /// How long local commits wait at most before they are uploaded.
    pub interval: Duration,
    /// Whether already-closed segments wake the uploader immediately without waiting for
    /// `interval` (closing no open segment). True in production; tests that pause background
    /// uploads set this to false.
    pub upload_closed: bool,
    /// How many commits may wait to be uploaded: the next waits, while object storage is out of
    /// reach, rather than the lag grow without bound (doc-7, decision 3).
    pub max_lag: u64,
    /// How many bytes of the cell's write-ahead log may wait to be acknowledged, likewise: what
    /// the local disk holds until uploaded.
    pub max_lag_bytes: u64,
    /// The host's cache of the bucket's objects, which its cells share: what the bucket
    /// acknowledged of a cell's goes into it (TASK-165.8).
    pub cache: Option<Arc<Cache>>,
    /// cladefs: what holds the parts of segments packed as they fill, which its cells share, if
    /// the host has it ([`crate::Opening::held`], TASK-400): else each its own.
    pub held: Option<Arc<HeldParts>>,
    /// The fencing token of a cell never placed: its host's placement's.
    pub token: u64,
    /// cladefs: how many segments go between checkpoints, which recoveries start from: the segments
    /// a checkpoint covers are no longer read by them, and the writer's relocation rounds run at
    /// checkpoints (doc-27).
    pub checkpoint_every: u64,
    /// cladefs: minimum uncheckpointed segments uploaded before a clean shutdown writes a
    /// checkpoint when no extents were freed since the last checkpoint (hotbed question 535).
    /// Freed extents still trigger a clean-close checkpoint so `cladefs-gc` can reclaim them.
    pub checkpoint_min_on_close: u64,
    /// cladefs: how long to coalesce bucket head-swap acknowledgements after a segment upload
    /// completes when no waiter (`SyncCell`, `COMMIT_UPLOADED`, fork, lag stall, disk pressure,
    /// or clean shutdown) is blocked on durability (hotbed question 535). Zero acknowledges
    /// immediately.
    pub ack_coalesce: Duration,
    /// cladefs: how long the commits in a segment the guest is filling wait past the interval for
    /// its next commit, which seals what it writes in it in place, before the interval closes it
    /// anyway (`LocalCell::close_now_unless_filling`, TASK-92.41): a commit waiting for its upload
    /// closes it at once. 30 s: eight VMs writing 768 MiB each on one disk with their bucket took
    /// 10 s and more each, the interval closing the segments they filled at 10 s, their commits
    /// copying out a segment's worth each.
    pub filling_wait: Duration,
    /// cladefs: what its relocation rounds read through, the host's fetchers' budget and memory, if
    /// it has them, with its [`Options::cache`]: so that their GETs, the tails they keep and the
    /// parts they fetch are the host's, governed and shared (Codex's reviews of fa1912379 and
    /// 10149e8e3). Else each round's own ([`relocations`]).
    pub fetching: Option<Fetching>,
    /// cladefs: whether its checkpoint rounds relocate out of the cell's sparse segments
    /// ([`relocations`], doc-27), the only way they shrink: always, but where a caller runs the
    /// rounds itself, as the simulation and tests that count a round's work do.
    pub relocate: bool,
    /// POSIX WAL volume (`Fsync::Wal` and `Fsync::Ordered` on `storage >= 7`) bound to this cell's
    /// disk (or shared `[wal].dir`), if opened on this host.
    pub wal: Option<Arc<crate::posix_wal::PosixWal>>,
    /// Durability level for guest `fsync` commits on this cell (`Fsync::Ordered` or `Fsync::Wal`).
    pub fsync: bucket_cell::layout::Fsync,
    /// Optional idle grace window after cold uploads catch up before detaching `<C>head.wal = None`
    /// on an open cell (`None` by default, board 17272: keep `Record::wal` attached while the cell
    /// stays writable so writes after an idle gap never stall on a bucket CAS round trip; still
    /// detaches on clean close, explicit `SyncCell`, or WAL budget pressure).
    pub wal_detach_idle: Option<Duration>,
    /// Operator disaster-recovery override allowing takeover of a cell whose head names an
    /// unavailable POSIX WAL UUIDv7, clearing `Record::wal` and dropping un-uploaded WAL commits.
    pub force_drop_wal: bool,
    /// Recovery-only drainer guard: when `Some(W)`, require `head.wal == Some(W)` on every head
    /// check and takeover CAS attempt so a stale drainer never fences a live replacement writer
    /// after `--force-drop-wal` or detachment (review 932 #5402).
    pub require_wal: Option<[u8; 16]>,
    /// Recovery-only drainer guard for absent/unmade local Ordered cells (review 1086): when
    /// `true`, require that every head check and takeover CAS attempt still matches this WAL's
    /// recovered `Ordered` lineage via `head::ordered_matching_origin`, failing with `Fenced`
    /// instead of fencing a live replacement writer, and keep recovered WAL entries pinned until
    /// cold upload completes rather than discarding them upon local staging framing.
    pub require_ordered_lineage: bool,
}

/// cladefs: the budget of a host's fetchers' GETs and the memory they keep tails and parts in
/// ([`Options::fetching`]).
#[derive(Clone)]
pub struct Fetching {
    pub budgets: bucket_cell::fetch::Budgets,
    pub memory: Arc<bucket_cell::fetch::Memory>,
}

impl std::fmt::Debug for Fetching {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetching").field("budgets", &self.budgets).finish_non_exhaustive()
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(1),
            upload_closed: true,
            max_lag: 4096,
            max_lag_bytes: 1 << 30,
            cache: None,
            held: None,
            token: 0,
            checkpoint_every: CHECKPOINT_EVERY,
            checkpoint_min_on_close: CHECKPOINT_MIN_ON_CLOSE,
            ack_coalesce: ACK_COALESCE,
            filling_wait: Duration::from_secs(30),
            relocate: true,
            fetching: None,
            wal: None,
            fsync: bucket_cell::layout::Fsync::Ordered,
            wal_detach_idle: None,
            force_drop_wal: false,
            require_wal: None,
            require_ordered_lineage: false,
        }
    }
}

/// Opens the cell `recovering` recovered, keeping its cell in `bucket` (see the module's
/// docs): as `holder` of the cell's head, which must differ from every other taking's, with
/// `cell_options`, its uploader uploading as `options` say, on `runtime`. Returns the cell and
/// its uploader; or why it can't be opened: its log diverged, its cell deleted, a later
/// placement's, or out of reach. cladefs: once its uploader, a task, opened it, holding no thread
/// meanwhile (TASK-685.3); dropped before, the uploader stops, as the opener is gone.
pub async fn open<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    (holder, options): (u64, Options),
    runtime: &Runtime,
) -> Result<(Arc<LocalCell<D>>, Uploader<D>), Failure> {
    open_with_head(recovering, cell_options, bucket, (holder, options), runtime, None).await
}

/// Optional caller-cancellation signal threaded into pre-open network steps so an abandoned
/// control call stops retrying unreachable object storage without leaking the uploader task or
/// local directory claim (board 14867).
struct Cancel(Option<BoxFuture<'static, ()>>);

impl Cancel {
    #[cfg(test)]
    fn none() -> Self {
        Self(None)
    }

    fn new(cancel: Option<BoxFuture<'static, ()>>) -> Self {
        Self(cancel)
    }

    fn check(&mut self) -> Result<(), Failure> {
        let Some(cancel) = self.0.as_mut() else {
            return Ok(());
        };
        if cancel.as_mut().now_or_never().is_some() {
            self.0 = None;
            return Err(Failure::Cancelled);
        }
        Ok(())
    }

    fn take(&mut self) -> Option<BoxFuture<'static, ()>> {
        self.0.take()
    }

    async fn run<T, E>(
        &mut self,
        future: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<T, Failure>
    where
        E: Into<Failure>,
    {
        let Some(cancel) = self.0.as_mut() else {
            return future.await.map_err(Into::into);
        };
        let future = std::pin::pin!(future);
        match futures::future::select(future, cancel).await {
            futures::future::Either::Left((result, _)) => result.map_err(Into::into),
            futures::future::Either::Right(((), _)) => {
                self.0 = None;
                Err(Failure::Cancelled)
            }
        }
    }
}

/// Like [`open`], reusing an already-fetched [`head::Read`] from the caller (e.g. a pre-open
/// existence check) so taking a cell costs one head GET instead of two (board 6017).
pub async fn open_with_head<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    (holder, options): (u64, Options),
    runtime: &Runtime,
    initial_head: Option<head::Read>,
) -> Result<(Arc<LocalCell<D>>, Uploader<D>), Failure> {
    open_with_head_cancellable(
        recovering,
        cell_options,
        bucket,
        (holder, options),
        runtime,
        initial_head,
        None,
    )
    .await
}

/// Like [`open_with_head`], stopping pre-open object-storage waits with [`Failure::Cancelled`] if
/// `cancel` resolves before the cell opens, and awaiting full uploader teardown (releasing the
/// directory claim and uploader count) before returning (board 14867).
pub async fn open_with_head_cancellable<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    (holder, options): (u64, Options),
    runtime: &Runtime,
    initial_head: Option<head::Read>,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<(Arc<LocalCell<D>>, Uploader<D>), Failure> {
    let first = First::Read(initial_head);
    open_first_cancellable(
        recovering,
        cell_options,
        bucket,
        (holder, options),
        runtime,
        first,
        cancel,
    )
    .await
}

/// cladefs: how an opening finds its cell's head first (board 16305).
pub enum First {
    /// Read in the bucket, unless a read made before is given (board 6017).
    Read(Option<head::Read>),
    /// In no bucket yet: a new root cell this host made, of `owner`'s, its ID its bucket's
    /// allocator's, which the opening opens on its head as planned, in its final form, taken at
    /// epoch 1, and creates (doc-33, "Cells made off the bucket path"): in the background, before
    /// anything of the cell is uploaded; at the Fast WAL level, its zonal made record created
    /// before it opens (below layout 39, its head).
    Root { owner: u64 },
    /// In no bucket yet: the child of a fork of a version this host holds open, which the opening
    /// opens on the version's state as the host holds it, its head as planned, being made and
    /// claimed at epoch 1, and whose fork's protocol it runs in the background, before anything of
    /// the cell is uploaded (doc-33, the spec's `"localFork"`; [`Uploader::local_fork`]).
    Fork(Box<LocalFork>),
}

/// RAII guard pinning a live fork's scratch version in its parent uploader's `pending_drops.held`
/// from before the scratch version is committed under the admission lock until the child's fork
/// protocol finishes (or is transferred to synchronous undo via
/// [`Uploader::drop_held_scratch_version`]), preventing premature retention pruning, explicit
/// `DropVersions` races, or clean-close leaks (board 16541, review 897 #5259/#5260, review 902
/// #5307/#5308).
pub struct ScratchVersionHold {
    version: u64,
    release: Option<Box<dyn FnOnce(bool) + Send>>,
}

impl ScratchVersionHold {
    /// Releases the hold WITHOUT queuing a background drop when the scratch version was never
    /// committed (e.g. `NotQuiescent` / `EBUSY` before `LocalCell` recorded the cut; review 902
    /// #5308).
    pub fn discard_uncommitted(mut self) {
        if let Some(release) = self.release.take() {
            release(false);
        }
    }
}

impl Drop for ScratchVersionHold {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release(true);
        }
    }
}

/// Outcome of [`Uploader::local_fork_version`] (board 16541, review 897 #5259): either a
/// [`LocalFork`] carrying the scratch-version hold into the child's background `start_fork`, or
/// [`Self::Fallback`] returning the hold so the caller runs synchronous `fork_through_on` while
/// keeping the scratch version continuously protected.
pub enum LocalForkAttempt {
    Local(LocalFork),
    Fallback(ScratchVersionHold),
}

/// cladefs: a fork of the version an uploader's cell is at, to a child made on this host, as its
/// child's opening makes it ([`First::Fork`], board 16305): what the version's uploader holds of
/// the version, which the child opens on with no request, and gives the child's head.
pub struct LocalFork {
    child: Child,
    version: u64,
    origin: Origin,
    /// The cell's state at the version, decoded, which the child inherits.
    state: Arc<bucket_cell::State>,
    /// The ring the version's checkpoint is sealed under, its cell's keys.
    sealing: Arc<Ring>,
    /// Whether the version's checkpoint is known to be in the bucket (board 15702).
    checkpointed: bool,
    /// What the child's head is given: its KEK, its DEK, the keys it inherits.
    inheriting: keys::Inheriting,
    /// What the version's uploader does once the fork is made: its checkpoint known made, the
    /// child's mirror wanted.
    made: Box<dyn FnOnce() + Send>,
    /// Optional RAII guard dropped once the child's background fork protocol completes (whether
    /// `Ok` or `Err`) or if the [`LocalFork`] is discarded before starting (board 16541: releases
    /// a live fork's scratch version into the parent uploader's background drop queue).
    protection: Option<Arc<dyn Send + Sync>>,
    release: Option<ScratchVersionHold>,
}

impl LocalFork {
    /// The child it makes.
    pub fn child(&self) -> Child {
        self.child
    }
}

/// Like [`open_with_head_cancellable`], the cell's head found as `first` says (board 16305).
pub async fn open_first_cancellable<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    (holder, options): (u64, Options),
    runtime: &Runtime,
    first: First,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<(Arc<LocalCell<D>>, Uploader<D>), Failure> {
    let sleep: Clock = Arc::new(|interval| tokio::time::sleep(interval).boxed());
    let handle = runtime.handle.clone();
    let spawn: Spawn = Arc::new(move |task| drop(handle.spawn(task)));
    let uploads = runtime.uploads.clone();
    let host = recovering.host().cloned().or_else(|| {
        #[cfg(not(madsim))]
        {
            Some(Arc::clone(crate::Host::process()))
        }
        #[cfg(madsim)]
        {
            None
        }
    });
    let shared =
        Shared::new_on(host.clone(), options, uploads, (sleep, spawn), runtime.keys.clone());
    let (started, start) = futures::channel::oneshot::channel();
    let stopped = Arc::new(Stopped::default());
    let stop = stopped.clone();
    let (uploader, uploads) = (shared.clone(), bucket.clone());
    let cell = recovering.cell();
    let running = Arc::new(RunningUploader::new(host, stop));
    assert!(shared.stop_token.set(Arc::downgrade(&running)).is_ok(), "an uploader starts once");
    let task = async move {
        let ran = std::panic::AssertUnwindSafe(async {
            let cancel = Cancel::new(cancel);
            // Its conditional writes checked before any is relied on (doc-7, The head). Passed
            // into `start` so taking an existing cell overlaps probing with its read-only head and
            // checkpoint recovery while still completing before any conditional write.
            let probe_bucket = uploads.clone();
            let probe: BoxFuture<'static, Result<(), Failure>> =
                Box::pin(async move { probe_bucket.probed(holder).await.map_err(Failure::msg) });
            // Boxed (board 16379): the uploader's run is the largest future of a cell's opening;
            // held inline, this task, made on the opener's stack before it is spawned, overflowed
            // the 2 MiB stacks of cladefsd's runtime threads.
            let running = uploader.run_cancellable(
                recovering,
                cell_options,
                uploads,
                holder,
                started,
                first,
                cancel,
                Some(probe),
            );
            Box::pin(running).await
        })
        .catch_unwind()
        .await;
        // cladefs: panicked, it fails, and stops, as it does failing (board 8507): before, what
        // waited for its uploads waited for ever, and its stop, and it counted among the running.
        if let Err(panic) = ran {
            uploader.panicked("its uploader", &*panic);
            uploader.wind_up().await;
        }
        // The cell let go of before the uploader says it stopped: so that dropping this returns
        // with nothing of the uploader's holding the cell open, which the process may open again
        // at once (`Dir::claim` refusing a second opening), as cladefsd does a cell an image it
        // imported made (TASK-165.6).
        drop(uploader);
    };
    // A task, not a thread of its own (TASK-34). cladefs: its waits for the bucket charged to the
    // control RPC opening the cell, while that is in flight, as its take and the head writes it
    // asks for are the RPC's (board 16307).
    let task = bucket_cell::waits::Charge::current().around(task);
    // Board 16434: guard `shared` from before spawning the uploader task until `Uploader` takes
    // ownership so cancelling `open_cancellable` after `started.send(Ok(...))` succeeds (or an
    // early error from `opened.hold_dir()`) stops the spawned task instead of stranding it and
    // leaking the cell directory claim.
    struct StopOnDrop<D: Dir> {
        shared: Option<Arc<Shared<D, RoutedBucket>>>,
    }
    impl<D: Dir> Drop for StopOnDrop<D> {
        fn drop(&mut self) {
            if let Some(shared) = self.shared.take() {
                shared.stop();
            }
        }
    }
    let mut stop_guard = StopOnDrop { shared: Some(shared.clone()) };
    runtime.handle.spawn(Guarded {
        future: Some(task.boxed()),
        shared: Arc::downgrade(&shared),
        completed: false,
        _running: running,
    });
    let opened = match start.await {
        Ok(Ok(open_cell)) => open_cell,
        Ok(Err(err)) => {
            stop_guard.shared.take();
            stopped.stopped().await;
            return Err(err);
        }
        // Its sender dropped without sending (uploader task panicked or aborted): await full
        // teardown so the directory claim and uploader count are released before returning.
        Err(_) => {
            stop_guard.shared.take();
            stopped.stopped().await;
            return Err(Failure::msg("the uploader stopped"));
        }
    };
    let dir = match opened.hold_dir() {
        Ok(dir) => dir,
        Err(err) => {
            if let Some(shared) = stop_guard.shared.take() {
                shared.stop();
            }
            drop(opened);
            stopped.stopped().await;
            return Err(err.into());
        }
    };
    mirror_for(&bucket, cell, &runtime.handle);
    let incarnation = node_local::Incarnation::now();
    let shared = stop_guard.shared.take().expect("stop_guard still holds shared");
    let uploader = Uploader { shared, bucket, stopped: Some(stopped), incarnation, _dir: dir };
    Ok((opened, uploader))
}

/// cladefs: an ephemeral cell's keys, as its local checkpoint keeps them (doc-25, TASK-698.3): its
/// owner, and what its fork gave it, wrapped, as a fork's head holds them: its cell's KEK under its
/// tenant's, its first DEK and the keys it inherits under its cell's KEK. cladefs: they say the
/// cell directory's version, of their own (doc-28, hotbed review 87).
#[derive(Debug, serde::Serialize, serde::Deserialize, TypeFingerprint)]
struct EphemeralKeys {
    owner: u64,
    kek: Option<keys::Kek>,
    deks: Vec<keys::Dek>,
    inherited: Vec<keys::InheritedDek>,
}

/// cladefs: the corpus's ephemeral keys (doc-28): a KEK, a DEK and a DEK inherited, wrapped bytes
/// of no key's.
#[cfg(test)]
pub(crate) fn golden_keys() -> Vec<u8> {
    let wrapped = |byte: u8| extent_keys::Wrapped(vec![byte; 40]);
    let dek = keys::Dek { generation: 1, kek: 1, wrapped: wrapped(0xd1) };
    let keys = EphemeralKeys {
        owner: 0xfedc_ba98,
        kek: Some(keys::Kek { generation: 1, wrapped: wrapped(0xc1) }),
        deks: vec![dek.clone()],
        inherited: vec![keys::InheritedDek { cell: CellId { tenant: 0x2f, id: 3 }, dek }],
    };
    crate::layout::versioned(&keys)
}

/// cladefs: an ephemeral cell's keys, `bytes`, as this build reads them, as their `{:#?}`.
#[cfg(test)]
pub(crate) fn keys_said(bytes: &[u8]) -> Result<String, anyhow::Error> {
    crate::layout::read_versioned::<EphemeralKeys>(bytes).map(|keys| format!("{keys:#?}"))
}

/// cladefs: the layout of an ephemeral cell's keys' types.
#[cfg(test)]
pub(crate) fn keys_fingerprint() -> String {
    <EphemeralKeys as TypeFingerprint>::fingerprint()
}

/// cladefs: creates the initial local checkpoint, encryption ring, and ring hold for a new
/// standalone (parentless) host-local ephemeral cell of `capacity` bytes (cell-directory v19):
/// wraps a fresh cell KEK under its tenant's KEK via `runtime.keys.kms`, wraps a fresh DEK under
/// it, and registers the ring so `ForgetTenantKeys`/`ShredTenant` revokes it immediately. Writes
/// nothing to `bucket`.
pub async fn create_standalone_ephemeral(
    bucket: &RoutedBucket,
    runtime: &Runtime,
    cell: CellId,
    capacity: u64,
    owner: u64,
) -> Result<(crate::LocalCheckpoint, Arc<Ring>, RingHold), Failure> {
    let (kek_secret, kek) = keys::new_cell_kek(&runtime.keys.kms, cell).await?;
    let dek =
        keys::wrap_dek((&kek_secret, kek.generation), cell, 1, &extent_frame::Secret::random());
    let ephemeral_keys = EphemeralKeys {
        owner,
        kek: Some(kek.clone()),
        deks: vec![dek.clone()],
        inherited: Vec::new(),
    };
    let mut head = Head::of(bucket_cell::record::Made::Root, owner);
    head.epoch = 1;
    head.holder = bucket_cell::Bucket::random_u64(bucket);
    head.keks.push(kek);
    head.deks.push(dek);
    let cell_keys = CellKeys::fresh(cell, &head, runtime.keys.kms.clone());
    let ring = keys::ring(bucket, &cell_keys, cell, &head, true).await?;
    let holding = runtime.keys.ring.hold(ring.clone());
    let dir_format = crate::layout::format_for_storage(bucket.ratchet().storage());
    let checkpoint = crate::LocalCheckpoint::root(
        capacity,
        crate::layout::versioned_as(&ephemeral_keys, dir_format),
    );
    Ok((checkpoint, ring, holding))
}

/// cladefs: opens the ephemeral cell `recovering` recovered (doc-25, TASK-698.3), with
/// `cell_options`: its keys, as its local checkpoint keeps them, unwrapped through the host's KMS
/// as its fork's head would give them; for a forked ephemeral cell, its parent's state at its
/// version recovered from `bucket`, its parent's, under them; for a standalone (parentless)
/// ephemeral cell, zero bucket I/O and an empty lower layer. No uploader: nothing of it goes to a
/// bucket. Its parent's extents are read through `cache`, the host's, if it has one. Its keys are
/// held among the host's while what it returns with the cell is, so that the host's fetchers read
/// what it inherits, and forgetting its tenant or cell drops them (TASK-698.7).
pub async fn open_ephemeral<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    runtime: &Runtime,
    (cache, held): (Option<Arc<Cache>>, Option<Arc<HeldParts>>),
) -> Result<(Arc<LocalCell<D>>, RingHold, Option<Forked>), Failure> {
    open_ephemeral_cancellable(recovering, cell_options, bucket, runtime, (cache, held), None).await
}

/// Read-only durability metadata observed on a closed bucket-backed cell without starting a live
/// uploader or taking the bucket head (board 16190, review 719 #4430).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectedDurability {
    /// Last commit epoch acknowledged in the cold bucket (0 if none).
    pub uploaded: u64,
    /// Pending local WAL bytes not yet acknowledged in the cold bucket.
    pub pending_bytes: u64,
    /// Fsync durability level recorded in the cell's bucket head (`Fsync::Ordered` or `Fsync::Wal`).
    pub fsync: bucket_cell::layout::Fsync,
    /// POSIX WAL UUIDv7 currently recorded in `<C>head.wal`, if any (board 16717).
    pub wal: Option<[u8; 16]>,
}

/// Inspects an unborn cell strictly read-only from its host-local `unborn` plan while `claimed`
/// holds the read-only directory claim, allowing locally-owned `Made::Forking` plans (review 850
/// #4979) while checking placement token, kind, and non-deleted flags without mutating `takings`
/// or writing to the bucket (board 16475).
fn inspect_unborn_plan<D: Dir>(
    claimed: &crate::ClaimedReadOnly<D>,
    unborn: &Unborn,
    options: &Options,
) -> Result<crate::InspectedMetadata, Failure> {
    let cell = claimed.cell();
    let placement = claimed.token().unwrap_or(options.token);
    let mut head = unborn.head.clone();
    head.token = head.token.max(unborn.token.load(std::sync::atomic::Ordering::Acquire));
    // Locally-owned unborn fork children carry `Made::Forking` until their background protocol
    // finishes; validate placement, kind, and deletion flags without letting `Made::writable()`
    // reject our own in-progress fork as `NoCell` (review 850 #4979).
    let mut check_head = head.clone();
    if matches!(check_head.made, bucket_cell::record::Made::Forking { .. }) {
        check_head.made = bucket_cell::record::Made::Root;
    }
    // Read-only inspection never takes the head and must succeed even when another host's POSIX
    // WAL holds the cell so `StatCellResponse.wal_id` can report that WAL UUIDv7 to operators.
    head::check_takeable_for(
        cell,
        &check_head,
        placement,
        claimed.kind(),
        false,
        options.wal.as_ref().map(|w| w.id()),
        true,
    )?;
    let chain = bucket_cell::writer::newborn_of(cell, head.epoch, &unborn.state);
    let cold_uploaded = unborn.state.last_commit.map_or(0, extent_frame::segment::epoch_of);
    let taken_cell = TakenCell::of(head, &unborn.state, chain);
    claimed.inspect_local(unborn.state.clone(), &taken_cell, &unborn.keys, cold_uploaded)
}
/// Inspects a closed bucket-backed cell directory strictly read-only without taking its bucket
/// head, mutating local disk, or fencing an active writer (board 16190, review 719 #4428–#4431,
/// review 724 #4453–#4460).
pub async fn inspect_cancellable<D: Dir>(
    claimed: crate::ClaimedReadOnly<D>,
    bucket: Arc<RoutedBucket>,
    options: Options,
    runtime: &Runtime,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<crate::InspectedMetadata, Failure> {
    inspect_cancellable_on(claimed, None, bucket, options, runtime, cancel).await
}

/// Like [`inspect_cancellable`], consulting `host`'s unborn table only when the remote bucket
/// record is still absent (or still carries this host's own pending `Made::Forking` creation), so
/// a delayed head-create reply never hides a remote takeover while unborn roots and local forks
/// still inspect strictly read-only without opening a writer or fencing anyone (board 16475,
/// review 850 #4979/#4980).
pub async fn inspect_cancellable_on<D: Dir>(
    claimed: crate::ClaimedReadOnly<D>,
    host: Option<&crate::Host>,
    bucket: Arc<RoutedBucket>,
    options: Options,
    runtime: &Runtime,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<crate::InspectedMetadata, Failure> {
    const MAX_INSPECT_RETRIES: usize = 8;
    let mut cancel = Cancel::new(cancel);
    let cell = claimed.cell();
    let placement = claimed.token().unwrap_or(options.token);
    let kms = &runtime.keys.kms;

    if let Some(id) = claimed.version() {
        let read = cancel.run(first_read(&*bucket, cell, None)).await?;
        let Some(found) = read.head()? else {
            return Err(Failure::VersionDropped);
        };
        let Some(version) = found.version(id).copied() else {
            return Err(Failure::VersionDropped);
        };
        let cell_keys = CellKeys::of(cell, &found, kms.clone());
        let ring = cancel.run(keys::ring(&*bucket, &cell_keys, cell, &found, false)).await?;
        let (Recovered { state, .. }, _) = cancel
            .run(bucket_cell::recovery::recover_version_with_head(
                &*bucket,
                cell,
                Some(&found),
                version.at,
                &ring,
            ))
            .await?;
        cancel.check()?;
        return Ok(blocking(|| claimed.inspect_remote(state, None))?);
    }

    for attempt in 0..MAX_INSPECT_RETRIES {
        // Snapshot whether this host currently holds a local unborn plan BEFORE reading the
        // bucket head so a delayed 404 racing with background making settlement triggers a retry
        // instead of falsely returning `NoCell` (review 853 #4996).
        let before_unborn = host.and_then(|host| host.takings.peek_unborn(cell, claimed.bucket()));
        // Read the raw bucket head rather than `first_read` so a locally-owned `Made::Forking`
        // head is visible here instead of being masked as `NoCell` (review 853 #4995).
        let read = cancel.run(head::read(&*bucket, cell)).await?;
        let Some(found) = read.head()? else {
            if let Some(unborn) =
                host.and_then(|host| host.takings.peek_unborn(cell, claimed.bucket()))
            {
                cancel.check()?;
                return blocking(|| inspect_unborn_plan(&claimed, &unborn, &options));
            }
            if before_unborn.is_some() && attempt + 1 < MAX_INSPECT_RETRIES {
                continue;
            }
            return Err(bucket_cell::Error::NoCell.into());
        };
        if !found.deleted() && found.forking().is_some() {
            // If this host's own background local-fork creation already published its pending
            // `Made::Forking` head, validate placement/claimability against the OBSERVED head (so
            // a higher remote placement token still yields `ESTALE`) and verify the observed fork
            // owner, epoch, holder, origin, and version match our local unborn plan before
            // inspecting locally (review 850 #4979/#4980, review 853 #4995).
            if let Some(unborn) =
                host.and_then(|host| host.takings.peek_unborn(cell, claimed.bucket()))
                && unborn.head.epoch == found.epoch
                && unborn.head.holder == found.holder
                && unborn.head.owner == found.owner
                && unborn.head.origin() == found.origin()
                && unborn.head.forking() == found.forking()
            {
                let mut observed = found.clone();
                observed.made = bucket_cell::record::Made::Root;
                head::check_takeable_for(
                    cell,
                    &observed,
                    placement,
                    claimed.kind(),
                    false,
                    options.wal.as_ref().map(|w| w.id()),
                    true,
                )?;
                cancel.check()?;
                return blocking(|| inspect_unborn_plan(&claimed, &unborn, &options));
            }
            if before_unborn.is_some() && attempt + 1 < MAX_INSPECT_RETRIES {
                continue;
            }
            return Err(bucket_cell::Error::NoCell.into());
        }
        head::check_takeable_for(
            cell,
            &found,
            placement,
            claimed.kind(),
            false,
            options.wal.as_ref().map(|w| w.id()),
            true,
        )?;
        // Reject untrusted mid-take heads (`record.epoch > record.opened`): while a take has not
        // yet published its first state, `head::read` can join the new record to a late uncounted
        // state of the previous epoch (e.g. a fused version-cut state naming N+1 after the taker
        // froze at N; board 16784, review 928 #5380). Wait briefly for the first state to land and
        // retry, failing with `Stale` if the take stays mid-way.
        if found.mid_take() {
            if attempt + 1 < MAX_INSPECT_RETRIES {
                cancel
                    .run(async {
                        bucket.pause(attempt as u32 + 1).await;
                        Ok::<(), Failure>(())
                    })
                    .await?;
            }
            continue;
        }
        let has_deks = !found.deks.is_empty();
        let cell_keys = CellKeys::fresh(cell, &found, kms.clone());
        let ring = cancel.run(keys::ring(&*bucket, &cell_keys, cell, &found, has_deks)).await?;
        let recovered = cancel
            .run(bucket_cell::recovery::recover_under_from(
                &*bucket,
                cell,
                found.origin(),
                Some(found.clone()),
                &ring,
            ))
            .await?;
        // For every layout-39 read (whether or not recovery walked unstated segments past
        // `found.end`), confirm the head record's object version is unchanged after BOTH the state
        // listing in `head::read` and the segment walk in `recover_under_from` (doc-33 trusted
        // read; board 16784, review 928 #5381). If a take claimed the cell in between, retry.
        if found.of_states() {
            let still_same = match read.version() {
                Some(version) => {
                    cancel.run(bucket_cell::states::unchanged(&*bucket, cell, version)).await?
                }
                None => false,
            };
            if !still_same {
                continue;
            }
        }
        // If `recover_under_from` restarted from a newer cold head, restart from that head so the
        // cold state shares a consistent head (review 724 #4456). Of a record of 39, the head it
        // recovered is the one read walked past its newest state's end, the same head still while
        // its taking and newest state are (`head::unchanged`): never equal to the read whenever
        // segments past that end are uploaded, which every stat of the closed cell then refused,
        // `ESTALE` (board 16428).
        if !head::unchanged(Some(&found), recovered.head.as_ref()) {
            continue;
        }
        let cold_uploaded = recovered.state.last_commit.map_or(0, extent_frame::segment::epoch_of);
        let chain = Chain::new(cell, found.epoch, recovered.end(), 0);
        let head_state = recovered.head.clone().unwrap_or_default();
        let taken_cell = TakenCell::of(head_state, &recovered.state, chain);
        cancel.check()?;
        let ring = if has_deks { ring } else { ring.for_version(cell) };
        return blocking(|| {
            claimed.inspect_local(recovered.state, &taken_cell, &ring, cold_uploaded)
        });
    }
    Err(bucket_cell::Error::Stale.into())
}

/// Replays recovered `Fsync::Ordered` POSIX WAL entries whose stamped `head_epoch` matches the
/// cell's current bucket head directly into `recovering`'s local cell directory, frames them
/// durably onto disk without taking `<C>head` or populating the part cache, and releases the cell's
/// WAL entries so FIFO WAL segment reclamation never stalls behind cells that are not reopened
/// after a crash (review 1040 #5683).
///
/// Returns `Ok(true)` if at least one WAL commit was replayed and framed locally, or `Ok(false)`
/// if no matching-epoch entries remained and the cell's recovered WAL entries were discarded.
pub async fn drain_ordered_wal_to_local<D: Dir>(
    mut recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    wal: Arc<crate::posix_wal::PosixWal>,
    runtime: &Runtime,
) -> Result<bool, Failure> {
    const MAX_RETRIES: usize = 4;
    let cell = recovering.cell();
    let entries = wal.recovered_entries(cell);
    if entries.is_empty() {
        return Ok(false);
    }
    let mut candidate_epochs: Vec<u64> = entries.iter().map(|e| e.head_epoch).collect();
    candidate_epochs.sort_unstable();
    candidate_epochs.dedup();
    let kms = runtime.keys.kms.clone();
    for _ in 0..MAX_RETRIES {
        let read = head::read(&*bucket, cell).await?;
        let Some(found) = read.head()? else {
            wal.discard_recovered_cell(cell).await;
            return Ok(false);
        };
        if found.deleted() || found.shredded || found.wal.is_some() {
            wal.discard_recovered_cell(cell).await;
            return Ok(false);
        }
        let Some(matched_origin) =
            head::ordered_matching_origin(wal.id(), cell, &candidate_epochs, &found)
        else {
            wal.discard_recovered_cell(cell).await;
            return Ok(false);
        };
        if found.deks.is_empty() {
            wal.discard_recovered_cell(cell).await;
            return Ok(false);
        }
        let cell_keys = CellKeys::fresh(cell, &found, kms.clone());
        let ring = keys::ring(&*bucket, &cell_keys, cell, &found, true).await?;
        let recovered = bucket_cell::recovery::recover_under_from(
            &*bucket,
            cell,
            found.origin(),
            Some(found.clone()),
            &ring,
        )
        .await?;
        if found.of_states() {
            let still_same = match read.version() {
                Some(version) => bucket_cell::states::unchanged(&*bucket, cell, version).await?,
                None => false,
            };
            if !still_same {
                continue;
            }
        }
        if !head::unchanged(Some(&found), recovered.head.as_ref()) {
            continue;
        }
        recovering.with_bucket_storage(bucket.ratchet().storage());
        let cold_acked = recovered.state.last_commit.map_or(0, epoch_of);
        let chain = Chain::new(cell, found.epoch, recovered.end(), 0);
        let head_state = recovered.head.clone().unwrap_or_default();
        let taken = Some(TakenCell::of(head_state, &recovered.state, chain));
        let opening = Opening {
            state: recovered.state,
            layer: recovered.layer,
            taken,
            cache: None,
            keys: ring.clone(),
            held: None,
        };
        let open_cell = blocking(|| recovering.open(cell_options, opening))?;
        let replay_res: Result<usize, Failure> = async {
            let local_epoch_before_replay = open_cell
                .last_commit()
                .map_err(|err| Failure::Local(Arc::new(err.context("reading local commit"))))?;
            let ring_view = ring.of(cell.id);
            let mut reader = wal.recovered_reader();
            let mut expected_seq = local_epoch_before_replay.max(cold_acked).saturating_add(1);
            let mut replayed_count: usize = 0;
            let mut replayed_end: u64 = 0;
            for entry in &entries {
                if entry.head_epoch != matched_origin {
                    continue;
                }
                if entry.commit_seq < expected_seq {
                    continue;
                }
                if entry.commit_seq != expected_seq {
                    log::info!(
                        "cladefs: boot drainer stopping Ordered POSIX WAL replay for {cell} at \
                         gap (expected {expected_seq}, saw {})",
                        entry.commit_seq
                    );
                    break;
                }
                replayed_end = Shared::<D, RoutedBucket>::replay_single_wal_entry(
                    &mut reader,
                    &ring_view,
                    cell,
                    &open_cell,
                    entry,
                )
                .await?;
                expected_seq = expected_seq.saturating_add(1);
                replayed_count += 1;
            }
            if replayed_count > 0 {
                log::info!(
                    "cladefs: boot drainer replayed {replayed_count} Ordered POSIX WAL commit(s) \
                     locally for {cell} (head_epoch={}, local_epoch={replayed_end})",
                    found.epoch
                );
                open_cell.set_wal_backed(false);
                let _closed = open_cell.close_now().await.map_err(|err| {
                    Failure::Local(Arc::new(
                        err.context("framing boot-drained Ordered POSIX WAL commits"),
                    ))
                })?;
                let _flushed = open_cell.flush_framed().await.map_err(|err| {
                    Failure::Local(Arc::new(
                        err.context("retiring framed boot-drained Ordered POSIX WAL commits"),
                    ))
                })?;
            }
            Ok(replayed_count)
        }
        .await;
        // Always close `open_cell` asynchronously before dropping it (never synchronously in
        // `Drop`, which blocks async workers and panics under MadSim; doc-24, TASK-685.3).
        let close_res = open_cell.close().await;
        let replayed_count = replay_res?;
        close_res.map_err(|err| {
            Failure::Local(Arc::new(err.context("closing boot-drained Ordered cell")))
        })?;
        wal.discard_recovered_cell(cell).await;
        return Ok(replayed_count > 0);
    }
    Err(bucket_cell::Error::Stale.into())
}

/// Like [`open_ephemeral`], stopping pre-open KMS/bucket waits with [`Failure::Cancelled`] if
/// `cancel` resolves before opening the local cell (board 14867).
pub async fn open_ephemeral_cancellable<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    runtime: &Runtime,
    (cache, held): (Option<Arc<Cache>>, Option<Arc<HeldParts>>),
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<(Arc<LocalCell<D>>, RingHold, Option<Forked>), Failure> {
    let mut cancel = Cancel::new(cancel);
    let checkpoint = blocking(|| recovering.local_checkpoint())?;
    let (parent, cell) = (checkpoint.parent(), recovering.cell());
    let EphemeralKeys { owner, kek, deks, inherited } =
        crate::layout::read_versioned(checkpoint.keys())
            .map_err(|err| Failure::msg(format!("an ephemeral cell's keys: {err:#}")))?;
    let origin =
        parent.map(|parent| Origin { parent: parent.cell, at: parent.at, epoch: parent.epoch });
    let made = match origin {
        Some(origin) => bucket_cell::record::Made::Clone(origin),
        None => bucket_cell::record::Made::Root,
    };
    let mut head = Head::of(made, owner);
    // cladefs: use a fresh non-zero taking `(epoch, holder)` on every ephemeral reopen so
    // `CachingKms::kek` unwraps afresh instead of reusing a cached `(0, 0)` unwrap from an
    // earlier open (board 5410).
    head.epoch = 1;
    head.holder = bucket_cell::Bucket::random_u64(&*bucket);
    head.keks.extend(kek);
    (head.deks, head.inherited) = (deks, inherited);
    // cladefs: every ephemeral open gets a fresh taking so reopening after a tenant KEK is
    // destroyed unwraps through the KMS instead of reusing a cached `(0, 0)` taking (board 5410,
    // board 2704).
    let cell_keys = CellKeys::fresh(cell, &head, runtime.keys.kms.clone());
    let ring = cancel.run(keys::ring(&*bucket, &cell_keys, cell, &head, true)).await?;
    let (parent_state, forked) = match (parent, origin) {
        (Some(parent), Some(origin)) => {
            let recovering_parent =
                bucket_cell::recovery::recover_version(&*bucket, parent.cell, parent.at, &ring);
            let recovered = cancel.run(recovering_parent).await?;
            let state = recovered.layer.unwrap_or_else(|| Arc::new(recovered.state));
            (Some(state), Some(Forked { origin, ring: ring.clone() }))
        }
        _ => (None, None),
    };
    cancel.check()?;
    let storage = bucket_cell::Bucket::storage_for(&*bucket, cell).await?;
    let mut recovering = recovering;
    recovering.with_bucket_storage(storage);
    let holding = runtime.keys.ring.hold(ring.clone());
    let opening = crate::EphemeralOpening { parent: parent_state, keys: ring, cache, held };
    let open_cell = blocking(|| recovering.open_ephemeral(cell_options, opening))?;
    Ok((Arc::new(open_cell), holding, forked))
}

/// cladefs: decodes the wrapped encryption keys (`owner`, `kek`, `deks`, `inherited`) stored in an
/// ephemeral cell's [`crate::LocalCheckpoint`] for promotion into its home bucket (board 14975).
pub fn ephemeral_promote_keys(
    checkpoint: &crate::LocalCheckpoint,
) -> Result<lifecycle::PromoteKeys, Failure> {
    let EphemeralKeys { owner, kek, deks, inherited } =
        crate::layout::read_versioned(checkpoint.keys())
            .map_err(|err| Failure::msg(format!("an ephemeral cell's keys: {err:#}")))?;
    Ok(lifecycle::PromoteKeys { owner, kek, deks, inherited })
}

/// Encodes `keys` in the versioned `EphemeralKeys` format stored in [`crate::LocalCheckpoint::keys`]
/// for unit tests constructing authenticated ephemeral checkpoints.
#[cfg(any(test, feature = "testing"))]
pub fn encode_ephemeral_keys_for_test(keys: &lifecycle::PromoteKeys) -> Vec<u8> {
    let ephemeral_keys = EphemeralKeys {
        owner: keys.owner,
        kek: keys.kek.clone(),
        deks: keys.deks.clone(),
        inherited: keys.inherited.clone(),
    };
    crate::layout::versioned_as(&ephemeral_keys, crate::layout::FORMAT.current)
}

/// cladefs: unwraps an ephemeral cell's [`lifecycle::PromoteKeys`] through `runtime.keys.kms` into
/// a [`Ring`] (using a fresh non-zero taking so a shredded tenant fails immediately), without
/// reading the parent version's state from the bucket (board 14975).
pub async fn open_ephemeral_ring(
    bucket: &RoutedBucket,
    runtime: &Runtime,
    cell: CellId,
    origin: Option<Origin>,
    promote_keys: &lifecycle::PromoteKeys,
) -> Result<Arc<Ring>, Failure> {
    let made = match origin {
        Some(origin) => bucket_cell::record::Made::Clone(origin),
        None => bucket_cell::record::Made::Root,
    };
    let mut head = Head::of(made, promote_keys.owner);
    head.epoch = 1;
    head.holder = bucket_cell::Bucket::random_u64(bucket);
    head.keks.extend(promote_keys.kek.clone());
    head.deks = promote_keys.deks.clone();
    head.inherited = promote_keys.inherited.clone();
    let cell_keys = CellKeys::fresh(cell, &head, runtime.keys.kms.clone());
    Ok(keys::ring(bucket, &cell_keys, cell, &head, true).await?)
}

/// cladefs: takes a freshly-prepared promoted cell's `Head` in `bucket` at `token` (creating a
/// [`Writer`] bounded by `runtime.uploads` and holding its ring in `runtime.keys.ring`) so live
/// extents can be uploaded and acknowledged atomically (board 14975).
pub async fn promote_take_writer(
    bucket: Arc<RoutedBucket>,
    runtime: &Runtime,
    cell: CellId,
    kind: bucket_cell::cell::Kind,
) -> Result<(Writer<RoutedBucket>, RingHold), Failure> {
    let holder = bucket_cell::Bucket::random_u64(&*bucket);
    let read = head::read(&*bucket, cell).await?;
    // cladefs: pre-cutover heads are fenced by `Head::promoting: Some(incarnation)` (v36, board
    // 15005, review 236 finding 1220) rather than overloading `token == u64::MAX`, so promotion
    // writers take at `token: 0` until `acknowledge_with_checkpoint` atomically clears `promoting`
    // and publishes the caller's final placement token.
    let taking = head::Taking {
        holder,
        token: 0,
        kind: Some(kind),
        for_promotion: true,
        ..head::Taking::default()
    };
    let (held, cell_keys) = keys::taking(&*bucket, &runtime.keys.kms, cell, read, taking).await?;
    let ring = keys::ring(&*bucket, &cell_keys, cell, &held.head, true).await?;
    let ring_hold = runtime.keys.ring.hold(ring.clone());
    let writer = Writer::holding(bucket, cell, held, None, ring, bucket_cell::writer::Open::Eager)
        .await?
        .uploading_within(runtime.uploads.clone());
    Ok((writer, ring_hold))
}

/// cladefs: a cell of a fork of a version, as its read evidence needs it (TASK-702.2): the
/// version, by its origin, and the cell's keys, which hold the version's cell's DEKs, inherited.
#[derive(Clone, Debug)]
pub struct Forked {
    pub origin: Origin,
    pub ring: Arc<Ring>,
}

/// cladefs: what says an uploader stopped (TASK-685.3): awaited by [`Uploader::close`], and by its
/// drop, polled once, then waited for on the dropping thread if it must be (board 2946). The drop
/// may come anywhere, a panic unwinding through an executor among them, so it waits parking the
/// thread ([`crate::sync::block_on`]), which nests no executor.
#[derive(Default)]
struct Stopped {
    stopped: std::sync::atomic::AtomicBool,
    said: Event,
}

impl Stopped {
    /// Says the uploader stopped.
    fn say(&self) {
        self.stopped.store(true, std::sync::atomic::Ordering::Release);
        self.said.notify(usize::MAX);
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Returns once the uploader stopped, holding no thread.
    async fn stopped(&self) {
        while !self.is_stopped() {
            let said = self.said.listen();
            if self.is_stopped() {
                return;
            }
            said.await;
        }
    }
}

/// A cell's uploader (see the module's docs). Dropping it closes the cell's open segment, if its
/// cell is open still, uploads what the cell made durable, then stops.
pub struct Uploader<D: Dir> {
    shared: Arc<Shared<D>>,
    /// The bucket the cell is kept in.
    bucket: Arc<RoutedBucket>,
    /// Says the uploader stopped, once it has: taken by [`Uploader::close`], or its drop, which
    /// wait for it.
    stopped: Option<Arc<Stopped>>,
    /// cladefs: the incarnation of the host it runs on: one gone since, killed, waits for
    /// nothing as it drops (board 14567).
    incarnation: node_local::Incarnation,
    /// The cell directory, held taken for this process until the uploader stopped, last of its
    /// fields to go (TASK-129).
    _dir: DirHold<D>,
}

pub(crate) struct Shared<D: Dir, B: bucket_cell::Bucket = RoutedBucket> {
    /// Its host context, when backed by a host directory (or process default off madsim).
    pub(super) host: Option<Arc<crate::Host>>,
    /// The cell, once opened.
    cell: std::sync::OnceLock<Arc<LocalCell<D>>>,
    /// The cell's writer, once it took the cell, and as it takes it again (TASK-204).
    writer: Mutex<Option<Arc<Writer<B>>>>,
    /// The fencing token its writers take the cell's head with, once one did.
    token: std::sync::OnceLock<u64>,
    /// cladefs: whether its cell, made here, opened before its head was created, which its writer
    /// waits for (board 16305): until it holds the head, or failed to.
    unborn: std::sync::atomic::AtomicBool,
    /// cladefs: of a local fork's child opened before its head was made, its version and keys, as
    /// its writer will say once it holds the head ([`Uploader::forked_from`], board 16305).
    unborn_fork: std::sync::OnceLock<Forked>,
    /// cladefs: the version the cell is at, if it is one (TASK-476).
    at_version: std::sync::OnceLock<Arc<AtVersion>>,
    // On a failed provisional fork the local child can still have reads in flight.
    parent_hold: std::sync::OnceLock<crate::takings::ParentHold>,
    progress: Mutex<Progress>,
    /// Notified as the progress changes: what waits for uploads listens to it, blocking or not
    /// (TASK-43.6).
    changed: Arc<Event>,
    /// Wakes the uploader: a commit waits, or it is to stop.
    wake: tokio::sync::Notify,
    /// Wakes the uploader when a closed segment finishes writing its framed file, without closing
    /// the open segment or resetting the open-segment `interval` timer.
    segment_ready: Arc<tokio::sync::Notify>,
    options: Options,
    /// The host's budget of uploads, which its writer uploads within.
    uploads: Arc<Budget>,
    /// When its interval is up ([`Clock`]).
    clock: Clock,
    /// cladefs: what it runs its keeper on ([`Spawn`]).
    spawn: Spawn,
    /// The holders of its takings after the first, and the owners of what it makes: from the
    /// first taking's holder on ([`Shared::holder`]).
    holders: Mutex<Holders>,
    /// The initial taking's holder ID (`epoch == 1` when creating/forking), immutable once set.
    initial_holder: std::sync::OnceLock<u64>,
    /// cladefs: the host's keys ([`Runtime::keys`], TASK-411.3).
    keys: keys::Host,
    /// cladefs: the cell's keys, held among the host's for as long as the uploader lives.
    held: Mutex<Option<RingHold>>,
    /// cladefs: the relocation round under way, if one is ([`Shared::relocating`]): what aborts it,
    /// and what says it went, the cell it held with it, which [`Shared::run`] waits for.
    relocation:
        Mutex<Option<(futures::future::AbortHandle, futures::channel::oneshot::Receiver<()>)>>,
    /// Scratch version IDs queued by completed live forks for asynchronous removal by the uploader
    /// loop so `ForkCell` does not block on the bucket drop state write (board 16542).
    pending_drops: Mutex<PendingDrops>,
    /// cladefs: what aborts the task counting a lazy open's first state, as the uploader winds up,
    /// and what signals that task has dropped its `Writer` / `First.put` handle (review 741).
    settling:
        Mutex<Option<(futures::future::AbortHandle, futures::channel::oneshot::Receiver<()>)>>,
    /// Shared teardown token held by the main uploader task and any independent child tasks
    /// (relocation worker) so `host.uploaders` and `Stopped` only fire once every task holding
    /// the cell has dropped (board 14867, hotbed review 266 #1456).
    stop_token: std::sync::OnceLock<std::sync::Weak<RunningUploader>>,
    /// Per-cell 4-state `Record::wal` CAS controller (`Fsync::Wal`, board 16717).
    wal_head: std::sync::OnceLock<Arc<crate::posix_wal::WalHeadController>>,
    /// Serializes per-cell WAL capture drain + append submission so commits for one cell enter
    /// `PosixWal` in strictly ascending epoch order while concurrent cells coalesce in group commit.
    wal_append_lock: futures::lock::Mutex<()>,
    /// Highest local commit epoch durably synced to `PosixWal` (without necessarily having
    /// completed `<C>head.wal` CAS yet; review 899 #5283).
    wal_synced_through: std::sync::atomic::AtomicU64,
    /// Highest local commit epoch durably synced to `PosixWal` AND attached on `<C>head.wal`.
    wal_durable_through: std::sync::atomic::AtomicU64,
    /// Highest pre-existing un-WALed local commit epoch recovered on open/adopt that MUST be
    /// acknowledged in cold object storage before `make_wal_durable` certifies a later barrier
    /// (review 899 #5305).
    wal_cold_floor: std::sync::atomic::AtomicU64,
    /// Mapping `(replay_end_local_epoch, max_wal_commit_seq)` recorded when startup WAL replay
    /// replayed entries from a prior epoch so `PosixWal::release_cell_through` releases the
    /// original WAL sequence numbers once cold uploads acknowledge `replay_end_local_epoch`.
    replayed_wal_map: Mutex<Option<(u64, u64)>>,
    /// True once this cell has been opened in `Fsync::Wal` mode (from either `options.fsync` or
    /// the persisted `head.level == Some(Fsync::Wal)`).
    wal_active: std::sync::atomic::AtomicBool,
    /// True when this cell persists commits through the host-shared POSIX WAL (`Fsync::Wal`, or
    /// `Fsync::Ordered` on a `storage >= STORAGE_WAL` bucket with `options.wal.is_some()`).
    uses_posix_wal: std::sync::atomic::AtomicBool,
    /// `(cell_id, head_epoch, keys)` captured when an unborn cell opens so background `Ordered`
    /// WAL syncing works immediately without waiting for S3 head creation (`born_writer`).
    unborn_wal_ctx: std::sync::OnceLock<(CellId, u64, Arc<bucket_cell::keys::Ring>)>,
}

/// Refcounted teardown guard for an uploader and its child tasks: decrements `host.uploaders` and
/// signals `Stopped` only when the last `Arc<RunningUploader>` drops, after the main task and all
/// relocation / fast-WAL child tasks have released `LocalCell` (board 14867, review 266 #1456).
struct RunningUploader {
    host: Option<Arc<crate::Host>>,
    stop: Arc<Stopped>,
}

impl RunningUploader {
    fn new(host: Option<Arc<crate::Host>>, stop: Arc<Stopped>) -> Self {
        if let Some(host) = &host {
            host.uploaders.send_modify(|running| *running += 1);
        }
        Self { host, stop }
    }
}

impl Drop for RunningUploader {
    fn drop(&mut self) {
        if let Some(host) = &self.host {
            host.uploaders.send_modify(|running| *running -= 1);
        }
        self.stop.say();
        fail::fail_point!("upload::stopped");
    }
}

/// Wraps the main uploader task so `future` drops before abnormal-exit notification (`aborted`) and
/// before `_running` drops its `Arc<RunningUploader>` (board 14867, reviews 261/264/266).
struct Guarded<D: Dir> {
    future: Option<BoxFuture<'static, ()>>,
    shared: std::sync::Weak<Shared<D, RoutedBucket>>,
    completed: bool,
    _running: Arc<RunningUploader>,
}

impl<D: Dir> std::future::Future for Guarded<D> {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let ready = self.future.as_mut().expect("polled after drop").as_mut().poll(cx);
        if ready.is_ready() {
            self.completed = true;
        }
        ready
    }
}

impl<D: Dir> Drop for Guarded<D> {
    fn drop(&mut self) {
        // Drop the task future (owning `recovering`, `started`, `uploader`) first, then publish
        // terminal failure & abort child tasks if destroyed abnormally before normal exit.
        drop(self.future.take());
        if !self.completed
            && let Some(shared) = self.shared.upgrade()
        {
            shared.aborted();
        }
    }
}

/// Wraps an independent child task (relocation round or Fast WAL writer) so its future (holding
/// `Arc<LocalCell>`) always drops before its `Arc<RunningUploader>` token (review 266 #1456).
struct ChildGuard {
    future: BoxFuture<'static, ()>,
    _running: Option<Arc<RunningUploader>>,
}

impl std::future::Future for ChildGuard {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        self.future.as_mut().poll(cx)
    }
}

/// The holders an uploader's takings of its cell's head after the first take, and the owners of
/// what it makes, each to differ from every other taking's or maker's: a sequence the first
/// taking's holder, which its caller drew, seeds (SplitMix64, a bijection of its state, which steps
/// by an odd constant), as unlikely to meet another's as a draw of their own; and the same in a
/// run of a seed of the simulation as in the next, whose seed draws the first (TASK-380).
#[derive(Default)]
struct Holders(u64);

impl Holders {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// What an uploader's interval runs out on: a sleep of the host's runtime's, or, in the
/// simulation, of its scheduler's, which says when each runs out (TASK-88).
pub type Clock = Arc<dyn Fn(Duration) -> BoxFuture<'static, ()> + Send + Sync>;

/// cladefs: what an uploader runs a task of its own beside it on, its keeper of a replicated cell's
/// configuration ([`Shared::keep`]): the host's runtime, or, in the simulation, its scheduler,
/// which polls it as a seed says (TASK-680).
pub(crate) type Spawn = Arc<dyn Fn(BoxFuture<'static, ()>) + Send + Sync>;

/// Runs `work` with `tokio::task::block_in_place` disabled in [`blocking`] on the current OS
/// thread (used when entering a multi-thread `Handle` from a non-multi-thread thread, board 11691).
pub fn without_block_in_place<T>(work: impl FnOnce() -> T) -> T {
    host_fs::without_block_in_place(work)
}

/// Runs `work`, which blocks on the cell's disk, on the uploaders' runtime: on its thread, which
/// hands its other tasks to another meanwhile; or as it is, on a thread no runtime runs, as the
/// simulation's (`tokio::task::block_in_place` runs it so there). cladefs: the daemon's async
/// paths' disk work too, a cell's making, opening and forking (TASK-685.3).
pub fn blocking<T>(work: impl FnOnce() -> T) -> T {
    host_fs::blocking(work)
}

/// cladefs: a version of its cell a cell is at, and the segment its cell's head names
/// it at (TASK-476): its forks fork the version, which its cell's head must name still.
struct AtVersion {
    origin: Origin,
    version: u64,
    /// cladefs: its cell's state at the version, decoded: what an ephemeral cell forked from it
    /// starts from (doc-25, TASK-698.3).
    state: Arc<bucket_cell::State>,
    /// The ring its forks' checkpoints at the version are sealed under, its cell's newest DEK,
    /// which the forks inherit. Stored behind a mutex so a kept version whose ring was zeroized
    /// during a transient KMS refusal can refresh it from the head once the KMS recovers (review
    /// 272 #1522).
    sealing: std::sync::Mutex<Arc<Ring>>,
    /// Whether `layout::checkpoint(origin.parent, origin.at, origin.epoch)` is confirmed present
    /// in the bucket (either loaded directly during `version()` recovery or ensured by an earlier
    /// fork; board 15702).
    checkpointed: std::sync::atomic::AtomicBool,
}

/// Immutable state shared by a named reader and all forks of its cut. The holder
/// protects the origin independently of the name while a fork is provisional.
pub struct VersionSource {
    at: Arc<AtVersion>,
    bucket: Arc<RoutedBucket>,
    keys: keys::Host,
    spawn: Spawn,
    protection: Option<Arc<dyn Send + Sync>>,
}

impl AtVersion {
    async fn recover<B: bucket_cell::Bucket>(
        bucket: &Arc<B>,
        cell: CellId,
        head: Head,
        id: u64,
        host: &keys::Host,
    ) -> Result<(Arc<Self>, Recovered, Arc<Ring>), Failure> {
        let Some(version) = head.version(id).copied() else {
            return Err(Failure::VersionDropped);
        };
        let origin = Origin { parent: cell, at: version.at, epoch: version.epoch };
        let cell_keys = CellKeys::of(cell, &head, host.kms.clone());
        let keys = keys::ring(&**bucket, &cell_keys, cell, &head, true).await?;
        let recovering = bucket_cell::recovery::recover_version_with_head(
            &**bucket,
            cell,
            Some(&head),
            version.at,
            &keys,
        );
        let (recovered, exact_checkpoint) = recovering.await?;
        // cladefs: its cell's open segment, which nothing writes, encrypted as every cell's is
        // (TASK-411.28); its forks' checkpoints sealed under its cell's.
        let sealing = keys.clone();
        let keys = keys.for_version(cell);
        let state = (recovered.layer.clone()).unwrap_or_else(|| Arc::new(recovered.state.clone()));
        let at_version = AtVersion {
            origin,
            version: id,
            sealing: std::sync::Mutex::new(sealing),
            state,
            checkpointed: std::sync::atomic::AtomicBool::new(exact_checkpoint),
        };

        Ok((Arc::new(at_version), recovered, keys))
    }
}

impl VersionSource {
    pub async fn recover(
        bucket: Arc<RoutedBucket>,
        cell: CellId,
        head: Head,
        id: u64,
        runtime: &Runtime,
        protection: Arc<dyn Send + Sync>,
    ) -> Result<(Self, Arc<Ring>), Failure> {
        let (at, _, ring) = AtVersion::recover(&bucket, cell, head, id, &runtime.keys).await?;
        let handle = runtime.handle.clone();
        let spawn: Spawn = Arc::new(move |future| {
            handle.spawn(future);
        });
        Ok((
            Self { at, bucket, keys: runtime.keys.clone(), spawn, protection: Some(protection) },
            ring,
        ))
    }

    pub fn state(&self) -> &Arc<bucket_cell::State> {
        &self.at.state
    }
    pub fn origin(&self) -> Origin {
        self.at.origin
    }
    pub fn version(&self) -> u64 {
        self.at.version
    }
    pub fn bucket(&self) -> &Arc<RoutedBucket> {
        &self.bucket
    }

    pub async fn forked(
        &self,
        child: Child,
        mut inheriting: keys::Inheriting,
    ) -> Result<(), Failure> {
        failing!("upload::forked");
        let at = &self.at;
        let sealing = at.sealing.lock().unwrap().clone();
        let keys = keys::Parents::Held(&sealing);
        let hint = if at.checkpointed.load(std::sync::atomic::Ordering::Acquire) {
            lifecycle::CheckpointHint::Confirmed
        } else {
            lifecycle::CheckpointHint::State(&at.state)
        };
        let forking = lifecycle::fork_version_keyed_with(
            &*self.bucket,
            child.cell,
            at.version,
            at.origin,
            (child.owner, Some(&mut inheriting)),
            keys,
            hint,
        );
        match forking.await {
            Err(bucket_cell::Error::Deleted) => return Err(Failure::VersionDropped),
            Err(err) => return Err(err.into()),
            Ok(()) => {}
        }
        at.checkpointed.store(true, std::sync::atomic::Ordering::Release);
        inheriting.made();
        mirror_wanted(&self.spawn, &self.bucket, child.cell, at.origin);
        Ok(())
    }

    pub async fn local_fork(&self, child: Child) -> Result<LocalFork, Failure> {
        failing!("upload::forked");
        let at = &self.at;
        let inheriting = self.inheriting(child).await?;
        let sealing = at.sealing.lock().unwrap().clone();
        let checkpointed = at.checkpointed.load(std::sync::atomic::Ordering::Acquire);
        lifecycle::check_fork_root_storage(
            &*self.bucket,
            child.cell,
            at.version,
            at.origin,
            keys::Parents::Held(&sealing),
            lifecycle::CheckpointHint::State(&at.state),
        )
        .await?;
        let (saved, spawn, bucket) = (at.clone(), self.spawn.clone(), self.bucket.clone());
        let made = Box::new(move || {
            saved.checkpointed.store(true, std::sync::atomic::Ordering::Release);
            mirror_wanted(&spawn, &bucket, child.cell, saved.origin);
        });
        Ok(LocalFork {
            child,
            version: at.version,
            origin: at.origin,
            state: at.state.clone(),
            sealing,
            checkpointed,
            inheriting,
            made,
            protection: self.protection.clone(),
            release: None,
        })
    }

    pub async fn forked_ephemeral(
        &self,
        child: Child,
        mut inheriting: keys::Inheriting,
        incarnation: u64,
    ) -> Result<(crate::LocalCheckpoint, Arc<Ring>), Failure> {
        failing!("upload::forked_ephemeral");
        let at = &self.at;
        // What it gives, before anything of the fork is made: refused, it makes nothing (board
        // 14744).
        let given = inheriting.spend()?;
        let sealing = at.sealing.lock().unwrap().clone();
        let hint = if at.checkpointed.load(std::sync::atomic::Ordering::Acquire) {
            lifecycle::CheckpointHint::Confirmed
        } else {
            lifecycle::CheckpointHint::State(&at.state)
        };
        let forking = lifecycle::fork_ephemeral_with(
            &*self.bucket,
            child.cell,
            at.version,
            at.origin,
            (incarnation, keys::Parents::Held(&sealing)),
            hint,
        );
        match forking.await {
            Err(bucket_cell::Error::Deleted) => return Err(Failure::VersionDropped),
            Err(err) => return Err(err.into()),
            Ok(()) => {}
        }
        at.checkpointed.store(true, std::sync::atomic::Ordering::Release);
        let (deks, inherited) = given.deks.unwrap_or_default();
        let keys = EphemeralKeys { owner: child.owner, kek: given.kek, deks, inherited };
        // Its head, below, holds the KEK given.
        inheriting.left(keys.kek.as_slice());
        inheriting.made();
        let mut head = Head::of(bucket_cell::record::Made::Clone(at.origin), child.owner);
        head.keks.extend(keys.kek.clone());
        (head.deks, head.inherited) = (keys.deks.clone(), keys.inherited.clone());
        let cell_keys = CellKeys::fresh(child.cell, &head, self.keys.kms.clone());
        let ring = keys::ring(&*self.bucket, &cell_keys, child.cell, &head, true).await?;
        let parent = crate::Parent {
            cell: at.origin.parent,
            version: at.version,
            at: at.origin.at,
            epoch: at.origin.epoch,
        };
        let dir_format = crate::layout::format_for_storage(self.bucket.ratchet().storage());
        let checkpoint = crate::LocalCheckpoint::fork(
            parent,
            &at.state,
            crate::layout::versioned_as(&keys, dir_format),
        );
        Ok((checkpoint, ring))
    }

    pub async fn inheriting(&self, child: Child) -> Result<keys::Inheriting, Failure> {
        let source = self.at.sealing.lock().unwrap().clone();
        let (inherited, fresh) =
            keys::inheriting_from_bucket(&*self.bucket, &self.keys.kms, &source, child).await?;
        let mut sealing = self.at.sealing.lock().unwrap();
        if Arc::ptr_eq(&source, &sealing) {
            *sealing = fresh;
        }
        Ok(inherited)
    }
}

/// cladefs: what a commit stalled behind object storage waits for, said as it stalls: the bytes not
/// uploaded, and of them those past the lag bound, which a stall over the bound waits on alone,
/// the commits not uploaded and the oldest's age, which a slow upload shows (TASK-92.52).
fn stalled(pending: u64, max: u64, commits: u64, oldest: Option<Duration>) -> String {
    let oldest = oldest.map_or("none seen yet".to_owned(), |age| {
        format!("the oldest seen {} ms ago", age.as_millis())
    });
    format!(
        "cladefs: commits wait for object storage: {pending} bytes not uploaded, {} past the lag \
         bound of {max}; {commits} commits not uploaded, {oldest}",
        pending.saturating_sub(max)
    )
}

/// What a wait on the uploader waits for ([`Shared::ask`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Awaited {
    /// The commits up to an epoch uploaded and acknowledged by the bucket: a commit's durability,
    /// which uploading failing later takes nothing from, the record of that acknowledgement on the
    /// cell's disk among it (board 16616: the user's decision, 2026-12-06). That record, two fsyncs
    /// on a host's disk, follows: before, a waiter waited for it too, seconds on a loaded disk.
    Uploaded,
    /// The lag within its bounds (`Options::max_lag`, `Options::max_lag_bytes`), for a commit made
    /// since: refused once uploading failed, as no commit made since is its cell's (TASK-550).
    Lag,
}

/// cladefs: what a waiter on the uploader waits for, having found it not there yet: what the
/// waits' blocking and async forms share (TASK-685.3).
enum Waiting {
    /// What [`Shared::reached`] finds, up to an epoch.
    For(Awaited, u64),
}

#[derive(Default)]
struct Progress {
    /// The last epoch whose acknowledgement the cell recorded on its disk, its write-ahead log let
    /// go of up to it: what local WAL release and the lag's bytes (`pending_bytes`) go by.
    recorded: u64,
    /// The last epoch the bucket acknowledged (`>= recorded`, board 15110): what a commit's
    /// upload waits for ([`Awaited::Uploaded`], board 16616), `UploadStatus::uploaded`, and
    /// `oldest_pending` (board 16774) go by.
    head_acknowledged: u64,
    /// Why uploading stopped, if it did.
    failed: Option<Failure>,
    /// Whether a commit waits to be uploaded: the next batch goes now.
    wanted: bool,
    /// How many commits waited for the lag to shrink.
    stalls: u64,
    /// The lowest sequence number the guest may mint: its writer's epoch's range (doc-7).
    next_sequence: u64,
    stop: bool,
    /// Whether, stopping, it stops at once: uploading nothing more, its uploads in flight given up
    /// on, no checkpoint written ([`Uploader::cut_short`]).
    cut: bool,
    /// The writer's taking of the cell's head, once it took it.
    taking: Option<Taking>,
    /// The cell's latest commits not uploaded, as the uploader saw them, and when it did: the
    /// first is when the oldest commit waiting was seen first (TASK-50.5).
    seen: VecDeque<(u64, SystemTime)>,
}

/// cladefs: a cell's versions ([`Remote::versions`], TASK-476), by their commits' levels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Versions {
    /// Those its cell's head names, uploaded, oldest first.
    pub uploaded: Vec<bucket_cell::layout::Version>,
    /// Those its commits cut that the head names not yet, local, by their commits' numbers.
    pub local: Vec<(u64, bucket_cell::layout::NewVersion)>,
}

/// A writer's taking of its cell's head: with the fencing token it took it with, of the epoch,
/// and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taking {
    /// The fencing token it was taken with: the epoch of its cell's taking by this placement
    /// (`bucket_cell::cell::Held::epoch`, TASK-364).
    pub token: u64,
    /// Its epoch: one more than the taking's before.
    pub epoch: u64,
    /// When the writer took it.
    pub taken: SystemTime,
}

/// What a cell's uploader has done, and has left to do (TASK-50.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadStatus {
    /// Its writer's taking of its cell's head, once taken.
    pub taking: Option<Taking>,
    /// The epoch of the cell's latest commit acknowledged in the bucket (`head_acknowledged`,
    /// board 16616, board 16774).
    pub uploaded: u64,
    /// The bytes of its write-ahead log not yet recorded as acknowledged on the cell's local disk.
    pub pending_bytes: u64,
    /// When the uploader first saw the oldest commit not yet uploaded, if one is not: within its
    /// interval of when the commit was made.
    pub oldest_pending: Option<SystemTime>,
    /// How many commits waited for the lag to shrink ([`Uploader::stalls`]).
    pub stalls: u64,
    /// Effective fsync durability level for guest commits on this cell (`Fsync::Ordered` or
    /// `Fsync::Wal`).
    pub fsync: bucket_cell::layout::Fsync,
    /// POSIX WAL UUIDv7 currently recorded in `<C>head.wal`, if any (board 16717).
    pub wal: Option<[u8; 16]>,
}

impl Progress {
    /// Notes the cell's commits through `epoch` acknowledged in the bucket head, clearing their
    /// unuploaded age entries so `upload_oldest_pending_seconds` reflects only commits not yet
    /// acknowledged in the bucket (board 16616, board 16774).
    fn head_acknowledged_through(&mut self, epoch: u64) {
        self.head_acknowledged = self.head_acknowledged.max(epoch);
        while self.seen.front().is_some_and(|(seen, _)| *seen <= self.head_acknowledged) {
            self.seen.pop_front();
        }
    }

    /// Notes the cell's commits through `epoch` acknowledged, and the acknowledgement recorded.
    fn recorded_through(&mut self, epoch: u64) {
        self.head_acknowledged_through(epoch);
        self.recorded = self.recorded.max(epoch);
    }
}

impl<D: Dir> Uploader<D> {
    /// The cell.
    fn cell(&self) -> &Arc<LocalCell<D>> {
        self.shared.cell()
    }

    /// Returns once the commits up to `epoch` are uploaded and acknowledged by the bucket
    /// ([`Awaited::Uploaded`]): a future, which holds no thread while it waits, as for a sync that
    /// object storage keeps waiting (TASK-43.6).
    pub fn uploaded(
        &self,
        epoch: u64,
    ) -> impl std::future::Future<Output = Result<(), Failure>> + Send + use<D> {
        let uploaded = self.awaiting(self.waiting_uploaded(epoch));
        let shared = self.shared.clone();
        async move {
            // Settle any deferred local cell directory (board 7420) so a cell acknowledged synced
            // or uploaded at rest is durable locally even when `head_acknowledged >= epoch` or
            // `uses_posix_wal()` skips `LocalCell::flush()`.
            shared.cell().settle_deferred().await.map_err(|err| Failure::Local(Arc::new(err)))?;
            // cladefs: a cell made here is in the bucket once its head is made (board 16305): a
            // sync of it before, with nothing to upload, waits for that too, so that a cell told
            // synced another host takes.
            shared.born_writer().await?;
            uploaded.await
        }
    }

    /// Synchronously clears `<C>head.wal = None` if cold object storage has already acknowledged
    /// every WAL-durable commit for this cell, so an explicit `SyncCell` handoff barrier allows
    /// another host to take the cell immediately without waiting for [`Options::wal_detach_idle`]
    /// (board 16921).
    pub fn detach_wal_if_caught_up(
        &self,
    ) -> impl std::future::Future<Output = Result<(), Failure>> + Send + use<D> {
        let shared = self.shared.clone();
        async move { shared.detach_wal_if_caught_up().await }
    }

    /// What waiting for the commits up to `epoch` uploaded waits for, if they aren't, their
    /// upload asked for.
    fn waiting_uploaded(&self, epoch: u64) -> Result<Option<Waiting>, Failure> {
        let waiting = Waiting::For(Awaited::Uploaded, epoch);
        Ok((!self.shared.ask(epoch, Awaited::Uploaded)?).then_some(waiting))
    }

    /// cladefs: returns once what `waiting` says is there, if anything, holding no thread while it
    /// waits ([`Shared::wait`], TASK-685.3).
    fn awaiting(
        &self,
        waiting: Result<Option<Waiting>, Failure>,
    ) -> impl std::future::Future<Output = Result<(), Failure>> + Send + use<D> {
        let shared = self.shared.clone();
        async move {
            match waiting? {
                Some(waiting) => shared.wait(&waiting).await,
                None => Ok(()),
            }
        }
    }

    /// The epoch of the cell's latest commit uploaded and acknowledged, the acknowledgement recorded
    /// on the cell's disk, as the uploader says, whether or not it stopped: behind what
    /// [`Uploader::uploaded`] tells its waiters, the bucket's acknowledgement (board 16616).
    pub fn last_uploaded(&self) -> u64 {
        self.shared.last_uploaded()
    }

    /// cladefs: returns once the cell recorded the acknowledgement of the commits up to `epoch`
    /// ([`Uploader::last_uploaded`]), or the uploader failed: what a test reading where the cell
    /// holds their extents waits for, behind [`Uploader::uploaded`] (board 16616).
    #[cfg(test)]
    pub(crate) async fn recorded(&self, epoch: u64) -> Result<(), Failure> {
        let shared = &self.shared;
        loop {
            let changed = shared.changed.listen();
            {
                let progress = shared.progress();
                if progress.recorded >= epoch {
                    return Ok(());
                }
                if let Some(failed) = progress.failed.clone() {
                    return Err(failed);
                }
            }
            changed.await;
        }
    }

    /// What the uploader has done, and has left to do.
    pub fn status(&self) -> Result<UploadStatus, Failure> {
        let shared = &self.shared;
        shared.observe()?;
        let pending_bytes = self.cell().wal_bytes()?;
        let progress = shared.progress();
        Ok(UploadStatus {
            taking: progress.taking,
            uploaded: progress.head_acknowledged,
            pending_bytes,
            oldest_pending: progress.seen.front().map(|(_, seen)| *seen),
            stalls: progress.stalls,
            fsync: if self.waits_for_wal() {
                bucket_cell::layout::Fsync::Wal
            } else {
                bucket_cell::layout::Fsync::Ordered
            },
            wal: self.wal_id(),
        })
    }

    /// cladefs: returns once the lag is within its bounds, as [`Uploader::lag`] does: a future,
    /// which holds no thread while it waits (TASK-685.3).
    pub fn lag(
        &self,
        epoch: u64,
    ) -> impl std::future::Future<Output = Result<(), Failure>> + Send + use<D> {
        self.awaiting(self.waiting_lag(epoch))
    }

    /// cladefs: what waiting for the lag within its bounds, with `epoch`'s commit, waits for, if it
    /// isn't, a stall counted ([`Uploader::lag`]).
    fn waiting_lag(&self, epoch: u64) -> Result<Option<Waiting>, Failure> {
        let epoch = epoch.saturating_sub(self.shared.options.max_lag);
        let waiting = Waiting::For(Awaited::Lag, epoch);
        Ok((!self.shared.ask(epoch, Awaited::Lag)?).then_some(waiting))
    }

    /// Makes the fork of the version the cell is at to `child` (`lifecycle::fork_version`): its
    /// head, which fails if the version was dropped ([`Failure::VersionDropped`]), and, for a child
    /// of another cell, the checkpoint at the version, sealed under the version's cell's keys
    /// (TASK-476).
    ///
    /// cladefs: the child's head made with the keys `inheriting` gives ([`Uploader::inheriting`]):
    /// a KEK from the host's pool, its DEK and those it inherits, rewrapped under that KEK
    /// (TASK-411.4). Failing, the fork fails, which its host deletes. It says what it left of the
    /// child's head to the child's cell's first opening here ([`Learned`], TASK-449).
    pub async fn forked(&self, child: Child, inheriting: keys::Inheriting) -> Result<(), Failure> {
        self.version_source().forked(child, inheriting).await
    }

    /// cladefs: a fork of the version the cell is at to `child`, made on this host, its child's
    /// opening's to make ([`First::Fork`], board 16305, doc-33 "Cells made off the bucket path"):
    /// what the child opens on, the version's state as this host holds it, with no request, and
    /// what its head is given ([`Uploader::inheriting`]). Refused, as a fork is, before anything is
    /// made.
    pub async fn local_fork(&self, child: Child) -> Result<LocalFork, Failure> {
        self.version_source().local_fork(child).await
    }

    /// cladefs: pins a live fork's scratch version `version` in `pending_drops.held` before the
    /// scratch version is committed under the admission lock so neither a concurrent
    /// `MakeVersion(keep_last)` nor an explicit `DropVersions` can prune or drop it while
    /// committing, uploading, or forking, and so clean shutdown drains it once released (board
    /// 16541, review 897 #5259/#5260, review 902 #5307/#5308).
    pub fn hold_scratch_version(&self, version: u64) -> Result<ScratchVersionHold, Failure> {
        {
            let mut drops =
                self.shared.pending_drops.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if drops.closed {
                return Err(Failure::msg("the uploader stopped"));
            }
            *drops.held.entry(version).or_insert(0) += 1;
        }
        let shared = self.shared.clone();
        Ok(ScratchVersionHold {
            version,
            release: Some(Box::new(move |queue_drop| {
                let released = {
                    let mut drops = shared
                        .pending_drops
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut released = false;
                    if let std::collections::btree_map::Entry::Occupied(mut entry) =
                        drops.held.entry(version)
                    {
                        if *entry.get() <= 1 {
                            entry.remove();
                            released = true;
                        } else {
                            *entry.get_mut() -= 1;
                        }
                    }
                    if queue_drop && released && !drops.closed {
                        drops.queued.insert(version);
                    }
                    released
                };
                if released {
                    shared.wake.notify_one();
                    shared.changed.notify(usize::MAX);
                }
            })),
        })
    }

    /// cladefs: a fork of an uploaded version `version` of this writable cell to `child`, made on
    /// this host, its child's opening's to make ([`First::Fork`], board 16541): reuses the
    /// writer's in-memory state captured for `version` (board 16540) so `ForkCell` runs no child
    /// head or parent reference bucket requests on its path, carrying `scratch` (pinned under the
    /// admission lock via [`Self::hold_scratch_version`]) until the child's background fork
    /// protocol finishes (whether `Ok` or `Err`) and then queuing it for background removal (board
    /// 16542). Refuses synchronously with `FormatGated` (`ENOTSUP`) if the parent state's root
    /// requires a higher storage version than the child's bucket ratchet — on both cache hit and
    /// cache-miss fallback — before creating any child directory (review 897 #5262, review 902
    /// #5309). Returns [`LocalForkAttempt::Fallback`] (returning `scratch` still held) when the
    /// writer did not retain an in-memory snapshot for `version` (exceeding inline caps or LRU
    /// eviction), so the caller falls back to synchronous [`Self::fork_version`] without dropping
    /// protection.
    pub async fn local_fork_version(
        &self,
        version: u64,
        child: Child,
        scratch: ScratchVersionHold,
    ) -> Result<LocalForkAttempt, (Failure, ScratchVersionHold)> {
        if let Err(err) = (|| -> Result<(), Failure> {
            failing!("upload::forked");
            Ok(())
        })() {
            return Err((err, scratch));
        }
        let cell = self.cell().description().cell;
        let writer = match self.shared.born_writer().await {
            Ok(Some(writer)) => writer,
            Ok(None) => return Err((Failure::msg("no writer: no versions"), scratch)),
            Err(err) => return Err((err, scratch)),
        };
        let Some(named) = writer.versions().await.into_iter().find(|v| v.id == version) else {
            return Err((Failure::VersionDropped, scratch));
        };
        let origin = Origin { parent: cell, at: named.at, epoch: named.epoch };
        let sealing = self.cell().keys().clone();
        let state = writer.version_state(version, named.at);
        // Enforce the synchronous storage-format ratchet check before creating any child directory
        // or starting the background fork protocol — including on cache-miss fallback (review 897
        // #5262, review 902 #5309).
        let hint = match state.as_ref() {
            Some(state) => lifecycle::CheckpointHint::State(state),
            None => lifecycle::CheckpointHint::Ensure,
        };
        if let Err(err) = lifecycle::check_fork_root_storage(
            &*self.bucket,
            child.cell,
            version,
            origin,
            keys::Parents::Held(&sealing),
            hint,
        )
        .await
        {
            let err = match err {
                bucket_cell::Error::Deleted => Failure::VersionDropped,
                err => err.into(),
            };
            return Err((err, scratch));
        }
        let Some(state) = state else {
            return Ok(LocalForkAttempt::Fallback(scratch));
        };
        let inheriting = match self.inheriting(child).await {
            Ok(inheriting) => inheriting,
            Err(err) => return Err((err, scratch)),
        };
        let (spawn, bucket) = (self.shared.spawn.clone(), self.bucket.clone());
        let made = Box::new(move || {
            mirror_wanted(&spawn, &bucket, child.cell, origin);
        });
        Ok(LocalForkAttempt::Local(LocalFork {
            child,
            version,
            origin,
            state,
            sealing,
            checkpointed: false,
            inheriting,
            made,
            protection: None,
            release: Some(scratch),
        }))
    }

    /// cladefs: forks an uploaded version `version` of this writable cell directly in the bucket
    /// without materializing a temporary version directory on disk (board 11701).
    pub async fn fork_version(
        &self,
        version: u64,
        child: Child,
        mut inheriting: keys::Inheriting,
    ) -> Result<(), Failure> {
        failing!("upload::forked");
        let cell = self.cell().description().cell;
        let writer = self
            .shared
            .born_writer()
            .await?
            .ok_or_else(|| Failure::msg("no writer: no versions"))?;
        let named = writer
            .versions()
            .await
            .into_iter()
            .find(|v| v.id == version)
            .ok_or(Failure::VersionDropped)?;
        let origin = Origin { parent: cell, at: named.at, epoch: named.epoch };
        let sealing = self.cell().keys().clone();
        let keys = keys::Parents::Held(&sealing);
        // Reuse the writer's in-memory `State` captured at `named.at` so live forks do not
        // re-read checkpoints or segment footers from the bucket (board 16540).
        let state = writer.version_state(version, named.at);
        let hint = match &state {
            Some(state) => lifecycle::CheckpointHint::State(state),
            None => lifecycle::CheckpointHint::Ensure,
        };
        let forking = lifecycle::fork_version_keyed_with(
            &*self.bucket,
            child.cell,
            version,
            origin,
            (child.owner, Some(&mut inheriting)),
            keys,
            hint,
        );
        match forking.await {
            Err(bucket_cell::Error::Deleted) => return Err(Failure::VersionDropped),
            Err(err) => return Err(err.into()),
            Ok(()) => {}
        }
        inheriting.made();
        mirror_wanted(&self.shared.spawn, &self.bucket, child.cell, origin);
        Ok(())
    }

    /// cladefs: forks the version the cell is at to `child`, an ephemeral cell kept on the host of
    /// incarnation `incarnation` alone (doc-25, TASK-698.3): its reference written in the bucket
    /// before the cell's head is read, which must name the version still
    /// (`lifecycle::fork_ephemeral`); then what `inheriting` gives it, its keys, kept in its local
    /// checkpoint, which it returns, its state the version's. Fails as [`Uploader::forked`] does.
    pub async fn forked_ephemeral(
        &self,
        child: Child,
        inheriting: keys::Inheriting,
        incarnation: u64,
    ) -> Result<(crate::LocalCheckpoint, Arc<Ring>), Failure> {
        self.version_source().forked_ephemeral(child, inheriting, incarnation).await
    }

    /// cladefs: what a fork of the cell to `child` gives its child, asked for before anything of
    /// the fork is made, its commit or its head, so that a fork refused makes nothing (TASK-411.4):
    /// the cell's keys, which it inherits, and a KEK for the child's cell from the host's pool.
    /// Refused if the host's KMS last heard a tenant of theirs revoked or destroyed, or as the KMS
    /// refuses a KEK (`keys::inheriting`). No KMS call is made with the pool not empty.
    pub async fn inheriting(&self, child: Child) -> Result<keys::Inheriting, Failure> {
        if self.shared.at_version.get().is_some() {
            return self.version_source().inheriting(child).await;
        }
        let source = self.cell().keys();
        Ok(keys::inheriting(&self.shared.keys.kms, source, child).await?)
    }

    pub fn version_source(&self) -> VersionSource {
        VersionSource {
            at: self.shared.at_version.get().expect("a fork is of a cell at a version").clone(),
            bucket: self.bucket.clone(),
            keys: self.shared.keys.clone(),
            spawn: self.shared.spawn.clone(),
            protection: None,
        }
    }

    /// Deletes `child` in object storage, a fork of the version the cell is at that
    /// [`Uploader::forked`] failed to make: its record may land after all, a dead host's, which
    /// would keep what it inherited for ever, no cell holding it. Only a cell the fork made is
    /// deleted, its record naming the fork's owner: one of another's, which took the child's ID, is
    /// left as it is (TASK-79.82). It is deleted as the host's placement (`Options::token`).
    pub async fn unfork(&self, child: Child) -> Result<(), Failure> {
        let (holder, token) = (self.shared.holder(), self.shared.options.token);
        let deleting =
            lifecycle::delete_fork(&*self.bucket, child.cell, child.owner, (holder, token));
        if !deleting.await? {
            log::warn!(
                "cladefs: leaving cell {} in object storage, another's: a fork to its ID failed \
                 here",
                child.cell
            );
        }
        Ok(())
    }

    /// cladefs: active storage format ratchet version known to this uploader's writer for the
    /// cell's owning bucket, if this uploader holds a writer (doc-28, board 15200).
    pub fn storage(&self) -> Option<u32> {
        self.shared.writer().map(|writer| writer.storage())
    }

    /// cladefs: the cell's versions (doc-18, TASK-476): those its cell's head names, uploaded,
    /// as its writer last swapped it, oldest first; then those its commits cut that the head names
    /// not yet, local, each by its commit's number, which [`Remote::uploaded`] waits for. None of a
    /// version's or a cell at a version, which has no writer.
    pub async fn versions(&self) -> Versions {
        loop {
            let before = self.shared.head_acknowledged();
            let uploaded = match self.shared.writer() {
                Some(writer) => writer.versions().await,
                None => Vec::new(),
            };
            // Sample local cuts BEFORE the final watermark check so a concurrent reader cannot
            // prune `cuts` under a newer watermark between validation and sampling (review 318
            // #1839, review 319 #1850).
            let local = self.cell().local_versions(before);
            let after = self.shared.head_acknowledged();
            if before == after {
                return Self::combine_versions(uploaded, local);
            }
        }
    }

    /// cladefs: [`Uploader::versions`], unless its writer's head is busy this instant: what a test
    /// reads without awaiting, its daemon's state taken at one instant (board 15001). Returns
    /// `(versions, settled)` where `settled` is `false` while lazy open is still settling
    /// (review 1031 #5659).
    #[cfg(madsim)]
    pub fn try_versions(&self) -> Option<(Versions, bool)> {
        let before = self.shared.head_acknowledged();
        let (uploaded, settled) = match self.shared.writer() {
            Some(writer) => writer.try_versions()?,
            None => (Vec::new(), true),
        };
        let local = self.cell().local_versions(before);
        let after = self.shared.head_acknowledged();
        if before != after {
            return None;
        }
        Some((Self::combine_versions(uploaded, local), settled))
    }

    /// Combines the versions the head names, `uploaded`, with those its commits cut that it names
    /// not yet.
    fn combine_versions(
        uploaded: Vec<bucket_cell::layout::Version>,
        local: Vec<(u64, bucket_cell::layout::NewVersion)>,
    ) -> Versions {
        let local = (local.into_iter())
            .filter(|(_, cut)| uploaded.iter().all(|version| version.id != cut.id))
            .collect();
        Versions { uploaded, local }
    }

    /// cladefs: drops the versions `ids` names, uploaded or local: the head swapped to name them
    /// no more, and no acknowledgement naming those local (`Writer::drop_versions`, TASK-476).
    /// Fails with no writer, of a version's or a cell at a version.
    ///
    /// A local version's drop is known to this writer alone, in memory, while its cut stays in its
    /// segment's footer on disk, which a close cut short, or a restart, leaves for the next writer
    /// to upload and name, its `keep_last` run too. So its drop returns once that segment is
    /// uploaded, acknowledged by this writer, naming it not: durable in the head, what any later
    /// opening goes by (board 14747).
    ///
    /// One the head names not, nor this cell as local, may be one a drop under way forgot, or one
    /// a drop cut short did, which waits for its upload: this drop then waits for every commit so
    /// far to upload, so that it never returns before the drop it repeats is durable (Codex's
    /// review, hotbed review 212). One never made waits as much.
    pub async fn drop_versions(&self, ids: &BTreeSet<u64>) -> Result<(), Failure> {
        failing!("upload::drop_versions");
        // Serialize explicit drops of any scratch version currently held by an in-flight local
        // live fork until its child's fork protocol completes and releases the hold (review 897
        // #5260).
        loop {
            let listener = self.shared.changed.listen();
            let held = {
                let drops = self
                    .shared
                    .pending_drops
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                !drops.closed && ids.iter().any(|id| drops.held.contains_key(id))
            };
            if !held || self.shared.progress().failed.is_some() {
                break;
            }
            listener.await;
        }
        self.drop_versions_inner(ids).await
    }

    /// Atomically transfers a failed live fork's [`ScratchVersionHold`] from `pending_drops.held`
    /// into tracked `pending_drops.sync_dropping` and synchronously drops the scratch version
    /// before clearing it, so `flush_pending_drops` / `MakeVersion(keep_last)` never wakes with
    /// the scratch version still in the head and clean shutdown waits for it (review 902 #5307).
    pub async fn drop_held_scratch_version(
        &self,
        mut scratch: ScratchVersionHold,
    ) -> Result<(), Failure> {
        struct SyncDropGuard<D: Dir, B: bucket_cell::Bucket + 'static> {
            shared: Arc<Shared<D, B>>,
            version: u64,
            finished: bool,
        }

        impl<D: Dir, B: bucket_cell::Bucket + 'static> SyncDropGuard<D, B> {
            fn disarm(mut self) {
                self.finished = true;
            }

            fn finish(mut self) {
                self.finished = true;
                let released = {
                    let mut drops = self
                        .shared
                        .pending_drops
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let std::collections::btree_map::Entry::Occupied(mut entry) =
                        drops.sync_dropping.entry(self.version)
                    {
                        if *entry.get() <= 1 {
                            entry.remove();
                        } else {
                            *entry.get_mut() -= 1;
                        }
                        true
                    } else {
                        false
                    }
                };
                if released {
                    self.shared.wake.notify_one();
                    self.shared.changed.notify(usize::MAX);
                }
            }
        }

        impl<D: Dir, B: bucket_cell::Bucket + 'static> Drop for SyncDropGuard<D, B> {
            fn drop(&mut self) {
                if self.finished {
                    return;
                }
                let requeued = {
                    let mut drops = self
                        .shared
                        .pending_drops
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut removed = false;
                    if let std::collections::btree_map::Entry::Occupied(mut entry) =
                        drops.sync_dropping.entry(self.version)
                    {
                        if *entry.get() <= 1 {
                            entry.remove();
                        } else {
                            *entry.get_mut() -= 1;
                        }
                        removed = true;
                    }
                    if removed && !drops.closed {
                        drops.queued.insert(self.version);
                    }
                    removed
                };
                if requeued {
                    self.shared.wake.notify_one();
                    self.shared.changed.notify(usize::MAX);
                }
            }
        }

        let version = scratch.version;
        let _disarmed = scratch.release.take();
        let tracked = {
            let mut drops =
                self.shared.pending_drops.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let std::collections::btree_map::Entry::Occupied(mut entry) =
                drops.held.entry(version)
            {
                if *entry.get() <= 1 {
                    entry.remove();
                } else {
                    *entry.get_mut() -= 1;
                }
            }
            if !drops.closed {
                *drops.sync_dropping.entry(version).or_insert(0) += 1;
                true
            } else {
                false
            }
        };
        let guard = tracked.then(|| SyncDropGuard {
            shared: self.shared.clone(),
            version,
            finished: false,
        });
        let result = async {
            failing!("upload::drop_versions");
            self.drop_versions_inner(&BTreeSet::from([version])).await
        }
        .await;
        if let Some(guard) = guard {
            match &result {
                Ok(()) => guard.finish(),
                // `result` is returned below; settle `guard` based on whether the writer stopped.
                Err(_) => {
                    if let Some(writer) = self.shared.writer()
                        && let Some(terminal) = writer.stopped()
                    {
                        // Publish the terminal writer failure to `progress.failed` BEFORE clearing
                        // `sync_dropping` / notifying `changed` so `MakeVersion`'s
                        // `self.uploading()?` sees the failure and never commits a local cut over
                        // a still-named scratch version (review 903 #5312).
                        guard.disarm();
                        self.shared.fail(&writer, terminal.into());
                        self.shared.wake.notify_one();
                    } else {
                        // Recoverable / pre-writer failure (e.g. `upload::drop_versions`
                        // failpoint): dropping `guard` atomically moves `version` from
                        // `sync_dropping` into `queued` so retention stays blocked until the
                        // background drop worker removes it or stops terminally (review 903 #5312).
                        drop(guard);
                    }
                }
            }
        }
        result
    }

    async fn drop_versions_inner(&self, ids: &BTreeSet<u64>) -> Result<(), Failure> {
        let writer = self
            .shared
            .born_writer()
            .await?
            .ok_or_else(|| Failure::msg("no writer: no versions"))?;
        let named: BTreeSet<u64> =
            writer.versions().await.iter().map(|version| version.id).collect();
        let local = (self.cell().local_versions(self.shared.head_acknowledged()).into_iter())
            .filter(|(_, cut)| ids.contains(&cut.id))
            .map(|(commit, _)| commit)
            .max();
        let unknown = ids.iter().any(|id| !named.contains(id))
            && local.is_none()
            && self.last_uploaded() < self.cell().last_commit()?;
        let through = match local {
            Some(commit) => Some(commit),
            None if unknown => Some(self.cell().last_commit()?),
            None => None,
        };
        // Record the drop on the bucket writer and wait for any local version's segment to be
        // uploaded and acknowledged before forgetting it from local memory so a failed drop never
        // diverges from what a reopened daemon computes from disk (board 15110).
        writer.drop_versions(ids).await?;
        if let Some(commit) = through {
            self.uploaded(commit).await?;
        }
        self.cell().forget_versions(ids);
        Ok(())
    }

    /// Queues already-uploaded version IDs (such as a completed live fork's scratch version) for
    /// asynchronous removal by the uploader loop so the caller does not wait on the bucket drop
    /// state write and confirmation GET (board 16542). Clean shutdown drains any queued drops
    /// before closing the writer; drops arriving after the uploader has closed its queue are
    /// ignored (leaving the version listed in the head for retry, per TASK-609; review 850 #4983).
    pub fn drop_versions_background(&self, ids: BTreeSet<u64>) {
        if ids.is_empty() {
            return;
        }
        let mut drops =
            self.shared.pending_drops.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if drops.closed {
            return;
        }
        drops.queued.extend(ids);
        drop(drops);
        self.shared.wake.notify_one();
    }

    /// Waits for any queued or in-flight background version drops ([`Self::drop_versions_background`])
    /// to finish (or for the uploader to close/fail), so `within_versions` does not return `EMLINK`
    /// or prune user versions behind pending scratch drops (board 16542, review 850 #4981/#4983).
    pub async fn flush_pending_drops(&self) {
        loop {
            let listener = self.shared.changed.listen();
            if !self.shared.has_pending_drops() || self.shared.progress().failed.is_some() {
                return;
            }
            self.shared.wake.notify_one();
            listener.await;
        }
    }

    /// cladefs: shares the uploaded version `id`, if `shared`, or no longer: other tenants' cells
    /// may restore it while it is (`Writer::share_version`, TASK-476).
    pub async fn share_version(&self, id: u64, shared: bool) -> Result<(), Failure> {
        let writer = self
            .shared
            .born_writer()
            .await?
            .ok_or_else(|| Failure::msg("no writer: no versions"))?;
        Ok(writer.share_version(id, shared).await?)
    }

    /// Whether it is a cell at a version: nothing it does goes to object storage but its
    /// forks' records.
    pub fn at_version_origin(&self) -> Option<Origin> {
        self.shared.at_version.get().map(|at| at.origin)
    }

    /// cladefs: returns once its cell's head is in the bucket: at once, but for a cell made here,
    /// whose head its opening creates behind ([`First::Root`], board 16305); its failure, if
    /// that failed.
    pub async fn born(&self) -> Result<(), Failure> {
        self.shared.born_writer().await.map(drop)
    }

    /// cladefs: of the cell of a fork of a version, once its writer took the cell, the version
    /// and its keys ([`Forked`], TASK-702.2); none of another cell's, or at a version.
    pub fn forked_from(&self) -> Option<Forked> {
        let Some(writer) = self.shared.writer() else {
            // cladefs: a local fork's child opened before its head was made (board 16305).
            return self.shared.unborn_fork.get().cloned();
        };
        let origin = writer.taken().head.origin()?;
        Some(Forked { origin, ring: writer.keys().clone() })
    }

    /// Whether its cell is at a version, which nothing writes (TASK-476).
    pub fn is_at_version(&self) -> bool {
        self.shared.at_version.get().is_some()
    }

    /// The lowest sequence number the cell's guest may mint extents' IDs from, which the writer's
    /// epoch gives: no writer of the cell before minted from there.
    pub fn next_sequence(&self) -> u64 {
        self.shared.next_sequence()
    }

    /// The bucket the cell is kept in.
    pub fn bucket(&self) -> &RoutedBucket {
        &self.bucket
    }

    /// The initial taking's holder ID (used to bind post-fork/post-create failure retirement to
    /// this opener's exact take; review 444 #2812/#2813).
    pub fn initial_holder(&self) -> Option<u64> {
        self.shared.initial_holder.get().copied()
    }

    /// What it keeps the cell as.
    pub fn options(&self) -> &Options {
        &self.shared.options
    }

    /// How many commits waited for the lag to shrink.
    pub fn stalls(&self) -> u64 {
        self.shared.progress().stalls
    }

    /// Why uploading stopped, if it did: the open cell's commits are the cell's no more.
    pub fn failed(&self) -> Option<Failure> {
        self.shared.failed()
    }

    /// Returns whether guest `fsync` commits on this cell wait for the host-shared POSIX WAL
    /// (`Fsync::Wal`, board 16717) instead of waiting for cold object storage upload.
    pub fn waits_for_wal(&self) -> bool {
        self.shared.waits_for_wal()
    }

    /// Returns whether this cell persists commits via the host-shared POSIX WAL (true for both
    /// `Fsync::Wal` and `Fsync::Ordered` when backed by `PosixWal` on `storage >= STORAGE_WAL`).
    pub fn uses_posix_wal(&self) -> bool {
        self.shared.uses_posix_wal()
    }

    /// Returns the POSIX WAL UUIDv7 currently recorded on this cell's bucket head, if any.
    pub fn wal_id(&self) -> Option<[u8; 16]> {
        self.shared
            .wal_head
            .get()
            .and_then(|ctrl| ctrl.attached_wal())
            .or_else(|| self.shared.writer().and_then(|w| w.wal()))
    }

    /// Makes all local commits up through `through` durable on the host-shared POSIX WAL and
    /// guarantees `<C>head.wal == Some(wal_id)` via CAS before returning (board 16717).
    ///
    /// Boxed so awaiting WAL durability from `OpenCell::commit_*` keeps `cladefsd::server`'s
    /// request future under the 4 KiB TASK-707 size cap.
    pub fn make_wal_durable(&self, through: u64) -> BoxFuture<'static, Result<(), Failure>> {
        let shared = self.shared.clone();
        async move { shared.sync_wal_inner(through, None, true).await }.boxed()
    }

    /// Like [`Self::make_wal_durable`], optionally borrowing the exact plaintext slices of a
    /// freshly sealed extent in commit `through` so the WAL encoder copies them directly instead
    /// of reading and AES-XTS decrypting the extent back from `LocalCell`.
    pub fn make_wal_durable_with_hint<'a>(
        &self,
        through: u64,
        plaintext_hint: Option<(extent_device::ExtentId, &'a [&'a [u8]])>,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let shared = self.shared.clone();
        async move { shared.sync_wal_inner(through, plaintext_hint, true).await }.boxed()
    }

    /// Syncs `Fsync::Ordered` commits up through `through` to the host-shared POSIX WAL in the
    /// background (group-committed across all cells on the host) without CAS-attaching
    /// `<C>head.wal` in object storage.
    pub fn sync_ordered_wal(&self, through: u64) -> BoxFuture<'static, Result<(), Failure>> {
        let shared = self.shared.clone();
        async move { shared.sync_wal_inner(through, None, false).await }.boxed()
    }

    /// What has the uploader, once it stops, or as it is stopping, stop at once (TASK-216): as a
    /// writer opening the cell again here waits for it, which the cell's write-ahead log keeps
    /// what it hadn't uploaded for, and whose opening uploads it. Stopped so, its uploads in flight
    /// are given up on, as a crashed host's are, landing or not, and its writer writes no
    /// checkpoint. Its uploader gone, it does nothing. Stopping as dropping it does otherwise, it
    /// uploads all its cell made durable first, which takes as long as the bucket takes.
    pub fn cut_short(&self) -> impl Fn() + Send + Sync + 'static {
        let shared = Arc::downgrade(&self.shared);
        move || {
            let Some(shared) = shared.upgrade() else { return };
            shared.progress().cut = true;
            shared.wake.notify_one();
        }
    }
}

impl<D: Dir> Uploader<D> {
    /// cladefs: stops it, as dropping it does, and returns once it stopped: its cell's open segment
    /// closed, if its cell is open still, what the cell made durable uploaded, and nothing of it
    /// holding the cell open, which may be opened again at once (TASK-685.3). Holds no thread
    /// while it waits, as the daemon closes its cells: dropping it, unclosed, blocks, unless its
    /// task stopped already.
    pub async fn close(mut self) {
        self.shared.stop();
        if let Some(stopped) = self.stopped.take() {
            stopped.stopped().await;
        }
    }

    /// cladefs: stops it, as [`Uploader::close`] does, and returns once it stopped, for an owner
    /// that holds it shared: dropped after, it waits for nothing (board 5614).
    pub async fn stop(&self) {
        self.shared.stop();
        if let Some(stopped) = &self.stopped {
            stopped.stopped().await;
        }
    }
}

impl<D: Dir> Drop for Uploader<D> {
    fn drop(&mut self) {
        self.shared.stop();
        // cladefs: its host dying, killed, as a simulated host is, nothing waits: its task went
        // with it (doc-24). Or killed since, its drop coming after the host started again
        // (`node_local::Incarnation`, board 14567).
        if self.incarnation.is_gone() {
            return;
        }
        let Some(stopped) = self.stopped.take() else { return };
        // cladefs: dropped unclosed, its stop waited for here: at once, if its task stopped
        // already; or blocking the dropping thread, an outermost entry's, while its task stops
        // (board 2946).
        let mut stopping = std::pin::pin!(stopped.stopped());
        let waker = std::task::Waker::noop();
        if let Poll::Pending = stopping.as_mut().poll(&mut std::task::Context::from_waker(waker)) {
            crate::blocks!(
                "an uploader dropped unclosed, waiting for it to stop (Uploader::close)"
            );
            crate::sync::block_on(stopping);
        }
    }
}

/// cladefs: its disk under pressure urges it: it closes its cell's open segment at its next
/// gather, whatever its guest is doing, and uploads it, so that what it held leaves the disk.
impl<D: Dir, B: bucket_cell::Bucket> bucket_cell::host_disk::Urge for Shared<D, B> {
    fn urge(&self) {
        self.progress().wanted = true;
        self.wake.notify_one();
    }

    fn relieved(&self) {
        self.changed.notify(usize::MAX);
    }
}

impl<D: Dir, B: bucket_cell::Bucket> Shared<D, B> {
    /// An uploader that uploads as `options` say, within `uploads`, its interval running out on
    /// `clock`: started by [`Shared::run`]. cladefs: encrypting and reading under `keys`, the
    /// host's (TASK-411.3); its keeper run on `spawn`.
    pub(crate) fn new_on(
        host: Option<Arc<crate::Host>>,
        options: Options,
        uploads: Arc<Budget>,
        (clock, spawn): (Clock, Spawn),
        keys: keys::Host,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            cell: std::sync::OnceLock::new(),
            writer: Default::default(),
            token: Default::default(),
            unborn: Default::default(),
            unborn_fork: Default::default(),
            at_version: Default::default(),
            parent_hold: Default::default(),
            progress: Mutex::new(Progress::default()),
            changed: Arc::new(Event::new()),
            wake: tokio::sync::Notify::new(),
            segment_ready: Arc::new(tokio::sync::Notify::new()),
            options,
            uploads,
            clock,
            spawn,
            holders: Mutex::default(),
            initial_holder: std::sync::OnceLock::new(),
            keys,
            held: Mutex::default(),
            relocation: Mutex::default(),
            pending_drops: Mutex::default(),
            settling: Mutex::default(),
            stop_token: std::sync::OnceLock::new(),
            wal_head: std::sync::OnceLock::new(),
            wal_append_lock: futures::lock::Mutex::new(()),
            wal_synced_through: std::sync::atomic::AtomicU64::new(0),
            wal_durable_through: std::sync::atomic::AtomicU64::new(0),
            wal_cold_floor: std::sync::atomic::AtomicU64::new(0),
            replayed_wal_map: Mutex::new(None),
            wal_active: std::sync::atomic::AtomicBool::new(false),
            uses_posix_wal: std::sync::atomic::AtomicBool::new(false),
            unborn_wal_ctx: std::sync::OnceLock::new(),
        })
    }

    /// Returns this cell's `CellId` for POSIX WAL operations, from either the born writer or the
    /// unborn WAL context.
    fn wal_cell_id(&self) -> Option<CellId> {
        self.writer()
            .map(|w| w.cell())
            .or_else(|| self.unborn_wal_ctx.get().map(|(cid, _, _)| *cid))
    }

    /// For `Fsync::Ordered` cells (`!waits_for_wal`), local framed segments already provide full
    /// host crash durability without waiting on cold object-storage acknowledgements; release
    /// covered `PosixWal` entries through `local_durable().max(cold_acked)` immediately so WAL
    /// usage stays bounded even during prolonged bucket outages (review 1040 #5684).
    async fn release_ordered_wal_if_locally_durable(&self) {
        if !self.waits_for_wal()
            && !self.options.require_ordered_lineage
            && let Some(wal) = &self.options.wal
            && let Some(cell_id) = self.wal_cell_id()
        {
            let release_seq = self.cell().local_durable().max(self.progress().head_acknowledged);
            if release_seq > 0 {
                wal.release_cell_through(cell_id, release_seq).await;
            }
        }
    }

    /// Returns the WAL sequence number safe to release in `PosixWal::release_cell_through` once
    /// cold object storage has acknowledged commits through `cold_acked` (or once local framing
    /// covers commits for `Fsync::Ordered` cells).
    ///
    /// When `keep_attached_sentinel` is `true` (`<C>head.wal == Some(W)` is still set in object
    /// storage), at least the cell's latest WAL commit (`max_wal_commit`) stays pinned on the WAL
    /// volume until `set_wal(None)` succeeds. That guarantees a crash in the window between cold-ack
    /// and `Record::wal = None` still leaves cell `C` discoverable in `PosixWal::open` so the
    /// startup/reattach drainer always clears `<C>head.wal = None` (board 16717).
    fn wal_release_seq(&self, cold_acked: u64, keep_attached_sentinel: bool) -> Option<u64> {
        // Temporary-staging cold drains (`require_ordered_lineage`) keep recovered WAL entries
        // pinned until `drain_recovered_wal_cells` confirms `wait_uploaded()` and discards them
        // explicitly (review 1086).
        if self.options.require_ordered_lineage {
            return None;
        }
        if !self.waits_for_wal() {
            let seq = cold_acked.max(self.cell().local_durable());
            return (seq > 0).then_some(seq);
        }
        let mut map = self.replayed_wal_map.lock().unwrap();
        match *map {
            Some((replay_end, max_wal_seq)) => {
                if cold_acked < replay_end {
                    return None;
                }
                if !keep_attached_sentinel {
                    *map = None;
                    Some(cold_acked.max(max_wal_seq))
                } else {
                    // Cold storage now covers every replayed commit through `replay_end`. Keep
                    // `replayed_wal_map` ONLY while a higher verified Reset/replayed seq still
                    // sits above `max_wal_commit`; otherwise clear it so keep-attached cells
                    // continue reclaiming already-uploaded closed WAL segments normally (board
                    // 17272).
                    let max_wal = self.wal_head.get().map_or(0, |wh| wh.max_wal_commit());
                    let highest_on_wal = max_wal.max(max_wal_seq);
                    if max_wal_seq <= replay_end || max_wal >= max_wal_seq {
                        *map = None;
                    }
                    let seq = cold_acked.min(highest_on_wal.saturating_sub(1));
                    (seq > 0).then_some(seq)
                }
            }
            None => {
                if keep_attached_sentinel {
                    let max_wal = self.wal_head.get().map_or(0, |wh| wh.max_wal_commit());
                    let seq = cold_acked.min(max_wal.saturating_sub(1));
                    (seq > 0).then_some(seq)
                } else {
                    Some(cold_acked)
                }
            }
        }
    }

    /// Syncs local commits up through `through` to `options.wal`.
    ///
    /// When `attach_head` is `true` (`Fsync::Wal`), also enforces `wal_cold_floor` / replayed-map
    /// fences and guarantees `<C>head.wal == Some(wal.id())` via CAS before returning. When
    /// `attach_head` is `false` (`Fsync::Ordered` background group-commit), writes encrypted
    /// entries tagged with `(cell_id, head_epoch)` to `PosixWal` without touching `<C>head.wal` or
    /// waiting on S3 head creation for unborn cells.
    async fn sync_wal_inner(
        &self,
        through: u64,
        plaintext_hint: Option<(extent_device::ExtentId, &[&[u8]])>,
        attach_head: bool,
    ) -> Result<(), Failure> {
        /// Upper bound on buffered plaintext bytes per WAL append batch so large commits and long
        /// capture queues remain strictly bounded in memory (review 899 #5299).
        const WAL_STREAM_BATCH_BYTES: usize = 2 << 20;

        let Some(wal) = self.options.wal.clone() else {
            return Err(Failure::WalUnavailable);
        };
        if let Some(err) = self.failed() {
            return Err(err);
        }
        // Fail hard if `LocalCell` itself failed (e.g. post-WAL apply failure) or if the caller
        // asks to certify a future epoch that has never committed locally (review 1031 #5653,
        // review 1036 #5670).
        let local_epoch = self.cell().last_commit().map_err(|err| Failure::Local(Arc::new(err)))?;
        if through > local_epoch {
            return Err(Failure::msg(format!(
                "cannot make uncommitted epoch {through} WAL-durable (local commit is {local_epoch})"
            )));
        }
        // No commit is durable before its cell directory is (board 7420): settle any deferred
        // cell directory before certifying WAL durability (fast-paths to a single check once
        // settled or on non-deferred cells).
        if through > 0 || attach_head {
            self.cell().settle_deferred().await.map_err(|err| Failure::Local(Arc::new(err)))?;
        }
        let already_covered = |this: &Self| -> bool {
            if this.progress().head_acknowledged >= through {
                return true;
            }
            if attach_head {
                this.wal_durable_through.load(std::sync::atomic::Ordering::Acquire) >= through
            } else {
                this.wal_synced_through.load(std::sync::atomic::Ordering::Acquire) >= through
                    || this.cell().local_durable() >= through
            }
        };
        if already_covered(self) {
            if !attach_head {
                self.cell().note_wal_durable(through);
            }
            return Ok(());
        }
        let (writer_opt, cell_id, head_epoch, cell_keys_ring) = if attach_head {
            let writer = self.born_writer().await?.ok_or_else(|| {
                Failure::msg("cannot write to POSIX WAL on a read-only version cell")
            })?;
            let (cid, ep, ring) = (writer.cell(), writer.epoch(), writer.keys().clone());
            (Some(writer), cid, ep, ring)
        } else if let Some(writer) = self.writer() {
            let (cid, ep, ring) = (writer.cell(), writer.epoch(), writer.keys().clone());
            (Some(writer), cid, ep, ring)
        } else if let Some((cid, ep, ring)) = self.unborn_wal_ctx.get() {
            (None, *cid, *ep, ring.clone())
        } else {
            return Err(Failure::msg(
                "cannot sync POSIX WAL: cell has neither a born writer nor an unborn WAL context",
            ));
        };

        if attach_head {
            // Cover any pre-existing recovered/adopted local commits that were never captured into
            // `PosixWal` by waiting for cold object storage to acknowledge up through `cold_floor`
            // before certifying a later WAL barrier (review 899 #5305).
            let cold_floor = self.wal_cold_floor.load(std::sync::atomic::Ordering::Acquire);
            if cold_floor > 0 {
                let need_cold = cold_floor.min(through);
                if self.progress().head_acknowledged < need_cold
                    && !self.ask(need_cold, Awaited::Uploaded)?
                {
                    self.wait(&Waiting::For(Awaited::Uploaded, need_cold)).await?;
                }
                if self.progress().head_acknowledged >= cold_floor {
                    // Best-effort clear: if another waiter already cleared `wal_cold_floor`, no
                    // further action is needed.
                    let _ = self.wal_cold_floor.compare_exchange(
                        cold_floor,
                        0,
                        std::sync::atomic::Ordering::AcqRel,
                        std::sync::atomic::Ordering::Acquire,
                    );
                }
            }
            if already_covered(self) {
                return Ok(());
            }

            // If startup recovery replayed WAL entries whose on-volume `commit_seq` exceeds the
            // resulting local epoch (e.g. WAL seqs 6..=8 replayed onto cold epoch 2 as local epochs
            // 3..=5), fence any NEW commit (`through > replayed_local`) until cold object storage
            // acknowledges `replayed_local` and the old WAL attachment detaches + resets so
            // appending local epoch `replayed_local + 1` can never overwrite a live WAL entry
            // (review 1039 #5680).
            let mismatched_replay_floor = self
                .replayed_wal_map
                .lock()
                .unwrap()
                .filter(|&(replayed_local, max_seq)| {
                    max_seq > replayed_local && through > replayed_local
                })
                .map(|(replayed_local, _)| replayed_local);
            if let Some(replayed_local) = mismatched_replay_floor {
                if self.progress().head_acknowledged < replayed_local
                    && !self.ask(replayed_local, Awaited::Uploaded)?
                {
                    self.wait(&Waiting::For(Awaited::Uploaded, replayed_local)).await?;
                }
                self.detach_wal_if_caught_up().await?;
                if self.replayed_wal_map.lock().unwrap().is_some_and(|(rl, ms)| ms > rl) {
                    return Err(Failure::msg(format!(
                        "cannot append new WAL commit {through} while replayed WAL sequence mapping \
                         (local {replayed_local}) is still attached"
                    )));
                }
            }
        }

        let wal_head_opt = if attach_head {
            let writer = writer_opt.as_ref().expect("attach_head requires born writer");
            Some(
                self.wal_head
                    .get_or_init(|| {
                        let cold = self.progress().head_acknowledged;
                        Arc::new(crate::posix_wal::WalHeadController::new(writer.wal(), cold, 0))
                    })
                    .clone(),
            )
        } else {
            None
        };

        // Acquire the pre-append WAL budget reservation, `_append_guard`, and `wal_append_lock`
        // without ever holding a shared WAL byte reservation across an unbounded bucket CAS wait
        // (`Detaching` or `ensure_attached`) and without holding `_append_guard` while blocked in
        // `reserve_budget` (so this cell can still detach if it pins the oldest segment; board
        // 17272).
        let (mut wal_reservation, _append_guard, append_lock) = loop {
            if let Some(wal_head) = wal_head_opt.as_ref()
                && wal_head.is_detaching()
            {
                wal_head.wait_not_detaching().await;
            }
            if let Some(err) = self.failed() {
                return Err(err);
            }
            if already_covered(self) {
                if !attach_head {
                    self.cell().note_wal_durable(through);
                }
                return Ok(());
            }

            let wal_synced_now = self.wal_synced_through.load(std::sync::atomic::Ordering::Acquire);
            let need_wal_write = wal_synced_now < through
                || (attach_head
                    && self.wal_head.get().is_none_or(|h| !h.is_ready_for_wal(wal.id())));
            let mut reservation = None;
            if need_wal_write && wal.max_bytes().is_some() {
                // For `Fsync::Ordered`, if the WAL is already at its soft budget (e.g. during a
                // bucket outage), frame this cell's open segment locally first so we both make
                // `through` locally durable without writing to the full WAL and release any prior
                // WAL segments pinned by this cell (review 1040 #5683/#5684).
                if !attach_head && wal.is_pressured() {
                    if self.cell().close_now().await.is_ok()
                        && self.cell().flush_framed().await.is_ok()
                    {
                        self.release_ordered_wal_if_locally_durable().await;
                        if already_covered(self) {
                            self.cell().note_wal_durable(through);
                            return Ok(());
                        }
                    }
                }
                'reserve: loop {
                    let est_after = self
                        .wal_synced_through
                        .load(std::sync::atomic::Ordering::Acquire)
                        .max(self.progress().head_acknowledged);
                    let est_bytes = self
                        .cell()
                        .estimate_wal_capture_bytes(est_after, through)
                        .max(crate::posix_wal::format::SECTOR_SIZE as u64);
                    let mut reserve_fut = std::pin::pin!(wal.reserve_budget(cell_id, est_bytes));
                    loop {
                        let changed = self.changed.listen();
                        if let Some(err) = self.failed() {
                            return Err(err);
                        }
                        if already_covered(self) {
                            if !attach_head {
                                self.cell().note_wal_durable(through);
                            }
                            return Ok(());
                        }
                        let cur_after = self
                            .wal_synced_through
                            .load(std::sync::atomic::Ordering::Acquire)
                            .max(self.progress().head_acknowledged);
                        if cur_after > est_after {
                            // A concurrent WAL sync or cold ack advanced the covered prefix: drop
                            // the stale larger reservation request and re-estimate the smaller
                            // remaining range (board 17272).
                            continue 'reserve;
                        }
                        match futures::future::select(reserve_fut.as_mut(), changed).await {
                            futures::future::Either::Left((res, _)) => {
                                reservation =
                                    Some(res.map_err(|err| {
                                        Failure::Local(Arc::new(err.into_anyhow()))
                                    })?);
                                break 'reserve;
                            }
                            futures::future::Either::Right(((), _)) => continue,
                        }
                    }
                }
            }

            let guard = match wal_head_opt.as_ref() {
                Some(wal_head) => {
                    let Some(guard) = wal_head.begin_append() else {
                        return Err(Failure::msg("the uploader stopped"));
                    };
                    Some(guard)
                }
                None => None,
            };
            let lock = self.wal_append_lock.lock().await;
            if let Some(wal_head) = wal_head_opt.as_ref()
                && wal_head.is_detaching()
            {
                // A background detach CAS entered `Detaching` before `begin_append()` ran: drop
                // the shared WAL reservation before waiting on the bucket CAS so healthy sibling
                // cells are never starved during a bucket outage (board 17272).
                drop(lock);
                drop(guard);
                drop(reservation);
                wal_head.wait_not_detaching().await;
                continue;
            }
            break (reservation, guard, lock);
        };
        let res =
            async {
                let mut append_lock = Some(append_lock);
                if let Some(err) = self.failed() {
                    return Err(err);
                }
                if already_covered(self) {
                    if !attach_head {
                        self.cell().note_wal_durable(through);
                    }
                    return Ok(());
                }

                let cell = self.cell();
                let mut reset_prior =
                    wal_head_opt.as_ref().is_some_and(|wh| wh.needs_reset());
                let mut synced_through = if reset_prior {
                    0
                } else {
                    self.wal_synced_through.load(std::sync::atomic::Ordering::Acquire)
                };
                let mut covered_through = synced_through.max(self.progress().head_acknowledged);
                if !attach_head {
                    covered_through = covered_through.max(cell.local_durable());
                }
                let mut cursor = covered_through;
                let mut encrypting: Option<(Arc<extent_keys::Secret>, extent_keys::KeyId)> = None;
                let block_size =
                    usize::try_from(cell.description().block_size.max(1)).unwrap_or(4096);
                // Keep per-batch buffered ciphertext within both `WAL_STREAM_BATCH_BYTES` and the
                // WAL's aggregate in-flight memory cap so a single cell never oversubscribes the
                // cap or deadlocks waiting on permits while holding permits (review 1036 #5666,
                // review 1038 #5676).
                let stream_batch_bytes = WAL_STREAM_BATCH_BYTES.min(
                    usize::try_from(wal.max_inflight_mem_bytes()).unwrap_or(usize::MAX).max(4096),
                );
                let slice_limit = wal.max_stream_slice_bytes().min(stream_batch_bytes);
                let slice_max = (slice_limit / block_size).max(1) * block_size;
                let max_frees_per_slice = (slice_limit / 16).max(1);
                let mut pending_entries: Vec<crate::posix_wal::format::EntryWire> = Vec::new();
                let mut pending_mem: Option<crate::posix_wal::WalMemPermit> = None;
                let mut pending_last_epoch: u64 = 0;
                let mut pending_bytes: usize = 0;

                // Page through captured commits in bounded `stream_batch_bytes` windows WITHOUT
                // removing them from `wal_captures` so retries after failed/cancelled appends remain
                // lossless while keeping memory strictly bounded even for metadata-heavy backlogs
                // (review 899 #5283, review 916 #5353, #5359).
                while cursor < through {
                    let captures =
                        cell.peek_wal_captures_batch(cursor, through, stream_batch_bytes);
                    if captures.is_empty() {
                        break;
                    }
                    for cap in captures {
                        cursor = cursor.max(cap.epoch);
                        if !attach_head {
                            covered_through = covered_through.max(cell.local_durable());
                        }
                        if cap.epoch <= covered_through {
                            continue;
                        }
                        // Require a contiguous covered prefix so a later capture can never certify
                        // across a missing earlier capture (review 1038 #5678). Refresh cold-acked
                        // progress only when a gap is observed so the steady-state single-commit
                        // path avoids an extra uploader state mutex round-trip.
                        let mut expected_next =
                            covered_through.max(pending_last_epoch).saturating_add(1);
                        if cap.epoch != expected_next {
                            let cold_acked = self.progress().head_acknowledged;
                            covered_through = covered_through.max(cold_acked);
                            if cap.epoch <= covered_through {
                                continue;
                            }
                            expected_next =
                                covered_through.max(pending_last_epoch).saturating_add(1);
                            if cap.epoch != expected_next {
                                return Err(Failure::msg(format!(
                                    "POSIX WAL capture gap: expected epoch {expected_next}, found {} \
                                     (covered_through={covered_through}, cold_acked={cold_acked})",
                                    cap.epoch
                                )));
                            }
                        }
                        let (dek, key_id) = match encrypting.as_ref() {
                            Some(pair) => pair,
                            None => {
                                let pair = cell_keys_ring.try_encrypting().map_err(Failure::from)?;
                                encrypting.insert(pair)
                            }
                        };
                        let (dek, key_id) = (dek.as_ref(), *key_id);
                        let est_cap_bytes: u64 = match &cap.kind {
                            crate::cell::WalCaptureKind::Data { extents, frees, root, .. } => {
                                let ext_bytes: u64 = extents.iter().fold(0u64, |acc, &(_, l)| {
                                    acc.saturating_add(24).saturating_add(l)
                                });
                                let meta_bytes = (frees.len() as u64)
                                    .saturating_mul(16)
                                    .saturating_add(root.as_ref().map_or(0, |r| r.len() as u64))
                                    .saturating_add(256);
                                ext_bytes.saturating_add(meta_bytes)
                            }
                            crate::cell::WalCaptureKind::Version { .. } => 256,
                        };
                        let large_data = matches!(&cap.kind, crate::cell::WalCaptureKind::Data { .. })
                            && est_cap_bytes > slice_max as u64;

                        if large_data {
                            // Flush any accumulated small commits before streaming this large commit.
                            if !pending_entries.is_empty() {
                                let mem = pending_mem
                                    .take()
                                    .expect("non-empty pending_entries always holds a WalMemPermit");
                                wal.append_sealed_entries_with_permit(
                                    std::mem::take(&mut pending_entries),
                                    mem,
                                )
                                .await
                                .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?;
                                if reset_prior {
                                    reset_prior = false;
                                    if let Some(wh) = wal_head_opt.as_ref() {
                                    wh.note_reset_synced();
                                }
                                }
                                synced_through = synced_through.max(pending_last_epoch);
                                covered_through = covered_through.max(pending_last_epoch);
                                self.wal_synced_through.fetch_max(
                                    pending_last_epoch,
                                    std::sync::atomic::Ordering::AcqRel,
                                );
                                pending_last_epoch = 0;
                                pending_bytes = 0;
                            }

                            // Stream large commit as bounded `FreeSlice` parts (applied before writes on
                            // replay, #5347/#5353), bounded block-aligned `ExtentSlice` parts (#5299),
                            // and an atomic `CommitTail` end-of-commit marker.
                            let crate::cell::WalCaptureKind::Data {
                                extents,
                                frees,
                                root,
                                capacity,
                                next_sequence,
                            } = cap.kind
                            else {
                                unreachable!("large_data only true for Data");
                            };
                            let stream_salt = extent_keys::Salt::random();
                            let mut part_idx: u32 = 0;
                            let mut batch_entries = Vec::new();
                            let mut batch_mem: Option<crate::posix_wal::WalMemPermit> = None;
                            let mut batch_bytes: usize = 0;
                            let mut already_cold = false;
                            if reset_prior {
                                let reset_charge = usize::try_from(wal.inflight_mem_charge(256))
                                    .unwrap_or(usize::MAX);
                                let permit = wal
                                    .reserve_inflight_mem(256)
                                    .await
                                    .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?;
                                match batch_mem.as_mut() {
                                    Some(m) => m.merge(permit),
                                    None => batch_mem = Some(permit),
                                }
                                let reset_wire = wal
                                    .seal_reset_entry(
                                        cell_id,
                                        head_epoch,
                                        cap.epoch,
                                        (dek, key_id),
                                        extent_keys::Salt::random(),
                                    )
                                    .map_err(|err| {
                                        Failure::Local(Arc::new(
                                            crate::posix_wal::WalError::from(err).into_anyhow(),
                                        ))
                                    })?;
                                batch_entries.push(reset_wire);
                                batch_bytes = batch_bytes.saturating_add(reset_charge);
                            }
                            for free_chunk in frees.chunks(max_frees_per_slice) {
                                let chunk_bytes =
                                    free_chunk.len().saturating_mul(16).saturating_add(64);
                                let chunk_charge =
                                    usize::try_from(wal.inflight_mem_charge(chunk_bytes as u64))
                                        .unwrap_or(usize::MAX);
                                let permit = if !batch_entries.is_empty() {
                                    if batch_bytes.saturating_add(chunk_charge)
                                        <= stream_batch_bytes
                                        && let Some(p) = wal
                                            .try_reserve_inflight_mem(chunk_bytes as u64)
                                            .map_err(|err| {
                                                Failure::Local(Arc::new(err.into_anyhow()))
                                            })?
                                    {
                                        p
                                    } else {
                                        let mem = batch_mem
                                            .take()
                                            .expect("non-empty batch_entries holds WalMemPermit");
                                        wal.append_sealed_entries_with_permit(
                                            std::mem::take(&mut batch_entries),
                                            mem,
                                        )
                                        .await
                                        .map_err(|err| {
                                            Failure::Local(Arc::new(err.into_anyhow()))
                                        })?;
                                        if reset_prior {
                                            reset_prior = false;
                                            if let Some(wh) = wal_head_opt.as_ref() {
                                    wh.note_reset_synced();
                                }
                                        }
                                        batch_bytes = 0;
                                        wal.reserve_inflight_mem(chunk_bytes as u64)
                                            .await
                                            .map_err(|err| {
                                                Failure::Local(Arc::new(err.into_anyhow()))
                                            })?
                                    }
                                } else {
                                    wal.reserve_inflight_mem(chunk_bytes as u64)
                                        .await
                                        .map_err(|err| {
                                            Failure::Local(Arc::new(err.into_anyhow()))
                                        })?
                                };
                                match batch_mem.as_mut() {
                                    Some(m) => m.merge(permit),
                                    None => batch_mem = Some(permit),
                                }
                                let free_payload = crate::posix_wal::WalCommitPayload::FreeSlice {
                                    frees: free_chunk.to_vec(),
                                };
                                let wire = wal
                                    .seal_stream_entry(
                                        cell_id,
                                        head_epoch,
                                        cap.epoch,
                                        (dek, key_id),
                                        stream_salt,
                                        crate::posix_wal::format::ChunkKind::StreamPart,
                                        part_idx,
                                        &free_payload,
                                    )
                                    .map_err(|err| {
                                        Failure::Local(Arc::new(
                                            crate::posix_wal::WalError::from(err).into_anyhow(),
                                        ))
                                    })?;
                                part_idx = part_idx.checked_add(1).ok_or_else(|| {
                                    Failure::msg("POSIX WAL stream part_idx overflow")
                                })?;
                                batch_entries.push(wire);
                                batch_bytes = batch_bytes.saturating_add(chunk_charge);
                            }
                            let hint = plaintext_hint.filter(|_| cap.epoch == through).map(
                                |(ext, slices)| {
                                    let len: usize = slices.iter().map(|s| s.len()).sum();
                                    (ext, slices, len)
                                },
                            );
                            for (extent, len) in extents {
                                let use_hint = hint.filter(|&(hint_ext, _, hint_len)| {
                                    extent == hint_ext && len == hint_len as u64
                                });
                                let mut off: u64 = 0;
                                while off < len {
                                    let chunk_len =
                                        usize::try_from((len - off).min(slice_max as u64))
                                            .unwrap_or(slice_max);
                                    let chunk_charge =
                                        usize::try_from(wal.inflight_mem_charge(chunk_len as u64))
                                            .unwrap_or(usize::MAX);
                                    let permit = if !batch_entries.is_empty() {
                                        if batch_bytes.saturating_add(chunk_charge)
                                            <= stream_batch_bytes
                                            && let Some(p) = wal
                                                .try_reserve_inflight_mem(chunk_len as u64)
                                                .map_err(|err| {
                                                    Failure::Local(Arc::new(err.into_anyhow()))
                                                })?
                                        {
                                            p
                                        } else {
                                            let mem = batch_mem.take().expect(
                                                "non-empty batch_entries holds WalMemPermit",
                                            );
                                            wal.append_sealed_entries_with_permit(
                                                std::mem::take(&mut batch_entries),
                                                mem,
                                            )
                                            .await
                                            .map_err(|err| {
                                                Failure::Local(Arc::new(err.into_anyhow()))
                                            })?;
                                            if reset_prior {
                                                reset_prior = false;
                                                if let Some(wh) = wal_head_opt.as_ref() {
                                    wh.note_reset_synced();
                                }
                                            }
                                            batch_bytes = 0;
                                            wal.reserve_inflight_mem(chunk_len as u64)
                                                .await
                                                .map_err(|err| {
                                                    Failure::Local(Arc::new(err.into_anyhow()))
                                                })?
                                        }
                                    } else {
                                        wal.reserve_inflight_mem(chunk_len as u64)
                                            .await
                                            .map_err(|err| {
                                                Failure::Local(Arc::new(err.into_anyhow()))
                                            })?
                                    };
                                    let encoded = if let Some((_, hint_slices, _)) = use_hint {
                                        crate::posix_wal::format::encode_extent_slice_direct::<
                                            anyhow::Error,
                                        >(
                                            extent,
                                            off,
                                            chunk_len,
                                            |dst| {
                                                let mut remaining_skip = off as usize;
                                                let mut written = 0usize;
                                                for &s in hint_slices {
                                                    if remaining_skip >= s.len() {
                                                        remaining_skip -= s.len();
                                                        continue;
                                                    }
                                                    let avail = &s[remaining_skip..];
                                                    remaining_skip = 0;
                                                    let take = avail.len().min(dst.len() - written);
                                                    dst[written..written + take]
                                                        .copy_from_slice(&avail[..take]);
                                                    written += take;
                                                    if written == dst.len() {
                                                        break;
                                                    }
                                                }
                                                debug_assert_eq!(written, dst.len());
                                                Ok(())
                                            },
                                        )
                                    } else {
                                        blocking(|| {
                                            crate::posix_wal::format::encode_extent_slice_direct(
                                                extent,
                                                off,
                                                chunk_len,
                                                |dst| cell.read_kept(extent, off, dst),
                                            )
                                        })
                                    };
                                    let plain = match encoded {
                                        Ok(plain) => plain,
                                        Err(crate::posix_wal::format::DirectEncodeError::Read(
                                            err,
                                        )) => {
                                            let acked = self.progress().head_acknowledged;
                                            let cov = if attach_head {
                                                acked
                                            } else {
                                                acked.max(cell.local_durable())
                                            };
                                            if cov >= cap.epoch {
                                                covered_through = covered_through.max(cov);
                                                already_cold = true;
                                                break;
                                            }
                                            return Err(Failure::Local(Arc::new(
                                                err.context("reading sealed extent for POSIX WAL"),
                                            )));
                                        }
                                        Err(
                                            crate::posix_wal::format::DirectEncodeError::Format(
                                                err,
                                            ),
                                        ) => {
                                            return Err(Failure::Local(Arc::new(
                                                crate::posix_wal::WalError::from(err).into_anyhow(),
                                            )));
                                        }
                                    };
                                    let wire = wal
                                        .seal_stream_entry_owned(
                                            cell_id,
                                            head_epoch,
                                            cap.epoch,
                                            (dek, key_id),
                                            stream_salt,
                                            crate::posix_wal::format::ChunkKind::StreamPart,
                                            part_idx,
                                            plain,
                                        )
                                        .map_err(|err| {
                                            Failure::Local(Arc::new(
                                                crate::posix_wal::WalError::from(err).into_anyhow(),
                                            ))
                                        })?;
                                    part_idx = part_idx.checked_add(1).ok_or_else(|| {
                                        Failure::msg("POSIX WAL stream part_idx overflow")
                                    })?;
                                    match batch_mem.as_mut() {
                                        Some(m) => m.merge(permit),
                                        None => batch_mem = Some(permit),
                                    }
                                    batch_entries.push(wire);
                                    batch_bytes = batch_bytes.saturating_add(chunk_charge);
                                    off += chunk_len as u64;
                                }
                                if already_cold {
                                    break;
                                }
                            }
                            if already_cold {
                                continue;
                            }
                            let tail_bytes = root
                                .as_ref()
                                .map_or(0u64, |r| r.len() as u64)
                                .saturating_add(256);
                            let tail_charge = usize::try_from(wal.inflight_mem_charge(tail_bytes))
                                .unwrap_or(usize::MAX);
                            let tail_permit = if !batch_entries.is_empty() {
                                if batch_bytes.saturating_add(tail_charge) <= stream_batch_bytes
                                    && let Some(p) =
                                        wal.try_reserve_inflight_mem(tail_bytes).map_err(|err| {
                                            Failure::Local(Arc::new(err.into_anyhow()))
                                        })?
                                {
                                    p
                                } else {
                                    let mem = batch_mem
                                        .take()
                                        .expect("non-empty batch_entries holds WalMemPermit");
                                    wal.append_sealed_entries_with_permit(
                                        std::mem::take(&mut batch_entries),
                                        mem,
                                    )
                                    .await
                                    .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?;
                                    if reset_prior {
                                        reset_prior = false;
                                        if let Some(wh) = wal_head_opt.as_ref() {
                                    wh.note_reset_synced();
                                }
                                    }
                                    wal.reserve_inflight_mem(tail_bytes)
                                        .await
                                        .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?
                                }
                            } else {
                                wal.reserve_inflight_mem(tail_bytes)
                                    .await
                                    .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?
                            };
                            match batch_mem.as_mut() {
                                Some(m) => m.merge(tail_permit),
                                None => batch_mem = Some(tail_permit),
                            }
                            let tail_payload = crate::posix_wal::WalCommitPayload::CommitTail {
                                frees: Vec::new(),
                                root,
                                capacity,
                                next_sequence,
                            };
                            let tail_wire = wal
                                .seal_stream_entry(
                                    cell_id,
                                    head_epoch,
                                    cap.epoch,
                                    (dek, key_id),
                                    stream_salt,
                                    crate::posix_wal::format::ChunkKind::StreamEnd,
                                    part_idx,
                                    &tail_payload,
                                )
                                .map_err(|err| {
                                    Failure::Local(Arc::new(
                                        crate::posix_wal::WalError::from(err).into_anyhow(),
                                    ))
                                })?;
                            batch_entries.push(tail_wire);
                            let mem = batch_mem
                                .take()
                                .expect("batch_entries holds tail_permit");
                            wal.append_sealed_entries_with_permit(batch_entries, mem)
                                .await
                                .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?;
                            if reset_prior {
                                reset_prior = false;
                                if let Some(wh) = wal_head_opt.as_ref() {
                                    wh.note_reset_synced();
                                }
                            }
                            synced_through = synced_through.max(cap.epoch);
                            covered_through = covered_through.max(cap.epoch);
                            self.wal_synced_through
                                .fetch_max(cap.epoch, std::sync::atomic::Ordering::AcqRel);
                            continue;
                        }

                        // Acquire memory admission for the next small commit without hold-and-wait:
                        // while holding permits in `pending_mem`, only try non-blocking admission
                        // within `stream_batch_bytes` (counting exact sector-rounded charges); if
                        // the batch is full or the pool is busy, flush `pending_entries` first so
                        // held permits are released before awaiting (review 1038 #5676).
                        let reserve_small_bytes = est_cap_bytes.saturating_add(
                            if reset_prior && pending_entries.is_empty() { 256 } else { 0 },
                        );
                        let small_charge =
                            usize::try_from(wal.inflight_mem_charge(reserve_small_bytes))
                                .unwrap_or(usize::MAX);
                        let small_permit = if !pending_entries.is_empty() {
                            if pending_bytes.saturating_add(small_charge) <= stream_batch_bytes
                                && let Some(p) = wal
                                    .try_reserve_inflight_mem(reserve_small_bytes)
                                    .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?
                            {
                                p
                            } else {
                                let mem = pending_mem
                                    .take()
                                    .expect("non-empty pending_entries holds WalMemPermit");
                                wal.append_sealed_entries_with_permit(
                                    std::mem::take(&mut pending_entries),
                                    mem,
                                )
                                .await
                                .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?;
                                if reset_prior {
                                    reset_prior = false;
                                    if let Some(wh) = wal_head_opt.as_ref() {
                                    wh.note_reset_synced();
                                }
                                }
                                synced_through = synced_through.max(pending_last_epoch);
                                covered_through = covered_through.max(pending_last_epoch);
                                self.wal_synced_through.fetch_max(
                                    pending_last_epoch,
                                    std::sync::atomic::Ordering::AcqRel,
                                );
                                pending_last_epoch = 0;
                                pending_bytes = 0;
                                wal.reserve_inflight_mem(reserve_small_bytes)
                                    .await
                                    .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?
                            }
                        } else {
                            wal.reserve_inflight_mem(reserve_small_bytes)
                                .await
                                .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?
                        };

                        let plain = match cap.kind {
                            crate::cell::WalCaptureKind::Data {
                                extents,
                                frees,
                                root,
                                capacity,
                                next_sequence,
                            } => {
                                let hint = plaintext_hint.filter(|_| cap.epoch == through).map(
                                    |(ext, slices)| {
                                        let len: usize = slices.iter().map(|s| s.len()).sum();
                                        (ext, slices, len)
                                    },
                                );
                                let all_hinted = hint.is_some_and(|(hint_ext, _, hint_len)| {
                                    extents.iter().all(|&(ext, len)| {
                                        ext == hint_ext && len == hint_len as u64
                                    })
                                });
                                let copy_hint = |slices: &[&[u8]], dst: &mut [u8]| {
                                    let mut off = 0usize;
                                    for &s in slices {
                                        dst[off..off + s.len()].copy_from_slice(s);
                                        off += s.len();
                                    }
                                    debug_assert_eq!(off, dst.len());
                                };
                                // Fused single-buffer hot path: when syncing this single target commit
                                // with no leading reset or buffered batch, encode + AES-GCM seal +
                                // CRC32C directly into one pooled `direct::Buffer` and write it with
                                // zero intermediate `Vec<u8>` allocations or payload copies.
                                if !reset_prior
                                    && pending_entries.is_empty()
                                    && cap.epoch == through
                                {
                                    let salt = extent_keys::Salt::random();
                                    let max_chunk = wal.max_chunk_bytes();
                                    let max_frame = wal.max_single_frame_bytes();
                                    let prebuilt = if all_hinted {
                                        let (_, hint_slices, _) =
                                            hint.expect("all_hinted implies Some");
                                        crate::posix_wal::format::PrebuiltFullFrame::build_data::<
                                            anyhow::Error,
                                        >(
                                            wal.id(),
                                            cell_id,
                                            head_epoch,
                                            cap.epoch,
                                            (dek, key_id),
                                            salt,
                                            max_chunk,
                                            max_frame,
                                            &extents,
                                            &frees,
                                            root.as_deref(),
                                            capacity,
                                            next_sequence,
                                            |_extent, dst| {
                                                copy_hint(hint_slices, dst);
                                                Ok(())
                                            },
                                        )
                                    } else {
                                        blocking(|| {
                                            crate::posix_wal::format::PrebuiltFullFrame::build_data(
                                                wal.id(),
                                                cell_id,
                                                head_epoch,
                                                cap.epoch,
                                                (dek, key_id),
                                                salt,
                                                max_chunk,
                                                max_frame,
                                                &extents,
                                                &frees,
                                                root.as_deref(),
                                                capacity,
                                                next_sequence,
                                                |extent, dst| {
                                                    if let Some((hint_ext, hint_slices, hint_len)) =
                                                        hint
                                                        && extent == hint_ext
                                                        && dst.len() == hint_len
                                                    {
                                                        copy_hint(hint_slices, dst);
                                                        return Ok(());
                                                    }
                                                    cell.read_kept(extent, 0, dst)
                                                },
                                            )
                                        })
                                    };
                                    match prebuilt {
                                        Ok(Some(frame)) => {
                                            wal.append_prebuilt_frame(frame, small_permit)
                                                .await
                                                .map_err(|err| {
                                                    Failure::Local(Arc::new(err.into_anyhow()))
                                                })?;
                                            synced_through = synced_through.max(cap.epoch);
                                            covered_through = covered_through.max(cap.epoch);
                                            self.wal_synced_through.fetch_max(
                                                cap.epoch,
                                                std::sync::atomic::Ordering::AcqRel,
                                            );
                                            continue;
                                        }
                                        Ok(None) => {}
                                        Err(crate::posix_wal::format::DirectEncodeError::Read(
                                            err,
                                        )) => {
                                            let acked = self.progress().head_acknowledged;
                                            let cov = if attach_head {
                                                acked
                                            } else {
                                                acked.max(cell.local_durable())
                                            };
                                            if cov >= cap.epoch {
                                                covered_through = covered_through.max(cov);
                                                continue;
                                            }
                                            return Err(Failure::Local(Arc::new(
                                                err.context("reading sealed extent for POSIX WAL"),
                                            )));
                                        }
                                        Err(
                                            crate::posix_wal::format::DirectEncodeError::Format(
                                                err,
                                            ),
                                        ) => {
                                            return Err(Failure::Local(Arc::new(
                                                crate::posix_wal::WalError::from(err).into_anyhow(),
                                            )));
                                        }
                                    }
                                }
                                let encoded = if all_hinted {
                                    let (_, hint_slices, _) =
                                        hint.expect("all_hinted implies Some");
                                    crate::posix_wal::format::encode_data_payload_direct::<
                                        anyhow::Error,
                                    >(
                                        &extents,
                                        &frees,
                                        root.as_deref(),
                                        capacity,
                                        next_sequence,
                                        |_extent, dst| {
                                            copy_hint(hint_slices, dst);
                                            Ok(())
                                        },
                                    )
                                } else {
                                    // Read extents inside ONE `blocking` scope directly into a single
                                    // pre-sized fixint bincode buffer, copying any matching hinted
                                    // extent directly without `read_kept` or AES-XTS decryption.
                                    blocking(|| {
                                        crate::posix_wal::format::encode_data_payload_direct(
                                            &extents,
                                            &frees,
                                            root.as_deref(),
                                            capacity,
                                            next_sequence,
                                            |extent, dst| {
                                                if let Some((hint_ext, hint_slices, hint_len)) =
                                                    hint
                                                    && extent == hint_ext
                                                    && dst.len() == hint_len
                                                {
                                                    copy_hint(hint_slices, dst);
                                                    return Ok(());
                                                }
                                                cell.read_kept(extent, 0, dst)
                                            },
                                        )
                                    })
                                };
                                match encoded {
                                    Ok(plain) => plain,
                                    Err(crate::posix_wal::format::DirectEncodeError::Read(err)) => {
                                        let acked = self.progress().head_acknowledged;
                                        let cov = if attach_head {
                                            acked
                                        } else {
                                            acked.max(cell.local_durable())
                                        };
                                        if cov >= cap.epoch {
                                            covered_through = covered_through.max(cov);
                                            continue;
                                        }
                                        return Err(Failure::Local(Arc::new(
                                            err.context("reading sealed extent for POSIX WAL"),
                                        )));
                                    }
                                    Err(crate::posix_wal::format::DirectEncodeError::Format(
                                        err,
                                    )) => {
                                        return Err(Failure::Local(Arc::new(
                                            crate::posix_wal::WalError::from(err).into_anyhow(),
                                        )));
                                    }
                                }
                            }
                            crate::cell::WalCaptureKind::Version {
                                cut,
                                capacity,
                                next_sequence,
                            } => crate::posix_wal::WalCommitPayload::Version {
                                cut,
                                capacity,
                                next_sequence,
                            }
                            .encode()
                            .map_err(|err| {
                                Failure::Local(Arc::new(
                                    crate::posix_wal::WalError::from(err).into_anyhow(),
                                ))
                            })?,
                        };
                        if reset_prior && pending_entries.is_empty() {
                            let reset_wire = wal
                                .seal_reset_entry(
                                    cell_id,
                                    head_epoch,
                                    cap.epoch,
                                    (dek, key_id),
                                    extent_keys::Salt::random(),
                                )
                                .map_err(|err| {
                                    Failure::Local(Arc::new(
                                        crate::posix_wal::WalError::from(err).into_anyhow(),
                                    ))
                                })?;
                            pending_entries.push(reset_wire);
                        }
                        let chunks = wal
                            .seal_commit_owned(cell_id, head_epoch, cap.epoch, (dek, key_id), plain)
                            .map_err(|err| {
                                Failure::Local(Arc::new(
                                    crate::posix_wal::WalError::from(err).into_anyhow(),
                                ))
                            })?;
                        pending_entries.extend(chunks);
                        match pending_mem.as_mut() {
                            Some(m) => m.merge(small_permit),
                            None => pending_mem = Some(small_permit),
                        }
                        pending_last_epoch = pending_last_epoch.max(cap.epoch);
                        pending_bytes = pending_bytes.saturating_add(small_charge);
                        if pending_bytes >= stream_batch_bytes {
                            let mem = pending_mem
                                .take()
                                .expect("non-empty pending_entries holds WalMemPermit");
                            wal.append_sealed_entries_with_permit(
                                std::mem::take(&mut pending_entries),
                                mem,
                            )
                            .await
                            .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?;
                            if reset_prior {
                                reset_prior = false;
                                if let Some(wh) = wal_head_opt.as_ref() {
                                    wh.note_reset_synced();
                                }
                            }
                            synced_through = synced_through.max(pending_last_epoch);
                            covered_through = covered_through.max(pending_last_epoch);
                            self.wal_synced_through
                                .fetch_max(pending_last_epoch, std::sync::atomic::Ordering::AcqRel);
                            pending_last_epoch = 0;
                            pending_bytes = 0;
                        }
                    }
                }

                if !pending_entries.is_empty() {
                    let mem = pending_mem
                        .take()
                        .expect("non-empty pending_entries holds WalMemPermit");
                    wal.append_sealed_entries_with_permit(pending_entries, mem)
                        .await
                        .map_err(|err| Failure::Local(Arc::new(err.into_anyhow())))?;
                    if reset_prior {
                        if let Some(wh) = wal_head_opt.as_ref() {
                                    wh.note_reset_synced();
                                }
                    }
                    synced_through = synced_through.max(pending_last_epoch);
                    covered_through = covered_through.max(pending_last_epoch);
                    self.wal_synced_through
                        .fetch_max(pending_last_epoch, std::sync::atomic::Ordering::AcqRel);
                }

                if synced_through < through {
                    let cold_acked = self.progress().head_acknowledged;
                    if cold_acked >= through {
                        cell.discard_wal_captures_through(through);
                        if !attach_head {
                            cell.note_wal_durable(through);
                        }
                        return Ok(());
                    }
                    covered_through = covered_through.max(synced_through).max(cold_acked);
                    if !attach_head {
                        covered_through = covered_through.max(cell.local_durable());
                    }
                } else {
                    covered_through = covered_through.max(synced_through);
                }
                // Never certify `through` as WAL-durable if `wal_captures` had a gap or did not
                // cover `through` (e.g. a future/uncommitted epoch; review 1036 #5670, review 1038
                // #5678).
                if covered_through < through {
                    return Err(Failure::msg(format!(
                        "POSIX WAL sync only covered epoch {covered_through}, below requested epoch {through}"
                    )));
                }

                // Release both the pre-append WAL byte reservation and `wal_append_lock` now that
                // the synced bytes (and any `Reset` boundary) are durable on `PosixWal`, BEFORE
                // awaiting any bucket head CAS so queued callers on this cell cannot pin shared
                // WAL reservations across a bucket outage (`_append_guard` stays held across
                // `ensure_attached`; board 17272).
                drop(wal_reservation.take());
                drop(append_lock.take());
                // Wake any concurrent caller on this cell waiting in `reserve_budget` so it
                // re-estimates only the unsynced tail after `wal_synced_through` advanced (board
                // 17272).
                self.changed.notify(usize::MAX);

                if let Some(wal_head) = wal_head_opt.as_ref() {
                    let writer = writer_opt.as_ref().expect("attach_head requires born writer");
                    // Step 2: guarantee `<C>head.wal == Some(wal.id())` BEFORE acknowledging `fsync`!
                    // (Zero bucket requests once already attached; coalesced CAS on first WAL commit.)
                    if let Err(err) = wal_head.ensure_attached(writer, wal.id(), through).await {
                        let failure = Failure::from(err);
                        if matches!(
                            &failure,
                            Failure::Bucket(
                                bucket_cell::Error::Fenced
                                    | bucket_cell::Error::Stale
                                    | bucket_cell::Error::Deleted
                                    | bucket_cell::Error::NoCell
                                    | bucket_cell::Error::Lost(_)
                                    | bucket_cell::Error::Corrupt(_)
                            )
                        ) {
                            self.fail(writer, failure.clone());
                            self.wake.notify_one();
                        }
                        return Err(failure);
                    }
                    // Discard captures and advance durability watermark ONLY after BOTH WAL sync
                    // AND head attach succeed (review 899 #5283).
                    cell.discard_wal_captures_through(through);
                    self.wal_durable_through
                        .fetch_max(through, std::sync::atomic::Ordering::AcqRel);
                    cell.note_wal_durable(through);
                } else {
                    cell.discard_wal_captures_through(through);
                    cell.note_wal_durable(through);
                }
                Ok(())
            }
            .await;
        drop(_append_guard);
        if wal_head_opt.as_ref().is_some_and(|wh| wh.can_detach())
            || (!attach_head && wal.is_pressured())
        {
            self.wake.notify_one();
        }
        res
    }

    /// Synchronously clears `<C>head.wal = None` after an explicit `Uploader::uploaded` /
    /// `SyncCell` barrier once cold storage has acknowledged all WAL commits, so another host can
    /// immediately take the cell without waiting for `Options::wal_detach_idle` (board 16921).
    pub(crate) async fn detach_wal_if_caught_up(&self) -> Result<(), Failure> {
        let Some(wal_head) = self.wal_head.get().cloned() else {
            return Ok(());
        };
        let Some(writer) = self.writer() else {
            return Ok(());
        };
        let cold_acked = self.progress().head_acknowledged;
        match wal_head.detach_if_caught_up_guard(&writer, cold_acked).await {
            Ok(Some((_swapped, _detach_guard))) => {
                // Keep `AttachState::Detaching` held across `release_cell_through` via
                // `_detach_guard` so no new attachment or `Reset` can race into the released
                // replay sequence range (review 1031 #5655, review 1036 #5665).
                if let Some(wal) = &self.options.wal
                    && let Some(release_seq) = self.wal_release_seq(cold_acked, false)
                    && release_seq > 0
                {
                    wal.release_cell_through(self.cell().description().cell, release_seq).await;
                }
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(err) => {
                let failure = Failure::from(err);
                if matches!(
                    &failure,
                    Failure::Bucket(
                        bucket_cell::Error::Fenced
                            | bucket_cell::Error::Stale
                            | bucket_cell::Error::Deleted
                            | bucket_cell::Error::NoCell
                            | bucket_cell::Error::Lost(_)
                            | bucket_cell::Error::Corrupt(_)
                    )
                ) {
                    self.fail(&writer, failure.clone());
                    self.wake.notify_one();
                }
                Err(failure)
            }
        }
    }

    /// cladefs: holds `ring`, the cell's keys, among the host's, which its fetchers read under,
    /// from now on.
    fn hold_ring(&self, ring: &Arc<Ring>) {
        *self.held.lock().unwrap() = Some(self.keys.ring.hold(ring.clone()));
    }

    /// A holder, or an owner, of the uploader's own, after its first taking's ([`Holders`]).
    fn holder(&self) -> u64 {
        self.holders.lock().unwrap().next()
    }

    /// cladefs: its progress, locked, as every user of it locks it: a panic holding it, which
    /// left it as the panic found it, half changed perhaps, fails the uploader, unless it failed
    /// already, naming that, as [`Shared::panicked`] does; and its poison is cleared, so that what
    /// takes it next, a commit's wait, a close, a drop, finds the failure, rather than panic in
    /// turn (board 9412): `Uploader::drop`, unwinding already, aborted the process so.
    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.progress_or(|| {
            let failure = Failure::msg("a panic left its progress as it held it");
            log::error!("cladefs: uploading a cell: {failure}");
            failure
        })
    }

    /// cladefs: its progress, locked, as [`Shared::progress`] says, `failure` its failure if a
    /// panic holding it left it poisoned: the waiters, and the uploader, woken to find it.
    fn progress_or(&self, failure: impl FnOnce() -> Failure) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(|poisoned| {
            self.progress.clear_poison();
            let mut progress = poisoned.into_inner();
            progress.failed.get_or_insert_with(failure);
            self.changed.notify(usize::MAX);
            self.wake.notify_one();
            progress
        })
    }

    /// The epoch of the cell's latest commit uploaded and acknowledged, the acknowledgement
    /// recorded on the cell's disk.
    pub(crate) fn last_uploaded(&self) -> u64 {
        self.progress().recorded
    }

    /// The epoch of the cell's latest commit acknowledged in the bucket head.
    pub(crate) fn head_acknowledged(&self) -> u64 {
        self.progress().head_acknowledged
    }

    /// The lowest sequence number the cell's guest may mint extents' IDs from.
    pub(crate) fn next_sequence(&self) -> u64 {
        self.progress().next_sequence
    }

    /// Why uploading stopped, if it did.
    pub(crate) fn failed(&self) -> Option<Failure> {
        self.progress().failed.clone()
    }

    /// Whether guest `fsync` commits on this cell wait for the host-shared POSIX WAL
    /// (`Fsync::Wal`) instead of cold object storage upload.
    pub(crate) fn waits_for_wal(&self) -> bool {
        self.wal_active.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether this cell persists commits via the host-shared POSIX WAL (`Fsync::Wal` or
    /// `Fsync::Ordered` on `storage >= STORAGE_WAL` with a host WAL open).
    pub(crate) fn uses_posix_wal(&self) -> bool {
        self.uses_posix_wal.load(std::sync::atomic::Ordering::Acquire)
    }

    /// WAL UUIDv7 advertised to bucket `head::take` / `check_takeable_for` when a POSIX WAL is
    /// bound to this cell.
    fn explicit_wal_id(&self) -> Option<[u8; 16]> {
        self.options.wal.as_ref().map(|w| w.id())
    }

    /// The cell's writer, once one took it.
    pub(crate) fn writer(&self) -> Option<Arc<Writer<B>>> {
        self.writer.lock().unwrap().clone()
    }

    /// Has the uploader stop: once it uploaded what its cell made durable, its open segment's
    /// commits too, unless cut short ([`Uploader::cut_short`]).
    pub(crate) fn stop(&self) {
        self.progress().stop = true;
        if let Some(cell) = self.cell.get() {
            cell.stop_framing_retries();
        }
        self.changed.notify(usize::MAX);
        self.wake.notify_one();
    }

    /// A sleep for the open-segment close interval, or immediate in a buggified simulation turn.
    fn interval_sleep(&self, interval: Duration) -> BoxFuture<'static, ()> {
        // cladefs: in a simulation, the interval runs out at once, uploading what it holds now,
        // of any size (doc-24).
        if bucket_cell::buggify!() {
            return futures::future::ready(()).boxed();
        }
        (self.clock)(interval)
    }

    fn cell(&self) -> &Arc<LocalCell<D>> {
        self.cell.get().expect("the uploader opened its cell")
    }

    /// Notes the cell's latest commit, if it isn't uploaded, as seen now (board 16616, board
    /// 16774: compares against `head_acknowledged`, matching `head_acknowledged_through`).
    fn observe(&self) -> Result<(), Failure> {
        let epoch = self.cell().last_commit()?;
        let mut progress = self.progress();
        let newer = progress.seen.back().is_none_or(|(seen, _)| *seen < epoch);
        if epoch > progress.head_acknowledged && newer {
            // madsim supplies the virtual clock through clock_gettime and gettimeofday.
            progress.seen.push_back((epoch, SystemTime::now()));
        }
        Ok(())
    }

    /// Whether what `awaited` waits for, up to `epoch`, is there ([`Shared::reached`]): if not,
    /// asks the uploader for it, counting a stall if it is the lag.
    pub(crate) fn ask(&self, epoch: u64, awaited: Awaited) -> Result<bool, Failure> {
        self.observe()?;
        let mut progress = self.progress();
        if self.reached(&progress, epoch, awaited).transpose()?.is_some() {
            return Ok(true);
        }
        progress.wanted = true;
        if awaited == Awaited::Lag {
            progress.stalls += 1;
            let pending = self.cell().wal_bytes()?;
            let commits = epoch.saturating_sub(progress.head_acknowledged);
            // A clock gone back: no age to say.
            let oldest = progress.seen.front().and_then(|(_, seen)| seen.elapsed().ok());
            let max = self.options.max_lag_bytes;
            log::warn!("{}", stalled(pending, max, commits, oldest));
        }
        drop(progress);
        self.wake.notify_one();
        Ok(false)
    }

    /// What waiting for `awaited` up to `epoch` finds in `progress`: done, or failed, or, if
    /// nothing yet, `None`. The commits up to `epoch` the bucket acknowledged are done, whether or
    /// not uploading failed since, its record of that acknowledgement among it (board 16616); the
    /// lag, which a commit made since waits for, is never done once it failed, that commit its
    /// cell's no more (TASK-550).
    fn reached(
        &self,
        progress: &Progress,
        epoch: u64,
        awaited: Awaited,
    ) -> Option<Result<(), Failure>> {
        let failed = || progress.failed.clone().map(Err);
        match awaited {
            Awaited::Lag => {
                failed().or_else(|| match self.within_lag(progress.head_acknowledged, epoch) {
                    Ok(true) => Some(Ok(())),
                    Ok(false) => None,
                    Err(err) => Some(Err(err)),
                })
            }
            Awaited::Uploaded if progress.head_acknowledged >= epoch => Some(Ok(())),
            Awaited::Uploaded => failed(),
        }
    }

    /// Whether, `acknowledged` up to, the commits up to `epoch` are, and the bytes of the
    /// write-ahead log within `Options::max_lag_bytes`: bytes only bound how far commits go ahead,
    /// not when one is durable. The commits go by the bucket's acknowledgement, as their upload's
    /// waiters do (board 16616): by the record of it
    /// on the cell's disk, a commit waited for that record behind its upload's waiter told; the
    /// bytes, the cell's disk's, go by that record.
    ///
    /// For `Fsync::Wal` cells backed by a durable POSIX WAL (board 17272, review 1117 #5852),
    /// commits bypass `max_lag` / `max_lag_bytes` while the cell's own local disk has headroom,
    /// stalling only if that local disk itself comes under pressure while un-uploaded local
    /// segments remain (until Phase 4 removes JBOD double storage).
    fn within_lag(&self, acknowledged: u64, epoch: u64) -> Result<bool, Failure> {
        if self.waits_for_wal() {
            let pressured =
                crate::dir::Dir::disk(self.cell().dir()).is_some_and(|disk| disk.under_pressure());
            if !pressured {
                return Ok(true);
            }
            let local_last = self
                .cell()
                .last_commit()
                .map_err(|err| Failure::Local(Arc::new(err.context("reading local commit"))))?;
            return Ok(self.cell().wal_bytes()? == 0 || acknowledged >= local_last);
        }
        let max_bytes = self.options.max_lag_bytes;
        Ok(acknowledged >= epoch && self.cell().wal_bytes()? <= max_bytes)
    }

    /// cladefs: what `waiting` finds in `progress`: done, or failed, or, if nothing yet, `None`
    /// ([`Shared::reached`]).
    fn found(&self, progress: &Progress, waiting: &Waiting) -> Option<Result<(), Failure>> {
        match waiting {
            Waiting::For(awaited, epoch) => self.reached(progress, *epoch, *awaited),
        }
    }

    /// cladefs: returns once the progress has what `waiting` waits for, done or failed, holding no
    /// thread while it waits (TASK-685.3). Listener is registered before checking state so
    /// lock-free fast-WAL / replicator durability updates can never lose a wakeup.
    async fn wait(&self, waiting: &Waiting) -> Result<(), Failure> {
        loop {
            let changed = self.changed.listen();
            {
                let progress = self.progress();
                if let Some(found) = self.found(&progress, waiting) {
                    return found;
                }
            }
            changed.await;
        }
    }

    /// Runs the uploader of the cell `recovering` recovered, opening it first: returns once it
    /// stopped, its keeper too, if it has one, so that nothing of it holds the cell open
    /// (TASK-701).
    #[cfg(test)]
    pub(crate) async fn run(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: Arc<B>,
        holder: u64,
        started: futures::channel::oneshot::Sender<Result<Arc<LocalCell<D>>, Failure>>,
        initial_head: Option<head::Read>,
    ) {
        let first = First::Read(initial_head);
        self.run_cancellable(
            recovering,
            options,
            bucket,
            holder,
            started,
            first,
            Cancel::none(),
            None,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_cancellable(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: Arc<B>,
        holder: u64,
        started: futures::channel::oneshot::Sender<Result<Arc<LocalCell<D>>, Failure>>,
        first: First,
        cancel: Cancel,
        probe: Option<BoxFuture<'static, Result<(), Failure>>>,
    ) {
        // Boxed, as each opening's large futures are (board 16216): a head of 39 naming a stream's
        // key, held across its awaits, overflowed the stack of what spawns it.
        let upload =
            self.upload(recovering, options, bucket, holder, started, first, cancel, probe);
        Box::pin(upload).await;
        self.wind_up().await;
    }

    /// cladefs: what an uploader waits for as it stops, however it stopped, returning or panicking
    /// (board 8507): a relocation round under way ends with it, its cell let go (TASK-685.3); and
    /// its keeper (TASK-701). Its locks taken as a panic holding one left them, poisoned or not:
    /// what it takes of them is all it changes.
    async fn wind_up(&self) {
        // Counted already on a clean stop ([`Shared::settled_unless_cut`]); cut short or failed,
        // abort the settle task, drop `Writer`'s retained `First.put` handle, and wait for the
        // settle task to drop its clone so no partially-polled `states::create` future can keep an
        // `ObjectBucket` `Turns` permit pinned while the open cell stays alive.
        let settling =
            self.settling.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        let writer = self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some(writer) = writer {
            writer.abandon_first();
        }
        if let Some((abort, gone)) = settling {
            abort.abort();
            // Sent or dropped as the settling task ends: either is what is waited for.
            let _ = gone.await;
        }
        let relocation = self.relocation.lock();
        let round = relocation.unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some((abort, gone)) = round {
            abort.abort();
            // Sent or dropped as the round's task ends: either is what is waited for.
            let _ = gone.await;
        }
        self.clear_pending_drops();
    }

    fn has_pending_drops(&self) -> bool {
        let drops = self.pending_drops.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        !drops.closed
            && (!drops.queued.is_empty()
                || !drops.in_flight.is_empty()
                || !drops.held.is_empty()
                || !drops.sync_dropping.is_empty())
    }

    /// Atomically closes `pending_drops` iff no background drops are queued, in flight, held, or
    /// synchronously undoing for a live fork, so a concurrent `drop_versions_background` or
    /// `hold_scratch_version` racing clean shutdown either joins the drain or sees `closed == true`
    /// and never strands a `flush_pending_drops` waiter (review 850 #4983, board 16541, review
    /// 902 #5307).
    fn try_close_pending_drops(&self) -> bool {
        let mut drops =
            self.pending_drops.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !drops.queued.is_empty()
            || !drops.in_flight.is_empty()
            || !drops.held.is_empty()
            || !drops.sync_dropping.is_empty()
        {
            return false;
        }
        drops.closed = true;
        drop(drops);
        self.changed.notify(usize::MAX);
        true
    }

    fn clear_pending_drops(&self) {
        let mut drops =
            self.pending_drops.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        drops.closed = true;
        drops.queued.clear();
        drops.in_flight.clear();
        drops.held.clear();
        drops.sync_dropping.clear();
        drop(drops);
        self.changed.notify(usize::MAX);
    }

    /// cladefs: stops uploading, `what` having panicked, its task or its keeper's, with `panic`
    /// (board 8507): commits waiting for uploads, and forks, fail, naming it, as at
    /// [`Shared::fail`], unless it failed already; and the uploader stops, woken (its keeper's
    /// panic) or not (its own). Its progress taken as a panic holding it left it, poisoned or not
    /// ([`Shared::progress_or`]): its failure is all it changes of it.
    fn panicked(&self, what: &str, panic: &(dyn std::any::Any + Send)) {
        let message = (panic.downcast_ref::<&str>().copied())
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("of no message");
        let failure = format!("{what} panicked: {message}");
        let writer = self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        match writer {
            Some(writer) => log::error!("cladefs: uploading cell {}: {failure}", writer.cell()),
            None => log::error!("cladefs: opening a cell to upload it: {failure}"),
        }
        let failure = Failure::msg(failure);
        let mut progress = self.progress_or(|| failure.clone());
        progress.failed.get_or_insert(failure);
        drop(progress);
        self.changed.notify(usize::MAX);
        self.wake.notify_one();
        self.clear_pending_drops();
    }

    /// Publishes a terminal failure to progress waiters and aborts any child tasks if the uploader
    /// task is destroyed abnormally (runtime shutdown or abort) before reaching normal exit (board
    /// 14867, hotbed review 264 #1450, review 266 #1456).
    fn aborted(&self) {
        if let Some((abort, _)) =
            self.settling.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            abort.abort();
        }
        let writer = self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some(writer) = writer {
            writer.abandon_first();
        }
        if let Some((abort, _)) =
            &*self.relocation.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            abort.abort();
        }
        let failure = Failure::msg("the uploader stopped");
        let mut progress = self.progress_or(|| failure.clone());
        progress.failed.get_or_insert(failure);
        drop(progress);
        self.changed.notify(usize::MAX);
        self.wake.notify_one();
        self.clear_pending_drops();
    }

    /// Runs the uploader, as [`Shared::run`] does, but for waiting for its keeper.
    #[allow(clippy::too_many_arguments)]
    async fn upload(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: Arc<B>,
        holder: u64,
        started: futures::channel::oneshot::Sender<Result<Arc<LocalCell<D>>, Failure>>,
        first: First,
        cancel: Cancel,
        probe: Option<BoxFuture<'static, Result<(), Failure>>>,
    ) {
        let interval = self.options.interval;
        self.holders.lock().unwrap().0 = holder;
        // Set once: the first start's holder is the initial one; a later start's is not.
        let _ = self.initial_holder.set(holder);
        let start = self.start(recovering, options, &bucket, holder, first, cancel, probe);
        let started_as = match Box::pin(start).await {
            Ok(started_as) => {
                // cladefs: urged by its disk as it comes under pressure (doc-22, TASK-539.9).
                if let Some(disk) = crate::dir::Dir::disk(self.cell().dir()) {
                    let urged: std::sync::Weak<dyn bucket_cell::host_disk::Urge> =
                        Arc::downgrade(self) as _;
                    disk.on_pressure(urged);
                }
                // cladefs: its opener gone, as an opening's future dropped, nothing waits for the
                // cell: it stops, as it would were it dropped (TASK-685.3). A cell made here, its
                // head's making not done, is left to the next opening here, as its close would
                // leave it, with whatever commits an opening before left not uploaded: dropped, its
                // making would find it not left, and upload them never (hotbed review 701 #4350).
                if started.send(Ok(self.cell().clone())).is_err() {
                    if let Started::Making(unborn) = started_as
                        && let Some(host) = &self.host
                    {
                        self.unborn.store(false, std::sync::atomic::Ordering::Release);
                        host.takings.leave(unborn, false);
                    }
                    return;
                }
                started_as
            }
            Err(err) => return drop(started.send(Err(err))),
        };
        // cladefs: a cell made here opened before its head was created, which uploading waits for:
        // nothing of the cell reaches the bucket before its head (`recordBeforeUpload`, board 16305).
        let writer = match started_as {
            Started::Writer(writer) => writer,
            // Boxed, as each opening's large futures are (board 16216): inline, the uploader's
            // future overflowed the stacks of what spawns it.
            Started::Making(unborn) => match Box::pin(self.born_or_left(&bucket, unborn)).await {
                Some(Ok(writer)) => Some(writer),
                Some(Err(err)) => {
                    // Its commits, an earlier opening's among them, handed to the daemon, whose
                    // drain waits for them: this uploader stops (hotbed review 712 #4413).
                    if let Some(host) = &self.host
                        && self.cell().wal_bytes().map_or(true, |bytes| bytes > 0)
                    {
                        host.takings.tell_unuploaded(self.cell().description().cell);
                    }
                    return self.unborn_failed(err);
                }
                // Left to the next opening here.
                None => return,
            },
        };
        // A version's cell has nothing to upload.
        let Some(writer) = writer else {
            while !self.progress().stop {
                self.wake.notified().await;
            }
            return;
        };
        // Register cold-upload urging on the host-shared POSIX WAL so `wal.max_bytes` backpressure
        // can proactively flush any cell pinning the oldest closed segment (even inside
        // `filling_wait` or `interval`).
        let _wal_flush_reg = self.options.wal.as_ref().map(|wal| {
            let weak = Arc::downgrade(self);
            wal.register_flush_waker(writer.cell(), move || {
                if let Some(shared) = weak.upgrade() {
                    bucket_cell::host_disk::Urge::urge(&*shared);
                }
            })
        });
        // The segments uploaded (`segments`), acknowledged (`acknowledged_segments`), and as many
        // acknowledged segments as were when the last checkpoint was begun (`checkpointed`,
        // board 16813); and the newest segment taken that freed extents, which a clean close
        // checkpoints unless the head's checkpoint covers it (hotbed question 535): by its number,
        // not a flag a periodic checkpoint clears, as one begun before that segment was
        // acknowledged covers it not (board 13938).
        let (mut segments, mut acknowledged_segments, mut checkpointed) = (0u64, 0u64, 0u64);
        // Seed `freed` from any uncheckpointed segment with frees replayed during takeover so a
        // clean close below `checkpoint_min_on_close` still checkpoints frees uploaded by an
        // earlier uncleanly stopped opening (board 14284).
        let mut freed: Option<u64> = writer.recovered_freed();
        let mut in_flight = InFlight::default();
        // cladefs: head acknowledgements (`Writer::acknowledge`) and periodic checkpoint uploads
        // (`Writer::checkpoint`) run in separate slots beside segment uploads: checkpoint PUTs
        // hold no head lock while uploading and piggyback on the next acknowledgement swap
        // (`Writer::write_checkpoint`), so multi-second checkpoint uploads never stall head swaps
        // or WAL release (TASK-690).
        let mut ack_work: Option<BoxFuture<'static, Result<Option<u64>, bucket_cell::Error>>> =
            None;
        let mut checkpoint_work: Option<BoxFuture<'static, ()>> = None;
        let mut state_work: Option<BoxFuture<'static, Result<(), bucket_cell::Error>>> = None;
        let mut drop_work: Option<BoxFuture<'static, Result<(), Failure>>> = None;
        let mut wal_detach_work: Option<
            BoxFuture<
                'static,
                Result<Option<(bool, crate::posix_wal::DetachReleaseGuard)>, bucket_cell::Error>,
            >,
        > = None;
        let mut wal_detach_wait: Option<BoxFuture<'static, ()>> = None;
        let mut wal_detach_ready = false;
        let mut ack_wanted = false;
        let mut ack_wait: Option<BoxFuture<'static, ()>> = None;
        let mut ack_urgent = false;
        // Persistent open-segment close interval timer: survives upload/ack completions so steady
        // upload traffic never starves or resets the open-segment close cadence.
        let mut interval_wait: Option<BoxFuture<'static, ()>> = None;
        // cladefs: the relocation round under way, if one is, with what it was allowed; what the
        // next may copy; and the keys the states the cell keeps read (doc-27, board 6214).
        let mut relocating: Option<(u64, Round)> = None;
        let mut relocate_wanted = false;
        let mut credit = relocations::Credit::default();
        let pins = Arc::new(relocations::Pins::default());
        // Whether the next gather closes the cell's open segment: for a commit waiting for its
        // upload, or a fork, or as the interval is up, or the uploader stops; and whether the cell
        // may hold closed segments ready to upload without closing the open segment (TASK-92.15).
        // cladefs: and whether a commit waits for it, or a fork, or the uploader stops: closing
        // whatever it holds, not only once the guest is filling it no more (TASK-92.41).
        let (mut close, mut more, mut urgent) = (false, self.options.upload_closed, false);
        let mut waiting_for_framing = false;
        let mut waiting_for_ack_framing = false;
        let mut gather_eio_attempts: u32 = 0;
        let mut gather_retry_wait: Option<BoxFuture<'static, ()>> = None;
        let mut ack_retry_wait: Option<BoxFuture<'static, ()>> = None;
        let mut drop_retry_wait: Option<BoxFuture<'static, ()>> = None;
        loop {
            // cladefs: a test's uploader panicking (board 8507).
            fail::fail_point!("upload::turn");
            if let Err(err) = self.observe() {
                return self.fail(&writer, err);
            }
            // cladefs: acknowledgements the cell's disk refused before, tried again once the
            // dedicated retry deadline elapses or local framing durability completes
            // (board 15015, review 245, review 255 #1391).
            if !in_flight.acknowledging.is_empty()
                && ack_retry_wait.is_none()
                && !waiting_for_ack_framing
            {
                match self.acknowledge_pending(&mut in_flight).await {
                    Ok(AckOutcome::Done) => {}
                    Ok(AckOutcome::WaitingForFraming) => waiting_for_ack_framing = true,
                    Ok(AckOutcome::RetryLater) => {
                        ack_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                    }
                    Err(err) => return self.fail(&writer, err),
                }
            }
            let (stop, cut, failed) = {
                let mut progress = self.progress();
                let wanted = std::mem::take(&mut progress.wanted);
                urgent |= wanted;
                ack_urgent |= wanted;
                close |= urgent;
                (progress.stop, progress.cut, progress.failed.is_some())
            };
            // If any queued background scratch drop still has an unacknowledged local cut (e.g. a
            // live fork or its undo was cancelled before `make_uploaded` finished), urge upload
            // and head acknowledgement so the local cut barrier clears promptly (review 903 #5313).
            let has_local_queued_drop = {
                let drops =
                    self.pending_drops.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                !drops.queued.is_empty()
                    && self
                        .cell()
                        .local_versions(self.head_acknowledged())
                        .into_iter()
                        .any(|(_, cut)| drops.queued.contains(&cut.id))
            };
            if has_local_queued_drop {
                urgent = true;
                ack_urgent = true;
                close = true;
                more = true;
            }
            // cladefs: failed beside it, its keeper having panicked (board 8507): it stops, as cut
            // short, what it has in flight left to the cell's log.
            if failed {
                return;
            }
            // cladefs: stopping relocates nothing more, which keeps a drain short (doc-27): what a
            // round under way committed, the write-ahead log keeps. Also stop unbounded local
            // framing retries so graceful shutdown cannot stall behind a full disk.
            if stop {
                self.abort_round();
                self.cell().stop_framing_retries();
            }
            // Cut short (TASK-216): what it has in flight, and what it would have taken, the
            // cell's log keeps, for the cell's next opening.
            if stop && cut {
                return self.fail(&writer, Failure::msg("the uploader stopped, cut short"));
            }
            // Under WAL budget pressure (e.g. during a prolonged bucket outage when `in_flight`
            // upload slots are full), `Fsync::Ordered` cells can release their WAL segments
            // purely by framing locally without waiting on cold object-storage acknowledgements
            // (review 1040 #5683/#5684).
            if !stop
                && !self.waits_for_wal()
                && self.uses_posix_wal()
                && self.options.wal.as_ref().is_some_and(|w| w.is_pressured())
                && self.cell().last_commit().unwrap_or(0) > self.cell().local_durable()
            {
                match self.cell().close_now().await {
                    Ok(_) => {
                        if let Err(err) = self.cell().flush_framed().await {
                            log::warn!(
                                "cladefs: framing pressured Ordered cell {}: {err:#}",
                                writer.cell()
                            );
                        } else {
                            self.release_ordered_wal_if_locally_durable().await;
                        }
                    }
                    Err(err) => {
                        log::warn!(
                            "cladefs: closing pressured Ordered cell {}: {err:#}",
                            writer.cell()
                        );
                    }
                }
            }
            if (close || more || stop)
                && !waiting_for_framing
                && in_flight.room() > 0
                && (gather_retry_wait.is_none() || stop)
            {
                let closing = (close || stop, urgent || stop);
                let gathered = self.gather(&writer, &mut in_flight, closing).await;
                let gathered = match gathered {
                    Ok(gathered) => {
                        gather_eio_attempts = 0;
                        gather_retry_wait = None;
                        Some(gathered)
                    }
                    Err(Failure::Local(ref err)) if !stop && transient_resource(err) => {
                        log::warn!(
                            "cladefs: gathering cell {}: {err:#}: trying again",
                            writer.cell()
                        );
                        // Arm a non-blocking backoff timer and fall through to poll in-flight
                        // uploads and acknowledgements that may free disk space (review 245).
                        gather_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                        None
                    }
                    Err(Failure::Local(ref err))
                        if !stop && is_eio(err) && gather_eio_attempts < MAX_LOCAL_EIO_RETRIES =>
                    {
                        gather_eio_attempts += 1;
                        log::warn!(
                            "cladefs: gathering cell {} (attempt {gather_eio_attempts}): \
                             {err:#}: trying again",
                            writer.cell()
                        );
                        gather_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                        None
                    }
                    Err(err) => return self.fail(&writer, err),
                };
                if let Some(gathered) = gathered {
                    // Done with once closed; the segments the cell had closed taking the room, it
                    // closes the next time.
                    if gathered.closed {
                        interval_wait = None;
                    }
                    // An urgent close stays wanted until done. An interval's is tried once, by this
                    // gather, and the interval armed again: one that found nothing to close (no
                    // commit since the segment opened) or the guest filling it waits for the next,
                    // rather than leave the interval unarmed for good (board 14752).
                    close &= urgent && !gathered.closed;
                    urgent &= !gathered.closed;
                    more = gathered.took || gathered.deferred_retry;
                    waiting_for_framing = gathered.waiting_for_framing;
                    if gathered.deferred_retry {
                        gather_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                    }
                    freed = freed.max(gathered.freed);
                    credit.uploaded(gathered.data);
                    if gathered.took && !gathered.deferred_retry {
                        continue;
                    }
                    if stop
                        && !waiting_for_framing
                        && !waiting_for_ack_framing
                        && !gathered.deferred_retry
                        && in_flight.is_empty()
                        && (in_flight.acknowledging.is_empty() || ack_retry_wait.is_some())
                        && ack_work.is_none()
                        && checkpoint_work.is_none()
                        && state_work.is_none()
                        && !writer.periodic_state_due()
                        && drop_work.is_none()
                        && wal_detach_work.is_none()
                        && !ack_wanted
                        && relocating.is_none()
                        && self.try_close_pending_drops()
                    {
                        // A lazy open's first state counted before it stops, so that a cell opened
                        // only to be read is not left mid-take (doc-33 Take step 5, review 738);
                        // given up if cut short meanwhile, a writer opening it again here waiting
                        // for it (review 740).
                        if self.settled_unless_cut(&writer).await.is_err() {
                            return self
                                .fail(&writer, Failure::msg("the uploader stopped, cut short"));
                        }
                        // A checkpoint on clean shutdown (doc-7, Checkpoints), skipped below
                        // `checkpoint_min_on_close` once the cell already has a checkpoint and the
                        // head's checkpoint covers every segment that freed extents and every named
                        // version (hotbed question 535, board 11995, board 13938, hotbed question
                        // 584). Checking each by its segment against `head.checkpoint` covers those
                        // in flight during a periodic checkpoint, or past a failed one; versions,
                        // named in the head, also those persisted across an unclean stop.
                        let uncheckpointed = acknowledged_segments.saturating_sub(checkpointed);
                        let head = writer.head().await;
                        let checkpoint_at = head.checkpoint.map(|(at, _)| at);
                        let uncovered = |segment: u64| checkpoint_at.is_none_or(|at| segment > at);
                        let no_checkpoint_yet = checkpoint_at.is_none();
                        let uncheckpointed_free = freed.is_some_and(uncovered);
                        let uncheckpointed_version =
                            head.versions.iter().any(|version| uncovered(version.at));
                        let checkpointing = uncheckpointed >= self.options.checkpoint_min_on_close
                            || (uncheckpointed > 0 && no_checkpoint_yet)
                            || uncheckpointed_free
                            || uncheckpointed_version;
                        if checkpointing && let Err(err) = writer.checkpoint().await {
                            log::warn!("cladefs: checkpointing cell {}: {err}", writer.cell());
                        }
                        // Clean shutdown: all WAL-backed commits are now cold-acknowledged, so
                        // clear `Record::wal = None` via CAS and release WAL segments before close
                        // returns (board 16717).
                        if let Some(wal_head) = self.wal_head.get() {
                            let cold_acked = self.progress().head_acknowledged;
                            let detached = match wal_head.detach_on_close(&writer, cold_acked).await
                            {
                                Ok(_) => !wal_head.keeps_wal_pinned(),
                                Err(err) => {
                                    log::warn!(
                                        "cladefs: detaching POSIX WAL on close for cell {}: {err}",
                                        writer.cell()
                                    );
                                    false
                                }
                            };
                            if detached
                                && let Some(wal) = &self.options.wal
                                && let Some(release_seq) = self.wal_release_seq(cold_acked, false)
                            {
                                wal.release_cell_through(writer.cell(), release_seq).await;
                            }
                        }
                        // cladefs: having uploaded nothing, nor checkpointed (nor relocated,
                        // which follows a checkpoint), its taking is the next opening's here to go
                        // on from (board 16305): nothing of this one's reached the bucket past
                        // what its head names, which minted no sequence a writer of the same
                        // epoch would mint again.
                        if segments == 0
                            && checkpointed == 0
                            && !checkpointing
                            && let Some(host) = &self.host
                            && let Some(&token) = self.token.get()
                            && let Some(held) = writer.held_for_handoff().await
                        {
                            let of = (writer.cell(), self.cell().bucket());
                            let key = (of.0, of.1.map(str::to_owned));
                            let raiser = make_raiser(
                                Some(Arc::clone(host)),
                                Arc::clone(&bucket),
                                self.spawn.clone(),
                                key,
                            );
                            host.takings.keep(of, token, Kept::of(held), raiser);
                        }
                        return self.fail(&writer, Failure::msg("the uploader stopped"));
                    }
                }
            }
            let ack_due = ack_urgent
                || urgent
                || stop
                || self.options.ack_coalesce.is_zero()
                || ack_wait.is_none();
            if ack_wanted && ack_work.is_none() && ack_due {
                ack_wanted = false;
                ack_wait = None;
                if in_flight.is_empty() {
                    ack_urgent = false;
                }
                let writer = writer.clone();
                ack_work = Some(async move { writer.acknowledge().await }.boxed());
            }
            // Write periodic layout-39 states (every `STATE_EVERY` segments) asynchronously off
            // the commit acknowledgement reply path, serialized one at a time under `writer.held`
            // (board 16672). Runs on clean stop too (`stop && cut` already exited above) so a
            // closing cell with >= `STATE_EVERY` unstated segments still publishes its state.
            if state_work.is_none() && writer.periodic_state_due() {
                let writer = writer.clone();
                state_work = Some(async move { writer.write_periodic_state().await }.boxed());
            }
            if drop_work.is_none() && drop_retry_wait.is_none() {
                let ids = {
                    let mut drops = self
                        .pending_drops
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if drops.queued.is_empty() {
                        BTreeSet::new()
                    } else {
                        // Keep queued scratch IDs whose cutting segment is still unacknowledged
                        // in `drops.queued` until `head_acknowledged` passes their cut so WAL
                        // replay on reopen can never resurrect a forgotten scratch version ahead
                        // of a subsequent `MakeVersion(keep_last)` (review 903 #5313).
                        let unacked_local: BTreeSet<u64> = self
                            .cell()
                            .local_versions(self.head_acknowledged())
                            .into_iter()
                            .map(|(_, cut)| cut.id)
                            .collect();
                        let ready: BTreeSet<u64> = drops
                            .queued
                            .iter()
                            .copied()
                            .filter(|id| !unacked_local.contains(id))
                            .collect();
                        for id in &ready {
                            drops.queued.remove(id);
                        }
                        drops.in_flight.extend(ready.iter().copied());
                        ready
                    }
                };
                if !ids.is_empty() {
                    let cell = self.cell().clone();
                    let writer = writer.clone();
                    drop_work = Some(
                        async move {
                            failing!("upload::drop_versions");
                            writer.drop_versions(&ids).await?;
                            cell.forget_versions(&ids);
                            Ok(())
                        }
                        .boxed(),
                    );
                }
            }
            if let Some(wal_head) = self.wal_head.get().cloned() {
                if !wal_head.can_detach() {
                    wal_detach_wait = None;
                    wal_detach_ready = false;
                } else if wal_detach_work.is_none() && !stop {
                    let near_budget = self.options.wal.as_ref().is_some_and(|w| w.near_budget());
                    let immediate = near_budget
                        || wal_detach_ready
                        || self.options.wal_detach_idle.is_some_and(|idle| idle.is_zero());
                    if immediate {
                        wal_detach_wait = None;
                        wal_detach_ready = false;
                        let writer = writer.clone();
                        let bucket = bucket.clone();
                        let cold_acked = self.progress().head_acknowledged;
                        wal_detach_work = Some(
                            async move {
                                wal_head.maybe_detach_guard(&writer, &*bucket, cold_acked).await
                            }
                            .boxed(),
                        );
                    } else if let Some(idle) = self.options.wal_detach_idle
                        && wal_detach_wait.is_none()
                    {
                        wal_detach_wait = Some((self.clock)(idle));
                    }
                }
            }
            // cladefs: a relocation round after a checkpoint, once any earlier round is done, the
            // uploader isn't stopping and the cell's disk has room (doc-27, board 10918).
            if relocate_wanted && self.options.relocate && relocating.is_none() && !stop {
                relocate_wanted = false;
                let pressed = crate::dir::Dir::disk(self.cell().dir())
                    .is_some_and(|disk| disk.under_pressure());
                if !pressed {
                    let allowance = credit.take();
                    let round =
                        self.relocating(writer.clone(), (bucket.clone(), pins.clone()), allowance);
                    relocating = Some((allowance, round));
                }
            }
            if interval_wait.is_none() && !close && !stop {
                interval_wait = Some(self.interval_sleep(interval));
            }
            let watch_closed = waiting_for_ack_framing
                || ((waiting_for_framing || (self.options.upload_closed && !more))
                    && gather_retry_wait.is_none());
            let mut wake = std::pin::pin!(self.wake.notified());
            let mut segment_ready = std::pin::pin!(self.segment_ready.notified());
            let happened = futures::future::poll_fn(|cx| {
                if let Some(work) = ack_work.as_mut()
                    && let Poll::Ready(done) = work.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::Acknowledged(done));
                }
                if let Some(work) = checkpoint_work.as_mut()
                    && let Poll::Ready(()) = work.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::Checkpointed);
                }
                if let Some(work) = state_work.as_mut()
                    && let Poll::Ready(done) = work.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::StateWritten(done));
                }
                if let Some(work) = drop_work.as_mut()
                    && let Poll::Ready(done) = work.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::Dropped(done));
                }
                if let Some(work) = wal_detach_work.as_mut()
                    && let Poll::Ready(done) = work.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::WalDetached(done));
                }
                if let Some(wait) = wal_detach_wait.as_mut()
                    && let Poll::Ready(()) = wait.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::WalDetachDue);
                }
                if let Poll::Ready(Some(uploaded)) = in_flight.poll_next(cx) {
                    return Poll::Ready(Happened::Uploaded(uploaded));
                }
                if let Some(wait) = ack_wait.as_mut()
                    && let Poll::Ready(()) = wait.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::AckDue);
                }
                if let Some(wait) = ack_retry_wait.as_mut()
                    && let Poll::Ready(()) = wait.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::AckRetry);
                }
                if let Some(wait) = gather_retry_wait.as_mut()
                    && let Poll::Ready(()) = wait.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::GatherRetry);
                }
                if let Some(wait) = drop_retry_wait.as_mut()
                    && let Poll::Ready(()) = wait.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::DropRetry);
                }
                if let Some((allowance, round)) = relocating.as_mut()
                    && let Poll::Ready(ended) = round.poll_unpin(cx)
                {
                    let ended = ended.unwrap_or_else(|_| Err(anyhow::anyhow!("its task dropped")));
                    return Poll::Ready(Happened::Relocated(*allowance, ended));
                }
                if watch_closed && let Poll::Ready(()) = segment_ready.as_mut().poll(cx) {
                    return Poll::Ready(Happened::SegmentReady);
                }
                if let Poll::Ready(()) = wake.as_mut().poll(cx) {
                    return Poll::Ready(Happened::Woken);
                }
                if let Some(wait) = interval_wait.as_mut()
                    && let Poll::Ready(()) = wait.poll_unpin(cx)
                {
                    return Poll::Ready(Happened::Interval);
                }
                Poll::Pending
            })
            .await;
            let done = match happened {
                Happened::Woken => Ok(()),
                Happened::SegmentReady => {
                    let was_waiting = std::mem::replace(&mut waiting_for_framing, false);
                    waiting_for_ack_framing = false;
                    if self.options.upload_closed || was_waiting {
                        more = true;
                    }
                    Ok(())
                }
                Happened::Interval => {
                    interval_wait = None;
                    close = true;
                    Ok(())
                }
                Happened::AckDue => {
                    ack_wait = None;
                    Ok(())
                }
                Happened::AckRetry => {
                    ack_retry_wait = None;
                    Ok(())
                }
                Happened::GatherRetry => {
                    gather_retry_wait = None;
                    Ok(())
                }
                Happened::DropRetry => {
                    drop_retry_wait = None;
                    Ok(())
                }
                Happened::Uploaded(uploaded) => uploaded.map_err(Failure::from).map(|()| {
                    segments += 1;
                    if in_flight.ready_to_ack() {
                        ack_wanted = true;
                        if in_flight.unacknowledged_len() >= IN_FLIGHT {
                            ack_urgent = true;
                            ack_wait = None;
                        } else if ack_wait.is_none()
                            && !self.options.ack_coalesce.is_zero()
                            && !ack_urgent
                            && !urgent
                            && !stop
                        {
                            ack_wait = Some((self.clock)(self.options.ack_coalesce));
                        }
                    }
                }),
                Happened::Acknowledged(done) => {
                    ack_work = None;
                    match done {
                        Ok(through) => {
                            let acked = match self
                                .acknowledged(
                                    through,
                                    &mut in_flight,
                                    ack_retry_wait.is_some() || waiting_for_ack_framing,
                                )
                                .await
                            {
                                Ok((count, AckOutcome::Done)) => {
                                    acknowledged_segments += count as u64;
                                    Ok(())
                                }
                                Ok((count, AckOutcome::WaitingForFraming)) => {
                                    acknowledged_segments += count as u64;
                                    waiting_for_ack_framing = true;
                                    Ok(())
                                }
                                Ok((count, AckOutcome::RetryLater)) => {
                                    acknowledged_segments += count as u64;
                                    ack_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                                    Ok(())
                                }
                                Err(err) => Err(err),
                            };
                            // Release covered POSIX WAL captures & closed segments, and advance
                            // the `WalHeadController` cold watermark so the loop's detach slot
                            // clears `Record::wal = None` immediately once cold uploads catch up
                            // (board 16717). Keep the latest WAL commit pinned while `head.wal`
                            // is still attached so a crash before `set_wal(None)` remains
                            // discoverable by the startup/reattach drainer.
                            if acked.is_ok() {
                                let cold_acked = self.progress().head_acknowledged;
                                self.cell().discard_wal_captures_through(cold_acked);
                                let pinned = if let Some(wal_head) = self.wal_head.get() {
                                    wal_head.note_cold_acked(cold_acked);
                                    wal_head.keeps_wal_pinned()
                                } else {
                                    false
                                };
                                if let Some(wal) = &self.options.wal
                                    && let Some(release_seq) =
                                        self.wal_release_seq(cold_acked, pinned)
                                {
                                    wal.release_cell_through(writer.cell(), release_seq).await;
                                }
                            }
                            // A checkpoint every so many acknowledged segments, after the commits
                            // it covers returned, running concurrently with subsequent
                            // acknowledgements (board 16813). Require a positive delta so
                            // `checkpoint_every == 0` never spins on an idle cell (review 947
                            // #5455).
                            // cladefs: BUGGIFY (doc-24, board 14567): one after any segment, as a
                            // knob drawn low would have it, so that what versions alone keep, their
                            // segments before the cell's checkpoint, is the collector's once they
                            // are dropped (`forks_check_versions`).
                            let due = acknowledged_segments > checkpointed
                                && (bucket_cell::buggify!(0.3)
                                    || acknowledged_segments - checkpointed
                                        >= self.options.checkpoint_every);
                            if due && checkpoint_work.is_none() && !stop {
                                checkpointed = acknowledged_segments;
                                checkpoint_work = Some(Self::checkpointing(writer.clone()));
                            }
                            if in_flight.ready_to_ack() {
                                ack_wanted = true;
                                if in_flight.unacknowledged_len() >= IN_FLIGHT {
                                    ack_urgent = true;
                                    ack_wait = None;
                                } else if ack_wait.is_none()
                                    && !self.options.ack_coalesce.is_zero()
                                    && !ack_urgent
                                    && !urgent
                                    && !stop
                                {
                                    ack_wait = Some((self.clock)(self.options.ack_coalesce));
                                }
                            }
                            acked
                        }
                        Err(err) => Err(err.into()),
                    }
                }
                Happened::Checkpointed => {
                    checkpoint_work = None;
                    // cladefs: queue a relocation round for after this checkpoint (started at the
                    // top of the loop once any earlier round has ended, doc-27, board 10918).
                    relocate_wanted = true;
                    // cladefs: if enough segments were acknowledged while this checkpoint was in
                    // flight, start the next checkpoint now instead of waiting for another
                    // acknowledgement (board 16813). Require `acknowledged_segments > checkpointed`
                    // so `checkpoint_every == 0` never re-schedules with no fresh acknowledgements
                    // (review 947 #5455).
                    let due = acknowledged_segments > checkpointed
                        && (bucket_cell::buggify!(0.3)
                            || acknowledged_segments - checkpointed
                                >= self.options.checkpoint_every);
                    if due && !stop {
                        checkpointed = acknowledged_segments;
                        checkpoint_work = Some(Self::checkpointing(writer.clone()));
                    }
                    Ok(())
                }
                Happened::StateWritten(done) => {
                    state_work = None;
                    done.map_err(Failure::from)
                }
                Happened::WalDetachDue => {
                    wal_detach_wait = None;
                    wal_detach_ready = true;
                    Ok(())
                }
                Happened::WalDetached(done) => {
                    wal_detach_work = None;
                    wal_detach_ready = false;
                    match done {
                        Ok(Some((_swapped, _detach_guard))) => {
                            // Keep `AttachState::Detaching` held via `_detach_guard` until
                            // `release_cell_through` completes so no new WAL attachment can race
                            // with releasing a replayed sequence range (review 1036 #5665).
                            if let Some(wal) = &self.options.wal {
                                let cold_acked = self.progress().head_acknowledged;
                                if let Some(release_seq) = self.wal_release_seq(cold_acked, false)
                                    && release_seq > 0
                                {
                                    wal.release_cell_through(writer.cell(), release_seq).await;
                                }
                            }
                            Ok(())
                        }
                        Ok(None) => Ok(()),
                        Err(err) => Err(writer.stopped().unwrap_or(err).into()),
                    }
                }
                Happened::Dropped(done) => {
                    drop_work = None;
                    match done {
                        Ok(()) => {
                            self.pending_drops
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .in_flight
                                .clear();
                            self.changed.notify(usize::MAX);
                            Ok(())
                        }
                        Err(err) => {
                            // If `writer.drop_versions` encountered any bucket error that
                            // permanently stopped `writer`, return `Err` BEFORE clearing
                            // `in_flight` or notifying `changed` so `self.fail` publishes
                            // `failed = Some(...)` before waking `flush_pending_drops()` (review
                            // 850 #4982, review 853 #4997). Pre-writer failures (such as the
                            // `upload::drop_versions` failpoint) remain logged and recoverable.
                            if let Some(terminal) = writer.stopped() {
                                Err(terminal.into())
                            } else {
                                log::error!(
                                    "cladefs: dropping background versions for cell {}: {err}",
                                    writer.cell()
                                );
                                // Keep the failed scratch IDs pending and retry after backoff so
                                // retention (`MakeVersion(keep_last)`) stays blocked until
                                // `writer.drop_versions` removes them or stops terminally (board
                                // 16779).
                                let mut drops = self
                                    .pending_drops
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let retry = std::mem::take(&mut drops.in_flight);
                                drops.queued.extend(retry);
                                drop(drops);
                                drop_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                                Ok(())
                            }
                        }
                    }
                }
                Happened::Relocated(allowance, ended) => {
                    relocating = None;
                    self.relocation.lock().unwrap().take();
                    if let Err(err) = &ended {
                        log::warn!("cladefs: relocating cell {}: {err:#}", writer.cell());
                    }
                    // What it committed counts, failing after or not.
                    credit.spent(allowance, relocations::relocated(&ended).bytes);
                    Ok(())
                }
            };
            if let Err(err) = done {
                return self.fail(&writer, err);
            }
        }
    }

    /// cladefs: writes a checkpoint as of what `writer` acknowledged, concurrently with segment
    /// uploads and head acknowledgements: a checkpoint failing is logged, and fails nothing.
    fn checkpointing(writer: Arc<Writer<B>>) -> BoxFuture<'static, ()> {
        async move {
            // A test's: the checkpoint landing late, after the commits it covers returned, as on
            // a loaded host, which a collector's pass then runs beside (TASK-339).
            fail::fail_point!("upload::checkpointing");
            if let Err(err) = writer.checkpoint().await {
                log::warn!("cladefs: checkpointing cell {}: {err}", writer.cell());
            }
        }
        .boxed()
    }

    /// cladefs: a relocation round over its cell, `writer`'s, of `allowance` bytes at most
    /// ([`relocations::round`]), within the host's uploads' budget: how it ended. A task of its
    /// own, as its spawn runs its keeper, not polled by the run: it waits for the cell's commits,
    /// which may wait for what the run does meanwhile, a commit's upload for its gather (Codex's
    /// review of d33a6c360). A failure fails nothing but the round.
    fn relocating(
        &self,
        writer: Arc<Writer<B>>,
        (bucket, pins): (Arc<B>, Arc<relocations::Pins>),
        allowance: u64,
    ) -> Round {
        let (cell, uploads) = (self.cell().clone(), self.uploads.clone());
        let (fetching, cache) = (self.options.fetching.clone(), self.options.cache.clone());
        let (ended, round) = futures::channel::oneshot::channel();
        let (abort, registration) = futures::future::AbortHandle::new_pair();
        let (done, gone) = futures::channel::oneshot::channel::<()>();
        *self.relocation.lock().unwrap() = Some((abort, gone));
        let ending = async move {
            fail::fail_point!("upload::relocating", |_| Err(anyhow::anyhow!("failpoint")));
            let budgets = relocations::Budgets { uploads: &uploads, fetching, cache };
            relocations::round(&cell, &writer, (&bucket, budgets), &pins, allowance).await
        };
        let ending = futures::future::Abortable::new(ending, registration);
        let child_token = self.stop_token.get().and_then(std::sync::Weak::upgrade);
        (self.spawn)(
            ChildGuard {
                future: async move {
                    let stopped = |_| Err(anyhow::anyhow!("the uploader stopped"));
                    // Aborted is the uploader stopping, sent as the round's failure; the send fails
                    // only once no one waits for the round.
                    drop(ended.send(ending.await.unwrap_or_else(stopped)));
                    // Said once the round, and the cell it held, went.
                    drop(done);
                }
                .boxed(),
                _running: child_token,
            }
            .boxed(),
        );
        round
    }

    /// cladefs: aborts the relocation round under way, if one is.
    fn abort_round(&self) {
        if let Some((abort, _)) = &*self.relocation.lock().unwrap() {
            abort.abort();
        }
    }

    /// Stops uploading, for `err`: commits waiting for uploads, and forks, fail with it.
    fn fail(&self, writer: &Writer<B>, err: Failure) {
        let mut progress = self.progress();
        if !progress.stop {
            log::error!("cladefs: uploading cell {}: {err}", writer.cell());
        }
        // What its cell needs gone or corrupt: no fault but a rule of the protocol broken.
        if let Failure::Bucket(bucket_cell::Error::Lost(_) | bucket_cell::Error::Corrupt(_)) = &err
        {
            bucket_cell::buggify::violated(|| format!("uploading cell {}: {err}", writer.cell()));
        } else if matches!(&err, Failure::Bucket(bucket_cell::Error::Fenced)) {
            bucket_cell::buggify::probe("upload_fail_fenced");
        } else {
            bucket_cell::buggify::probe("upload_fail_other");
        }
        progress.failed = Some(err);
        drop(progress);
        self.clear_pending_drops();
    }

    /// Opens the cell `recovering` recovered, as the bucket holds its cell (see the module's
    /// docs), and returns its writer, none for a version. Its log is checked to follow the cell as
    /// recovery finds it before the head is taken, so that a cell plainly stale fences no writer;
    /// then, the head taken, the writer recovers it on from there (TASK-92.6) and the cell opens
    /// as the writer found its end, which another writer may have moved on meanwhile.
    #[allow(clippy::too_many_arguments)]
    async fn start(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: &Arc<B>,
        holder: u64,
        first: First,
        mut cancel: Cancel,
        mut probe: Option<BoxFuture<'static, Result<(), Failure>>>,
    ) -> Result<Started<B>, Failure> {
        let cell = recovering.cell();
        let (cache, parts) = (self.options.cache.clone(), self.options.held.clone());
        let placement = recovering.token().unwrap_or(self.options.token);
        let kms = &self.keys.kms;
        let initial_head = match first {
            First::Read(initial_head) => initial_head,
            First::Root { owner } => {
                if let Some(p) = probe.take() {
                    cancel.run(p).await?;
                }
                // Boxed, as each opening's large futures are (board 16216): what holds them inline
                // is copied onto the stack of what spawns or polls it.
                let root = self.start_root(recovering, options, bucket, (holder, owner));
                return Box::pin(root).await;
            }
            First::Fork(fork) => {
                if let Some(p) = probe.take() {
                    cancel.run(p).await?;
                }
                let fork = self.start_fork(recovering, options, bucket, (holder, *fork));
                return Box::pin(fork).await;
            }
        };
        if let Some(id) = recovering.version() {
            if let Some(p) = probe.take() {
                cancel.run(p).await?;
            }
            // cladefs: whether the cell holds the version, decided by a trusted read (doc-33,
            // "Trusting a state"; board 16480), as a fork of it decides: no take mid-way, its record
            // read again. A head read untrusted joins the record with its newest state, which
            // mid-take may be a predecessor's naming a version the live take never carries: told
            // uploaded here, then lost. The opener's own read, if trusted, is that read: a version
            // opened for a ForkCell is read once, by the call, not again here (board 16615).
            let read = match initial_head.filter(head::Read::is_trusted) {
                Some(read) => read,
                None => cancel.run(bucket_cell::states::read_trusted(&**bucket, cell)).await?,
            };
            let found = match read.head()? {
                // A fork whose restore never finished is no cell ([`first_read`]).
                Some(found) if !found.deleted() && found.forking().is_some() => {
                    return Err(bucket_cell::Error::NoCell.into());
                }
                Some(found) => found,
                None => return Err(Failure::VersionDropped),
            };
            let (Recovered { state, layer, .. }, keys) =
                cancel.run(self.version(bucket, cell, found, id)).await?;
            cancel.check()?;
            let opening =
                Opening { state, layer, taken: None, cache, keys: keys.clone(), held: parts };
            let open_cell = blocking(|| recovering.open(options, opening))?;
            assert!(self.cell.set(Arc::new(open_cell)).is_ok(), "an uploader opens its cell once");
            self.hold_ring(&keys);
            let mut progress = self.progress();
            progress.recorded_through(u64::MAX);
            return Ok(Started::Writer(None));
        }
        // cladefs: a cell made here, its head's making not done as its last opening here closed:
        // adopted, opened at once on what that opening left (board 16305). When upgrading an
        // unborn `Ordered` cell to `Fsync::Wal`, wait for its head creation to land and fall
        // through to `head::take` so `head.level = Some(Fsync::Wal)` is durably persisted
        // (review 916 #5357).
        if self.options.require_wal.is_none()
            && !self.options.require_ordered_lineage
            && let Some(host) = &self.host
            && let Some(unborn) = host.takings.adopt(cell, recovering.bucket())
        {
            if self.options.fsync == bucket_cell::layout::Fsync::Wal
                && unborn.head.level != Some(bucket_cell::layout::Fsync::Wal)
            {
                if placement < unborn.token.load(std::sync::atomic::Ordering::Acquire) {
                    host.takings.leave(unborn, false);
                    return Err(bucket_cell::Error::Stale.into());
                }
                match cancel.run(unborn.making.clone()).await {
                    Ok(_) => {}
                    Err(err) => {
                        if unborn.making.peek().is_none() {
                            host.takings.leave(unborn, false);
                        }
                        return Err(err);
                    }
                }
            } else {
                if let Some(p) = probe.take() {
                    cancel.run(p).await?;
                }
                let adopted = self.start_adopted(recovering, options, bucket, (host, unborn));
                return Box::pin(adopted).await;
            }
        }
        let ordered_recovery_epochs: Vec<u64> = self
            .options
            .wal
            .as_ref()
            .map(|wal| {
                let mut epochs: Vec<u64> =
                    wal.recovered_entries(cell).into_iter().map(|e| e.head_epoch).collect();
                epochs.sort_unstable();
                epochs.dedup();
                epochs
            })
            .unwrap_or_default();
        // Run conditional-write probing concurrently with read-only head validation and
        // checkpoint/segment recovery so `defer_warm` daemons hide the probe RTTs completely
        // behind `take`'s read path while still guaranteeing `probed` completes before any
        // conditional write (`head::take`).
        let read_and_recover = async {
            let read = first_read(&**bucket, cell, initial_head).await?;
            // A cell with no head is none: its maker makes it before its cell first opens.
            let Some(found) = read.head()? else {
                return Err(Failure::from(bucket_cell::Error::NoCell));
            };
            // cladefs: refuse deleted, forking, shredded, promoting, stale (`head.token > placement`),
            // legacy-replicated, legacy-Fast-WAL, or wrong-kind cells immediately after the head read,
            // before unwrapping keys or downloading checkpoints/segments from object storage (board
            // 14867).
            head::check_takeable_for(
                cell,
                &found,
                placement,
                recovering.kind(),
                false,
                self.explicit_wal_id(),
                self.options.force_drop_wal,
            )?;
            if let Some(required_wal) = self.options.require_wal
                && found.wal != Some(required_wal)
            {
                return Err(Failure::from(bucket_cell::Error::Fenced));
            }
            if self.options.require_ordered_lineage {
                let matched = self.explicit_wal_id().and_then(|wal_id| {
                    if ordered_recovery_epochs.is_empty() {
                        None
                    } else {
                        head::ordered_matching_origin(
                            wal_id,
                            cell,
                            &ordered_recovery_epochs,
                            &found,
                        )
                    }
                });
                if matched.is_none() {
                    return Err(Failure::from(bucket_cell::Error::Fenced));
                }
            }
            // Refuse WAL-level cells BEFORE key unwrap and BEFORE `head::take` on hosts without a
            // configured POSIX WAL (or on buckets not yet ratcheted to `STORAGE_WAL`) so a non-WAL
            // host never fences a live writer or force-drops a marker before failing (review 899
            // #5291, #5292).
            let is_wal_cell = self.options.fsync == bucket_cell::layout::Fsync::Wal
                || found.level == Some(bucket_cell::layout::Fsync::Wal);
            if is_wal_cell && self.explicit_wal_id().is_none() {
                return Err(Failure::WalUnavailable);
            }
            if is_wal_cell {
                let storage = bucket.storage_for(cell).await?;
                if storage < bucket_cell::layout::STORAGE_WAL {
                    return Err(Failure::from(bucket_cell::Error::FormatGated {
                        family: "storage",
                        needed: bucket_cell::layout::STORAGE_WAL,
                        gated: storage,
                    }));
                }
            }
            // cladefs: recovered before the taking under its keys, as the taking will hold them,
            // unwrapped once for it (TASK-411.3); a head with none yet, a fork's child's or a new
            // cell's, which its taking gives them, recovered once it is taken.
            let (before, _pre_ring) = match found.deks.is_empty() {
                false => {
                    let keys = CellKeys::to_take(cell, &found, kms.clone(), holder);
                    let ring = keys::ring(&**bucket, &keys, cell, &found, true).await?;
                    // Of a record of 39, walked past its newest state's end only for a log here to
                    // check against what the take will freeze; else its freeze walks once (doc-33, Take
                    // step 2), and the writer recovers on from the state's end.
                    let (origin, named) = (found.origin(), Some(found.clone()));
                    let recovered = match recovering.has_wal() {
                        true => {
                            bucket_cell::recovery::recover_under_from(
                                &**bucket, cell, origin, named, &ring,
                            )
                            .await?
                        }
                        false => {
                            bucket_cell::recovery::recover_under_named(
                                &**bucket, cell, origin, named, &ring,
                            )
                            .await?
                        }
                    };
                    // Where the writer's chain would go: the log's restamping, not looked at here.
                    // cladefs: refused here only on a head this host may act on (doc-33, Trusting a
                    // state): no take mid-way, its record read again after the walk unchanged. A take
                    // mid-way freezes its epoch before segments of it that land late, which the walk
                    // finds though they stay nothing ("Late writes stay nothing"), and so may a take
                    // landing during the walk: the cell's history may follow the log yet, which
                    // refusing here would have dropped (board 16567). Else left to the opening's own
                    // check, on its taking once counted ([`Recovering::open`]).
                    let chain = Chain::new(cell, 0, recovered.end(), 0);
                    let head = recovered.head.clone().unwrap_or_default();
                    if !recovering.follows(&TakenCell::of(head, &recovered.state, chain))
                        && found.trusted()
                        && unchanged_since(&**bucket, cell, &read).await?
                    {
                        return Err(Failure::from(bucket_cell::Error::Diverged));
                    }
                    (Some(recovered), Some(ring))
                }
                true => (None, None),
            };
            Ok((read, before, _pre_ring))
        };
        let probe_fut = async {
            if let Some(p) = probe.take() {
                p.await?;
            }
            Ok::<(), Failure>(())
        };
        let ((read, before, _pre_ring), ()) =
            cancel.run(futures::future::try_join(read_and_recover, probe_fut)).await?;
        // cladefs: its head taken by this placement, in one conditional write that gives the cell
        // what it lacks (TASK-515): a new cell's KEK from the host's pool, wrapped by its tenant's
        // ahead (every cell is encrypted, TASK-411.28), its DEK, and the kind of the cell, unless
        // it is of another (`OtherKind`, doc-20). Not a version's, which no writer
        // takes, and any number of hosts open at once. A cell with no head is no cell: its maker
        // makes it, before its cell opens (`lifecycle::create`), and no taking does.
        let taking =
            self.taking(holder, placement, recovering.kind(), ordered_recovery_epochs.clone());
        // cladefs: this host's own taking of the cell, which its last opening here left, the
        // head's still, its object unwritten since: gone on from with no take, which would wait out
        // the head's last write on GCS (board 16305). Nor of another placement's token, nor when
        // upgrading an `Ordered` head to `Fsync::Wal` (which must persist `head.level = Some(Wal)`
        // via `head::take`, review 916 #5357).
        let kept = (self.options.require_wal.is_none() && !self.options.require_ordered_lineage)
            .then(|| {
                self.host.as_ref().and_then(|host| {
                    host.takings.take((cell, recovering.bucket()), placement, &read)
                })
            })
            .flatten()
            .filter(|kept| {
                self.options.fsync != bucket_cell::layout::Fsync::Wal
                    || kept.held.head.level == Some(bucket_cell::layout::Fsync::Wal)
            });
        let (held, cell_keys, matched_ordered_origin) = match kept {
            Some(Kept { held }) => {
                self.holders.lock().unwrap().0 = held.head.holder;
                let cell_keys = CellKeys::of(cell, &held.head, kms.clone());
                let matched = self.options.wal.as_ref().and_then(|wal| {
                    if ordered_recovery_epochs.is_empty() {
                        None
                    } else {
                        head::ordered_matching_origin(
                            wal.id(),
                            cell,
                            &ordered_recovery_epochs,
                            &held.head,
                        )
                    }
                });
                (held, cell_keys, matched)
            }
            None => {
                // Keep pre-write KMS/key preparation inside `keys::taking_cancellable` cancellable
                // up to the moment `head::take`'s conditional head PUT starts; once the head
                // takeover begins, do not cancel and discard the replacement directory after
                // fencing the prior writer (board 5599, review 261 #1430, review 267 #1469).
                cancel.check()?;
                let taking =
                    keys::taking_cancellable(&**bucket, kms, cell, read, taking, cancel.take());
                let (held, cell_keys) = taking.await?.ok_or(Failure::Cancelled)?;
                fail::fail_point!("upload::after_take");
                let matched = held.ordered_recovery_origin;
                (held, cell_keys, matched)
            }
        };
        // cladefs: the host serves a cell of the tenant's: its pool of new cell KEKs, which forks
        // of its cells into new cells take, filled off this path (TASK-411.4).
        kms.refill(cell);
        let keys = keys::ring(&**bucket, &cell_keys, cell, &held.head, true).await?;
        // cladefs: open lazily (doc-33 Take steps 3-5, board 16161), its first state counted in the
        // background, only if this host's WAL holds nothing of the cell (rule
        // `wal_acks_after_state`: its open acknowledges and trims that WAL's prefix the cell holds).
        let needs_wal_prefix = self.options.fsync == bucket_cell::layout::Fsync::Wal
            || held.head.level == Some(bucket_cell::layout::Fsync::Wal)
            || held.head.wal.is_some()
            || self.options.wal.as_ref().is_some_and(|wal| wal.has_recovered(cell));
        let lazy = !(needs_wal_prefix
            || (recovering.has_wal() && bucket_cell::rules().wal_acks_after_state));
        let open = match lazy {
            true => bucket_cell::writer::Open::Lazy,
            false => bucket_cell::writer::Open::Eager,
        };
        let writer = Writer::holding(bucket.clone(), cell, held, before, keys, open).await?;
        let opened = Box::pin(self.opened(
            writer,
            bucket,
            recovering,
            options,
            placement,
            lazy,
            matched_ordered_origin,
        ))
        .await?;
        Ok(Started::Writer(Some(opened)))
    }

    /// cladefs: a taking by `holder` at the placement `token`, of the cell of `kind`.
    fn taking(
        &self,
        holder: u64,
        token: u64,
        kind: Option<bucket_cell::cell::Kind>,
        ordered_recovery_epochs: Vec<u64>,
    ) -> head::Taking {
        head::Taking {
            holder,
            token,
            kind,
            keys: None,
            for_promotion: false,
            without_states: false,
            wal: self.explicit_wal_id(),
            force_drop_wal: self.options.force_drop_wal,
            require_wal: self.options.require_wal,
            level: (self.options.fsync == bucket_cell::layout::Fsync::Wal)
                .then_some(bucket_cell::layout::Fsync::Wal),
            ordered_recovery_epochs,
            require_ordered_lineage: self.options.require_ordered_lineage,
        }
    }

    /// cladefs: opens a new root cell this host made, whose head no bucket holds yet (board 16305,
    /// doc-33 "Cells made off the bucket path"): its head planned in its final form, taken at epoch
    /// 1 by `holder`, of `owner`'s, at the cell's placement, with its kind, its keys given here
    /// ([`keys::root_taken`]: no request while the host's KEK pool holds one). The cell opens at
    /// once, as its writer will find it, and its head is created in the background
    /// ([`Started::Making`]): uploading waits for it, so that nothing of the cell reaches the bucket
    /// before its head (the spec's `recordBeforeUpload`).
    ///
    /// At the Ordered level a host lost before the head lands loses the cell, as Ordered allows.
    async fn start_root(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: &Arc<B>,
        (holder, owner): (u64, u64),
    ) -> Result<Started<B>, Failure> {
        let cell = recovering.cell();
        let placement = recovering.token().unwrap_or(self.options.token);
        let storage = bucket.storage_for(cell).await?;
        let level = if self.options.fsync == bucket_cell::layout::Fsync::Wal {
            if storage < bucket_cell::layout::STORAGE_WAL {
                return Err(bucket_cell::Error::FormatGated {
                    family: "storage",
                    needed: bucket_cell::layout::STORAGE_WAL,
                    gated: storage,
                }
                .into());
            }
            Some(bucket_cell::layout::Fsync::Wal)
        } else {
            None
        };
        // cladefs: claimed in its create, its first claim's epoch opened (doc-33: `opened` = 1), so
        // that a taker going on from it walks what its maker uploaded before any state of its.
        let planned = Head {
            epoch: 1,
            holder,
            token: placement,
            kind: recovering.kind(),
            opened: Some(1),
            level,
            ..Head::of(bucket_cell::record::Made::Root, owner)
        };
        let planned = head::as_made(planned, storage);
        let kms = &self.keys.kms;
        let (head, cell_keys) = keys::root_taken(kms, cell, planned).await?;
        let keys = keys::ring(&**bucket, &cell_keys, cell, &head, true).await?;
        let head = Head { fast_wal: None, ..head };
        let (state, _) = bucket_cell::writer::newborn(cell, head.epoch);
        let token = Arc::new(std::sync::atomic::AtomicU64::new(placement));
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let confirmed_token = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let making = {
            let (bucket, head, token, published, confirmed_token) = (
                bucket.clone(),
                head.clone(),
                token.clone(),
                published.clone(),
                confirmed_token.clone(),
            );
            async move {
                // cladefs: BUGGIFY (board 16305): the head created long after the cell opened, as
                // a slow bucket makes it, so that its commits, its close and the collector's passes
                // race it.
                if bucket_cell::buggify!(0.2) {
                    bucket_cell::buggify::hold(Duration::from_secs(2)).await;
                }
                published.store(true, std::sync::atomic::Ordering::SeqCst);
                let head = Head { token: token.load(std::sync::atomic::Ordering::SeqCst), ..head };
                let held = lifecycle::create_taken(&*bucket, cell, head).await?;
                confirmed_token.fetch_max(held.head.token, std::sync::atomic::Ordering::Release);
                // Best-effort post-create raise: NEVER fail making after the head landed
                // (review 862 finding 5061); returning `Ok(held)` lets `Takings::settle` hand the
                // landed head and desired token to the retrying background raiser.
                match made_at_token(&bucket, cell, held.clone(), &token).await {
                    Ok(raised) => {
                        confirmed_token
                            .fetch_max(raised.head.token, std::sync::atomic::Ordering::Release);
                        Ok(raised)
                    }
                    // Head already landed; leave token raise to `Takings::settle`'s retrying raiser.
                    Err(_) => Ok(held),
                }
            }
        };
        let bucket_url = recovering.bucket().map(str::to_owned);
        let raiser = make_raiser(
            self.host.clone(),
            Arc::clone(bucket),
            self.spawn.clone(),
            (cell, bucket_url.clone()),
        );
        let planned = Plan {
            cell,
            bucket: bucket_url,
            head,
            keys,
            state,
            layer: None,
            parent_hold: None,
            token,
            initial_token: placement,
            published,
            confirmed_token,
            raiser,
        };
        let (unborn, begin) = self.plan_unborn(planned, making.boxed());
        self.open_unborn(recovering, options, storage, &unborn, placement)?;
        begin();
        Ok(Started::Making(unborn))
    }

    /// cladefs: opens the child of a local fork, `fork`, its first writer `holder` (board 16305,
    /// doc-33 "Cells made off the bucket path", the spec's `"localFork"`): on the version's state as
    /// this host holds it, inherited ([`bucket_cell::recovery::forked`]), its head planned being
    /// made ([`Made::Forking`](bucket_cell::record::Made::Forking)) and claimed by `holder` at epoch
    /// 1, at the cell's placement, its keys given here ([`keys::Inheriting::taken`]): no request.
    /// The fork's protocol runs in the background ([`lifecycle::fork_claimed`]: the head created,
    /// the reference, the version read again, the fork made), uploading waiting for it, so that
    /// nothing of the child reaches the bucket before its head is made (`recordBeforeUpload`). A
    /// fork that fails (its version dropped meanwhile) gives its child up in the bucket, and fails
    /// its uploading: the child's commits are refused (`EIO`), none promised past the daemon.
    async fn start_fork(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: &Arc<B>,
        (holder, fork): (u64, LocalFork),
    ) -> Result<Started<B>, Failure> {
        let cell = recovering.cell();
        let LocalFork {
            child,
            version,
            origin,
            state,
            sealing,
            checkpointed,
            inheriting,
            made,
            release,
            protection,
        } = fork;
        let parent_hold = protection.map(|hold| Arc::new(std::sync::Mutex::new(Some(hold))));
        if child.cell != cell {
            return Err(Failure::msg(format!(
                "cell {cell} opened as a fork's child {}",
                child.cell
            )));
        }
        let placement = recovering.token().unwrap_or(self.options.token);
        let storage = bucket.storage_for(cell).await?;
        let level = if self.options.fsync == bucket_cell::layout::Fsync::Wal {
            if storage < bucket_cell::layout::STORAGE_WAL {
                return Err(bucket_cell::Error::FormatGated {
                    family: "storage",
                    needed: bucket_cell::layout::STORAGE_WAL,
                    gated: storage,
                }
                .into());
            }
            Some(bucket_cell::layout::Fsync::Wal)
        } else {
            None
        };
        // Claimed in its create, as a root made here is ([`Shared::start_root`]). Being made until
        // its fork is, as a fork of the bucket's path is (`forks_pending`, board 16688: this path
        // left the rule out, which turned off then changed nothing).
        let head_made = match bucket_cell::rules().forks_pending {
            true => bucket_cell::record::Made::Forking { origin, version },
            false => bucket_cell::record::Made::Clone(origin),
        };
        let planned = Head {
            epoch: 1,
            holder,
            token: placement,
            kind: recovering.kind(),
            opened: Some(1),
            level,
            ..Head::of(head_made, child.owner)
        };
        let planned = head::as_made(planned, storage);
        let (head, cell_keys) = inheriting.taken(planned)?;
        let head = Head { fast_wal: None, ..head };
        let keys = keys::ring(&**bucket, &cell_keys, cell, &head, true).await?;
        let base = bucket_cell::recovery::forked(state.clone(), cell);
        let token = Arc::new(std::sync::atomic::AtomicU64::new(placement));
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let confirmed_token = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let making = {
            let parent_hold = parent_hold.clone();
            let (bucket, head, token, published, confirmed_token) = (
                bucket.clone(),
                head.clone(),
                token.clone(),
                published.clone(),
                confirmed_token.clone(),
            );
            let (spawn, host) = (self.spawn.clone(), self.host.clone());
            async move {
                let _release = release;
                // cladefs: BUGGIFY (board 16305): the fork's protocol long after its child opened,
                // so that the child's commits, its close, the version's drop and the collector's
                // passes race it.
                if bucket_cell::buggify!(0.2) {
                    bucket_cell::buggify::hold(Duration::from_secs(2)).await;
                }
                let planned_token = token.load(std::sync::atomic::Ordering::Acquire);
                let head = Head { token: planned_token, ..head };
                let parents = keys::Parents::Held(&sealing);
                let hint = match checkpointed {
                    true => lifecycle::CheckpointHint::Confirmed,
                    false => lifecycle::CheckpointHint::State(&state),
                };
                let forking = (cell, version, origin);
                let forked = lifecycle::fork_claimed_with_token(
                    &*bucket,
                    forking,
                    head,
                    parents,
                    hint,
                    Some((&published, &token)),
                )
                .await;
                // Once `fork_claimed_with_token` returns (whether `Ok` or `Err`), the child no
                // longer depends on the parent's scratch version remaining named in the parent's
                // head; drop the hold now so the parent queues its background drop immediately
                // (board 16541).
                drop(_release);
                match forked {
                    Ok(held) => {
                        made();
                        if let Some(hold) = parent_hold {
                            hold.lock().unwrap().take();
                        }
                        confirmed_token
                            .fetch_max(held.head.token, std::sync::atomic::Ordering::Release);
                        // Best-effort post-create raise: NEVER fail making after the fork head
                        // landed (review 862 finding 5061); returning `Ok(held)` lets
                        // `Takings::settle` hand the landed head and desired token to the retrying
                        // background raiser.
                        match made_at_token(&bucket, cell, held.clone(), &token).await {
                            Ok(raised) => {
                                confirmed_token.fetch_max(
                                    raised.head.token,
                                    std::sync::atomic::Ordering::Release,
                                );
                                Ok(raised)
                            }
                            // Head already landed; leave token raise to `Takings::settle`'s retrying raiser.
                            Err(_) => Ok(held),
                        }
                    }
                    Err(err) => {
                        log::warn!("cladefs: forking version {version:x} to cell {cell}: {err}");
                        // Its child given up in the bucket in a task of its own, the drain waiting
                        // for it: the failure fails the child's uploading now, its commits refused
                        // from here on, however long the bucket takes to end what the fork made
                        // (hotbed review 701 #4349). Only while its record is being made: a fork
                        // made since by another, a taker's, is left (board 16393).
                        let counted = host.as_ref().map(crate::takings::Takings::making);
                        let giving_up = async move {
                            let _counted = counted;
                            let owner = child.owner;
                            let deleted = lifecycle::give_up_fork(
                                &*bucket,
                                cell,
                                owner,
                                version,
                                (holder, planned_token),
                            );
                            if let Err(why) = deleted.await {
                                log::warn!(
                                    "cladefs: leaving cell {cell}, whose fork failed: {why}"
                                );
                            }
                        };
                        spawn(giving_up.boxed());
                        // Preserve the typed bucket error so callers (e.g.
                        // `cladefsd::cells::unuploadable` and `OpenCell::uploading`) see `EROFS`
                        // rather than generic `EIO` and stop retrying permanently given-up forks
                        // (board 16816). `Error::NoCell` (parent deleted or absent) also ends the
                        // child permanently via `give_up_fork`, so report it as `Error::Deleted`.
                        let typed = match err {
                            bucket_cell::Error::NoCell => bucket_cell::Error::Deleted,
                            other => other,
                        };
                        Err(Failure::Local(Arc::new(anyhow::Error::new(typed).context(format!(
                            "cell {cell}: its fork of version {version:x} failed"
                        )))))
                    }
                }
            }
        };
        let bucket_url = recovering.bucket().map(str::to_owned);
        let raiser = make_raiser(
            self.host.clone(),
            Arc::clone(bucket),
            self.spawn.clone(),
            (cell, bucket_url.clone()),
        );
        let planned = Plan {
            cell,
            bucket: bucket_url,
            head,
            keys,
            state: base.state,
            layer: base.layer,
            parent_hold,
            token,
            initial_token: placement,
            published,
            confirmed_token,
            raiser,
        };
        let (unborn, begin) = self.plan_unborn(planned, making.boxed());
        self.open_unborn(recovering, options, storage, &unborn, placement)?;
        begin();
        Ok(Started::Making(unborn))
    }

    /// cladefs: opens `unborn`, a cell made here whose head's making was not done as its last
    /// opening here closed, adopting it (board 16305): at once, on what that opening opened on, its
    /// commits since in its local log; placed later since, its head to carry this opening's token
    /// before anything of it is uploaded ([`Shared::born`]). Of an earlier placement than the
    /// cell's: refused, stale, the cell left as it was.
    async fn start_adopted(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: &Arc<B>,
        (host, unborn): (&Arc<crate::Host>, Arc<Unborn>),
    ) -> Result<Started<B>, Failure> {
        let cell = recovering.cell();
        let placement = recovering.token().unwrap_or(self.options.token);
        if placement < unborn.token.load(std::sync::atomic::Ordering::Acquire) {
            host.takings.leave(unborn, false);
            return Err(bucket_cell::Error::Stale.into());
        }
        let storage = match bucket.storage_for(cell).await {
            Ok(storage) => storage,
            Err(err) => {
                host.takings.leave(unborn, false);
                return Err(err.into());
            }
        };
        if let Err(err) = self.open_unborn(recovering, options, storage, &unborn, placement) {
            host.takings.leave(unborn, false);
            return Err(err);
        }
        unborn.token.fetch_max(placement, std::sync::atomic::Ordering::AcqRel);
        Ok(Started::Making(unborn))
    }

    /// cladefs: an unborn cell as `planned`, made by `making` once what this returns begins it: in
    /// a task of its own, which outlives any opening of the cell, so that the next opening here
    /// adopts it ([`crate::takings::Takings::adopt`]); counted until done, which a
    /// daemon draining waits for ([`crate::Host::makings_settled`]).
    fn plan_unborn(
        &self,
        planned: Plan,
        making: BoxFuture<'static, Result<head::Held, Failure>>,
    ) -> (Arc<Unborn>, impl FnOnce() + use<D, B>) {
        let key = (planned.cell, planned.bucket.clone());
        let (made, done) = futures::channel::oneshot::channel();
        let dropped = || Err(Failure::msg("its head's making was dropped"));
        // Its sender dropped: its making dropped, which is its failure.
        let shared = done.map(move |done| done.unwrap_or_else(|_| dropped())).boxed().shared();
        let unborn = Arc::new(Unborn::new(planned, shared.clone()));
        let (host, spawn) = (self.host.clone(), self.spawn.clone());
        let begin = move || {
            let counted = host.as_ref().map(crate::takings::Takings::making);
            // Its spans, and its waits for the bucket, the opening's: the call's that made the cell,
            // while it is in flight (board 16307).
            let making = bucket_cell::trace::Parent::current().around(making);
            spawn(
                async move {
                    let _counted = counted;
                    // Its openings gone, nothing waits for it: dropped, it says so.
                    let _ = made.send(making.await);
                    // Done, for whichever opening waits for it, or none
                    // ([`crate::takings::Takings::settle`]).
                    let _ = shared.await;
                    if let Some(host) = &host {
                        host.takings.settle(key);
                    }
                }
                .boxed(),
            );
        };
        (unborn, begin)
    }

    /// cladefs: opens the cell `recovering` recovered as `unborn`, made here, says it is, at the
    /// placement `placement`, its bucket's storage `storage`: on its state, with its keys, its head
    /// as planned, its commits since in its local log (board 16305). No request.
    fn open_unborn(
        self: &Arc<Self>,
        mut recovering: Recovering<D>,
        options: crate::Options,
        storage: u32,
        unborn: &Unborn,
        placement: u64,
    ) -> Result<(), Failure> {
        let cell = unborn.cell;
        recovering.with_bucket_storage(storage);
        let head = Head { token: placement.max(unborn.head.token), ..unborn.head.clone() };
        let chain = bucket_cell::writer::newborn_of(cell, head.epoch, &unborn.state);
        let taken = TakenCell::of(head, &unborn.state, chain);
        if recovering.has_wal() && !recovering.follows(&taken) {
            return Err(bucket_cell::Error::Diverged.into());
        }
        let (cache, held) = (self.options.cache.clone(), self.options.held.clone());
        let (state, layer, keys) =
            (unborn.state.clone(), unborn.layer.clone(), unborn.keys.clone());
        let opening = Opening { state, layer, taken: Some(taken), cache, keys: keys.clone(), held };
        let is_wal = self.options.fsync == bucket_cell::layout::Fsync::Wal
            || unborn.head.level == Some(bucket_cell::layout::Fsync::Wal);
        if is_wal && self.explicit_wal_id().is_none() {
            return Err(Failure::WalUnavailable);
        }
        let use_posix_wal =
            self.options.wal.is_some() && storage >= bucket_cell::layout::STORAGE_WAL;
        let open_cell = blocking(|| recovering.open(options, opening))?;
        // OnceLock: initialized once when the unborn cell opens.
        let _ = self.wal_head.set(Arc::new(crate::posix_wal::WalHeadController::new(None, 0, 0)));
        if use_posix_wal {
            // OnceLock: initialized once when the unborn cell opens.
            let _ = self.unborn_wal_ctx.set((cell, unborn.head.epoch, keys.clone()));
            let local_epoch = open_cell
                .last_commit()
                .map_err(|err| Failure::Local(Arc::new(err.context("reading local commit"))))?;
            if is_wal {
                // An adopted unborn cell may already have local commits from its previous opening
                // that are not in the fresh `wal_captures` queue; require cold upload to cover
                // them before any later WAL barrier certifies a prefix past them (review 899
                // #5305).
                if local_epoch > 0 {
                    self.wal_cold_floor.store(local_epoch, std::sync::atomic::Ordering::Release);
                    self.progress().wanted = true;
                    self.wake.notify_one();
                }
                self.wal_active.store(true, std::sync::atomic::Ordering::Release);
            } else if local_epoch > 0 {
                self.wal_synced_through.fetch_max(local_epoch, std::sync::atomic::Ordering::AcqRel);
            }
            self.uses_posix_wal.store(true, std::sync::atomic::Ordering::Release);
            open_cell.set_wal_backed(is_wal);
            open_cell.enable_wal_capture();
        }
        assert!(self.cell.set(Arc::new(open_cell)).is_ok(), "an uploader opens its cell once");
        self.cell().wake_on_segment_written(self.segment_ready.clone());
        self.hold_ring(&keys);
        self.token.set(placement).expect("an uploader's writers take one placement's token");
        // An Ordered opening can close, then a different uploader can
        // adopt this provisional fork before publication finishes.
        if let Some(hold) = &unborn.parent_hold {
            assert!(self.parent_hold.set(hold.clone()).is_ok(), "one parent per opening");
        }
        if let Some(origin) = unborn.head.origin() {
            // Set once, as the cell above: an uploader opens its cell once.
            let _ = self.unborn_fork.set(Forked { origin, ring: keys });
        }
        self.unborn.store(true, std::sync::atomic::Ordering::Release);
        {
            // As its writer will say once it holds the head ([`Shared::took`]).
            let mut progress = self.progress();
            progress.next_sequence = chain.next_sequence();
            // madsim supplies the virtual clock through clock_gettime and gettimeofday.
            let taken = SystemTime::now();
            let epoch = unborn.head.epoch;
            progress.taking = Some(Taking { token: placement, epoch, taken });
        }
        self.changed.notify(usize::MAX);
        Ok(())
    }

    /// cladefs: the writer of `unborn`, whose head its making made, `held`, once it is (board
    /// 16305): the head raised to this opening's token first, if placed later since its making
    /// began ([`lifecycle::raise_token`]), so that it carries it before anything of the cell is
    /// uploaded; the cell then taken, as by its writer, from its state as opened, no recovery read.
    async fn born(
        self: &Arc<Self>,
        bucket: &Arc<B>,
        unborn: &Unborn,
        mut held: head::Held,
    ) -> Result<Arc<Writer<B>>, Failure> {
        let cell = unborn.cell;
        let placement = *self.token.get().expect("an unborn cell opened at its placement");
        if held.head.token < placement {
            held = lifecycle::raise_token(&**bucket, cell, held, placement).await?;
        }
        self.keys.kms.refill(cell);
        let before = Recovered {
            state: unborn.state.clone(),
            head: None,
            touched: BTreeSet::new(),
            layer: unborn.layer.clone(),
            freed: None,
        };
        let keys = unborn.keys.clone();
        let writer = Writer::holding(
            bucket.clone(),
            cell,
            held,
            Some(before),
            keys,
            bucket_cell::writer::Open::Eager,
        )
        .await?;
        let writer = Arc::new(writer.uploading_within(self.uploads.clone()));
        self.took(&writer, placement);
        Ok(writer)
    }

    /// cladefs: the writer of `unborn`, an opening's cell made here, once its head's making is done
    /// ([`Shared::born`]); its failure, if it failed; or none, if the opening closes first, the
    /// cell left to the next opening here ([`crate::takings::Takings::leave`]) with whatever
    /// commits it holds not uploaded: its close waits for no bucket (board 16305).
    async fn born_or_left(
        self: &Arc<Self>,
        bucket: &Arc<B>,
        unborn: Arc<Unborn>,
    ) -> Option<Result<Arc<Writer<B>>, Failure>> {
        loop {
            let woken = self.wake.notified();
            if let Some(made) = unborn.making.peek().cloned() {
                return Some(match made {
                    Ok(held) => Box::pin(self.born(bucket, &unborn, held)).await,
                    Err(err) => Err(err),
                });
            }
            if self.progress().stop
                && let Some(host) = &self.host
            {
                // Persist any WAL-only commits made while unborn into a framed local segment before
                // handing `unborn` back to `host.takings`, so an immediate `start_adopted` or
                // `sync_unuploaded` sees them directly on JBOD without waiting on WAL replay.
                // Best-effort during shutdown leave: `unborn.making` outlives this opening and
                // commits remain durable in `PosixWal` for same-epoch replay if local framing fails
                // transiently here (review 1040 #5687).
                let mut leave_framing_failed = false;
                if self.uses_posix_wal()
                    && self.cell().last_commit().unwrap_or(0) > self.cell().local_durable()
                {
                    if let Err(err) = self.cell().close_now().await {
                        leave_framing_failed = true;
                        log::warn!("cladefs: closing unborn cell segment before leave: {err:#}");
                    } else if let Err(err) = self.cell().flush_framed().await {
                        leave_framing_failed = true;
                        log::warn!("cladefs: framing unborn cell segment before leave: {err:#}");
                    } else {
                        self.release_ordered_wal_if_locally_durable().await;
                    }
                }
                // A log that can't be read (or whose leave framing failed): its commits taken as
                // not uploaded.
                let unuploaded =
                    leave_framing_failed || self.cell().wal_bytes().map_or(true, |bytes| bytes > 0);
                self.unborn.store(false, std::sync::atomic::Ordering::Release);
                self.changed.notify(usize::MAX);
                host.takings.leave(unborn, unuploaded);
                return None;
            }
            futures::future::select(unborn.making.clone(), std::pin::pin!(woken)).await;
        }
    }

    /// Replays one recovered POSIX WAL commit entry (monolithic or streamed) into `open_cell`,
    /// returning the resulting local commit epoch.
    async fn replay_single_wal_entry(
        reader: &mut crate::posix_wal::RecoveredReader<'_>,
        ring_view: &(dyn extent_frame::Keys + Sync),
        cell_id: CellId,
        open_cell: &LocalCell<D>,
        entry: &crate::posix_wal::RecoveredEntry,
    ) -> Result<u64, Failure> {
        if entry.streamed {
            // Streamed large commit: read the final `CommitTail` first so any capacity growth and
            // tail frees are staged before streaming bounded `FreeSlice` / `ExtentSlice` parts
            // (review 899 #5294, #5299; review 916 #5347, #5353).
            let Some((tail_part, slice_parts)) = entry.parts.split_last() else {
                return Err(Failure::msg(format!(
                    "corrupt empty streamed POSIX WAL entry (cell {cell_id}, seq {})",
                    entry.commit_seq
                )));
            };
            let crate::posix_wal::WalCommitPayload::CommitTail {
                frees,
                root,
                capacity,
                next_sequence: _,
            } = reader.decrypt_stream_part(tail_part, ring_view).await.map_err(|err| {
                Failure::Local(Arc::new(err.into_anyhow().context(format!(
                    "decrypting POSIX WAL stream tail (cell {cell_id}, seq {})",
                    entry.commit_seq
                ))))
            })?
            else {
                return Err(Failure::msg(format!(
                    "POSIX WAL stream end (cell {cell_id}, seq {}) is not CommitTail",
                    entry.commit_seq
                )));
            };
            let _growth = open_cell.replay_wal_stage_capacity(capacity).map_err(|err| {
                Failure::Local(Arc::new(err.context("staging capacity for streamed WAL replay")))
            })?;
            let mut had_extents_or_frees = !frees.is_empty();
            if !frees.is_empty() {
                open_cell.replay_wal_stage_frees(&frees).map_err(|err| {
                    Failure::Local(Arc::new(
                        err.context("staging tail frees for streamed WAL replay"),
                    ))
                })?;
            }
            for part in slice_parts {
                let part_payload =
                    reader.decrypt_stream_part(part, ring_view).await.map_err(|err| {
                        Failure::Local(Arc::new(err.into_anyhow().context(format!(
                            "decrypting POSIX WAL stream part {} (cell {cell_id}, seq {})",
                            part.part_idx, entry.commit_seq
                        ))))
                    })?;
                match part_payload {
                    crate::posix_wal::WalCommitPayload::FreeSlice { frees } => {
                        if !frees.is_empty() {
                            had_extents_or_frees = true;
                            open_cell.replay_wal_stage_frees(&frees).map_err(|err| {
                                Failure::Local(Arc::new(
                                    err.context("staging POSIX WAL free slice"),
                                ))
                            })?;
                        }
                    }
                    crate::posix_wal::WalCommitPayload::ExtentSlice { extent, offset, data } => {
                        if !data.is_empty() {
                            had_extents_or_frees = true;
                        }
                        open_cell.replay_wal_extent_slice(extent, offset, &data).await.map_err(
                            |err| {
                                Failure::Local(Arc::new(
                                    err.context("replaying POSIX WAL extent slice"),
                                ))
                            },
                        )?;
                    }
                    _ => {
                        return Err(Failure::msg(format!(
                            "POSIX WAL stream part {} (cell {cell_id}, seq {}) is neither \
                             FreeSlice nor ExtentSlice",
                            part.part_idx, entry.commit_seq
                        )));
                    }
                }
            }
            open_cell
                .replay_wal_commit_tail(&[], root.as_deref(), capacity, had_extents_or_frees)
                .await
                .map_err(|err| {
                    Failure::Local(Arc::new(
                        err.context("committing replayed streamed POSIX WAL commit"),
                    ))
                })
        } else {
            let payload = reader.decrypt_entry(entry, ring_view).await.map_err(|err| {
                Failure::Local(Arc::new(err.into_anyhow().context(format!(
                    "decrypting POSIX WAL entry (cell {cell_id}, seq {})",
                    entry.commit_seq
                ))))
            })?;
            open_cell
                .replay_wal_commit(&payload)
                .await
                .map_err(|err| Failure::Local(Arc::new(err.context("replaying POSIX WAL commit"))))
        }
    }

    /// cladefs: the cell `recovering` recovered, opened with `writer`, which holds its head, taken
    /// with the fencing token `placement`, then the cell opened as the writer found it; `lazy`, its
    /// writer opened lazily ([`bucket_cell::writer::Open::Lazy`]), its first state counted in the
    /// background (doc-33 Take steps 3-5). Returns the writer.
    #[allow(clippy::too_many_arguments)]
    async fn opened(
        self: &Arc<Self>,
        writer: Writer<B>,
        bucket: &Arc<B>,
        mut recovering: Recovering<D>,
        options: crate::Options,
        placement: u64,
        lazy: bool,
        matched_ordered_origin: Option<u64>,
    ) -> Result<Arc<Writer<B>>, Failure> {
        let (cache, parts) = (self.options.cache.clone(), self.options.held.clone());
        let writer = Arc::new(writer.uploading_within(self.uploads.clone()));
        if lazy {
            // Its first state counted now, with nothing to commit, so that a cell opened only to
            // be read is not left mid-take; a commit's acknowledgement counts it sooner. What it
            // recovered is told uploaded only then ([`Shared::took`]); a writer taken over before
            // fails its uploader, which admits nothing after (review 738).
            let (settling, shared) = (writer.clone(), Arc::downgrade(self));
            // What it recovered: what counting its first state tells uploaded, never a commit
            // acknowledged since, which waits for its WAL's record (review 739).
            let recovered = writer.state().last_commit;
            let (abort, registration) = futures::future::AbortHandle::new_pair();
            let (gone_tx, gone_rx) = futures::channel::oneshot::channel();
            *self.settling.lock().unwrap() = Some((abort, gone_rx));
            let counting = async move {
                let _gone = gone_tx;
                let settled = settling.settle().await;
                let Some(shared) = shared.upgrade() else { return };
                match settled {
                    Ok(()) => shared.counted(&settling, recovered),
                    Err(err) => shared.fail(&settling, err.into()),
                }
            };
            let counting = futures::future::Abortable::new(counting, registration);
            (self.spawn)(counting.map(|_| ()).boxed());
        }
        let keys = writer.keys().clone();
        // Propagate the target cell's owning bucket storage gate into `LocalCell` framing and WAL
        // recovery so routed member cells respect their member bucket's ratchet (board 15225).
        recovering.with_bucket_storage(writer.storage());

        let head_now = writer.head().await;
        let head_level = head_now.level;
        let head_wal = writer.wal();
        let is_wal = self.options.fsync == bucket_cell::layout::Fsync::Wal
            || head_level == Some(bucket_cell::layout::Fsync::Wal);
        if is_wal && self.explicit_wal_id().is_none() {
            return Err(Failure::WalUnavailable);
        }
        let use_posix_wal =
            self.options.wal.is_some() && writer.storage() >= bucket_cell::layout::STORAGE_WAL;
        let state = writer.state();
        let cold_acked = state.last_commit.map_or(0, epoch_of);
        let layer = writer.layer();
        let taken = Some(TakenCell::of(head_now, &state, writer.chain()));
        let opening = Opening { state, layer, taken, cache, keys: keys.clone(), held: parts };
        let open_cell = Arc::new(blocking(|| recovering.open(options, opening))?);
        let local_epoch_before_replay = open_cell
            .last_commit()
            .map_err(|err| Failure::Local(Arc::new(err.context("reading local commit"))))?;

        // Initialize the 5-state `Record::wal` CAS controller and replay any un-uploaded commits
        // from this host's POSIX WAL ONLY when `<C>head.wal == Some(wal.id())` (board 16717).
        let wal_head = Arc::new(crate::posix_wal::WalHeadController::new(head_wal, cold_acked, 0));
        // OnceLock: initialized once when the cell opens.
        let _ = self.wal_head.set(wal_head.clone());

        let mut local_covered_by_wal = local_epoch_before_replay <= cold_acked;

        if let Some(wal) = &self.options.wal {
            let cell_id = writer.cell();
            if head_wal == Some(wal.id()) {
                let entries = wal.recovered_entries(cell_id);
                let ring_view = keys.of(cell_id.id);
                let mut reader = wal.recovered_reader();
                let mut max_wal_seq: u64 = 0;
                if let Some(reset_part) = wal.recovered_reset(cell_id) {
                    reader.verify_reset(&reset_part, &ring_view).await.map_err(|err| {
                        Failure::Local(Arc::new(err.into_anyhow().context(format!(
                            "authenticating POSIX WAL reset boundary (cell {cell_id})"
                        ))))
                    })?;
                    // Now that the cell's DEK has authenticated the Reset boundary, pre-reset
                    // segments strictly older than `reset_part.seg_seq` are safe to reclaim while
                    // `reset_part.seg_seq` remains pinned until cold catch-up (review 916 #5348,
                    // #5349).
                    wal.mark_reset_verified(cell_id, reset_part).await;
                    max_wal_seq = max_wal_seq.max(reset_part.commit_seq);
                }
                let mut authenticated_local_seqs: BTreeSet<u64> = BTreeSet::new();
                let mut applied_seq = local_epoch_before_replay.max(cold_acked);
                let mut replayed_end: u64 = 0;
                let mut replayed_count: usize = 0;
                for entry in entries {
                    max_wal_seq = max_wal_seq.max(entry.commit_seq);
                    if entry.commit_seq <= applied_seq {
                        // Authenticate recovered WAL entries covering already-local commits before
                        // treating them as proven WAL coverage (review 1038 #5679).
                        if entry.commit_seq > cold_acked
                            && entry.commit_seq <= local_epoch_before_replay
                        {
                            let auth_ok = if entry.streamed {
                                let mut ok = !entry.parts.is_empty();
                                for part in &entry.parts {
                                    if reader.decrypt_stream_part(part, &ring_view).await.is_err() {
                                        ok = false;
                                        break;
                                    }
                                }
                                ok
                            } else {
                                reader.decrypt_entry(&entry, &ring_view).await.is_ok()
                            };
                            if auth_ok {
                                authenticated_local_seqs.insert(entry.commit_seq);
                            }
                        }
                        continue;
                    }
                    replayed_end = Self::replay_single_wal_entry(
                        &mut reader,
                        &ring_view,
                        cell_id,
                        &open_cell,
                        &entry,
                    )
                    .await?;
                    applied_seq = applied_seq.max(entry.commit_seq);
                    replayed_count += 1;
                }
                if replayed_count > 0 {
                    log::info!(
                        "cladefs: replayed {replayed_count} POSIX WAL commit(s) for cell \
                         {cell_id} (local_epoch={replayed_end}, wal_seq={max_wal_seq})"
                    );
                }
                local_covered_by_wal = local_epoch_before_replay <= cold_acked
                    || (cold_acked.saturating_add(1)..=local_epoch_before_replay)
                        .all(|seq| authenticated_local_seqs.contains(&seq));
                let final_local_epoch = open_cell
                    .last_commit()
                    .map_err(|err| Failure::Local(Arc::new(err.context("reading local commit"))))?;
                let pending_through = replayed_end.max(final_local_epoch);
                // Carry authenticated WAL recovery coverage forward in local epoch coordinates so
                // post-recovery `make_wal_durable` barriers certify already-durable recovered
                // commits without waiting for a new capture (review 1038 #5679).
                let recovered_wal_synced = if local_covered_by_wal {
                    pending_through
                } else if replayed_end > local_epoch_before_replay {
                    replayed_end
                } else {
                    0
                };
                if recovered_wal_synced > cold_acked {
                    self.wal_synced_through
                        .fetch_max(recovered_wal_synced, std::sync::atomic::Ordering::AcqRel);
                    // When `<C>head.wal == Some(wal.id())` and every local commit through
                    // `pending_through` is authenticated on this WAL (no cold floor needed),
                    // `pending_through` is already WAL-durable immediately on open — even when
                    // `[wal].max_bytes` is full (review 1039 #5682).
                    if local_covered_by_wal {
                        self.wal_durable_through
                            .fetch_max(recovered_wal_synced, std::sync::atomic::Ordering::AcqRel);
                        open_cell.note_wal_durable(recovered_wal_synced);
                    }
                }
                if pending_through > cold_acked {
                    wal_head.note_replayed_through(pending_through);
                    if max_wal_seq > 0 {
                        *self.replayed_wal_map.lock().unwrap() =
                            Some((pending_through, max_wal_seq));
                    }
                    // Kick uploader immediately so local/replayed WAL commits upload to cold storage.
                    self.progress().wanted = true;
                    self.wake.notify_one();
                } else if self.options.wal_detach_idle.is_none()
                    && self.options.require_wal.is_none()
                    && !self.options.require_ordered_lineage
                    && is_wal
                {
                    // Cold storage already holds every recovered commit, and this opening keeps
                    // `Record::wal` attached while writable (board 17272, review 1117 #5849):
                    // release all older segments while preserving the latest entry/Reset sentinel
                    // on the WAL volume so `WalPresenceInvariant` holds across a crash before the
                    // next write.
                    let release_seq = cold_acked.min(max_wal_seq.saturating_sub(1));
                    if release_seq > 0 {
                        wal.release_cell_through(cell_id, release_seq).await;
                    }
                    if max_wal_seq > cold_acked {
                        // Preserve any verified Reset/sentinel seq above `cold_acked` (e.g. from a
                        // mid-stream crash before `StreamEnd`) so subsequent detach releases the
                        // pinned WAL segment cleanly (board 17272).
                        *self.replayed_wal_map.lock().unwrap() = Some((cold_acked, max_wal_seq));
                    }
                    wal_head.note_replayed_through(max_wal_seq.min(cold_acked));
                } else {
                    // Cold object storage already holds every commit from both LocalCell and this
                    // WAL: clear `Record::wal = None` immediately and release the WAL's segments
                    // while holding `DetachReleaseGuard` (review 1036 #5665).
                    match wal_head.maybe_detach_guard(&writer, &**bucket, cold_acked).await {
                        Ok(Some((_swapped, _detach_guard))) => {
                            let release_seq = cold_acked.max(max_wal_seq);
                            if release_seq > 0 {
                                wal.release_cell_through(cell_id, release_seq).await;
                            }
                            wal.discard_recovered_cell(cell_id).await;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            log::warn!(
                                "cladefs: clearing empty POSIX WAL marker for cell {cell_id}: {err}"
                            );
                        }
                    }
                }
            } else if head_wal.is_none()
                && let Some(origin_epoch) = matched_ordered_origin
                && wal.has_recovered(cell_id)
            {
                // `Fsync::Ordered` same-host crash recovery: `<C>head.wal` is always `None` on
                // `Ordered` cells, so replay strictly the contiguous prefix whose `head_epoch`
                // matches `origin_epoch` (proven by `head::ordered_matching_origin` on the exact
                // pre-take head replaced by `head::take`, including unbroken same-WAL recovery
                // lineage across a prior crash after `head::take`; review 1068 #5759), frame it
                // durably onto JBOD immediately, and discard the prior-epoch WAL entries so
                // double-crashes stay clean without cross-epoch maps.
                let entries = wal.recovered_entries(cell_id);
                let ring_view = keys.of(cell_id.id);
                let mut reader = wal.recovered_reader();
                let mut expected_seq = local_epoch_before_replay.max(cold_acked).saturating_add(1);
                let mut replayed_end: u64 = 0;
                let mut replayed_count: usize = 0;
                for entry in entries {
                    if entry.head_epoch != origin_epoch {
                        continue;
                    }
                    if entry.commit_seq < expected_seq {
                        continue;
                    }
                    if entry.commit_seq != expected_seq {
                        log::info!(
                            "cladefs: stopping Ordered POSIX WAL replay for {cell_id} at gap \
                             (expected {expected_seq}, saw {})",
                            entry.commit_seq
                        );
                        break;
                    }
                    replayed_end = Self::replay_single_wal_entry(
                        &mut reader,
                        &ring_view,
                        cell_id,
                        &open_cell,
                        &entry,
                    )
                    .await?;
                    expected_seq = expected_seq.saturating_add(1);
                    replayed_count += 1;
                }
                if replayed_count > 0 {
                    log::info!(
                        "cladefs: replayed {replayed_count} Ordered POSIX WAL commit(s) for cell \
                         {cell_id} (origin_epoch={origin_epoch}, local_epoch={replayed_end})"
                    );
                    // Persist replayed Ordered commits durably in a framed segment on JBOD before
                    // discarding prior-epoch WAL entries so a second crash before cold upload
                    // never loses them.
                    open_cell.set_wal_backed(false);
                    let _closed = open_cell.close_now().await.map_err(|err| {
                        Failure::Local(Arc::new(
                            err.context("framing replayed Ordered POSIX WAL commits"),
                        ))
                    })?;
                    let _flushed = open_cell.flush_framed().await.map_err(|err| {
                        Failure::Local(Arc::new(
                            err.context("retiring framed replayed Ordered POSIX WAL commits"),
                        ))
                    })?;
                    self.progress().wanted = true;
                    self.wake.notify_one();
                } else {
                    log::info!(
                        "cladefs: discarding stale Ordered POSIX WAL entries for cell {cell_id} \
                         (origin_epoch={origin_epoch})"
                    );
                }
                // For a temporary-staging cold drain (`require_ordered_lineage`), the local
                // staging directory is reaped on crash, so keep the WAL entries pinned until
                // cold upload succeeds (`drain_recovered_wal_cells` discards them right after
                // `wait_uploaded()`). When `replayed_count == 0`, cold storage already holds
                // every commit so discarding immediately is safe (review 1086).
                if replayed_count == 0 || !self.options.require_ordered_lineage {
                    wal.discard_cell_on_open(cell_id).await;
                }
            } else if head_wal.is_none() && wal.has_recovered(cell_id) {
                // `<C>head.wal == None` with no matching Ordered recovery lineage: entries on disk
                // were pre-CAS un-acked writes, stale entries superseded by `--force-drop-wal`, or
                // prior-epoch `Ordered` entries invalidated by a foreign takeover; discard safely
                // without replaying (`Wal.tla` `replayOnlyIfHeadMatches` / `orderedChecksHeadEpoch`,
                // review 916 #5351, review 1068 #5759).
                log::info!(
                    "cladefs: discarding stale POSIX WAL entries for cell {cell_id} (head.wal is \
                     None)"
                );
                wal.discard_cell_on_open(cell_id).await;
            }
        }

        if use_posix_wal {
            let post_replay_local = open_cell
                .last_commit()
                .map_err(|err| Failure::Local(Arc::new(err.context("reading local commit"))))?;
            if is_wal {
                // If local storage holds recovered commits that were never confirmed in this WAL,
                // require cold object storage to acknowledge them before certifying any later WAL
                // barrier (review 899 #5305).
                if post_replay_local > cold_acked && !local_covered_by_wal {
                    self.wal_cold_floor
                        .store(post_replay_local, std::sync::atomic::Ordering::Release);
                    self.progress().wanted = true;
                    self.wake.notify_one();
                }
                self.wal_active.store(true, std::sync::atomic::Ordering::Release);
            } else if post_replay_local > cold_acked {
                self.wal_synced_through
                    .fetch_max(post_replay_local, std::sync::atomic::Ordering::AcqRel);
            }
            self.uses_posix_wal.store(true, std::sync::atomic::Ordering::Release);
            open_cell.set_wal_backed(is_wal);
            open_cell.enable_wal_capture();
        }

        assert!(self.cell.set(open_cell).is_ok(), "an uploader opens its cell once");
        // Always register segment-written/durable notifications (not only when `upload_closed` is
        // true) so `waiting_for_framing` and `waiting_for_ack_framing` wake reliably when an
        // urgent/interval/shutdown close rotates a segment (review 255 #1388/#1391).
        self.cell().wake_on_segment_written(self.segment_ready.clone());
        self.hold_ring(&keys);
        self.token.set(placement).expect("an uploader's writers take one placement's token");
        self.took(&writer, placement);
        Ok(writer)
    }

    /// cladefs: the writer of a cell made here failed to create its head, or to hold it, `err`
    /// (board 16305): uploading stops, its commits waiting for uploads and its writer's waiters
    /// failing, as at [`Shared::fail`].
    fn unborn_failed(&self, err: Failure) {
        if let Some(cell) = self.cell.get() {
            log::error!("cladefs: making cell {}'s head: {err}", cell.description().cell);
        }
        let mut progress = self.progress();
        progress.failed.get_or_insert(err);
        drop(progress);
        self.unborn.store(false, std::sync::atomic::Ordering::Release);
        self.changed.notify(usize::MAX);
    }

    /// cladefs: the cell's writer, waiting for a cell made here to have one, once its head is
    /// created ([`Shared::start_root`], board 16305): none of a version's or a cell at a version;
    /// the failure, if its head's making failed.
    pub(crate) async fn born_writer(&self) -> Result<Option<Arc<Writer<B>>>, Failure> {
        loop {
            let listener = self.changed.listen();
            if let Some(writer) = self.writer() {
                return Ok(Some(writer));
            }
            // A failure ends the wait though the cell is still unborn: an aborted or panicked
            // uploader records one and notifies, leaving `unborn` set (review 720, #4445).
            if let Some(failed) = self.failed() {
                return Err(failed);
            }
            if !self.unborn.load(std::sync::atomic::Ordering::Acquire) {
                // `took` installs the writer before it clears `unborn`: read it again, or a writer
                // published between the two reads is taken for none (review 720, #4446).
                return match (self.writer(), self.failed()) {
                    (Some(writer), _) => Ok(Some(writer)),
                    (None, Some(failed)) => Err(failed),
                    (None, None) => Ok(None),
                };
            }
            listener.await;
        }
    }

    /// `writer` took the cell, with the fencing token `token`: the cell's commits are uploaded,
    /// its forks made, and what the cell's write-ahead log holds after them is the uploader's to
    /// upload.
    fn took(&self, writer: &Arc<Writer<B>>, token: u64) {
        *self.writer.lock().unwrap() = Some(writer.clone());
        self.unborn.store(false, std::sync::atomic::Ordering::Release);
        // madsim supplies the virtual clock through clock_gettime and gettimeofday.
        let taking = Taking { token, epoch: writer.epoch(), taken: SystemTime::now() };
        let mut progress = self.progress();
        (progress.next_sequence, progress.taking) = (writer.chain().next_sequence(), Some(taking));
        drop(progress);
        self.counted(writer, writer.state().last_commit);
    }

    /// cladefs: `writer`'s lazy open's first state counted ([`Writer::settle`]), unless the
    /// uploader is cut short first ([`Uploader::cut_short`]): `Err` then. A failure to count it
    /// is logged; its writer stopped.
    async fn settled_unless_cut(&self, writer: &Writer<B>) -> Result<(), ()> {
        let mut settling = std::pin::pin!(writer.settle());
        fail::fail_point!("upload::settling");
        loop {
            let mut woken = std::pin::pin!(self.wake.notified());
            woken.as_mut().enable();
            if self.progress().cut {
                return Err(());
            }
            match futures::future::select(settling.as_mut(), woken).await {
                futures::future::Either::Left((settled, _)) => {
                    if let Err(err) = settled {
                        log::warn!("cladefs: counting the first state of {}: {err}", writer.cell());
                    }
                    return Ok(());
                }
                futures::future::Either::Right(((), _)) => continue,
            }
        }
    }

    /// cladefs: what `writer` recovered, `recovered`, its last commit, told uploaded, once its
    /// taking counts: at once, but for a
    /// lazy open whose first state no GET counted yet (doc-33 Take step 5, review 738): the
    /// segments its take walked past the newest state's end may yet be lost to a take going on
    /// from a late state, until then.
    fn counted(&self, writer: &Writer<B>, recovered: Option<u64>) {
        if !writer.counted() {
            return;
        }
        if let Some(last) = recovered {
            self.progress().recorded_through(epoch_of(last));
        }
        self.changed.notify(usize::MAX);
    }

    /// cladefs: opens `cell`, whose head is `head`, as a copy of its version `id`,
    /// which the head must name (TASK-476): its state at the version, which never changes, as
    /// recovered, with its keys, under its KEK as read, taking it not. No taking: nothing the cell
    /// does goes to the bucket but its forks' heads. Fails if the version is named no more
    /// ([`Failure::VersionDropped`]).
    async fn version(
        &self,
        bucket: &Arc<B>,
        cell: CellId,
        head: Head,
        id: u64,
    ) -> Result<(Recovered, Arc<Ring>), Failure> {
        let (at_version, recovered, keys) =
            AtVersion::recover(bucket, cell, head, id, &self.keys).await?;
        assert!(self.at_version.set(at_version).is_ok(), "an uploader opens one version");
        Ok((recovered, keys))
    }

    /// Adds the segments of the cell's write-ahead log whose commits are durable to the writer, to
    /// be uploaded as they are, after those uploading (`in_flight`), as many as may upload at once
    /// with them: the rest stay in the cell, unread, until those are uploaded. If `close`, the
    /// cell closes its open segment first if fewer wait: for a commit waiting for its upload, a
    /// fork, the interval up, or the uploader stopping; for no other, as the commits no one waits
    /// for wait in it for those, rather than each go in a segment of its own (TASK-92.15).
    /// cladefs: if not `urgent`, the interval's, the open segment the guest is filling stays open
    /// for its next commit, up to `Options::filling_wait` (TASK-92.41).
    async fn gather(
        &self,
        writer: &Arc<Writer<B>>,
        in_flight: &mut InFlight,
        (close, urgent): (bool, bool),
    ) -> Result<Gathered, Failure> {
        // Restores any WAL segments taken from `cell` if a later step in `gather` fails (or is
        // cancelled) before handing them to `writer` (board 15015, review 245).
        struct UntakeOnDrop<'a, D: Dir> {
            cell: &'a LocalCell<D>,
            numbers: Vec<u64>,
        }
        impl<D: Dir> Drop for UntakeOnDrop<'_, D> {
            fn drop(&mut self) {
                if !self.numbers.is_empty() {
                    self.cell.untake_closed(&self.numbers);
                }
            }
        }

        failing!("upload::gather");
        let cell = self.cell();
        let mut untake = UntakeOnDrop { cell, numbers: Vec::new() };
        let room = in_flight.room();
        // What a waiter wants is durable; then closed, if fewer segments wait than may upload, and
        // what the closing closed durable too. Skip when nothing is pending so the uploader's
        // startup probe (`upload_closed = true`) does not immediately settle a freshly restored
        // fork's deferred durability (board 7420). If flushing a newer commit fails transiently,
        // still try taking any already-durable earlier WAL prefix first so uploads can release
        // local storage before retrying the flush (review 257 #1405).
        let mut flush_err: Option<Failure> = None;
        let pre_flush_res: Option<Result<(), anyhow::Error>> = if self.uses_posix_wal() {
            if cell.flush_requeued() || cell.has_unflushed_unprotected_closed_wal() {
                Some(cell.flush().await)
            } else if cell.has_unflushed_framed_wal() {
                Some(cell.flush_framed().await.map(|_| ()))
            } else {
                None
            }
        } else if cell.flush_pending() {
            Some(cell.flush().await)
        } else {
            None
        };
        if let Some(Err(err)) = pre_flush_res {
            if transient_resource(&err) || is_eio(&err) {
                flush_err = Some(err.into());
            } else {
                return Err(err.into());
            }
        } else if pre_flush_res.is_some() {
            self.release_ordered_wal_if_locally_durable().await;
        }
        // Take ready segments without blocking inside `wait_for_writings` so the uploader run loop
        // keeps polling in-flight uploads and acknowledgements while a background framer retries
        // transient disk errors (review 250 #1343, review 255 #1389).
        let crate::cell::ClosedForUpload {
            mut closed,
            mut waiting_for_background_framer,
            mut deferred_retry,
        } = cell.take_closed_or_pending(room).await?;
        if self.uses_posix_wal()
            && closed.is_empty()
            && !waiting_for_background_framer
            && !deferred_retry
            && flush_err.is_none()
            && cell.has_unflushed_framed_wal()
        {
            match cell.flush_framed().await {
                Ok(true) => {
                    self.release_ordered_wal_if_locally_durable().await;
                    let next = cell.take_closed_or_pending(room).await?;
                    closed = next.closed;
                    waiting_for_background_framer = next.waiting_for_background_framer;
                    deferred_retry = next.deferred_retry;
                }
                Ok(false) => {}
                Err(err) if transient_resource(&err) || is_eio(&err) => {
                    flush_err = Some(err.into());
                }
                Err(err) => return Err(err.into()),
            }
        }
        if let Some(err) = flush_err {
            if closed.is_empty() {
                return Err(err);
            }
            log::warn!(
                "cladefs: deferring flush error for cell {} while uploading {} already-durable \
                 WAL segment(s): {err}",
                cell.description().cell,
                closed.len()
            );
            deferred_retry = true;
        }
        untake.numbers.extend(closed.iter().map(|seg| seg.number));
        let mut closing =
            close && closed.len() < room && !waiting_for_background_framer && !deferred_retry;
        if closing {
            let waited = {
                let progress = self.progress();
                // A clock gone back: nothing waited yet.
                let oldest = progress.seen.front().and_then(|(_, seen)| seen.elapsed().ok());
                oldest.is_some_and(|waited| waited >= self.options.filling_wait)
            };
            // cladefs: kick closing the open segment without blocking on its background framer
            // (TASK-384, review 250 #1343). If we already hold a ready WAL prefix and rotating
            // the open segment fails with a transient OS error (e.g. ENOSPC creating the next
            // raw segment), keep and submit the ready prefix rather than unwinding it so older
            // segments can upload and free local storage (review 256 #1400).
            let rotated = async {
                let closed_now = match urgent || waited {
                    true => {
                        let _closed: bool = cell.start_close_for_upload(false).await?;
                        true
                    }
                    false => cell.start_close_for_upload(true).await?,
                };
                if self.uses_posix_wal() {
                    if cell.has_unflushed_unprotected_closed_wal() {
                        cell.flush().await?;
                        self.release_ordered_wal_if_locally_durable().await;
                    } else if closed_now && cell.has_unflushed_framed_wal() {
                        cell.flush_framed().await?;
                        self.release_ordered_wal_if_locally_durable().await;
                    }
                } else {
                    cell.flush().await?;
                }
                let mut more_ready = cell.take_closed_or_pending(room - closed.len()).await?;
                if self.uses_posix_wal()
                    && more_ready.closed.is_empty()
                    && !more_ready.waiting_for_background_framer
                    && !more_ready.deferred_retry
                {
                    if cell.has_unflushed_framed_wal() && cell.flush_framed().await? {
                        self.release_ordered_wal_if_locally_durable().await;
                        more_ready = cell.take_closed_or_pending(room - closed.len()).await?;
                    } else if cell.has_unflushed_unprotected_closed_wal() {
                        cell.flush().await?;
                        self.release_ordered_wal_if_locally_durable().await;
                        more_ready = cell.take_closed_or_pending(room - closed.len()).await?;
                    }
                }
                Ok::<_, anyhow::Error>((closed_now, more_ready))
            }
            .await;
            match rotated {
                Ok((closed_now, more_ready)) => {
                    closing = closed_now;
                    untake.numbers.extend(more_ready.closed.iter().map(|seg| seg.number));
                    closed.extend(more_ready.closed);
                    waiting_for_background_framer = more_ready.waiting_for_background_framer;
                    deferred_retry |= more_ready.deferred_retry;
                }
                Err(err) if !closed.is_empty() && (transient_resource(&err) || is_eio(&err)) => {
                    log::warn!(
                        "cladefs: deferring segment rotation for cell {} while uploading {} \
                         ready WAL segment(s): {err:#}",
                        cell.description().cell,
                        closed.len()
                    );
                    closing = false;
                    deferred_retry = true;
                }
                Err(err) => return Err(err.into()),
            }
        }
        // Complete all fallible local file sizing before mutating `writer`'s segment chain so a
        // transient local error never leaves a half-admitted prefix in `writer` (review 245).
        let data = closed.iter().map(|closed| closed.data_len).sum();
        let mut prepared = Vec::with_capacity(closed.len());
        for closed in closed {
            let (number, tag) = (closed.number, closed.tag());
            let continues = closed.footer.contents.continued.is_some();
            let frees = !closed.footer.contents.frees.is_empty();
            // cladefs: what reads its files, on a blocking thread, as `blocking` gives (board
            // 2944).
            let (own, size) = blocking(|| -> Result<_, Failure> {
                let own = closed
                    .own
                    .iter()
                    .map(|own| {
                        let reader = own.clone();
                        let body = Body::new(own.size, move || blocking(|| reader.bytes()));
                        Ok((own.key.clone(), body))
                    })
                    .collect::<Result<_, Failure>>()?;
                let size = closed.file.size().map_err(|err| Failure::local(err, "a segment"))?;
                Ok((own, size))
            })?;
            let (footer, data_len) = (closed.footer.clone(), closed.data_len);
            let closed = Arc::new(closed);
            let body = Body::new(size, move || blocking(|| closed.bytes()));
            prepared.push((
                Objects { footer, segment: body, own, data_len },
                number,
                tag,
                continues,
                frees,
            ));
        }
        // All fallible local work succeeded; hand segments to `writer` and disarm rollback.
        untake.numbers.clear();
        let mut segments = Vec::with_capacity(prepared.len());
        let mut freed = None;
        for (objects, number, tag, continues, frees) in prepared {
            let segment = writer.add_segment(objects)?;
            if frees {
                freed = Some(segment);
            }
            segments.push(Uploading { segment, number, tag, continues });
        }
        let took = !segments.is_empty();
        in_flight.upload(writer, segments);
        Ok(Gathered {
            took,
            data,
            closed: closing,
            freed,
            waiting_for_framing: waiting_for_background_framer,
            deferred_retry,
        })
    }

    /// Acknowledges what the writer has uploaded: the commits of the segments it acknowledges are
    /// uploaded, and the cell's segments leave it, read in the bucket, into the host's cache if
    /// it has one (TASK-165.8); then the forks they name are made, with a checkpoint at them, which
    /// their children's recovery starts from.
    async fn acknowledged(
        &self,
        through: Option<u64>,
        in_flight: &mut InFlight,
        retry_waiting: bool,
    ) -> Result<(usize, AckOutcome), Failure> {
        failing!("upload::acknowledged");
        let acked = in_flight.acknowledged(through);
        let count = acked.len();
        // Record cold-head acknowledgement immediately once the cold head CAS succeeds so local
        // version reporting matches the bucket head even if local WAL acknowledgement later fails
        // (board 15110). The commits' upload waiters are told now too, not after the record on the
        // cell's disk below, which a loaded host's disk held for seconds (board 16616).
        if let Some(last_epoch) = acked.last().map(|segment| segment.epoch()) {
            self.progress().head_acknowledged_through(last_epoch);
            self.changed.notify(usize::MAX);
        }
        in_flight.acknowledging.extend(acked);
        if retry_waiting {
            return Ok((count, AckOutcome::Done));
        }
        let outcome = self.acknowledge_pending(in_flight).await?;
        Ok((count, outcome))
    }

    /// cladefs: has the cell record the segments the writer acknowledged, in order, which leave it
    /// then, and counts their commits uploaded: as many as its disk lets it, the rest kept for the
    /// next pass, as a full disk fails the record of an acknowledgement, which leaves the one
    /// before it whole (`wal::StartFile`), and the cell goes on; any other failure is the
    /// uploader's (TASK-539.12). Before, the cell failed for it. A disk failing otherwise (EIO) is
    /// no full one: tried again for ever, it left every wait on an upload hanging (board 5359).
    /// Non-blocking when a background framer/syncer has not yet finished local durability for the
    /// segments, so the uploader keeps polling other in-flight uploads (review 255 #1391).
    async fn acknowledge_pending(&self, in_flight: &mut InFlight) -> Result<AckOutcome, Failure> {
        if in_flight.acknowledging.is_empty() {
            return Ok(AckOutcome::Done);
        }
        let numbers: Vec<u64> =
            in_flight.acknowledging.iter().map(|segment| segment.number).collect();
        let (epoch, worker_running) = match self.cell().try_acknowledged_batch(&numbers).await {
            Ok((0, worker_running)) => {
                return Ok(if worker_running {
                    AckOutcome::WaitingForFraming
                } else {
                    AckOutcome::RetryLater
                });
            }
            Ok((done, worker_running)) => {
                in_flight.acknowledging_failed = false;
                in_flight.acknowledging_eio_attempts = 0;
                let epoch = in_flight.acknowledging.drain(..done).last().map(|seg| seg.epoch());
                (epoch, worker_running)
            }
            Err(err) if transient_resource(&err) => {
                if !std::mem::replace(&mut in_flight.acknowledging_failed, true) {
                    log::warn!(
                        "cladefs: cell {} records no acknowledgement for now, tried again \
                         each pass: {err:#}",
                        self.cell().description().cell
                    );
                }
                return Ok(AckOutcome::RetryLater);
            }
            Err(err)
                if is_eio(&err) && in_flight.acknowledging_eio_attempts < MAX_LOCAL_EIO_RETRIES =>
            {
                in_flight.acknowledging_eio_attempts += 1;
                if !std::mem::replace(&mut in_flight.acknowledging_failed, true) {
                    log::warn!(
                        "cladefs: cell {} records no acknowledgement on transient EIO, \
                         retrying: {err:#}",
                        self.cell().description().cell
                    );
                }
                return Ok(AckOutcome::RetryLater);
            }
            Err(err) => return Err(err.into()),
        };
        let still_waiting = !in_flight.acknowledging.is_empty();
        if let Some(epoch) = epoch {
            failing!("upload::released");
            self.progress().recorded_through(epoch);
            self.changed.notify(usize::MAX);
        }
        Ok(if !still_waiting {
            AckOutcome::Done
        } else if worker_running {
            AckOutcome::WaitingForFraming
        } else {
            // Caller-thread framing deferred the remaining suffix with no background worker
            // running: arm `ack_retry_wait` so it retries automatically (review 257 #1408).
            AckOutcome::RetryLater
        })
    }
}

/// Outcome of attempting to record bucket-acknowledged segments locally (`acknowledge_pending`,
/// review 255 #1391).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckOutcome {
    /// All pending acknowledgements were recorded (or none were pending).
    Done,
    /// A background framer/syncer thread is still making a segment locally durable; wake on
    /// `segment_ready`.
    WaitingForFraming,
    /// Local WAL start-file update failed with a transient OS error; retry after backoff.
    RetryLater,
}

/// Raises a freshly created `held` head until it carries at least the current value of `token`,
/// retrying if `token` advances while `lifecycle::raise_token` is in flight (boards 16432, 16433).
async fn made_at_token<B: bucket_cell::Bucket>(
    bucket: &Arc<B>,
    cell: CellId,
    mut held: head::Held,
    token: &std::sync::atomic::AtomicU64,
) -> Result<head::Held, Failure> {
    loop {
        let desired = token.load(std::sync::atomic::Ordering::Acquire);
        if held.head.token >= desired {
            return Ok(held);
        }
        held = lifecycle::raise_token(&**bucket, cell, held, desired).await?;
    }
}

/// Raises `cell`'s bucket head to at least `desired` using `lifecycle::place_token` (which fences
/// lower-token holders instead of failing with `Fenced`), looping if `desired` advances while a
/// CAS is in flight (boards 16432, 16433, review 859 findings 5027, 5028).
async fn place_to_desired<B: bucket_cell::Bucket>(
    bucket: &Arc<B>,
    cell: CellId,
    mut hint: Option<head::Held>,
    desired: &std::sync::atomic::AtomicU64,
) -> Result<(head::Held, bool), bucket_cell::Error> {
    let mut same_holder = hint.is_some();
    loop {
        let target = desired.load(std::sync::atomic::Ordering::Acquire);
        if let Some(ref held) = hint
            && held.head.token >= target
        {
            return Ok((hint.take().unwrap(), same_holder));
        }
        let (held, kept_same) =
            lifecycle::place_token(&**bucket, cell, hint.take(), target).await?;
        same_holder = same_holder && kept_same;
        if held.head.token >= desired.load(std::sync::atomic::Ordering::Acquire) {
            return Ok((held, same_holder));
        }
        hint = same_holder.then_some(held);
    }
}

/// Builds a [`crate::takings::Raiser`] that captures a `Weak<crate::Host>` (avoiding any
/// `Host -> Takings -> Raiser -> Host` reference cycle; review 859 finding 5029) and spawns a
/// `MakingCounted`-tracked task raising `held` to `desired` via `lifecycle::place_token` with
/// backoff on transient errors (boards 16432, 16433, review 859 findings 5028, 5029).
fn make_raiser<B: bucket_cell::Bucket + 'static>(
    host: Option<Arc<crate::Host>>,
    bucket: Arc<B>,
    spawn: Spawn,
    key: crate::takings::Key,
) -> Option<crate::takings::Raiser> {
    let weak_host = Arc::downgrade(&host?);
    fn build<B: bucket_cell::Bucket + 'static>(
        weak_host: std::sync::Weak<crate::Host>,
        bucket: Arc<B>,
        spawn: Spawn,
        key: crate::takings::Key,
    ) -> crate::takings::Raiser {
        Arc::new(
            move |held: head::Held,
                  desired: Arc<std::sync::atomic::AtomicU64>,
                  unuploaded: bool| {
                let Some(host) = weak_host.upgrade() else { return };
                let counted = crate::takings::Takings::making(&host);
                let spawner = Arc::clone(&spawn);
                let (weak_host, bucket, spawn, key) =
                    (weak_host.clone(), Arc::clone(&bucket), Arc::clone(&spawn), key.clone());
                let task = async move {
                    let _counted = counted;
                    let mut hint = Some(held);
                    let mut failures = 0u32;
                    loop {
                        match place_to_desired(&bucket, key.0, hint.take(), &desired).await {
                            Ok((raised, same_holder)) => {
                                failures = 0;
                                let next_raiser = same_holder.then(|| {
                                    build(
                                        weak_host.clone(),
                                        Arc::clone(&bucket),
                                        Arc::clone(&spawn),
                                        key.clone(),
                                    )
                                });
                                match host.takings.finish_raise(
                                    &key,
                                    &desired,
                                    Ok((raised, same_holder)),
                                    next_raiser,
                                    unuploaded,
                                ) {
                                    Some(more) => hint = more,
                                    None => return,
                                }
                            }
                            Err(bucket_cell::Error::Deleted | bucket_cell::Error::NoCell) => {
                                // Terminal bucket outcome: clear `Left::Raising` and wake waiters;
                                // `finish_raise(..., Err(()))` always returns `None`.
                                let _ = host.takings.finish_raise(
                                    &key,
                                    &desired,
                                    Err(()),
                                    None,
                                    unuploaded,
                                );
                                return;
                            }
                            Err(err) => {
                                if !host.takings.still_raising(&key, &desired) {
                                    return;
                                }
                                failures = failures.saturating_add(1);
                                log::warn!(
                                    "cladefs: raising placement token for cell {} failed \
                                     (attempt {failures}): {err}; retrying",
                                    key.0
                                );
                                bucket.pause(failures).await;
                            }
                        }
                    }
                };
                spawner(task.boxed());
            },
        )
    }
    Some(build(weak_host, bucket, spawn, key))
}

/// Synchronously ensures `cell`'s bucket head carries at least `token` before `PlaceCell`
/// acknowledges success (doc-33, boards 16432, 16433, review 859 findings 5027, 5028):
/// - If unborn at `>= token` or cached taking at `>= token`: returns `Ok(())` with 0 bucket RTTs.
/// - If unborn below `token`: bumps `unborn.token`, awaits `making`, settles, and raises if needed.
/// - If cached taking below `token` or absent from `Takings` (after restart/eviction): executes
///   `lifecycle::place_token` synchronously before returning `Ok(())`, fencing any lower-token
///   holder and propagating bucket failures rather than acknowledging an ineffective fence.
pub async fn place_cell_on<B: bucket_cell::Bucket + 'static>(
    host: &Arc<crate::Host>,
    bucket: &Arc<B>,
    cell: CellId,
    bucket_url: Option<&str>,
    token: u64,
) -> Result<(), Failure> {
    use crate::takings::PlaceStep;

    struct AbortSyncRaise {
        host: Arc<crate::Host>,
        key: crate::takings::Key,
        desired: Arc<std::sync::atomic::AtomicU64>,
        unuploaded: bool,
        armed: bool,
    }
    impl Drop for AbortSyncRaise {
        fn drop(&mut self) {
            if self.armed {
                // Request cancelled mid-raise: clear `Left::Raising` and wake waiting callers;
                // `finish_raise(..., Err(()))` always returns `None`.
                let _ = self.host.takings.finish_raise(
                    &self.key,
                    &self.desired,
                    Err(()),
                    None,
                    self.unuploaded,
                );
            }
        }
    }

    loop {
        match host.takings.place_sync_step(cell, bucket_url, token) {
            PlaceStep::Done => return Ok(()),
            PlaceStep::SettleUnborn(key) => {
                host.takings.settle(key);
            }
            PlaceStep::AwaitMaking { key, making } => {
                // `settle` and the next loop iteration inspect the bucket outcome directly,
                // fencing any landed head even if `making` resolved with an error.
                let _ = making.await;
                host.takings.settle(key);
            }
            PlaceStep::WaitRaising(listener) => {
                listener.await;
            }
            PlaceStep::RaiseDirect => {
                match lifecycle::place_token(&**bucket, cell, None, token).await {
                    Ok(_) => return Ok(()),
                    Err(err) => return Err(Failure::Bucket(err)),
                }
            }
            PlaceStep::RaiseNow { key, desired, mut hint, raiser, unuploaded } => {
                let mut abort = AbortSyncRaise {
                    host: Arc::clone(host),
                    key: key.clone(),
                    desired: Arc::clone(&desired),
                    unuploaded,
                    armed: true,
                };
                loop {
                    match place_to_desired(bucket, cell, hint.take(), &desired).await {
                        Ok((raised, same_holder)) => {
                            let next_raiser = same_holder.then(|| raiser.clone()).flatten();
                            match host.takings.finish_raise(
                                &key,
                                &desired,
                                Ok((raised, same_holder)),
                                next_raiser,
                                unuploaded,
                            ) {
                                Some(more) => hint = more,
                                None => {
                                    abort.armed = false;
                                    return Ok(());
                                }
                            }
                        }
                        Err(err) => {
                            // Propagate every bucket error — including `NoCell`, because a host
                            // without an active in-process `Left::Unborn` entry cannot fence an
                            // outstanding pre-crash head create (review 866 finding 5092). Clear
                            // `Left::Raising` and wake waiters (`finish_raise(..., Err(()))`
                            // always returns `None`).
                            let _ = host.takings.finish_raise(
                                &key,
                                &desired,
                                Err(()),
                                None,
                                unuploaded,
                            );
                            abort.armed = false;
                            return Err(Failure::Bucket(err));
                        }
                    }
                }
            }
        }
    }
}
/// cladefs: whether `cell`'s record, read again by a GET now, is still the object `read` read, no
/// write of it since: a take, a deletion or a shred (doc-33, Trusting a state).
async fn unchanged_since<B: bucket_cell::Bucket>(
    bucket: &B,
    cell: CellId,
    read: &head::Read,
) -> Result<bool, bucket_cell::Error> {
    let again = bucket_cell::bucket::get(bucket, &layout::head(cell)).await?;
    Ok(again.is_some_and(|again| Some(&again.meta.version) == read.version()))
}

/// What an opening of the cell of `cell` reads first (TASK-165.11, board 6020): its head, which
/// the taking goes on from and its recovery starts from. A fork of a version whose restore never
/// finished (still `Forking`, not deleted) is refused as no cell ([`bucket_cell::Error::NoCell`]):
/// its caller retries with a fresh child ID instead of resuming in place.
async fn first_read<B: bucket_cell::Bucket>(
    bucket: &B,
    cell: CellId,
    initial_head: Option<head::Read>,
) -> Result<head::Read, Failure> {
    let read = match initial_head {
        Some(read) => read,
        None => head::read(bucket, cell).await?,
    };
    if read.head()?.is_some_and(|head| !head.deleted() && head.forking().is_some()) {
        return Err(bucket_cell::Error::NoCell.into());
    }
    Ok(read)
}

/// cladefs: how an uploader's cell opened ([`Shared::start`], board 16305).
enum Started<B: bucket_cell::Bucket> {
    /// With its writer, which holds its head; none for a version's.
    Writer(Option<Arc<Writer<B>>>),
    /// Before its head was made, a cell made here: what makes it, in the background, which
    /// uploading waits for.
    Making(Arc<Unborn>),
}

/// What a gather did ([`Shared::gather`]).
struct Gathered {
    /// Whether it took segments the cell closed: the cell may have closed more meanwhile.
    took: bool,
    /// cladefs: the bytes of data of the segments it took ([`relocations::Credit`]).
    data: u64,
    /// Whether it closed the cell's open segment, as asked: what was committed before is in the
    /// segments the cell closed, taken, or to be taken next.
    closed: bool,
    /// cladefs: the newest segment taken that freed extents, by its number in the cell, which
    /// `cladefs-gc` reclaims once a checkpoint covers it (hotbed question 535, board 13938).
    freed: Option<u64>,
    /// Whether an untaken durable WAL segment is still being framed in the background and will
    /// notify `segment_ready` when its framed file is ready (or fails) (review 250 #1343).
    waiting_for_framing: bool,
    /// Whether caller-thread framing deferred a transient error with no background framer running
    /// and needs a timer-driven retry even if a ready prefix was admitted (review 255 #1389).
    deferred_retry: bool,
}

/// A segment uploading: its number in the cell, and in the open cell; the tag of the open cell's
/// commit it ends with; and whether a commit continues past it into the next segment.
struct Uploading {
    segment: u64,
    number: u64,
    tag: u64,
    continues: bool,
}

impl Uploading {
    /// The cell's epoch of the commit it ends with.
    fn epoch(&self) -> u64 {
        epoch_of(self.tag)
    }
}

/// cladefs: a relocation round under way, its task's, as it ends ([`Shared::relocating`]).
type Round = futures::channel::oneshot::Receiver<anyhow::Result<crate::Relocated>>;

/// cladefs: what the uploader's run waits on that happened first.
/// Queued, in-flight, and held background version drops ([`Uploader::drop_versions_background`],
/// [`Uploader::hold_scratch_version`], boards 16542, 16541, review 850 #4983, review 897 #5259).
#[derive(Default)]
struct PendingDrops {
    queued: BTreeSet<u64>,
    in_flight: BTreeSet<u64>,
    /// Scratch version IDs pinned by in-flight local live forks whose `fork_claimed` protocol has
    /// not yet returned, ref-counted so each [`ScratchVersionHold`] drops cleanly into `queued`.
    held: BTreeMap<u64, usize>,
    /// Scratch version IDs actively being dropped synchronously by
    /// [`Uploader::drop_held_scratch_version`] after a pre-fork failure so retention and clean
    /// shutdown wait for the undo drop to complete (review 902 #5307).
    sync_dropping: BTreeMap<u64, usize>,
    closed: bool,
}

enum Happened {
    /// An in-flight upload finished (in any order, avoiding head-of-line blocking).
    Uploaded(Result<(), bucket_cell::Error>),
    /// cladefs: the relocation round under way, given what it was allowed, is done: how it ended.
    Relocated(u64, anyhow::Result<crate::Relocated>),
    /// The head acknowledgement under way finished, through the segment it returns.
    Acknowledged(Result<Option<u64>, bucket_cell::Error>),
    /// The background checkpoint upload finished.
    Checkpointed,
    /// A background periodic layout-39 state write finished (board 16672).
    StateWritten(Result<(), bucket_cell::Error>),
    /// A batch of background scratch-version drops finished (board 16542).
    Dropped(Result<(), Failure>),
    /// A background POSIX WAL head-detach CAS finished (board 16717).
    WalDetached(Result<Option<(bool, crate::posix_wal::DetachReleaseGuard)>, bucket_cell::Error>),
    /// The idle grace window before background POSIX WAL head detachment elapsed.
    WalDetachDue,
    /// The head-swap coalescing window elapsed (hotbed question 535).
    AckDue,
    /// Backoff after a transient local error recording acknowledgements elapsed (board 15015,
    /// review 245).
    AckRetry,
    /// Backoff after a transient local error in `gather` elapsed (board 15015, review 245).
    GatherRetry,
    /// Backoff after a recoverable background version-drop failure elapsed (board 16779).
    DropRetry,
    /// A closed segment finished framing and is ready to upload without closing the open segment.
    SegmentReady,
    /// The uploader was explicitly woken (`ask`, `stop`, `urge`, etc.).
    Woken,
    /// The open-segment close interval elapsed.
    Interval,
}

/// The segments uploading, in order, and the unordered futures of their uploads: completions
/// refill slots immediately without head-of-line blocking, while acknowledgements still advance
/// strictly through the longest contiguous uploaded prefix ending on a complete commit.
#[derive(Default)]
struct InFlight {
    segments: VecDeque<Uploading>,
    uploads: FuturesUnordered<BoxFuture<'static, Result<u64, bucket_cell::Error>>>,
    /// Segment numbers (in `Writer`'s numbering) whose PUTs finished and await head swap.
    uploaded: BTreeSet<u64>,
    /// cladefs: the segments the writer acknowledged that the cell hasn't yet, its last try at
    /// recording it failing on its disk, as a full one fails it: tried again at each pass
    /// ([`Shared::acknowledge_pending`], TASK-539.12).
    acknowledging: VecDeque<Uploading>,
    /// cladefs: whether the cell's last try failed so: said once until one succeeds.
    acknowledging_failed: bool,
    /// Bounded retry count for transient EIO recording acknowledgements (board 15015, board 5359).
    acknowledging_eio_attempts: u32,
}

impl InFlight {
    /// Uploads `segments`, which `writer` took, after those uploading.
    fn upload<B: bucket_cell::Bucket>(
        &mut self,
        writer: &Arc<Writer<B>>,
        segments: Vec<Uploading>,
    ) {
        for uploading in segments {
            let (writer, segment) = (writer.clone(), uploading.segment);
            self.uploads
                .push(async move { writer.upload(segment).await.map(|()| segment) }.boxed());
            self.segments.push_back(uploading);
        }
    }

    /// Polls for any finished upload, recording its segment number on completion.
    fn poll_next(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<(), bucket_cell::Error>>> {
        match self.uploads.poll_next_unpin(cx) {
            Poll::Ready(Some(Ok(segment))) => {
                self.uploaded.insert(segment);
                Poll::Ready(Some(Ok(())))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Whether a contiguous prefix of `segments` has finished uploading and ends on at least one
    /// complete (non-continued) commit, matching `Writer::naming`.
    fn ready_to_ack(&self) -> bool {
        self.segments
            .iter()
            .take_while(|segment| self.uploaded.contains(&segment.segment))
            .any(|segment| !segment.continues)
    }

    /// The segments the writer acknowledged, `through` the last, which upload no more.
    fn acknowledged(&mut self, through: Option<u64>) -> Vec<Uploading> {
        let taken =
            |uploading: &&Uploading| through.is_some_and(|through| uploading.segment <= through);
        let count = self.segments.iter().take_while(taken).count();
        let acked: Vec<Uploading> = self.segments.drain(..count).collect();
        for segment in &acked {
            self.uploaded.remove(&segment.segment);
        }
        acked
    }

    /// How many segments are still unacknowledged (both active PUTs and completed PUTs waiting
    /// behind an earlier segment or head acknowledgement).
    fn unacknowledged_len(&self) -> usize {
        self.segments.len()
    }

    /// Remaining upload slots respecting both active PUT concurrency ([`IN_FLIGHT`]) and total
    /// unacknowledged segment metadata ([`MAX_UNACKNOWLEDGED_SEGMENTS`], board 17272).
    ///
    /// When every tracked segment in `self.segments` is part of an unfinished continued commit
    /// (`continues == true`), `Writer::acknowledge` cannot retire any prefix until the commit's
    /// final non-continuing segment uploads; allow `put_room` so commits spanning more than
    /// `MAX_UNACKNOWLEDGED_SEGMENTS` segments never deadlock (review 1117 #5850).
    fn room(&self) -> usize {
        let put_room = IN_FLIGHT.saturating_sub(self.uploads.len());
        if put_room == 0 {
            return 0;
        }
        if !self.segments.is_empty() && self.segments.iter().all(|seg| seg.continues) {
            return put_room;
        }
        put_room.min(MAX_UNACKNOWLEDGED_SEGMENTS.saturating_sub(self.segments.len()))
    }

    fn is_empty(&self) -> bool {
        self.uploads.is_empty()
    }
}

/// Backoff between uploader retries on transient local OS errors (`gather` / `acknowledge_pending`,
/// board 15015).
const LOCAL_RETRY_BACKOFF: Duration = Duration::from_millis(50);

/// Maximum retries on local `EIO` in the uploader before failing permanently so a dead disk never
/// hangs `uploader.uploaded()` forever (board 5359) while brief `EIO` hiccups recover (board 15015,
/// hotbed question 666).
const MAX_LOCAL_EIO_RETRIES: u32 = 20;

/// cladefs: whether `err` is a transient host resource shortage (`ENOSPC`, `EDQUOT`, `EMFILE`,
/// `ENFILE`, `ENOMEM`, `ENOBUFS`, `EAGAIN`), which passes once disk room or descriptors free up
/// (board 5359, board 15015).
fn transient_resource(err: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    err.chain().filter_map(|cause| cause.downcast_ref::<std::io::Error>()).any(|io| {
        matches!(io.kind(), StorageFull | QuotaExceeded)
            || matches!(
                io.raw_os_error(),
                Some(
                    libc::ENOSPC
                        | libc::EDQUOT
                        | libc::EMFILE
                        | libc::ENFILE
                        | libc::ENOMEM
                        | libc::ENOBUFS
                        | libc::EAGAIN
                )
            )
    })
}

/// cladefs: whether `err` is a host `EIO` (retried with a bounded budget in the uploader so brief
/// I/O hiccups recover while permanent disk failure still fails waiters; board 5359, board 15015).
fn is_eio(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.raw_os_error() == Some(libc::EIO))
}

#[cfg(test)]
mod in_flight_window_tests {
    use super::*;

    #[test]
    fn in_flight_room_bounds_stalled_ack_but_allows_giant_continued_commit() {
        // Case 1: stalled non-continuing segment at head caps total unacknowledged metadata at
        // `MAX_UNACKNOWLEDGED_SEGMENTS` even when `uploads` has spare slots.
        let mut st = InFlight::default();
        for seg in 0..MAX_UNACKNOWLEDGED_SEGMENTS as u64 {
            st.segments.push_back(Uploading {
                segment: seg,
                number: seg,
                tag: seg,
                continues: false,
            });
        }
        assert_eq!(st.room(), 0);
        let _ = st.acknowledged(Some(0));
        assert_eq!(st.room(), 1);

        // Case 2: a single giant commit spanning > `MAX_UNACKNOWLEDGED_SEGMENTS` continuing
        // segments must still admit the final segment so `ready_to_ack()` can become true
        // (review 1117 #5850).
        let mut giant = InFlight::default();
        for seg in 0..(MAX_UNACKNOWLEDGED_SEGMENTS as u64 + 5) {
            giant.segments.push_back(Uploading {
                segment: seg,
                number: seg,
                tag: seg,
                continues: true,
            });
        }
        assert_eq!(giant.room(), IN_FLIGHT);
    }
}
