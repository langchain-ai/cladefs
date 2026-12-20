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

use crate::takings::Kept;
use crate::{Dir, DirHold, HeldParts, LocalCell, Opening, Recovering, relocations};
use bucket_cell::cache::Cache;
use bucket_cell::fetch::Budget;
use bucket_cell::keys::{self, CellKeys, Ring, RingHold};
use bucket_cell::layout::{self, CellId, Chain, Child, Head, Keys as _, Origin, epoch_of};
use bucket_cell::mirror::Mirrored;
#[cfg(test)]
use bucket_cell::object_bucket::ObjectBucket;
use bucket_cell::object_bucket::RoutedBucket;
use bucket_cell::wal::TakenCell;
use bucket_cell::{Bucket as _, Recovered, Writer, head, lifecycle};
use event_listener::Event;
use futures::StreamExt as _;
use futures::future::{BoxFuture, FutureExt as _};
use futures::stream::FuturesUnordered;
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use std::time::{Duration, SystemTime};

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

#[cfg(test)]
mod encrypted;
mod open;
mod runtime;
#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests;
mod version;
mod wal_attach;

use open::{Cancel, EphemeralKeys};
use version::AtVersion;

#[cfg(any(test, feature = "testing"))]
pub use open::encode_ephemeral_keys_for_test;
pub use open::{
    First, Forked, InspectedDurability, create_standalone_ephemeral, ephemeral_promote_keys,
    inspect_cancellable, inspect_cancellable_on, inspect_for_read_on, open,
    open_ephemeral_cancellable, open_ephemeral_ring, open_first_cancellable, open_with_head,
    open_with_head_cancellable, promote_take_writer,
};
#[cfg(test)]
pub(crate) use open::{golden_keys, keys_fingerprint, keys_said};
pub(crate) use runtime::BucketRuntime;
pub use runtime::{
    MAX_DEFAULT_UPLOAD_BYTES, Runtime, UPLOAD_BYTES, block_on, block_on_host, bucket_runtime_on,
    bucket_runtime_threads, bucket_runtime_threads_for, bucket_runtime_threads_on,
    default_upload_memory_for, uploaders_on, wait_on_host,
};
#[cfg(not(madsim))]
pub use runtime::{bucket_runtime, wait_on};
pub use version::{VersionHold, VersionSource};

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
    /// A cell configured for `Fsync::Wal` was opened on a host without a durable managed volume
    /// configured (board 16717).
    #[error("cell requires a durable managed directory for Fsync::Wal")]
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
    /// anyway (`LocalCell::start_close_for_upload`, TASK-92.41): a commit waiting for its upload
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
    /// cladefs: whether this writer deletes its own cell's dead `CellData` objects inline during
    /// checkpoint rounds and clears predecessor-epoch leftovers after a take (board 18874).
    /// Defaults to `true` (`[bucket].inline_cleanup`); set `false` to defer all dead-data
    /// deletion to the collector sweep.
    pub inline_cleanup: bool,
    /// Durable EBS/PVC volume (`volume.sb` + `volume.lock`) bound to this cell's disk, if opened
    /// on this host (board 17308).
    pub volume: Option<Arc<crate::wal_volume::WalVolume>>,
    /// Durability level for guest `fsync` commits on this cell (`Fsync::Ordered` or `Fsync::Wal`).
    pub fsync: bucket_cell::layout::Fsync,
    /// Optional idle grace window after cold uploads catch up before detaching `<C>head.wal = None`
    /// on an open cell (`None` by default, board 17272: keep `Record::wal` attached while the cell
    /// stays writable so writes after an idle gap never stall on a bucket CAS round trip; still
    /// detaches on clean close or explicit `SyncCell`).
    pub wal_detach_idle: Option<Duration>,
    /// Operator disaster-recovery override allowing takeover of a cell whose head names an
    /// unavailable durable volume UUIDv7, clearing `Record::wal` and dropping un-uploaded local
    /// commits.
    pub force_drop_wal: bool,
    /// Recovery-only drainer guard: when `Some(W)`, require `head.wal == Some(W)` on every head
    /// check and takeover CAS attempt so a stale drainer never fences a live replacement writer
    /// after `--force-drop-wal` or detachment (review 932 #5402).
    pub require_wal: Option<[u8; 16]>,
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
            // Board 17329: do not stall `Fsync::Ordered` guest `fsync`s behind an arbitrary
            // commit-count or 1 GiB S3 backlog cap while the local disk has headroom; `within_lag`
            // governs backpressure by the cell's share of a disk under pressure (board 17374,
            // `Shared::pressed`), and still honors any explicit finite `max_lag` /
            // `max_lag_bytes` override set by callers/tests.
            max_lag: u64::MAX,
            max_lag_bytes: u64::MAX,
            cache: None,
            held: None,
            token: 0,
            checkpoint_every: CHECKPOINT_EVERY,
            checkpoint_min_on_close: CHECKPOINT_MIN_ON_CLOSE,
            ack_coalesce: ACK_COALESCE,
            filling_wait: Duration::from_secs(30),
            relocate: true,
            inline_cleanup: true,
            fetching: None,
            volume: None,
            fsync: bucket_cell::layout::Fsync::Ordered,
            wal_detach_idle: None,
            force_drop_wal: false,
            require_wal: None,
        }
    }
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
    /// cladefs: the version the cell is at, if it is one (TASK-476).
    at_version: std::sync::OnceLock<Arc<AtVersion>>,
    /// Newly acquired `ReaderPin` held across `states::trusted_waiting` in [`Shared::version`] so
    /// cancellation before `PinKeeper` starts still deletes the pin in [`Shared::wind_up`] (review
    /// 1478 #6349).
    pending_version_pin: Mutex<Option<(Arc<B>, bucket_cell::reader_pin::ReaderPin)>>,
    /// Keeper holding `at_version`'s origin alive while this uploader is open (taken and released
    /// in [`Shared::wind_up`]).
    version_hold: Mutex<Option<VersionHold>>,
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
    /// Shared teardown token held by the main uploader task and any independent child tasks
    /// (relocation worker) so `host.uploaders` and `Stopped` only fire once every task holding
    /// the cell has dropped (board 14867, hotbed review 266 #1456).
    stop_token: std::sync::OnceLock<std::sync::Weak<RunningUploader>>,
    /// Per-cell 5-state `Record::wal` CAS controller (`Fsync::Wal`, boards 16717, 17308).
    volume_head: std::sync::OnceLock<Arc<crate::wal_volume::VolumeHeadAttachment>>,
    /// True once this cell has been opened in `Fsync::Wal` mode (from either `options.fsync` or
    /// the persisted `head.level == Some(Fsync::Wal)`).
    wal_active: std::sync::atomic::AtomicBool,
    /// Dynamic idle grace window before background `<C>head.wal = None` detachment; initialized
    /// from `options.wal_detach_idle` and updated when a foreground open adopts a drainer-parked
    /// cell (Medium #20).
    wal_detach_idle: Mutex<Option<Duration>>,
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

/// Upgrades `stop_token` to a strong `Arc<RunningUploader>` for the duration of an offloaded
/// `Body::read` closure so `Stopped` / `Uploader::close` / `DirHold` release cannot complete while
/// a detached `spawn_blocking` thread is still reading local cell files or seeding `part-cache`
/// (board 17253). Stored as `Weak` inside `Body` so unread queued bodies never form a reference
/// cycle with `Writer::pending`.
fn hold_running_for_body(
    stop_token: &Option<std::sync::Weak<RunningUploader>>,
) -> std::io::Result<Option<Arc<RunningUploader>>> {
    match stop_token {
        Some(weak) => match weak.upgrade() {
            Some(running) => Ok(Some(running)),
            None => Err(std::io::Error::other("the uploader stopped")),
        },
        None => Ok(None),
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

// sync host_fs: synchronous Dir and Body callers use this adapter to yield the runtime worker.
pub use host_fs::blocking;

/// cladefs: what a commit stalled behind object storage waits for, said as it stalls: the bytes not
/// uploaded, and of them those past the lag bound, which a stall over the bound waits on alone,
/// the commits not uploaded and the oldest's age, which a slow upload shows (TASK-92.52).
fn stalled(
    pending: u64,
    max: u64,
    pressed: bool,
    commits: u64,
    oldest: Option<Duration>,
) -> String {
    let oldest = oldest.map_or("none seen yet".to_owned(), |age| {
        format!("the oldest seen {} ms ago", age.as_millis())
    });
    let bound = match pressed {
        true => "past its share of a disk under pressure".to_owned(),
        false => format!("{} past the lag bound of {max}", pending.saturating_sub(max)),
    };
    format!(
        "cladefs: commits wait for object storage: {pending} bytes not uploaded, {bound}; \
         {commits} commits not uploaded, {oldest}"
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

/// How much work a closing uploader may leave to its successor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseRequest {
    /// The next writer can replay the local log.
    Reopen,
    /// Deletion can be cancelled. Finish uploading commits even if nobody reopens.
    Delete,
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
    skip_close_checkpoint: bool,
    /// The writer's taking of the cell's head, once it took it.
    taking: Option<Taking>,
    /// The epoch of the cell's last commit the bucket held as its writer took it.
    in_bucket: u64,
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

impl Versions {
    /// Combines the versions the head names, `uploaded`, with those its commits cut that it names
    /// not yet.
    pub(crate) fn combine(
        uploaded: Vec<bucket_cell::layout::Version>,
        local: Vec<(u64, bucket_cell::layout::NewVersion)>,
    ) -> Versions {
        let local = (local.into_iter())
            .filter(|(_, cut)| uploaded.iter().all(|version| version.id != cut.id))
            .collect();
        Versions { uploaded, local }
    }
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
    /// The epoch the cell's commits are in the bucket through, as far as its uploader knows.
    fn uploaded_through(&self) -> u64 {
        self.head_acknowledged.max(self.in_bucket)
    }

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

    /// Updates the idle grace window for background `<C>head.wal = None` detachment (used when a
    /// foreground open adopts a startup-drainer-parked cell so the foreground detach policy
    /// replaces the drainer's immediate-detach policy; Medium #20).
    pub fn set_wal_detach_idle(&self, idle: Option<Duration>) {
        *self.shared.wal_detach_idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            idle;
        self.shared.wake.notify_one();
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

    /// Non-blocking check for whether the cell is currently within its upload lag bound and free
    /// of local-disk-pressure backlog for `epoch` (returns `Err` immediately on terminal uploader
    /// failure, `Ok(true)` if no wait is needed, `Ok(false)` if the caller should await
    /// [`Uploader::lag`]). Does not increment the stall counter.
    pub fn is_within_lag(&self, epoch: u64) -> Result<bool, Failure> {
        let target = epoch.saturating_sub(self.shared.options.max_lag);
        let progress = self.shared.progress();
        match self.shared.reached(&progress, target, Awaited::Lag) {
            Some(Ok(())) => Ok(true),
            Some(Err(err)) => Err(err),
            None => Ok(false),
        }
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
        self.version_source()?.forked(child, inheriting).await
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
            .writer_or_failed()?
            .ok_or_else(|| Failure::msg("no writer: no versions"))?;
        let named = writer
            .versions()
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
        kind: bucket_cell::cell::Kind,
        inheriting: keys::Inheriting,
        incarnation: u64,
    ) -> Result<(crate::LocalCheckpoint, Arc<Ring>), Failure> {
        self.version_source()?.forked_ephemeral(child, kind, inheriting, incarnation).await
    }

    /// cladefs: what a fork of the cell to `child` gives its child, asked for before anything of
    /// the fork is made, its commit or its head, so that a fork refused makes nothing (TASK-411.4):
    /// the cell's keys, which it inherits, and a KEK for the child's cell from the host's pool.
    /// Refused if the host's KMS last heard a tenant of theirs revoked or destroyed, or as the KMS
    /// refuses a KEK (`keys::inheriting`). No KMS call is made with the pool not empty.
    pub async fn inheriting(&self, child: Child) -> Result<keys::Inheriting, Failure> {
        if self.shared.at_version.get().is_some() {
            return self.version_source()?.inheriting(child).await;
        }
        let source = self.cell().keys();
        Ok(keys::inheriting(&self.shared.keys.kms, source, child).await?)
    }

    /// Returns a [`VersionSource`] sharing this at-version uploader's recovered cut and required
    /// [`VersionHold`]. Fails if this uploader is not at a version or has already stopped.
    pub fn version_source(&self) -> Result<VersionSource, Failure> {
        let at = self
            .shared
            .at_version
            .get()
            .cloned()
            .ok_or_else(|| Failure::msg("a fork is of a cell at a version"))?;
        let hold = self
            .shared
            .version_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| Failure::msg("the uploader stopped"))?;
        Ok(VersionSource {
            at,
            bucket: self.bucket.clone(),
            keys: self.shared.keys.clone(),
            spawn: self.shared.spawn.clone(),
            hold,
        })
    }

    /// Whether an expiring reader pin held by this at-version open has expired or been reaped
    /// (`ESTALE`).
    pub fn is_pin_lost(&self) -> bool {
        self.shared
            .version_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(VersionHold::is_lost)
    }

    /// Bucket key of the expiring reader pin held by this at-version uploader, if any.
    pub fn version_pin_key(&self) -> Option<String> {
        self.shared
            .version_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|hold| hold.pin_key().map(str::to_owned))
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
    /// version's or a cell at a version, which has no writer. Never waits: neither for the bucket
    /// nor for a change of the head under way (board 17463).
    pub fn versions(&self) -> Versions {
        loop {
            let before = self.shared.head_acknowledged();
            let uploaded = match self.shared.writer() {
                Some(writer) => writer.versions(),
                None => Vec::new(),
            };
            // Sample local cuts BEFORE the final watermark check so a concurrent reader cannot
            // prune `cuts` under a newer watermark between validation and sampling (review 318
            // #1839, review 319 #1850).
            let local = self.cell().local_versions(before);
            let after = self.shared.head_acknowledged();
            if before == after {
                return Versions::combine(uploaded, local);
            }
        }
    }

    /// cladefs: [`Uploader::versions`], unless its writer's head is changing this instant or its
    /// acknowledgements moved on while read: what a test reads without awaiting, its daemon's
    /// state taken at one instant (board 15001).
    #[cfg(madsim)]
    pub fn try_versions(&self) -> Option<Versions> {
        let before = self.shared.head_acknowledged();
        let uploaded = match self.shared.writer() {
            Some(writer) => writer.try_versions()?,
            None => Vec::new(),
        };
        let local = self.cell().local_versions(before);
        let after = self.shared.head_acknowledged();
        if before != after {
            return None;
        }
        Some(Versions::combine(uploaded, local))
    }

    /// cladefs: drops the versions `ids` names, uploaded or local: an epoch state is written and
    /// acknowledged naming them no more, and no acknowledgement names those local
    /// (`Writer::drop_versions`, TASK-476). Fails with no writer, of a version's or a cell at a
    /// version.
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
        let writer = self
            .shared
            .writer_or_failed()?
            .ok_or_else(|| Failure::msg("no writer: no versions"))?;
        let named: BTreeSet<u64> = writer.versions().iter().map(|version| version.id).collect();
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

    /// cladefs: shares the uploaded version `id`, if `shared`, or no longer: other tenants' cells
    /// may restore it while it is (`Writer::share_version`, TASK-476).
    pub async fn share_version(&self, id: u64, shared: bool) -> Result<(), Failure> {
        let writer = self
            .shared
            .writer_or_failed()?
            .ok_or_else(|| Failure::msg("no writer: no versions"))?;
        Ok(writer.share_version(id, shared).await?)
    }

    /// Whether it is a cell at a version: nothing it does goes to object storage but its
    /// forks' records.
    pub fn at_version_origin(&self) -> Option<Origin> {
        self.shared.at_version.get().map(|at| at.origin)
    }

    /// cladefs: of the cell of a fork of a version, once its writer took the cell, the version
    /// and its keys ([`Forked`], TASK-702.2); none of another cell's, or at a version.
    pub fn forked_from(&self) -> Option<Forked> {
        let writer = self.shared.writer()?;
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

    /// Returns whether guest `fsync` commits on this cell wait for durable EBS/PVC local flush
    /// + `Record::wal` volume attachment (`Fsync::Wal`, boards 16717, 17308) instead of waiting
    /// for cold object storage upload.
    pub fn waits_for_wal(&self) -> bool {
        self.shared.waits_for_wal()
    }

    /// Whether its host's `DrainMode::Wal` shutdown stops it without uploading
    /// ([`Shared::wal_drains`], boards 17273, 17370): an `Fsync::Wal` cell's, never an
    /// `Fsync::Ordered` cell's.
    pub fn wal_drains(&self) -> bool {
        self.shared.wal_drains()
    }

    /// The writer that took the head, even after its last upload detached the WAL.
    pub fn writer_epoch(&self) -> Option<u64> {
        self.shared.writer().map(|writer| writer.epoch())
    }

    /// Returns the durable volume UUIDv7 currently recorded on this cell's bucket head, if any.
    pub fn wal_id(&self) -> Option<[u8; 16]> {
        self.shared
            .volume_head
            .get()
            .and_then(|ctrl| ctrl.attached_wal())
            .or_else(|| self.shared.writer().and_then(|w| w.wal()))
    }

    /// Makes all local commits up through `through` durable in `cell_dir` on the cell's durable
    /// volume and guarantees `<C>head.wal == Some(vol_id)` via CAS before returning (boards
    /// 16717, 17308).
    ///
    /// Boxed so awaiting durability from `OpenCell::commit_*` keeps `cladefsd::server`'s request
    /// future under the 4 KiB TASK-707 size cap.
    pub fn make_wal_durable(&self, through: u64) -> BoxFuture<'static, Result<(), Failure>> {
        let shared = self.shared.clone();
        async move { shared.make_wal_durable_inner(through).await }.boxed()
    }

    /// What has the uploader, once it stops, or as it is stopping, stop at once (TASK-216): as a
    /// writer opening the cell again here waits for it, which the cell's write-ahead log keeps
    /// what it hadn't uploaded for, and whose opening uploads it. Stopped so, its uploads in flight
    /// are given up on, as a crashed host's are, landing or not, and its writer writes no
    /// checkpoint. Its uploader gone, it does nothing. Stopping as dropping it does otherwise, it
    /// uploads all its cell made durable first, which takes as long as the bucket takes.
    pub fn cut_short(&self) -> impl Fn() + Send + Sync + 'static {
        let hurry = self.hurry_close();
        move || hurry(CloseRequest::Reopen)
    }

    /// Deletion needs no final checkpoint, but may still fail or lose its caller.
    /// Only a reopening writer may interrupt the upload of durable commits.
    pub fn hurry_close(&self) -> impl Fn(CloseRequest) + Send + Sync + 'static {
        let shared = Arc::downgrade(&self.shared);
        move |request| {
            let Some(shared) = shared.upgrade() else { return };
            match request {
                CloseRequest::Reopen => shared.progress().cut = true,
                CloseRequest::Delete => shared.progress().skip_close_checkpoint = true,
            }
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

    fn reweighed(&self) {
        self.changed.notify(usize::MAX);
    }
}

mod gather;

// BUGGIFY hashes the source path and line to choose active sites for each seed.
// Keep the pre-split upload.rs identities (board 17558), including separate
// draws for the two events that can start a checkpoint.
fn upload_site(original_line: u32, probability: f64) -> bool {
    bucket_cell::buggify::fires(file!(), original_line, probability)
}

/// Work polled beside segment uploads. Futures are declared in cancellation order
/// (the reverse of the uploader's original local declarations).
#[derive(Default)]
struct Slots {
    acknowledged_segments: u64,
    checkpointed: u64,
    ack_urgent: bool,
    ack_wait: Option<BoxFuture<'static, ()>>,
    ack_wanted: bool,
    wal_detach_ready: bool,
    wal_detach_wait: Option<BoxFuture<'static, ()>>,
    wal_detach_work: Option<BoxFuture<'static, Result<bool, bucket_cell::Error>>>,
    state_work: Option<BoxFuture<'static, Result<(), bucket_cell::Error>>>,
    checkpoint_work: Option<BoxFuture<'static, ()>>,
    ack_work: Option<BoxFuture<'static, Result<Option<u64>, bucket_cell::Error>>>,
}

impl Slots {
    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
        in_flight: &mut InFlight,
    ) -> Poll<Happened> {
        if let Some(work) = self.ack_work.as_mut()
            && let Poll::Ready(done) = work.poll_unpin(cx)
        {
            return Poll::Ready(Happened::Acknowledged(done));
        }
        if let Some(work) = self.checkpoint_work.as_mut()
            && let Poll::Ready(()) = work.poll_unpin(cx)
        {
            return Poll::Ready(Happened::Checkpointed);
        }
        if let Some(work) = self.state_work.as_mut()
            && let Poll::Ready(done) = work.poll_unpin(cx)
        {
            return Poll::Ready(Happened::StateWritten(done));
        }
        if let Some(work) = self.wal_detach_work.as_mut()
            && let Poll::Ready(done) = work.poll_unpin(cx)
        {
            return Poll::Ready(Happened::WalDetached(done));
        }
        if let Some(wait) = self.wal_detach_wait.as_mut()
            && let Poll::Ready(()) = wait.poll_unpin(cx)
        {
            return Poll::Ready(Happened::WalDetachDue);
        }
        if let Poll::Ready(Some(uploaded)) = in_flight.poll_next(cx) {
            return Poll::Ready(Happened::Uploaded(uploaded));
        }
        if let Some(wait) = self.ack_wait.as_mut()
            && let Poll::Ready(()) = wait.poll_unpin(cx)
        {
            return Poll::Ready(Happened::AckDue);
        }
        Poll::Pending
    }

    fn schedule_ack(
        &mut self,
        in_flight: &InFlight,
        clock: &Clock,
        coalesce: Duration,
        urgent: bool,
        stop: bool,
    ) {
        if in_flight.ready_to_ack() {
            self.ack_wanted = true;
            if in_flight.unacknowledged_len() >= IN_FLIGHT {
                self.ack_urgent = true;
                self.ack_wait = None;
            } else if self.ack_wait.is_none()
                && !coalesce.is_zero()
                && !self.ack_urgent
                && !urgent
                && !stop
            {
                self.ack_wait = Some(clock(coalesce));
            }
        }
    }

    fn maybe_checkpoint(
        &mut self,
        every: u64,
        site: u32,
        stop: bool,
        start: impl FnOnce() -> BoxFuture<'static, ()>,
    ) {
        // A checkpoint every so many acknowledged segments, after the commits
        // it covers returned, running concurrently with subsequent
        // acknowledgements (board 16813). Require a positive delta so
        // `checkpoint_every == 0` never spins on an idle cell (review 947
        // #5455).
        // cladefs: BUGGIFY (doc-24, board 14567): one after any segment, as a
        // knob drawn low would have it, so that what versions alone keep, their
        // segments before the cell's checkpoint, is the collector's once they
        // are dropped (`forks_check_versions`).
        let due = self.acknowledged_segments > self.checkpointed
            && (upload_site(site, 0.3) || self.acknowledged_segments - self.checkpointed >= every);
        if due && self.checkpoint_work.is_none() && !stop {
            self.checkpointed = self.acknowledged_segments;
            self.checkpoint_work = Some(start());
        }
    }
}

/// Mutable state threaded through each turn of [`Shared::upload`]'s event loop.
struct UploadLoop {
    /// The segments uploaded, acknowledged (`slots.acknowledged_segments`), and as many
    /// acknowledged segments as were when the last checkpoint was begun (`slots.checkpointed`,
    /// board 16813).
    segments: u64,
    /// The newest segment taken that freed extents, which a clean close checkpoints unless the
    /// head's checkpoint covers it (hotbed question 535): by its number, not a flag a periodic
    /// checkpoint clears, as one begun before that segment was acknowledged covers it not
    /// (board 13938).
    freed: Option<u64>,
    in_flight: InFlight,
    /// cladefs: acknowledgements (`Writer::acknowledge`) and periodic checkpoint uploads
    /// (`Writer::checkpoint`) run in separate slots beside segment uploads: checkpoint PUTs
    /// hold no head lock while uploading and piggyback on the next state publication
    /// (`Writer::write_checkpoint`), so multi-second checkpoint uploads never stall
    /// acknowledgements or WAL release (TASK-690).
    slots: Slots,
    /// Subscribe to host-level `DrainMode::Wal` shutdown transitions so already-closing or
    /// bucket-stalled uploaders wake immediately when `SIGTERM` begins (board 17273).
    wal_drain_rx: Option<tokio::sync::watch::Receiver<bool>>,
    /// Persistent open-segment close interval timer: survives upload/ack completions so steady
    /// upload traffic never starves or resets the open-segment close cadence.
    interval_wait: Option<BoxFuture<'static, ()>>,
    /// cladefs: the relocation round under way, if one is, with what it was allowed; what the
    /// next may copy; and the keys the states the cell keeps read (doc-27, board 6214).
    relocating: Option<(u64, Round)>,
    relocate_wanted: bool,
    cleanup_wanted: bool,
    take_leftovers_wanted: bool,
    credit: relocations::Credit,
    pins: Arc<relocations::Pins>,
    /// Whether the next gather closes the cell's open segment: for a commit waiting for its
    /// upload, or a fork, or as the interval is up, or the uploader stops; and whether the cell
    /// may hold closed segments ready to upload without closing the open segment (TASK-92.15).
    /// cladefs: and whether a commit waits for it, or a fork, or the uploader stops: closing
    /// whatever it holds, not only once the guest is filling it no more (TASK-92.41).
    close: bool,
    more: bool,
    urgent: bool,
    waiting_for_framing: bool,
    waiting_for_ack_framing: bool,
    gather_eio_attempts: u32,
    gather_retry_wait: Option<BoxFuture<'static, ()>>,
    ack_retry_wait: Option<BoxFuture<'static, ()>>,
}

impl UploadLoop {
    fn new<D: Dir, B: bucket_cell::Bucket>(shared: &Shared<D, B>, writer: &Writer<B>) -> Self {
        Self {
            segments: 0,
            // Seed `freed` from any uncheckpointed segment with frees replayed during takeover so
            // a clean close below `checkpoint_min_on_close` still checkpoints frees uploaded by an
            // earlier uncleanly stopped opening (board 14284).
            freed: writer.recovered_freed(),
            in_flight: InFlight::new(writer.chain().next_segment()),
            slots: Slots::default(),
            wal_drain_rx: shared.host.as_ref().map(|h| h.wal_drain_rx()),
            interval_wait: None,
            relocating: None,
            relocate_wanted: false,
            cleanup_wanted: false,
            take_leftovers_wanted: writer.has_take_leftovers(),
            credit: relocations::Credit::default(),
            pins: Arc::new(relocations::Pins::default()),
            close: false,
            more: shared.options.upload_closed,
            urgent: false,
            waiting_for_framing: false,
            waiting_for_ack_framing: false,
            gather_eio_attempts: 0,
            gather_retry_wait: None,
            ack_retry_wait: None,
        }
    }
}

enum GatherStep {
    Proceed,
    Continue,
    WindDownClean,
    Failed(Failure),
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
        let wal_detach_idle = options.wal_detach_idle;
        Arc::new(Self {
            host,
            cell: std::sync::OnceLock::new(),
            writer: Default::default(),
            token: Default::default(),
            at_version: Default::default(),
            pending_version_pin: Mutex::default(),
            version_hold: Mutex::default(),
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
            stop_token: std::sync::OnceLock::new(),
            volume_head: std::sync::OnceLock::new(),
            wal_active: std::sync::atomic::AtomicBool::new(false),
            wal_detach_idle: Mutex::new(wal_detach_idle),
        })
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

    /// Whether guest `fsync` commits on this cell wait for durable EBS/PVC local flush
    /// (`Fsync::Wal`) instead of cold object storage upload.
    pub(crate) fn waits_for_wal(&self) -> bool {
        self.wal_active.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether its host's `DrainMode::Wal` shutdown stops this uploader at once, leaving what it
    /// hasn't uploaded in its cell directory on the durable volume (board 17273): only a cell
    /// whose commits wait for that volume ([`Shared::waits_for_wal`]) and are fenced
    /// ([`Shared::wal_fenced`]), its head's `Record::wal` fencing another host's taking and its
    /// restart here uploading them. An `Fsync::Ordered` cell's commits nothing fences, nor those
    /// an `Fsync::Wal` cell committed with its head detached (a version's, a capacity's): it
    /// uploads them first, as every cell does in a `DrainMode::Bucket` drain, or the drain fails
    /// (board 17370). Never asked holding its progress, which it locks.
    pub(crate) fn wal_drains(&self) -> bool {
        self.waits_for_wal()
            && self.host.as_ref().is_some_and(|host| host.wal_draining())
            && self.wal_fenced()
    }

    /// Whether what its cell committed and didn't upload is fenced: its head names its durable
    /// volume (`Record::wal`, as last attached, not attaching, detaching or unknown), or there is
    /// nothing of it ([`Shared::all_uploaded`]). Never asked holding its progress.
    fn wal_fenced(&self) -> bool {
        let attached = self.volume_head.get().is_some_and(|head| head.attached_wal().is_some());
        attached || self.all_uploaded()
    }

    /// Whether every commit its cell made is in the bucket, as far as it knows: none if its cell
    /// isn't open, or its last commit can't be read. Never asked holding its progress, which it
    /// locks.
    fn all_uploaded(&self) -> bool {
        self.cell.get().is_some_and(|cell| {
            let uploaded = self.progress().uploaded_through();
            cell.last_commit().is_ok_and(|last| last <= uploaded)
        })
    }

    /// Durable volume UUIDv7 advertised to bucket `head::take` / `check_takeable_for` when a
    /// [`crate::wal_volume::WalVolume`] is bound to this cell.
    fn explicit_wal_id(&self) -> Option<[u8; 16]> {
        self.options.volume.as_ref().map(|v| v.id())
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
        if upload_site(3208, 0.25) {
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
            log::warn!("{}", stalled(pending, max, self.pressed(), commits, oldest));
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
    /// waiters do (board 16616): by the record of it on the cell's disk, a commit waited for that
    /// record behind its upload's waiter told; the bytes, the cell's disk's, go by that record.
    ///
    /// Both `Fsync::Wal` (board 17272) and default `Fsync::Ordered` (board 17329, where
    /// `Options::default()` leaves `max_lag` and `max_lag_bytes` unbounded) govern upload-backlog
    /// backpressure by actual local disk headroom, stalling only while un-uploaded local segments
    /// remain and the cell is past its fair share of a disk under pressure ([`Shared::pressed`]),
    /// or when a non-WAL caller explicitly configures finite `max_lag` / `max_lag_bytes`.
    fn within_lag(&self, acknowledged: u64, epoch: u64) -> Result<bool, Failure> {
        if self.pressed() {
            let local_last = self
                .cell()
                .last_commit()
                .map_err(|err| Failure::Local(Arc::new(err.context("reading local commit"))))?;
            if self.cell().wal_bytes()? > 0 && acknowledged < local_last {
                return Ok(false);
            }
        }
        if self.waits_for_wal() {
            return Ok(true);
        }
        let max_bytes = self.options.max_lag_bytes;
        Ok(acknowledged >= epoch && self.cell().wal_bytes()? <= max_bytes)
    }

    /// Whether its cell's disk is under pressure and the cell past its fair share of it
    /// ([`crate::footprint::Footprint::over_share`], board 17374): what has its commits wait for
    /// its uploads. One disk's pressure is every cell's on it, the noisy tenant's backlog that
    /// caused it and its neighbours' alike; a tenant's share is its own, so that the tenant
    /// filling the disk waits, and a tenant within its share commits on. A directory no footprint
    /// counts has no share: its cell waits on its disk's pressure alone.
    fn pressed(&self) -> bool {
        let dir = self.cell().dir();
        let Some(disk) = crate::dir::Dir::disk(dir) else { return false };
        disk.under_pressure()
            && crate::dir::Dir::footprint(dir).is_none_or(|footprint| footprint.over_share())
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
        struct LagWaitGuard<'a> {
            host: Option<&'a crate::Host>,
            started: std::time::Instant,
        }
        impl Drop for LagWaitGuard<'_> {
            fn drop(&mut self) {
                if let Some(host) = self.host {
                    host.upload_metrics.record_lag_wait(self.started.elapsed());
                }
            }
        }
        let _lag_guard = matches!(waiting, Waiting::For(Awaited::Lag, _)).then(|| LagWaitGuard {
            host: self.host.as_deref(),
            started: std::time::Instant::now(),
        });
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
        let writer = self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some(writer) = writer {
            writer.drain_blocking_reads().await;
        }
        let relocation = self.relocation.lock();
        let round = relocation.unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some((abort, gone)) = round {
            abort.abort();
            // Sent or dropped as the round's task ends: either is what is waited for.
            let _ = gone.await;
        }
        let pending_pin = self
            .pending_version_pin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((bucket, pin)) = pending_pin {
            pin.release_best_effort(&*bucket).await;
        }
        let hold =
            self.version_hold.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(hold) = hold {
            hold.release().await;
        }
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
    }

    /// Publishes a terminal failure to progress waiters and aborts any child tasks if the uploader
    /// task is destroyed abnormally (runtime shutdown or abort) before reaching normal exit (board
    /// 14867, hotbed review 264 #1450, review 266 #1456).
    fn aborted(&self) {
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
        let Some(writer) = self
            .start_upload(recovering, options, &bucket, holder, started, first, cancel, probe)
            .await
        else {
            return;
        };
        // A version's cell has nothing to upload.
        let Some(writer) = writer else {
            while !self.progress().stop {
                self.wake.notified().await;
            }
            return;
        };
        let mut state = UploadLoop::new(self, &writer);
        loop {
            // cladefs: a test's uploader panicking (board 8507).
            fail::fail_point!("upload::turn");
            if let Err(err) = self.observe() {
                return self.fail(&writer, err);
            }
            if let Err(err) = self.retry_pending_acks(&mut state).await {
                return self.fail(&writer, err);
            }
            let (stop, cut, failed) = self.poll_control_flags(&mut state);
            // cladefs: failed beside it, its keeper having panicked (board 8507): it stops, as cut
            // short, what it has in flight left to the cell's log.
            if failed {
                return;
            }
            let wal_drain = self.wal_drains();
            // cladefs: stopping relocates nothing more, which keeps a drain short (doc-27): what a
            // round under way committed, the write-ahead log keeps. Also stop unbounded local
            // framing retries so graceful shutdown cannot stall behind a full disk.
            if stop {
                self.abort_round();
                self.cell().stop_framing_retries();
            }
            // Cut short (TASK-216) or an `Fsync::Wal` cell's `DrainMode::Wal` shutdown (board
            // 17273, board 17370): stop immediately without waiting on object storage or
            // detaching `Record::wal`, leaving un-uploaded commits durable directly in `cell_dir`
            // on EBS/PVC for the next opening.
            if stop && (cut || wal_drain) {
                return self.finish_cut_or_wal_drain(&writer, &mut state, cut, wal_drain).await;
            }
            match self.gather_step(&writer, &mut state, stop).await {
                GatherStep::Proceed => {}
                GatherStep::Continue => continue,
                GatherStep::WindDownClean => {
                    return self
                        .wind_down_clean(
                            &writer,
                            state.segments,
                            state.slots.acknowledged_segments,
                            state.slots.checkpointed,
                            state.freed,
                        )
                        .await;
                }
                GatherStep::Failed(err) => return self.fail(&writer, err),
            }
            self.schedule_work(&writer, &bucket, &mut state, stop, wal_drain);
            let happened = self.poll_next_event(&mut state, stop).await;
            if let Err(err) = self.handle_event(&writer, &mut state, happened, stop).await {
                return self.fail(&writer, err);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_upload(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: &Arc<B>,
        holder: u64,
        started: futures::channel::oneshot::Sender<Result<Arc<LocalCell<D>>, Failure>>,
        first: First,
        cancel: Cancel,
        probe: Option<BoxFuture<'static, Result<(), Failure>>>,
    ) -> Option<Option<Arc<Writer<B>>>> {
        self.holders.lock().unwrap().0 = holder;
        // Set once: the first start's holder is the initial one; a later start's is not.
        let _ = self.initial_holder.set(holder);
        let start = self.start(recovering, options, bucket, holder, first, cancel, probe);
        match Box::pin(start).await {
            Ok(writer) => {
                // cladefs: urged by its disk as it comes under pressure (doc-22, TASK-539.9).
                if let Some(disk) = crate::dir::Dir::disk(self.cell().dir()) {
                    let urged: std::sync::Weak<dyn bucket_cell::host_disk::Urge> =
                        Arc::downgrade(self) as _;
                    disk.on_pressure(urged);
                }
                // cladefs: its opener gone, as an opening's future dropped, nothing waits for the
                // cell: it stops, as it would were it dropped (TASK-685.3).
                if started.send(Ok(self.cell().clone())).is_err() {
                    return None;
                }
                Some(writer)
            }
            Err(err) => {
                drop(started.send(Err(err)));
                None
            }
        }
    }

    async fn retry_pending_acks(&self, state: &mut UploadLoop) -> Result<(), Failure> {
        // cladefs: acknowledgements the cell's disk refused before, tried again once the
        // dedicated retry deadline elapses or local framing durability completes
        // (board 15015, review 245, review 255 #1391).
        if !state.in_flight.acknowledging.is_empty()
            && state.ack_retry_wait.is_none()
            && !state.waiting_for_ack_framing
        {
            match self.acknowledge_pending(&mut state.in_flight).await? {
                AckOutcome::Done => {}
                AckOutcome::WaitingForFraming => state.waiting_for_ack_framing = true,
                AckOutcome::RetryLater => {
                    state.ack_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                }
            }
        }
        Ok(())
    }

    fn poll_control_flags(&self, state: &mut UploadLoop) -> (bool, bool, bool) {
        let mut progress = self.progress();
        let wanted = std::mem::take(&mut progress.wanted);
        state.urgent |= wanted;
        state.slots.ack_urgent |= wanted;
        state.close |= state.urgent;
        (progress.stop, progress.cut, progress.failed.is_some())
    }

    async fn finish_cut_or_wal_drain(
        &self,
        writer: &Writer<B>,
        state: &mut UploadLoop,
        cut: bool,
        wal_drain: bool,
    ) {
        drop(state.slots.wal_detach_work.take());
        if wal_drain && !cut && self.cell().flush_pending() {
            if let Err(err) = self.cell().flush().await {
                log::warn!(
                    "cladefs: WAL-drain final local flush for cell {} failed: {err:#}",
                    writer.cell()
                );
                if let Some(host) = &self.host {
                    host.record_wal_drain_failure(format!(
                        "final local flush for cell {} failed: {err:#}",
                        writer.cell()
                    ));
                }
            }
        }
        self.fail(writer, Failure::msg("the uploader stopped, cut short"));
    }

    async fn gather_step(
        &self,
        writer: &Arc<Writer<B>>,
        state: &mut UploadLoop,
        stop: bool,
    ) -> GatherStep {
        if !((state.close || state.more || stop)
            && !state.waiting_for_framing
            && state.in_flight.room() > 0
            && (state.gather_retry_wait.is_none() || stop))
        {
            return GatherStep::Proceed;
        }
        let closing = (state.close || stop, state.urgent || stop);
        let gathered = match self.gather(writer, &mut state.in_flight, closing).await {
            Ok(gathered) => {
                state.gather_eio_attempts = 0;
                state.gather_retry_wait = None;
                Some(gathered)
            }
            Err(Failure::Local(ref err)) if !stop && transient_resource(err) => {
                log::warn!("cladefs: gathering cell {}: {err:#}: trying again", writer.cell());
                // Arm a non-blocking backoff timer and fall through to poll in-flight
                // uploads and acknowledgements that may free disk space (review 245).
                state.gather_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                None
            }
            Err(Failure::Local(ref err))
                if !stop && is_eio(err) && state.gather_eio_attempts < MAX_LOCAL_EIO_RETRIES =>
            {
                state.gather_eio_attempts += 1;
                log::warn!(
                    "cladefs: gathering cell {} (attempt {}): {err:#}: trying again",
                    writer.cell(),
                    state.gather_eio_attempts
                );
                state.gather_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                None
            }
            Err(err) => return GatherStep::Failed(err),
        };
        let Some(gathered) = gathered else {
            return GatherStep::Proceed;
        };
        // Done with once closed; the segments the cell had closed taking the room, it
        // closes the next time.
        if gathered.closed {
            state.interval_wait = None;
        }
        // An urgent close stays wanted until done. An interval's is tried once, by this
        // gather, and the interval armed again: one that found nothing to close (no
        // commit since the segment opened) or the guest filling it waits for the next,
        // rather than leave the interval unarmed for good (board 14752).
        state.close &= state.urgent && !gathered.closed;
        state.urgent &= !gathered.closed;
        state.more = gathered.took || gathered.deferred_retry;
        state.waiting_for_framing = gathered.waiting_for_framing;
        if gathered.deferred_retry {
            state.gather_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
        }
        state.freed = state.freed.max(gathered.freed);
        state.credit.uploaded(gathered.data);
        if gathered.took && !gathered.deferred_retry {
            return GatherStep::Continue;
        }
        if stop
            && !state.waiting_for_framing
            && !state.waiting_for_ack_framing
            && !gathered.deferred_retry
            && state.in_flight.is_empty()
            && (state.in_flight.acknowledging.is_empty() || state.ack_retry_wait.is_some())
            && state.slots.ack_work.is_none()
            && state.slots.checkpoint_work.is_none()
            && state.slots.state_work.is_none()
            && !writer.periodic_state_due()
            && state.slots.wal_detach_work.is_none()
            && !state.slots.ack_wanted
            && state.relocating.is_none()
        {
            return GatherStep::WindDownClean;
        }
        GatherStep::Proceed
    }

    fn schedule_work(
        &self,
        writer: &Arc<Writer<B>>,
        bucket: &Arc<B>,
        state: &mut UploadLoop,
        stop: bool,
        wal_drain: bool,
    ) {
        let ack_due = state.slots.ack_urgent
            || state.urgent
            || stop
            || self.options.ack_coalesce.is_zero()
            || state.slots.ack_wait.is_none();
        if state.slots.ack_wanted && state.slots.ack_work.is_none() && ack_due {
            state.slots.ack_wanted = false;
            state.slots.ack_wait = None;
            if state.in_flight.is_empty() {
                state.slots.ack_urgent = false;
            }
            let writer = writer.clone();
            state.slots.ack_work = Some(async move { writer.acknowledge().await }.boxed());
        }
        // Write periodic layout-39 states (every `STATE_EVERY` segments) asynchronously off
        // the commit acknowledgement reply path, serialized one at a time under `writer.held`
        // (board 16672). Runs on clean stop too (`stop && cut` already exited above) so a
        // closing cell with >= `STATE_EVERY` unstated segments still publishes its state.
        if state.slots.state_work.is_none() && writer.periodic_state_due() {
            let writer = writer.clone();
            state.slots.state_work =
                Some(async move { writer.write_periodic_state().await }.boxed());
        }
        self.schedule_wal_detach(writer, &mut state.slots, stop, wal_drain);
        // cladefs: a relocation and/or inline cleanup round after a checkpoint (or once a take's
        // first state counts with predecessor leftovers), once any earlier round is done and
        // the uploader isn't stopping (doc-27, board 10918, board 18874).
        let take_leftovers = self.options.inline_cleanup && state.take_leftovers_wanted;
        let do_relocate = state.relocate_wanted && self.options.relocate;
        let do_cleanup = self.options.inline_cleanup && (state.cleanup_wanted || take_leftovers);
        if (do_relocate || do_cleanup) && state.relocating.is_none() && !stop {
            state.relocate_wanted = false;
            if do_cleanup {
                state.cleanup_wanted = false;
            }
            if take_leftovers {
                state.take_leftovers_wanted = false;
            }
            let pressed =
                crate::dir::Dir::disk(self.cell().dir()).is_some_and(|disk| disk.under_pressure());
            let run_relocate = do_relocate && !pressed;
            if run_relocate || do_cleanup {
                let allowance = if run_relocate { state.credit.take() } else { 0 };
                let mode = relocations::RoundMode {
                    relocate: run_relocate,
                    inline_cleanup: do_cleanup,
                    take_leftovers,
                };
                let round = self.relocating(
                    writer.clone(),
                    (bucket.clone(), state.pins.clone()),
                    allowance,
                    mode,
                );
                state.relocating = Some((allowance, round));
            }
        }
        if state.interval_wait.is_none() && !state.close && !stop {
            state.interval_wait = Some(self.interval_sleep(self.options.interval));
        }
    }

    async fn poll_next_event(&self, state: &mut UploadLoop, stop: bool) -> Happened {
        let watch_closed = state.waiting_for_ack_framing
            || (!stop && self.cell().local_punch_enabled())
            || ((state.waiting_for_framing || (self.options.upload_closed && !state.more))
                && state.gather_retry_wait.is_none());
        // Armed whatever the drain says now: `changed` is ready at once for a drain begun
        // since it was last seen (as this turn gathered, say), and never again after.
        let mut wal_drain_wait = state.wal_drain_rx.as_mut().map(|rx| {
            Box::pin(async move {
                // Sender lives as long as `local_cell::Host`; closed means host is gone.
                let _ = rx.changed().await;
            })
        });
        let mut wake = std::pin::pin!(self.wake.notified());
        let mut segment_ready = std::pin::pin!(self.segment_ready.notified());
        futures::future::poll_fn(|cx| {
            if let Some(wait) = wal_drain_wait.as_mut()
                && let Poll::Ready(()) = wait.as_mut().poll(cx)
            {
                return Poll::Ready(Happened::Woken);
            }
            if let Poll::Ready(event) = state.slots.poll(cx, &mut state.in_flight) {
                return Poll::Ready(event);
            }
            if let Some(wait) = state.ack_retry_wait.as_mut()
                && let Poll::Ready(()) = wait.poll_unpin(cx)
            {
                return Poll::Ready(Happened::AckRetry);
            }
            if let Some(wait) = state.gather_retry_wait.as_mut()
                && let Poll::Ready(()) = wait.poll_unpin(cx)
            {
                return Poll::Ready(Happened::GatherRetry);
            }
            if let Some((allowance, round)) = state.relocating.as_mut()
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
            if let Some(wait) = state.interval_wait.as_mut()
                && let Poll::Ready(()) = wait.poll_unpin(cx)
            {
                return Poll::Ready(Happened::Interval);
            }
            Poll::Pending
        })
        .await
    }

    async fn handle_event(
        &self,
        writer: &Arc<Writer<B>>,
        state: &mut UploadLoop,
        happened: Happened,
        stop: bool,
    ) -> Result<(), Failure> {
        match happened {
            Happened::Woken => {
                // When `Framer` finishes framing a newly rotated segment before `flush()`
                // advances `local_durable` (the flush then wakes `self.wake`), re-run local
                // hole-punching here so newly durable freeing commits punch dead runs promptly
                // without waiting for another segment rotation (board 17310).
                if !stop && self.cell().local_punch_enabled() {
                    self.punch_logged(writer).await;
                }
                Ok(())
            }
            Happened::SegmentReady => {
                let was_waiting = std::mem::replace(&mut state.waiting_for_framing, false);
                state.waiting_for_ack_framing = false;
                // On v21 (`storage >= 9`) cells, reclaim dead 4 KiB sectors in closed
                // untaken segments off the guest `fsync` reply path whenever new segments
                // finish framing during lag or outage (board 17310).
                if !stop {
                    self.punch_logged(writer).await;
                }
                if (self.options.upload_closed || was_waiting) && state.gather_retry_wait.is_none()
                {
                    state.more = true;
                }
                Ok(())
            }
            Happened::Interval => {
                state.interval_wait = None;
                state.close = true;
                if !stop && self.cell().local_punch_enabled() {
                    self.punch_logged(writer).await;
                }
                Ok(())
            }
            Happened::AckDue => {
                state.slots.ack_wait = None;
                Ok(())
            }
            Happened::AckRetry => {
                state.ack_retry_wait = None;
                Ok(())
            }
            Happened::GatherRetry => {
                state.gather_retry_wait = None;
                Ok(())
            }
            Happened::Uploaded(uploaded) => uploaded.map_err(Failure::from).map(|()| {
                state.segments += 1;
                state.slots.schedule_ack(
                    &state.in_flight,
                    &self.clock,
                    self.options.ack_coalesce,
                    state.urgent,
                    stop,
                );
            }),
            Happened::Acknowledged(done) => {
                state.slots.ack_work = None;
                match done {
                    Ok(through) => {
                        let acked = match self
                            .acknowledged(
                                through,
                                &mut state.in_flight,
                                state.ack_retry_wait.is_some() || state.waiting_for_ack_framing,
                            )
                            .await
                        {
                            Ok((count, AckOutcome::Done)) => {
                                state.slots.acknowledged_segments += count as u64;
                                Ok(())
                            }
                            Ok((count, AckOutcome::WaitingForFraming)) => {
                                state.slots.acknowledged_segments += count as u64;
                                state.waiting_for_ack_framing = true;
                                Ok(())
                            }
                            Ok((count, AckOutcome::RetryLater)) => {
                                state.slots.acknowledged_segments += count as u64;
                                state.ack_retry_wait = Some((self.clock)(LOCAL_RETRY_BACKOFF));
                                Ok(())
                            }
                            Err(err) => Err(err),
                        };
                        // Advance the `VolumeHeadAttachment` cold watermark so the loop's
                        // detach slot (or clean close / `SyncCell`) can clear
                        // `Record::wal = None` once cold uploads catch up.
                        if acked.is_ok()
                            && let Some(volume_head) = self.volume_head.get()
                        {
                            volume_head.note_cold_acked(self.progress().head_acknowledged);
                        }
                        state.slots.maybe_checkpoint(
                            self.options.checkpoint_every,
                            4223,
                            stop,
                            || Self::checkpointing(writer.clone()),
                        );
                        state.slots.schedule_ack(
                            &state.in_flight,
                            &self.clock,
                            self.options.ack_coalesce,
                            state.urgent,
                            stop,
                        );
                        acked
                    }
                    Err(err) => Err(err.into()),
                }
            }
            Happened::Checkpointed => {
                state.slots.checkpoint_work = None;
                // cladefs: queue a relocation + inline cleanup round for after this checkpoint
                // (started at the top of the loop once any earlier round has ended, doc-27,
                // board 10918, board 18874).
                state.relocate_wanted = true;
                state.cleanup_wanted = true;
                // cladefs: if enough segments were acknowledged while this checkpoint was in
                // flight, start the next checkpoint now instead of waiting for another
                // acknowledgement (board 16813). Require `slots.acknowledged_segments > slots.checkpointed`
                // so `checkpoint_every == 0` never re-schedules with no fresh acknowledgements
                // (review 947 #5455).
                state.slots.maybe_checkpoint(self.options.checkpoint_every, 4260, stop, || {
                    Self::checkpointing(writer.clone())
                });
                Ok(())
            }
            Happened::StateWritten(done) => {
                state.slots.state_work = None;
                done.map_err(Failure::from)
            }
            Happened::WalDetachDue => {
                state.slots.wal_detach_wait = None;
                state.slots.wal_detach_ready = true;
                Ok(())
            }
            Happened::WalDetached(done) => {
                state.slots.wal_detach_work = None;
                state.slots.wal_detach_ready = false;
                match done {
                    Ok(_) => Ok(()),
                    Err(err) => Err(writer.stopped().unwrap_or(err).into()),
                }
            }
            Happened::Relocated(allowance, ended) => {
                state.relocating = None;
                self.relocation.lock().unwrap().take();
                if let Err(err) = &ended {
                    log::warn!("cladefs: relocating cell {}: {err:#}", writer.cell());
                }
                // What it committed counts, failing after or not.
                state.credit.spent(allowance, relocations::relocated(&ended).bytes);
                Ok(())
            }
        }
    }

    async fn punch_logged(&self, writer: &Writer<B>) {
        if let Err(err) = self.cell().punch_dead_local_segments().await {
            log::warn!("cladefs: punching dead local segments for cell {}: {err:#}", writer.cell());
        }
    }

    async fn wind_down_clean(
        &self,
        writer: &Writer<B>,
        segments: u64,
        acknowledged_segments: u64,
        checkpointed: u64,
        freed: Option<u64>,
    ) {
        // A checkpoint on clean shutdown (doc-7, Checkpoints), skipped below
        // `checkpoint_min_on_close` once the cell already has a checkpoint and the
        // head's checkpoint covers every segment that freed extents and every named
        // version (hotbed question 535, board 11995, board 13938, hotbed question
        // 584). Checking each by its segment against `head.checkpoint` covers those
        // in flight during a periodic checkpoint, or past a failed one; versions,
        // named in the head, also those persisted across an unclean stop.
        let uncheckpointed = acknowledged_segments.saturating_sub(checkpointed);
        let head = writer.head();
        let checkpoint_at = head.checkpoint.map(|(at, _)| at);
        let uncovered = |segment: u64| checkpoint_at.is_none_or(|at| segment > at);
        let no_checkpoint_yet = checkpoint_at.is_none();
        let uncheckpointed_free = freed.is_some_and(uncovered);
        let uncheckpointed_version = head.versions.iter().any(|version| uncovered(version.at));
        let checkpointing = uncheckpointed >= self.options.checkpoint_min_on_close
            || (uncheckpointed > 0 && no_checkpoint_yet)
            || uncheckpointed_free
            || uncheckpointed_version;
        let checkpoint_handoff_safe = if checkpointing {
            match self.checkpoint_unless_cut(writer).await {
                Ok(completed) => completed,
                Err(()) => {
                    return self.fail(writer, Failure::msg("the uploader stopped, cut short"));
                }
            }
        } else {
            true
        };
        // Clean shutdown: all durable local commits are now cold-acknowledged, so
        // clear `Record::wal = None` via CAS before close returns (boards 16717,
        // 17308).
        if let Some(volume_head) = self.volume_head.get() {
            let cold_acked = self.progress().head_acknowledged;
            let cell = self.cell().clone();
            match Self::detach_volume(volume_head, writer, cold_acked, cell).await {
                Ok(_) => {}
                Err(err) => {
                    log::warn!(
                        "cladefs: detaching durable volume marker on close for cell {}: {err}",
                        writer.cell()
                    );
                }
            }
        }
        // cladefs: having uploaded nothing, nor run a periodic checkpoint (nor relocated,
        // which follows one), its taking is the next opening's here to go on from
        // (board 16305): nothing of this one's reached the bucket past what its head
        // names, which minted no sequence a writer of the same epoch would mint again.
        // A close checkpoint that completed and counted (`checkpoint_handoff_safe`)
        // summarizes only the recovered state into `held.head` without minting segments
        // or sequences, so keeping the taking avoids a redundant take + epoch bump and
        // preserves `take_leftovers` across `CreateCell(take)` -> `open_cell` after an
        // uncheckpointed free or version (board 18874).
        let reopenable = segments == 0 && checkpointed == 0 && checkpoint_handoff_safe;
        if let Some(host) = &self.host
            && let Some(&token) = self.token.get()
            && let Some(held) = writer.held_for_handoff().await
        {
            let of = (writer.cell(), self.cell().bucket());
            host.takings.keep(of, token, Kept::of(held, reopenable));
        }
        self.fail(writer, Failure::msg("the uploader stopped"));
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
        mode: relocations::RoundMode,
    ) -> Round {
        let (cell, uploads) = (self.cell().clone(), self.uploads.clone());
        let (fetching, cache) = (self.options.fetching.clone(), self.options.cache.clone());
        let host = self.host.clone();
        let (ended, round) = futures::channel::oneshot::channel();
        let (abort, registration) = futures::future::AbortHandle::new_pair();
        let (done, gone) = futures::channel::oneshot::channel::<()>();
        *self.relocation.lock().unwrap() = Some((abort, gone));
        let ending = async move {
            fail::fail_point!("upload::relocating", |_| Err(anyhow::anyhow!("failpoint")));
            let budgets = relocations::Budgets { uploads: &uploads, fetching, cache };
            relocations::round(
                &cell,
                &writer,
                (&bucket, budgets),
                &pins,
                host.as_ref(),
                allowance,
                mode,
            )
            .await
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
        progress.failed = Some(err.clone());
        drop(progress);
        self.changed.notify(usize::MAX);
        // An uploader failing in a `DrainMode::Wal` drain, stopping or not (a connection's going
        // uploads before its cell closes), that leaves commits not uploaded and nothing fencing
        // them ([`Shared::wal_drains`]: an `Fsync::Ordered` cell's, an unfenced `Fsync::Wal`
        // cell's) fails the drain, which would otherwise find its uploaders gone and say it is
        // clean (board 17370).
        if let Some(host) = &self.host
            && host.wal_draining()
            && !self.wal_drains()
            && !self.all_uploaded()
        {
            host.record_wal_drain_failure(format!(
                "cell {}'s uploader stopped with commits not uploaded: {err}",
                writer.cell()
            ));
        }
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
    ) -> Result<Option<Arc<Writer<B>>>, Failure> {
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
                let root = self.start_root(recovering, options, bucket, (holder, owner), cancel);
                return Box::pin(root).await;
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
                // A fork whose restore never finished is no cell (`Made::Forking`).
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
            let open_cell = host_fs::blocking_async(|| recovering.open(options, opening)).await?;
            assert!(self.cell.set(Arc::new(open_cell)).is_ok(), "an uploader opens its cell once");
            self.hold_ring(&keys);
            let mut progress = self.progress();
            progress.recorded_through(u64::MAX);
            return Ok(None);
        }
        // Run conditional-write probing concurrently with read-only head validation and
        // checkpoint/segment recovery so `defer_warm` daemons hide the probe RTTs completely
        // behind `take`'s read path while still guaranteeing `probed` completes before any
        // conditional write (`head::take`).
        let probed = probe.take().unwrap_or_else(|| futures::future::ok(()).boxed()).shared();
        let read_and_recover = async {
            let read = match initial_head {
                Some(read) => read,
                None => head::read(&**bucket, cell).await?,
            };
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
                self.options.force_drop_wal
                    || head::lost_attachment(&**bucket, &found, self.explicit_wal_id()).await?,
            )?;
            if let Some(required_wal) = self.options.require_wal
                && found.wal != Some(required_wal)
            {
                return Err(Failure::from(bucket_cell::Error::Fenced));
            }
            // Refuse WAL-level cells BEFORE key unwrap and BEFORE `head::take` on hosts without a
            // durable volume (or on buckets not yet ratcheted to `STORAGE_WAL`) so a non-WAL host
            // never fences a live writer or force-drops a marker before failing (review 899 #5291,
            // #5292).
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
        let ((read, before, _pre_ring), ()) =
            cancel.run(futures::future::try_join(read_and_recover, probed)).await?;
        // cladefs: its head taken by this placement, in one conditional write that gives the cell
        // what it lacks (TASK-515): a new cell's KEK from the host's pool, wrapped by its tenant's
        // ahead (every cell is encrypted, TASK-411.28), its DEK, and the kind of the cell, unless
        // it is of another (`OtherKind`, doc-20). Not a version's, which no writer
        // takes, and any number of hosts open at once. A cell with no head is no cell: its maker
        // makes it, before its cell opens (`lifecycle::create`), and no taking does.
        let taking = self.taking(holder, placement, recovering.kind());
        // cladefs: this host's own taking of the cell, which its last opening here left, the
        // head's still, its object unwritten since: gone on from with no take, which would wait out
        // the head's last write on GCS (board 16305). Nor of another placement's token, nor when
        // upgrading an `Ordered` head to `Fsync::Wal` (which must persist `head.level = Some(Wal)`
        // via `head::take`, review 916 #5357).
        let kept = self
            .options
            .require_wal
            .is_none()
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
        let (held, cell_keys) = match kept {
            Some(Kept { held, .. }) => {
                self.holders.lock().unwrap().0 = held.head.holder;
                let cell_keys = CellKeys::of(cell, &held.head, kms.clone());
                (held, cell_keys)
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
                (held, cell_keys)
            }
        };
        // cladefs: the host serves a cell of the tenant's: its pool of new cell KEKs, which forks
        // of its cells into new cells take, filled off this path (TASK-411.4).
        kms.refill(cell);
        let keys = keys::ring(&**bucket, &cell_keys, cell, &held.head, true).await?;
        let writer = Writer::holding_with_cleanup(
            bucket.clone(),
            cell,
            held,
            before,
            keys,
            self.options.inline_cleanup,
        )
        .await?;
        let opened = Box::pin(self.opened(writer, bucket, recovering, options, placement)).await?;
        Ok(Some(opened))
    }

    /// cladefs: a taking by `holder` at the placement `token`, of the cell of `kind`.
    fn taking(
        &self,
        holder: u64,
        token: u64,
        kind: Option<bucket_cell::cell::Kind>,
    ) -> head::Taking {
        head::Taking {
            holder,
            token,
            kind,
            keys: None,
            for_promotion: false,
            wal: self.explicit_wal_id(),
            force_drop_wal: self.options.force_drop_wal,
            require_wal: self.options.require_wal,
            level: (self.options.fsync == bucket_cell::layout::Fsync::Wal)
                .then_some(bucket_cell::layout::Fsync::Wal),
            ordered_recovery_epochs: Vec::new(),
            require_ordered_lineage: false,
        }
    }

    /// cladefs: synchronously creates a new root cell's claimed head in the bucket at epoch 1
    /// (`PutMode::Create` with `token`, `kind`, `keys`, and `level`), then opens the cell on that
    /// writer before returning. If bucket creation fails, the caller discards the staging
    /// directory and returns the error.
    async fn start_root(
        self: &Arc<Self>,
        recovering: Recovering<D>,
        options: crate::Options,
        bucket: &Arc<B>,
        (holder, owner): (u64, u64),
        mut cancel: Cancel,
    ) -> Result<Option<Arc<Writer<B>>>, Failure> {
        let cell = recovering.cell();
        let placement = recovering.token().unwrap_or(self.options.token);
        let storage = cancel.run(bucket.storage_for(cell)).await?;
        let is_wal = self.options.fsync == bucket_cell::layout::Fsync::Wal;
        if is_wal && self.explicit_wal_id().is_none() {
            return Err(Failure::WalUnavailable);
        }
        if is_wal && storage < bucket_cell::layout::STORAGE_WAL {
            return Err(bucket_cell::Error::FormatGated {
                family: "storage",
                needed: bucket_cell::layout::STORAGE_WAL,
                gated: storage,
            }
            .into());
        }
        let level = is_wal.then_some(bucket_cell::layout::Fsync::Wal);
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
        let (head, cell_keys) = cancel.run(keys::root_taken(kms, cell, planned)).await?;
        let head = Head { fast_wal: None, ..head };
        cancel.check()?;
        let held = lifecycle::create_taken(&**bucket, cell, head).await?;
        kms.refill(cell);
        let keys = keys::ring(&**bucket, &cell_keys, cell, &held.head, true).await?;
        let (state, _) = bucket_cell::writer::newborn(cell, held.head.epoch);
        let before =
            Recovered { state, head: None, touched: BTreeSet::new(), layer: None, freed: None };
        let writer = Writer::holding_with_cleanup(
            bucket.clone(),
            cell,
            held,
            Some(before),
            keys,
            self.options.inline_cleanup,
        )
        .await?;
        let opened = Box::pin(self.opened(writer, bucket, recovering, options, placement)).await?;
        Ok(Some(opened))
    }

    /// cladefs: the cell `recovering` recovered, opened with `writer`, which holds its head, taken
    /// with the fencing token `placement`, then the cell opened as the writer found it. Returns the
    /// writer.
    async fn opened(
        &self,
        writer: Writer<B>,
        _bucket: &Arc<B>,
        mut recovering: Recovering<D>,
        options: crate::Options,
        placement: u64,
    ) -> Result<Arc<Writer<B>>, Failure> {
        let (cache, parts) = (self.options.cache.clone(), self.options.held.clone());
        let writer = Arc::new(writer.uploading_within(self.uploads.clone()));
        let keys = writer.keys().clone();
        // Propagate the target cell's owning bucket storage gate into `LocalCell` framing and WAL
        // recovery so routed member cells respect their member bucket's ratchet (board 15225).
        recovering.with_bucket_storage(writer.storage());

        let head_now = writer.head();
        let head_level = head_now.level;
        let head_wal = writer.wal();
        let is_wal = self.options.fsync == bucket_cell::layout::Fsync::Wal
            || head_level == Some(bucket_cell::layout::Fsync::Wal);
        if is_wal && self.explicit_wal_id().is_none() {
            return Err(Failure::WalUnavailable);
        }
        // `replayOnlyIfHeadMatches` (Wal.tla): when an already-`Fsync::Wal` cell opens with
        // `<C>head.wal == None` (crash before `set_wal` CAS or after foreign `force_drop_wal`),
        // discard any un-uploaded local segments so un-acked or force-dropped commits can never
        // resurrect on reopen (preserve local commits when `head_wal` matches or on an in-place
        // `Ordered -> Wal` upgrade where `prior_level != Some(Fsync::Wal)`).
        let discard_stale_wal =
            writer.prior_level() == Some(bucket_cell::layout::Fsync::Wal) && head_wal.is_none();
        if discard_stale_wal {
            log::warn!(
                "cladefs: discarding stale local WAL on reopen for cell {} (prior_level={:?}, head_wal=None)",
                writer.cell(),
                writer.prior_level()
            );
            recovering =
                host_fs::blocking_async(move || -> Result<Recovering<D>, anyhow::Error> {
                    recovering.drop_wal()?;
                    Ok(recovering)
                })
                .await?;
        }
        let state = writer.state();
        let cold_acked = state.last_commit.map_or(0, epoch_of);
        let layer = writer.layer();
        let taken = Some(TakenCell::of(head_now, &state, writer.chain()));
        let opening = Opening { state, layer, taken, cache, keys: keys.clone(), held: parts };
        let open_cell =
            Arc::new(host_fs::blocking_async(|| recovering.open(options, opening)).await?);
        let local_epoch = open_cell
            .last_commit()
            .map_err(|err| Failure::Local(Arc::new(err.context("reading local commit"))))?;

        // Initialize the per-cell `Record::wal` controller from the recovered local cell
        // directory (boards 16717, 17272, 17308). No separate WAL replay is needed because
        // `cell_dir` itself sits on the durable volume with 1:1 commit numbering.
        let recovered_pending = if local_epoch > cold_acked { local_epoch } else { 0 };
        let volume_head = Arc::new(crate::wal_volume::VolumeHeadAttachment::new(
            head_wal,
            cold_acked,
            recovered_pending,
        ));
        // OnceLock: initialized once when the cell opens.
        let _ = self.volume_head.set(volume_head.clone());

        if local_epoch > cold_acked {
            // Kick uploader immediately so durable local commits upload to cold object storage.
            self.progress().wanted = true;
            self.wake.notify_one();
        } else if head_wal.is_some()
            && !(*self.wal_detach_idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                == None
                && self.options.require_wal.is_none()
                && is_wal)
        {
            // Cold object storage already holds every commit from `cell_dir`, and this opening
            // does not keep `Record::wal` attached across idle periods (e.g. a startup drainer or
            // explicit `wal_detach_idle`): clear `Record::wal = None` right away.
            let cell = open_cell.clone();
            match Self::detach_volume(&volume_head, &writer, cold_acked, cell).await {
                Ok(_) => {}
                Err(err) => {
                    log::warn!(
                        "cladefs: clearing caught-up volume marker for cell {}: {err}",
                        writer.cell()
                    );
                }
            }
        }
        if is_wal {
            self.wal_active.store(true, std::sync::atomic::Ordering::Release);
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

    /// The cell's writer, or the uploader's terminal failure if it stopped; none for a version
    /// cell.
    pub(crate) fn writer_or_failed(&self) -> Result<Option<Arc<Writer<B>>>, Failure> {
        if let Some(failed) = self.failed() {
            return Err(failed);
        }
        Ok(self.writer())
    }

    /// `writer` took the cell, with the fencing token `token`: the cell's commits are uploaded,
    /// its forks made, and what the cell's write-ahead log holds after them is the uploader's to
    /// upload.
    fn took(&self, writer: &Arc<Writer<B>>, token: u64) {
        *self.writer.lock().unwrap() = Some(writer.clone());
        // madsim supplies the virtual clock through clock_gettime and gettimeofday.
        let taking = Taking { token, epoch: writer.epoch(), taken: SystemTime::now() };
        let recovered = writer.state().last_commit;
        let mut progress = self.progress();
        (progress.next_sequence, progress.taking) = (writer.chain().next_sequence(), Some(taking));
        progress.in_bucket = recovered.map_or(0, epoch_of);
        if let Some(last) = recovered {
            progress.recorded_through(epoch_of(last));
        }
        drop(progress);
        if self.options.inline_cleanup && writer.has_take_leftovers() {
            self.wake.notify_one();
        }
        self.changed.notify(usize::MAX);
    }

    /// Writes `writer`'s clean-shutdown checkpoint, unless the uploader is cut short
    /// ([`Uploader::cut_short`]) or its cell enters `DrainMode::Wal` shutdown first
    /// ([`Shared::wal_drains`]; `Err(())` then), so a slow checkpoint PUT never stalls a
    /// foreground VM waiting to reopen the cell or a fast WAL shutdown.
    /// Returns `Ok(true)` if the checkpoint completed and counted cleanly (safe for
    /// same-epoch taking handoff), `Ok(false)` if skipped or failed (do not hand off),
    /// or `Err(())` if cut short or WAL-draining.
    async fn checkpoint_unless_cut(&self, writer: &Writer<B>) -> Result<bool, ()> {
        let mut checkpointing = std::pin::pin!(writer.checkpoint());
        let mut wal_drain_rx = self.host.as_ref().map(|h| h.wal_drain_rx());
        loop {
            let mut woken = std::pin::pin!(self.wake.notified());
            woken.as_mut().enable();
            // Its progress let go before `wal_drains`, which locks it.
            let (cut, skip) = {
                let progress = self.progress();
                (progress.cut, progress.skip_close_checkpoint)
            };
            if cut || self.wal_drains() {
                return Err(());
            }
            if skip {
                // Continue clean shutdown, including detaching the durable volume.
                return Ok(false);
            }
            let drain_changed = async {
                match wal_drain_rx.as_mut() {
                    Some(rx) => {
                        if rx.changed().await.is_err() {
                            // Host watch sender gone; stop waking on this branch rather than spinning.
                            std::future::pending::<()>().await;
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let mut drain_changed = std::pin::pin!(drain_changed);
            let cancel = futures::future::select(woken, drain_changed.as_mut());
            match futures::future::select(checkpointing.as_mut(), cancel).await {
                futures::future::Either::Left((done, _)) => match done {
                    Ok(_) => return Ok(true),
                    Err(err) => {
                        log::warn!("cladefs: checkpointing cell {}: {err}", writer.cell());
                        return Ok(false);
                    }
                },
                futures::future::Either::Right(_) => continue,
            }
        }
    }

    /// cladefs: opens `cell`, whose head is `head`, as a copy of its version `id`,
    /// which the head must name (TASK-476, board 18895): acquires an expiring [`ReaderPin`] under
    /// `<C>refs/<at>/`, re-verifies the trusted head (`states::trusted_waiting`) to confirm the
    /// exact version `(id, at, epoch)` is still named, starts the shared background [`PinKeeper`]
    /// to refresh it within `PIN_LIVE` and delete it on close, then recovers the version's state
    /// and keys. Fails hard if the keeper cannot be written (read-only bucket, storage ratchet
    /// below `STORAGE_READER_PINS`) or if the version was dropped or shredded before verification.
    async fn version(
        &self,
        bucket: &Arc<B>,
        cell: CellId,
        head: Head,
        id: u64,
    ) -> Result<(Recovered, Arc<Ring>), Failure> {
        if head.deleted() {
            return Err(Failure::VersionDropped);
        }
        if head.shredded {
            return Err(bucket_cell::keys::shredded(cell).into());
        }
        let Some(version) = head.version(id).copied() else {
            return Err(Failure::VersionDropped);
        };
        let origin = Origin { parent: cell, at: version.at, epoch: version.epoch };
        let acquired_at = bucket_cell::reader_pin::PinLease::now();
        let pin = bucket_cell::reader_pin::ReaderPin::acquire(&**bucket, cell, origin.at).await?;
        // Stash immediately on `Shared` so cancellation during `trusted_waiting` (before
        // `PinKeeper` starts) still releases the pin in `Shared::wind_up` (review 1478 #6349).
        *self.pending_version_pin.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((bucket.clone(), pin));
        fail::fail_point!("upload::version_after_pin");
        bucket_cell::buggify::maybe_yield("upload::version_after_pin").await;
        if upload_site(5895, 0.25) {
            bucket_cell::buggify::hold(Duration::from_secs(2)).await;
        }
        let trusted = bucket_cell::states::trusted_waiting(&**bucket, cell).await;
        let lease = bucket_cell::reader_pin::PinLease::new(acquired_at);
        let verified = match trusted {
            Err(err) => Err(Failure::from(err)),
            Ok(Some(after)) if after.deleted() => Err(Failure::VersionDropped),
            Ok(Some(after)) if after.forking().is_some() => Err(bucket_cell::Error::NoCell.into()),
            Ok(Some(after)) if after.shredded => Err(bucket_cell::keys::shredded(cell).into()),
            Ok(Some(after)) => {
                let still_named = after
                    .version(id)
                    .is_some_and(|named| named.at == origin.at && named.epoch == origin.epoch);
                if !still_named {
                    Err(Failure::VersionDropped)
                } else if lease.is_expired_at(bucket_cell::reader_pin::PinLease::now()) {
                    Err(bucket_cell::Error::Stale.into())
                } else {
                    Ok(after)
                }
            }
            Ok(None) => Err(Failure::VersionDropped),
        }?;
        let (_, pin) = self
            .pending_version_pin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("pending_version_pin set immediately after acquire");
        let keeper = Arc::new(bucket_cell::reader_pin::PinKeeper::start_on(
            |fut| (self.spawn)(fut),
            bucket.clone(),
            pin,
            lease,
        ));
        let hold = VersionHold::pin(keeper);
        // Store on `Shared` before `AtVersion::recover` so cancellation or error during recovery
        // releases `PinKeeper` cleanly in `Shared::wind_up`.
        *self.version_hold.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(hold.clone());
        let (at_version, recovered, keys) =
            AtVersion::recover(bucket, cell, verified, id, &self.keys, &hold).await?;
        if hold.is_lost() {
            return Err(bucket_cell::Error::Stale.into());
        }
        assert!(self.at_version.set(at_version).is_ok(), "an uploader opens one version");
        Ok((recovered, keys))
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
        // Count the logical local WAL segments covered by these acknowledged bucket objects so
        // periodic checkpoints fire on schedule even when pre-upload coalescing collapses several
        // local segments into fewer bucket objects.
        let count: usize = acked
            .iter()
            .map(|u| match &u.spec {
                crate::cell::AckSpec::Single { .. } => 1,
                crate::cell::AckSpec::Continued => 0,
                crate::cell::AckSpec::Coalesced { numbers, .. } => numbers.len(),
            })
            .sum();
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
        let specs: Vec<&crate::cell::AckSpec> =
            in_flight.acknowledging.iter().map(|segment| &segment.spec).collect();
        let (epoch, worker_running) = match self.cell().try_acknowledged_specs(&specs).await {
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

/// A bucket segment uploading: its segment number in `Writer`'s chain, its [`AckSpec`] mapping
/// back to local WAL segment(s), the tag of the commit it ends with, and whether a commit
/// continues past it into the next bucket segment.
struct Uploading {
    segment: u64,
    spec: crate::cell::AckSpec,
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
    /// A background volume `Record::wal = None` head-detach CAS finished (boards 16717, 17308).
    WalDetached(Result<bool, bucket_cell::Error>),
    /// The idle grace window before background POSIX WAL head detachment elapsed.
    WalDetachDue,
    /// The head-swap coalescing window elapsed (hotbed question 535).
    AckDue,
    /// Backoff after a transient local error recording acknowledgements elapsed (board 15015,
    /// review 245).
    AckRetry,
    /// Backoff after a transient local error in `gather` elapsed (board 15015, review 245).
    GatherRetry,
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
    /// Next bucket segment number expected by `Writer::add_segment` (tracks `Writer`'s chain
    /// cleanly even when pre-upload coalescing collapses `m` local segments into `k < m` bucket
    /// segments; board 17309).
    next_bucket_segment: u64,
    /// True after a leading partial continuation (`continued.is_some()`) was submitted verbatim,
    /// forcing the remaining segments of that continuation + its ender onto the verbatim path so
    /// `Queue::acknowledge` never mixes `AckSpec::Single` and `AckSpec::Coalesced` (High #9).
    verbatim_continuation: bool,
    segments: VecDeque<Uploading>,
    uploads: FuturesUnordered<BoxFuture<'static, Result<u64, bucket_cell::Error>>>,
    /// Segment numbers (in `Writer`'s numbering) whose PUTs finished and await acknowledgement.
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
    fn new(next_bucket_segment: u64) -> Self {
        Self { next_bucket_segment, ..Self::default() }
    }
    /// Uploads `segments`, which `writer` took, after those uploading, spawning each upload on
    /// `spawn` so per-segment disk reads, repacking, and HTTP PUTs run concurrently without
    /// serializing inside the single uploader coordinator task (board 17253).
    fn upload<B: bucket_cell::Bucket>(
        &mut self,
        writer: &Arc<Writer<B>>,
        spawn: &Spawn,
        stop_token: &std::sync::OnceLock<std::sync::Weak<RunningUploader>>,
        segments: Vec<Uploading>,
    ) {
        struct AbortOnDrop(futures::future::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        for uploading in segments {
            let (writer, writer_drain, segment) =
                (writer.clone(), writer.clone(), uploading.segment);
            let (tx, rx) = futures::channel::oneshot::channel();
            let (abort, reg) = futures::future::AbortHandle::new_pair();
            let child_token = stop_token.get().and_then(std::sync::Weak::upgrade);
            spawn(
                ChildGuard {
                    future: async move {
                        let work = futures::future::Abortable::new(
                            async move { writer.upload(segment).await.map(|()| segment) },
                            reg,
                        );
                        if let Ok(result) = work.await {
                            // Receiver drops only when `InFlight` is dropped on cancellation/stop.
                            let _ = tx.send(result);
                        } else {
                            // Wait for any detached `spawn_blocking` body read to finish and drop
                            // its `Body` (DiskFile/Cached/PartCache), buffer, and `fetch::Slot`
                            // before releasing `ChildGuard._running` (`RunningUploader` /
                            // `Stopped` / `DirHold`; board 17253).
                            writer_drain.drain_blocking_reads().await;
                        }
                    }
                    .boxed(),
                    _running: child_token,
                }
                .boxed(),
            );
            let abort = AbortOnDrop(abort);
            self.uploads.push(
                async move {
                    let _abort = abort;
                    rx.await.unwrap_or_else(|_| {
                        Err(bucket_cell::Error::Read("segment upload task cancelled".to_owned()))
                    })
                }
                .boxed(),
            );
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

/// Raises `cell`'s bucket head placement token to at least `token` using any locally cached taking
/// `hint` so an already-held epoch raises its token in place without entering `mid_take`, and
/// refreshes `host.takings` when this host still holds `(epoch, holder)`.
pub async fn place_cell_on<B: bucket_cell::Bucket>(
    host: &crate::Host,
    bucket: &B,
    cell: CellId,
    bucket_url: Option<&str>,
    hint: Option<(bucket_cell::head::Held, bool)>,
    token: u64,
) -> Result<(), Failure> {
    let (hint_held, reopenable) = match hint {
        Some((held, reopenable)) => (Some(held), reopenable),
        None => (None, false),
    };
    let (held, same_holder) =
        bucket_cell::lifecycle::place_token(bucket, cell, hint_held, token).await?;
    if same_holder {
        host.takings.keep(
            (cell, bucket_url),
            held.head.token,
            crate::takings::Kept::of(held, reopenable),
        );
    }
    Ok(())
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
                spec: crate::cell::AckSpec::Single { number: seg, shifted: None },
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
                spec: crate::cell::AckSpec::Single { number: seg, shifted: None },
                tag: seg,
                continues: true,
            });
        }
        assert_eq!(giant.room(), IN_FLIGHT);
    }

    #[test]
    fn default_upload_memory_scales_with_host_ram() {
        assert_eq!(default_upload_memory_for(4 << 30), UPLOAD_BYTES);
        assert_eq!(default_upload_memory_for(16 << 30), UPLOAD_BYTES);
        assert_eq!(default_upload_memory_for(32 << 30), 1 << 30);
        assert_eq!(default_upload_memory_for(64 << 30), 2 << 30);
        assert_eq!(default_upload_memory_for(128 << 30), MAX_DEFAULT_UPLOAD_BYTES);
        assert_eq!(default_upload_memory_for(768 << 30), MAX_DEFAULT_UPLOAD_BYTES);
    }

    /// Board 17253: `InFlight` spawns each segment upload on the multi-thread runtime and
    /// `Writer::read_body_for_upload` offloads blocking reads, keeping many segment PUTs in flight
    /// concurrently over real HTTP S3 connections instead of serializing behind one task. Whether
    /// they were is what the server saw in flight at once, not how long the wave took (board
    /// 17546): a clock measures the host's load as much as the uploader.
    #[cfg(all(not(madsim), not(feature = "shuttle")))]
    #[test]
    fn uploader_keeps_many_segment_puts_in_flight_concurrently() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let server = bucket_cell::s3_server::S3Server::start(None);
            let bucket = Arc::new(RoutedBucket::unrouted(server.bucket("conc")));
            let cell_id = bucket_cell::layout::test_cell(42);
            lifecycle::create(&*bucket, cell_id, 1).await.unwrap();
            let dir = crate::MemDir::new();
            let desc = crate::Description { block_size: 4096, capacity: 1 << 30, cell: cell_id };
            crate::LocalCell::make(&dir, desc, None, None).unwrap();
            let recovering = crate::LocalCell::recover_unmade(dir).unwrap();
            let cell_opts = crate::Options {
                segment_size: 64 << 10,
                max_extent: 256 << 10,
                large_extent: 128 << 10,
                ..crate::Options::default()
            };
            let runtime = Runtime {
                handle: tokio::runtime::Handle::current(),
                uploads: Budget::new(bucket_cell::fetch::Limits { requests: 32, bytes: 64 << 20 }),
                keys: keys::testing::host(),
            };
            let options = Options {
                upload_closed: false,
                interval: Duration::from_secs(3600),
                token: 1,
                ..Options::default()
            };
            let (cell, uploader) =
                open(recovering, cell_opts, bucket, (1, options), &runtime).await.unwrap();

            // Write 12 incompressible 64 KiB segments (each cut with a version so pre-upload
            // coalescing keeps them as 12 distinct segment PUTs) while background uploads are
            // paused, then flush all 12 in one concurrent wave.
            const SEGMENTS: usize = 12;
            const { assert!(SEGMENTS <= IN_FLIGHT, "all of the wave's PUTs may go at once") };
            let mut target = 0;
            for i in 1..=SEGMENTS as u64 {
                let mut data = vec![0u8; 64 << 10];
                for (j, byte) in data.iter_mut().enumerate() {
                    let v = (i.wrapping_mul(0x9e37_79b9_7f4a_7c15))
                        .wrapping_add((j as u64).wrapping_mul(0x517c_c1b7_2722_0a95));
                    *byte = (v ^ (v >> 32)) as u8;
                }
                let ext = extent_device::ExtentId::new(cell_id.id, i);
                cell.write(ext, 0, &data).await.unwrap();
                cell.commit_ordered(None).await.unwrap();
                target = cell
                    .commit_version(
                        extent_frame::segment::NewVersion { id: i, keep_last: None },
                        false,
                    )
                    .await
                    .unwrap();
            }
            cell.flush().await.unwrap();
            cell.wait_framed().await.unwrap();

            // Each segment's PUT waits for the others, so that all of them are in flight together
            // however late the host's load has the last come in, and one after another never are.
            server.gather_puts(SEGMENTS);
            uploader.uploaded(target).await.unwrap();
            drop(uploader);

            // At least: a head's PUT may come in while the last of the wave are answered.
            assert!(
                server.most_puts_in_flight() >= SEGMENTS,
                "the wave's {SEGMENTS} segment PUTs were not all in flight at once: at most {}",
                server.most_puts_in_flight()
            );
            assert!(
                server.connections() >= 6,
                "expected >= 6 concurrent HTTP connections for 12-segment wave, got {}",
                server.connections()
            );
        });
    }
}
