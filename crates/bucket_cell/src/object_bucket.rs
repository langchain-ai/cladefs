// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A bucket of S3 or GCS, or of anything else the `object_store` crate reaches, under a prefix.
//!
//! Cells rely on conditional writes (doc-7, The head): a create where an object is must fail,
//! and an update of a version that is not the object's. `object_store` sends S3's `If-None-Match`
//! and `If-Match`, and GCS's generation preconditions; [`probe`] checks that a backend honours them
//! before anything relies on it, once for each bucket ([`ObjectBucket::probed`]).
//!
//! A bucket counts the requests it makes, by kind, those that fail too, which object storage bills,
//! and the bytes it uploads, by kind of object, and downloads ([`ObjectBucket::stats`]).
//!
//! cladefs: requests that fail, which the helpers of [`crate::bucket`] retry until they answer, it
//! counts by kind ([`Stats::failures`]) and logs, a warning naming the backend's error, the first
//! of a run of failures of a kind and then every [`FAILING_EVERY`], with how many failed, and once
//! the kind answers again (TASK-314): a bucket that keeps failing, full, out of reach or refusing
//! its credentials, stalls its cells' guests' commits at their lag bound (doc-7, decision 3), which
//! the log says why of. And once a write fails, writes of its kind take turns ([`Turns`],
//! TASK-382): one at a time, probing the bucket, until one is answered, then more as more are.
//! Updates take none: each is of its own key, which GCS refuses a write of within about a second of
//! the last, while it takes the others' (TASK-690). A bucket spaces its writes of a key as its
//! backend needs ([`Rewrites`]).
//!
//! cladefs: a level of keys listed by delimiter, it lists a page a request where the backend pages
//! (S3, GCS and Azure, [`PaginatedListStore`]), as many prefixes and objects as the page asks,
//! never the whole level (TASK-395.5): a tenant's millions of cells are listed a page at a time.
//! Files and memory list a level whole, which their pages are cut out of: a directory is read whole
//! by any listing of it, and memory has nothing cheaper.

use crate::bucket::{
    Bucket, ByteRange, Error, LIST_PAGE, Listing, Meta, Object, Page, PutMode, Refusal, Version,
};
use crate::client::Client;
use crate::clock::Clock;
use crate::layout::{self, Kind};
pub use crate::routed::{Resolve, RoutedBucket};
use extent_keys::Zeroizing;
use extent_keys::kms::vars::{
    AWS_CREDENTIAL_VARS, AZURE_CREDENTIAL_VARS, GCP_CREDENTIAL_VARS, unnumbered,
};
use futures::{StreamExt as _, TryStreamExt as _, stream};
use object_store::list::{PaginatedListOptions, PaginatedListStore};
use object_store::path::Path;
use object_store::{
    GetOptions, GetRange, ObjectMeta, ObjectStore, PutOptions, PutPayload, UpdateVersion,
};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A single bucket's objects under a prefix (for multi-bucket routing, wrap in [`RoutedBucket`]).
pub struct ObjectBucket {
    backend: Arc<dyn ObjectStore>,
    /// Sibling cloud store configured with `RetryConfig { max_retries: 0 }` for [`Self::put_once`]
    /// so callers that must revalidate payloads before retrying never have `object_store` retry a
    /// stale body behind their backs (review 556 #3582).
    no_retry: Option<Arc<dyn ObjectStore>>,
    /// cladefs: the same backend, which lists a level of keys a page a request, if it does (S3,
    /// GCS, Azure): none for files and memory, which list it whole (TASK-395.5).
    pages: Option<Arc<dyn PaginatedListStore>>,
    prefix: String,
    counts: Counts,
    /// Whether [`ObjectBucket::probed`] found it honours conditional writes: what it found holds.
    honoured: std::sync::atomic::AtomicBool,
    /// Single-flight gate for [`ObjectBucket::probed`] so concurrent opens or daemon boot warm-up
    /// share one in-flight conditional-write probe instead of running duplicates (board 15702).
    probe_gate: tokio::sync::Mutex<()>,
    /// cladefs: the checkpoints' states its recoveries decoded ([`Bucket::decoded`]).
    decoded: crate::recovery::Decoded,
    /// cladefs: what gives this process's new cells their IDs, out of blocks of the bucket's
    /// (TASK-364).
    objectids: crate::objectid::Allocator,
    /// cladefs: how far apart its backend takes writes of one key, and when it last wrote each
    /// (TASK-690).
    rewrites: Rewrites,
    /// cladefs: its backend's clock, as it dates objects ([`Bucket::now`], board 8467).
    clock: Clock,
    /// cladefs: active storage-version ratchet shared with the owning host (doc-28).
    ratchet: Arc<formats::Ratchet>,
    /// cladefs: whether it lists as S3 Express One Zone's and GCS Rapid's directory buckets do
    /// (doc-33, Keys; [`ObjectBucket::as_directory`]): tests' alone.
    directory: bool,
    /// Effective resolved cloud destination bound into CAS `.origin` markers (board 16098).
    origin_endpoint: String,
    /// Pre-board-16098 legacy endpoint string used solely to recognize and upgrade existing
    /// `.origin` markers on formatted buckets whose `(number, id)` identity matches (review 595
    /// #3761).
    legacy_origin_endpoint: String,
    /// Backend-specific streaming create-if-absent handler ([`Self::put_file_create`], board 15908).
    file_create: FileCreate,
}

/// S3 endpoint, signing, encryption, and requester-pays configuration captured from
/// `AmazonS3Builder` so streaming multipart create preserves all configured S3 options and works
/// without credential lookup when `skip_signature` is set (review 865 #5074/#5075).
#[derive(Clone, Debug)]
pub(crate) struct S3MultipartConfig {
    bucket_endpoint: String,
    unsigned_payload: bool,
    request_payer: bool,
    encryption_headers: Vec<(String, String)>,
    ssec_configured: bool,
}

/// How a bucket performs streaming atomic create-if-absent uploads ([`ObjectBucket::put_file_create`],
/// board 15908).
#[derive(Clone, Debug)]
pub(crate) enum FileCreate {
    /// S3/R2/S3 Express via native multipart upload with `If-None-Match: *` on completion.
    HttpS3 {
        s3: Arc<object_store::aws::AmazonS3>,
        client: reqwest::Client,
        region: String,
        s3_express: bool,
        skip_signature: bool,
        multipart: S3MultipartConfig,
    },
    /// Local file bucket, staged and atomically hard-linked under the directory flock.
    Local(crate::local::Local),
    /// In-memory / test store in this process.
    InProcess,
    /// Cloud Storage over gRPC (`BidiWriteObject` + `MoveObject` create-if-absent).
    Gcs { gcs: Arc<crate::gcs::Gcs>, faults: Option<Arc<crate::faults::Faults>> },
    /// Azure / generic `ObjectStore` via multipart staging + `CopyMode::Create`.
    Staged,
}
/// cladefs: how long after GCS takes a write of an object it takes another: about one a second,
/// refusing more with `429 Too Many Requests` ("The rate of change requests to the object ...
/// exceeds the rate limit", Cloud Storage's quotas: "up to once per second" for one object). S3 and
/// Azure have no such limit (TASK-690).
pub const GCS_REWRITE_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// cladefs: the environment variable that has every bucket a URL reaches space its writes of one
/// key as GCS's do, as far apart as it says (board 16307): a duration, `1s`, `500ms`, `0` for none
/// (or unset). No test, benchmark or soak paid GCS's spacing before, as each ran on a file bucket,
/// so none found the control RPCs waiting it out (board 16305, doc-33's "Why we did not find this
/// first"). A GCS bucket spaces them at least [`GCS_REWRITE_EVERY`] apart whatever it says.
pub const REWRITE_EVERY_VAR: &str = "CLADEFS_BUCKET_REWRITE_EVERY";

/// cladefs: how far apart a bucket of `provider`'s ([`provider_of`]) takes writes of one key: GCS's
/// [`GCS_REWRITE_EVERY`], or what [`REWRITE_EVERY_VAR`] says, whichever is longer.
fn rewrite_every_of(provider: &str) -> Result<std::time::Duration, String> {
    let given = match std::env::var(REWRITE_EVERY_VAR) {
        Ok(every) => {
            spacing(&every).map_err(|error| format!("{REWRITE_EVERY_VAR}={every}: {error}"))?
        }
        Err(std::env::VarError::NotPresent) => std::time::Duration::ZERO,
        Err(error) => return Err(format!("{REWRITE_EVERY_VAR}: {error}")),
    };
    let backend = match provider {
        "gcs" => GCS_REWRITE_EVERY,
        _ => std::time::Duration::ZERO,
    };
    Ok(given.max(backend))
}

/// cladefs: the duration `text` says, as [`REWRITE_EVERY_VAR`] takes it: a count of `ms` or `s`,
/// or `0` (or nothing) for none.
fn spacing(text: &str) -> Result<std::time::Duration, String> {
    let text = text.trim();
    if text.is_empty() || text == "0" {
        return Ok(std::time::Duration::ZERO);
    }
    let (count, unit) = match text.strip_suffix("ms") {
        Some(count) => (count, 1),
        None => (text.strip_suffix('s').ok_or("not a count of ms or s, nor 0")?, 1000),
    };
    let count: u64 = count.parse().map_err(|_| format!("{count:?} is no count"))?;
    let ms = count.checked_mul(unit).ok_or("too long")?;
    Ok(std::time::Duration::from_millis(ms))
}

/// cladefs: how far apart a bucket's backend takes writes of one key, and when the bucket's last
/// write of each was answered, for each write of it to wait out the rest of that time first
/// (TASK-690): GCS's second ([`GCS_REWRITE_EVERY`]), none for other backends, which wait for
/// nothing, unless [`REWRITE_EVERY_VAR`] has them space them as GCS does (board 16307).
#[derive(Debug, Default)]
struct Rewrites {
    every: std::time::Duration,
    written: std::sync::Mutex<Written>,
}

/// cladefs: per-key serialization and next-allowed write instant, of those within
/// [`Rewrites::every`] of their last write or with a write still in flight (board 16699).
#[derive(Debug, Default)]
struct Written {
    at: std::collections::HashMap<Path, Arc<tokio::sync::Mutex<Option<tokio::time::Instant>>>>,
    /// How many it may hold before those past [`Rewrites::every`] are pruned: twice as many as it
    /// kept the last time, so that pruning costs each write a constant share.
    prune_at: usize,
}

/// Holds a key's rewrite turn across a single PUT when [`Rewrites::every`] is non-zero
/// (board 16699): concurrent writes of the same key serialize one [`Rewrites::every`] apart
/// instead of waking together and tripping GCS's 429 rate limit.
struct RewriteSlot {
    guard: tokio::sync::OwnedMutexGuard<Option<tokio::time::Instant>>,
    every: std::time::Duration,
    armed: bool,
}

impl RewriteSlot {
    /// Marks that the backend write has been dispatched; if the future is dropped before
    /// [`Self::wrote`], `Drop` still paces the next write from cancellation time.
    fn arm(&mut self) {
        self.armed = true;
    }

    /// Records that the backend write was answered now and releases the key's turn.
    fn wrote(mut self) {
        *self.guard = Some(tokio::time::Instant::now() + self.every);
        self.armed = false;
    }
}

impl Drop for RewriteSlot {
    fn drop(&mut self) {
        if self.armed {
            *self.guard = Some(tokio::time::Instant::now() + self.every);
        }
    }
}

impl Rewrites {
    /// The fewest keys whose writes are kept before any are pruned.
    const PRUNE_AT: usize = 1024;

    fn written(&self) -> std::sync::MutexGuard<'_, Written> {
        self.written.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Waits until the backend takes another write of `path`: [`Rewrites::every`] after its last
    /// was answered, without reserving a write slot. What it waited is charged to the RPC in
    /// flight, if any ([`crate::waits`], board 16307).
    async fn wait(&self, path: &Path) {
        if self.every.is_zero() {
            return;
        }
        let began = tokio::time::Instant::now();
        let lock = self.written().at.get(path).cloned();
        if let Some(lock) = lock {
            let ready = *lock.lock().await;
            if let Some(ready) = ready {
                tokio::time::sleep_until(ready).await;
            }
        }
        crate::waits::rewritable(began.elapsed());
    }

    /// Waits for `path`'s turn and holds it until the caller's write finishes (board 16699).
    /// Returns `None` when [`Rewrites::every`] is zero so backends without per-key rate limits
    /// pay no locking or allocation and keep concurrent writes parallel.
    async fn acquire(&self, path: &Path) -> Option<RewriteSlot> {
        if self.every.is_zero() {
            return None;
        }
        let began = tokio::time::Instant::now();
        let lock = {
            let now = tokio::time::Instant::now();
            let mut written = self.written();
            if written.at.len() >= written.prune_at.max(Self::PRUNE_AT) {
                written.at.retain(|_, entry| {
                    if Arc::strong_count(entry) > 1 {
                        return true;
                    }
                    match entry.try_lock() {
                        Ok(ready) => ready.is_some_and(|ready| ready > now),
                        // Contended entry has a live waiter/writer; keep it in the map.
                        Err(_) => true,
                    }
                });
                written.prune_at = 2 * written.at.len();
            }
            written
                .at
                .entry(path.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
                .clone()
        };
        let guard = lock.lock_owned().await;
        if let Some(ready) = *guard {
            tokio::time::sleep_until(ready).await;
        }
        crate::waits::rewritable(began.elapsed());
        Some(RewriteSlot { guard, every: self.every, armed: false })
    }
}

/// The kinds of request a bucket makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Request {
    Get,
    /// A GET of a range of an object.
    GetRange,
    Head,
    List,
    /// A PUT where no object is.
    Create,
    /// A PUT of an object's version.
    Update,
    Overwrite,
    Delete,
    /// cladefs: a listing of one level of keys, by delimiter (TASK-395.5).
    ListDelimited,
    /// cladefs: a batch of deletes (TASK-395.5): one request where the backend deletes many at once
    /// (S3's DeleteObjects, of up to 1,000; Azure's, of 256 each), one an object behind it
    /// where it does not (GCS, files, memory), which `object_store` does not say.
    DeleteBatch,
}

impl Request {
    pub const ALL: [Self; 10] = [
        Self::Get,
        Self::GetRange,
        Self::Head,
        Self::List,
        Self::Create,
        Self::Update,
        Self::Overwrite,
        Self::Delete,
        Self::ListDelimited,
        Self::DeleteBatch,
    ];

    /// cladefs: the name of its span ([`crate::trace`], TASK-258).
    pub fn span_name(self) -> &'static str {
        match self {
            Self::Get => "bucket.get",
            Self::GetRange => "bucket.get_range",
            Self::Head => "bucket.head",
            Self::List => "bucket.list",
            Self::Create => "bucket.create",
            Self::Update => "bucket.update",
            Self::Overwrite => "bucket.overwrite",
            Self::Delete => "bucket.delete",
            Self::ListDelimited => "bucket.list_delimited",
            Self::DeleteBatch => "bucket.delete_batch",
        }
    }

    /// cladefs: whether its writes take turns once one failed ([`Turns`], TASK-382): all but an
    /// update, of a key of its own, a cell's head, which says nothing of the backend by failing as
    /// GCS refuses a write of a key within about a second of the last, while it takes others'; it
    /// backs off alone, as its retries do (TASK-690).
    fn takes_turns(self) -> bool {
        !matches!(self, Self::Update)
    }

    /// Its name in [`Stats::line`].
    pub fn name(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::GetRange => "get-range",
            Self::Head => "head",
            Self::List => "list",
            Self::Create => "create",
            Self::Update => "update",
            Self::Overwrite => "overwrite",
            Self::Delete => "delete",
            Self::ListDelimited => "list-delimited",
            Self::DeleteBatch => "delete-batch",
        }
    }
}

/// The kinds of object a bucket uploads, by their keys (doc-7, Layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Upload {
    Segments,
    /// Extents stored on their own.
    Extents,
    Checkpoints,
    /// Cells' records and heads, and whatever else.
    Other,
}

impl Upload {
    pub const ALL: [Self; 4] = [Self::Segments, Self::Extents, Self::Checkpoints, Self::Other];

    fn of(key: &str) -> Self {
        match layout::kind(key) {
            Kind::Segment { .. } => Self::Segments,
            Kind::Extent { .. } => Self::Extents,
            Kind::Checkpoint { .. } => Self::Checkpoints,
            _ => Self::Other,
        }
    }

    /// Its name in [`Stats::line`].
    pub fn name(self) -> &'static str {
        match self {
            Self::Segments => "segments",
            Self::Extents => "extents",
            Self::Checkpoints => "checkpoints",
            Self::Other => "other",
        }
    }
}

#[derive(Default)]
struct Counts {
    requests: [AtomicU64; Request::ALL.len()],
    /// The nanoseconds the requests of each kind took, each from its start to its answer.
    request_ns: [AtomicU64; Request::ALL.len()],
    uploaded: [AtomicU64; Upload::ALL.len()],
    downloaded: AtomicU64,
    /// cladefs: the requests of each kind that failed, unanswered (TASK-314).
    failures: [AtomicU64; Request::ALL.len()],
    /// cladefs: the run of failures of each kind going on, if one is.
    failing: [Failing; Request::ALL.len()],
    /// cladefs: the turns the writes of each kind take, since one failed (TASK-382).
    turns: [Turns; Request::ALL.len()],
}

/// cladefs: the writes of a kind in flight at once once one failed (TASK-382): one, a probe of the
/// bucket, after [`backoff`] of the failures in a row since the last answer, until one is
/// answered; then one more for each answered, as TCP's slow start opens its window, doubling each
/// round trip, until [`Turns::OPEN`], when none waits for a turn any more.
///
/// Each write sends its object whole, every try of it (and `object_store` tries each several times
/// before it says it failed). Every write of a host's uploads, as many as its upload memory holds,
/// sending its object to a full or failing bucket again and again, each as its own backoff said,
/// was most of the extent daemon's CPU in the qualification's bucket soak: the kernel's copies into
/// the sockets and the pages it zeroed for them, 1,200 of its 1,580 s on the test host. And as the
/// bucket answers again, those waiting don't all go at once: RustFS on a slow disk refused such a
/// rush (`SlowDown`), failing each write it refused again, until the soak ran out of time.
#[derive(Default)]
struct Turns {
    window: std::sync::Mutex<Window>,
    /// Told as a write's turn ends, the window opens, or a write fails.
    changed: tokio::sync::Notify,
}

#[derive(Default)]
struct Window {
    /// The writes that may be in flight at once, taking turns; none, if no write takes a turn.
    limit: Option<u64>,
    /// The writes in flight with a turn.
    in_flight: u64,
    /// The writes that failed in a row, and when the latest did, which the next probe goes
    /// [`backoff`] after.
    failed: u32,
    last: Option<tokio::time::Instant>,
}

impl Turns {
    /// The window at which no write waits for its turn any more: the host's uploads' PUTs at once
    /// (`cladefs::bucket`'s `UPLOADS`).
    const OPEN: u64 = 64;

    fn window(&self) -> std::sync::MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Waits for a write's turn, if writes take turns: until fewer than the window are in flight,
    /// and, after a failure, [`backoff`] of the failures in a row passed since the latest. Its turn
    /// lasts until what it returns is dropped, as the write is answered.
    async fn turn(&self) -> Option<Turn<'_>> {
        loop {
            // Told of a change from before the window is looked at, so that none goes unseen.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let due = {
                let mut window = self.window();
                let Some(limit) = window.limit else { return None };
                let due = window.last.map(|last| last + backoff(window.failed));
                let now = tokio::time::Instant::now();
                if window.in_flight < limit && due.is_none_or(|due| due <= now) {
                    window.in_flight += 1;
                    return Some(Turn(self));
                }
                due.filter(|due| *due > now)
            };
            match due {
                Some(due) => {
                    let sleeping = std::pin::pin!(tokio::time::sleep_until(due));
                    futures::future::select(sleeping, &mut changed).await;
                }
                None => changed.await,
            }
        }
    }

    /// A write of the kind failed: one at a time from now on, each after [`backoff`].
    fn failed(&self) {
        let mut window = self.window();
        window.limit = Some(1);
        window.failed = window.failed.saturating_add(1);
        window.last = Some(tokio::time::Instant::now());
        drop(window);
        self.changed.notify_waiters();
    }

    /// A write of the kind was answered: one more in flight at once, or none waiting from
    /// [`Turns::OPEN`] on.
    fn answered(&self) {
        let mut window = self.window();
        let Some(limit) = window.limit else { return };
        (window.failed, window.last) = (0, None);
        window.limit = Some(limit + 1).filter(|limit| *limit < Self::OPEN);
        drop(window);
        self.changed.notify_waiters();
    }
}

/// A write's turn ([`Turns::turn`]), until it drops.
struct Turn<'a>(&'a Turns);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.window().in_flight -= 1;
        self.0.changed.notify_waiters();
    }
}

/// cladefs: how often a run of failures of requests of a kind is logged again, with how many
/// failed, after its first (TASK-314).
pub const FAILING_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// cladefs: the run of failures of requests of one kind going on, if one is: since its first, until
/// one of the kind is answered (TASK-314).
#[derive(Default)]
struct Failing {
    /// Whether one is going on, which an answer looks at alone.
    on: std::sync::atomic::AtomicBool,
    run: std::sync::Mutex<Option<Run>>,
}

struct Run {
    began: tokio::time::Instant,
    failed: u64,
    /// When it was last logged, and how many had failed then.
    logged: tokio::time::Instant,
    failed_logged: u64,
}

impl Failing {
    /// A request of `request`'s kind, of `object`, failed with `error`, which it logs if it is the
    /// first of a run, or the run was last logged [`FAILING_EVERY`] ago.
    fn failed(&self, request: Request, object: &str, error: &object_store::Error) {
        let now = tokio::time::Instant::now();
        let mut run = self.run.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.on.store(true, Ordering::Relaxed);
        let kind = request.name();
        let Some(run) = run.as_mut() else {
            *run = Some(Run { began: now, failed: 1, logged: now, failed_logged: 1 });
            let error = cause(error);
            log::warn!(
                kind, object, error:%;
                "object storage: {kind} requests failing, retried until they answer: {object}: \
                 {error}"
            );
            return;
        };
        run.failed += 1;
        if now.duration_since(run.logged) >= FAILING_EVERY {
            let (failed, since) = (run.failed, now.duration_since(run.began).as_secs());
            let lately = run.failed - run.failed_logged;
            (run.logged, run.failed_logged) = (now, run.failed);
            let error = cause(error);
            log::warn!(
                kind, object, failed, error:%;
                "object storage: {kind} requests still failing: {failed} failed in {since} s, \
                 {lately} since last said; the latest, {object}: {error}"
            );
        }
    }

    /// A request of `request`'s kind was answered: a run of failures going on ends, which it logs.
    fn answered(&self, request: Request) {
        if !self.on.load(Ordering::Relaxed) {
            return;
        }
        let mut run = self.run.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.on.store(false, Ordering::Relaxed);
        if let Some(run) = run.take() {
            let (kind, failed) = (request.name(), run.failed);
            let since = run.began.elapsed().as_secs();
            log::info!(
                kind, failed;
                "object storage: {kind} requests answered again, {failed} having failed in \
                 {since} s"
            );
        }
    }
}

/// cladefs: what `error` says, and each error it says it came from that it does not say already: a
/// file bucket's full disk is an `io::Error` behind `object_store`'s own, which may not say it.
fn cause(error: &object_store::Error) -> String {
    let mut said = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(error) = source {
        let says = error.to_string();
        if !said.contains(&says) {
            said = format!("{said}: {says}");
        }
        source = error.source();
    }
    said
}

/// What a bucket did so far: its requests by kind and how long they took, the bytes it uploaded by
/// kind of object, and the bytes it downloaded; cladefs: and the requests that failed, by kind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub requests: [u64; Request::ALL.len()],
    pub request_ns: [u64; Request::ALL.len()],
    pub uploaded: [u64; Upload::ALL.len()],
    pub downloaded: u64,
    pub failures: [u64; Request::ALL.len()],
}

impl Stats {
    pub fn requests(&self, request: Request) -> u64 {
        self.requests[request as usize]
    }

    /// cladefs: the requests of kind `request` that failed, unanswered, each retried (TASK-314):
    /// not those the protocol answers (no object, one there, another version), which are answers.
    pub fn failures(&self, request: Request) -> u64 {
        self.failures[request as usize]
    }

    /// The nanoseconds the requests of kind `request` took in all, each from its start to its
    /// answer (TASK-165.11): what waiting for the bucket costs, by kind.
    pub fn request_ns(&self, request: Request) -> u64 {
        self.request_ns[request as usize]
    }

    pub fn uploaded(&self, upload: Upload) -> u64 {
        self.uploaded[upload as usize]
    }

    /// The stats as one line, which `scripts/bench-report.py` reads from the extent daemon's log:
    /// `object-store:`, then `NAME=COUNT` for each kind of request, `up-NAME=BYTES` for each kind
    /// of object, `down=BYTES`, `NAME-ns=NANOSECONDS` for each kind of request, and cladefs's
    /// `failed-NAME=COUNT` for each kind of request (TASK-314).
    pub fn line(&self) -> String {
        let mut line = "object-store:".to_owned();
        for request in Request::ALL {
            line += &format!(" {}={}", request.name(), self.requests(request));
        }
        for upload in Upload::ALL {
            line += &format!(" up-{}={}", upload.name(), self.uploaded(upload));
        }
        line += &format!(" down={}", self.downloaded);
        for request in Request::ALL {
            line += &format!(" {}-ns={}", request.name(), self.request_ns(request));
        }
        for request in Request::ALL {
            line += &format!(" failed-{}={}", request.name(), self.failures(request));
        }
        line
    }
}

impl Counts {
    /// Counts a request of kind `request`, made now, for the object at `path` (or the objects
    /// under it), and, once what it returns is dropped, as the request is answered, how long it
    /// took. cladefs: its span starts, a child of what made the request (TASK-258).
    fn request<'a>(&'a self, request: Request, path: Option<&'a Path>) -> Timed<'a> {
        self.requests[request as usize].fetch_add(1, Ordering::Relaxed);
        let span = crate::trace::Span::start(request.span_name());
        if let Some(path) = path {
            span.set_with(crate::trace::OBJECT_KEY, || path.to_string());
        }
        let started = std::time::Instant::now();
        Timed { counts: self, request, started, span, path, range: None }
    }
}

/// A request counted ([`Counts::request`]), whose time is counted as this drops; cladefs: and its
/// span ended, which [`Timed::answered`] tells how it went (TASK-258).
struct Timed<'a> {
    counts: &'a Counts,
    request: Request,
    started: std::time::Instant,
    span: crate::trace::Span,
    /// cladefs: its object, or the objects under it, as [`Timed::answered`] logs it.
    path: Option<&'a Path>,
    /// cladefs: the bytes of it a ranged read asked for, which [`Timed::answered`] logs too: what
    /// says which parts it fetched (board 16968).
    range: Option<ByteRange>,
}

impl Timed<'_> {
    /// `answered`, the request's answer, as cells take it ([`error`]), said on its span: its
    /// bytes, as `bytes` counts those of what it answered, or its error. cladefs: and logged, at
    /// debug, with its kind, object, time, and bytes or error (TASK-260): in the extent daemon,
    /// its log gives the record the guest request the work is for, if any (`cladefs::request`). A
    /// failure, unanswered, is counted and logged as [`Failing`] says, with the backend's error
    /// (TASK-314); an answer ends a run of them.
    fn answered<T>(
        &self,
        answered: object_store::Result<T>,
        bytes: impl Fn(&T) -> usize,
    ) -> Result<T, Error> {
        let kind = self.request.name();
        let object = || self.path.map_or_else(String::new, |path| path.to_string());
        let answered = answered.map_err(|failure| {
            let answer = error(&failure);
            if answer.failed() {
                self.counts.failures[self.request as usize].fetch_add(1, Ordering::Relaxed);
                if self.request.takes_turns() {
                    self.counts.turns[self.request as usize].failed();
                }
                self.counts.failing[self.request as usize].failed(
                    self.request,
                    &object(),
                    &failure,
                );
            }
            answer
        });
        if !answered.as_ref().is_err_and(|answer| answer.failed()) {
            self.counts.failing[self.request as usize].answered(self.request);
            if self.request.takes_turns() {
                self.counts.turns[self.request as usize].answered();
            }
        }
        let logged = log::log_enabled!(log::Level::Debug).then(|| {
            let range = match &self.range {
                Some(ByteRange::Bounded(range)) => format!(" bytes {}..{}", range.start, range.end),
                Some(ByteRange::Suffix(len)) => format!(" last {len} bytes"),
                None => String::new(),
            };
            (object(), range)
        });
        let ms = || self.started.elapsed().as_secs_f64() * 1e3;
        match &answered {
            Ok(answer) => {
                let bytes = bytes(answer) as u64;
                self.span.set_count(crate::trace::BYTES, bytes);
                if let Some((object, range)) = &logged {
                    let ms = ms();
                    log::debug!(
                        kind, object:%, ms, bytes; "object storage: {kind} {object}{range}"
                    );
                }
            }
            Err(error) => {
                self.span.fail(error);
                if let Some((object, range)) = &logged {
                    let ms = ms();
                    log::debug!(
                        kind, object:%, ms, error:%;
                        "object storage: {kind} {object}{range}: {error}"
                    );
                }
            }
        }
        answered
    }
}

impl Drop for Timed<'_> {
    fn drop(&mut self) {
        let ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.counts.request_ns[self.request as usize].fetch_add(ns, Ordering::Relaxed);
    }
}

/// cladefs: an order of keys of no key's (FNV-1a of their bytes): how a directory bucket lists
/// ([`ObjectBucket::as_directory`]), the same each run.
fn scrambled(key: &str) -> u64 {
    key.bytes().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// cladefs: the ratchet a bucket made here holds until given its host's
/// ([`ObjectBucket::with_ratchet`]): this build's current; in this crate's own tests, the storage
/// version `CLADEFS_TEST_STORAGE` names, if set, so that they run over the layouts before it too
/// (layout 38's cells beside 39's, doc-33, board 16342).
pub(crate) fn default_ratchet() -> formats::Ratchet {
    #[cfg(test)]
    if let Some(storage) = std::env::var_os("CLADEFS_TEST_STORAGE") {
        let storage = storage.to_str().and_then(|storage| storage.parse().ok());
        let storage = storage.expect("CLADEFS_TEST_STORAGE: a storage version");
        let gates =
            formats::gates::Gates { storage, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
        return formats::Ratchet::from_gates(gates).expect("a storage version this build reads");
    }
    formats::Ratchet::current()
}

impl ObjectBucket {
    /// The objects of `backend` under `prefix`, a path of segments separated by `/`, or empty.
    /// cladefs: it lists a level of keys whole, as files and memory do, cutting pages out of it;
    /// and dates objects by the host's clock, as they do ([`Clock::Host`]): a backend that dates
    /// them by its own, a cloud's, is reached by its URL ([`ObjectBucket::from_url`]).
    pub fn new(backend: Arc<dyn ObjectStore>, prefix: &str) -> Self {
        Self::paged(backend, None, prefix)
    }

    /// cladefs: the objects of `backend` under `prefix`, a level of which `pages`, the same
    /// backend, lists a page a request, if given (TASK-395.5): S3's, GCS's and Azure's. Dated by
    /// the host's clock, as [`ObjectBucket::new`]'s.
    pub fn paged(
        backend: Arc<dyn ObjectStore>,
        pages: Option<Arc<dyn PaginatedListStore>>,
        prefix: &str,
    ) -> Self {
        let prefix = prefix.trim_matches('/').to_owned();
        #[cfg(any(test, feature = "testing"))]
        let backend: Arc<dyn ObjectStore> =
            Arc::new(test_hooks::HookedObjectStore::new(backend, &prefix));
        let (counts, honoured, decoded) = Default::default();
        let objectids = crate::objectid::Allocator::new();
        let rewrites = Default::default();
        Self {
            backend,
            no_retry: None,
            pages,
            prefix,
            counts,
            honoured,
            probe_gate: tokio::sync::Mutex::new(()),
            decoded,
            objectids,
            rewrites,
            clock: Clock::Host,
            ratchet: Arc::new(default_ratchet()),
            directory: false,
            origin_endpoint: String::new(),
            legacy_origin_endpoint: String::new(),
            file_create: FileCreate::InProcess,
        }
    }

    /// Effective resolved cloud destination bound into CAS `.origin` markers (board 16098).
    pub fn origin_endpoint(&self) -> &str {
        &self.origin_endpoint
    }

    /// Pre-board-16098 legacy endpoint string for safe formatted-bucket `.origin` upgrades
    /// (review 595 #3761).
    pub fn legacy_origin_endpoint(&self) -> &str {
        &self.legacy_origin_endpoint
    }

    /// Attaches a shared host [`formats::Ratchet`] to this bucket (doc-28).
    pub fn with_ratchet(self, ratchet: Arc<formats::Ratchet>) -> Self {
        Self { ratchet, ..self }
    }

    /// cladefs: the bucket `reached` reaches ([`reach`]), spacing its writes of a key as its
    /// backend needs.
    pub(crate) fn reached(reached: Reached) -> Self {
        let Reached {
            objects,
            no_retry,
            pages,
            prefix,
            rewrite_every,
            clock,
            origin_endpoint,
            legacy_origin_endpoint,
            file_create,
        } = reached;
        let bucket = Self::paged(objects, pages, &prefix).rewriting_every(rewrite_every);
        #[cfg(any(test, feature = "testing"))]
        let no_retry = no_retry.map(|store| {
            Arc::new(test_hooks::HookedObjectStore::new(store, &bucket.prefix))
                as Arc<dyn ObjectStore>
        });
        Self { no_retry, clock, origin_endpoint, legacy_origin_endpoint, file_create, ..bucket }
    }

    /// cladefs: the same bucket, each write of a key at least `every` after the last of it was
    /// answered, as its backend takes them no faster (TASK-690): GCS's [`GCS_REWRITE_EVERY`].
    pub fn rewriting_every(self, every: std::time::Duration) -> Self {
        Self { rewrites: Rewrites { every, ..Rewrites::default() }, ..self }
    }

    /// cladefs: wraps this bucket in a [`RoutedBucket`] routing other buckets' cells via `resolve`
    /// (board 6023).
    pub fn routed(self, resolve: Arc<dyn Resolve<ObjectBucket>>) -> RoutedBucket<ObjectBucket> {
        RoutedBucket::new(Arc::new(self), resolve)
    }

    /// cladefs: it, listing as a directory bucket does (S3 Express One Zone, GCS Rapid; doc-33,
    /// Keys): a prefix it lists ends with `/` (or is the root), refused else; what it lists comes
    /// in no order of their keys; a level by delimiter comes whole, and a page after a key (S3's
    /// StartAfter) is refused. So that tests of layout 39's cells find any reliance on what these
    /// buckets don't give: its files' and memory's own listings are sorted.
    #[cfg(any(test, feature = "testing"))]
    pub fn as_directory(self) -> Self {
        Self { directory: true, ..self }
    }

    /// cladefs: `prefix`, refused unless a directory bucket lists it ([`ObjectBucket::as_directory`]).
    fn directory_prefix(&self, prefix: &str) -> Result<(), Error> {
        match !self.directory || prefix.is_empty() || prefix.ends_with('/') {
            true => Ok(()),
            false => Err(Error::Refused(crate::bucket::Refusal::Request)),
        }
    }

    /// cladefs: `listed`, as a directory bucket lists: in an order of no key's, though one of its
    /// own for each set of keys, as a run of the tests repeats.
    fn directory_order(&self, mut listed: Vec<Meta>) -> Vec<Meta> {
        if self.directory {
            listed.sort_by_key(|meta| scrambled(&meta.key));
        }
        listed
    }

    /// cladefs: wraps this bucket in an unrouted [`RoutedBucket`].
    pub fn unrouted(self) -> RoutedBucket<ObjectBucket> {
        RoutedBucket::unrouted(Arc::new(self))
    }

    /// cladefs: a new object ID of the bucket's, which no other cell of any bucket has, nor will
    /// ([`crate::objectid`], TASK-364, TASK-633.9): refused if the bucket is of another format.
    pub async fn new_objectid(&self) -> Result<u64, crate::Error> {
        self.objectids.next(self).await
    }

    /// Seeds the already-validated `(bucket_number, storage_gate)` learned during daemon boot so
    /// [`Self::warm_objectid`] and [`Self::new_objectid`] avoid redundant `formats`, `identity`,
    /// and `buckets` reads (board 16544).
    pub fn seed_objectid_metadata(&self, number: u16, storage: u32) {
        self.objectids.seed_number_and_storage(number, storage);
    }

    /// Returns the bucket number cached in this bucket's object-ID allocator, if already learned
    /// (board 16544).
    pub fn cached_objectid_number(&self) -> Option<u16> {
        self.objectids.cached_number()
    }

    /// Pre-warms this bucket's object-ID allocator block without consuming an ID (board 15702).
    pub async fn warm_objectid(&self) -> Result<(), crate::Error> {
        self.objectids.warm(self).await
    }

    /// Whether conditional-write probing and object-ID block allocation have already completed on
    /// this bucket handle (board 16544).
    pub fn is_warm(&self) -> bool {
        self.honoured.load(Ordering::Acquire) && self.objectids.has_room()
    }

    /// Checks that it honours the conditional writes cells rely on ([`probe`]), with an object
    /// of `nonce`'s, unless it found it does before: a host's cells share their bucket, which it
    /// checks once, at their first attach, not at each (doc-7, The head).
    pub async fn probed(&self, nonce: u64) -> Result<(), String> {
        if self.honoured.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = self.probe_gate.lock().await;
        if !self.honoured.load(Ordering::Acquire) {
            probe(self, nonce).await?;
            self.honoured.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Like [`Self::probed`], returning the probe object key for the caller to delete
    /// asynchronously off the boot critical path (board 16876). Leftover probe objects are also
    /// reaped by `cladefs-gc` (`bucket::reap_probes`, board 14544).
    pub async fn probed_defer_delete(&self, nonce: u64) -> Result<Option<String>, String> {
        if self.honoured.load(Ordering::Acquire) {
            return Ok(None);
        }
        let _guard = self.probe_gate.lock().await;
        if !self.honoured.load(Ordering::Acquire) {
            let key = probe_defer_delete(self, nonce).await?;
            self.honoured.store(true, Ordering::Release);
            return Ok(Some(key));
        }
        Ok(None)
    }

    pub fn stats(&self) -> Stats {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        Stats {
            requests: self.counts.requests.each_ref().map(load),
            request_ns: self.counts.request_ns.each_ref().map(load),
            uploaded: self.counts.uploaded.each_ref().map(load),
            downloaded: load(&self.counts.downloaded),
            failures: self.counts.failures.each_ref().map(load),
        }
    }

    /// The bucket at `url`: `s3://bucket/prefix`, `gs://bucket/prefix`, `az://container/prefix`
    /// (Azure Blob Storage, TASK-46), `memory:///prefix`, or `file:///dir`, the directory `dir` of
    /// the host's filesystem ([`crate::local`], TASK-165.1), configured, credentials included, from
    /// the environment's `AWS_*`, `GOOGLE_*` or `AZURE_*` variables: for Azure, the account
    /// (`AZURE_STORAGE_ACCOUNT_NAME`) and its key (`AZURE_STORAGE_ACCOUNT_KEY`), a SAS token, or a
    /// service principal's or managed identity's, as `object_store`'s `MicrosoftAzureBuilder`
    /// reads them; the emulator, Azurite, with `AZURE_STORAGE_USE_EMULATOR=true`. Blob Storage's
    /// conditional writes (If-None-Match: *, If-Match on ETags) are those doc-7 relies on.
    pub fn from_url(url: &str) -> Result<Self, String> {
        let options = resolve_option_values(
            env_bucket_options().into_iter().filter(|(name, _)| unnumbered(name) == name.as_str()),
        )?;
        Ok(Self::reached(reach(url, options, &Client::DEFAULT)?))
    }

    fn path(&self, key: &str) -> Path {
        if self.prefix.is_empty() {
            Path::from(key)
        } else {
            Path::from(format!("{}/{key}", self.prefix))
        }
    }

    /// The path of the objects under the prefix `prefix` of keys, empty or ending with `/`, as
    /// `object_store` lists by them: whole segments, none for every object of the backend.
    fn prefix_path(&self, prefix: &str) -> Option<Path> {
        assert!(prefix.is_empty() || prefix.ends_with('/'), "a prefix of keys: {prefix}");
        match (self.prefix.is_empty(), prefix.trim_end_matches('/')) {
            (true, "") => None,
            (_, prefix) => Some(self.path(prefix)),
        }
    }

    /// Decodes percent-escaped `object_store::path::Path` segments back into raw `Bucket` keys so
    /// keys containing characters escaped by `Path::from` (such as `#` -> `%23` or `%` -> `%25`)
    /// round-trip across `put` -> `list`/`list_delimited` -> `get`/`head`/`list_delimited` without
    /// double-encoding (board 16138).
    fn key(&self, location: &str) -> String {
        let stripped = if self.prefix.is_empty() {
            location
        } else {
            let encoded_prefix = Path::from(self.prefix.as_str());
            let prefix_str = encoded_prefix.as_ref();
            if location == prefix_str {
                ""
            } else {
                location
                    .strip_prefix(prefix_str)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .unwrap_or(location)
            }
        };
        decode_object_path(stripped)
    }

    fn meta(&self, meta: ObjectMeta) -> Meta {
        Meta {
            key: self.key(meta.location.as_ref()),
            version: Version { e_tag: meta.e_tag, version: meta.version },
            size: meta.size,
            modified: meta.last_modified.timestamp_millis().max(0) as u64,
        }
    }
}

/// Decodes `%XX` percent-escapes emitted by `object_store::path::Path::from` back into raw
/// `Bucket` key strings (leaving `%2F`/`%2f` intact so an encoded slash cannot split a segment;
/// board 16138).
pub(crate) fn decode_object_path(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if decoded != b'/' {
                out.push(decoded);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

/// The object store at `url`, as [`ObjectBucket::from_url`] reaches it, and the prefix the URL
/// names in it: for tests that put themselves between a backend and its objects. cladefs: a
/// degraded one, if the environment says so (`CLADEFS_BUCKET_LATENCY_MS`, `CLADEFS_BUCKET_FAULTS`:
/// [`crate::faults`]): an object store as far as a host's own may be, as the sandbox team's RustFS,
/// 25 ms away, which made Fxfs's commits wait (TASK-61, TASK-62), or one failing for a while
/// (TASK-330.3).
pub fn object_store_at(url: &str) -> Result<(Arc<dyn ObjectStore>, String), String> {
    let options = resolve_option_values(
        env_bucket_options().into_iter().filter(|(name, _)| unnumbered(name) == name.as_str()),
    )?;
    object_store_with(url, options, &Client::DEFAULT)
}

/// The object store at `url`, configured by `options` as `object_store::parse_url_opts` would
/// configure it, but for its HTTP client: `client`'s, cladefs's own (TASK-205).
pub(crate) fn object_store_with<V: AsRef<str>>(
    url: &str,
    options: impl IntoIterator<Item = (String, V)>,
    client: &Client,
) -> Result<(Arc<dyn ObjectStore>, String), String> {
    let Reached { objects, prefix, .. } = reach(url, options, client)?;
    Ok((objects, prefix))
}

/// cladefs: a backend as it lists a level of keys a page a request, if it does
/// ([`ObjectBucket::paged`]).
type Pages = Option<Arc<dyn PaginatedListStore>>;

/// cladefs: what a bucket's URL reaches ([`reach`]).
pub(crate) struct Reached {
    pub objects: Arc<dyn ObjectStore>,
    /// Sibling cloud store with `max_retries = 0` for [`ObjectBucket::put_once`].
    pub no_retry: Option<Arc<dyn ObjectStore>>,
    /// The same backend, which lists a level of keys a page a request, if it does: S3's, GCS's and
    /// Azure's, degraded as its objects are if they are ([`crate::faults::FaultyPages`]).
    pub pages: Pages,
    /// The prefix the URL names in it.
    pub prefix: String,
    /// cladefs: how far apart its backend takes writes of one key ([`Rewrites`], TASK-690): GCS's
    /// [`GCS_REWRITE_EVERY`], or a degraded backend's that refuses them faster
    /// ([`crate::faults::Fault::rewrite_every`]).
    pub rewrite_every: std::time::Duration,
    /// cladefs: its clock, as it dates objects (board 8467): the host's, of files and memory; of a
    /// cloud's, as its responses date them.
    pub clock: Clock,
    /// Effective resolved cloud destination bound into CAS `.origin` markers (board 16098).
    pub origin_endpoint: String,
    /// Pre-board-16098 legacy endpoint string for formatted-bucket `.origin` upgrades (review 595
    /// #3761).
    pub legacy_origin_endpoint: String,
    /// Backend-specific streaming create-if-absent handler (board 15908).
    pub file_create: FileCreate,
}

/// Whether `name` (case-insensitive) is a configuration option recognized by one of the cloud
/// `object_store` builders (S3, GCS, Azure): what [`Registered`] retains from the process
/// environment (board 9684), excluding unrelated secrets (`CLADEFS_MASTER_KEY`, KMS tokens, etc.).
fn is_bucket_option(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.parse::<object_store::aws::AmazonS3ConfigKey>().is_ok()
        || lower.parse::<object_store::gcp::GoogleConfigKey>().is_ok()
        || lower == crate::gcs::ZONAL_OPTION
        || lower.parse::<object_store::azure::AzureConfigKey>().is_ok()
}

/// Additional `object_store`-specific S3/GCS/Azure credential option names beyond
/// `extent_keys::kms::vars`'s cloud credential groups (board 9684, hotbed review 117): any
/// variable in a cloud's group set by a numbered bucket replaces the host's variables in that
/// group as a whole. Shared aliases (such as `TOKEN` and `SKIP_SIGNATURE`) appear in every cloud
/// group that accepts them so overriding any cloud drops its shared host aliases too.
const S3_EXTRA_CREDENTIAL_VARS: &[&str] = &[
    "ACCESS_KEY_ID",
    "SECRET_ACCESS_KEY",
    "SESSION_TOKEN",
    "AWS_TOKEN",
    "TOKEN",
    "AWS_SKIP_SIGNATURE",
    "SKIP_SIGNATURE",
    "AWS_DEFAULT_PROFILE",
    "AWS_METADATA_ENDPOINT",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
];

const GCS_EXTRA_CREDENTIAL_VARS: &[&str] = &[
    "SERVICE_ACCOUNT",
    "SERVICE_ACCOUNT_PATH",
    "SERVICE_ACCOUNT_KEY",
    "GOOGLE_SERVICE_ACCOUNT",
    "GOOGLE_SERVICE_ACCOUNT_PATH",
    "GOOGLE_SERVICE_ACCOUNT_KEY",
    "APPLICATION_CREDENTIALS",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_BEARER_TOKEN",
    "GOOGLE_SKIP_SIGNATURE",
    "SKIP_SIGNATURE",
];

const AZURE_EXTRA_CREDENTIAL_VARS: &[&str] = &[
    "AZURE_STORAGE_ACCOUNT_KEY",
    "AZURE_STORAGE_ACCESS_KEY",
    "AZURE_STORAGE_MASTER_KEY",
    "ACCOUNT_KEY",
    "ACCESS_KEY",
    "MASTER_KEY",
    "AZURE_STORAGE_SAS_KEY",
    "AZURE_STORAGE_SAS_TOKEN",
    "SAS_KEY",
    "SAS_TOKEN",
    "AZURE_STORAGE_TOKEN",
    "AZURE_STORAGE_BEARER_TOKEN",
    "BEARER_TOKEN",
    "TOKEN",
    "AZURE_STORAGE_CLIENT_ID",
    "AZURE_STORAGE_CLIENT_SECRET",
    "AZURE_STORAGE_TENANT_ID",
    "AZURE_STORAGE_AUTHORITY_HOST",
    "AZURE_STORAGE_CONNECTION_STRING",
    "CONNECTION_STRING",
    "AZURE_USE_AZURE_CLI",
    "AZURE_SKIP_SIGNATURE",
    "SKIP_SIGNATURE",
    "AZURE_MSI_ENDPOINT",
    "AZURE_MSI_RESOURCE_ID",
    "AZURE_OBJECT_ID",
    "AZURE_FEDERATED_TOKEN_FILE",
    "AZURE_USE_WORKLOAD_IDENTITY",
];

const AWS_GROUP: u8 = 1 << 0;
const GCP_GROUP: u8 = 1 << 1;
const AZURE_GROUP: u8 = 1 << 2;

/// Bitmask of cloud credential groups (`AWS_GROUP`, `GCP_GROUP`, `AZURE_GROUP`) that recognize
/// `name` (case-insensitive). A shared alias like `TOKEN` or `SKIP_SIGNATURE` sets every cloud's
/// bit that accepts it (hotbed review 117).
fn credential_groups(name: &str) -> u8 {
    let contains = |list: &[&str]| list.iter().any(|var| var.eq_ignore_ascii_case(name));
    let mut mask = 0;
    if contains(AWS_CREDENTIAL_VARS) || contains(S3_EXTRA_CREDENTIAL_VARS) {
        mask |= AWS_GROUP;
    }
    if contains(GCP_CREDENTIAL_VARS) || contains(GCS_EXTRA_CREDENTIAL_VARS) {
        mask |= GCP_GROUP;
    }
    if contains(AZURE_CREDENTIAL_VARS) || contains(AZURE_EXTRA_CREDENTIAL_VARS) {
        mask |= AZURE_GROUP;
    }
    mask
}

/// Whether a numbered bucket's own variable `ours` replaces the host's `theirs`: same name
/// (case-insensitive) or overlapping cloud credential group (board 9684, hotbed review 117).
fn replaces_host_option(ours: &str, theirs: &str) -> bool {
    ours.eq_ignore_ascii_case(theirs) || (credential_groups(ours) & credential_groups(theirs)) != 0
}

/// A retained bucket-option value: valid UTF-8 wrapped in [`Zeroizing`], or `Invalid(env_name)`
/// recording that a recognized variable held non-UTF-8 bytes so opening a bucket selecting it
/// fails explicitly instead of silently falling back to host credentials (hotbed review 117).
#[derive(Clone)]
enum OptionValue {
    Valid(Zeroizing<String>),
    Invalid(String),
}

/// Filters `(OsString, OsString)` environment pairs down to recognized bucket-option variables
/// (host and `CLADEFSD_BUCKET_<N>_*`), zeroizing secret bytes and marking non-UTF-8 values as
/// [`OptionValue::Invalid`] so they are refused rather than silently dropped (board 9684,
/// hotbed review 117).
fn filter_os_bucket_options(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(String, OptionValue)> {
    let mut kept = Vec::new();
    for (name, value) in vars {
        let Some(name) = name.to_str().filter(|name| is_bucket_option(unnumbered(name))) else {
            continue;
        };
        match value.into_string() {
            Ok(text) => kept.push((name.to_owned(), OptionValue::Valid(Zeroizing::new(text)))),
            Err(non_utf8) => {
                // Scrub raw secret bytes, then retain a sentinel so opening a bucket that selects
                // this variable refuses it instead of falling back to host credentials.
                drop(Zeroizing::new(non_utf8.into_encoded_bytes()));
                kept.push((name.to_owned(), OptionValue::Invalid(name.to_owned())));
            }
        }
    }
    kept
}

/// Reads only bucket-option variables (host and `CLADEFSD_BUCKET_<N>_*`) from the process
/// environment, wrapping values in [`Zeroizing`] so secrets are scrubbed on drop (board 9684).
fn env_bucket_options() -> Vec<(String, OptionValue)> {
    filter_os_bucket_options(node_local::env::vars_os())
}

/// Resolves selected [`OptionValue`] entries to UTF-8 strings, failing if any selected option
/// carried non-UTF-8 bytes (hotbed review 117).
fn resolve_option_values(
    vars: impl IntoIterator<Item = (String, OptionValue)>,
) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let mut resolved = Vec::new();
    for (name, value) in vars {
        match value {
            OptionValue::Valid(text) => resolved.push((name, text)),
            OptionValue::Invalid(env_name) => {
                return Err(format!("{env_name}: value is not valid UTF-8"));
            }
        }
    }
    Ok(resolved)
}

/// cladefs: opens other buckets by the registry of buckets (TASK-633.3, TASK-633.4): the bucket
/// numbered `number`, as the registry copy in the home bucket's root records it, or, for one that
/// copy lacks, the root bucket's registry, the authority; at its URL, with the options `vars` give
/// it ([`numbered_options`]), refused unless its identity is the one recorded
/// ([`crate::Error::Mismatched`]); `NoBucket` for a number no registry records.
///
/// Retains only bucket-option variables in a shared zeroized snapshot (`Arc`), never unrelated
/// process secrets (board 9684).
#[derive(Clone)]
pub struct Registered {
    vars: Arc<[(String, OptionValue)]>,
    #[cfg(test)]
    test_stores: Arc<std::collections::HashMap<String, Arc<dyn ObjectStore>>>,
}

impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.vars.iter().map(|(name, _)| name)).finish()
    }
}

impl Registered {
    /// Buckets opened with `vars`' options: the environment's, for a host
    /// ([`Registered::from_env`]). Retains only variables bucket options read, zeroized on drop.
    pub fn new(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        let filtered: Vec<(String, OptionValue)> = vars
            .into_iter()
            .filter_map(|(name, value)| {
                let value = Zeroizing::new(value);
                is_bucket_option(unnumbered(&name)).then_some((name, OptionValue::Valid(value)))
            })
            .collect();
        Self {
            vars: filtered.into(),
            #[cfg(test)]
            test_stores: Arc::default(),
        }
    }

    pub fn from_env() -> Self {
        Self {
            vars: env_bucket_options().into(),
            #[cfg(test)]
            test_stores: Arc::default(),
        }
    }

    /// Combines ambient cloud bucket-option environment variables (`AWS_*`, `GOOGLE_*`, `AZURE_*`,
    /// `CLADEFSD_BUCKET_<N>_*`) with structured per-bucket `[buckets.<N>]` overrides from
    /// [`cladefs_config::Config`], without mutating the process environment.
    pub fn from_config_and_env(cfg: &cladefs_config::Config) -> Self {
        let mut vars = env_bucket_options();
        for (name, value) in cfg.kms_and_bucket_vars() {
            let value = Zeroizing::new(value);
            if is_bucket_option(unnumbered(&name)) {
                vars.push((name, OptionValue::Valid(value)));
            }
        }
        Self {
            vars: vars.into(),
            #[cfg(test)]
            test_stores: Arc::default(),
        }
    }

    #[cfg(test)]
    fn from_os_vars(
        vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    ) -> Self {
        Self { vars: filter_os_bucket_options(vars).into(), test_stores: Arc::default() }
    }

    /// Opens the bucket at `url` using the host's unnumbered options in this shared snapshot.
    pub fn open_url(&self, url: &str) -> Result<ObjectBucket, String> {
        let options = resolve_option_values(
            self.vars
                .iter()
                .filter(|(name, _)| unnumbered(name) == name.as_str())
                .map(|(name, value)| (name.clone(), value.clone())),
        )?;
        Ok(ObjectBucket::reached(reach(url, options, &Client::DEFAULT)?))
    }

    /// Opens the bucket numbered `number` at `url` using this shared snapshot.
    pub fn open_url_numbered(&self, url: &str, number: u16) -> Result<ObjectBucket, String> {
        let options =
            resolve_option_values(numbered_option_values(self.vars.iter().cloned(), number))?;
        Ok(ObjectBucket::reached(reach(url, options, &Client::DEFAULT)?))
    }

    /// The bucket `entry` records, checked to be it.
    pub(crate) async fn reach(
        &self,
        entry: &crate::identity::Entry,
    ) -> Result<ObjectBucket, crate::Error> {
        let number = entry.number;
        let url = entry.details.url.as_deref().ok_or(crate::Error::NoBucket(number))?;
        #[cfg(test)]
        let test_store = self.test_stores.get(url).cloned();
        #[cfg(not(test))]
        let test_store: Option<Arc<dyn ObjectStore>> = None;
        let bucket = match test_store {
            Some(store) => ObjectBucket::new(store, ""),
            None => self
                .open_url_numbered(url, number)
                .map_err(|err| crate::Error::Read(format!("bucket {number} at {url}: {err}")))?,
        };
        crate::identity::verified(entry, crate::identity::get_once(&bucket).await?)?;
        // Load and validate the member bucket's storage format gate (board 15151): rejects
        // future-ratcheted member buckets with `Error::Gates` and pins storage-1 / pre-ratchet
        // member buckets so `member.ratchet()` never silently defaults to v36.
        crate::gates::load_once_for_host(&bucket, bucket.ratchet()).await?;
        Ok(bucket)
    }

    /// What the registry records of the bucket numbered `number`, as `home` reaches it: its copy
    /// in `home`'s root, or, for a number that copy lacks, the root bucket's registry, the
    /// authority. `NoBucket` for a number neither records. cladefs: each read asked once, a bucket
    /// out of reach failing it, as it fails the request it is for, which goes on without it or
    /// tries again (board 5528); never waiting for that bucket.
    pub async fn entry(
        &self,
        home: &impl Bucket,
        number: u16,
    ) -> Result<crate::identity::Entry, crate::Error> {
        use crate::identity::{self, ROOT};
        let copy = identity::registry_once(home).await?;
        if let Some(entry) = copy.as_ref().and_then(|copy| copy.bucket(number)) {
            return Ok(entry.clone());
        }
        let ours = identity::get_once(home).await?.ok_or(crate::Error::NoBucket(number))?;
        let root = copy.as_ref().and_then(|copy| copy.bucket(ROOT));
        let root = match (ours.number, root) {
            (ROOT, _) | (_, None) => return Err(crate::Error::NoBucket(number)),
            (_, Some(root)) => self.reach(root).await?,
        };
        let registry = identity::registry_once(&root).await?;
        let entry = registry.as_ref().and_then(|registry| registry.bucket(number));
        entry.cloned().ok_or(crate::Error::NoBucket(number))
    }
}

/// cladefs: the options of the bucket numbered `number`, from the variables `vars` (TASK-633.3):
/// each `CLADEFSD_BUCKET_<number>_<NAME>` as `NAME`, over the variable `NAME` itself, so that a
/// host reaches buckets of other clouds, regions or accounts than its own's, each with its own
/// credentials (`CLADEFSD_BUCKET_2_AWS_REGION`, `CLADEFSD_BUCKET_3_GOOGLE_SERVICE_ACCOUNT`).
///
/// Replaces cloud credential groups as a whole (board 9684): a bucket supplying any credential
/// variable of a cloud inherits none of the host's credentials for that cloud, and never sees
/// another bucket's `CLADEFSD_BUCKET_<M>_*` variables.
pub fn numbered_options(
    vars: impl IntoIterator<Item = (String, String)>,
    number: u16,
) -> Vec<(String, String)> {
    numbered_generic_options(vars, number)
}

fn numbered_option_values(
    vars: impl IntoIterator<Item = (String, OptionValue)>,
    number: u16,
) -> Vec<(String, OptionValue)> {
    numbered_generic_options(vars, number)
}

fn numbered_generic_options<V: Clone>(
    vars: impl IntoIterator<Item = (String, V)>,
    number: u16,
) -> Vec<(String, V)> {
    let prefix = format!("CLADEFSD_BUCKET_{number}_");
    let mut own = Vec::new();
    let mut host = Vec::new();
    for (name, value) in vars {
        if let Some(rest) = name.strip_prefix(&prefix) {
            own.push((rest.to_owned(), value));
        } else if unnumbered(&name) == name.as_str() {
            host.push((name, value));
        }
    }
    let replaced = |name: &str| own.iter().any(|(theirs, _)| replaces_host_option(theirs, name));
    let mut result: Vec<(String, V)> =
        host.into_iter().filter(|(name, _)| !replaced(name)).collect();
    result.extend(own);
    result
}

/// cladefs: the provider of the bucket at `url`, as the registry of buckets records it
/// ([`crate::identity::Details::provider`]): `file`, `memory`, `s3`, `gcs` or `azure`.
pub fn provider_of(url: &str) -> Result<&'static str, String> {
    use object_store::ObjectStoreScheme as Scheme;
    let parsed = url::Url::parse(url).map_err(|error| format!("{url}: {error}"))?;
    if parsed.scheme() == "file" {
        return Ok("file");
    }
    match Scheme::parse(&parsed).map_err(|error| format!("{url}: {error}"))?.0 {
        Scheme::Memory => Ok("memory"),
        Scheme::AmazonS3 => Ok("s3"),
        Scheme::GoogleCloudStorage => Ok("gcs"),
        Scheme::MicrosoftAzure => Ok("azure"),
        other => Err(format!("{url}: no buckets of {other:?}")),
    }
}

/// cladefs: the object store at `url`, as [`object_store_with`] reaches it, and how it lists a
/// level of keys a page at a time, if it does (TASK-395.5).
pub(crate) fn reach<V: AsRef<str>>(
    url: &str,
    options: impl IntoIterator<Item = (String, V)>,
    client: &Client,
) -> Result<Reached, String> {
    let url = url::Url::parse(url).map_err(|error| format!("{url}: {error}"))?;
    let (
        backend,
        no_retry,
        pages,
        path,
        clock,
        file_create,
        origin_endpoint,
        legacy_origin_endpoint,
    ): (
        Arc<dyn ObjectStore>,
        Option<Arc<dyn ObjectStore>>,
        _,
        Path,
        _,
        FileCreate,
        String,
        String,
    ) = match url.scheme() {
        // cladefs: `object_store`'s own refuses conditional updates (TASK-165.1).
        "file" => {
            let dir = url.to_file_path().map_err(|()| format!("{url}: no directory"))?;
            let local =
                crate::local::Local::new(&dir).map_err(|error| format!("{url}: {error}"))?;
            let file_create = FileCreate::Local(local.clone());
            let (backend, pages) = {
                let local = Arc::new(local);
                (local.clone() as Arc<dyn ObjectStore>, Some(local as Arc<dyn PaginatedListStore>))
            };
            (
                backend,
                None,
                pages,
                Path::default(),
                Clock::Host,
                file_create,
                String::new(),
                String::new(),
            )
        }
        _ => cloud(&url, options, client).map_err(|error| format!("{url}: {error}"))?,
    };
    let mut rewrite_every = rewrite_every_of(provider_of(url.as_str())?)?;
    // cladefs: degraded as the environment says, its pages too (board 5740).
    let (objects, no_retry, pages, file_create): (
        Arc<dyn ObjectStore>,
        Option<Arc<dyn ObjectStore>>,
        _,
        FileCreate,
    ) = match crate::faults::Faults::from_env()? {
        Some(faults) => {
            rewrite_every = rewrite_every.max(faults.now().rewrite_every);
            let pages = pages.map(|pages| -> Arc<dyn PaginatedListStore> {
                Arc::new(crate::faults::FaultyPages::new(pages, faults.clone()))
            });
            let no_retry = no_retry.map(|store| -> Arc<dyn ObjectStore> {
                Arc::new(crate::faults::Faulty::new(store, faults.clone()))
            });
            let file_create = match file_create {
                FileCreate::Gcs { gcs, faults: _ } => {
                    FileCreate::Gcs { gcs, faults: Some(faults.clone()) }
                }
                other => other,
            };
            (Arc::new(crate::faults::Faulty::new(backend, faults)), no_retry, pages, file_create)
        }
        None => (backend, no_retry, pages, file_create),
    };
    let prefix = path.to_string();
    Ok(Reached {
        objects,
        no_retry,
        pages,
        prefix,
        rewrite_every,
        clock,
        origin_endpoint,
        legacy_origin_endpoint,
        file_create,
    })
}

/// cladefs: what [`cloud`] reaches.
type Cloud = (
    Arc<dyn ObjectStore>,
    Option<Arc<dyn ObjectStore>>,
    Pages,
    Path,
    Clock,
    FileCreate,
    String,
    String,
);

/// The backend of a URL of a cloud's, or of memory, the same backend as it lists a level of keys a
/// page a request, if it does, the path it names in it, as `object_store::parse_url_opts` makes
/// them, but with `client`; and its clock: a cloud's, as its responses date them, memory's the
/// host's.
fn cloud<V: AsRef<str>>(
    url: &url::Url,
    options: impl IntoIterator<Item = (String, V)>,
    client: &Client,
) -> object_store::Result<Cloud> {
    use object_store::ObjectStoreScheme as Scheme;
    let options: Vec<(String, V)> = options.into_iter().collect();
    let (scheme, path) = Scheme::parse(url)?;
    let path = Path::parse(path)?;
    let served = Arc::new(crate::clock::Served::default());
    // cladefs: what the bucket's own requests name, which its clock hears the dates of (board
    // 8467's review): `s3://bucket`'s, `gs://bucket`'s, `az://container`'s host. A URL of another
    // form (`https://...`) names it in ways of its backend's own, refused.
    let bucket = || match url.scheme() {
        "s3" | "s3a" | "gs" | "az" => url.host_str().map(str::to_owned),
        _ => None,
    };
    let bucket = || {
        bucket().ok_or_else(|| object_store::Error::Generic {
            store: "cladefs",
            source: "a bucket is named by its URL's host: s3://BUCKET, gs://BUCKET, az://CONTAINER"
                .into(),
        })
    };
    // The client's options first, which the environment's add to.
    macro_rules! configured {
        ($builder:ty) => {{
            let builder = (<$builder>::new().with_url(url.as_str()))
                .with_client_options(client.options())
                .with_http_connector(crate::client::Connector {
                    client: *client,
                    clock: served.clone(),
                    bucket: bucket()?,
                });
            options.iter().fold(builder, |builder, (key, value)| {
                match key.to_ascii_lowercase().parse() {
                    Ok(key) => builder.with_config(key, value.as_ref()),
                    // Not one of this backend's: the environment holds every cloud's, each builder
                    // taking its own.
                    Err(_) => builder,
                }
            })
        }};
    }
    // A backend built, as it lists a page a request.
    fn paged<S: ObjectStore + PaginatedListStore + 'static>(
        built: S,
    ) -> (Arc<dyn ObjectStore>, Pages) {
        let built = Arc::new(built);
        (built.clone() as Arc<dyn ObjectStore>, Some(built as Arc<dyn PaginatedListStore>))
    }
    let no_retry_cfg = || object_store::RetryConfig { max_retries: 0, ..Default::default() };
    let (backend, no_retry, pages, clock, file_create, origin_endpoint, legacy_origin_endpoint) =
        match scheme {
            Scheme::Memory => {
                // cladefs: the simulation's cloud at this URL, if it serves one, which every host of
                // the simulation reaches by it (`crate::clouds`, board 14521); else a store of this
                // opening's own.
                #[cfg(madsim)]
                let served = crate::clouds::at(url);
                #[cfg(not(madsim))]
                let served: Option<Arc<dyn ObjectStore>> = None;
                let memory =
                    served.unwrap_or_else(|| Arc::new(object_store::memory::InMemory::new()));
                (
                    memory,
                    None,
                    None,
                    Clock::Host,
                    FileCreate::InProcess,
                    String::new(),
                    String::new(),
                )
            }
            Scheme::AmazonS3 => {
                let allow_http = options.iter().any(|(k, v)| {
                    (k.eq_ignore_ascii_case("aws_allow_http")
                        || k.eq_ignore_ascii_case("allow_http"))
                        && matches!(
                            v.as_ref().to_ascii_lowercase().as_str(),
                            "1" | "true" | "on" | "yes" | "y"
                        )
                });
                let bucket_name = url.host_str().unwrap_or("");
                let explicit_express = options.iter().rev().find_map(|(k, v)| {
                    if k.eq_ignore_ascii_case("aws_s3_express")
                        || k.eq_ignore_ascii_case("s3_express")
                    {
                        Some(matches!(
                            v.as_ref().to_ascii_lowercase().as_str(),
                            "1" | "true" | "on" | "yes" | "y"
                        ))
                    } else {
                        None
                    }
                });
                let has_custom_endpoint = options.iter().any(|(k, _)| {
                    k.eq_ignore_ascii_case("aws_endpoint") || k.eq_ignore_ascii_case("endpoint")
                });
                let s3_express =
                    explicit_express.unwrap_or_else(|| bucket_name.ends_with("--x-s3"));
                let make_s3_builder =
                    || -> object_store::Result<object_store::aws::AmazonS3Builder> {
                        // Over HTTPS, cladefs objects are already AEAD-authenticated and TLS-protected;
                        // avoid hashing multi-megabyte PUT bodies synchronously with SHA-256 on Tokio
                        // workers before sending bytes (explicit AWS_UNSIGNED_PAYLOAD=false still
                        // overrides this).
                        let mut builder = object_store::aws::AmazonS3Builder::new()
                            .with_url(url.as_str())
                            .with_client_options(client.options())
                            .with_http_connector(crate::client::Connector {
                                client: *client,
                                clock: served.clone(),
                                bucket: bucket()?,
                            });
                        if !allow_http {
                            builder = builder.with_unsigned_payload(true);
                        }
                        let mut builder = options.iter().fold(builder, |builder, (key, value)| {
                            match key.to_ascii_lowercase().parse() {
                                Ok(key) => builder.with_config(key, value.as_ref()),
                                // Not one of this backend's: the environment holds every cloud's, each
                                // builder taking its own.
                                Err(_) => builder,
                            }
                        });
                        if s3_express && explicit_express.is_none() && !has_custom_endpoint {
                            builder = builder.with_s3_express(true);
                        }
                        Ok(builder)
                    };
                let builder = make_s3_builder()?;
                let region = builder
                    .get_config_value(&object_store::aws::AmazonS3ConfigKey::Region)
                    .unwrap_or_else(|| "us-east-1".to_owned());
                let legacy_origin_endpoint = builder
                    .get_config_value(&object_store::aws::AmazonS3ConfigKey::Endpoint)
                    .unwrap_or_default();
                let s3_endpoint = builder
                    .get_config_value(&object_store::aws::AmazonS3ConfigKey::S3Endpoint)
                    .or_else(|| {
                        builder.get_config_value(&object_store::aws::AmazonS3ConfigKey::Endpoint)
                    });
                let virtual_hosted = is_truthy_config(
                    builder
                        .get_config_value(
                            &object_store::aws::AmazonS3ConfigKey::VirtualHostedStyleRequest,
                        )
                        .as_deref(),
                );
                let skip_signature = is_truthy_config(
                    builder
                        .get_config_value(&object_store::aws::AmazonS3ConfigKey::SkipSignature)
                        .as_deref(),
                );
                let unsigned_payload = is_truthy_config(
                    builder
                        .get_config_value(&object_store::aws::AmazonS3ConfigKey::UnsignedPayload)
                        .as_deref(),
                );
                let request_payer = builder
                    .get_config_value(&object_store::aws::AmazonS3ConfigKey::RequestPayer)
                    .is_some_and(|v| {
                        v.eq_ignore_ascii_case("requester") || is_truthy_config(Some(&v))
                    });
                let sse_type = builder.get_config_value(
                    &"aws_server_side_encryption"
                        .parse::<object_store::aws::AmazonS3ConfigKey>()?,
                );
                let sse_kms_key_id = builder.get_config_value(
                    &"aws_sse_kms_key_id".parse::<object_store::aws::AmazonS3ConfigKey>()?,
                );
                let sse_bucket_key = builder.get_config_value(
                    &"aws_sse_bucket_key_enabled"
                        .parse::<object_store::aws::AmazonS3ConfigKey>()?,
                );
                let mut encryption_headers = Vec::new();
                let mut ssec_configured = false;
                if let Some(enc) = sse_type.as_deref() {
                    if enc == "sse-c" {
                        ssec_configured = true;
                    } else {
                        encryption_headers
                            .push(("x-amz-server-side-encryption".to_owned(), enc.to_owned()));
                        if let Some(key_id) = sse_kms_key_id {
                            encryption_headers.push((
                                "x-amz-server-side-encryption-aws-kms-key-id".to_owned(),
                                key_id,
                            ));
                        }
                        if let Some(bk) = sse_bucket_key {
                            encryption_headers.push((
                                "x-amz-server-side-encryption-bucket-key-enabled".to_owned(),
                                if is_truthy_config(Some(&bk)) { "true" } else { "false" }
                                    .to_owned(),
                            ));
                        }
                    }
                }
                let s3 = Arc::new(builder.build()?);
                let s3_display = s3.to_string();
                let resolved_bucket = s3_display
                    .strip_prefix("AmazonS3(")
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(bucket_name);
                // Match `object_store::aws::AmazonS3Builder::build`'s resolved destination (including
                // S3 Express AZ zone and verbatim virtual-host endpoints; board 16098, review 595
                // #3762/#3764, review 605 #3828) so changing endpoint, trailing slash, region, or
                // virtual-host mode binds CAS `.origin` markers to the exact target store.
                let origin_endpoint = match (s3_endpoint, s3_express, virtual_hosted) {
                    (Some(ep), _, true) => ep,
                    (Some(ep), _, false) => {
                        format!("{}/{resolved_bucket}", ep.trim_end_matches('/'))
                    }
                    (None, true, _) => match parse_s3_express_zone(resolved_bucket) {
                        Some(zone) => {
                            format!(
                                "https://{resolved_bucket}.s3express-{zone}.{region}.amazonaws.com"
                            )
                        }
                        None => {
                            format!("https://{resolved_bucket}.s3express.{region}.amazonaws.com")
                        }
                    },
                    (None, false, true) => {
                        format!("https://{resolved_bucket}.s3.{region}.amazonaws.com")
                    }
                    (None, false, false) => {
                        format!("https://s3.{region}.amazonaws.com/{resolved_bucket}")
                    }
                };
                let s3_no_retry: Arc<dyn ObjectStore> =
                    Arc::new(make_s3_builder()?.with_retry(no_retry_cfg()).build()?);
                let backend: Arc<dyn ObjectStore> = s3.clone();
                let pages: Pages = Some(s3.clone() as Arc<dyn PaginatedListStore>);
                let mut client_opts = client.options();
                for (key, value) in &options {
                    let lower = key.to_ascii_lowercase();
                    let trimmed = lower.strip_prefix("aws_").unwrap_or(&lower);
                    if let Ok(key) = trimmed.parse::<object_store::ClientConfigKey>() {
                        client_opts = client_opts.with_config(key, value.as_ref());
                    }
                }
                let http_client = crate::client::reqwest_client(&client_opts)?;
                let file_create = FileCreate::HttpS3 {
                    s3,
                    client: http_client,
                    region,
                    s3_express,
                    skip_signature,
                    multipart: S3MultipartConfig {
                        bucket_endpoint: origin_endpoint.clone(),
                        unsigned_payload,
                        request_payer,
                        encryption_headers,
                        ssec_configured,
                    },
                };
                (
                    backend,
                    Some(s3_no_retry),
                    pages,
                    Clock::Served(served),
                    file_create,
                    origin_endpoint,
                    legacy_origin_endpoint,
                )
            }
            Scheme::GoogleCloudStorage => {
                let legacy_origin_endpoint = options
                    .iter()
                    .rev()
                    .find(|(k, _)| {
                        k.eq_ignore_ascii_case("google_endpoint")
                            || k.eq_ignore_ascii_case("endpoint")
                    })
                    .map(|(_, v)| v.as_ref().to_owned())
                    .unwrap_or_default();
                let probe = configured!(object_store::gcp::GoogleCloudStorageBuilder);
                let gcs_base_url =
                    probe.get_config_value(&object_store::gcp::GoogleConfigKey::BaseUrl);
                let service_account_key =
                    probe.get_config_value(&object_store::gcp::GoogleConfigKey::ServiceAccountKey);
                let service_account_path =
                    probe.get_config_value(&object_store::gcp::GoogleConfigKey::ServiceAccount);
                // Read any service-account JSON file ONCE and pass the exact immutable snapshot to
                // the credentials and `origin_endpoint` resolution so a concurrent credential
                // rotation cannot split them (review 595 #3763).
                let loaded_sa_json = match (&service_account_key, &service_account_path) {
                    (None, Some(path)) => {
                        // Host credential file read outside the simulation, matching
                        // `object_store::gcp::ServiceAccountCredentials::from_file`.
                        Some(std::fs::read_to_string(path).map_err(|err| {
                            object_store::Error::Generic {
                                store: "cladefs",
                                source: format!("reading GCS service account {path}: {err}").into(),
                            }
                        })?)
                    }
                    _ => None,
                };
                let make_gcs_builder =
                    || -> object_store::Result<object_store::gcp::GoogleCloudStorageBuilder> {
                        let builder = object_store::gcp::GoogleCloudStorageBuilder::new()
                            .with_url(url.as_str())
                            .with_client_options(client.options())
                            .with_http_connector(crate::client::Connector {
                                client: *client,
                                clock: served.clone(),
                                bucket: bucket()?,
                            });
                        let mut builder = options.iter().fold(builder, |builder, (key, value)| {
                            match key
                                .to_ascii_lowercase()
                                .parse::<object_store::gcp::GoogleConfigKey>()
                            {
                                Ok(object_store::gcp::GoogleConfigKey::ServiceAccount)
                                    if loaded_sa_json.is_some() =>
                                {
                                    builder
                                }
                                Ok(key) => builder.with_config(key, value.as_ref()),
                                // Not one of this backend's: the environment holds every cloud's,
                                // each builder taking its own.
                                Err(_) => builder,
                            }
                        });
                        if let Some(raw) = &loaded_sa_json {
                            builder = builder.with_service_account_key(raw);
                        }
                        Ok(builder)
                    };
                // The bucket's name: the URL's host, as `object_store`'s client resolved it,
                // whatever `google_bucket` says, which its build's `parse_url` overrode (review
                // 784 #4674).
                let resolved_bucket = bucket()?;
                // Match `object_store::gcp::GoogleCloudStorageBuilder::build`'s effective base URL
                // precedence verbatim (preserving trailing slashes; board 16098, review 605 #3828):
                // `BaseUrl` (`google_base_url`/`base_url`) > service-account JSON `gcs_base_url` >
                // default `https://storage.googleapis.com`.
                let effective_sa_json =
                    service_account_key.as_deref().or(loaded_sa_json.as_deref());
                let base_url = gcs_origin_base_url(gcs_base_url, effective_sa_json)?;
                let origin_endpoint = format!("{base_url}/{resolved_bucket}");
                // cladefs: its calls over gRPC (doc-34), to where the JSON API was: the base URL
                // names the endpoint, as a bucket's `.origin` does (board 16098).
                let skip_signature = probe
                    .get_config_value(&object_store::gcp::GoogleConfigKey::SkipSignature)
                    .is_some_and(|skip| {
                        matches!(
                            skip.to_ascii_lowercase().as_str(),
                            "1" | "true" | "on" | "yes" | "y"
                        )
                    });
                // Its credentials as `object_store`'s client of it finds them, built for them
                // alone (its own requests, to OAuth and the metadata server, through
                // `crate::client::Connector`): none unsigned, which builds no client.
                let credentials = match skip_signature {
                    true => None,
                    false => Some(make_gcs_builder()?.build()?.credentials().clone()),
                };
                let layout = crate::gcs::layout_option(&options)?;
                let allow_http = probe
                    .get_config_value(&object_store::gcp::GoogleConfigKey::Client(
                        object_store::ClientConfigKey::AllowHttp,
                    ))
                    .is_some_and(|allow| {
                        matches!(
                            allow.to_ascii_lowercase().as_str(),
                            "1" | "true" | "on" | "yes" | "y"
                        )
                    });
                let gcs = Arc::new(crate::gcs::Gcs::new(crate::gcs::Config {
                    name: resolved_bucket.clone(),
                    endpoint: base_url.trim_end_matches('/').to_owned(),
                    credentials,
                    layout,
                    allow_http,
                    client: *client,
                    clock: served.clone(),
                })?);
                let backend: Arc<dyn ObjectStore> = gcs.clone();
                let pages: Pages = Some(gcs.clone() as Arc<dyn PaginatedListStore>);
                // It retries nothing itself: its no-retry store is itself.
                let no_retry = backend.clone();
                (
                    backend,
                    Some(no_retry),
                    pages,
                    Clock::Served(served),
                    FileCreate::Gcs { gcs, faults: None },
                    origin_endpoint,
                    legacy_origin_endpoint,
                )
            }
            Scheme::MicrosoftAzure => {
                let builder = configured!(object_store::azure::MicrosoftAzureBuilder);
                let use_emulator = is_truthy_config(
                    builder
                        .get_config_value(&object_store::azure::AzureConfigKey::UseEmulator)
                        .as_deref(),
                );
                let use_fabric = is_truthy_config(
                    builder
                        .get_config_value(&object_store::azure::AzureConfigKey::UseFabricEndpoint)
                        .as_deref(),
                );
                let explicit_endpoint =
                    builder.get_config_value(&object_store::azure::AzureConfigKey::Endpoint);
                let legacy_origin_endpoint = explicit_endpoint.clone().unwrap_or_default();
                let account_cfg =
                    builder.get_config_value(&object_store::azure::AzureConfigKey::AccountName);
                let (url_endpoint, url_fabric) = azure_url_overrides(&url);
                let use_fabric = use_fabric || url_fabric;
                let effective_endpoint = url_endpoint.or(explicit_endpoint);
                let azure = builder.build()?;
                let (account, container) = parse_azure_display(&azure.to_string(), account_cfg);
                // Match `object_store::azure::MicrosoftAzureBuilder::build`'s resolved destination:
                // emulator URL + account + container, or URL-derived/explicit endpoint / default
                // `https://<account>.blob.{core.windows.net|fabric.microsoft.com}` + account +
                // container (board 16098, review 595 #3762, review 605 #3829).
                let origin_endpoint = if use_emulator {
                    let storage_url = match std::env::var("AZURITE_BLOB_STORAGE_URL") {
                        Ok(v) => v,
                        Err(std::env::VarError::NotPresent) => "http://127.0.0.1:10000".to_owned(),
                        Err(err) => {
                            return Err(object_store::Error::Generic {
                                store: "cladefs",
                                source: format!("AZURITE_BLOB_STORAGE_URL: {err}").into(),
                            });
                        }
                    };
                    let parsed =
                        url::Url::parse(&storage_url).map_or(storage_url, |u| u.to_string());
                    format!("emulator:{parsed}|account={account}|container={container}")
                } else {
                    let storage_url = match effective_endpoint {
                        Some(ep) => ep,
                        None if use_fabric => {
                            format!("https://{account}.blob.fabric.microsoft.com")
                        }
                        None => format!("https://{account}.blob.core.windows.net"),
                    };
                    let parsed =
                        url::Url::parse(&storage_url).map_or(storage_url, |u| u.to_string());
                    format!("{parsed}|account={account}|container={container}")
                };
                let (backend, pages) = paged(azure);
                let no_retry: Arc<dyn ObjectStore> = Arc::new(
                    configured!(object_store::azure::MicrosoftAzureBuilder)
                        .with_retry(no_retry_cfg())
                        .build()?,
                );
                (
                    backend,
                    Some(no_retry),
                    pages,
                    Clock::Served(served),
                    FileCreate::Staged,
                    origin_endpoint,
                    legacy_origin_endpoint,
                )
            }
            other => {
                let source = format!("no buckets of {other:?}").into();
                return Err(object_store::Error::Generic { store: "cladefs", source });
            }
        };
    Ok((
        backend,
        no_retry,
        pages,
        path,
        clock,
        file_create,
        origin_endpoint,
        legacy_origin_endpoint,
    ))
}

/// Matches `object_store::config::Parse for bool` (case-insensitive `1`, `true`, `on`, `yes`, `y`)
/// so deferred boolean config values agree with the built client (review 595 #3762).
fn is_truthy_config(val: Option<&str>) -> bool {
    val.is_some_and(|v| {
        matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes" | "y")
    })
}

/// Extracts the S3 Express availability zone from `<name>--<zone>--x-s3` or
/// `<name>--<zone>--xa-s3`, matching `object_store::aws::builder::parse_bucket_az` (review 595
/// #3764).
fn parse_s3_express_zone(bucket: &str) -> Option<&str> {
    let base = bucket.strip_suffix("--x-s3").or_else(|| bucket.strip_suffix("--xa-s3"))?;
    Some(base.rsplit_once("--")?.1)
}

/// Resolves the effective GCS base URL matching `object_store::gcp::GoogleCloudStorageBuilder`:
/// explicit `BaseUrl` (`google_base_url` / `base_url`) > `gcs_base_url` inside the single loaded
/// service-account JSON snapshot > `https://storage.googleapis.com` (board 16098, review 595
/// #3763).
fn gcs_origin_base_url(
    explicit: Option<String>,
    service_account_json: Option<&str>,
) -> object_store::Result<String> {
    if let Some(base) = explicit {
        return Ok(base);
    }
    if let Some(raw) = service_account_json {
        let value: serde_json::Value =
            serde_json::from_str(raw).map_err(|err| object_store::Error::Generic {
                store: "cladefs",
                source: format!("parsing GCS service account JSON for origin endpoint: {err}")
                    .into(),
            })?;
        if let Some(base) = value.get("gcs_base_url").and_then(serde_json::Value::as_str) {
            return Ok(base.to_owned());
        }
    }
    Ok(crate::gcs::ENDPOINT.to_owned())
}

/// Extracts URL-driven `(endpoint_override, use_fabric)` implied by `MicrosoftAzureBuilder::parse_url`
/// during `build()`, which overrides earlier config values for Fabric and Workspace Private Link
/// URLs (review 605 #3829).
fn azure_url_overrides(url: &url::Url) -> (Option<String>, bool) {
    let Some(host) = url.host_str() else {
        return (None, false);
    };
    let applies = match url.scheme() {
        "az" | "abfs" | "abfss" => !url.username().is_empty(),
        "https" => true,
        _ => false,
    };
    if !applies {
        return (None, false);
    }
    match host.split_once('.') {
        Some((_, rest)) if rest.starts_with('z') && rest.ends_with("fabric.microsoft.com") => {
            (Some(format!("https://{host}")), true)
        }
        Some((_, "dfs.fabric.microsoft.com" | "blob.fabric.microsoft.com")) => (None, true),
        _ => (None, false),
    }
}

/// Extracts `(account, container)` from `MicrosoftAzure`'s `Display` representation
/// (`MicrosoftAzure { account: <account>, container: <container> }`), falling back to the
/// configured account name if needed (board 16098).
fn parse_azure_display(display: &str, account_cfg: Option<String>) -> (String, String) {
    if let Some(inner) =
        display.strip_prefix("MicrosoftAzure { account: ").and_then(|s| s.strip_suffix(" }"))
        && let Some((account, container)) = inner.split_once(", container: ")
    {
        return (account.to_owned(), container.to_owned());
    }
    (account_cfg.unwrap_or_default(), String::new())
}

/// What a request's failure means to cells. Failures other than the ones the protocol answers
/// are retried: the backend may be unreachable for a while, and cells wait (doc-7, decision 3).
fn error(error: &object_store::Error) -> Error {
    match error {
        object_store::Error::NotFound { .. } => Error::NotFound,
        object_store::Error::AlreadyExists { .. } => Error::AlreadyExists,
        object_store::Error::Precondition { .. } | object_store::Error::NotModified { .. } => {
            Error::Precondition
        }
        // cladefs: an answer, not a failure to answer (TASK-699).
        object_store::Error::NotImplemented { .. } | object_store::Error::NotSupported { .. } => {
            Error::Unsupported
        }
        // cladefs: refusals no retry changes (board 5861): the credentials, or the request; a
        // probe fails on one at once (board 5736).
        object_store::Error::PermissionDenied { .. }
        | object_store::Error::Unauthenticated { .. } => Error::Refused(Refusal::Denied),
        object_store::Error::InvalidPath { .. } => Error::Refused(Refusal::Request),
        object_store::Error::Generic { source, .. } => failure_of(source.as_ref()),
        _ => Error::Unavailable,
    }
}

/// cladefs: what a generic failure of `object_store`'s, `source`, says (board 5736, 5861): the
/// store's credentials expired, which a cheap request refreshes, [`Error::Expired`]; a refusal no
/// retry changes ([`refusal_of`]); anything else, the backend out of reach or failing,
/// [`Error::Unavailable`].
fn failure_of(source: &(dyn std::error::Error + 'static)) -> Error {
    let expired = ["ExpiredToken", "TokenRefreshRequired", "RequestExpired"];
    let mut cause = Some(source);
    while let Some(error) = cause {
        let said = error.to_string();
        if expired.iter().any(|code| said.contains(code)) {
            return Error::Expired;
        }
        cause = error.source();
    }
    refusal_of(source).map_or(Error::Unavailable, Error::Refused)
}

/// cladefs: the refusal `source`, a failed request's cause, is, if it is one no retry changes:
/// a client error of HTTP's (4xx) but those that go away, a timeout's, a throttle's and a conflict's
/// (408, 429, 409), and a range past an object's end (416), which [`crate::bucket::get_range`]
/// tells by the object's size; or a file bucket's file system refusing it, its permissions or a name too long
/// (board 5861). A server's error, a network's, anything else, is the bucket out of reach.
fn refusal_of(source: &(dyn std::error::Error + 'static)) -> Option<Refusal> {
    let mut cause = Some(source);
    while let Some(error) = cause {
        if let Some(status) = http_status(error) {
            let passes = [408, 409, 416, 429].contains(&status);
            return match status {
                401 | 403 => Some(Refusal::Denied),
                400..=499 if !passes => Some(Refusal::Request),
                _ => None,
            };
        }
        // cladefs: a gRPC call's status (doc-34): its argument refused, as HTTP's 400 is
        // (review 784 #4682), or its credentials.
        if let Some(status) = error.downcast_ref::<tonic::Status>() {
            return match status.code() {
                tonic::Code::InvalidArgument => Some(Refusal::Request),
                tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                    Some(Refusal::Denied)
                }
                _ => None,
            };
        }
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            return match io.kind() {
                std::io::ErrorKind::PermissionDenied => Some(Refusal::Denied),
                std::io::ErrorKind::InvalidFilename | std::io::ErrorKind::InvalidInput => {
                    Some(Refusal::Request)
                }
                _ => None,
            };
        }
        cause = error.source();
    }
    None
}

/// cladefs: the HTTP status `error` says a response had, if it is object_store's error of one: its
/// `RequestError::Status`, whose type is private to object_store, which says it as `Server returned
/// non-2xx status code: 400 Bad Request: ...` (object_store 0.14, client/retry.rs). Pinned by
/// `refusals_are_told_from_failures` against a server of its own.
fn http_status(error: &(dyn std::error::Error + 'static)) -> Option<u16> {
    let text = error.to_string();
    let status = text.strip_prefix("Server returned non-2xx status code: ")?;
    // No status, or not a number: not an HTTP answer.
    status.get(..3)?.parse().ok()
}

/// cladefs: its requests of its own objects: those [`Bucket`]'s, routed, send here, or to another
/// bucket's ([`ObjectBucket::routed`]).
impl ObjectBucket {
    fn object_get(&self, key: &str) -> impl Future<Output = Result<Object, Error>> + Send {
        let (backend, path) = (self.backend.clone(), self.path(key));
        let get = async move {
            let timed = self.counts.request(Request::Get, Some(&path));
            let got = async {
                let result = backend.get_opts(&path, GetOptions::default()).await?;
                let meta = self.meta(result.meta.clone());
                let bytes = result.bytes().await?;
                self.counts.downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                Ok(Object { bytes: Vec::from(bytes), meta })
            };
            timed.answered(got.await, |object| object.bytes.len())
        };
        get
    }

    fn object_get_if_changed(
        &self,
        key: &str,
        if_none_match: &Version,
    ) -> impl Future<Output = Result<Option<Object>, Error>> + Send {
        let (backend, path, version) =
            (self.backend.clone(), self.path(key), if_none_match.clone());
        async move {
            let timed = self.counts.request(Request::Get, Some(&path));
            let options =
                GetOptions { if_none_match: version.e_tag.clone(), ..GetOptions::default() };
            let got = async {
                let result = match backend.get_opts(&path, options).await {
                    Err(object_store::Error::NotModified { .. }) => return Ok(None),
                    // A local/dev backend that does not implement conditional GET: fall back to a
                    // plain GET and compare versions locally, as object_get_range does for Azure
                    // suffix reads.
                    Err(object_store::Error::NotSupported { .. }) => {
                        backend.get_opts(&path, GetOptions::default()).await?
                    }
                    result => result?,
                };
                let meta = self.meta(result.meta.clone());
                if meta.version == version {
                    return Ok(None);
                }
                let bytes = result.bytes().await?;
                self.counts.downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                Ok(Some(Object { bytes: Vec::from(bytes), meta }))
            };
            timed.answered(got.await, |object| object.as_ref().map_or(0, |o| o.bytes.len()))
        }
    }

    fn object_get_range(
        &self,
        key: &str,
        range: ByteRange,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        let (backend, path) = (self.backend.clone(), self.path(key));
        let asked = range.clone();
        let range = match range {
            ByteRange::Bounded(range) => GetRange::Bounded(range),
            ByteRange::Suffix(n) => GetRange::Suffix(n),
        };
        let get = async move {
            let mut timed = self.counts.request(Request::GetRange, Some(&path));
            timed.range = Some(asked);
            let got = async {
                let options = GetOptions { range: Some(range.clone()), ..GetOptions::default() };
                let result = match backend.get_opts(&path, options).await {
                    // A backend that reads no suffix of an object (Azure Blob Storage, TASK-46),
                    // which it says before any request: the object's size first, then the range
                    // it ends with.
                    Err(object_store::Error::NotSupported { .. })
                        if matches!(range, GetRange::Suffix(_)) =>
                    {
                        let GetRange::Suffix(len) = range else { unreachable!() };
                        let _head = self.counts.request(Request::Head, Some(&path));
                        let head = GetOptions { head: true, ..GetOptions::default() };
                        let size = backend.get_opts(&path, head).await?.meta.size;
                        let range = GetRange::Bounded(size.saturating_sub(len)..size);
                        let options = GetOptions { range: Some(range), ..GetOptions::default() };
                        backend.get_opts(&path, options).await?
                    }
                    result => result?,
                };
                let bytes = result.bytes().await?;
                self.counts.downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                Ok(Vec::from(bytes))
            };
            timed.answered(got.await, Vec::len)
        };
        get
    }

    /// Whether every non-empty validator supplied in `expected` (`e_tag` and/or `version`) matches
    /// `actual` (review 769 #4618): S3 `ListObjectsV2` supplies `e_tag` with `version: None`,
    /// whereas `HEAD`/`GET` on a versioned bucket return both `e_tag` and `x-amz-version-id`.
    fn version_matches_expected(actual: &Version, expected: &Version) -> bool {
        if let Some(tag) = expected.e_tag.as_deref().filter(|s| !s.is_empty())
            && actual.e_tag.as_deref() != Some(tag)
        {
            return false;
        }
        if let Some(ver) = expected.version.as_deref().filter(|s| !s.is_empty())
            && actual.version.as_deref() != Some(ver)
        {
            return false;
        }
        true
    }

    /// Reads `range` of `key` and returns both the bytes and the [`Meta`] (exact size and
    /// ETag/version of the live object version that supplied those bytes). Always targets the
    /// current live object (never setting `GetOptions.version`, which would fetch a historical
    /// generation rather than asserting the live key's version; review 769 #4619). When
    /// `if_match` carries an ETag or version, binds the GET with `If-Match` when an ETag is
    /// present (falling back to a plain GET if the backend returns `NotSupported`, matching
    /// [`Self::object_get_if_changed`]) and verifies all non-empty validators supplied in
    /// `if_match` — plus exact suffix range bounds on suffix reads and their `HEAD`+bounded
    /// fallback (review 769 #4618/#4621) — against the live response `Meta`, returning
    /// [`Error::Precondition`] on any concurrent replacement or ABA mismatch (board 16455, review
    /// 765, review 769).
    pub async fn get_range_meta(
        &self,
        key: &str,
        range: ByteRange,
        if_match: Option<&Version>,
    ) -> Result<(Vec<u8>, Meta), Error> {
        let (backend, path) = (self.backend.clone(), self.path(key));
        let suffix_len = match range {
            ByteRange::Bounded(_) => None,
            ByteRange::Suffix(n) => Some(n),
        };
        let range = match range {
            ByteRange::Bounded(range) => GetRange::Bounded(range),
            ByteRange::Suffix(n) => GetRange::Suffix(n),
        };
        let non_empty_version = |v: &Version| {
            v.e_tag.as_deref().is_some_and(|s| !s.is_empty())
                || v.version.as_deref().is_some_and(|s| !s.is_empty())
        };
        let expected = if_match.filter(|v| non_empty_version(v));
        let make_opts = |range: GetRange, ver: Option<&Version>| GetOptions {
            range: Some(range),
            if_match: ver
                .and_then(|v| v.e_tag.as_deref().filter(|s| !s.is_empty()).map(str::to_owned)),
            ..GetOptions::default()
        };
        let timed = self.counts.request(Request::GetRange, Some(&path));
        let got = async {
            let mut suffix_fallback: Option<(u64, u64, Version)> = None;
            let result = match backend.get_opts(&path, make_opts(range.clone(), expected)).await {
                Err(object_store::Error::NotSupported { .. }) => {
                    let eff_range = if let GetRange::Suffix(len) = range {
                        let _head = self.counts.request(Request::Head, Some(&path));
                        let head = GetOptions { head: true, ..GetOptions::default() };
                        let head_meta = self.meta(backend.get_opts(&path, head).await?.meta);
                        if let Some(exp) = expected
                            && !Self::version_matches_expected(&head_meta.version, exp)
                        {
                            return Err(object_store::Error::Precondition {
                                path: path.to_string(),
                                source: "version changed before bounded suffix fallback".into(),
                            });
                        }
                        let start = head_meta.size.saturating_sub(len);
                        let end = head_meta.size;
                        suffix_fallback = Some((start, end, head_meta.version));
                        GetRange::Bounded(start..end)
                    } else {
                        range
                    };
                    let fallback_expected = suffix_fallback
                        .as_ref()
                        .map(|(_, _, ver)| ver)
                        .filter(|v| non_empty_version(v))
                        .or(expected);
                    match backend
                        .get_opts(&path, make_opts(eff_range.clone(), fallback_expected))
                        .await
                    {
                        Err(object_store::Error::NotSupported { .. }) => {
                            backend
                                .get_opts(
                                    &path,
                                    GetOptions { range: Some(eff_range), ..GetOptions::default() },
                                )
                                .await?
                        }
                        res => res?,
                    }
                }
                result => result?,
            };
            let meta = self.meta(result.meta.clone());
            if let Some(exp) = expected
                && !Self::version_matches_expected(&meta.version, exp)
            {
                return Err(object_store::Error::Precondition {
                    path: path.to_string(),
                    source: "GET response version did not match expected version".into(),
                });
            }
            if let Some((start, end, ref head_ver)) = suffix_fallback {
                if result.range != (start..end)
                    || meta.size != end
                    || !Self::version_matches_expected(&meta.version, head_ver)
                {
                    return Err(object_store::Error::Precondition {
                        path: path.to_string(),
                        source: "object changed between HEAD and bounded suffix fallback".into(),
                    });
                }
            } else if let Some(len) = suffix_len {
                let want = meta.size.saturating_sub(len)..meta.size;
                if result.range != want {
                    return Err(object_store::Error::Precondition {
                        path: path.to_string(),
                        source: "suffix GET response range did not match live object tail".into(),
                    });
                }
            }
            let bytes = result.bytes().await?;
            self.counts.downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            Ok((Vec::from(bytes), meta))
        };
        timed.answered(got.await, |(bytes, _)| bytes.len())
    }

    fn object_head(&self, key: &str) -> impl Future<Output = Result<Meta, Error>> + Send {
        let (backend, path) = (self.backend.clone(), self.path(key));
        let head = async move {
            let timed = self.counts.request(Request::Head, Some(&path));
            let options = GetOptions { head: true, ..GetOptions::default() };
            let result = backend.get_opts(&path, options).await;
            timed.answered(result.map(|result| self.meta(result.meta)), |_| 0)
        };
        head
    }

    fn object_list(&self, prefix: &str) -> impl Future<Output = Result<Vec<Meta>, Error>> + Send {
        let backend = self.backend.clone();
        let path = self.prefix_path(prefix);
        let list = async move {
            // A listing of many objects takes a request for each page of them (1,000 on S3 and
            // GCS), which `object_store` does not say: counted as its pages (TASK-455).
            let timed = self.counts.request(Request::List, path.as_ref());
            let listed = backend.list(path.as_ref()).try_collect::<Vec<ObjectMeta>>().await;
            let listed = timed.answered(listed, |_| 0)?;
            let more = crate::bucket::list_pages(listed.len()) - 1;
            self.counts.requests[Request::List as usize].fetch_add(more, Ordering::Relaxed);
            timed.span.set_count(crate::trace::OBJECTS, listed.len() as u64);
            let mut metas: Vec<Meta> = listed.into_iter().map(|meta| self.meta(meta)).collect();
            metas.sort_by(|a, b| a.key.cmp(&b.key));
            Ok(metas)
        };
        list
    }

    /// cladefs: a page a request where the backend pages ([`ObjectBucket::paged`]); else the level
    /// whole, which the page is cut out of ([`Listing::page`]).
    fn object_list_delimited(
        &self,
        prefix: &str,
        page: Page<'_>,
    ) -> impl Future<Output = Result<Listing, Error>> + Send {
        assert!((1..=LIST_PAGE).contains(&page.max), "a page of 1 to {LIST_PAGE}: {}", page.max);
        let (backend, pages) = (self.backend.clone(), self.pages.clone());
        let path = self.prefix_path(prefix);
        let (after, max) = (page.after.map(str::to_owned), page.max);
        let list = async move {
            let timed = self.counts.request(Request::ListDelimited, path.as_ref());
            let listed = match &pages {
                Some(pages) => {
                    let options = PaginatedListOptions {
                        delimiter: Some("/".into()),
                        max_keys: Some(max),
                        page_token: after.clone(),
                        ..PaginatedListOptions::default()
                    };
                    // The prefix with its delimiter, which a paged listing adds not.
                    let under = path.as_ref().map(|path| format!("{path}/"));
                    let paged = pages.list_paginated(under.as_deref(), options).await;
                    paged.map(|paged| (paged.result, paged.page_token))
                }
                // A request for each page of the level, which `object_store` does not say.
                None => backend.list_with_delimiter(path.as_ref()).await.map(|whole| (whole, None)),
            };
            let (listed, next) = timed.answered(listed, |_| 0)?;
            // `Local` and `InMemory` order decoded logical keys across pages; cloud
            // `PaginatedListStore` backends (S3/GCS/Azure) paginate in `object_store::path::Path`
            // percent-encoded key order (identical to logical order for all cladefs layout keys
            // `[A-Za-z0-9._/-]`; review 641 #4035).
            let mut prefixes: Vec<String> = (listed.common_prefixes.iter())
                .map(|path| format!("{}/", self.key(path.as_ref())))
                .collect();
            prefixes.sort();
            let mut objects: Vec<Meta> =
                listed.objects.into_iter().map(|meta| self.meta(meta)).collect();
            objects.sort_by(|a, b| a.key.cmp(&b.key));
            let listing = match &pages {
                Some(_) => Listing { prefixes, objects, next },
                None => Listing { prefixes, objects, next: None }
                    .page(Page { after: after.as_deref(), max }),
            };
            timed.span.set_count(crate::trace::OBJECTS, listing.objects.len() as u64);
            timed.span.set_count(crate::trace::PREFIXES, listing.prefixes.len() as u64);
            Ok(listing)
        };
        list
    }

    fn object_list_any<'a>(
        &'a self,
        prefix: &'a str,
        matches: &'a (dyn Fn(&str) -> bool + Send + Sync),
    ) -> impl Future<Output = Result<bool, crate::bucket::Refused>> + Send + 'a {
        async move {
            if self.pages.is_some() {
                // Paginated cloud backends (S3/GCS/Azure): retry each page individually with its
                // continuation token preserved so a transient failure never restarts from page 1
                // (review 346 #2063).
                let mut after = None;
                loop {
                    let page = Page { after: after.as_deref(), ..Page::FIRST };
                    let listing = crate::bucket::list_delimited_page(self, prefix, page).await?;
                    if listing.objects.iter().any(|meta| matches(&meta.key)) {
                        return Ok(true);
                    }
                    let Some(next) = listing.next else { return Ok(false) };
                    after = Some(next);
                }
            }
            // Non-paginated backends (`file://` streams lazily via `LocalFileSystem::list`;
            // test-only `memory://` scans `InMemory` once instead of relisting per page): filter
            // strictly to direct children of `prefix` (no `/` after `prefix`) to match delimited
            // cloud listings (review 344 #2058, review 346 #2062).
            let mut failures = 0;
            loop {
                // Scope each attempt so `timed` and `stream` drop before retry backoff
                // (review 347 #2066).
                let step = {
                    let backend = self.backend.clone();
                    let path = self.prefix_path(prefix);
                    let timed = self.counts.request(Request::List, path.as_ref());
                    let mut stream = backend.list(path.as_ref());
                    let mut seen = 0usize;
                    let mut found = false;
                    let mut err = None;
                    while let Some(item) = stream.next().await {
                        let meta = match item {
                            Ok(meta) => meta,
                            Err(e) => {
                                err = Some(e);
                                break;
                            }
                        };
                        seen += 1;
                        let key = self.key(meta.location.as_ref());
                        if key.strip_prefix(prefix).is_some_and(|rest| !rest.contains('/'))
                            && matches(&key)
                        {
                            found = true;
                            break;
                        }
                    }
                    timed.span.set_count(crate::trace::OBJECTS, seen as u64);
                    match err {
                        Some(e) => timed.answered(Err(e), |_| 0),
                        None => timed.answered(Ok(found), |_| 0),
                    }
                };
                match step {
                    Ok(found) => return Ok(found),
                    Err(error) => crate::bucket::failed(self, &mut failures, error, prefix).await?,
                }
            }
        }
    }

    /// Like [`Bucket::put`], but executes at most a single HTTP request with zero `object_store`
    /// SDK retries so callers that must revalidate payload contents before retrying (such as CAS
    /// action publication against concurrent pack retirement; review 556 #3582) retain retry
    /// ownership.
    pub async fn put_once(
        &self,
        key: &str,
        bytes: bytes::Bytes,
        mode: PutMode,
    ) -> Result<Version, Error> {
        let backend = self.no_retry.as_ref().unwrap_or(&self.backend).clone();
        self.object_put_on(backend, key, bytes, mode).await
    }

    /// Streams `size` bytes from `file` (bypassing the host OS page cache via `direct::read_at`)
    /// into `key` with atomic create-if-absent semantics across every supported backend (`Local`,
    /// `Gcs`, S3/R2/S3 Express, `InMemory`, and Azure/generic `ObjectStore`) while verifying
    /// `expected_sha256` before finalizing so multi-hundred-MiB / GiB CAS packs are never buffered
    /// whole in memory, never overwrite an existing key, and never publish bytes that flipped on
    /// disk between verification and upload (board 15908, review 861 #5034/#5035/#5037/#5051).
    pub async fn put_file_create(
        &self,
        key: &str,
        file: Arc<host_fs::File>,
        size: u64,
        expected_sha256: [u8; 32],
    ) -> Result<Version, PutFileError> {
        let path = self.path(key);
        let upload_kind = Upload::of(key);
        let mut slot = self.rewrites.acquire(&path).await;
        let _turn = self.counts.turns[Request::Create as usize].turn().await;
        let timed = self.counts.request(Request::Create, Some(&path));
        if let Some(slot) = slot.as_mut() {
            slot.arm();
        }
        let res = match &self.file_create {
            FileCreate::Local(local) => {
                local.put_file_create(&path, file, size, expected_sha256, self.random_u64()).await
            }
            FileCreate::Gcs { gcs, faults } => {
                let admit = match faults {
                    Some(faults) => crate::faults::admit(faults, crate::faults::Op::Write, size)
                        .await
                        .map(|_| ()),
                    None => Ok(()),
                };
                match admit {
                    Ok(()) => gcs.put_file_create(&path, file, size, expected_sha256).await,
                    Err(err) => Err(err),
                }
            }
            FileCreate::HttpS3 { s3, client, region, s3_express, skip_signature, multipart } => {
                s3_multipart_create(
                    s3,
                    client,
                    region,
                    *s3_express,
                    *skip_signature,
                    multipart,
                    &path,
                    file,
                    size,
                    expected_sha256,
                )
                .await
            }
            FileCreate::InProcess => {
                in_process_put_file_create(
                    self.backend.as_ref(),
                    &path,
                    file,
                    size,
                    expected_sha256,
                )
                .await
            }
            FileCreate::Staged => {
                staged_multipart_create(
                    self.backend.clone(),
                    &path,
                    file,
                    size,
                    expected_sha256,
                    self.random_u64(),
                )
                .await
            }
        };
        if let Some(slot) = slot {
            slot.wrote();
        }
        if let Err(object_store::Error::Generic { source, .. }) = &res
            && let Some(mismatch) = source.downcast_ref::<IntegrityMismatch>()
        {
            let msg = mismatch.0.clone();
            // Record failure metrics/timing before returning the unwrapped integrity error.
            let _ = timed.answered(res, |_| 0);
            return Err(PutFileError::Integrity(msg));
        }
        let result = timed.answered(res, |_| size as usize).map_err(PutFileError::Bucket)?;
        self.counts.uploaded[upload_kind as usize].fetch_add(size, Ordering::Relaxed);
        Ok(Version { e_tag: result.e_tag, version: result.version })
    }

    fn object_put(
        &self,
        key: &str,
        bytes: bytes::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, Error>> + Send {
        self.object_put_on(self.backend.clone(), key, bytes, mode)
    }

    fn object_put_on(
        &self,
        backend: Arc<dyn ObjectStore>,
        key: &str,
        bytes: bytes::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, Error>> + Send {
        let path = self.path(key);
        let (request, mode) = match mode {
            PutMode::Overwrite => (Request::Overwrite, object_store::PutMode::Overwrite),
            PutMode::Create => (Request::Create, object_store::PutMode::Create),
            PutMode::Update(Version { e_tag, version }) => {
                (Request::Update, object_store::PutMode::Update(UpdateVersion { e_tag, version }))
            }
        };
        let upload = Upload::of(key);
        async move {
            // cladefs: in a simulation, now and then held a long while before it goes out: a zombie
            // writer's put landing after its successor's take (board 14565).
            if crate::buggify!(0.1) {
                zombie_hold().await;
            }
            // cladefs: a create of a segment, the write a successor's of the same number races
            // (`epoch_keys`), held more often by a site of its own (board 14565): a zombie's
            // landing past its successor's take, or the successor's past a zombie's.
            if upload == Upload::Segments
                && matches!(request, Request::Create)
                && crate::buggify!(0.5)
            {
                zombie_hold().await;
            }
            // cladefs: as long after its last write of the key as the backend needs, serialized
            // per key so concurrent writes don't wake together into a 429 (TASK-690, board 16699).
            let mut slot = self.rewrites.acquire(&path).await;
            // cladefs: its turn, once a write of its kind failed (TASK-382).
            let _turn = match request.takes_turns() {
                true => self.counts.turns[request as usize].turn().await,
                false => None,
            };
            let timed = self.counts.request(request, Some(&path));
            let len = bytes.len() as u64;
            let options = PutOptions { mode, ..PutOptions::default() };
            if let Some(slot) = slot.as_mut() {
                slot.arm();
            }
            let result = backend.put_opts(&path, PutPayload::from(bytes), options).await;
            if let Some(slot) = slot {
                slot.wrote();
            }
            let result = timed.answered(result, |_| len as usize)?;
            self.counts.uploaded[upload as usize].fetch_add(len, Ordering::Relaxed);
            Ok(Version { e_tag: result.e_tag, version: result.version })
        }
    }

    fn object_delete(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send {
        let (backend, path) = (self.backend.clone(), self.path(key));
        async move {
            let timed = self.counts.request(Request::Delete, Some(&path));
            let deleting = path.clone();
            let mut deleted =
                backend.delete_stream(stream::once(async move { Ok(deleting) }).boxed());
            let deleted = match deleted.next().await {
                Some(Err(object_store::Error::NotFound { .. })) | Some(Ok(_)) | None => Ok(()),
                Some(Err(other)) => Err(other),
            };
            timed.answered(deleted, |_| 0)
        }
    }

    /// cladefs: through `object_store`'s `delete_stream`, which deletes in batches where the
    /// backend has a batch delete (S3's DeleteObjects, Azure's), and several at once where it has
    /// not (TASK-395.5); cladefs's buckets of files take their lock once a batch
    /// ([`crate::local`]).
    fn object_delete_batch(&self, keys: &[&str]) -> impl Future<Output = Result<(), Error>> + Send {
        let backend = self.backend.clone();
        let paths: Vec<object_store::Result<Path>> =
            keys.iter().map(|key| Ok(self.path(key))).collect();
        async move {
            let timed = self.counts.request(Request::DeleteBatch, None);
            let objects = paths.len();
            // Every answer awaited, the first failure kept: the rest took effect, or failed too.
            let deleted = backend
                .delete_stream(stream::iter(paths).boxed())
                .fold(Ok(()), |result, deleted| {
                    std::future::ready(match deleted {
                        Ok(_) | Err(object_store::Error::NotFound { .. }) => result,
                        Err(failure) => result.and(Err(failure)),
                    })
                })
                .await;
            timed.span.set_count(crate::trace::OBJECTS, objects as u64);
            timed.answered(deleted, |_| 0)
        }
    }
}

/// Sentinel error wrapped inside `object_store::Error::Generic` when bytes read from a local pack
/// file during streaming upload fail to match the pre-verified SHA-256 digest (review 861 #5037).
#[derive(Debug)]
pub(crate) struct IntegrityMismatch(pub(crate) String);

impl std::fmt::Display for IntegrityMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for IntegrityMismatch {}

/// Error returned by [`ObjectBucket::put_file_create`].
#[derive(Debug)]
pub enum PutFileError {
    /// Bucket-level error (including `Error::AlreadyExists` when create-if-absent collided).
    Bucket(Error),
    /// The local file's contents changed or failed SHA-256 verification before upload completion
    /// (review 861 #5037): callers must re-check/repair the local file rather than confirming it.
    Integrity(String),
}

async fn read_file_slice(
    file: &Arc<host_fs::File>,
    offset: u64,
    take: usize,
) -> object_store::Result<Vec<u8>> {
    let file_ref = Arc::clone(file);
    #[cfg(madsim)]
    let read_res: Result<std::io::Result<Vec<u8>>, std::io::Error> = Ok(host_fs::may_block(|| {
        let mut buf = vec![0u8; take];
        crate::direct::read_at(&file_ref, &mut buf, offset)?;
        Ok(buf)
    }));
    #[cfg(not(madsim))]
    let read_res = tokio::task::spawn_blocking(move || {
        host_fs::may_block(|| {
            let mut buf = vec![0u8; take];
            crate::direct::read_at(&file_ref, &mut buf, offset)?;
            Ok::<_, std::io::Error>(buf)
        })
    })
    .await;
    match read_res {
        Ok(Ok(buf)) => Ok(buf),
        Ok(Err(err)) => {
            Err(object_store::Error::Generic { store: "ObjectBucket", source: Box::new(err) })
        }
        Err(err) => {
            Err(object_store::Error::Generic { store: "ObjectBucket", source: Box::new(err) })
        }
    }
}

async fn in_process_put_file_create(
    backend: &dyn ObjectStore,
    path: &Path,
    file: Arc<host_fs::File>,
    size: u64,
    expected_sha256: [u8; 32],
) -> object_store::Result<object_store::PutResult> {
    use object_store::ObjectStoreExt as _;
    use sha2::Digest as _;
    const CHUNK: usize = 1 << 20;
    // Check existence before reserving the whole-object buffer so retries on an already-present key
    // in `memory://` buckets do not allocate another full copy only to collide on create (review
    // 865 #5086).
    match backend.head(path).await {
        Ok(_) => {
            return Err(object_store::Error::AlreadyExists {
                path: path.to_string(),
                source: "object already exists".into(),
            });
        }
        Err(object_store::Error::NotFound { .. }) => {}
        Err(err) => return Err(err),
    }
    let cap = usize::try_from(size).map_err(|_| object_store::Error::Generic {
        store: "ObjectBucket",
        source: format!("{path}: object size {size} exceeds memory").into(),
    })?;
    let mut out = Vec::with_capacity(cap);
    let mut hasher = sha2::Sha256::new();
    let mut offset = 0u64;
    while offset < size {
        let take = (size - offset).min(CHUNK as u64) as usize;
        let buf = read_file_slice(&file, offset, take).await?;
        hasher.update(&buf);
        out.extend_from_slice(&buf);
        offset = offset.saturating_add(take as u64);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected_sha256 {
        return Err(object_store::Error::Generic {
            store: "ObjectBucket",
            source: Box::new(IntegrityMismatch(format!(
                "pack content changed on disk before upload of {path}"
            ))),
        });
    }
    backend
        .put_opts(
            path,
            PutPayload::from(bytes::Bytes::from(out)),
            PutOptions { mode: object_store::PutMode::Create, ..PutOptions::default() },
        )
        .await
}

/// Runs a cleanup future on a detached task so cancellation of the caller mid-cleanup cannot
/// interrupt an in-flight multipart abort or staged-object delete (review 905 #5321).
async fn run_cleanup_uncancellable(fut: impl Future<Output = ()> + Send + 'static) {
    match tokio::spawn(fut).await {
        Ok(()) => {}
        #[cfg(not(madsim))]
        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        #[cfg(madsim)]
        Err(err) if err.is_panic() => panic!("bucket cleanup task panicked: {err}"),
        // Only reachable if the runtime itself is shutting down.
        Err(_) => {}
    }
}

async fn abort_multipart(mut mp: Box<dyn object_store::MultipartUpload>) {
    if let Err(err) = mp.abort().await {
        log::debug!("cladefs: aborting staged multipart upload: {err}");
    }
}

async fn delete_staged(backend: &Arc<dyn ObjectStore>, path: &Path) {
    use object_store::ObjectStoreExt as _;
    if let Err(err) = backend.delete(path).await
        && !matches!(err, object_store::Error::NotFound { .. })
    {
        log::debug!("cladefs: deleting staged upload {path}: {err}");
    }
}

struct MultipartAbortGuard(Option<Box<dyn object_store::MultipartUpload>>);

impl MultipartAbortGuard {
    async fn abort_now(&mut self) {
        if let Some(mp) = self.0.take() {
            run_cleanup_uncancellable(abort_multipart(mp)).await;
        }
    }
}

impl Drop for MultipartAbortGuard {
    fn drop(&mut self) {
        if let Some(mp) = self.0.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(abort_multipart(mp));
        }
    }
}

/// Ensures a committed staging blob is deleted on error or task cancellation once `complete()` is
/// entered, and never deleted before an in-flight destination copy settles (review 865 #5072/#5083).
struct StagedDeleteGuard {
    backend: Arc<dyn ObjectStore>,
    path: Option<Path>,
}

impl StagedDeleteGuard {
    async fn delete_now(&mut self) {
        if let Some(path) = self.path.take() {
            let backend = Arc::clone(&self.backend);
            run_cleanup_uncancellable(async move {
                delete_staged(&backend, &path).await;
            })
            .await;
        }
    }
}

impl Drop for StagedDeleteGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let backend = Arc::clone(&self.backend);
            handle.spawn(async move {
                delete_staged(&backend, &path).await;
            });
        }
    }
}

/// Streams `file` via `put_multipart_opts` into a unique staging key, verifies `expected_sha256`
/// before `complete()`, aborts on any failure (including completion failure or cancellation),
/// atomically publishes via `copy_opts(..., CopyMode::Create)`, awaits any Azure async copy
/// completion (`x-ms-copy-status`), verifies the destination metadata, and only then deletes the
/// staging key (review 861 #5034/#5037/#5051, review 865 #5072/#5073/#5083).
async fn staged_multipart_create(
    backend: Arc<dyn ObjectStore>,
    path: &Path,
    file: Arc<host_fs::File>,
    size: u64,
    expected_sha256: [u8; 32],
    nonce: u64,
) -> object_store::Result<object_store::PutResult> {
    use object_store::ObjectStoreExt as _;
    use sha2::Digest as _;
    const PART_BYTES: usize = 8 << 20;
    const COPY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(600);
    let staged = Path::from(format!(".cladefs-staging/{nonce:016x}"));
    let mp =
        backend.put_multipart_opts(&staged, object_store::PutMultipartOptions::default()).await?;
    let mut guard = MultipartAbortGuard(Some(mp));
    let mut hasher = sha2::Sha256::new();
    let mut offset = 0u64;
    while offset < size {
        let take = (size - offset).min(PART_BYTES as u64) as usize;
        let buf = match read_file_slice(&file, offset, take).await {
            Ok(buf) => buf,
            Err(err) => {
                guard.abort_now().await;
                return Err(err);
            }
        };
        hasher.update(&buf);
        if let Err(err) =
            guard.0.as_mut().unwrap().put_part(PutPayload::from(bytes::Bytes::from(buf))).await
        {
            guard.abort_now().await;
            return Err(err);
        }
        offset = offset.saturating_add(take as u64);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected_sha256 {
        guard.abort_now().await;
        return Err(object_store::Error::Generic {
            store: "ObjectBucket",
            source: Box::new(IntegrityMismatch(format!(
                "pack content changed on disk before upload of {path}"
            ))),
        });
    }
    // Arm the staging-object deletion guard BEFORE awaiting `complete()` so cancellation after the
    // server commits the staging block list never strands the full-size staging blob (#5083). Keep
    // `mp` inside `guard` across `complete().await` so cancellation while `complete()` is pending
    // still triggers `MultipartAbortGuard::drop` to abort an incomplete multipart upload (board
    // 16790).
    let mut staged_guard =
        StagedDeleteGuard { backend: Arc::clone(&backend), path: Some(staged.clone()) };
    if let Err(err) = guard.0.as_mut().unwrap().complete().await {
        guard.abort_now().await;
        staged_guard.delete_now().await;
        return Err(err);
    }
    guard.0 = None;
    let copy_status = Arc::new(std::sync::Mutex::new(None));
    let copied = crate::client::tracking_copy_status(
        Arc::clone(&copy_status),
        backend.copy_opts(
            &staged,
            path,
            object_store::CopyOptions {
                mode: object_store::CopyMode::Create,
                ..Default::default()
            },
        ),
    )
    .await;
    if let Err(err) = copied {
        staged_guard.delete_now().await;
        // Azure Copy Blob returns HTTP 412 (`Precondition`) when `If-None-Match: *` collides with
        // an existing destination blob: normalize to `AlreadyExists` so CAS compares/repacks
        // instead of retrying forever (#5073).
        return Err(match err {
            object_store::Error::Precondition { source, .. } => {
                object_store::Error::AlreadyExists { path: path.to_string(), source }
            }
            other => other,
        });
    }
    // Await completion of any asynchronous Azure Copy Blob (`x-ms-copy-status: pending`) while
    // keeping `&staged` alive, and obtain the destination object's own metadata/version (#5072).
    let started = tokio::time::Instant::now();
    let mut backoff = std::time::Duration::from_millis(50);
    let mut dest_meta: Option<ObjectMeta> = None;
    loop {
        let state = copy_status.lock().unwrap().clone();
        match state.as_deref() {
            None | Some("success") => break,
            Some("pending") => {
                if started.elapsed() >= COPY_DEADLINE {
                    staged_guard.delete_now().await;
                    return Err(object_store::Error::Generic {
                        store: "ObjectBucket",
                        source: format!("{path}: async copy still pending after {COPY_DEADLINE:?}")
                            .into(),
                    });
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_millis(500));
                *copy_status.lock().unwrap() = None;
                let polled = crate::client::tracking_copy_status(
                    Arc::clone(&copy_status),
                    backend.head(path),
                )
                .await;
                match polled {
                    Ok(meta) => dest_meta = Some(meta),
                    Err(err) => {
                        staged_guard.delete_now().await;
                        return Err(err);
                    }
                }
            }
            Some(other) => {
                staged_guard.delete_now().await;
                return Err(object_store::Error::Generic {
                    store: "ObjectBucket",
                    source: format!("{path}: async copy ended with x-ms-copy-status={other}")
                        .into(),
                });
            }
        }
    }
    let dest_meta = match dest_meta {
        Some(meta) => meta,
        None => match backend.head(path).await {
            Ok(meta) => meta,
            Err(err) => {
                staged_guard.delete_now().await;
                return Err(err);
            }
        },
    };
    if dest_meta.size != size {
        staged_guard.delete_now().await;
        return Err(object_store::Error::Generic {
            store: "ObjectBucket",
            source: format!(
                "{path}: destination size {} after copy != expected {size}",
                dest_meta.size
            )
            .into(),
        });
    }
    staged_guard.delete_now().await;
    Ok(object_store::PutResult {
        e_tag: dest_meta.e_tag,
        version: dest_meta.version,
        extensions: Default::default(),
    })
}

/// Unescapes standard XML character references inside element text.
fn xml_unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            out.push('&');
            break;
        };
        let entity = &rest[..semi];
        match entity {
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            _ => {
                if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X"))
                    && let Ok(code) = u32::from_str_radix(hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                } else if let Some(dec) = entity.strip_prefix('#')
                    && let Ok(code) = dec.parse::<u32>()
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
        }
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Strips an optional XML namespace prefix (`ns:Tag` -> `Tag`).
fn xml_local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn is_xml_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':'
}

fn is_xml_name_char(b: u8) -> bool {
    is_xml_name_start(b) || b.is_ascii_digit() || b == b'-' || b == b'.'
}

/// Strictly parses an XML tag's attribute list `(S Name Eq AttValue)* S? ('>' | '/>')`, rejecting
/// `<` anywhere inside an attribute list or value, stray `/` before `>`, or unquoted values so a
/// comment terminator `-->` can never substitute for a missing start-tag `>` (review 871 #5103).
/// Returns `(rest_after_gt, self_closing)`.
fn xml_skip_attrs(mut s: &str) -> Result<(&str, bool), &'static str> {
    loop {
        let before_ws = s;
        s = s.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        if let Some(rest) = s.strip_prefix('>') {
            return Ok((rest, false));
        }
        if let Some(rest) = s.strip_prefix("/>") {
            return Ok((rest, true));
        }
        if s.len() == before_ws.len() {
            return Err("missing whitespace before XML attribute");
        }
        let bytes = s.as_bytes();
        let Some(&first) = bytes.first() else {
            return Err("unterminated XML tag");
        };
        if !is_xml_name_start(first) {
            return Err("invalid XML attribute name");
        }
        let mut i = 1usize;
        while i < bytes.len() && is_xml_name_char(bytes[i]) {
            i += 1;
        }
        s = s[i..].trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        s = s.strip_prefix('=').ok_or("missing '=' in XML attribute")?;
        s = s.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let quote = match s.as_bytes().first() {
            Some(&q @ (b'"' | b'\'')) => q,
            _ => return Err("missing quoted XML attribute value"),
        };
        s = &s[1..];
        let val_bytes = s.as_bytes();
        let mut j = 0usize;
        while j < val_bytes.len() && val_bytes[j] != quote {
            if val_bytes[j] == b'<' {
                return Err("'<' not allowed inside XML attribute value");
            }
            j += 1;
        }
        if j >= val_bytes.len() {
            return Err("unterminated XML attribute value");
        }
        s = &s[j + 1..];
    }
}

/// Strictly parses an S3 XML document, validating the root element tag, balanced nesting,
/// comments, CDATA sections, and absence of trailing content. Returns `(root_local_name,
/// direct_children)` where `direct_children` collects `(child_local_name, text)` ONLY for scalar
/// direct child elements of the root (depth 2), ignoring CDATA/tags inside other elements or
/// nested descendants (review 868 #5098).
fn parse_s3_xml_doc(xml: &str) -> Result<(String, Vec<(String, String)>), &'static str> {
    let mut s = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("<?") {
            let end = rest.find("?>").ok_or("unterminated XML processing instruction")?;
            s = &rest[end + 2..];
        } else if let Some(rest) = s.strip_prefix("<!--") {
            let end = rest.find("-->").ok_or("unterminated XML comment")?;
            s = &rest[end + 3..];
        } else {
            break;
        }
    }
    let rest = s.strip_prefix('<').ok_or("missing XML root element")?;
    if rest.starts_with(['/', '!', '?']) {
        return Err("invalid XML root element");
    }
    let name_end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .ok_or("unterminated XML root tag")?;
    if name_end == 0 {
        return Err("empty XML root tag");
    }
    let root_raw = &rest[..name_end];
    let root_local = xml_local_name(root_raw).to_owned();
    let (mut s, self_closing) = xml_skip_attrs(&rest[name_end..])?;
    let mut children: Vec<(String, String)> = Vec::new();
    if !self_closing {
        let mut stack: Vec<String> = vec![root_raw.to_owned()];
        let mut current_child: Option<(String, String)> = None;
        while !stack.is_empty() {
            let lt = s.find('<').ok_or("unclosed XML element")?;
            if lt > 0
                && stack.len() == 2
                && let Some((_, ref mut text)) = current_child
            {
                text.push_str(&xml_unescape(&s[..lt]));
            }
            s = &s[lt..];
            if let Some(after) = s.strip_prefix("<!--") {
                let end = after.find("-->").ok_or("unterminated XML comment")?;
                s = &after[end + 3..];
            } else if let Some(after) = s.strip_prefix("<![CDATA[") {
                let end = after.find("]]>").ok_or("unterminated XML CDATA")?;
                if stack.len() == 2
                    && let Some((_, ref mut text)) = current_child
                {
                    text.push_str(&after[..end]);
                }
                s = &after[end + 3..];
            } else if let Some(after) = s.strip_prefix("<?") {
                let end = after.find("?>").ok_or("unterminated XML processing instruction")?;
                s = &after[end + 2..];
            } else if let Some(after) = s.strip_prefix("</") {
                let gt = after.find('>').ok_or("unterminated XML end tag")?;
                let close_name = after[..gt].trim();
                let expected = stack.pop().ok_or("unexpected XML end tag")?;
                if close_name != expected {
                    return Err("mismatched XML end tag");
                }
                if stack.len() == 1
                    && let Some(done) = current_child.take()
                {
                    children.push(done);
                }
                s = &after[gt + 1..];
            } else if let Some(after) = s.strip_prefix('<') {
                if after.starts_with('!') {
                    return Err("unsupported XML declaration inside element");
                }
                let tag_end = after
                    .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                    .ok_or("unterminated XML start tag")?;
                if tag_end == 0 {
                    return Err("empty XML start tag");
                }
                let tag_raw = &after[..tag_end];
                let (next_s, is_self_closing) = xml_skip_attrs(&after[tag_end..])?;
                if is_self_closing {
                    if stack.len() == 1 {
                        children.push((xml_local_name(tag_raw).to_owned(), String::new()));
                    } else if stack.len() == 2 {
                        current_child = None;
                    }
                } else {
                    if stack.len() == 1 {
                        current_child = Some((xml_local_name(tag_raw).to_owned(), String::new()));
                    } else if stack.len() == 2 {
                        // A direct child that contains nested elements is not a scalar child.
                        current_child = None;
                    }
                    stack.push(tag_raw.to_owned());
                }
                s = next_s;
            } else {
                return Err("invalid XML token");
            }
        }
    }
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("<!--") {
            let end = rest.find("-->").ok_or("unterminated trailing XML comment")?;
            s = &rest[end + 3..];
        } else {
            break;
        }
    }
    if !s.is_empty() {
        return Err("trailing content after XML root element");
    }
    Ok((root_local, children))
}

fn s3_xml_child<'a>(children: &'a [(String, String)], name: &str) -> Option<&'a str> {
    children.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn s3_object_url(bucket_endpoint: &str, path: &Path) -> object_store::Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(bucket_endpoint)
        .map_err(|err| object_store::Error::Generic { store: "cladefs", source: Box::new(err) })?;
    {
        let mut segs = url.path_segments_mut().map_err(|()| object_store::Error::Generic {
            store: "cladefs",
            source: format!("invalid S3 bucket endpoint {bucket_endpoint}").into(),
        })?;
        segs.pop_if_empty();
        for part in path.parts() {
            segs.push(part.as_ref());
        }
    }
    Ok(url)
}

#[allow(clippy::too_many_arguments)]
async fn s3_send_signed(
    s3: &Arc<object_store::aws::AmazonS3>,
    client: &reqwest::Client,
    region: &str,
    s3_express: bool,
    skip_signature: bool,
    multipart: &S3MultipartConfig,
    method: hyper::Method,
    url: reqwest::Url,
    extra_headers: &[(&str, &str)],
    body: bytes::Bytes,
) -> object_store::Result<reqwest::Response> {
    let mut http_req = hyper::Request::builder().method(method.clone()).uri(url.as_str());
    for &(name, val) in extra_headers {
        http_req = http_req.header(name, val);
    }
    if skip_signature && multipart.request_payer {
        http_req = http_req.header("x-amz-request-payer", "requester");
    }
    let mut http_req = http_req
        .body(object_store::client::HttpRequestBody::from(body.clone()))
        .map_err(|err| object_store::Error::Generic { store: "cladefs", source: Box::new(err) })?;
    if !skip_signature {
        let cred = s3.credentials().get_credential().await?;
        let service = if s3_express { "s3express" } else { "s3" };
        object_store::aws::AwsAuthorizer::new(&cred, service, region)
            .with_sign_payload(!multipart.unsigned_payload)
            .with_request_payer(multipart.request_payer)
            .try_authorize(&mut http_req, None)?;
    }
    let (parts, _) = http_req.into_parts();
    let mut req = client.request(method, url).body(body);
    for (header_name, header_value) in parts.headers {
        if let Some(header_name) = header_name {
            req = req.header(header_name, header_value);
        }
    }
    req.send().await.map_err(|err| object_store::Error::Generic {
        store: "cladefs",
        source: Box::new(err.without_url()),
    })
}

struct S3AbortState {
    s3: Arc<object_store::aws::AmazonS3>,
    client: reqwest::Client,
    region: String,
    s3_express: bool,
    skip_signature: bool,
    multipart: S3MultipartConfig,
    base: reqwest::Url,
    upload_id: String,
}

impl S3AbortState {
    async fn abort(self) {
        let mut url = self.base;
        url.query_pairs_mut().append_pair("uploadId", &self.upload_id);
        let enc: Vec<(&str, &str)> = self
            .multipart
            .encryption_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        match s3_send_signed(
            &self.s3,
            &self.client,
            &self.region,
            self.s3_express,
            self.skip_signature,
            &self.multipart,
            hyper::Method::DELETE,
            url,
            &enc,
            bytes::Bytes::new(),
        )
        .await
        {
            Ok(resp)
                if resp.status().is_success()
                    || resp.status() == reqwest::StatusCode::NOT_FOUND => {}
            Ok(resp) => {
                log::debug!(
                    "cladefs: S3 AbortMultipartUpload {} returned {}",
                    self.upload_id,
                    resp.status()
                );
            }
            Err(err) => {
                log::debug!("cladefs: S3 AbortMultipartUpload {}: {err}", self.upload_id);
            }
        }
    }
}

/// Ensures an in-flight S3 multipart upload is aborted on error OR future cancellation (review 861
/// #5051).
struct S3AbortGuard(Option<S3AbortState>);

impl S3AbortGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }

    async fn abort_now(&mut self) {
        if let Some(state) = self.0.take() {
            run_cleanup_uncancellable(state.abort()).await;
        }
    }
}

impl Drop for S3AbortGuard {
    fn drop(&mut self) {
        if let Some(state) = self.0.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(state.abort());
        }
    }
}

/// Streams `size` bytes from `file` to S3/R2/S3 Express via native multipart upload in 8 MiB parts,
/// verifying `expected_sha256` before `CompleteMultipartUpload`, preserving configured S3
/// encryption/requester-pays headers, working without credentials when `skip_signature` is set,
/// enforcing atomic create-if-absent via `If-None-Match: *` on `CompleteMultipartUpload`, requiring
/// a complete parsed `<CompleteMultipartUploadResult>` with `<ETag>`, and aborting unfinished
/// uploads on any error or cancellation (board 15908, review 861 #5034/#5037/#5051, review 865
/// #5071/#5074/#5075).
#[allow(clippy::too_many_arguments)]
async fn s3_multipart_create(
    s3: &Arc<object_store::aws::AmazonS3>,
    client: &reqwest::Client,
    region: &str,
    s3_express: bool,
    skip_signature: bool,
    multipart: &S3MultipartConfig,
    path: &Path,
    file: Arc<host_fs::File>,
    size: u64,
    expected_sha256: [u8; 32],
) -> object_store::Result<object_store::PutResult> {
    use sha2::Digest as _;
    const PART_BYTES: usize = 8 << 20;

    if multipart.ssec_configured {
        return Err(object_store::Error::NotSupported {
            source: "streaming S3 multipart create does not support SSE-C customer keys".into(),
        });
    }

    let base = s3_object_url(&multipart.bucket_endpoint, path)?;

    // 1. CreateMultipartUpload (`POST /{key}?uploads`).
    let mut create_url = base.clone();
    create_url.set_query(Some("uploads="));
    let mut create_headers: Vec<(&str, &str)> =
        multipart.encryption_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    create_headers.push(("content-length", "0"));
    let create_resp = s3_send_signed(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        hyper::Method::POST,
        create_url,
        &create_headers,
        bytes::Bytes::new(),
    )
    .await?;
    let create_status = create_resp.status();
    let create_body = create_resp.text().await.map_err(|err| object_store::Error::Generic {
        store: "cladefs",
        source: Box::new(err.without_url()),
    })?;
    if !create_status.is_success() {
        return Err(object_store::Error::Generic {
            store: "cladefs",
            source: format!(
                "{path}: CreateMultipartUpload failed with {create_status}: {create_body}"
            )
            .into(),
        });
    }
    let (create_root, create_children) =
        parse_s3_xml_doc(&create_body).map_err(|reason| object_store::Error::Generic {
            store: "cladefs",
            source: format!("{path}: CreateMultipartUpload invalid XML ({reason}): {create_body}")
                .into(),
        })?;
    if create_root != "InitiateMultipartUploadResult" {
        return Err(object_store::Error::Generic {
            store: "cladefs",
            source: format!(
                "{path}: CreateMultipartUpload unexpected XML root <{create_root}>: {create_body}"
            )
            .into(),
        });
    }
    let upload_id = s3_xml_child(&create_children, "UploadId")
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| object_store::Error::Generic {
            store: "cladefs",
            source: format!("{path}: CreateMultipartUpload missing <UploadId>").into(),
        })?
        .to_owned();

    let mut guard = S3AbortGuard(Some(S3AbortState {
        s3: Arc::clone(s3),
        client: client.clone(),
        region: region.to_owned(),
        s3_express,
        skip_signature,
        multipart: multipart.clone(),
        base: base.clone(),
        upload_id: upload_id.clone(),
    }));

    // 2. UploadPart (`PUT /{key}?partNumber={n}&uploadId={id}`) in 8 MiB slices while hashing.
    let mut hasher = sha2::Sha256::new();
    let mut parts: Vec<(u32, String)> = Vec::new();
    let mut offset = 0u64;
    let mut part_number = 1u32;
    loop {
        let take = (size - offset).min(PART_BYTES as u64) as usize;
        let buf = if take == 0 {
            Vec::new()
        } else {
            match read_file_slice(&file, offset, take).await {
                Ok(buf) => buf,
                Err(err) => {
                    guard.abort_now().await;
                    return Err(err);
                }
            }
        };
        hasher.update(&buf);
        let mut part_url = base.clone();
        part_url
            .query_pairs_mut()
            .append_pair("partNumber", &part_number.to_string())
            .append_pair("uploadId", &upload_id);
        let part_resp = match s3_send_signed(
            s3,
            client,
            region,
            s3_express,
            skip_signature,
            multipart,
            hyper::Method::PUT,
            part_url,
            &[],
            bytes::Bytes::from(buf),
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                guard.abort_now().await;
                return Err(err);
            }
        };
        if !part_resp.status().is_success() {
            let status = part_resp.status();
            let text = match part_resp.text().await {
                Ok(text) => text,
                Err(err) => format!("<unreadable error body: {err}>"),
            };
            guard.abort_now().await;
            return Err(object_store::Error::Generic {
                store: "cladefs",
                source: format!("{path}: UploadPart {part_number} failed with {status}: {text}")
                    .into(),
            });
        }
        let etag = match part_resp.headers().get(reqwest::header::ETAG).map(|v| v.to_str()) {
            Some(Ok(etag)) => etag.to_owned(),
            Some(Err(err)) => {
                guard.abort_now().await;
                return Err(object_store::Error::Generic {
                    store: "cladefs",
                    source: format!("{path}: UploadPart {part_number} invalid ETag: {err}").into(),
                });
            }
            None => {
                guard.abort_now().await;
                return Err(object_store::Error::Generic {
                    store: "cladefs",
                    source: format!("{path}: UploadPart {part_number} missing ETag").into(),
                });
            }
        };
        parts.push((part_number, etag));
        offset = offset.saturating_add(take as u64);
        part_number = part_number.saturating_add(1);
        if offset >= size {
            break;
        }
    }

    // 3. Verify whole-pack SHA-256 BEFORE calling CompleteMultipartUpload.
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected_sha256 {
        guard.abort_now().await;
        return Err(object_store::Error::Generic {
            store: "cladefs",
            source: Box::new(IntegrityMismatch(format!(
                "pack content changed on disk before upload of {path}"
            ))),
        });
    }

    // 4. CompleteMultipartUpload (`POST /{key}?uploadId={id}`) with `If-None-Match: *`.
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (num, etag) in &parts {
        xml.push_str(&format!("<Part><PartNumber>{num}</PartNumber><ETag>{etag}</ETag></Part>"));
    }
    xml.push_str("</CompleteMultipartUpload>");
    let mut complete_url = base.clone();
    complete_url.query_pairs_mut().append_pair("uploadId", &upload_id);
    let complete_resp = match s3_send_signed(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        hyper::Method::POST,
        complete_url,
        &[("if-none-match", "*")],
        bytes::Bytes::from(xml),
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            guard.abort_now().await;
            return Err(err);
        }
    };
    let status = complete_resp.status();
    let raw_version = complete_resp.headers().get("x-amz-version-id").cloned();
    // S3 can return HTTP 200 and then reset the connection or emit an embedded `<Error>` while
    // completing: propagate body read failures and require a parsed
    // `<CompleteMultipartUploadResult>` with non-empty `<ETag>` before acknowledging durability
    // (#5071).
    let body = match complete_resp.text().await {
        Ok(body) => body,
        Err(err) => {
            guard.abort_now().await;
            return Err(object_store::Error::Generic {
                store: "cladefs",
                source: Box::new(err.without_url()),
            });
        }
    };
    // Parse the XML document strictly so `<Error ...>` with attributes or diagnostic CDATA
    // containing `<CompleteMultipartUploadResult><ETag>...` can never be mistaken for durable
    // completion (review 865 #5071, review 868 #5098).
    let parsed = parse_s3_xml_doc(&body);
    let error_code = match &parsed {
        Ok((root, children)) if root == "Error" => {
            s3_xml_child(children, "Code").map(str::to_owned)
        }
        _ => None,
    };
    if status == reqwest::StatusCode::PRECONDITION_FAILED
        || status == reqwest::StatusCode::CONFLICT
        || matches!(
            error_code.as_deref(),
            Some("PreconditionFailed" | "ConditionalRequestConflict")
        )
    {
        guard.abort_now().await;
        return Err(object_store::Error::AlreadyExists {
            path: path.to_string(),
            source: format!("CompleteMultipartUpload precondition failed ({status}): {body}")
                .into(),
        });
    }
    if !status.is_success() {
        guard.abort_now().await;
        return Err(object_store::Error::Generic {
            store: "cladefs",
            source: format!("{path}: CompleteMultipartUpload failed ({status}): {body}").into(),
        });
    }
    let e_tag = match parsed {
        Ok((root, children)) if root == "CompleteMultipartUploadResult" => {
            s3_xml_child(&children, "ETag").filter(|e| !e.trim().is_empty()).map(str::to_owned)
        }
        Ok((root, _)) => {
            guard.abort_now().await;
            return Err(object_store::Error::Generic {
                store: "cladefs",
                source: format!(
                    "{path}: CompleteMultipartUpload returned unexpected XML root <{root}> ({status}): {body}"
                )
                .into(),
            });
        }
        Err(reason) => {
            guard.abort_now().await;
            return Err(object_store::Error::Generic {
                store: "cladefs",
                source: format!(
                    "{path}: CompleteMultipartUpload invalid XML ({reason}) ({status}): {body}"
                )
                .into(),
            });
        }
    };
    let Some(e_tag) = e_tag else {
        guard.abort_now().await;
        return Err(object_store::Error::Generic {
            store: "cladefs",
            source: format!(
                "{path}: CompleteMultipartUpload missing direct <ETag> child ({status}): {body}"
            )
            .into(),
        });
    };
    guard.disarm();
    let version = match raw_version {
        Some(v) => Some(
            v.to_str()
                .map_err(|err| object_store::Error::Generic {
                    store: "cladefs",
                    source: format!(
                        "{path}: CompleteMultipartUpload invalid x-amz-version-id: {err}"
                    )
                    .into(),
                })?
                .to_owned(),
        ),
        None => None,
    };
    Ok(object_store::PutResult { e_tag: Some(e_tag), version, extensions: Default::default() })
}

/// cladefs: the longest a write is held by [`zombie_hold`].
/// Under RewindVM (`--config=rewind-sancov` outside tests), capped at 50 ms so `FlipBuggify`
/// still creates write races without triggering 45-second wall-clock timeouts.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
const ZOMBIE_HOLD: std::time::Duration = std::time::Duration::from_millis(50);
#[cfg(not(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing")))))]
const ZOMBIE_HOLD: std::time::Duration = std::time::Duration::from_secs(8);

/// cladefs: BUGGIFY's (board 14565, doc-24): waits up to [`ZOMBIE_HOLD`] of the clock's time, as
/// the run's seed says, before a write goes out, so that a writer taken over lands its create or
/// swap only after its successor's take or sweep of the key: a zombie request, as a slow network
/// or a paused process makes (the rules `head_swap`, `epoch_keys` and the sweeps' exist for it).
/// Its callers ask `buggify!` first, which is never true outside a simulation's run that switched
/// it on: built normally the branch is gone.
async fn zombie_hold() {
    crate::buggify::hold(ZOMBIE_HOLD).await;
}

impl Bucket for ObjectBucket {
    fn decoded(&self) -> Option<&crate::recovery::Decoded> {
        Some(&self.decoded)
    }

    fn get(&self, key: &str) -> impl Future<Output = Result<Object, Error>> + Send {
        self.object_get(key)
    }

    fn get_if_changed(
        &self,
        key: &str,
        if_none_match: &Version,
    ) -> impl Future<Output = Result<Option<Object>, Error>> + Send {
        self.object_get_if_changed(key, if_none_match)
    }

    fn get_range(
        &self,
        key: &str,
        range: ByteRange,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        self.object_get_range(key, range)
    }

    fn head(&self, key: &str) -> impl Future<Output = Result<Meta, Error>> + Send {
        self.object_head(key)
    }

    fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<Meta>, Error>> + Send {
        async move {
            self.directory_prefix(prefix)?;
            Ok(self.directory_order(self.object_list(prefix).await?))
        }
    }

    fn list_delimited(
        &self,
        prefix: &str,
        page: Page<'_>,
    ) -> impl Future<Output = Result<Listing, Error>> + Send {
        async move {
            if !self.directory {
                return self.object_list_delimited(prefix, page).await;
            }
            self.directory_prefix(prefix)?;
            if page.after.is_some() {
                return Err(Error::Refused(crate::bucket::Refusal::Request));
            }
            let mut whole = Listing::default();
            let mut after: Option<String> = None;
            loop {
                let page = Page { after: after.as_deref(), max: crate::bucket::LIST_PAGE };
                let Listing { prefixes, objects, next } =
                    self.object_list_delimited(prefix, page).await?;
                whole.prefixes.extend(prefixes);
                whole.objects.extend(objects);
                match next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            whole.prefixes.sort_by_key(|prefix| scrambled(prefix));
            whole.objects = self.directory_order(whole.objects);
            Ok(whole)
        }
    }

    fn list_any<'a>(
        &'a self,
        prefix: &'a str,
        matches: &'a (dyn Fn(&str) -> bool + Send + Sync),
    ) -> impl Future<Output = Result<bool, crate::bucket::Refused>> + Send + 'a {
        self.object_list_any(prefix, matches)
    }

    fn put(
        &self,
        key: &str,
        bytes: crate::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, Error>> + Send {
        self.object_put(key, bytes, mode)
    }

    async fn rewritable(&self, key: &str) {
        self.rewrites.wait(&self.path(key)).await
    }

    fn rewrites_spaced(&self) -> bool {
        !self.rewrites.every.is_zero()
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send {
        self.object_delete(key)
    }

    fn delete_batch(&self, keys: &[&str]) -> impl Future<Output = Result<(), Error>> + Send {
        self.object_delete_batch(keys)
    }

    fn now(&self) -> u64 {
        self.clock.now()
    }

    fn pause(&self, failures: u32) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(backoff(failures))
    }

    fn ratchet(&self) -> &formats::Ratchet {
        &self.ratchet
    }
}

/// How long a request that failed `failures` times in a row waits before it goes again: from 50 ms,
/// doubling, to 5 s.
fn backoff(failures: u32) -> std::time::Duration {
    std::time::Duration::from_millis((50u64 << failures.saturating_sub(1).min(7)).min(5_000))
}

/// Checks that `bucket` honours the conditional writes cells rely on, with an object of its
/// own at `probe/<nonce>`, which it removes: a create where an object is fails, so does an update
/// of a version that is not the object's, and one of the object's version succeeds. cladefs: and
/// that its clock is its backend's ([`Bucket::now`], board 8467): within [`crate::clock::SKEW`] of
/// the date the backend gave the object as it was updated, as a read of it says, so that no window
/// measured against the backend's dates closes early by more ([`crate::clock::checked`]). A step
/// failing as a bucket out of reach does, `Unavailable`, says nothing of what the backend honours:
/// the probe begins again, with an object of its own anew, as a conditional write that failed so
/// may or may not have landed, backing off as the bucket's requests do (TASK-699). A refusal fails it
/// at once, so that a bucket's opening and a tool's do, rather than hanging; credentials expired,
/// it goes again once a cheap request refreshed them, and fails if that one finds them expired
/// still (board 5736).
pub async fn probe(bucket: &impl Bucket, nonce: u64) -> Result<(), String> {
    probe_inner(bucket, nonce, false).await.map(|_| ())
}

/// Like [`probe`], verifying conditional writes and host clock skew in 3 serial RTTs (running the
/// clock-skew `HEAD` concurrently with the two negative CAS checks) and returning the probe object
/// key so daemon boot can delete it asynchronously off the startup critical path (board 16876).
pub async fn probe_defer_delete(bucket: &impl Bucket, nonce: u64) -> Result<String, String> {
    probe_inner(bucket, nonce, true).await
}

/// Single retry loop shared by [`probe`] and [`probe_defer_delete`] with one monotonic `failures`
/// counter so retries across create, conditional checks, update, and delete never collide on an
/// earlier attempt's probe key.
async fn probe_inner(
    bucket: &impl Bucket,
    nonce: u64,
    defer_delete: bool,
) -> Result<String, String> {
    let mut failures = 0u32;
    loop {
        match probe_once(bucket, nonce.wrapping_add(failures.into()), defer_delete).await {
            Probed::Answered(answer) => return answer,
            Probed::Expired(key) => {
                failures = failures.saturating_add(1);
                match bucket.head(&key).await {
                    Err(error @ (Error::Expired | Error::Refused(_))) => {
                        return Err(format!("probing conditional writes at {key}: {error}"));
                    }
                    _ => log::info!("object storage: probing: credentials expired, again"),
                }
            }
            Probed::Unavailable(key) => {
                failures = failures.saturating_add(1);
                log::info!("object storage: probing conditional writes: out of reach, again");
                // Best effort: what is left of a probe is its own object, which no cell names, and
                // `cladefs-gc` deletes (`bucket::reap_probes`, board 14544).
                let _ = bucket.delete(&key).await;
                tokio::time::sleep(backoff(failures)).await;
            }
        }
    }
}

/// What a probe of conditional writes found ([`probe_inner`]): a conclusive answer (probe
/// key on success, or permanent error), or the bucket out of reach at a step, or its
/// credentials expired, its object's key.
enum Probed {
    Answered(Result<String, String>),
    Unavailable(String),
    Expired(String),
}

/// A probe of conditional writes, once, as [`probe_inner`] makes it:
/// - Wave 1: `PUT probe Create`
/// - Wave 2: `PUT again Create` || `PUT stale Update(other)` || `HEAD probe` || `PUT updated Update(version)`
/// - Wave 3 (when `!defer_delete`): `DELETE probe`
async fn probe_once(bucket: &impl Bucket, nonce: u64, defer_delete: bool) -> Probed {
    let key = format!("{}{}", crate::bucket::PROBES, base32_id::Padded(nonce));
    let refused = |what: &str, result: &dyn std::fmt::Debug| {
        Probed::Answered(Err(format!(
            "the store does not honour conditional writes: {what} gave {result:?}"
        )))
    };
    // A step failing, as the store answered nothing of what it honours.
    let failed = |result: &Result<Version, Error>| match result {
        Err(Error::Unavailable) => Some(Probed::Unavailable(key.clone())),
        Err(Error::Expired) => Some(Probed::Expired(key.clone())),
        Err(error @ Error::Refused(_)) => {
            let refused = format!("probing conditional writes at {key}: {error}");
            Some(Probed::Answered(Err(refused)))
        }
        _ => None,
    };
    let started = std::time::Instant::now();
    let created = bucket.put(&key, bytes::Bytes::from_static(b"probe"), PutMode::Create).await;
    if let Some(failed) = failed(&created) {
        return failed;
    }
    let version = match created {
        Ok(version) => version,
        Err(error) => return Probed::Answered(Err(format!("creating {key}: {error}"))),
    };
    // No backend makes this ETag; GCS's generation 0 is no object's.
    let other =
        Version { e_tag: Some("\"cladefs-probe\"".to_owned()), version: Some("0".to_owned()) };
    // On backends without per-key rewrite pacing (S3, R2, Azure, File, Memory), run all three
    // conditional-write checks and the host-clock `HEAD` concurrently in Wave 2 (2 serial RTTs
    // total with `defer_delete`). On rewrite-paced buckets (GCS's 1 write/s per key), `Rewrites`
    // serializes same-key PUTs anyway, so keep `check_updated` after Wave 2 to avoid wasting an
    // extra 1s write slot when a negative check hits a transient failure. Classify each result
    // immediately inside `try_join*` so a conclusive violation, clock skew, or refusal
    // short-circuits even if a sibling stalls or returns `Unavailable` (review 840 #4933).
    let check_again = async {
        let res = bucket.put(&key, bytes::Bytes::from_static(b"again"), PutMode::Create).await;
        match res {
            Err(Error::AlreadyExists) => Ok(None),
            Err(Error::Unavailable) => Ok(Some(Probed::Unavailable(key.clone()))),
            Err(Error::Expired) => Ok(Some(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("a create where an object is", &other)),
        }
    };
    let check_stale = async {
        let res =
            bucket.put(&key, bytes::Bytes::from_static(b"stale"), PutMode::Update(other)).await;
        match res {
            Err(Error::Precondition) => Ok(None),
            Err(Error::Unavailable) => Ok(Some(Probed::Unavailable(key.clone()))),
            Err(Error::Expired) => Ok(Some(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("an update of another version", &other)),
        }
    };
    let check_clock = async {
        // cladefs: its clock, against the date its backend gave what it just wrote (board 8467).
        match bucket.head(&key).await {
            Ok(meta) => match crate::clock::checked(meta.modified, bucket.now(), started.elapsed())
            {
                Ok(()) => Ok(None),
                Err(off) => Err(Probed::Answered(Err(format!("{key}: {off}")))),
            },
            Err(Error::Unavailable) => Ok(Some(Probed::Unavailable(key.clone()))),
            Err(Error::Expired) => Ok(Some(Probed::Expired(key.clone()))),
            Err(error) => Err(Probed::Answered(Err(format!("reading {key}: {error}")))),
        }
    };
    let check_updated = async {
        let res =
            bucket.put(&key, bytes::Bytes::from_static(b"updated"), PutMode::Update(version)).await;
        match res {
            Ok(_) => Ok(None),
            Err(Error::Unavailable) => Ok(Some(Probed::Unavailable(key.clone()))),
            Err(Error::Expired) => Ok(Some(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("an update of the object's version", &other)),
        }
    };
    if bucket.rewrites_spaced() {
        match futures::future::try_join3(check_again, check_stale, check_clock).await {
            Err(conclusive) => return conclusive,
            Ok((Some(retry), _, _)) | Ok((_, Some(retry), _)) | Ok((_, _, Some(retry))) => {
                return retry;
            }
            Ok((None, None, None)) => {}
        }
        match check_updated.await {
            Err(conclusive) => return conclusive,
            Ok(Some(retry)) => return retry,
            Ok(None) => {}
        }
    } else {
        match futures::future::try_join4(check_again, check_stale, check_clock, check_updated).await
        {
            Err(conclusive) => return conclusive,
            Ok((Some(retry), _, _, _))
            | Ok((_, Some(retry), _, _))
            | Ok((_, _, Some(retry), _))
            | Ok((_, _, _, Some(retry))) => {
                return retry;
            }
            Ok((None, None, None, None)) => {}
        }
    }
    if defer_delete {
        return Probed::Answered(Ok(key));
    }
    match bucket.delete(&key).await {
        Err(Error::Unavailable | Error::Expired) => Probed::Unavailable(key),
        Ok(()) => Probed::Answered(Ok(key)),
        Err(error) => Probed::Answered(Err(format!("removing {key}: {error}"))),
    }
}

/// Test-only observation hooks inside `HookedObjectStore::get_opts` (the `dyn ObjectStore`
/// backend itself, after `ObjectBucket::object_get_range` submits `backend.get_opts`) so tests
/// can verify true overlapping bounded range GETs inside the object-store backend (board 15558
/// AC #2, review 395 #2406, review 396 #2416).
#[cfg(any(test, feature = "testing"))]
pub mod test_hooks {
    use futures::channel::oneshot;
    use futures::stream::BoxStream;
    use object_store::path::Path;
    use object_store::{
        CopyOptions, GetOptions, GetRange, GetResult, ListResult, MultipartUpload, ObjectMeta,
        ObjectStore, PutMultipartOptions, PutOptions, PutPayload, PutResult,
    };
    use std::collections::HashMap;
    use std::fmt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, LazyLock, Mutex};

    type GetRangeGate = (oneshot::Sender<()>, oneshot::Receiver<()>);

    static BOUNDED_GET_RANGE_GATES: LazyLock<Mutex<HashMap<String, GetRangeGate>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static ACTIVE_BOUNDED_GET_RANGES: AtomicUsize = AtomicUsize::new(0);

    struct ActiveBoundedGetRangeGuard;
    impl ActiveBoundedGetRangeGuard {
        fn enter() -> Self {
            ACTIVE_BOUNDED_GET_RANGES.fetch_add(1, Ordering::AcqRel);
            Self
        }
    }
    impl Drop for ActiveBoundedGetRangeGuard {
        fn drop(&mut self) {
            ACTIVE_BOUNDED_GET_RANGES.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn active_bounded_get_ranges() -> usize {
        ACTIVE_BOUNDED_GET_RANGES.load(Ordering::Acquire)
    }

    pub struct ClearBoundedGetRangeGate(String);
    impl Drop for ClearBoundedGetRangeGate {
        fn drop(&mut self) {
            BOUNDED_GET_RANGE_GATES.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
        }
    }

    pub fn on_bounded_get_range(
        key: impl Into<String>,
    ) -> (oneshot::Receiver<()>, oneshot::Sender<()>, ClearBoundedGetRangeGate) {
        let key = key.into();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        BOUNDED_GET_RANGE_GATES.lock().unwrap().insert(key.clone(), (started_tx, release_rx));
        (started_rx, release_tx, ClearBoundedGetRangeGate(key))
    }

    fn take_bounded_get_range_gate(key: &str) -> Option<GetRangeGate> {
        BOUNDED_GET_RANGE_GATES.lock().unwrap().remove(key)
    }

    /// Transparent `ObjectStore` wrapper used under `test`/`testing` to observe and gate bounded
    /// `get_opts` requests inside the backend itself (review 396 finding 2416).
    pub(super) struct HookedObjectStore {
        inner: Arc<dyn ObjectStore>,
        prefix: String,
    }

    impl HookedObjectStore {
        pub(super) fn new(inner: Arc<dyn ObjectStore>, prefix: &str) -> Self {
            Self { inner, prefix: prefix.to_owned() }
        }

        fn key_of<'a>(&self, location: &'a Path) -> &'a str {
            let raw = location.as_ref();
            if self.prefix.is_empty() {
                raw
            } else {
                raw.strip_prefix(&self.prefix)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .unwrap_or(raw)
            }
        }
    }

    impl fmt::Debug for HookedObjectStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.inner.fmt(f)
        }
    }

    impl fmt::Display for HookedObjectStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.inner.fmt(f)
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for HookedObjectStore {
        async fn put_opts(
            &self,
            location: &Path,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<PutResult> {
            self.inner.put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &Path,
            opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn MultipartUpload>> {
            self.inner.put_multipart_opts(location, opts).await
        }

        async fn get_opts(
            &self,
            location: &Path,
            options: GetOptions,
        ) -> object_store::Result<GetResult> {
            let is_bounded = matches!(options.range, Some(GetRange::Bounded(_)));
            let _active = is_bounded.then(ActiveBoundedGetRangeGuard::enter);
            if is_bounded
                && let Some((started_tx, release_rx)) =
                    take_bounded_get_range_gate(self.key_of(location))
            {
                let _ = started_tx.send(());
                let _ = release_rx.await;
            }
            self.inner.get_opts(location, options).await
        }

        fn delete_stream(
            &self,
            locations: BoxStream<'static, object_store::Result<Path>>,
        ) -> BoxStream<'static, object_store::Result<Path>> {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&Path>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            self.inner.list(prefix)
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&Path>,
        ) -> object_store::Result<ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }

        async fn copy_opts(
            &self,
            from: &Path,
            to: &Path,
            options: CopyOptions,
        ) -> object_store::Result<()> {
            self.inner.copy_opts(from, to, options).await
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::layout::test_cell;

    /// TASK-633.8: a version of a cell of another bucket forked into this one, mirrored here: its
    /// hold made in the parent's bucket, its objects copied, its marker made, its child's reference
    /// moved here (retired, marked, in the parent's bucket), its pin dropped; begun again, the
    /// mirror copies nothing more; a version the head does not name, given up, its hold and pin
    /// dropped. The child then recovers and reads what it inherited with the parent's bucket's
    /// objects of it gone. This bucket's collector keeps the copy while the parent's cell lives,
    /// then while the child refers to it, and deletes it, the hold with it, once neither does.
    #[test]
    fn versions_forked_into_another_bucket_are_mirrored_there() {
        use crate::collector::Collector;
        use crate::mirror::{Here as _, Mirrored, mirror};
        use crate::testing::{VERSION, fork_version_given, ring_of};
        futures::executor::block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let two = Two::new(dir.path()).await;
            let bucket = two.routed();
            let parent = test_cell(2 << 48 | 1);
            let (at, epoch, extent) = Two::versioned(&bucket, parent).await;
            let origin = Origin { parent, at, epoch };
            let child = test_cell(1 << 48 | 2);
            fork_version_given(&*bucket, child, VERSION, origin, 7).await.unwrap();
            assert_eq!(two.refers(origin, child).await, (true, false, false));

            let own = bucket.own();
            let mirrored = mirror(&*bucket, &*own, 1, parent, at).await.unwrap();
            // The checkpoint at the version, and the segment holding its extent.
            assert_eq!(mirrored, Mirrored::Done { copied: 2, referred: 1, retired: 1 });
            let (holds_prefix, marker) = (layout::holds(parent, at, 1), layout::mirror(parent, at));
            let held = two.other.object_list(&holds_prefix).await.unwrap();
            assert_eq!(held.len(), 1, "expected one per-run hold");
            let hold = held[0].key.clone();
            assert!(two.home.object_get(&marker).await.is_ok(), "no marker");
            assert!(
                two.home.object_list(&layout::pins(parent, at)).await.unwrap().is_empty(),
                "the pin stands"
            );
            assert_eq!(two.refers(origin, child).await, (false, true, true));
            let again = mirror(&*bucket, &*own, 1, parent, at).await.unwrap();
            assert_eq!(again, Mirrored::Done { copied: 0, referred: 0, retired: 0 });
            // Its hold deleted, as B's collector deletes it with the copy, the marker read before:
            // a mirror begun again, finding the marker, writes none (`mirrorHoldsUnmarked`).
            two.other.object_delete(&hold).await.unwrap();
            let again = mirror(&*bucket, &*own, 1, parent, at).await.unwrap();
            assert_eq!(again, Mirrored::Done { copied: 0, referred: 0, retired: 0 });
            assert!(
                two.other.object_list(&holds_prefix).await.unwrap().is_empty(),
                "a hold written again"
            );
            two.other
                .object_put(
                    &hold,
                    layout::encode(&layout::Reference::of(0)).into(),
                    PutMode::Overwrite,
                )
                .await
                .unwrap();
            let unnamed = at + 7;
            let dropped = mirror(&*bucket, &*own, 1, parent, unnamed).await.unwrap();
            assert_eq!(dropped, Mirrored::Unnamed);
            assert!(
                two.other.object_list(&layout::holds(parent, unnamed, 1)).await.unwrap().is_empty()
            );
            assert!(two.home.object_list(&layout::pins(parent, unnamed)).await.unwrap().is_empty());
            assert!(!bucket.marked(parent, unnamed).await.unwrap(), "unnamed version marked");

            let listed = two.other.object_list(&parent.prefix()).await.unwrap();
            for meta in listed.into_iter().filter(|meta| crate::peer::served(&meta.key)) {
                two.other.object_delete(&meta.key).await.unwrap();
            }
            let fresh = two.routed();
            let inherited = recovery::recover(&*fresh, child, Some(origin)).await.unwrap().state;
            let ring = ring_of(&*fresh, child).await.unwrap();
            let read = crate::fetch::read(&fresh, &ring, extent, &inherited.extents[&extent]);
            assert_eq!(read.await.unwrap(), b"versioned");

            let (pass, fresh_own) = (Collector::new(), fresh.own());
            let report = pass.collect_copy(&*fresh, &*fresh_own, 1, parent).await.unwrap();
            assert_eq!(report.deleted, 0, "the parent's cell alive");
            lifecycle::delete(&*fresh, parent, 1, u64::MAX).await.unwrap();
            let report = pass.collect_copy(&*fresh, &*fresh_own, 1, parent).await.unwrap();
            assert_eq!((report.deleted, report.retired), (0, 0), "the child referring here");
            lifecycle::delete(&*fresh, child, 1, u64::MAX).await.unwrap();
            // While the deleted child still holds a grandchild's reference, the copy stands
            // (`references_held`); once that goes, the child's pass retires its reference here.
            let grandchild_ref = layout::reference(child, 1, test_cell(1 << 48 | 9));
            two.home
                .object_put(&grandchild_ref, b"ref".to_vec().into(), PutMode::Create)
                .await
                .unwrap();
            let report = pass.collect_copy(&*fresh, &*fresh_own, 1, parent).await.unwrap();
            assert_eq!(
                (report.deleted, report.retired),
                (0, 0),
                "the deleted child still holds a reference"
            );
            two.home.object_delete(&grandchild_ref).await.unwrap();
            // The child's own passes: its cell dead, its reference retired here.
            for holder in [8, 9] {
                crate::collector::collect_cell(&*fresh, child, holder).await.unwrap();
            }
            let report = pass.collect_copy(&*fresh, &*fresh_own, 1, parent).await.unwrap();
            // Its copy, its marker, and the Copying marker slot left by the unnamed mirror.
            assert_eq!((report.deleted, report.retired), (4, 0), "nothing needing it");
            assert_eq!(two.home.object_list(&parent.prefix()).await.unwrap(), [], "left here");
            assert!(
                two.other.object_list(&holds_prefix).await.unwrap().is_empty(),
                "the hold stands"
            );
        });
    }

    /// TASK-633.8: two buckets in files under `dir`: `home`, numbered 1, a host's, and `other`,
    /// numbered 2, its parent cells', each raw.
    struct Two {
        home_url: String,
        home: ObjectBucket,
        other: ObjectBucket,
    }

    impl Two {
        async fn new(dir: &std::path::Path) -> Self {
            use crate::identity::{self, Details};
            let url = |name: &str| {
                std::fs::create_dir(dir.join(name)).unwrap();
                format!("file://{}", dir.join(name).display())
            };
            let (home_url, other_url) = (url("home"), url("other"));
            let (home, other) = (
                ObjectBucket::from_url(&home_url).unwrap(),
                ObjectBucket::from_url(&other_url).unwrap(),
            );
            identity::format(&home, &Details::default()).await.unwrap();
            let details = Details { url: Some(other_url), ..Details::default() };
            identity::add(&home, &Details::default(), &other, details).await.unwrap();
            Self { home_url, home, other }
        }

        /// A host's bucket, `home`, its requests of `other`'s cells sent there.
        fn routed(&self) -> Arc<RoutedBucket> {
            let resolve = Arc::new(Registered::new(Vec::<(String, String)>::new()));
            Arc::new(ObjectBucket::from_url(&self.home_url).unwrap().routed(resolve))
        }

        /// `parent`, a cell of `other`, made, with a version: where it is, the epoch of the
        /// checkpoint there, and the extent it holds, `versioned`.
        async fn versioned(
            bucket: &Arc<RoutedBucket>,
            parent: layout::CellId,
        ) -> (u64, u64, ExtentId) {
            lifecycle::create(&**bucket, parent, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), parent, 10, 0).await.unwrap();
            let extent = ExtentId::new(parent.id, writer.chain().next_sequence());
            let extents = vec![(extent, b"versioned".to_vec())];
            let at = crate::testing::versioned_by(&writer, extents, crate::testing::VERSION).await;
            let head = crate::head::get(&**bucket, parent).await.unwrap().unwrap();
            (at, head.epoch_of(at).unwrap(), extent)
        }

        /// Whether the reference of the fork of `origin` to `child` is in `other`, in `home`, and
        /// its retirement's mark in `other`.
        async fn refers(&self, origin: Origin, child: layout::CellId) -> (bool, bool, bool) {
            let Origin { parent, at, .. } = origin;
            let reference = layout::reference(parent, at, child);
            (
                self.other.object_get(&reference).await.is_ok(),
                self.home.object_get(&reference).await.is_ok(),
                self.other.object_get(&layout::retired(parent, at, child)).await.is_ok(),
            )
        }
    }

    /// TASK-633.8: a bucket, `own`, its clock `ahead` of its own, a mirror's pin taken over by
    /// another mirror as its `taken_at`th conditional write lands, an update or (board 9229) a
    /// delete, if any, and the keys it deletes noted, in order, in `deleted`.
    struct Watched<B: Bucket = ObjectBucket> {
        own: Arc<B>,
        ahead: u64,
        taken_at: Option<usize>,
        updates: Arc<std::sync::atomic::AtomicUsize>,
        deleted: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl<B: Bucket> Watched<B> {
        fn new(own: Arc<B>, ahead: u64, taken_at: Option<usize>) -> Self {
            let (updates, deleted) = Default::default();
            Self { own, ahead, taken_at, updates, deleted }
        }

        /// Counts a conditional write of `key`, if it is a pin's, and reaps the pin first if it
        /// is the `taken_at`th.
        async fn taken(&self, key: &str) -> Result<(), Error> {
            if !matches!(layout::kind(key), layout::Kind::Pin { .. }) {
                return Ok(());
            }
            let updates = self.updates.fetch_add(1, Ordering::Relaxed) + 1;
            if self.taken_at == Some(updates) {
                self.own.delete(key).await?;
            }
            Ok(())
        }
    }

    impl<B: Bucket> Bucket for Watched<B> {
        async fn get(&self, key: &str) -> Result<Object, Error> {
            self.own.get(key).await
        }

        async fn get_range(&self, key: &str, range: ByteRange) -> Result<Vec<u8>, Error> {
            self.own.get_range(key, range).await
        }

        async fn head(&self, key: &str) -> Result<Meta, Error> {
            self.own.head(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<Meta>, Error> {
            self.own.list(prefix).await
        }

        async fn list_delimited(&self, prefix: &str, page: Page<'_>) -> Result<Listing, Error> {
            self.own.list_delimited(prefix, page).await
        }

        async fn put(
            &self,
            key: &str,
            bytes: crate::Bytes,
            mode: PutMode,
        ) -> Result<Version, Error> {
            if matches!(mode, PutMode::Update(_)) {
                self.taken(key).await?;
            }
            self.own.put(key, bytes, mode).await
        }

        async fn delete(&self, key: &str) -> Result<(), Error> {
            self.deleted.lock().unwrap().push(key.to_owned());
            self.own.delete(key).await
        }

        fn now(&self) -> u64 {
            self.own.now() + self.ahead
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.own.ratchet()
        }
    }

    /// TASK-633.8 (AC #4): a mirror's host dying at each of its steps, then the version's cell
    /// deleted, and both buckets' collectors passing, this one's with the mirror's pin fresh, then
    /// stale (the mirror begun again, or given up, the version gone): nothing the child needs is
    /// gone, wherever it is read. A mirror marked before it died refers the child here, begun again
    /// if it died before moving it, and its hold keeps the version in its cell's bucket; one
    /// begun again after the version went leaves the child's reference there too. One that died
    /// before its marker,
    /// begun again, gives up, the version gone: its copy here goes, its hold with it, and the
    /// child's reference keeps the version there.
    #[test]
    fn mirrors_dying_at_each_step_leave_nothing_needed_gone() {
        use crate::collector::Collector;
        use crate::mirror::{Mirrored, PIN_STALE, mirror};
        use crate::testing::{VERSION, fork_version, read};
        use futures::executor::block_on;
        // Each step; whether the mirror was marked by then; and whether it retired the child's
        // reference in the parent's bucket before the version went. One marked, begun again after,
        // writes the child's reference here and leaves the one there, reading the head again
        // (`mirrorRereadsBeforeRetiring`). None, the mirror done.
        let steps = [
            ("mirror::pinned", false, false),
            ("mirror::held", false, false),
            ("mirror::checked", false, false),
            ("mirror::copying", false, false),
            ("mirror::copied", false, false),
            ("mirror::marked", true, false),
            ("mirror::moved", true, false),
            ("mirror::referred", true, true),
            ("", true, true),
        ];
        let scenario = fail::FailScenario::setup();
        for (step, marked, retired) in steps {
            let dir = tempfile::tempdir().unwrap();
            let two = block_on(Two::new(dir.path()));
            let bucket = two.routed();
            let parent = test_cell(2 << 48 | 1);
            let (at, epoch, extent) = block_on(Two::versioned(&bucket, parent));
            let origin = Origin { parent, at, epoch };
            let child = test_cell(1 << 48 | 2);
            block_on(fork_version(&*bucket, child, VERSION, origin, 7)).unwrap();
            // The keys its parent's epochs have, its bucket's gate's (doc-33, Keys).
            let parent_paths = block_on(crate::head::paths(&*bucket, parent)).unwrap();

            if !step.is_empty() {
                fail::cfg(step, "panic").unwrap();
            }
            let own = bucket.own();
            let mirroring = || block_on(mirror(&*bucket, &*own, 1, parent, at));
            let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(mirroring));
            if !step.is_empty() {
                fail::remove(step);
            }
            match died {
                Ok(done) => assert!(step.is_empty(), "{step}: not died, {done:?}"),
                Err(_) => assert!(!step.is_empty(), "died, at no step"),
            }

            block_on(async {
                lifecycle::delete(&*bucket, parent, 1, u64::MAX).await.unwrap();
                let pass = || Collector::new();
                pass().collect_copy(&*bucket, &*own, 1, parent).await.unwrap();
                let later = Watched::new(own.clone(), PIN_STALE + 1, None);
                for _ in 0..2 {
                    pass().collect_copy(&*bucket, &later, 1, parent).await.unwrap();
                }
                for holder in [8, 9] {
                    pass().collect_cell(&*bucket, parent, holder).await.unwrap();
                }

                let fresh = two.routed();
                let state = recovery::recover(&*fresh, child, Some(origin)).await.unwrap().state;
                let location = &state.extents[&extent];
                assert_eq!(read(&fresh, extent, location).await.unwrap(), b"versioned", "{step}");
                let checkpoint = parent_paths.checkpoint(parent, at, epoch);
                let there = two.other.object_get(&checkpoint).await.is_ok();
                let here = two.home.object_get(&checkpoint).await.is_ok();
                assert_eq!((there, here), (true, marked), "{step}: where the version is");
                let held =
                    !two.other.object_list(&layout::holds(parent, at, 1)).await.unwrap().is_empty();
                assert_eq!(held, marked, "{step}: the hold");
                let reference = two.refers(origin, child).await;
                assert_eq!((reference.0, reference.1), (!retired, marked), "{step}: references");
                assert!(
                    two.home.object_list(&layout::pins(parent, at)).await.unwrap().is_empty(),
                    "{step}"
                );
            });
            let again = block_on(mirror(&*bucket, &*own, 1, parent, at)).unwrap();
            // The reference left there written here again, and left there still.
            let expected = match marked {
                true => Mirrored::Done { copied: 0, referred: usize::from(!retired), retired: 0 },
                false => Mirrored::Unnamed,
            };
            assert_eq!(again, expected, "{step}: begun again");
            let reference = block_on(two.refers(origin, child));
            assert_eq!(reference.0, !retired, "{step}: begun again, the reference there");
        }
        scenario.teardown();
    }

    /// board 9684: `Registered` retains only bucket-option variables (never `CLADEFS_MASTER_KEY`,
    /// KMS tokens, or unrelated secrets), shares its snapshot via `Arc` on clone, prints no secret
    /// values in `Debug`, and `numbered_options` never mixes host and per-bucket credentials.
    #[test]
    fn registered_filters_unrelated_secrets_and_numbered_options_isolate_credential_groups() {
        let env = [
            ("CLADEFS_MASTER_KEY", "deadbeef"),
            ("CLADEFS_KMS_OPENBAO_TOKEN", "s.vault-secret"),
            ("UNRELATED_API_SECRET", "top-secret"),
            ("AWS_REGION", "us-east-1"),
            ("AWS_ACCESS_KEY_ID", "host-key"),
            ("AWS_SECRET_ACCESS_KEY", "host-secret"),
            ("AWS_SESSION_TOKEN", "host-session"),
            ("AWS_PROFILE", "host-profile"),
            ("AZURE_STORAGE_ACCOUNT_KEY", "host-az-key"),
            ("AZURE_STORAGE_SAS_TOKEN", "host-az-sas"),
            ("TOKEN", "host-shared-token"),
            ("SKIP_SIGNATURE", "true"),
            ("GOOGLE_SERVICE_ACCOUNT", "/host/sa.json"),
            ("CLADEFSD_BUCKET_2_AWS_ACCESS_KEY_ID", "b2-key"),
            ("CLADEFSD_BUCKET_2_AWS_SECRET_ACCESS_KEY", "b2-secret"),
            ("CLADEFSD_BUCKET_2_CLADEFS_MASTER_KEY", "b2-master-secret"),
            ("CLADEFSD_BUCKET_3_AZURE_STORAGE_ACCOUNT_KEY", "b3-az-key"),
            ("CLADEFSD_BUCKET_4_GOOGLE_BEARER_TOKEN", "b4-gcp-token"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));

        let reg = Registered::new(env.clone());
        let cloned = reg.clone();
        assert!(Arc::ptr_eq(&reg.vars, &cloned.vars), "Registered clones share one Arc snapshot");
        let kept_names: Vec<&str> = reg.vars.iter().map(|(n, _)| n.as_str()).collect();
        for secret in [
            "CLADEFS_MASTER_KEY",
            "CLADEFS_KMS_OPENBAO_TOKEN",
            "UNRELATED_API_SECRET",
            "CLADEFSD_BUCKET_2_CLADEFS_MASTER_KEY",
        ] {
            assert!(!kept_names.contains(&secret), "secret {secret} retained: {kept_names:?}");
        }
        assert!(kept_names.contains(&"AWS_REGION"), "{kept_names:?}");
        assert!(kept_names.contains(&"CLADEFSD_BUCKET_2_AWS_ACCESS_KEY_ID"), "{kept_names:?}");
        let dbg = format!("{reg:?}");
        for secret_val in ["host-secret", "host-session", "b2-secret", "b3-az-key"] {
            assert!(!dbg.contains(secret_val), "Debug leaked value {secret_val}: {dbg}");
        }

        // Bucket 2 sets its own AWS key + secret: must keep AWS_REGION and its own AWS creds,
        // must NOT inherit host AWS_SESSION_TOKEN or AWS_PROFILE, and must not see bucket 3/4 vars.
        let b2 = numbered_options(env.clone(), 2);
        let has = |opts: &[(String, String)], k: &str, v: &str| {
            opts.iter().any(|(name, val)| name == k && val == v)
        };
        let has_key = |opts: &[(String, String)], k: &str| opts.iter().any(|(name, _)| name == k);
        assert!(has(&b2, "AWS_REGION", "us-east-1"), "{b2:?}");
        assert!(has(&b2, "AWS_ACCESS_KEY_ID", "b2-key"), "{b2:?}");
        assert!(has(&b2, "AWS_SECRET_ACCESS_KEY", "b2-secret"), "{b2:?}");
        assert!(!has_key(&b2, "AWS_SESSION_TOKEN"), "leaked host AWS_SESSION_TOKEN: {b2:?}");
        assert!(!has_key(&b2, "AWS_PROFILE"), "leaked host AWS_PROFILE: {b2:?}");
        assert!(!has_key(&b2, "TOKEN"), "leaked shared host TOKEN to AWS bucket: {b2:?}");
        assert!(!has_key(&b2, "SKIP_SIGNATURE"), "leaked SKIP_SIGNATURE to AWS bucket: {b2:?}");
        assert!(!b2.iter().any(|(n, _)| n.starts_with("CLADEFSD_BUCKET_")), "{b2:?}");
        // Unrelated clouds still inherit host creds when bucket 2 did not override them.
        assert!(has(&b2, "AZURE_STORAGE_ACCOUNT_KEY", "host-az-key"), "{b2:?}");

        // Bucket 3 overrides Azure storage account key -> drops host Azure SAS token AND shared
        // aliases (`TOKEN`, `SKIP_SIGNATURE`) that Azure also accepts (hotbed review 117).
        let b3 = numbered_options(env.clone(), 3);
        assert!(has(&b3, "AZURE_STORAGE_ACCOUNT_KEY", "b3-az-key"), "{b3:?}");
        assert!(!has_key(&b3, "AZURE_STORAGE_SAS_TOKEN"), "leaked host Azure SAS: {b3:?}");
        assert!(!has_key(&b3, "TOKEN"), "leaked shared host TOKEN to Azure bucket: {b3:?}");
        assert!(!has_key(&b3, "SKIP_SIGNATURE"), "leaked SKIP_SIGNATURE to Azure bucket: {b3:?}");

        // Bucket 4 overrides Google bearer token -> drops host GOOGLE_SERVICE_ACCOUNT & shared.
        let b4 = numbered_options(env, 4);
        assert!(has(&b4, "GOOGLE_BEARER_TOKEN", "b4-gcp-token"), "{b4:?}");
        assert!(!has_key(&b4, "GOOGLE_SERVICE_ACCOUNT"), "leaked host GCP SA: {b4:?}");
        assert!(!has_key(&b4, "SKIP_SIGNATURE"), "leaked SKIP_SIGNATURE to GCP bucket: {b4:?}");

        // Non-UTF-8 recognized numbered credential must refuse opening that bucket rather than
        // silently dropping the override and falling back to host credentials (hotbed review 117).
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;
            let malformed = Registered::from_os_vars([
                (OsString::from("AZURE_STORAGE_ACCOUNT_NAME"), OsString::from("hostacct")),
                (OsString::from("AZURE_STORAGE_ACCOUNT_KEY"), OsString::from("aG9zdGtleQ==")),
                (
                    OsString::from("CLADEFSD_BUCKET_2_AZURE_STORAGE_ACCOUNT_KEY"),
                    OsString::from_vec(vec![0xff]),
                ),
            ]);
            let refused = malformed
                .open_url_numbered("az://container", 2)
                .err()
                .expect("malformed numbered credential must be refused");
            assert!(
                refused.contains("CLADEFSD_BUCKET_2_AZURE_STORAGE_ACCOUNT_KEY")
                    && refused.contains("UTF-8"),
                "expected refusal naming malformed numbered var, got: {refused}"
            );
        }
    }

    use crate::batch::{Commit, SegmentBuilder};
    use crate::bucket::Bucket;
    use crate::layout::Origin;
    use crate::s3_server::S3Server;
    use crate::writer::Writer;
    use crate::{Error as CellError, collector, lifecycle, recovery};
    use extent_device::ExtentId;
    use object_store::memory::InMemory;

    fn memory() -> Arc<ObjectBucket> {
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "cladefs/test"))
    }

    /// Adds a segment of `commit` alone to `writer`, closed on its chain: returns its number.
    fn add<B: Bucket>(writer: &Writer<B>, commit: Commit) -> u64 {
        writer
            .add_segment(
                SegmentBuilder::from(commit)
                    .close(&mut writer.chain())
                    .frame_as(writer.keys().encrypting(), writer.framing()),
            )
            .unwrap()
    }

    pub(crate) async fn cell_lifecycle(bucket: Arc<impl Bucket>, root: u64) {
        let child = root + 1;
        lifecycle::create(&*bucket, test_cell(root), 0).await.unwrap();
        let first = Writer::open(bucket.clone(), test_cell(root), 10, 1).await.unwrap();
        let small = ExtentId::new(root, first.chain().next_sequence());
        let large = ExtentId::new(root, small.sequence + 1);
        let commit = Commit {
            tag: 1,
            extents: vec![(small, b"small".to_vec())],
            own: vec![(large.sequence, vec![7; 4096])],
            ..Commit::default()
        };
        let segment = add(&first, commit);
        first.upload(segment).await.unwrap();
        assert_eq!(first.acknowledge().await, Ok(Some(segment)));
        let forking = SegmentBuilder::default().close(&mut first.chain());
        let fork = first
            .add_segment(forking.frame_as(first.keys().encrypting(), first.framing()))
            .unwrap();
        first.upload(fork).await.unwrap();
        first.acknowledge().await.unwrap();
        let origin = Origin { parent: test_cell(root), at: fork, epoch: first.epoch() };
        crate::testing::forked_at(&*bucket, test_cell(child), origin).await;
        let segment = add(&first, Commit { tag: 2, frees: vec![small], ..Commit::default() });
        first.upload(segment).await.unwrap();
        first.acknowledge().await.unwrap();
        assert_eq!(first.checkpoint().await, Ok(Some(segment)));
        // Looked up a block at a time, by ranged reads, by a host's fetcher.
        let checkpoint = crate::testing::paths().checkpoint(test_cell(root), segment, 1);
        let tail = crate::object::tail(&*bucket, &checkpoint).await.unwrap().unwrap();
        let table = crate::checkpoint::Table::decode(tail.footer()).unwrap();
        assert_eq!(table.state().last_commit, Some(2));
        let budget = crate::fetch::Budget::new(crate::fetch::Limits::UNBOUNDED);
        let fetcher =
            crate::fetch::Fetcher::new(bucket.clone(), budget, crate::fetch::Memory::new(), None);
        assert!(fetcher.lookup(&checkpoint, large).await.unwrap().is_some());
        assert_eq!(fetcher.lookup(&checkpoint, small).await, Ok(None));

        // Another writer takes the cell; the first one's next segment is not the cell's.
        let second = Writer::open(bucket.clone(), test_cell(root), 11, 2).await.unwrap();
        let segment = add(&first, Commit { tag: 3, frees: vec![large], ..Commit::default() });
        let taken = match first.upload(segment).await {
            Ok(()) => first.acknowledge().await.map(|_| ()),
            Err(error) => Err(error),
        };
        assert_eq!(taken, Err(CellError::Fenced));
        assert_eq!(second.state().last_commit, Some(2));

        let state = recovery::recover(&*bucket, test_cell(root), None).await.unwrap().state;
        assert_eq!(state.extents.keys().copied().collect::<Vec<_>>(), [large]);
        let origin = Some(Origin { parent: test_cell(root), at: fork, epoch: first.epoch() });
        assert_eq!(
            crate::head::get(&*bucket, test_cell(child)).await.unwrap().unwrap().origin(),
            origin
        );
        let inherited = recovery::recover(&*bucket, test_cell(child), origin).await.unwrap().state;
        assert_eq!(inherited.extents.keys().copied().collect::<Vec<_>>(), [small, large]);

        // The collector keeps what the child inherited, though the parent freed it.
        collector::collect(&*bucket, 20).await.unwrap();
        let location = &inherited.extents[&small];
        assert_eq!(crate::testing::read(&bucket, small, location).await.unwrap(), b"small");
        let location = &inherited.extents[&large];
        assert_eq!(crate::testing::read(&bucket, large, location).await.unwrap(), vec![7; 4096]);

        // Freed by the parent's writer, and by the child, which inherited them, and the child
        // deleted, its reference retired, nothing reaches them: the collector reclaims their
        // objects.
        let segment = add(&second, Commit { tag: 4, frees: vec![large], ..Commit::default() });
        second.upload(segment).await.unwrap();
        second.acknowledge().await.unwrap();
        second.checkpoint().await.unwrap();
        let heir = Writer::open(bucket.clone(), test_cell(child), 12, 1).await.unwrap();
        let segment = add(&heir, Commit { tag: 1, frees: vec![small, large], ..Commit::default() });
        heir.upload(segment).await.unwrap();
        heir.acknowledge().await.unwrap();
        heir.checkpoint().await.unwrap();
        drop(heir);
        lifecycle::delete(&*bucket, test_cell(child), 13, u64::MAX).await.unwrap();
        crate::testing::collect_until_quiet(&*bucket).await.unwrap();
        for extent in [small, large] {
            let key = &inherited.extents[&extent].key;
            assert_eq!(bucket.head(key).await.map(|_| ()), Err(Error::NotFound), "{extent:?}");
        }
    }

    /// cladefs: the bucket of the directory `dir`, by its URL (TASK-165.1).
    pub(crate) fn file(dir: &std::path::Path) -> Arc<ObjectBucket> {
        let url = url::Url::from_directory_path(dir).unwrap();
        Arc::new(ObjectBucket::from_url(url.as_str()).unwrap())
    }

    #[test]
    fn memory_buckets_conform() {
        futures::executor::block_on(crate::bucket::conformance(&*memory(), "conformance"));
    }

    /// cladefs: a bucket on the host's filesystem does what every bucket must (TASK-165.1).
    #[test]
    fn file_buckets_conform() {
        let dir = tempfile::tempdir().unwrap();
        futures::executor::block_on(crate::bucket::conformance(&*file(dir.path()), "conformance"));
    }

    #[test]
    fn simulated_buckets_conform() {
        let bucket = crate::testing::Direct(crate::testing::SimBucket::new());
        futures::executor::block_on(crate::bucket::conformance(&bucket, "conformance"));
    }

    /// cladefs: `object_store`'s own bucket of a directory refuses conditional updates, which the
    /// probe finds; cladefs's honours them (TASK-165.1).
    #[test]
    fn file_buckets_honour_conditional_writes() {
        let dir = tempfile::tempdir().unwrap();
        let files = object_store::local::LocalFileSystem::new_with_prefix(dir.path()).unwrap();
        let theirs = ObjectBucket::new(Arc::new(files), "");
        let refused = futures::executor::block_on(probe(&theirs, 1)).unwrap_err();
        assert_eq!(
            refused,
            "the store does not honour conditional writes: an update of another version gave \
             Err(Unsupported)"
        );
        futures::executor::block_on(probe(&*file(dir.path()), 2)).unwrap();
    }

    #[test]
    fn cells_on_a_file_bucket() {
        let dir = tempfile::tempdir().unwrap();
        futures::executor::block_on(cell_lifecycle(file(dir.path()), 1));
    }

    /// cladefs: a bucket of the S3 server in memory (TASK-205), under `prefix`, through `client`.
    pub(crate) fn s3(server: &S3Server, prefix: &str, client: &Client) -> Arc<ObjectBucket> {
        let url = format!("s3://{}/{prefix}", crate::s3_server::BUCKET);
        Arc::new(ObjectBucket::reached(reach(&url, server.options(), client).unwrap()))
    }

    pub(crate) fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
    }

    /// cladefs: GCS over gRPC (doc-34), through cladefs's client, does what every bucket must,
    /// regional and zonal, and cells live there: the simulated GCS is as Cloud Storage is to them.
    #[cfg(not(madsim))]
    #[test]
    fn gcs_buckets_conform() {
        use crate::gcs_server::{BUCKET, GcsServer, Layout};
        runtime().block_on(async {
            for layout in [Layout::Regional, Layout::Zonal] {
                let server = GcsServer::start(&[(BUCKET, layout)]);
                crate::bucket::conformance(&*server.bucket(BUCKET, "conformance"), "conformance")
                    .await;
                cell_lifecycle(server.bucket(BUCKET, "cells"), 1).await;
                let zonal = matches!(layout, Layout::Zonal);
                let served = server.requests();
                let read = |call| served.get(call).copied().unwrap_or(0);
                // A zonal bucket's reads are `BidiReadObject`s, a regional one's `ReadObject`s.
                assert_eq!(
                    (read("ReadObject") > 0, read("BidiReadObject") > 0),
                    (!zonal, zonal),
                    "{layout:?}"
                );
            }
        });
    }

    /// cladefs: review 784/792's refusals over gRPC (doc-34): an update of generation 0 creates
    /// nothing; a version read is that version's or none, generation 0 none; a level listed by
    /// delimiter names a prefix holding `#` as itself; an endpoint with a path, or of plain text
    /// without `allow_http`, is refused.
    #[cfg(not(madsim))]
    #[test]
    fn gcs_refuses_what_names_no_object() {
        use crate::gcs_server::{BUCKET, GcsServer, Layout};
        use object_store::{
            GetOptions, ObjectStore as _, ObjectStoreExt as _, PutPayload, UpdateVersion,
        };
        runtime().block_on(async {
            let server = GcsServer::start(&[(BUCKET, Layout::Regional)]);
            let reached = reach(&format!("gs://{BUCKET}/x"), server.options(), &Client::DEFAULT);
            let store = reached.unwrap().objects;
            let path = Path::from("x/key");
            let zero = UpdateVersion { e_tag: Some("0".to_owned()), version: None };
            let mode = object_store::PutMode::Update(zero);
            let updated = store.put_opts(&path, PutPayload::from_static(b"a"), mode.into()).await;
            assert!(
                matches!(updated, Err(object_store::Error::Precondition { .. })),
                "{updated:?}"
            );
            assert!(matches!(store.head(&path).await, Err(object_store::Error::NotFound { .. })));
            let first = store.put(&path, PutPayload::from_static(b"one")).await.unwrap();
            // Rewritten at once: the store alone, without its bucket's spacing of writes.
            server.space_writes(std::time::Duration::ZERO);
            store.put(&path, PutPayload::from_static(b"two")).await.unwrap();
            for version in [first.version.clone(), Some("0".to_owned())] {
                let options = GetOptions { version, ..GetOptions::default() };
                let read = store.get_opts(&path, options).await.map(|_| ());
                assert!(read.is_err(), "a version no longer live, or none, read: {read:?}");
            }
            let odd = Path::from("x/a#b/c");
            store.put(&odd, PutPayload::from_static(b"odd")).await.unwrap();
            let level = store.list_with_delimiter(Some(&Path::from("x"))).await.unwrap();
            let prefixes: Vec<String> =
                level.common_prefixes.iter().map(|prefix| prefix.to_string()).collect();
            assert_eq!(prefixes, [Path::from("x/a#b").to_string()]);
            let under = store.list(Some(&level.common_prefixes[0])).map_ok(|meta| meta.location);
            let under: Vec<Path> = futures::TryStreamExt::try_collect(under).await.unwrap();
            assert_eq!(under, [odd]);

            let refused = |options: Vec<(String, String)>| {
                reach("gs://somewhere/x", options, &Client::DEFAULT).err().unwrap_or_default()
            };
            let pathed = vec![("google_base_url".to_owned(), "https://gcs.example/a".to_owned())];
            assert!(refused(pathed).contains("no path"));
            let plain = vec![("google_base_url".to_owned(), "http://127.0.0.1:1".to_owned())];
            assert!(refused(plain).contains("allow_http"));
        });
    }

    /// cladefs: S3 over HTTP, through cladefs's client, does what every bucket must, and cells live
    /// there: the server in memory the tests below slow is as S3 is to them (TASK-205).
    #[test]
    fn s3_buckets_conform() {
        runtime().block_on(async {
            let server = S3Server::start(None);
            let bucket = s3(&server, "conformance", &Client::DEFAULT);
            crate::bucket::conformance(&*bucket, "conformance").await;
            cell_lifecycle(s3(&server, "cells", &Client::DEFAULT), 1).await;
        });
    }

    /// cladefs: over S3, deletes go in DeleteObjects of 1,000 keys each, and a listing by delimiter
    /// is one ListObjectsV2 by `delimiter=/`, listing none of the objects under the prefixes it
    /// finds (TASK-395.5): as the server serves them, and the backend counts them.
    #[test]
    fn s3_deletes_in_batches_and_lists_by_delimiter() {
        runtime().block_on(async {
            let server = S3Server::start(None);
            let bucket = s3(&server, "batches", &Client::DEFAULT);
            let keys: Vec<String> =
                (0..2500).map(|n| format!("cells/{:02}/objects/{n:05}", n % 10)).collect();
            futures::stream::iter(&keys)
                .for_each_concurrent(64, |key| async {
                    bucket.put(key, vec![1].into(), PutMode::Create).await.unwrap();
                })
                .await;
            let level = bucket.list_delimited("cells/", Page::FIRST).await.unwrap();
            let cells: Vec<String> = (0..10).map(|n| format!("cells/{n:02}/")).collect();
            assert_eq!((level.prefixes, level.objects, level.next), (cells, vec![], None));
            // A level of 250 objects, pages of 100 asked: three requests, each going on from the
            // one before by S3's continuation token (TASK-395.5).
            let (mut pages, mut after) = (Vec::new(), None);
            loop {
                let page = Page { after: after.as_deref(), max: 100 };
                let listing = bucket.list_delimited("cells/03/objects/", page).await.unwrap();
                pages.push(listing.objects.into_iter().map(|meta| meta.key).collect::<Vec<_>>());
                match listing.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            assert_eq!(pages.iter().map(Vec::len).collect::<Vec<_>>(), [100, 100, 50]);
            let mut third: Vec<String> =
                keys.iter().filter(|key| key.starts_with("cells/03/")).cloned().collect();
            third.sort();
            assert_eq!(pages.concat(), third);
            let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
            crate::bucket::delete_all(&*bucket, &keys).await.unwrap();
            assert_eq!(bucket.list("cells/").await.unwrap(), vec![]);
            let served = server.requests();
            let served = ["list-delimited", "delete-objects", "delete"]
                .map(|kind| served.get(kind).copied().unwrap_or(0));
            assert_eq!(served, [4, 3, 0]);
            let stats = bucket.stats();
            let counted = [Request::ListDelimited, Request::DeleteBatch, Request::Delete]
                .map(|request| stats.requests(request));
            assert_eq!(counted, [4, 3, 0]);
        });
    }

    /// TASK-208: the latency every request to `bucket` waits, CLADEFS_BUCKET_LATENCY_MS, set before
    /// it was made.
    const LATE: u64 = 5;

    /// TASK-208: a bucket made under CLADEFS_BUCKET_LATENCY_MS, `bucket`, does what every bucket
    /// must, its requests each [`LATE`] ms late, one after another.
    async fn conforms_late(bucket: &ObjectBucket) {
        let started = std::time::Instant::now();
        crate::bucket::conformance(bucket, "conformance").await;
        let requests: u64 = bucket.stats().requests.iter().sum();
        let took = started.elapsed();
        assert!(
            took >= std::time::Duration::from_millis(requests * LATE),
            "{requests} requests took {took:?}"
        );
    }

    /// TASK-208: sets CLADEFS_BUCKET_LATENCY_MS to [`LATE`].
    fn late() {
        // SAFETY: nextest runs each test in a process of its own, whose other threads don't read
        // the environment yet.
        unsafe { std::env::set_var("CLADEFS_BUCKET_LATENCY_MS", LATE.to_string()) };
    }

    /// TASK-208: under CLADEFS_BUCKET_LATENCY_MS, a bucket of files conforms, late: its reads,
    /// which object_store's throttle, before TASK-330.3, panicked on (`unimplemented!`), as well as
    /// its writes.
    #[test]
    fn file_buckets_conform_late() {
        late();
        let dir = tempfile::tempdir().unwrap();
        runtime().block_on(conforms_late(&file(dir.path())));
    }

    /// TASK-208: under CLADEFS_BUCKET_LATENCY_MS, a bucket over S3 conforms, late: its listings by
    /// delimiter, a page a request, too.
    #[test]
    fn s3_buckets_conform_late() {
        late();
        runtime().block_on(async {
            let server = S3Server::start(None);
            conforms_late(&s3(&server, "conformance", &Client::DEFAULT)).await;
        });
    }

    /// `len` bytes that do not compress, from a xorshift generator seeded with `seed`.
    fn noise(len: usize, mut seed: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect()
    }

    /// Probes the bucket at `url`'s conditional writes, and runs cells' lifecycle there.
    fn over_a_real_bucket(url: &str) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let bucket = Arc::new(ObjectBucket::from_url(url).unwrap());
            probe(&*bucket, std::process::id().into()).await.unwrap();
            // Each run its own cells, and objects: of IDs no allocator gives, so that a collector
            // over the bucket finds them its own, not a bucket's of another number that it can't
            // reach (TASK-645). Even, so that the child's, the next, is one too.
            let root = (crate::objectid::named() & !1).max(2);
            crate::bucket::conformance(&*bucket, &format!("conformance-{root:x}")).await;
            cell_lifecycle(bucket, root).await;
        });
    }

    /// The same over a real S3 server: `scripts/test-rustfs.sh` starts RustFS and runs this with
    /// `CLADEFS_S3_URL` naming a bucket of it, and the `AWS_*` variables to reach it.
    #[test]
    #[ignore = "needs an S3 bucket: scripts/test-rustfs.sh, CI's object-stores job"]
    fn rustfs() {
        over_a_real_bucket(
            &std::env::var("CLADEFS_S3_URL").expect("CLADEFS_S3_URL names the bucket"),
        );
    }

    /// cladefs: the same over GCS, through cladefs's client (TASK-205): `CLADEFS_GCS_URL` names a
    /// bucket and a prefix, under which the run leaves its cells, reached with the environment's
    /// credentials. Then 32 objects of 8 MiB uploaded at once, which a host's upstream below 9 MB/s
    /// took longer to carry than `object_store`'s 30 s: each lands at its first attempt.
    #[test]
    #[ignore = "needs a GCS bucket and its credentials: CLADEFS_GCS_URL (TASK-205)"]
    fn gcs() {
        let url = std::env::var("CLADEFS_GCS_URL").expect("CLADEFS_GCS_URL names the bucket");
        over_a_real_bucket(&url);
        const OBJECTS: u64 = 32;
        const SIZE: usize = 8 << 20;
        runtime().block_on(async {
            let bucket = ObjectBucket::from_url(&url).unwrap();
            let run = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
            let run = run.as_nanos();
            let keys: Vec<String> = (0..OBJECTS).map(|n| format!("uploads-{run:x}/{n}")).collect();
            let start = std::time::Instant::now();
            let puts = keys
                .iter()
                .zip(1..)
                .map(|(key, seed)| bucket.put(key, noise(SIZE, seed).into(), PutMode::Create));
            let landed: Vec<bool> =
                futures::future::join_all(puts).await.iter().map(Result::is_ok).collect();
            let took = start.elapsed();
            let rate = (OBJECTS as usize * SIZE) as f64 / took.as_secs_f64() / 1e6;
            eprintln!("{OBJECTS} objects of {SIZE} bytes at once: {took:?}, {rate:.1} MB/s");
            assert_eq!(landed, vec![true; OBJECTS as usize]);
            for key in &keys {
                bucket.delete(key).await.unwrap();
            }
        });
    }

    /// The same over Azure Blob Storage, as its emulator, Azurite, serves it (TASK-46):
    /// `scripts/test-azurite.sh` starts it and runs this with `CLADEFS_AZURE_URL` naming a
    /// container of it, and the `AZURE_*` variables to reach it.
    #[test]
    #[ignore = "needs Azurite: scripts/test-azurite.sh, CI's object-stores job"]
    fn azurite() {
        let url =
            std::env::var("CLADEFS_AZURE_URL").expect("CLADEFS_AZURE_URL names the container");
        over_a_real_bucket(&url);
    }

    #[test]
    fn routed_retire_and_reach_respect_member_bucket_storage_gate() {
        use crate::identity::{self, Details};
        use crate::mirror::Here as _;

        futures::executor::block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let make_url = |name: &str| {
                std::fs::create_dir(dir.path().join(name)).unwrap();
                format!("file://{}", dir.path().join(name).display())
            };
            let home_url = make_url("home");
            let other_url = make_url("other");
            let home = ObjectBucket::from_url(&home_url).unwrap();
            let other = ObjectBucket::from_url(&other_url).unwrap();

            // Pre-seed both buckets at storage version 1 (v35 format) before formatting.
            let v1_gates =
                formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
            crate::bucket::create(&home, layout::FORMATS, v1_gates.encode()).await.unwrap();
            crate::bucket::create(&other, layout::FORMATS, v1_gates.encode()).await.unwrap();
            identity::format(&home, &Details::default()).await.unwrap();
            let details_other = Details { url: Some(other_url.clone()), ..Details::default() };
            let (id_other, registry) =
                identity::add(&home, &Details::default(), &other, details_other).await.unwrap();
            assert_eq!(id_other.number, 2);
            identity::spread(&registry, &other).await.unwrap();

            // Open `home` as a storage-1 host (`load_for_host` pins `home.ratchet()` to storage 1)
            // and wrap in `RoutedBucket` with production `Registered` resolver.
            let home_host = ObjectBucket::from_url(&home_url).unwrap();
            crate::gates::load_for_host(&home_host, home_host.ratchet()).await.unwrap();
            assert_eq!(home_host.ratchet().storage(), 1);
            let resolve = Arc::new(Registered::new(Vec::<(String, String)>::new()));
            let routed = Arc::new(home_host.routed(resolve.clone()));

            // Retire a cross-bucket reference whose parent is in bucket 1 and child is in bucket 2.
            // `RoutedBucket::retire` resolves bucket 2 via `Registered::reach` and calls
            // `lifecycle::retire(&*member, ...)`.
            let parent = layout::CellId { tenant: 0, id: (1u64 << 48) | 1 };
            let child = layout::CellId { tenant: 0, id: (2u64 << 48) | 2 };
            let ref_key = layout::reference(parent, 1, child);
            let retired = routed.retire(&[ref_key.as_str()]).await.unwrap();
            assert_eq!(retired, 1);

            let mark_key = layout::retired_of(&ref_key).unwrap();
            let mark_obj = other.object_get(&mark_key).await.unwrap();
            let mark_fmt: u32 = layout::decode(&mark_obj.bytes[..4]).unwrap();

            // Also verify `Registered::reach` rejects a member bucket ratcheted to a future
            // storage version (`CURRENT_STORAGE + 1`).
            let future_gates = formats::Gates {
                storage: formats::gates::CURRENT_STORAGE + 1,
                removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
            };
            other
                .object_put(layout::FORMATS, future_gates.encode().into(), PutMode::Overwrite)
                .await
                .unwrap();
            let entry = registry.bucket(2).unwrap();
            let reached = resolve.reach(entry).await.map(|b| b.ratchet().storage());
            assert!(
                mark_fmt == layout::FORMAT_STORAGE_V1
                    && matches!(reached, Err(crate::Error::Gates(_))),
                "member bucket gate must be enforced: expected Retired mark v{} (got v{mark_fmt}) \
                 and future-ratcheted reach Err(Gates) (got {reached:?})",
                layout::FORMAT_STORAGE_V1,
            );
        });
    }

    /// Board 15151 AC #2 (mixed-ratchet routing): when `home` is ratcheted to storage 2 while a
    /// member bucket (`other`) is still gated at storage 1, cross-bucket writes routed through
    /// `RoutedBucket` (`lifecycle::retire`, `evidence::write`, and `head::write`) must encode v35
    /// objects in `other`.
    #[test]
    fn mixed_ratchet_cross_bucket_writes_respect_member_storage_gate() {
        use crate::identity::{self, Details};

        futures::executor::block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let make_url = |name: &str| {
                std::fs::create_dir(dir.path().join(name)).unwrap();
                format!("file://{}", dir.path().join(name).display())
            };
            let home_url = make_url("home");
            let other_url = make_url("other");
            let home = ObjectBucket::from_url(&home_url).unwrap();
            let other = ObjectBucket::from_url(&other_url).unwrap();

            // `home` is storage 2 (`CURRENT_STORAGE`); `other` stays at storage 1 (v35).
            let v1_gates =
                formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
            crate::bucket::create(&other, layout::FORMATS, v1_gates.encode()).await.unwrap();
            identity::format(&home, &Details::default()).await.unwrap();
            let details_other = Details { url: Some(other_url.clone()), ..Details::default() };
            let (id_other, registry) =
                identity::add(&home, &Details::default(), &other, details_other).await.unwrap();
            assert_eq!(id_other.number, 2);
            // Keep `other`'s `formats` gate at storage 1 (simulating rolling upgrade where home
            // ratcheted ahead of a member bucket).
            other
                .object_put(layout::FORMATS, v1_gates.encode().into(), PutMode::Overwrite)
                .await
                .unwrap();
            identity::spread(&registry, &other).await.unwrap();

            let home_host = ObjectBucket::from_url(&home_url).unwrap();
            crate::gates::load_for_host(&home_host, home_host.ratchet()).await.unwrap();
            // This build's, as the tests' knob says it (`CLADEFS_TEST_STORAGE`, board 16382).
            assert_eq!(home_host.ratchet().storage(), default_ratchet().storage());
            let resolve = Arc::new(Registered::new(Vec::<(String, String)>::new()));
            let routed = Arc::new(home_host.routed(resolve));

            // 1. Cross-bucket `lifecycle::retire` targeting a parent in storage-1 `other`.
            let parent = layout::CellId { tenant: 0, id: (2u64 << 48) | 1 };
            let child = layout::CellId { tenant: 0, id: (1u64 << 48) | 2 };
            let ref_key = layout::reference(parent, 1, child);
            crate::lifecycle::retire(&*routed, &[ref_key.as_str()]).await.unwrap();
            let mark_key = layout::retired_of(&ref_key).unwrap();
            let mark_obj = other.object_get(&mark_key).await.unwrap();
            let mark_fmt: u32 = layout::decode(&mark_obj.bytes[..4]).unwrap();
            assert_eq!(
                mark_fmt,
                layout::FORMAT_STORAGE_V1,
                "cross-bucket lifecycle::retire must encode v35 in storage-1 member bucket"
            );

            // 2. Cross-bucket `evidence::write` targeting a parent in storage-1 `other`.
            let origin = layout::Origin { parent, at: 1, epoch: 1 };
            let of = crate::evidence::Of { origin, tenant: 0 };
            let ring = crate::keys::Ring::writing_under(
                parent,
                extent_frame::Secret::from_bytes(&[0x55u8; 32]),
            );
            let ev_key =
                crate::evidence::write(&*routed, of, &[], ring.encrypting()).await.unwrap();
            let ev_obj = other.object_get(&ev_key).await.unwrap();
            let ev_footer = extent_frame::footer(&ev_obj.bytes, &extent_frame::NoKeys).unwrap();
            let ev_fmt: u32 = layout::decode(&ev_footer[..4]).unwrap();
            assert_eq!(
                ev_fmt,
                layout::FORMAT_STORAGE_V1,
                "cross-bucket evidence::write must encode v35 in storage-1 member bucket"
            );
        });
    }

    /// Review 868 #5098: S3 multipart completion XML parsing validates the actual root element
    /// and direct `<ETag>` child, rejecting `<Error ...>` documents with attributes or diagnostic
    /// CDATA containing quoted `<CompleteMultipartUploadResult>` fragments, nested `<ETag>` tags,
    /// and truncated XML.
    #[test]
    fn s3_multipart_xml_parser_rejects_error_root_and_cdata_spoofing() {
        let ok_xml = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            "<Location>https://example/bucket/k</Location>",
            "<Bucket>bucket</Bucket>",
            "<Key>k</Key>",
            "<ETag>&quot;abc-2&quot;</ETag>",
            "</CompleteMultipartUploadResult>\n"
        );
        let (root, children) = parse_s3_xml_doc(ok_xml).unwrap();
        assert_eq!(root, "CompleteMultipartUploadResult");
        assert_eq!(s3_xml_child(&children, "ETag"), Some("\"abc-2\""));

        // Error root with attributes + CDATA containing a fake CompleteMultipartUploadResult.
        let spoofed_err = concat!(
            "<Error xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            "<Code>InternalError</Code>",
            "<Message><![CDATA[<CompleteMultipartUploadResult><ETag>\"fake\"</ETag></CompleteMultipartUploadResult>]]></Message>",
            "</Error>"
        );
        let (root, children) = parse_s3_xml_doc(spoofed_err).unwrap();
        assert_eq!(root, "Error");
        assert_eq!(s3_xml_child(&children, "Code"), Some("InternalError"));
        assert_eq!(s3_xml_child(&children, "ETag"), None);

        // PreconditionFailed inside an Error root carrying attributes.
        let precond = "<Error attr=\"1\"><Code>PreconditionFailed</Code></Error>";
        let (root, children) = parse_s3_xml_doc(precond).unwrap();
        assert_eq!(root, "Error");
        assert_eq!(s3_xml_child(&children, "Code"), Some("PreconditionFailed"));

        // Nested ETag inside another child is not a direct child of CompleteMultipartUploadResult.
        let nested = "<CompleteMultipartUploadResult><Other><ETag>\"nested\"</ETag></Other></CompleteMultipartUploadResult>";
        let (root, children) = parse_s3_xml_doc(nested).unwrap();
        assert_eq!(root, "CompleteMultipartUploadResult");
        assert_eq!(s3_xml_child(&children, "ETag"), None);

        // Truncated document (no closing root tag) must fail to parse.
        let truncated = "<CompleteMultipartUploadResult><ETag>\"abc\"</ETag>";
        assert!(parse_s3_xml_doc(truncated).is_err());

        // Review 871 #5103: malformed start tag missing `>` before a comment must fail rather than
        // consuming `-->` as the start tag terminator.
        let unclosed_with_comment = concat!(
            "<CompleteMultipartUploadResult <!-- comment -->",
            "<ETag>\"fake\"</ETag>",
            "</CompleteMultipartUploadResult>"
        );
        assert!(parse_s3_xml_doc(unclosed_with_comment).is_err());

        // `<` inside attribute value or unquoted attribute must fail.
        let lt_in_attr = "<CompleteMultipartUploadResult a=\"<\"><ETag>\"fake\"</ETag></CompleteMultipartUploadResult>";
        assert!(parse_s3_xml_doc(lt_in_attr).is_err());
        let unquoted_attr = "<CompleteMultipartUploadResult a=b><ETag>\"fake\"</ETag></CompleteMultipartUploadResult>";
        assert!(parse_s3_xml_doc(unquoted_attr).is_err());
    }

    /// Board 16790: dropping `staged_multipart_create` while `MultipartUpload::complete()` is
    /// pending must keep the upload inside `MultipartAbortGuard` so `Drop` spawns `abort()`.
    #[cfg(not(madsim))]
    #[test]
    fn staged_multipart_create_cancellation_during_complete_aborts_upload() {
        use futures::stream::BoxStream;
        use object_store::{
            CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta,
            ObjectStore, PutMultipartOptions, PutOptions, PutPayload, PutResult, UploadPart,
            path::Path,
        };
        use sha2::Digest as _;
        use std::fmt;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Debug)]
        struct PendingCompleteUpload {
            entered: Arc<tokio::sync::Notify>,
            aborted: Arc<AtomicBool>,
            aborted_notify: Arc<tokio::sync::Notify>,
        }

        #[async_trait::async_trait]
        impl MultipartUpload for PendingCompleteUpload {
            fn put_part(&mut self, _data: PutPayload) -> UploadPart {
                Box::pin(async { Ok(()) })
            }

            async fn complete(&mut self) -> object_store::Result<PutResult> {
                self.entered.notify_waiters();
                std::future::pending::<object_store::Result<PutResult>>().await
            }

            async fn abort(&mut self) -> object_store::Result<()> {
                self.aborted.store(true, Ordering::SeqCst);
                self.aborted_notify.notify_waiters();
                Ok(())
            }
        }

        #[derive(Debug)]
        struct PendingCompleteStore {
            inner: Arc<InMemory>,
            entered: Arc<tokio::sync::Notify>,
            aborted: Arc<AtomicBool>,
            aborted_notify: Arc<tokio::sync::Notify>,
        }

        impl fmt::Display for PendingCompleteStore {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("PendingCompleteStore")
            }
        }

        #[async_trait::async_trait]
        impl ObjectStore for PendingCompleteStore {
            async fn put_opts(
                &self,
                location: &Path,
                payload: PutPayload,
                opts: PutOptions,
            ) -> object_store::Result<PutResult> {
                self.inner.put_opts(location, payload, opts).await
            }

            async fn put_multipart_opts(
                &self,
                _location: &Path,
                _opts: PutMultipartOptions,
            ) -> object_store::Result<Box<dyn MultipartUpload>> {
                Ok(Box::new(PendingCompleteUpload {
                    entered: Arc::clone(&self.entered),
                    aborted: Arc::clone(&self.aborted),
                    aborted_notify: Arc::clone(&self.aborted_notify),
                }))
            }

            async fn get_opts(
                &self,
                location: &Path,
                options: GetOptions,
            ) -> object_store::Result<GetResult> {
                self.inner.get_opts(location, options).await
            }

            fn delete_stream(
                &self,
                locations: BoxStream<'static, object_store::Result<Path>>,
            ) -> BoxStream<'static, object_store::Result<Path>> {
                self.inner.delete_stream(locations)
            }

            fn list(
                &self,
                prefix: Option<&Path>,
            ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
                self.inner.list(prefix)
            }

            async fn list_with_delimiter(
                &self,
                prefix: Option<&Path>,
            ) -> object_store::Result<ListResult> {
                self.inner.list_with_delimiter(prefix).await
            }

            async fn copy_opts(
                &self,
                from: &Path,
                to: &Path,
                options: CopyOptions,
            ) -> object_store::Result<()> {
                self.inner.copy_opts(from, to, options).await
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let file_path = dir.path().join("pack.bin");
            let payload = b"board-16790-multipart-payload";
            std::fs::write(&file_path, payload).unwrap();
            let expected: [u8; 32] = sha2::Sha256::digest(payload).into();
            let file = Arc::new(host_fs::may_block(|| host_fs::File::open(&file_path).unwrap()));

            let entered = Arc::new(tokio::sync::Notify::new());
            let aborted = Arc::new(AtomicBool::new(false));
            let aborted_notify = Arc::new(tokio::sync::Notify::new());
            let store: Arc<dyn ObjectStore> = Arc::new(PendingCompleteStore {
                inner: Arc::new(InMemory::new()),
                entered: Arc::clone(&entered),
                aborted: Arc::clone(&aborted),
                aborted_notify: Arc::clone(&aborted_notify),
            });

            let entered_wait = entered.notified();
            let aborted_wait = aborted_notify.notified();
            let dest = Path::from("cas/pack");
            let task = tokio::spawn(async move {
                staged_multipart_create(store, &dest, file, payload.len() as u64, expected, 1).await
            });
            tokio::time::timeout(std::time::Duration::from_secs(5), entered_wait)
                .await
                .expect("complete() must be entered");
            task.abort();
            let _ = task.await;
            if !aborted.load(Ordering::SeqCst) {
                tokio::time::timeout(std::time::Duration::from_secs(5), aborted_wait)
                    .await
                    .expect("board 16790: cancelling during complete() must invoke abort()");
            }
            assert!(aborted.load(Ordering::SeqCst));
        });
    }
}
