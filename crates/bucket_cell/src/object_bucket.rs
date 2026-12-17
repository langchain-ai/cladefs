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

mod errors;
mod options;
mod probe;
mod s3_multipart;
mod stats;

use errors::*;
pub use options::*;
pub use probe::*;
pub use s3_multipart::*;
pub use stats::*;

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
        faults: Option<Arc<crate::faults::Faults>>,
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
        self.object_put_on(backend, key, bytes, mode, false).await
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
            FileCreate::HttpS3 {
                s3,
                client,
                region,
                s3_express,
                skip_signature,
                multipart,
                faults,
            } => {
                let admit = match faults {
                    Some(faults) => crate::faults::admit(faults, crate::faults::Op::Write, size)
                        .await
                        .map(|_| ()),
                    None => Ok(()),
                };
                match admit {
                    Ok(()) => {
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
                    Err(err) => Err(err),
                }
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
        self.object_put_on(self.backend.clone(), key, bytes, mode, true)
    }

    fn object_put_on(
        &self,
        backend: Arc<dyn ObjectStore>,
        key: &str,
        bytes: bytes::Bytes,
        mode: PutMode,
        allow_multipart: bool,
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
            let result = match &self.file_create {
                FileCreate::HttpS3 {
                    s3,
                    client,
                    region,
                    s3_express,
                    skip_signature,
                    multipart,
                    faults,
                } if allow_multipart
                    && matches!(options.mode, object_store::PutMode::Create)
                    && bytes.len() >= S3_MULTIPART_THRESHOLD
                    && !multipart.ssec_configured =>
                {
                    let admit = match faults {
                        Some(faults) => crate::faults::admit(faults, crate::faults::Op::Write, len)
                            .await
                            .map(|_| ()),
                        None => Ok(()),
                    };
                    match admit {
                        Ok(()) => {
                            s3_multipart_bytes_create(
                                s3,
                                client,
                                region,
                                *s3_express,
                                *skip_signature,
                                multipart,
                                &path,
                                bytes,
                            )
                            .await
                        }
                        Err(err) => Err(err),
                    }
                }
                _ => backend.put_opts(&path, PutPayload::from(bytes), options).await,
            };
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

    if multipart.ssec_configured {
        return Err(object_store::Error::NotSupported {
            source: "streaming S3 multipart create does not support SSE-C customer keys".into(),
        });
    }

    let base = s3_object_url(&multipart.bucket_endpoint, path)?;
    let (upload_id, mut guard) = s3_initiate_multipart(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        path,
        &base,
    )
    .await?;

    // 2. UploadPart (`PUT /{key}?partNumber={n}&uploadId={id}`) in 8 MiB slices while hashing.
    let mut hasher = sha2::Sha256::new();
    let mut parts: Vec<(u32, String)> = Vec::new();
    let mut offset = 0u64;
    let mut part_number = 1u32;
    loop {
        let take = (size - offset).min(S3_MULTIPART_PART_BYTES as u64) as usize;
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
        let etag = match s3_upload_part_once(
            s3,
            client,
            region,
            s3_express,
            skip_signature,
            multipart,
            path,
            &base,
            &upload_id,
            part_number,
            bytes::Bytes::from(buf),
        )
        .await
        {
            Ok(etag) => etag,
            Err((err, _)) => {
                guard.abort_now().await;
                return Err(err);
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
    s3_complete_multipart(
        s3,
        client,
        region,
        s3_express,
        skip_signature,
        multipart,
        path,
        &base,
        &upload_id,
        &parts,
        &mut guard,
    )
    .await
}

/// cladefs: the longest a write is held by [`zombie_hold`]: what a simulation's bound on work
/// that writes to the bucket counts, a hold per write (board 17463).
/// Under RewindVM (`--config=rewind-sancov` outside tests), capped at 50 ms so `FlipBuggify`
/// still creates write races without triggering 45-second wall-clock timeouts.
#[cfg(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing"))))]
pub const ZOMBIE_HOLD: std::time::Duration = std::time::Duration::from_millis(50);
#[cfg(not(all(rewind_cov, target_os = "linux", not(any(test, feature = "testing")))))]
pub const ZOMBIE_HOLD: std::time::Duration = std::time::Duration::from_secs(8);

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

    /// No host's stop reaches it: its host's bucket wraps it ([`crate::routed::Stopping`]).
    fn stopping(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::batch::{Commit, SegmentBuilder};
    use crate::bucket::Bucket;
    use crate::layout::{Keys as _, Origin, test_cell};
    use crate::s3_server::S3Server;
    use crate::writer::Writer;
    use crate::{Error as CellError, collector, lifecycle, recovery};
    use extent_device::ExtentId;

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

    /// cladefs: a bucket outlives the runtime of its first call (board 17608). What a backend opens
    /// for its calls, a channel and its tasks or a pool of connections, its first call may open on
    /// a runtime of that call's own, as `cladefs_core::host_cell`'s load of a bucket's format gates
    /// makes it, on a thread of its own: once that runtime has ended, the bucket still answers
    /// calls, on whichever runtime makes them. Each backend: S3 over HTTP, and GCS over gRPC,
    /// regional and zonal.
    #[cfg(not(madsim))]
    #[test]
    fn buckets_outlive_their_first_calls_runtime() {
        use crate::gcs_server::{BUCKET, GcsServer, Layout};
        let serving = runtime();
        let (s3, gcs) = serving.block_on(async {
            let gcs = GcsServer::start(&[(BUCKET, Layout::Regional), ("zonal", Layout::Zonal)]);
            (S3Server::start(None), gcs)
        });
        let buckets = [
            ("s3", s3.bucket("outlived")),
            ("gcs regional", gcs.bucket(BUCKET, "outlived")),
            ("gcs zonal", gcs.bucket("zonal", "outlived")),
        ];
        for (backend, bucket) in buckets {
            std::thread::scope(|scope| {
                let first = scope.spawn(|| {
                    let once =
                        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                    once.block_on(crate::bucket::create(&*bucket, "first", b"first".to_vec()))
                });
                assert!(
                    matches!(first.join().unwrap(), Ok(crate::bucket::Created::Created(_))),
                    "{backend}"
                );
            });
            // A bucket's helpers retry a failure until it answers: one that never can, of a
            // channel whose tasks ended, fails the test by its bound, rather than hanging it.
            let bound = std::time::Duration::from_secs(60);
            let later = serving.block_on(async {
                let calls = async {
                    crate::bucket::create(&*bucket, "later", b"later".to_vec()).await.unwrap();
                    crate::bucket::get(&*bucket, "first").await.unwrap().map(|object| object.bytes)
                };
                tokio::time::timeout(bound, calls).await
            });
            let read = later.unwrap_or_else(|_| panic!("{backend}: no answer once it ended"));
            assert_eq!(read.as_deref(), Some(&b"first"[..]), "{backend}");
        }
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

    /// Aborting a lazy-open background settle while `First.put` holds an `ObjectBucket::Turns`
    /// permit must drop the retained `Shared` future when `Writer::abandon_first` runs; otherwise
    /// keeping the failed `Writer` alive permanently pins `in_flight == 1` and deadlocks every
    /// `Request::Create` on the host once any transient 503 shrinks `Turns.limit` to 1.
    #[test]
    fn abandoning_lazy_first_state_releases_create_turn_slot() {
        use futures::stream::BoxStream;
        use object_store::{GetResult, PutResult};
        use std::time::Duration;

        #[derive(Debug)]
        struct HoldingStateStore {
            inner: object_store::memory::InMemory,
            fail_next_create: std::sync::atomic::AtomicBool,
            hold_state_put: std::sync::atomic::AtomicBool,
            entered: tokio::sync::Notify,
            release: tokio::sync::Notify,
        }

        impl std::fmt::Display for HoldingStateStore {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("HoldingStateStore")
            }
        }

        #[async_trait::async_trait]
        impl ObjectStore for HoldingStateStore {
            async fn put_opts(
                &self,
                location: &Path,
                payload: PutPayload,
                opts: PutOptions,
            ) -> object_store::Result<PutResult> {
                if matches!(opts.mode, object_store::PutMode::Create)
                    && self.fail_next_create.swap(false, Ordering::AcqRel)
                {
                    let source = "HTTP status server error (503 Service Unavailable)".into();
                    return Err(object_store::Error::Generic {
                        store: "HoldingStateStore",
                        source,
                    });
                }
                if self.hold_state_put.load(Ordering::Acquire)
                    && location.as_ref().contains("/e/0000000000002/state/0000000000000")
                {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                self.inner.put_opts(location, payload, opts).await
            }

            async fn put_multipart_opts(
                &self,
                location: &Path,
                opts: object_store::PutMultipartOptions,
            ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
                self.inner.put_multipart_opts(location, opts).await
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
            ) -> object_store::Result<object_store::ListResult> {
                self.inner.list_with_delimiter(prefix).await
            }

            async fn copy_opts(
                &self,
                from: &Path,
                to: &Path,
                options: object_store::CopyOptions,
            ) -> object_store::Result<()> {
                self.inner.copy_opts(from, to, options).await
            }
        }

        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let store = Arc::new(HoldingStateStore {
                inner: object_store::memory::InMemory::new(),
                fail_next_create: std::sync::atomic::AtomicBool::new(false),
                hold_state_put: std::sync::atomic::AtomicBool::new(false),
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            });
            let bucket = Arc::new(ObjectBucket::new(store.clone(), ""));
            let cell = test_cell(901);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let first = Writer::open(bucket.clone(), cell, 10, 1).await.unwrap();
            let ext = ExtentId::new(cell.id, first.chain().next_sequence());
            let seg = add(
                &first,
                Commit { tag: 1, extents: vec![(ext, b"seed".to_vec())], ..Commit::default() },
            );
            first.upload(seg).await.unwrap();
            first.acknowledge().await.unwrap();
            drop(first);

            // Arm `Turns[Request::Create]` with a transient 503 (`limit = Some(1)`), then widen
            // it to `Some(2)` so the lazy first-state PUT acquires a `Turn` (`in_flight = 1`)
            // while a second concurrent create can still fail and shrink `limit` back to `Some(1)`.
            store.fail_next_create.store(true, Ordering::Release);
            assert!(matches!(
                bucket
                    .put("probe/arm-turns", bytes::Bytes::from_static(b"a"), PutMode::Create)
                    .await,
                Err(Error::Unavailable)
            ));
            tokio::time::sleep(Duration::from_millis(60)).await;
            bucket
                .put("probe/widen-turns", bytes::Bytes::from_static(b"b"), PutMode::Create)
                .await
                .unwrap();

            store.hold_state_put.store(true, Ordering::Release);
            let second = Arc::new(Writer::open_lazily(bucket.clone(), cell, 11, 2).await.unwrap());
            let settling = second.clone();
            let handle = tokio::spawn(async move { settling.settle().await });
            tokio::time::timeout(Duration::from_secs(2), store.entered.notified())
                .await
                .expect("lazy first-state PUT must acquire a Create turn and enter put_opts");

            // Simulate `Shared::wind_up`: abort the background settle task and abandon `First.put`
            // while keeping `second: Arc<Writer<_>>` alive (as an open failed cell does).
            handle.abort();
            let _ = handle.await;
            second.abandon_first();

            // Shrink `Turns[Create].limit` back to `Some(1)` via another cell's transient 503.
            store.fail_next_create.store(true, Ordering::Release);
            assert!(matches!(
                bucket
                    .put("probe/shrink-turns", bytes::Bytes::from_static(b"c"), PutMode::Create)
                    .await,
                Err(Error::Unavailable)
            ));

            // Subsequent `Request::Create` must complete rather than deadlocking at `in_flight == 1`.
            tokio::time::timeout(
                Duration::from_secs(2),
                crate::bucket::create(&*bucket, "probe/after-abandon", b"ok".to_vec()),
            )
            .await
            .expect("Create turn slot must be released once First.put is abandoned")
            .expect("subsequent Create must succeed");

            // Calling `settle` after abandoning must fail cleanly without hanging.
            assert!(second.settle().await.is_err());
            drop(second);
        });
    }

    /// Board 17253: large S3 `PutMode::Create` objects (>= `S3_MULTIPART_THRESHOLD`) upload via
    /// 8 MiB multipart parts sent in parallel across several TCP connections, preserving exact
    /// bytes and leaving zero leaked multipart uploads. Whether the parts went in parallel is what
    /// the server saw in flight at once, not how long the upload took (board 17546): a clock
    /// measures the host's load as much as the client, and what the parallelism buys belongs to a
    /// benchmark.
    #[cfg(not(madsim))]
    #[test]
    fn s3_large_create_uploads_its_parts_in_parallel() {
        runtime().block_on(async {
            let server = S3Server::start(None);
            let bucket = s3(&server, "mp", &Client::DEFAULT);

            let small = vec![0x5Au8; 1 << 20];
            let small_created =
                crate::bucket::create(&*bucket, "segments/small", small.clone()).await.unwrap();
            assert!(matches!(small_created, crate::bucket::Created::Created(_)));
            assert_eq!(server.requests().get("put").copied().unwrap_or(0), 1);
            assert_eq!(server.requests().get("create-multipart").copied().unwrap_or(0), 0);

            let large_len = S3_MULTIPART_THRESHOLD * 2;
            const PARTS: usize = S3_MULTIPART_THRESHOLD * 2 / S3_MULTIPART_PART_BYTES;
            const { assert!(PARTS <= S3_MULTIPART_CONCURRENCY, "all the parts may go at once") };
            // Each part waits for the others, so that all of them are in flight together however
            // late the host's load has the last come in, and one after another never are.
            server.gather_puts(PARTS);
            let large: Vec<u8> = (0..large_len).map(|i| ((i * 31) ^ (i >> 9)) as u8).collect();
            let created =
                crate::bucket::create(&*bucket, "segments/large", large.clone()).await.unwrap();
            assert!(matches!(created, crate::bucket::Created::Created(_)));

            let reqs = server.requests();
            assert_eq!(reqs.get("create-multipart").copied().unwrap_or(0), 1, "{reqs:?}");
            assert_eq!(reqs.get("put-part").copied().unwrap_or(0), PARTS as u64, "{reqs:?}");
            assert_eq!(reqs.get("complete-multipart").copied().unwrap_or(0), 1, "{reqs:?}");
            assert_eq!(server.active_multipart_uploads(), 0);
            assert_eq!(
                server.most_puts_in_flight(),
                PARTS,
                "the {PARTS} parts of a multipart upload were not all in flight at once"
            );
            assert!(
                server.connections() >= 2,
                "expected parallel TCP connections for multipart parts, got {}",
                server.connections()
            );

            let fetched = bucket.get("segments/large").await.unwrap();
            assert_eq!(fetched.bytes.len(), large.len());
            assert_eq!(fetched.bytes.as_slice(), large.as_slice());
        });
    }

    /// Board 17253: parallel S3 multipart create enforces `If-None-Match: *` (`AlreadyExists`),
    /// classifies 403 refusals as `Refusal::Denied`, and aborts incomplete multipart uploads with
    /// zero leaks on collision or error.
    #[cfg(not(madsim))]
    #[test]
    fn s3_multipart_create_enforces_if_none_match_and_aborts_cleanly() {
        runtime().block_on(async {
            let server = S3Server::start(None);
            let bucket = s3(&server, "mp-err", &Client::DEFAULT);

            bucket
                .put("segments/existing", bytes::Bytes::from_static(b"original"), PutMode::Create)
                .await
                .unwrap();

            let payload = bytes::Bytes::from(vec![0xABu8; S3_MULTIPART_THRESHOLD]);
            let err = bucket.put("segments/existing", payload.clone(), PutMode::Create).await;
            assert_eq!(err, Err(Error::AlreadyExists));
            assert_eq!(server.requests().get("abort-multipart").copied().unwrap_or(0), 1);
            assert_eq!(server.active_multipart_uploads(), 0);
            assert_eq!(
                bucket.get("segments/existing").await.unwrap().bytes.as_slice(),
                b"original"
            );

            server.answering(Some(403));
            let err = bucket.put("segments/denied", payload, PutMode::Create).await;
            assert_eq!(err, Err(Error::Refused(Refusal::Denied)));
            assert_eq!(server.active_multipart_uploads(), 0);
        });
    }

    /// Board 17253: recoverable S3 multipart 4xx errors (`400 RequestTimeout` on `UploadPart`,
    /// `404 NoSuchUpload` when an upload expires mid-flight) retry as transient / `Unavailable`
    /// instead of latching `Error::Refused(Refusal::Request)`, while permanent `400 InvalidArgument`
    /// still refuses cleanly.
    #[cfg(not(madsim))]
    #[test]
    fn s3_multipart_transient_400_request_timeout_and_404_no_such_upload_retry() {
        runtime().block_on(async {
            let server = S3Server::start(None);
            let bucket = s3(&server, "mp-retry", &Client::DEFAULT);
            let payload = vec![0x7Cu8; S3_MULTIPART_THRESHOLD];

            // 400 RequestTimeout on UploadPart retries the part within the same multipart upload.
            let key = "segments/req-timeout";
            server.fail_next_upload_part(bucket.path(key), 400, "RequestTimeout");
            let created = crate::bucket::create(&*bucket, key, payload.clone()).await.unwrap();
            assert!(matches!(created, crate::bucket::Created::Created(_)));
            assert_eq!(server.requests().get("create-multipart").copied().unwrap_or(0), 1);
            assert_eq!(server.requests().get("put-part").copied().unwrap_or(0), 3);
            assert_eq!(server.active_multipart_uploads(), 0);

            // 404 NoSuchUpload classifies as retryable Error::Unavailable (not Refusal::Request),
            // so outer `bucket::create` initiates a fresh multipart upload and succeeds.
            let key = "segments/no-such-single";
            server.fail_next_upload_part(bucket.path(key), 404, "NoSuchUpload");
            let single =
                bucket.put(key, bytes::Bytes::from(payload.clone()), PutMode::Create).await;
            assert_eq!(single, Err(Error::Unavailable));
            assert_eq!(server.active_multipart_uploads(), 0);

            let key = "segments/no-such-retry";
            server.fail_next_upload_part(bucket.path(key), 404, "NoSuchUpload");
            let retried = crate::bucket::create(&*bucket, key, payload.clone()).await.unwrap();
            assert!(matches!(retried, crate::bucket::Created::Created(_)));
            assert_eq!(server.active_multipart_uploads(), 0);

            // Permanent 400 InvalidArgument still refuses without retrying forever.
            let key = "segments/invalid-arg";
            server.fail_next_upload_part(bucket.path(key), 400, "InvalidArgument");
            // Board 18499: force another key's parts to arrive while the refusal is armed,
            // as a late sibling of a failed upload can. Both parts must pass untouched.
            server.gather_puts(2);
            bucket
                .put("segments/unrelated", bytes::Bytes::from(payload.clone()), PutMode::Create)
                .await
                .unwrap();
            assert!(server.most_puts_in_flight() >= 2);
            let refused = bucket.put(key, bytes::Bytes::from(payload), PutMode::Create).await;
            assert_eq!(refused, Err(Error::Refused(Refusal::Request)));
            assert_eq!(server.active_multipart_uploads(), 0);
        });
    }

    /// Board 17253: `FileCreate::HttpS3` honors `Faults` injection on >= 16 MiB S3 multipart
    /// creates rather than bypassing `Faulty` when routing directly over `reqwest::Client`.
    #[cfg(not(madsim))]
    #[test]
    fn s3_multipart_create_honors_fault_injection() {
        runtime().block_on(async {
            let server = S3Server::start(None);
            let url = "s3://cladefs/mp-faults";
            let mut reached = reach(url, server.options(), &Client::DEFAULT).unwrap();
            let faults = crate::faults::Faults::new(std::time::Duration::ZERO, None);
            if let FileCreate::HttpS3 { faults: slot, .. } = &mut reached.file_create {
                *slot = Some(faults.clone());
            } else {
                panic!("expected FileCreate::HttpS3");
            }
            let bucket = ObjectBucket::reached(reached);
            let payload = bytes::Bytes::from(vec![0x33u8; S3_MULTIPART_THRESHOLD]);

            faults.set(crate::faults::Fault {
                failing: crate::faults::Failing::Unavailable,
                ..Default::default()
            });
            let err = bucket.put("segments/unavail", payload.clone(), PutMode::Create).await;
            assert_eq!(err, Err(Error::Unavailable));
            assert_eq!(server.requests().get("create-multipart").copied().unwrap_or(0), 0);

            faults.set(crate::faults::Fault {
                failing: crate::faults::Failing::Forbidden,
                ..Default::default()
            });
            let err = bucket.put("segments/forbid", payload, PutMode::Create).await;
            assert_eq!(err, Err(Error::Refused(Refusal::Denied)));
            assert_eq!(server.requests().get("create-multipart").copied().unwrap_or(0), 0);
        });
    }
}
