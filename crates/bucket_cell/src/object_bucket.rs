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
//! Updates take none: each is of its own key, which GCS may refuse a write of within about a second
//! of the last while taking others' (TASK-690). Writes dispatch without pre-emptive sleeping; only
//! after the backend returns HTTP 429 or gRPC `ResourceExhausted` does [`Rewrites`] pace and
//! serialize retries on that key reactively.
//!
//! cladefs: a level of keys listed by delimiter, it lists a page a request where the backend pages
//! (S3, GCS and Azure, [`PaginatedListStore`]), as many prefixes and objects as the page asks,
//! never the whole level (TASK-395.5): a tenant's millions of cells are listed a page at a time.
//! Files and memory list a level whole, which their pages are cut out of: a directory is read whole
//! by any listing of it, and memory has nothing cheaper.

use crate::bucket::{
    Bucket, ByteRange, Error, LIST_PAGE, Listing, Meta, Object, Page, PutMode, Refusal, Stopping,
    Version,
};
use crate::client::Client;
use crate::clock::Clock;
use crate::layout::{self, Kind};
use extent_keys::Zeroizing;
use futures::{StreamExt as _, TryStreamExt as _, stream};
use object_store::list::{PaginatedListOptions, PaginatedListStore};
use object_store::path::Path;
use object_store::{
    GetOptions, GetRange, ObjectMeta, ObjectStore, PutOptions, PutPayload, UpdateVersion,
};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A single bucket's objects under a prefix.
///
/// [`Clone`] and [`ObjectBucket::for_host`] share backend, counters, decoded checkpoint cache,
/// object-ID allocator, and ratchet within one host while allowing distinct drain [`Stopping`]
/// signals ([`ObjectBucket::with_stopping`]). Distinct simulated hosts sharing one underlying
/// store must use [`ObjectBucket::isolated_for_host`] so per-host client state (`Turns` backoff
/// windows, failure counters, rate-limit cooldowns, decoded cache, object-ID allocator, and
/// ratchet) never leaks across hosts (board 19236).
#[derive(Clone)]
pub struct ObjectBucket {
    inner: Arc<Inner>,
    /// cladefs: its host's stop ([`Bucket::stopping`], board 18482).
    stopping: Stopping,
}

struct Inner {
    backend: Arc<dyn ObjectStore>,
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
    /// cladefs: reactive per-key cooldown after HTTP 429 or gRPC `ResourceExhausted` (TASK-690).
    rewrites: Rewrites,
    /// cladefs: its backend's clock, as it dates objects ([`Bucket::now`], board 8467).
    clock: Clock,
    /// cladefs: active storage-version ratchet shared with the owning host (doc-28).
    ratchet: Arc<formats::Ratchet>,
    /// cladefs: whether it lists as S3 Express One Zone's and GCS Rapid's directory buckets do
    /// (doc-33, Keys; [`ObjectBucket::as_directory`]): tests' alone.
    directory: bool,
    /// Backend-specific S3 multipart create handler for large objects (board 17253).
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

/// Backend-specific create-if-absent handler for large S3 multipart uploads (board 17253).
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
    /// Standard `ObjectStore::put_opts` create path.
    Standard,
}
/// cladefs: how long after GCS takes a write of an object it takes another: about one a second,
/// refusing more with `429 Too Many Requests` ("The rate of change requests to the object ...
/// exceeds the rate limit", Cloud Storage's quotas: "up to once per second" for one object). S3 and
/// Azure have no such limit (TASK-690). Used as the default reactive cooldown when a backend
/// returns HTTP 429 or gRPC `ResourceExhausted`.
pub const GCS_REWRITE_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// cladefs: reactive per-key write cooldown (TASK-690, board 16699): unthrottled keys dispatch
/// immediately with zero locking, allocation, or sleeping. Only after the backend returns HTTP
/// `429 Too Many Requests` or gRPC `ResourceExhausted` does a key enter the cooldown map, pacing
/// and serializing retries on that key until the cooldown elapses.
#[derive(Debug, Default)]
struct Rewrites {
    /// Cooldown duration applied after a rate-limit error; zero defaults to [`GCS_REWRITE_EVERY`].
    cooldown: std::time::Duration,
    /// Fast-path count of entries in `throttled`: when zero, [`Self::acquire_if_cooling`] returns
    /// immediately without taking the mutex.
    active: std::sync::atomic::AtomicUsize,
    throttled: std::sync::Mutex<Throttled>,
}

/// cladefs: keys currently under a reactive rate-limit cooldown.
#[derive(Debug, Default)]
struct Throttled {
    at: std::collections::HashMap<Path, Arc<CooldownEntry>>,
    /// How many it may hold before expired entries are pruned: twice as many as it kept the last
    /// time, so pruning costs each write a constant share.
    prune_at: usize,
}

#[derive(Debug)]
struct CooldownEntry {
    /// Serializes writes of this key while its reactive cooldown is active.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// Earliest instant the next write of this key may be dispatched.
    ready: std::sync::Mutex<tokio::time::Instant>,
}

impl CooldownEntry {
    fn new(until: tokio::time::Instant) -> Self {
        Self { turn: Arc::new(tokio::sync::Mutex::new(())), ready: std::sync::Mutex::new(until) }
    }

    fn ready(&self) -> tokio::time::Instant {
        *self.ready.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn bump(&self, until: tokio::time::Instant) {
        let mut ready = self.ready.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if until > *ready {
            *ready = until;
        }
    }
}

/// Holds a cooling key's rewrite turn across a single PUT (board 16699): concurrent writes of a
/// rate-limited key serialize one [`Rewrites::cooldown`] apart instead of waking together into
/// another 429.
struct RewriteSlot {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    entry: Arc<CooldownEntry>,
    cooldown: std::time::Duration,
    armed: bool,
}

impl RewriteSlot {
    /// Marks that the backend write has been dispatched; if the future is dropped before
    /// [`Self::wrote`], `Drop` still paces the next write from cancellation time.
    fn arm(&mut self) {
        self.armed = true;
    }

    /// Records that the backend write finished now and releases the key's turn.
    fn wrote(mut self) {
        self.entry.bump(tokio::time::Instant::now() + self.cooldown);
        self.armed = false;
    }
}

impl Drop for RewriteSlot {
    fn drop(&mut self) {
        if self.armed {
            self.entry.bump(tokio::time::Instant::now() + self.cooldown);
        }
    }
}

impl Rewrites {
    /// The fewest keys whose cooldowns are kept before expired entries are pruned.
    const PRUNE_AT: usize = 1024;

    fn cooldown(&self) -> std::time::Duration {
        if self.cooldown.is_zero() { GCS_REWRITE_EVERY } else { self.cooldown }
    }

    fn throttled(&self) -> std::sync::MutexGuard<'_, Throttled> {
        self.throttled.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn prune_locked(&self, throttled: &mut Throttled, now: tokio::time::Instant) {
        if throttled.at.len() < throttled.prune_at.max(Self::PRUNE_AT) {
            return;
        }
        throttled.at.retain(|_, entry| {
            if Arc::strong_count(entry) > 1 {
                return true;
            }
            match entry.turn.try_lock() {
                Ok(_) => entry.ready() > now,
                // Contended entry has a live waiter/writer; keep it in the map.
                Err(_) => true,
            }
        });
        throttled.prune_at = 2 * throttled.at.len();
        self.active.store(throttled.at.len(), Ordering::Release);
    }

    /// Records a reactive cooldown for `path` after the backend returned a rate-limit error.
    fn note_rate_limited(&self, path: &Path) {
        let now = tokio::time::Instant::now();
        let until = now + self.cooldown();
        let mut throttled = self.throttled();
        self.prune_locked(&mut throttled, now);
        if let Some(entry) = throttled.at.get(path) {
            entry.bump(until);
        } else {
            throttled.at.insert(path.clone(), Arc::new(CooldownEntry::new(until)));
            self.active.store(throttled.at.len(), Ordering::Release);
        }
    }

    /// If `path` currently has an active reactive cooldown, waits for its turn and until its
    /// cooldown elapses, returning a [`RewriteSlot`] that serializes concurrent writes on that
    /// key. Returns `None` immediately (with zero locking or allocation when no key is cooling)
    /// if `path` is not under cooldown.
    async fn acquire_if_cooling(&self, path: &Path) -> Option<RewriteSlot> {
        if self.active.load(Ordering::Acquire) == 0 {
            return None;
        }
        let entry = {
            let now = tokio::time::Instant::now();
            let mut throttled = self.throttled();
            let entry = throttled.at.get(path)?;
            let expired_and_idle = Arc::strong_count(entry) == 1
                && entry.ready() <= now
                && match entry.turn.try_lock() {
                    Ok(_) => true,
                    // Contended entry has an in-flight writer/waiter; do not prune it.
                    Err(_) => false,
                };
            if expired_and_idle {
                throttled.at.remove(path);
                self.active.store(throttled.at.len(), Ordering::Release);
                return None;
            }
            entry.clone()
        };
        let guard = entry.turn.clone().lock_owned().await;
        let ready = entry.ready();
        if ready > tokio::time::Instant::now() {
            tokio::time::sleep_until(ready).await;
        }
        Some(RewriteSlot { _guard: guard, entry, cooldown: self.cooldown(), armed: false })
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
/// version `CLADEFS_TEST_STORAGE` names, if set, so that they run over older supported layouts too
/// (doc-33, board 16342).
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
            inner: Arc::new(Inner {
                backend,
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
                file_create: FileCreate::Standard,
            }),
            stopping: Stopping::default(),
        }
    }

    /// Attaches a shared host [`formats::Ratchet`] to this bucket (doc-28).
    pub fn with_ratchet(mut self, ratchet: Arc<formats::Ratchet>) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("ObjectBucket::with_ratchet called on shared handle")
            .ratchet = ratchet;
        self
    }

    /// Attaches a host drain [`Stopping`] signal to this handle ([`Bucket::stopping`], board
    /// 18482).
    pub fn with_stopping(mut self, stopping: Stopping) -> Self {
        self.stopping = stopping;
        self
    }

    /// Returns a handle sharing the same underlying store, caches, and counters, bound to a
    /// distinct host drain [`Stopping`] signal.
    pub fn for_host(&self, stopping: Stopping) -> Self {
        Self { inner: Arc::clone(&self.inner), stopping }
    }

    /// Returns a handle backed by the same underlying object store (`backend`, `pages`, `prefix`,
    /// `directory`, `file_create`, and rate-limit cooldown duration) with fresh per-host client
    /// state: independent `Counts` (`Turns` write-failure throttle and failure stats),
    /// conditional-write probe state, decoded checkpoint cache, object-ID allocator, reactive
    /// rewrite cooldown map, `ratchet`, and `stopping` signal (board 19236).
    ///
    /// `clock` is intentionally shared with the underlying `backend` (`Clock::Served` is updated
    /// in-place by `Gcs`/HTTP responses on that shared backend handle).
    ///
    /// Simulated multi-host worlds (`madsim`) must use this when handing a shared in-memory or
    /// simulated-GCS store to distinct hosts so one host's network partition or failures cannot
    /// throttle or mutate another host's bucket client.
    pub fn isolated_for_host(&self, ratchet: Arc<formats::Ratchet>, stopping: Stopping) -> Self {
        Self {
            inner: Arc::new(Inner {
                backend: Arc::clone(&self.inner.backend),
                pages: self.inner.pages.clone(),
                prefix: self.inner.prefix.clone(),
                counts: Counts::default(),
                honoured: std::sync::atomic::AtomicBool::new(false),
                probe_gate: tokio::sync::Mutex::new(()),
                decoded: crate::recovery::Decoded::default(),
                objectids: crate::objectid::Allocator::new(),
                rewrites: Rewrites {
                    cooldown: self.inner.rewrites.cooldown,
                    ..Rewrites::default()
                },
                clock: self.inner.clock.clone(),
                ratchet,
                directory: self.inner.directory,
                file_create: self.inner.file_create.clone(),
            }),
            stopping,
        }
    }

    /// cladefs: the bucket `reached` reaches ([`reach`]), spacing its writes of a key as its
    /// backend needs.
    pub(crate) fn reached(reached: Reached) -> Self {
        let Reached { objects, pages, prefix, rewrite_every, clock, file_create } = reached;
        let mut bucket = Self::paged(objects, pages, &prefix).rewriting_every(rewrite_every);
        let inner =
            Arc::get_mut(&mut bucket.inner).expect("ObjectBucket::reached owns unique inner");
        inner.clock = clock;
        inner.file_create = file_create;
        bucket
    }

    /// cladefs: sets the reactive per-key cooldown duration applied after the backend returns a
    /// rate-limit error (HTTP 429 or gRPC `ResourceExhausted`, TASK-690): zero defaults to
    /// [`GCS_REWRITE_EVERY`].
    pub fn rewriting_every(mut self, cooldown: std::time::Duration) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("ObjectBucket::rewriting_every called on shared handle")
            .rewrites = Rewrites { cooldown, ..Rewrites::default() };
        self
    }

    /// cladefs: it, listing as a directory bucket does (S3 Express One Zone, GCS Rapid; doc-33,
    /// Keys): a prefix it lists ends with `/` (or is the root), refused else; what it lists comes
    /// in no order of their keys; a level by delimiter comes whole, and a page after a key (S3's
    /// StartAfter) is refused. So that tests of layout 39's cells find any reliance on what these
    /// buckets don't give: its files' and memory's own listings are sorted.
    #[cfg(any(test, feature = "testing"))]
    pub fn as_directory(mut self) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("ObjectBucket::as_directory called on shared handle")
            .directory = true;
        self
    }

    /// cladefs: `prefix`, refused unless a directory bucket lists it ([`ObjectBucket::as_directory`]).
    fn directory_prefix(&self, prefix: &str) -> Result<(), Error> {
        match !self.inner.directory || prefix.is_empty() || prefix.ends_with('/') {
            true => Ok(()),
            false => Err(Error::Refused(crate::bucket::Refusal::Request)),
        }
    }

    /// cladefs: `listed`, as a directory bucket lists: in an order of no key's, though one of its
    /// own for each set of keys, as a run of the tests repeats.
    fn directory_order(&self, mut listed: Vec<Meta>) -> Vec<Meta> {
        if self.inner.directory {
            listed.sort_by_key(|meta| scrambled(&meta.key));
        }
        listed
    }

    /// cladefs: a new object ID of the bucket's, which no other cell of this bucket has, nor will
    /// ([`crate::objectid`], TASK-364, TASK-633.9): refused if the bucket is of another format.
    pub async fn new_objectid(&self) -> Result<u64, crate::Error> {
        self.inner.objectids.next(self).await
    }

    /// Seeds the already-validated `(bucket_number, storage_gate)` learned during daemon boot so
    /// [`Self::warm_objectid`] and [`Self::new_objectid`] avoid redundant `formats`, `identity`,
    /// and `buckets` reads (board 16544).
    pub fn seed_objectid_metadata(&self, number: u16, storage: u32) {
        self.inner.objectids.seed_number_and_storage(number, storage);
    }

    /// Returns the bucket number cached in this bucket's object-ID allocator, if already learned
    /// (board 16544).
    pub fn cached_objectid_number(&self) -> Option<u16> {
        self.inner.objectids.cached_number()
    }

    /// Pre-warms this bucket's object-ID allocator block without consuming an ID (board 15702).
    pub async fn warm_objectid(&self) -> Result<(), crate::Error> {
        self.inner.objectids.warm(self).await
    }

    /// Whether conditional-write probing and object-ID block allocation have already completed on
    /// this bucket handle (board 16544).
    pub fn is_warm(&self) -> bool {
        self.inner.honoured.load(Ordering::Acquire) && self.inner.objectids.has_room()
    }

    /// Checks that it honours the conditional writes cells rely on ([`probe`]), with an object
    /// of `nonce`'s, unless it found it does before: a host's cells share their bucket, which it
    /// checks once, at their first attach, not at each (doc-7, The head).
    pub async fn probed(&self, nonce: u64) -> Result<(), String> {
        if self.inner.honoured.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = self.inner.probe_gate.lock().await;
        if !self.inner.honoured.load(Ordering::Acquire) {
            probe(self, nonce).await?;
            self.inner.honoured.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Like [`Self::probed`], returning the probe object key for the caller to delete
    /// asynchronously off the boot critical path (board 16876). Leftover probe objects are also
    /// reaped by `cladefs-gc` (`bucket::reap_probes`, board 14544).
    pub async fn probed_defer_delete(&self, nonce: u64) -> Result<Option<String>, String> {
        if self.inner.honoured.load(Ordering::Acquire) {
            return Ok(None);
        }
        let _guard = self.inner.probe_gate.lock().await;
        if !self.inner.honoured.load(Ordering::Acquire) {
            let key = probe_defer_delete(self, nonce).await?;
            self.inner.honoured.store(true, Ordering::Release);
            return Ok(Some(key));
        }
        Ok(None)
    }

    pub fn stats(&self) -> Stats {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        Stats {
            requests: self.inner.counts.requests.each_ref().map(load),
            request_ns: self.inner.counts.request_ns.each_ref().map(load),
            uploaded: self.inner.counts.uploaded.each_ref().map(load),
            downloaded: load(&self.inner.counts.downloaded),
            failures: self.inner.counts.failures.each_ref().map(load),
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
        let options = resolve_option_values(env_bucket_options())?;
        Ok(Self::reached(reach(url, options, &Client::DEFAULT)?))
    }

    fn path(&self, key: &str) -> Path {
        if self.inner.prefix.is_empty() {
            Path::from(key)
        } else {
            Path::from(format!("{}/{key}", self.inner.prefix))
        }
    }

    /// The path of the objects under the prefix `prefix` of keys, empty or ending with `/`, as
    /// `object_store` lists by them: whole segments, none for every object of the backend.
    fn prefix_path(&self, prefix: &str) -> Option<Path> {
        assert!(prefix.is_empty() || prefix.ends_with('/'), "a prefix of keys: {prefix}");
        match (self.inner.prefix.is_empty(), prefix.trim_end_matches('/')) {
            (true, "") => None,
            (_, prefix) => Some(self.path(prefix)),
        }
    }

    /// Decodes percent-escaped `object_store::path::Path` segments back into raw `Bucket` keys so
    /// keys containing characters escaped by `Path::from` (such as `#` -> `%23` or `%` -> `%25`)
    /// round-trip across `put` -> `list`/`list_delimited` -> `get`/`head`/`list_delimited` without
    /// double-encoding (board 16138).
    fn key(&self, location: &str) -> String {
        let stripped = if self.inner.prefix.is_empty() {
            location
        } else {
            let encoded_prefix = Path::from(self.inner.prefix.as_str());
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

/// cladefs: requests on this bucket's objects.
impl ObjectBucket {
    fn object_get(&self, key: &str) -> impl Future<Output = Result<Object, Error>> + Send {
        let (backend, path) = (self.inner.backend.clone(), self.path(key));
        let get = async move {
            let timed = self.inner.counts.request(Request::Get, Some(&path));
            let got = async {
                let result = backend.get_opts(&path, GetOptions::default()).await?;
                let meta = self.meta(result.meta.clone());
                let bytes = result.bytes().await?;
                self.inner.counts.downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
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
            (self.inner.backend.clone(), self.path(key), if_none_match.clone());
        async move {
            let timed = self.inner.counts.request(Request::Get, Some(&path));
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
                self.inner.counts.downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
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
        let (backend, path) = (self.inner.backend.clone(), self.path(key));
        let asked = range.clone();
        let range = match range {
            ByteRange::Bounded(range) => GetRange::Bounded(range),
            ByteRange::Suffix(n) => GetRange::Suffix(n),
        };
        let get = async move {
            let mut timed = self.inner.counts.request(Request::GetRange, Some(&path));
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
                        let _head = self.inner.counts.request(Request::Head, Some(&path));
                        let head = GetOptions { head: true, ..GetOptions::default() };
                        let size = backend.get_opts(&path, head).await?.meta.size;
                        let range = GetRange::Bounded(size.saturating_sub(len)..size);
                        let options = GetOptions { range: Some(range), ..GetOptions::default() };
                        backend.get_opts(&path, options).await?
                    }
                    result => result?,
                };
                let bytes = result.bytes().await?;
                self.inner.counts.downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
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
        let (backend, path) = (self.inner.backend.clone(), self.path(key));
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
        let timed = self.inner.counts.request(Request::GetRange, Some(&path));
        let got = async {
            let mut suffix_fallback: Option<(u64, u64, Version)> = None;
            let result = match backend.get_opts(&path, make_opts(range.clone(), expected)).await {
                Err(object_store::Error::NotSupported { .. }) => {
                    let eff_range = if let GetRange::Suffix(len) = range {
                        let _head = self.inner.counts.request(Request::Head, Some(&path));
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
            self.inner.counts.downloaded.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            Ok((Vec::from(bytes), meta))
        };
        timed.answered(got.await, |(bytes, _)| bytes.len())
    }

    fn object_head(&self, key: &str) -> impl Future<Output = Result<Meta, Error>> + Send {
        let (backend, path) = (self.inner.backend.clone(), self.path(key));
        let head = async move {
            let timed = self.inner.counts.request(Request::Head, Some(&path));
            let options = GetOptions { head: true, ..GetOptions::default() };
            let result = backend.get_opts(&path, options).await;
            timed.answered(result.map(|result| self.meta(result.meta)), |_| 0)
        };
        head
    }

    fn object_list(&self, prefix: &str) -> impl Future<Output = Result<Vec<Meta>, Error>> + Send {
        let backend = self.inner.backend.clone();
        let path = self.prefix_path(prefix);
        let list = async move {
            // A listing of many objects takes a request for each page of them (1,000 on S3 and
            // GCS), which `object_store` does not say: counted as its pages (TASK-455).
            let timed = self.inner.counts.request(Request::List, path.as_ref());
            let listed = backend.list(path.as_ref()).try_collect::<Vec<ObjectMeta>>().await;
            let listed = timed.answered(listed, |_| 0)?;
            let more = crate::bucket::list_pages(listed.len()) - 1;
            self.inner.counts.requests[Request::List as usize].fetch_add(more, Ordering::Relaxed);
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
        let (backend, pages) = (self.inner.backend.clone(), self.inner.pages.clone());
        let path = self.prefix_path(prefix);
        let (after, max) = (page.after.map(str::to_owned), page.max);
        let list = async move {
            let timed = self.inner.counts.request(Request::ListDelimited, path.as_ref());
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
            if self.inner.pages.is_some() {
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
                    let backend = self.inner.backend.clone();
                    let path = self.prefix_path(prefix);
                    let timed = self.inner.counts.request(Request::List, path.as_ref());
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

    fn object_put(
        &self,
        key: &str,
        bytes: bytes::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, Error>> + Send {
        let (backend, path) = (self.inner.backend.clone(), self.path(key));
        let request = match &mode {
            PutMode::Overwrite => Request::Overwrite,
            PutMode::Create => Request::Create,
            PutMode::Update(_) => Request::Update,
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
            let len = bytes.len() as u64;
            let mut retried_rate_limit = false;
            let result = loop {
                // cladefs: reactive per-key cooldown, zero-cost unless the backend previously
                // returned HTTP 429 or gRPC ResourceExhausted for this key (TASK-690, board 16699).
                let mut slot = self.inner.rewrites.acquire_if_cooling(&path).await;
                // cladefs: its turn, once a write of its kind failed (TASK-382).
                let _turn = match request.takes_turns() {
                    true => self.inner.counts.turns[request as usize].turn().await,
                    false => None,
                };
                let timed = self.inner.counts.request(request, Some(&path));
                let os_mode = match &mode {
                    PutMode::Overwrite => object_store::PutMode::Overwrite,
                    PutMode::Create => object_store::PutMode::Create,
                    PutMode::Update(Version { e_tag, version }) => {
                        object_store::PutMode::Update(UpdateVersion {
                            e_tag: e_tag.clone(),
                            version: version.clone(),
                        })
                    }
                };
                let options = PutOptions { mode: os_mode, ..PutOptions::default() };
                if let Some(slot) = slot.as_mut() {
                    slot.arm();
                }
                let attempt = match &self.inner.file_create {
                    FileCreate::HttpS3 {
                        s3,
                        client,
                        region,
                        s3_express,
                        skip_signature,
                        multipart,
                        faults,
                    } if matches!(options.mode, object_store::PutMode::Create)
                        && bytes.len() >= S3_MULTIPART_THRESHOLD
                        && !multipart.ssec_configured =>
                    {
                        let admit = match faults {
                            Some(faults) => {
                                crate::faults::admit(faults, crate::faults::Op::Write, len)
                                    .await
                                    .map(|_| ())
                            }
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
                                    bytes.clone(),
                                )
                                .await
                            }
                            Err(err) => Err(err),
                        }
                    }
                    _ => backend.put_opts(&path, PutPayload::from(bytes.clone()), options).await,
                };
                let rate_limited = attempt.as_ref().err().is_some_and(is_rate_limited);
                if let Some(slot) = slot {
                    slot.wrote();
                } else if rate_limited {
                    self.inner.rewrites.note_rate_limited(&path);
                }
                let answered = timed.answered(attempt, |_| len as usize);
                if rate_limited && !retried_rate_limit {
                    retried_rate_limit = true;
                    continue;
                }
                break answered;
            };
            let result = result?;
            self.inner.counts.uploaded[upload as usize].fetch_add(len, Ordering::Relaxed);
            Ok(Version { e_tag: result.e_tag, version: result.version })
        }
    }

    fn object_delete(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send {
        let (backend, path) = (self.inner.backend.clone(), self.path(key));
        async move {
            let timed = self.inner.counts.request(Request::Delete, Some(&path));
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
        let backend = self.inner.backend.clone();
        let paths: Vec<object_store::Result<Path>> =
            keys.iter().map(|key| Ok(self.path(key))).collect();
        async move {
            let timed = self.inner.counts.request(Request::DeleteBatch, None);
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

/// Runs a cleanup future on a detached task so cancellation of the caller mid-cleanup cannot
/// interrupt an in-flight multipart abort (review 905 #5321).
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
    fn wal_lost(&self, id: [u8; 16]) -> impl Future<Output = Result<bool, crate::Error>> + Send {
        async move { crate::wal_loss::declared(self, id).await }
    }

    fn decoded(&self) -> Option<&crate::recovery::Decoded> {
        Some(&self.inner.decoded)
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
            if !self.inner.directory {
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

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send {
        self.object_delete(key)
    }

    fn delete_batch(&self, keys: &[&str]) -> impl Future<Output = Result<(), Error>> + Send {
        self.object_delete_batch(keys)
    }

    fn now(&self) -> u64 {
        self.inner.clock.now()
    }

    fn pause(&self, failures: u32) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(backoff(failures))
    }

    fn stopping(&self) -> impl Future<Output = ()> + Send {
        self.stopping.stopped()
    }

    fn ratchet(&self) -> &formats::Ratchet {
        &self.inner.ratchet
    }

    fn ratchet_shared(&self) -> Arc<formats::Ratchet> {
        Arc::clone(&self.inner.ratchet)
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
            // Format an empty test bucket with current gates so `cladefs-gc` accepts it after
            // `over_a_real_bucket` writes objects under it (hotbed question 738).
            crate::gates::ensure_formatted(&*bucket).await.unwrap();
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

    #[test]
    fn rate_limit_errors_are_classified() {
        let s3_429 = object_store::Error::Generic {
            store: "s3",
            source: Box::new(S3HttpError {
                status: 429,
                retryable: true,
                message: "429 TooManyRequests".to_owned(),
            }),
        };
        let s3_503 = object_store::Error::Generic {
            store: "s3",
            source: Box::new(S3HttpError {
                status: 503,
                retryable: true,
                message: "503 SlowDown".to_owned(),
            }),
        };
        let status_429 = object_store::Error::Generic {
            store: "http",
            source: "Server returned non-2xx status code: 429 Too Many Requests: slow down".into(),
        };
        let status_500 = object_store::Error::Generic {
            store: "http",
            source: "Server returned non-2xx status code: 500 Internal Server Error".into(),
        };
        let faulty_429 = object_store::Error::Generic {
            store: "Faulty",
            source: "HTTP status client error (429 Too Many Requests): rate exceeded".into(),
        };
        let grpc_exhausted = object_store::Error::Generic {
            store: "gcs",
            source: Box::new(tonic::Status::resource_exhausted("rate limit")),
        };
        let grpc_unavail = object_store::Error::Generic {
            store: "gcs",
            source: Box::new(tonic::Status::unavailable("transient")),
        };
        let not_found =
            object_store::Error::NotFound { path: "k".to_owned(), source: "missing".into() };

        assert!(is_rate_limited(&s3_429));
        assert!(!is_rate_limited(&s3_503));
        assert!(is_rate_limited(&status_429));
        assert!(!is_rate_limited(&status_500));
        assert!(is_rate_limited(&faulty_429));
        assert!(is_rate_limited(&grpc_exhausted));
        assert!(!is_rate_limited(&grpc_unavail));
        assert!(!is_rate_limited(&not_found));
    }

    #[cfg(not(madsim))]
    #[test]
    fn reactive_cooldown_dispatches_immediately_and_paces_only_after_429() {
        runtime().block_on(async {
            let faults = crate::faults::Faults::new(std::time::Duration::ZERO, None);
            let store = Arc::new(crate::faults::Faulty::new(
                Arc::new(object_store::memory::InMemory::new()),
                faults.clone(),
            ));
            let cooldown = std::time::Duration::from_millis(60);
            let bucket = ObjectBucket::new(store, "").rewriting_every(cooldown);

            // Without backend rate-limiting, rapid overwrites never allocate a cooldown entry.
            for i in 0..5u8 {
                bucket.put("hot", bytes::Bytes::from(vec![i]), PutMode::Overwrite).await.unwrap();
            }
            assert_eq!(bucket.inner.rewrites.active.load(Ordering::Acquire), 0);

            // Once the backend enforces per-key rate limiting, the first write succeeds
            // immediately and a rapid rewrite hits 429, enters reactive cooldown, and succeeds on
            // the paced retry.
            faults.set(crate::faults::Fault { rewrite_every: cooldown, ..Default::default() });
            bucket
                .put("paced", bytes::Bytes::from_static(b"v1"), PutMode::Overwrite)
                .await
                .unwrap();
            assert_eq!(bucket.inner.rewrites.active.load(Ordering::Acquire), 0);

            let began = std::time::Instant::now();
            bucket
                .put("paced", bytes::Bytes::from_static(b"v2"), PutMode::Overwrite)
                .await
                .unwrap();
            assert!(
                began.elapsed() >= std::time::Duration::from_millis(50),
                "expected reactive cooldown wait, got {:?}",
                began.elapsed()
            );
            assert_eq!(bucket.inner.rewrites.active.load(Ordering::Acquire), 1);

            // After the cooldown elapses, the next write prunes the idle entry and returns to the
            // lock-free fast path.
            tokio::time::sleep(cooldown + std::time::Duration::from_millis(20)).await;
            bucket
                .put("paced", bytes::Bytes::from_static(b"v3"), PutMode::Overwrite)
                .await
                .unwrap();
            assert_eq!(bucket.inner.rewrites.active.load(Ordering::Acquire), 0);
        });
    }
}
