// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a bucket as a degraded one is, between a backend and its objects ([`Faulty`]): each
//! request waits so long first, and fails as it is told, its writes as a full disk's do or every
//! request as an object store out of service answers, until it is told otherwise (TASK-330.3).
//! What a host's daemon does meanwhile, its memory, its stalled commits and what it says of the
//! failures, is what a soak against it measures; how far a bucket is, its latency, what LangSmith's
//! RustFS beside the daemon on a shared disk was (TASK-310), and what `CLADEFS_BUCKET_LATENCY_MS`
//! set alone before.
//!
//! A bucket made from a URL ([`crate::object_bucket::object_store_at`]) is one, if its process's
//! environment says so: `CLADEFS_BUCKET_LATENCY_MS`, milliseconds each request waits, as long as
//! the process lives (TASK-62); `CLADEFS_BUCKET_FAULTS`, a file of what it does now, read again
//! within [`READ_EVERY`] of each change, for a test to change as it runs: [`Fault::parse`]'s words,
//! such as `latency-ms=300 failing=no-space`, none for a bucket that answers. Neither set, a bucket
//! is the object store itself: nothing of this is in its requests' way.
//!
//! cladefs: a fault may also refuse a write of a key that comes too soon after the last write of it
//! answered (`rewrite-every-ms=1000`), as GCS refuses more than about one write a second of an
//! object, `429 Too Many Requests` (TASK-690).
//!
//! cladefs: a fixed latency is no cloud's: a cloud's requests answer as a spread, a write slower
//! than a read, a large object's body after its first byte. A [`Model`] draws each request's wait
//! as a named cloud's do (board 16526): `CLADEFS_BUCKET_LATENCY_MODEL=s3-standard`, as long as the
//! process lives, or a file's `model=s3-standard`; beside a fixed latency, if one is set too.

use futures::FutureExt as _;
use futures::StreamExt as _;
use futures::stream::BoxStream;
use object_store::list::{PaginatedListOptions, PaginatedListResult, PaginatedListStore};
use object_store::path::Path;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMultipartOptions, PutOptions, PutPayload, PutResult,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a file of faults is read again, at most, as requests come: what a phase's change
/// waits to take effect.
pub const READ_EVERY: Duration = Duration::from_millis(100);

/// How a bucket fails its requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Failing {
    /// It doesn't.
    #[default]
    Not,
    /// Its writes fail as a file bucket's on a full disk do, `object_store`'s generic error with
    /// the filesystem's `ENOSPC` behind it (TASK-314); its reads and deletes answer.
    NoSpace,
    /// Every request fails as an object store out of service answers them, `503 Service
    /// Unavailable` once `object_store`'s own retries gave up.
    Unavailable,
    /// cladefs: every request fails as one with credentials no longer valid, `401 Unauthorized`
    /// (board 5736).
    Unauthenticated,
    /// cladefs: every request fails as one its credentials' permissions don't reach, `403
    /// Forbidden`: a revoked policy (board 5736).
    Forbidden,
    /// cladefs: every request fails as S3 answers one under a session token expired, `400 Bad
    /// Request`, `ExpiredToken` (board 5736).
    ExpiredToken,
}

impl Failing {
    const NAMES: [(Self, &'static str); 6] = [
        (Self::Not, "not"),
        (Self::NoSpace, "no-space"),
        (Self::Unavailable, "unavailable"),
        (Self::Unauthenticated, "unauthenticated"),
        (Self::Forbidden, "forbidden"),
        (Self::ExpiredToken, "expired-token"),
    ];

    /// Its name in a [`Fault`]'s words.
    pub fn name(self) -> &'static str {
        Self::NAMES.iter().find(|(failing, _)| *failing == self).unwrap().1
    }
}

/// cladefs: what a request is to a [`Model`], whose waits differ by it (board 16526).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// A GET, whole or of a range, or a HEAD: its first byte's wait.
    Read,
    /// A PUT, conditional or not, a copy, or a multipart upload's start.
    Write,
    /// A page of a listing, by prefix or by delimiter.
    List,
    /// A DELETE, or a batch of them.
    Delete,
}

/// cladefs: how a cloud's bucket answers, in-region (board 16526): each request's wait for its
/// first byte drawn from a log-normal spread of the median and 99th percentile measured of that
/// kind of request, and its body's bytes at what one connection carries.
///
/// The figures are small objects', from an instance or function in the bucket's region. S3
/// Standard: GetObject of 64 KiB 25 ms median, 40 ms at the 99th (AWS Builder, "Testing read and
/// write performance with S3 Files from AWS Lambda", 2025), of 500 KiB 26 ms and 86 ms; PutObject
/// 38 and 53 ms, and 70 and 137 ms (TopicPartition's S3 latency benchmark); listings and deletes,
/// which neither measured, as a write and a read. S3 Express One Zone: "single-digit millisecond"
/// (AWS), 5-10 ms, its writes and listings taken as half again, as Standard's are slower than its
/// reads. One connection carries 85-90 MB/s of an object's body (AWS's performance
/// guidelines). Each figure picks the slower of its sources: a fork measured under it is one a
/// cloud's tail may meet, not its best day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    /// Amazon S3 Standard, from the bucket's region.
    S3Standard,
    /// Amazon S3 Express One Zone, from the bucket's zone: Fast WAL's (doc-29).
    S3Express,
}

/// The standard normal distribution's 99th percentile: how many of a log-normal spread's sigmas
/// its 99th percentile is past its median.
const Z99: f64 = 2.326_347_874_040_841;

impl Model {
    const NAMES: [(Self, &'static str); 2] =
        [(Self::S3Standard, "s3-standard"), (Self::S3Express, "s3-express")];

    /// Its name in a [`Fault`]'s words and `CLADEFS_BUCKET_LATENCY_MODEL`.
    pub fn name(self) -> &'static str {
        Self::NAMES.iter().find(|(model, _)| *model == self).unwrap().1
    }

    /// The model named `name`.
    pub fn parse(name: &str) -> Result<Self, String> {
        (Self::NAMES.iter()).find(|(_, known)| *known == name).map(|(model, _)| *model).ok_or_else(
            || {
                let names: Vec<_> = Self::NAMES.iter().map(|(_, name)| *name).collect();
                format!("model {name}: one of {}", names.join(", "))
            },
        )
    }

    /// The median and 99th percentile of a request of `op`'s wait for its first byte, in
    /// milliseconds.
    pub const fn spread(self, op: Op) -> (f64, f64) {
        match (self, op) {
            (Self::S3Standard, Op::Read | Op::Delete) => (26.0, 86.0),
            (Self::S3Standard, Op::Write | Op::List) => (70.0, 137.0),
            (Self::S3Express, Op::Read | Op::Delete) => (5.0, 10.0),
            (Self::S3Express, Op::Write | Op::List) => (7.0, 15.0),
        }
    }

    /// What one connection carries of an object's body, a second.
    pub const BYTES_PER_SECOND: f64 = 85e6;

    /// How long a request of `op` waits for its first byte, drawn from `rng`.
    pub fn first_byte(self, op: Op, rng: &mut rand::rngs::StdRng) -> Duration {
        use rand::RngExt as _;
        let (median, p99) = self.spread(op);
        let sigma = (p99 / median).ln() / Z99;
        // Box and Muller's: a standard normal draw of two uniform ones, the first never 0.
        let (u, v) = (1.0 - rng.random::<f64>(), rng.random::<f64>());
        let normal = (-2.0 * u.ln()).sqrt() * (std::f64::consts::TAU * v).cos();
        Duration::from_secs_f64(median * (sigma * normal).exp() / 1000.0)
    }

    /// How long `bytes` of a body take, after its first byte.
    pub fn transfer(bytes: u64) -> Duration {
        Duration::from_secs_f64(bytes as f64 / Self::BYTES_PER_SECOND)
    }
}

/// What a degraded bucket does to each request: waits `latency` first, and as `model` draws, if
/// one is set, then fails it as `failing` says. cladefs: and refuses a write of a key within
/// `rewrite_every` of the last write of it answered, if not zero, as GCS refuses one within about
/// a second (TASK-690).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fault {
    pub latency: Duration,
    pub failing: Failing,
    pub rewrite_every: Duration,
    /// cladefs: the cloud each request waits as, besides `latency` (board 16526).
    pub model: Option<Model>,
}

impl Fault {
    /// The fault `words` say, words separated by white space, each `NAME=VALUE`:
    /// `latency-ms=MILLISECONDS`, `failing=not|no-space|unavailable`,
    /// `rewrite-every-ms=MILLISECONDS` and `model=none|s3-standard|s3-express`, each of the
    /// default fault's (none) unless said.
    pub fn parse(words: &str) -> Result<Self, String> {
        let mut fault = Self::default();
        for word in words.split_whitespace() {
            match word.split_once('=') {
                Some(("model", "none")) => fault.model = None,
                Some(("model", name)) => fault.model = Some(Model::parse(name)?),
                Some(("latency-ms", ms)) => {
                    let ms = ms.parse().map_err(|_| format!("latency-ms={ms} is no count"))?;
                    fault.latency = Duration::from_millis(ms);
                }
                Some(("rewrite-every-ms", ms)) => {
                    let ms =
                        ms.parse().map_err(|_| format!("rewrite-every-ms={ms} is no count"))?;
                    fault.rewrite_every = Duration::from_millis(ms);
                }
                Some(("failing", name)) => {
                    fault.failing = (Failing::NAMES.iter())
                        .find(|(_, known)| *known == name)
                        .map(|(failing, _)| *failing)
                        .ok_or_else(|| {
                            let names: Vec<_> =
                                Failing::NAMES.iter().map(|(_, name)| *name).collect();
                            format!("failing={name}: one of {}", names.join(", "))
                        })?;
                }
                _ => {
                    return Err(format!(
                        "{word}: latency-ms=MILLISECONDS, failing=HOW, \
                         rewrite-every-ms=MILLISECONDS or model=CLOUD"
                    ));
                }
            }
        }
        Ok(fault)
    }

    /// Its words, which [`Fault::parse`] reads.
    pub fn words(&self) -> String {
        let (latency, failing) = (self.latency.as_millis(), self.failing.name());
        let rewrite_every = self.rewrite_every.as_millis();
        let model = self.model.map_or("none", Model::name);
        format!(
            "latency-ms={latency} failing={failing} rewrite-every-ms={rewrite_every} model={model}"
        )
    }

    /// What it fails a request with, a write if `write`, if it fails it.
    fn failure(&self, write: bool) -> object_store::Result<()> {
        let path = String::new();
        let source: Box<dyn std::error::Error + Send + Sync> = match self.failing {
            Failing::NoSpace if write => Box::new(std::io::Error::from_raw_os_error(libc::ENOSPC)),
            Failing::Unavailable => "HTTP status server error (503 Service Unavailable)".into(),
            Failing::Unauthenticated => {
                let source = "Server returned non-2xx status code: 401 Unauthorized".into();
                return Err(object_store::Error::Unauthenticated { path, source });
            }
            Failing::Forbidden => {
                let source = "Server returned non-2xx status code: 403 Forbidden: \
                              <Code>AccessDenied</Code>"
                    .into();
                return Err(object_store::Error::PermissionDenied { path, source });
            }
            Failing::ExpiredToken => "Server returned non-2xx status code: 400 Bad Request: \
                                      <Code>ExpiredToken</Code>"
                .into(),
            Failing::Not | Failing::NoSpace => return Ok(()),
        };
        Err(object_store::Error::Generic { store: "Faulty", source })
    }
}

/// What a bucket's faults are now: a fault set, and what a file says, as of when it was last read.
#[derive(Debug)]
pub struct Faults {
    /// What every request waits besides, as long as these live (`CLADEFS_BUCKET_LATENCY_MS`).
    latency: Duration,
    /// cladefs: the cloud every request waits as, unless its fault names another, as long as these
    /// live (`CLADEFS_BUCKET_LATENCY_MODEL`, board 16526).
    model: Option<Model>,
    /// The file it reads its fault from, if any (`CLADEFS_BUCKET_FAULTS`).
    file: Option<std::path::PathBuf>,
    now: Mutex<Now>,
    /// cladefs: what a [`Model`]'s waits are drawn from, of a seed of its own, so that a run's
    /// requests, in the order they come, wait the same each run.
    rng: Mutex<rand::rngs::StdRng>,
}

#[derive(Debug)]
struct Now {
    fault: Fault,
    /// When the file was last read.
    read: Option<Instant>,
}

impl Faults {
    /// Faults whose every request waits `latency` besides, of `file`'s, if any, read as requests
    /// come, or of what [`Faults::set`] sets.
    pub fn new(latency: Duration, file: Option<std::path::PathBuf>) -> Arc<Self> {
        Self::modeled(latency, None, file)
    }

    /// cladefs: [`Faults::new`]'s, every request waiting as `model` draws too, unless its fault
    /// names another (board 16526).
    pub fn modeled(
        latency: Duration,
        model: Option<Model>,
        file: Option<std::path::PathBuf>,
    ) -> Arc<Self> {
        use rand::SeedableRng as _;
        let now = Mutex::new(Now { fault: Fault::default(), read: None });
        // Seeds fixed, so that runs draw alike, but each of a process's faults its own (board
        // 16633): a host's bucket makes its faults as it opens, and with one seed every new host
        // drew the same waits in the same order, a measurement over many (fork_profile's cold
        // forks, a host each) one draw, the order of its requests choosing which waited long.
        // The process's count, every simulated host's together: the order hosts open in.
        static MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let made = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let rng = Mutex::new(rand::rngs::StdRng::seed_from_u64(16526 ^ made));
        Arc::new(Self { latency, model, file, now, rng })
    }

    /// The faults the process's environment says ([`self`]), if it says any.
    pub(crate) fn from_env() -> Result<Option<Arc<Self>>, String> {
        let latency = match std::env::var("CLADEFS_BUCKET_LATENCY_MS") {
            Ok(ms) if !ms.is_empty() => Duration::from_millis(
                ms.parse().map_err(|_| format!("CLADEFS_BUCKET_LATENCY_MS={ms} is no count"))?,
            ),
            _ => Duration::ZERO,
        };
        let model = match std::env::var("CLADEFS_BUCKET_LATENCY_MODEL") {
            Ok(name) if !name.is_empty() => Some(
                Model::parse(&name)
                    .map_err(|error| format!("CLADEFS_BUCKET_LATENCY_MODEL: {error}"))?,
            ),
            _ => None,
        };
        let file = std::env::var_os("CLADEFS_BUCKET_FAULTS").filter(|file| !file.is_empty());
        if latency.is_zero() && model.is_none() && file.is_none() {
            return Ok(None);
        }
        let faults = Self::modeled(latency, model, file.map(Into::into));
        // A file that says no fault it can read fails now, not at a request.
        faults.read()?;
        Ok(Some(faults))
    }

    /// Has the requests from now on do as `fault` says, until a file's says otherwise.
    pub fn set(&self, fault: Fault) {
        self.now.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).fault = fault;
    }

    /// What a request does now: its file's, read again if it was last read [`READ_EVERY`] ago, or
    /// what was set, waiting besides what every request waits.
    pub fn now(&self) -> Fault {
        let due = {
            let now = self.now.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            self.file.is_some() && now.read.is_none_or(|read| read.elapsed() >= READ_EVERY)
        };
        if due && let Err(error) = self.read() {
            log::warn!("object storage: its faults: {error}");
        }
        let fault = self.now.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).fault;
        Fault { latency: fault.latency + self.latency, model: fault.model.or(self.model), ..fault }
    }

    /// cladefs: how long a request of `op`, of `bytes` sent, waits as `fault` says: its fixed
    /// latency, and its model's first byte and the bytes' transfer, if it has one (board 16526).
    fn wait(&self, fault: &Fault, op: Op, bytes: u64) -> Duration {
        let Some(model) = fault.model else { return fault.latency };
        let first_byte = {
            let mut rng = self.rng.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            model.first_byte(op, &mut rng)
        };
        fault.latency + first_byte + Model::transfer(bytes)
    }

    /// Reads its file, if it has one: a file gone, or empty, says no fault.
    fn read(&self) -> Result<(), String> {
        let Some(file) = &self.file else { return Ok(()) };
        let words = match std::fs::read_to_string(file) {
            Ok(words) => words,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(format!("reading {}: {error}", file.display())),
        };
        let fault = Fault::parse(&words).map_err(|error| format!("{}: {error}", file.display()));
        let mut now = self.now.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        now.read = Some(Instant::now());
        let fault = fault?;
        if fault != now.fault {
            log::info!("object storage: as {} says, {}", file.display(), fault.words());
            now.fault = fault;
        }
        Ok(())
    }
}

/// cladefs: waits as a request of `op`, of `bytes` sent, does now as `faults` say, then fails it,
/// or doesn't: the fault it went as. What degrades a backend's calls that no [`ObjectStore`]
/// makes ([`Faulty`] degrades those): a GCS append's (doc-34).
pub(crate) async fn admit(faults: &Faults, op: Op, bytes: u64) -> object_store::Result<Fault> {
    let fault = faults.now();
    sleep(faults.wait(&fault, op, bytes)).await;
    fault.failure(op == Op::Write).map(|()| fault)
}

/// An object store as degraded as its [`Faults`] say, before `objects`.
#[derive(Debug)]
pub struct Faulty {
    objects: Arc<dyn ObjectStore>,
    faults: Arc<Faults>,
    /// cladefs: when the last write of each key was answered, which a write of it within
    /// [`Fault::rewrite_every`] is refused for (TASK-690).
    written: Mutex<std::collections::HashMap<Path, tokio::time::Instant>>,
}

impl Faulty {
    pub fn new(objects: Arc<dyn ObjectStore>, faults: Arc<Faults>) -> Self {
        Self { objects, faults, written: Mutex::default() }
    }

    /// cladefs: a write of `location`, refused, as GCS refuses it, if the last write of it was
    /// answered within `fault`'s [`Fault::rewrite_every`]; else made by `write`, its answer's time
    /// noted.
    async fn rewrite<T>(
        &self,
        fault: Fault,
        location: &Path,
        write: impl Future<Output = object_store::Result<T>>,
    ) -> object_store::Result<T> {
        let written = || self.written.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if fault.rewrite_every.is_zero() {
            return write.await;
        }
        let last = written().get(location).copied();
        if last.is_some_and(|last| last.elapsed() < fault.rewrite_every) {
            let source = "HTTP status client error (429 Too Many Requests): the object's rate of \
                          change exceeded"
                .into();
            return Err(object_store::Error::Generic { store: "Faulty", source });
        }
        let answered = write.await;
        written().insert(location.clone(), tokio::time::Instant::now());
        answered
    }

    /// Waits as a request of `op`, of `bytes` sent, does now, then fails it, or doesn't: the fault
    /// it went as.
    async fn request(&self, op: Op, bytes: u64) -> object_store::Result<Fault> {
        admit(&self.faults, op, bytes).await
    }

    /// A stream of what `stream` yields, once a request of `op`, not a write, has waited and
    /// failed, or not. cladefs: and each [`PAGE`] it yields after, another request's wait, as a
    /// cloud lists, and deletes in batches, that many keys a request (board 16526).
    fn streamed<T: Send + 'static>(
        &self,
        op: Op,
        stream: BoxStream<'static, object_store::Result<T>>,
    ) -> BoxStream<'static, object_store::Result<T>> {
        let (faults, fault) = (self.faults.clone(), self.faults.now());
        let wait = faults.wait(&fault, op, 0);
        let waited = async move {
            sleep(wait).await;
            if let Err(error) = fault.failure(false) {
                return futures::stream::once(async { Err(error) }).boxed();
            }
            let paged = stream.enumerate().then(move |(yielded, item)| {
                let next_page = yielded > 0 && yielded % PAGE == 0;
                let wait = if next_page { faults.wait(&fault, op, 0) } else { Duration::ZERO };
                async move {
                    sleep(wait).await;
                    item
                }
            });
            paged.boxed()
        };
        futures::stream::once(waited).flatten().boxed()
    }
}

/// cladefs: the most keys a cloud lists, or deletes, in one request: S3's `max-keys` and
/// DeleteObjects' bound.
const PAGE: usize = 1000;

/// cladefs: a multipart upload as degraded as the [`Fault`] it started under (board 16526): each
/// part waits as a write of its bytes does, and its completion as a write, its abort as a delete.
/// It fails as its start did, which, started, did not.
#[derive(Debug)]
struct FaultyUpload {
    upload: Box<dyn MultipartUpload>,
    faults: Arc<Faults>,
    fault: Fault,
}

#[async_trait::async_trait]
impl MultipartUpload for FaultyUpload {
    fn put_part(&mut self, data: PutPayload) -> object_store::UploadPart {
        let wait = self.faults.wait(&self.fault, Op::Write, data.content_length() as u64);
        // Made now, in the order its parts are: waited for before it is answered.
        let part = self.upload.put_part(data);
        async move {
            sleep(wait).await;
            part.await
        }
        .boxed()
    }

    async fn complete(&mut self) -> object_store::Result<PutResult> {
        sleep(self.faults.wait(&self.fault, Op::Write, 0)).await;
        self.upload.complete().await
    }

    async fn abort(&mut self) -> object_store::Result<()> {
        sleep(self.faults.wait(&self.fault, Op::Delete, 0)).await;
        self.upload.abort().await
    }
}

/// cladefs: a backend's pages of a level of keys ([`PaginatedListStore`]) as degraded as its
/// [`Faults`] say, each page's request waiting and failing as a [`Faulty`] store's do (board 5740):
/// so that a degraded bucket lists a page a request as the cloud's do, rather than its paging go
/// around its faults, never tested under them.
pub struct FaultyPages {
    pages: Arc<dyn PaginatedListStore>,
    faults: Arc<Faults>,
}

impl FaultyPages {
    pub fn new(pages: Arc<dyn PaginatedListStore>, faults: Arc<Faults>) -> Self {
        Self { pages, faults }
    }
}

#[async_trait::async_trait]
impl PaginatedListStore for FaultyPages {
    async fn list_paginated(
        &self,
        prefix: Option<&str>,
        opts: PaginatedListOptions,
    ) -> object_store::Result<PaginatedListResult> {
        let fault = self.faults.now();
        sleep(self.faults.wait(&fault, Op::List, 0)).await;
        fault.failure(false)?;
        self.pages.list_paginated(prefix, opts).await
    }
}

/// Sleeps `wait`, if it is any: none is no timer.
async fn sleep(wait: Duration) {
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

impl std::fmt::Display for Faulty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Faulty({})", self.objects)
    }
}

#[async_trait::async_trait]
impl ObjectStore for Faulty {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        let fault = self.request(Op::Write, payload.content_length() as u64).await?;
        self.rewrite(fault, location, self.objects.put_opts(location, payload, opts)).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        let fault = self.request(Op::Write, 0).await?;
        let upload = self.objects.put_multipart_opts(location, opts).await?;
        if fault.latency.is_zero() && fault.model.is_none() {
            return Ok(upload);
        }
        Ok(Box::new(FaultyUpload { upload, faults: self.faults.clone(), fault }))
    }

    /// cladefs: its first byte waited for before, and its body's transfer after, once its length
    /// is known (board 16526): the body whole at the end of it, as a reader of all of it has it.
    async fn get_opts(
        &self,
        location: &Path,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        let head = options.head;
        let fault = self.request(Op::Read, 0).await?;
        let got = self.objects.get_opts(location, options).await?;
        if fault.model.is_some() && !head {
            sleep(Model::transfer(got.range.end - got.range.start)).await;
        }
        Ok(got)
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Path>>,
    ) -> BoxStream<'static, object_store::Result<Path>> {
        self.streamed(Op::Delete, self.objects.delete_stream(locations))
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.streamed(Op::List, self.objects.list(prefix))
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        self.request(Op::List, 0).await?;
        self.objects.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        self.request(Op::Write, 0).await?;
        self.objects.copy_opts(from, to, options).await
    }
}

/// cladefs: how often a [`Seeded`] bucket does what to a request (TASK-685.5, doc-24): each request,
/// once its scheduler lets it go ([`Seeded::schedule`]), as the seed draws it, fails before it lands
/// (`fail_before`), or lands and fails after (`fail_after`), as a request answered with an error or
/// lost on its way back does, its write in the bucket all the same; and the bucket goes out of
/// reach for `out_for` at a time (`out_of_reach`, at each request), every request failing
/// meanwhile, as a region's link does.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Odds {
    pub fail_before: f64,
    pub fail_after: f64,
    pub out_of_reach: f64,
    pub out_for: Duration,
}

impl Odds {
    /// None: every request answered at once.
    pub const NONE: Self =
        Self { fail_before: 0.0, fail_after: 0.0, out_of_reach: 0.0, out_for: Duration::ZERO };
}

/// cladefs: an object store whose requests are ordered and failed as a seed says, before `objects`
/// ([`Odds`]): the simulation's bucket, which the simulated hosts share (TASK-685.5, doc-24). Its
/// requests wait in one queue until its scheduler ([`Seeded::schedule`]) lets one go, the one the
/// seed picks of all waiting, as local_cell::sim's `SimBucket` completes its requests (board
/// 14493): a request may wait out any number of others, a writer's taken over landing after its
/// successor's whole take, which a delay of its own, up to 50 ms, as each had before, never let it.
/// Its draws are its own generator's, seeded, and its waits the clock's, so that under madsim a
/// seed's run is a function of the seed.
#[derive(Debug)]
pub struct Seeded {
    objects: Arc<dyn ObjectStore>,
    gate: Arc<Gate>,
}

/// cladefs: what orders and fails a simulated backend's requests as a seed says ([`Odds`]): a
/// [`Seeded`] bucket's, and the simulated GCS's calls' (`crate::gcs_server`, doc-34), the same
/// gate, not a copy of it. Its requests wait in one queue until its scheduler ([`Gate::schedule`])
/// lets one go, the one the seed picks of all waiting.
#[derive(Debug)]
pub struct Gate {
    odds: Mutex<Odds>,
    rng: Mutex<rand::rngs::StdRng>,
    /// Until when it is out of reach, if it is.
    out_until: Mutex<Option<tokio::time::Instant>>,
    /// cladefs: the requests waiting for the scheduler to let them go.
    waiting: Mutex<Vec<futures::channel::oneshot::Sender<()>>>,
    /// cladefs: told as a request comes to wait, which wakes a scheduler asleep for want of one.
    arrived: tokio::sync::Notify,
}

/// What a [`Gate`] does to a request it lets through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fate {
    /// Answered as it is.
    Answered,
    /// Landed, then failed: its write in the bucket.
    FailedAfter,
}

impl Seeded {
    /// `objects`, its requests as `odds` says, drawn from `seed`: none goes until a task runs its
    /// scheduler ([`Seeded::schedule`]).
    pub fn new(objects: Arc<dyn ObjectStore>, seed: u64, odds: Odds) -> Self {
        Self { objects, gate: Arc::new(Gate::new(seed, odds)) }
    }

    /// Its scheduler ([`Gate::schedule`]).
    pub async fn schedule(self: Arc<Self>, every: Duration) {
        self.gate.clone().schedule(every).await
    }

    /// Has the requests from now on go as `odds` says: [`Odds::NONE`] heals it.
    pub fn set(&self, odds: Odds) {
        self.gate.set(odds)
    }

    /// What orders and fails its requests: healed, it is healed.
    pub fn gate(&self) -> Arc<Gate> {
        self.gate.clone()
    }

    async fn request(&self) -> object_store::Result<Fate> {
        self.gate.request().await
    }

    /// `answered`, or, a request failed after landing, its failure.
    fn fated<T>(fate: Fate, answered: object_store::Result<T>) -> object_store::Result<T> {
        match (fate, answered) {
            (Fate::FailedAfter, Ok(_)) => Err(Gate::failure("landed, then failed")),
            (_, answered) => answered,
        }
    }

    /// A stream of what `stream` yields, once a request has waited and failed, or not.
    fn streamed<T: Send + 'static>(
        self: &Arc<Self>,
        stream: BoxStream<'static, object_store::Result<T>>,
    ) -> BoxStream<'static, object_store::Result<T>> {
        let this = self.clone();
        let waited = async move {
            match this.request().await {
                Ok(_) => stream,
                Err(error) => futures::stream::once(async { Err(error) }).boxed(),
            }
        };
        futures::stream::once(waited).flatten().boxed()
    }
}

impl Gate {
    /// A gate of requests as `odds` says, drawn from `seed`: none goes until a task runs its
    /// scheduler ([`Gate::schedule`]).
    pub fn new(seed: u64, odds: Odds) -> Self {
        use rand::SeedableRng as _;
        let rng = Mutex::new(rand::rngs::StdRng::seed_from_u64(seed));
        let (waiting, arrived) = (Mutex::new(Vec::new()), tokio::sync::Notify::new());
        Self { odds: Mutex::new(odds), rng, out_until: Mutex::new(None), waiting, arrived }
    }

    /// cladefs: lets one request go each `every`, the one the seed picks of those waiting, for as
    /// long as it lives: its scheduler, which its simulation spawns. Its turns come `every` apart
    /// from its start, whether a request waits for one or not; those none waits for it sleeps
    /// through, woken by the next request to come, so that a simulation idle for long (a lease
    /// waited out, a week gone by) is not stopped at each turn of it (board 14521: a turn every
    /// 200 us is five thousand a second of the simulation's clock, each a timer its runtime runs).
    pub async fn schedule(self: Arc<Self>, every: Duration) {
        use rand::RngExt as _;
        let started = tokio::time::Instant::now();
        loop {
            // None waiting: asleep until one comes. A request come as this looks is told of by
            // the permit its coming left.
            while self.waiting.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).is_empty() {
                self.arrived.notified().await;
            }
            // Its next turn: the first after now of those `every` apart from its start.
            let since = tokio::time::Instant::now().duration_since(started).as_nanos();
            let turns = since / every.as_nanos().max(1) + 1;
            let turn = Duration::from_nanos((turns * every.as_nanos()) as u64);
            tokio::time::sleep_until(started + turn).await;
            let going = {
                let mut waiting =
                    self.waiting.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                // Those whose callers gave up on them wait no more.
                waiting.retain(|request| !request.is_canceled());
                if waiting.is_empty() {
                    continue;
                }
                let mut rng = self.rng.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let picked = rng.random_range(0..waiting.len());
                waiting.swap_remove(picked)
            };
            // Its caller gone since: it goes nowhere, as a request dropped does.
            let _ = going.send(());
        }
    }

    /// Has the requests from now on go as `odds` says: [`Odds::NONE`] heals it.
    pub fn set(&self, odds: Odds) {
        *self.odds.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = odds;
        if odds.out_of_reach == 0.0 {
            *self.out_until.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        }
    }

    /// Waits as a request does, then fails it before it lands, or says what it does after.
    pub(crate) async fn request(&self) -> object_store::Result<Fate> {
        use rand::RngExt as _;
        let odds = *self.odds.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (before, after, out) = {
            let mut rng = self.rng.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let before = rng.random_bool(odds.fail_before.clamp(0.0, 1.0));
            let after = rng.random_bool(odds.fail_after.clamp(0.0, 1.0));
            let out = rng.random_bool(odds.out_of_reach.clamp(0.0, 1.0));
            (before, after, out)
        };
        let (going, gone) = futures::channel::oneshot::channel();
        self.waiting.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).push(going);
        self.arrived.notify_one();
        // Let go, or the scheduler gone, which lets every request go.
        let _ = gone.await;
        let now = tokio::time::Instant::now();
        let reachable = {
            let mut until = self.out_until.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if until.is_some_and(|until| now >= until) {
                *until = None;
            }
            // As its odds say now, which may have healed it as this waited its turn (board 14521:
            // one that came to a bucket out of reach for a day, let go once it was mended, put it
            // out of reach for a day again).
            let odds = *self.odds.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if until.is_none() && out && odds.out_of_reach > 0.0 && !odds.out_for.is_zero() {
                *until = Some(now + odds.out_for);
            }
            until.is_none()
        };
        if !reachable || before {
            return Err(Self::failure("out of reach, or failed before landing"));
        }
        Ok(if after { Fate::FailedAfter } else { Fate::Answered })
    }

    /// What it answers a request it fails with: a server's error, which a client retries.
    pub(crate) fn failure(why: &'static str) -> object_store::Error {
        let source = format!("HTTP status server error (503 Service Unavailable): {why}").into();
        object_store::Error::Generic { store: "Seeded", source }
    }
}

impl std::fmt::Display for Seeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Seeded({})", self.objects)
    }
}

/// cladefs: a [`Seeded`] bucket, shared: what an [`ObjectStore`] is made of where its streams
/// outlive the call that made them.
#[derive(Clone, Debug)]
pub struct SeededBackend(pub Arc<Seeded>);

impl std::fmt::Display for SeededBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[async_trait::async_trait]
impl ObjectStore for SeededBackend {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        let fate = self.0.request().await?;
        Seeded::fated(fate, self.0.objects.put_opts(location, payload, opts).await)
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        let fate = self.0.request().await?;
        Seeded::fated(fate, self.0.objects.put_multipart_opts(location, opts).await)
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        let fate = self.0.request().await?;
        Seeded::fated(fate, self.0.objects.get_opts(location, options).await)
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Path>>,
    ) -> BoxStream<'static, object_store::Result<Path>> {
        self.0.streamed(self.0.objects.delete_stream(locations))
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.0.streamed(self.0.objects.list(prefix))
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        let fate = self.0.request().await?;
        Seeded::fated(fate, self.0.objects.list_with_delimiter(prefix).await)
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        let fate = self.0.request().await?;
        Seeded::fated(fate, self.0.objects.copy_opts(from, to, options).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fault's words say it, and what it says them as reads back as it.
    #[test]
    fn faults_say_their_words() {
        let fault = Fault::parse("latency-ms=300 failing=no-space").unwrap();
        let full = Fault {
            latency: Duration::from_millis(300),
            failing: Failing::NoSpace,
            ..Fault::default()
        };
        assert_eq!(fault, full);
        assert_eq!(fault.words(), "latency-ms=300 failing=no-space rewrite-every-ms=0 model=none");
        // cladefs: a cloud's latency, by its name (board 16526).
        let s3 = Fault::parse("model=s3-standard latency-ms=5").unwrap();
        let modeled = Fault {
            latency: Duration::from_millis(5),
            model: Some(Model::S3Standard),
            ..Fault::default()
        };
        assert_eq!(s3, modeled);
        assert_eq!(Fault::parse(&s3.words()), Ok(s3));
        assert_eq!(
            Fault::parse("model=s3-glacier"),
            Err("model s3-glacier: one of s3-standard, s3-express".to_owned())
        );
        // cladefs: GCS's rate of an object's writes (TASK-690).
        let gcs = Fault::parse("rewrite-every-ms=1000").unwrap();
        assert_eq!(gcs, Fault { rewrite_every: Duration::from_secs(1), ..Fault::default() });
        assert_eq!(Fault::parse(&gcs.words()), Ok(gcs));
        assert_eq!(Fault::parse(&fault.words()), Ok(fault));
        assert_eq!(Fault::parse(" \n"), Ok(Fault::default()));
        assert_eq!(
            Fault::parse("failing=unavailable"),
            Ok(Fault { failing: Failing::Unavailable, ..Fault::default() })
        );
        // cladefs: each way of failing reads back as it is said (board 5736).
        for (failing, name) in Failing::NAMES {
            let parsed = Fault::parse(&format!("failing={name}")).unwrap();
            assert_eq!((parsed.failing, parsed.failing.name()), (failing, name));
        }
        assert_eq!(
            Fault::parse("failing=sometimes"),
            Err("failing=sometimes: one of not, no-space, unavailable, unauthenticated, forbidden, \
                 expired-token"
                .to_owned())
        );
        assert_eq!(
            Fault::parse("latency=3"),
            Err("latency=3: latency-ms=MILLISECONDS, failing=HOW, rewrite-every-ms=MILLISECONDS \
                 or model=CLOUD"
                .to_owned())
        );
        assert_eq!(Fault::parse("latency-ms=soon"), Err("latency-ms=soon is no count".to_owned()));
    }

    /// cladefs: board 16526: a model's draws have the median and 99th percentile it says, of each
    /// kind of request, never less than nothing; and a body takes its bytes at a connection's rate.
    #[test]
    fn models_draw_the_spreads_they_say() {
        use rand::SeedableRng as _;
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        for (model, _) in Model::NAMES {
            for op in [Op::Read, Op::Write, Op::List, Op::Delete] {
                let mut drawn: Vec<f64> = (0..20_000)
                    .map(|_| model.first_byte(op, &mut rng).as_secs_f64() * 1000.0)
                    .collect();
                drawn.sort_by(f64::total_cmp);
                let (median, p99) = model.spread(op);
                let (got_median, got_p99) = (drawn[drawn.len() / 2], drawn[drawn.len() * 99 / 100]);
                assert!(drawn[0] > 0.0, "{model:?} {op:?}: {}", drawn[0]);
                assert!((got_median / median - 1.0).abs() < 0.05, "{model:?} {op:?}: {got_median}");
                assert!((got_p99 / p99 - 1.0).abs() < 0.1, "{model:?} {op:?}: {got_p99}");
            }
        }
        assert_eq!(Model::transfer(85_000_000), Duration::from_secs(1));
    }

    /// cladefs: board 16526 (review 772): a multipart upload's every part and its completion wait
    /// as requests, not its start alone; and a listing, or a batch of deletes, of more keys than a
    /// page waits once a page.
    #[tokio::test(start_paused = true)]
    async fn every_request_of_an_upload_or_a_long_listing_waits() {
        use object_store::ObjectStoreExt as _;
        use tokio::time::Instant;
        let faults = Faults::new(Duration::ZERO, None);
        faults.set(Fault { latency: Duration::from_millis(100), ..Fault::default() });
        let faulty = Faulty::new(Arc::new(object_store::memory::InMemory::new()), faults);
        let started = Instant::now();
        let mut upload = faulty.put_multipart(&Path::from("large")).await.unwrap();
        let parts = [
            upload.put_part(PutPayload::from_static(b"1")),
            upload.put_part(PutPayload::from_static(b"2")),
        ];
        futures::future::try_join_all(parts).await.unwrap();
        upload.complete().await.unwrap();
        // Its start, two parts at once, and its completion.
        assert_eq!(started.elapsed(), Duration::from_millis(300));

        for key in 0..2 * PAGE {
            let (path, payload) = (Path::from(format!("k/{key}")), PutPayload::from_static(b"1"));
            faulty.put_opts(&path, payload, PutOptions::default()).await.unwrap();
        }
        let started = Instant::now();
        let listed = faulty.list(Some(&Path::from("k"))).collect::<Vec<_>>().await;
        assert_eq!((listed.len(), started.elapsed()), (2 * PAGE, Duration::from_millis(200)));
        let deleting =
            futures::stream::iter(listed.into_iter().map(|meta| meta.map(|meta| meta.location)));
        let started = Instant::now();
        let deleted = faulty.delete_stream(deleting.boxed()).collect::<Vec<_>>().await;
        assert_eq!((deleted.len(), started.elapsed()), (2 * PAGE, Duration::from_millis(200)));
    }

    /// TASK-690: a bucket as GCS refuses a write of an object within a second of the last one
    /// answered, `429 Too Many Requests`, and takes it after; writes of other objects meanwhile
    /// it takes.
    #[tokio::test(start_paused = true)]
    async fn writes_of_an_object_too_soon_are_refused() {
        let faults = Faults::new(Duration::ZERO, None);
        faults.set(Fault { rewrite_every: Duration::from_secs(1), ..Fault::default() });
        let faulty = Faulty::new(Arc::new(object_store::memory::InMemory::new()), faults);
        let put = async |key: &str| {
            let (path, payload) = (Path::from(key), PutPayload::from_static(b"1"));
            faulty.put_opts(&path, payload, PutOptions::default()).await
        };
        put("head").await.unwrap();
        tokio::time::sleep(Duration::from_millis(999)).await;
        assert_eq!(
            put("head").await.unwrap_err().to_string(),
            "Generic Faulty error: HTTP status client error (429 Too Many Requests): the object's \
             rate of change exceeded"
        );
        put("other").await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
        put("head").await.unwrap();
    }

    /// A bucket whose disk is full fails its writes with the filesystem's ENOSPC, and answers its
    /// reads; one out of service fails every request; each request waits its latency first; and
    /// its file's faults hold within [`READ_EVERY`] of its change, none once it is gone.
    #[tokio::test]
    async fn requests_fail_as_their_faults_say() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("faults");
        let faults = Faults::new(Duration::ZERO, Some(file.clone()));
        let objects = Arc::new(object_store::memory::InMemory::new());
        let faulty = Faulty::new(objects, faults.clone());
        let path = Path::from("a");
        let put = || faulty.put_opts(&path, PutPayload::from_static(b"1"), PutOptions::default());
        put().await.unwrap();

        std::fs::write(&file, "failing=no-space").unwrap();
        tokio::time::sleep(READ_EVERY).await;
        let error = put().await.unwrap_err().to_string();
        assert_eq!(error, "Generic Faulty error: No space left on device (os error 28)");
        assert_eq!(faulty.get_opts(&path, GetOptions::default()).await.unwrap().meta.size, 1);

        std::fs::write(&file, "latency-ms=200 failing=unavailable").unwrap();
        tokio::time::sleep(READ_EVERY).await;
        let started = Instant::now();
        let error = faulty.get_opts(&path, GetOptions::default()).await.unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(200), "{:?}", started.elapsed());
        assert_eq!(
            error.to_string(),
            "Generic Faulty error: HTTP status server error (503 Service Unavailable)"
        );
        let listed: Vec<_> = faulty.list(None).collect().await;
        assert_eq!(listed.len(), 1);
        assert!(listed[0].is_err());
        // cladefs: listings by delimiter and batches of deletes fail as every request (TASK-395.5).
        let unavailable =
            "Generic Faulty error: HTTP status server error (503 Service Unavailable)";
        let level = faulty.list_with_delimiter(None).await.unwrap_err();
        assert_eq!(level.to_string(), unavailable);
        let deleting = futures::stream::iter([Ok(path.clone()), Ok(Path::from("b"))]).boxed();
        let deleted: Vec<String> = (faulty.delete_stream(deleting).collect::<Vec<_>>().await)
            .into_iter()
            .map(|deleted| deleted.unwrap_err().to_string())
            .collect();
        assert_eq!(deleted, [unavailable]);

        std::fs::remove_file(&file).unwrap();
        tokio::time::sleep(READ_EVERY).await;
        assert_eq!(faults.now(), Fault::default());
        put().await.unwrap();
        let listed: Vec<_> = faulty.list(None).collect().await;
        assert_eq!(
            listed.into_iter().map(|meta| meta.unwrap().location).collect::<Vec<_>>(),
            std::slice::from_ref(&path)
        );
        let level = faulty.list_with_delimiter(None).await.unwrap();
        let objects: Vec<Path> = level.objects.into_iter().map(|meta| meta.location).collect();
        assert_eq!((level.common_prefixes, objects), (vec![], vec![path.clone()]));
        let deleting = futures::stream::iter([Ok(path.clone())]).boxed();
        let deleted: Vec<Path> =
            faulty.delete_stream(deleting).map(|deleted| deleted.unwrap()).collect().await;
        assert_eq!(deleted, [path]);
        assert_eq!(faulty.list(None).collect::<Vec<_>>().await.len(), 0);
    }
}
