// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: Cloud Storage over gRPC (doc-34, board 16531): every request of a `gs://` bucket, its
//! objects' and its fast WAL's appends, as `google.storage.v2.Storage` calls, through stubs
//! `madsim-tonic-build` generated (`gcs_proto`). Under madsim the same client runs on the
//! simulated network, against the simulated GCS ([`crate::gcs_server`]).
//!
//! It is an [`ObjectStore`] and a [`PaginatedListStore`], as `object_store`'s backends are, which
//! [`crate::object_bucket::ObjectBucket`] holds as it holds theirs, and it appends at an offset
//! ([`Gcs::append`], doc-29).
//!
//! Its channel's tasks (the channel's worker, its connection's, each request body's) run on a
//! runtime of its own ([`Io`]), which lives as long as it does: never on a caller's, which may end
//! before the bucket does.
//!
//! What `object_store`'s HTTP client gives the other backends it gives too: a connection opened
//! within [`Client::connect`], and a request that moves no message for [`Client::stall`] failed
//! ([`Gcs::moving`]); the bucket's clock heard from its answers ([`Gcs::hear`]); OAuth credentials
//! found as `object_store` finds them for GCS, `GOOGLE_*` ([`credentials`]). It retries nothing
//! itself: the bucket's helpers retry what failed (doc-7, decision 3), and a failure here is never
//! hidden by a retry of its own (so a tracked delete's ambiguity is the failure the caller sees,
//! review 479 #3029).
//!
//! A bucket is regional or zonal ([`Layout`]): a zonal (Rapid Storage) bucket takes writes only as
//! appendable objects, and its objects not yet finalized may not have their size in `GetObject`'s
//! or `ListObjects`' answers, so on it heads and reads go through `BidiReadObject`, the reads
//! Google made for appendable objects ([`read`]), and every write is appendable ([`write`]).
//!
//! An object's version is its generation, its entity tag too ([`meta`]): the one number each
//! precondition of Cloud Storage's names. Its generation 0 is no object's: a write on condition of
//! it creates one ([`write::Mode`]).

mod read;
mod write;

use crate::client::Client;
use crate::clock::Served;
use futures::stream::BoxStream;
use futures::{StreamExt as _, TryStreamExt as _};
use gcs_proto::google::storage::v2;
use object_store::list::{PaginatedListOptions, PaginatedListResult, PaginatedListStore};
use object_store::path::Path;
use object_store::{
    CopyMode, CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta,
    ObjectStore, PutMultipartOptions, PutOptions, PutPayload, PutResult,
};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tonic::metadata::{AsciiMetadataValue, MetadataMap};
use tonic::transport::{Channel, Endpoint};
use v2::storage_client::StorageClient;

/// Where Cloud Storage's gRPC API is, which `object_store`'s JSON client called its base URL: the
/// same host, which a bucket's `.origin` names (board 16098).
pub(crate) const ENDPOINT: &str = "https://storage.googleapis.com";

/// What its errors name as their store.
const STORE: &str = "GCS";

/// How many times a redirected read or write is made again.
const REDIRECTS: usize = 3;

fn crc32c(bytes: &[u8]) -> u32 {
    crc_fast::checksum(crc_fast::CrcAlgorithm::Crc32Iscsi, bytes) as u32
}

fn stalled(stall: std::time::Duration) -> object_store::Error {
    object_store::Error::Generic { store: STORE, source: Box::new(crate::client::Stalled(stall)) }
}

/// The option that says whether a bucket is zonal, in place of asking Cloud Storage
/// (`GetBucket`, which a credential of objects alone may not be allowed): `true` or `false`.
pub(crate) const ZONAL_OPTION: &str = "google_zonal";

/// The most bytes one message of a write carries: `google.storage.v2.ServiceConstants`'
/// `MAX_WRITE_CHUNK_BYTES`.
pub(crate) const MAX_WRITE_CHUNK: usize = 2 << 20;

/// How many deletes [`Gcs`] has in flight at once for a stream of them.
const DELETES_AT_ONCE: usize = 16;

/// The most objects and prefixes a page of `ListObjects` holds: Cloud Storage's own bound.
const LIST_PAGE: usize = 1000;

/// A bucket's layout: how Cloud Storage keeps its objects, and so which calls reach them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// A regional, dual- or multi-region bucket: objects written whole, read by `ReadObject`.
    Regional,
    /// A zonal bucket of Rapid Storage: every object appendable, written by `BidiWriteObject` in
    /// appendable mode and read by `BidiReadObject`.
    Zonal,
}

impl Layout {
    /// The layout `bucket` says: zonal if it is in one zone of Rapid Storage.
    fn of(bucket: &v2::Bucket) -> Self {
        let zonal = bucket.location_type.eq_ignore_ascii_case("zone")
            || bucket.storage_class.eq_ignore_ascii_case("RAPID");
        if zonal { Layout::Zonal } else { Layout::Regional }
    }
}

/// How a [`Gcs`] is set up: what [`crate::object_bucket`] reads from a `gs://` URL and its options.
pub(crate) struct Config {
    /// The bucket's name: a `gs://` URL's host.
    pub name: String,
    /// Where its gRPC API is: `https://HOST[:PORT]`, or `http://HOST:PORT` for a server of plain
    /// text (an emulator's, the simulation's).
    pub endpoint: String,
    /// What its calls are authorized by: none, for a server that asks none.
    pub credentials: Option<object_store::gcp::GcpCredentialProvider>,
    /// Its layout if the options say it ([`ZONAL_OPTION`]); else asked of Cloud Storage once.
    pub layout: Option<Layout>,
    /// Whether an `http://` endpoint may be called (`allow_http`), as `object_store`'s client
    /// called none without it: credentials never go over plain text unasked.
    pub allow_http: bool,
    pub client: Client,
    pub clock: Arc<Served>,
}

/// A bucket of Cloud Storage, reached over gRPC ([`self`]).
pub(crate) struct Gcs {
    inner: Arc<Inner>,
}

struct Inner {
    /// Its name, as a `gs://` URL names it.
    name: String,
    /// Its resource name, `projects/_/buckets/NAME`, as each call names it.
    bucket: String,
    /// `x-goog-request-params` of its calls: the bucket they route by.
    routing: AsciiMetadataValue,
    /// That of its appendable writes, which say they are.
    routing_appendable: AsciiMetadataValue,
    /// The channel its calls go over, connected by its first call and again after a connection
    /// is lost, by tasks of its runtime's.
    channel: Channel,
    /// Its runtime, held for as long as its channel is.
    #[cfg(not(madsim))]
    _io: Io,
    credentials: Option<object_store::gcp::GcpCredentialProvider>,
    layout: tokio::sync::OnceCell<Layout>,
    stall: Duration,
    clock: Arc<Served>,
    endpoint: String,
}

/// The runtime a [`Gcs`]'s channel runs on: its own, for as long as it lives. A channel's tasks
/// are spawned on a runtime and die with it, the channel then refusing every call ("Service was
/// not ready"), for good: on a caller's runtime they would die with whatever runtime made the
/// bucket's first call, which may be one made for that call alone (board 17608: a format gates'
/// load, on a runtime of a thread of its own, left every later call of the bucket failing).
///
/// Under madsim the simulated network's channel spawns no task: it needs none.
#[cfg(not(madsim))]
struct Io(Option<tokio::runtime::Runtime>);

#[cfg(not(madsim))]
impl Io {
    /// Its threads: one for its connection's task, which moves every call's bytes, and one for
    /// the tasks that feed requests' bodies to it, and resolve its endpoint's name.
    const THREADS: usize = 2;

    fn new() -> std::io::Result<(Self, Spawner)> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(Self::THREADS)
            .max_blocking_threads(Self::THREADS)
            .thread_name("cladefs-gcs")
            .enable_all()
            .build()?;
        let spawner = Spawner(runtime.handle().clone());
        Ok((Self(Some(runtime)), spawner))
    }
}

#[cfg(not(madsim))]
impl Drop for Io {
    fn drop(&mut self) {
        // Its bucket's last holder may let go of it in an async task, where a runtime may not
        // wait for its threads: they stop by themselves.
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// What spawns a channel's tasks on [`Io`]'s runtime, whichever runtime asks.
#[cfg(not(madsim))]
#[derive(Clone)]
struct Spawner(tokio::runtime::Handle);

#[cfg(not(madsim))]
impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for Spawner {
    fn execute(&self, task: F) {
        drop(self.0.spawn(task)); // Detached: the channel hears of its end, not its handle.
    }
}

impl std::fmt::Debug for Gcs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

impl std::fmt::Display for Gcs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Gcs({} at {})", self.inner.name, self.inner.endpoint)
    }
}

impl Gcs {
    /// The bucket `config` names. Its connection opens with its first call, on its own runtime
    /// ([`Io`]).
    pub(crate) fn new(config: Config) -> object_store::Result<Self> {
        let Config { name, endpoint, credentials, layout, allow_http, client, clock } = config;
        let generic =
            |why: String| object_store::Error::Generic { store: STORE, source: why.into() };
        if name.is_empty() {
            return Err(generic("a gs:// URL names its bucket as its host".to_owned()));
        }
        // An endpoint is a scheme and an authority: its calls' paths are the API's own
        // (`/google.storage.v2.Storage/...`), which a path of the endpoint's would not prefix,
        // two endpoints differing only in theirs reaching one place (review 784 #4678).
        let parsed =
            url::Url::parse(&endpoint).map_err(|err| generic(format!("{endpoint}: {err}")))?;
        if !matches!(parsed.path(), "" | "/")
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(generic(format!(
                "{endpoint}: a gRPC endpoint is a scheme and an authority alone, no path"
            )));
        }
        match parsed.scheme() {
            "https" => {}
            "http" if allow_http => {}
            "http" => {
                return Err(generic(format!(
                    "{endpoint}: an endpoint of plain text, without allow_http=true"
                )));
            }
            _ => return Err(generic(format!("{endpoint}: an endpoint is https:// or http://"))),
        }
        #[cfg_attr(madsim, allow(unused_mut))]
        let mut channel = Endpoint::from_shared(endpoint.clone())
            .map_err(|err| generic(format!("{endpoint}: {err}")))?
            .connect_timeout(client.connect)
            .tcp_nodelay(true)
            // A host's uploads share one connection: windows of a link's bandwidth-delay product,
            // not HTTP/2's 64 KiB, which would hold each stream to a few MB a second.
            .initial_stream_window_size(16 << 20)
            .initial_connection_window_size(64 << 20)
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_while_idle(true);
        // TLS, but on the simulated network, which carries none (doc-24).
        #[cfg(not(madsim))]
        if parsed.scheme() == "https" {
            let host = parsed.host_str().ok_or_else(|| generic(format!("{endpoint}: no host")))?;
            let tls =
                tonic::transport::ClientTlsConfig::new().with_native_roots().domain_name(host);
            channel =
                channel.tls_config(tls).map_err(|err| generic(format!("{endpoint}: {err}")))?;
        }
        let bucket = format!("projects/_/buckets/{name}");
        let encoded: String = url::form_urlencoded::byte_serialize(bucket.as_bytes()).collect();
        let routing = format!("bucket={encoded}");
        let parse = |value: String| {
            AsciiMetadataValue::try_from(value.as_str())
                .map_err(|err| generic(format!("{name}: {err}")))
        };
        #[cfg(not(madsim))]
        let (io, spawner) =
            Io::new().map_err(|err| generic(format!("{name}: its runtime: {err}")))?;
        #[cfg(not(madsim))]
        let channel = channel.executor(spawner);
        let inner = Inner {
            routing: parse(routing.clone())?,
            routing_appendable: parse(format!("appendable=true&{routing}"))?,
            name,
            bucket,
            channel: channel.connect_lazy(),
            #[cfg(not(madsim))]
            _io: io,
            credentials,
            layout: match layout {
                Some(layout) => tokio::sync::OnceCell::new_with(Some(layout)),
                None => tokio::sync::OnceCell::new(),
            },
            stall: client.stall,
            clock,
            endpoint,
        };
        Ok(Self { inner: Arc::new(inner) })
    }

    fn client(&self) -> StorageClient<Channel> {
        // Messages of up to a write's chunk, and a read's, with room for their fields.
        StorageClient::new(self.inner.channel.clone())
            .max_decoding_message_size(MAX_WRITE_CHUNK * 2)
            .max_encoding_message_size(MAX_WRITE_CHUNK * 2)
    }

    /// Its layout: as its options said, or as Cloud Storage says, asked once.
    async fn layout(&self) -> object_store::Result<Layout> {
        let asked = self.inner.layout.get_or_try_init(|| async {
            let request =
                v2::GetBucketRequest { name: self.inner.bucket.clone(), ..Default::default() };
            let request = self.request(request, false).await?;
            let bucket = self.moving(self.client().get_bucket(request)).await?.map_err(
                |status| match status.code() {
                    tonic::Code::PermissionDenied => object_store::Error::PermissionDenied {
                        path: self.inner.name.clone(),
                        source: format!(
                            "asking whether gs://{} is zonal ({status}): say so with \
                             {ZONAL_OPTION}=true or false",
                            self.inner.name
                        )
                        .into(),
                    },
                    _ => failed(status, &Path::default()),
                },
            )?;
            self.hear(bucket.metadata());
            Ok::<_, object_store::Error>(Layout::of(bucket.get_ref()))
        });
        asked.await.copied()
    }

    /// `message` as a call of this bucket's: routed by it, and authorized as its credentials say;
    /// as an appendable write's, if `appendable`.
    async fn request<T>(
        &self,
        message: T,
        appendable: bool,
    ) -> object_store::Result<tonic::Request<T>> {
        let mut request = tonic::Request::new(message);
        let metadata = request.metadata_mut();
        let routing = match appendable {
            true => &self.inner.routing_appendable,
            false => &self.inner.routing,
        };
        metadata.insert("x-goog-request-params", routing.clone());
        if let Some(credentials) = &self.inner.credentials {
            let credential = credentials.get_credential().await?;
            let bearer = AsciiMetadataValue::try_from(format!("Bearer {}", credential.bearer))
                .map_err(|err| object_store::Error::Unauthenticated {
                    path: self.inner.name.clone(),
                    source: format!("an OAuth token no header can carry: {err}").into(),
                })?;
            metadata.insert("authorization", bearer);
        }
        Ok(request)
    }

    /// Routes `request` by `routing_token` too, as a redirect named it (`x-goog-request-params`,
    /// "with key `routing_token` and this string verbatim").
    fn routed<T>(
        &self,
        request: &mut tonic::Request<T>,
        appendable: bool,
        routing_token: Option<&str>,
    ) -> object_store::Result<()> {
        let Some(token) = routing_token else { return Ok(()) };
        let routing = match appendable {
            true => &self.inner.routing_appendable,
            false => &self.inner.routing,
        };
        let encoded: String = url::form_urlencoded::byte_serialize(token.as_bytes()).collect();
        let value = format!("{}&routing_token={encoded}", routing.to_str().unwrap_or_default());
        let value = AsciiMetadataValue::try_from(value.as_str())
            .map_err(|err| object_store::Error::Generic { store: STORE, source: Box::new(err) })?;
        request.metadata_mut().insert("x-goog-request-params", value);
        Ok(())
    }

    /// What `call` answers, if it answers within [`Client::stall`]: a call, or a step of a stream,
    /// which moves no message for that long has stalled, and fails, as a request of
    /// `object_store`'s whose bytes stop moving does ([`crate::client`]).
    async fn moving<T>(&self, call: impl Future<Output = T>) -> object_store::Result<T> {
        tokio::time::timeout(self.inner.stall, call).await.map_err(|_| stalled(self.inner.stall))
    }

    /// Hears an answer's date, if it has one, as the bucket's clock ([`Served`], board 8467).
    fn hear(&self, metadata: &MetadataMap) {
        if let Some(date) = metadata.get("date") {
            self.inner.clock.heard(date.as_bytes(), std::time::Instant::now());
        }
    }

    /// Hears the time an object was written at, as Cloud Storage dated it in an answer to its
    /// write: the bucket's time when the write was answered, at least, more precisely than a
    /// response's date, which gRPC answers may not carry.
    fn hear_written(&self, object: &v2::Object) {
        if let Some(ms) = object.update_time.as_ref().and_then(timestamp_ms) {
            self.inner.clock.heard_ms(ms, std::time::Instant::now());
        }
    }

    /// The object at `path`'s metadata, on `options`' conditions.
    async fn head(&self, path: &Path, options: &GetOptions) -> object_store::Result<v2::Object> {
        if self.layout().await? == Layout::Zonal {
            return read::bidi_head(self, path, options).await;
        }
        let conditions = read::Conditions::of(options)?;
        let request = v2::GetObjectRequest {
            bucket: self.inner.bucket.clone(),
            object: path.as_ref().to_owned(),
            generation: conditions.generation.unwrap_or(0),
            if_generation_match: conditions.generation_match,
            if_generation_not_match: conditions.generation_not_match,
            ..Default::default()
        };
        let request = self.request(request, false).await?;
        let answer = self.moving(self.client().get_object(request)).await?;
        let object = answer.map_err(|status| conditions.failed(status, path))?;
        self.hear(object.metadata());
        Ok(object.into_inner())
    }

    async fn delete_one(&self, path: Path) -> object_store::Result<Path> {
        self.delete_one_with_gen(path, None).await
    }

    async fn delete_one_with_gen(
        &self,
        path: Path,
        if_generation_match: Option<i64>,
    ) -> object_store::Result<Path> {
        let request = v2::DeleteObjectRequest {
            bucket: self.inner.bucket.clone(),
            object: path.as_ref().to_owned(),
            if_generation_match,
            ..Default::default()
        };
        let request = self.request(request, false).await?;
        let answer = self.moving(self.client().delete_object(request)).await?;
        let answer = answer.map_err(|status| failed(status, &path))?;
        self.hear(answer.metadata());
        Ok(path)
    }

    /// One page of objects and prefixes under `prefix`, a raw prefix of their names.
    async fn page(
        &self,
        prefix: &str,
        options: Page,
    ) -> object_store::Result<v2::ListObjectsResponse> {
        let request = v2::ListObjectsRequest {
            parent: self.inner.bucket.clone(),
            page_size: i32::try_from(options.max.min(LIST_PAGE)).unwrap_or(LIST_PAGE as i32),
            page_token: options.token.unwrap_or_default(),
            delimiter: options.delimiter.map(str::to_owned).unwrap_or_default(),
            prefix: prefix.to_owned(),
            lexicographic_start: options.start.unwrap_or_default(),
            ..Default::default()
        };
        let request = self.request(request, false).await?;
        let answer = self.moving(self.client().list_objects(request)).await?;
        let answer = answer.map_err(|status| failed(status, &Path::from(prefix)))?;
        self.hear(answer.metadata());
        // Its own staging area none of the bucket's keys (`write::STAGING`): a bucket listed
        // whole, its prefix "", never finds it, as a new bucket's formatting, which takes any
        // object for a bucket of an older build, must not (`gates::found`).
        let mut page = answer.into_inner();
        let staging = format!("{}/", write::STAGING);
        page.objects.retain(|object| !object.name.starts_with(&staging));
        page.prefixes.retain(|listed| *listed != staging);
        Ok(page)
    }

    /// Every page of a listing under `prefix`, by `delimiter` if any, from after `offset` if any:
    /// what [`ObjectStore::list`] and its kin list, in pages as they come.
    fn pages(
        &self,
        prefix: String,
        delimiter: Option<&'static str>,
        offset: Option<String>,
    ) -> BoxStream<'static, object_store::Result<v2::ListObjectsResponse>> {
        let this = Self { inner: self.inner.clone() };
        let start = offset.clone().map(|offset| format!("{offset}\0"));
        futures::stream::try_unfold(Some(None::<String>), move |token| {
            let (this, prefix, start) =
                (Self { inner: this.inner.clone() }, prefix.clone(), start.clone());
            async move {
                let Some(token) = token else { return Ok(None) };
                let page = Page { max: LIST_PAGE, token, delimiter, start };
                let listed = this.page(&prefix, page).await?;
                let next = Some(listed.next_page_token.clone()).filter(|next| !next.is_empty());
                Ok(Some((listed, next.map(Some))))
            }
        })
        .boxed()
    }
    /// Streams `size` bytes from `file` to `path` with atomic create-if-absent (`Mode::Create`)
    /// and pre-finalize `expected_sha256` verification (board 15908, review 861 #5034/#5035/#5037).
    pub(crate) async fn put_file_create(
        &self,
        path: &Path,
        file: Arc<host_fs::File>,
        size: u64,
        expected_sha256: [u8; 32],
    ) -> object_store::Result<PutResult> {
        let object = write::put_file_create(self, path, file, size, expected_sha256).await?;
        let generation = Some(object.generation.to_string());
        Ok(PutResult {
            e_tag: generation.clone(),
            version: generation,
            extensions: Default::default(),
        })
    }
}

/// A page of a listing asked for.
struct Page {
    max: usize,
    token: Option<String>,
    delimiter: Option<&'static str>,
    /// The least name it holds, if any.
    start: Option<String>,
}

/// `path`'s prefix as a listing names it: with its delimiter, as `object_store` lists under a path.
fn under(prefix: Option<&Path>) -> String {
    match prefix {
        Some(prefix) if !prefix.as_ref().is_empty() => format!("{}/", prefix.as_ref()),
        _ => String::new(),
    }
}

/// An object's metadata as `object_store` says it, at `path`: its version and entity tag its
/// generation ([`self`]).
pub(crate) fn meta(object: &v2::Object) -> object_store::Result<ObjectMeta> {
    let location = Path::parse(&object.name).map_err(|err| object_store::Error::Generic {
        store: STORE,
        source: format!("an object named {:?}: {err}", object.name).into(),
    })?;
    let size = u64::try_from(object.size).map_err(|_| object_store::Error::Generic {
        store: STORE,
        source: format!("{}: a size of {}", object.name, object.size).into(),
    })?;
    let modified = object.update_time.as_ref().or(object.create_time.as_ref());
    let last_modified = modified
        .and_then(|time| chrono::DateTime::from_timestamp(time.seconds, time.nanos.max(0) as u32))
        .unwrap_or_default();
    let generation = Some(object.generation.to_string());
    Ok(ObjectMeta { location, last_modified, size, e_tag: generation.clone(), version: generation })
}

/// A timestamp in milliseconds since the Unix epoch: none before it.
fn timestamp_ms(time: &prost_types::Timestamp) -> Option<u64> {
    let seconds = u64::try_from(time.seconds).ok()?; // None: before the epoch, which says nothing.
    let millis = u64::try_from(time.nanos).ok()? / 1_000_000; // None: no time, as above.
    seconds.checked_mul(1000)?.checked_add(millis)
}

/// The generation a version names: its `version`, or its entity tag, both the generation
/// ([`meta`]), quoted or not. A version naming none names no object's.
fn generation_of(version: Option<&str>) -> Option<i64> {
    // None: a version that is no number names no generation, which its callers say what of.
    version.map(|version| version.trim_matches('"')).and_then(|version| version.parse().ok())
}

/// An aborted call's redirect, if its details contain the requested message.
fn redirected<T: prost::Message + Default>(status: &tonic::Status, name: &str) -> Option<T> {
    use prost::Message as _;
    if status.code() != tonic::Code::Aborted {
        return None;
    }
    // None: details no `google.rpc.Status` holds carry no detail, as a status of none says.
    let details = gcs_proto::google::rpc::Status::decode(status.details()).ok()?;
    let suffix = format!("/{name}");
    details
        .details
        .iter()
        .filter(|any| any.type_url.ends_with(&suffix))
        // A detail of the type named that doesn't decode is none of it: the next, if any.
        .find_map(|any| T::decode(any.value.as_slice()).ok())
}

/// What a call's failure means to `object_store`'s callers, at `path`.
pub(crate) fn failed(status: tonic::Status, path: &Path) -> object_store::Error {
    use tonic::Code;
    let path = path.to_string();
    let code = status.code();
    let source: Box<dyn std::error::Error + Send + Sync> = Box::new(status);
    match code {
        Code::NotFound => object_store::Error::NotFound { path, source },
        Code::AlreadyExists => object_store::Error::AlreadyExists { path, source },
        // A generation's precondition failed: `if_generation_match` or its kin.
        Code::FailedPrecondition => object_store::Error::Precondition { path, source },
        Code::PermissionDenied => object_store::Error::PermissionDenied { path, source },
        Code::Unauthenticated => object_store::Error::Unauthenticated { path, source },
        Code::Unimplemented => object_store::Error::NotSupported { source },
        // Unavailable, ResourceExhausted (a key written again within its second, `429`), Aborted,
        // DeadlineExceeded, Internal and the rest: what the bucket's helpers retry.
        _ => object_store::Error::Generic { store: STORE, source },
    }
}

#[async_trait::async_trait]
impl ObjectStore for Gcs {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        let mode = write::Mode::of(&opts.mode)?;
        let object = write::put(self, location, payload, mode).await?;
        let generation = Some(object.generation.to_string());
        Ok(PutResult {
            e_tag: generation.clone(),
            version: generation,
            extensions: Default::default(),
        })
    }

    async fn put_multipart_opts(
        &self,
        _location: &Path,
        _opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        // Cells write each object whole, in one call: nothing asks for a multipart upload.
        Err(object_store::Error::NotImplemented {
            operation: "put_multipart_opts".to_owned(),
            implementer: STORE.to_owned(),
        })
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        read::get(self, location, options).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Path>>,
    ) -> BoxStream<'static, object_store::Result<Path>> {
        let this = Self { inner: self.inner.clone() };
        locations
            .map(move |path| {
                let this = Self { inner: this.inner.clone() };
                async move { this.delete_one(path?).await }
            })
            .buffered(DELETES_AT_ONCE)
            .boxed()
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.pages(under(prefix), None, None)
            .map_ok(|page| {
                futures::stream::iter(page.objects.into_iter().map(|object| meta(&object)))
            })
            .try_flatten()
            .boxed()
    }

    fn list_with_offset(
        &self,
        prefix: Option<&Path>,
        offset: &Path,
    ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.pages(under(prefix), None, Some(offset.as_ref().to_owned()))
            .map_ok(|page| {
                futures::stream::iter(page.objects.into_iter().map(|object| meta(&object)))
            })
            .try_flatten()
            .boxed()
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        let mut pages = self.pages(under(prefix), Some("/"), None);
        let mut listed = ListResult {
            common_prefixes: Vec::new(),
            objects: Vec::new(),
            extensions: Default::default(),
        };
        while let Some(page) = pages.try_next().await? {
            listed.objects.extend(page.objects.iter().map(meta).collect::<Result<Vec<_>, _>>()?);
            listed.common_prefixes.extend(
                page.prefixes
                    .iter()
                    .map(|prefix| common_prefix(prefix))
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }
        Ok(listed)
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        // Cloud Storage copies by rewriting, which a zonal bucket refuses ("Object rewrites",
        // Rapid Storage's incompatibilities): cells copy nothing.
        let mut token = String::new();
        loop {
            let request = v2::RewriteObjectRequest {
                destination_name: to.as_ref().to_owned(),
                destination_bucket: self.inner.bucket.clone(),
                source_bucket: self.inner.bucket.clone(),
                source_object: from.as_ref().to_owned(),
                rewrite_token: std::mem::take(&mut token),
                if_generation_match: matches!(options.mode, CopyMode::Create).then_some(0),
                ..Default::default()
            };
            let request = self.request(request, false).await?;
            let answer = self.moving(self.client().rewrite_object(request)).await?;
            let answer = answer.map_err(|status| match (status.code(), &options.mode) {
                (tonic::Code::FailedPrecondition, CopyMode::Create) => {
                    object_store::Error::AlreadyExists {
                        path: to.to_string(),
                        source: Box::new(status),
                    }
                }
                _ => failed(status, from),
            })?;
            self.hear(answer.metadata());
            let answer = answer.into_inner();
            if answer.done {
                return Ok(());
            }
            token = answer.rewrite_token;
        }
    }
}

/// A listing's prefix as `object_store` says it: a path, without the delimiter it ends in.
fn common_prefix(prefix: &str) -> object_store::Result<Path> {
    // Parsed as an object's name is (`meta`): Cloud Storage's name of it as it is, never escaped
    // again (review 792 #4736).
    let name = prefix.strip_suffix('/').unwrap_or(prefix);
    Path::parse(name).map_err(|err| object_store::Error::Generic {
        store: STORE,
        source: format!("a prefix named {prefix:?}: {err}").into(),
    })
}

#[async_trait::async_trait]
impl PaginatedListStore for Gcs {
    async fn list_paginated(
        &self,
        prefix: Option<&str>,
        opts: PaginatedListOptions,
    ) -> object_store::Result<PaginatedListResult> {
        let page = Page {
            max: opts.max_keys.unwrap_or(LIST_PAGE),
            token: opts.page_token,
            delimiter: match opts.delimiter.as_deref() {
                None => None,
                Some("/") => Some("/"),
                Some(other) => {
                    return Err(object_store::Error::NotSupported {
                        source: format!("listing by delimiter {other:?}: cells list by `/` alone")
                            .into(),
                    });
                }
            },
            // The first name after `offset`: the least name greater than it.
            start: opts.offset.map(|offset| format!("{offset}\0")),
        };
        let listed = self.page(prefix.unwrap_or(""), page).await?;
        let objects = listed.objects.iter().map(meta).collect::<Result<Vec<_>, _>>()?;
        let common_prefixes =
            listed.prefixes.iter().map(|prefix| common_prefix(prefix)).collect::<Result<_, _>>()?;
        let page_token = Some(listed.next_page_token).filter(|token| !token.is_empty());
        let result = ListResult { common_prefixes, objects, extensions: Default::default() };
        Ok(PaginatedListResult { result, page_token })
    }
}

/// The layout `options` say a bucket has ([`ZONAL_OPTION`]), if they say: the last saying wins,
/// as a later option replaces an earlier one.
pub(crate) fn layout_option<V: AsRef<str>>(
    options: &[(String, V)],
) -> object_store::Result<Option<Layout>> {
    let said = options.iter().rev().find(|(key, _)| key.eq_ignore_ascii_case(ZONAL_OPTION));
    let Some((_, value)) = said else { return Ok(None) };
    match value.as_ref().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "y" => Ok(Some(Layout::Zonal)),
        "0" | "false" | "off" | "no" | "n" => Ok(Some(Layout::Regional)),
        other => Err(object_store::Error::Generic {
            store: STORE,
            source: format!("{ZONAL_OPTION}={other:?}: true or false").into(),
        }),
    }
}
