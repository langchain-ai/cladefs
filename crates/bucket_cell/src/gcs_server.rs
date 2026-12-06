// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: Cloud Storage in memory, over gRPC (doc-34, board 16530): a `google.storage.v2.Storage`
//! server of the calls `crate::gcs` makes, for its tests and the madsim world's, where it is a
//! node of its own on the simulated network ([`GcsServer::serve`]); outside madsim, on a port of
//! 127.0.0.1 ([`GcsServer::start`]). It serves buckets regional and zonal ([`Layout`]).
//!
//! What it does, as Cloud Storage documents it (`docs/research/gcs-grpc.md`):
//!
//! - Objects have generations, increasing, in microseconds; a write's or a delete's or a read's
//!   `if_generation_match` failing is `FAILED_PRECONDITION` (0: no object there); a read's
//!   `if_generation_not_match` failing is `ABORTED`, as the JSON API's `304` is in the testbench.
//! - A zonal bucket takes `BidiWriteObject` in appendable mode alone, a regional one none in it.
//!   An appendable object is there from its stream's first message, and grows as its data comes,
//!   each message persisted as it arrives (Cloud Storage persists "periodically even when
//!   `flush` is not set"), until it is finalized. An append opens on the object's generation
//!   (`NOT_FOUND` for another), and its first message must be at the object's length
//!   (`OUT_OF_RANGE` otherwise, the testbench's code: Google names none); a finalized object takes
//!   none (`FAILED_PRECONDITION`). A stream opened on an object takes it over: the stream that had
//!   it fails at its next message (`ABORTED`).
//! - `GetObject` and `ListObjects` say an unfinalized appendable object's size as of its
//!   flush before last, not as of now: Google says its size there "will grow in real-time ...
//!   anticipate a minimal delay", and Go's client has it not populated at all. `BidiReadObject`
//!   says its length as of the read, which `crate::gcs` relies on (doc-34).
//! - A write of an object within [`GcsServer::space_writes`]' time (a second, by default) of its
//!   last is `RESOURCE_EXHAUSTED`: "Maximum rate of writes to the same object name: One write per
//!   second". Appends are not writes of it here (Google says nothing of them).
//! - `ListObjects` pages objects and prefixes together, in the order of their names, from an
//!   opaque token, and from `lexicographic_start`.
//! - Copies (`RewriteObject`) of a regional bucket's objects; a zonal bucket refuses them.
//! - Moves (`MoveObject`) of a finalized object, atomically, on the source's generation and the
//!   destination's preconditions: the destination a generation of its own (Google doesn't say
//!   whether a move keeps the source's).
//!
//! Departures, each a model's choice where Google is silent: write handles, redirects and
//! read handles are never given or taken (`crate::gcs` sends no handle); a message's data is
//! persisted whole or not at all.
//!
//! Each call, and each flush or finish of a write, goes through a [`Gate`] if it has one: the
//! madsim world's, which orders and fails them as a seed says, a call failed after it landed
//! (`UNAVAILABLE`) its write made all the same.

use crate::faults::{Fate, Gate};
pub use crate::gcs::Layout;
use futures::StreamExt as _;
use gcs_proto::google::storage::v2;
use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tonic::{Request, Response, Status, Streaming};
use v2::storage_server::{Storage, StorageServer};

/// The service of `state`'s calls, its messages as large as a write's chunk and their fields: a
/// macro, as the simulation's server type has a generic tonic's has not, which no one signature
/// names.
macro_rules! storage_server {
    ($state:expr) => {
        StorageServer::new(Service($state.clone()))
            .max_decoding_message_size(crate::gcs::MAX_WRITE_CHUNK * 2)
            .max_encoding_message_size(crate::gcs::MAX_WRITE_CHUNK * 2)
    };
}

/// The bucket its tests serve, by default.
pub const BUCKET: &str = "cladefs";

/// A Cloud Storage server in memory ([`self`]).
pub struct GcsServer {
    state: Arc<State>,
    endpoint: Mutex<Option<String>>,
}

#[derive(Default)]
struct State {
    buckets: Mutex<BTreeMap<String, Bucket>>,
    /// What orders and fails each bucket's calls, if anything does.
    gates: Mutex<HashMap<String, Arc<Gate>>>,
    rewrite_every: Mutex<Duration>,
    /// The last write stream opened: each its own number, which an object's writer is.
    streams: AtomicU64,
    /// The last generation given.
    generation: Mutex<i64>,
    requests: Mutex<BTreeMap<&'static str, u64>>,
}

struct Bucket {
    layout: Layout,
    objects: BTreeMap<String, Stored>,
    /// When each object was last written, which its next write must be [`State::rewrite_every`]
    /// after.
    written: HashMap<String, tokio::time::Instant>,
}

#[derive(Clone, Debug)]
struct Stored {
    generation: i64,
    data: Vec<u8>,
    appendable: bool,
    finalized: Option<SystemTime>,
    created: SystemTime,
    updated: SystemTime,
    /// The write stream that has it, an appendable object not finalized.
    writer: u64,
    /// Its size as `GetObject` and `ListObjects` say it: as of its flush before last.
    reported: usize,
    /// Its length at its last flush.
    flushed: usize,
}

impl GcsServer {
    /// A server of `buckets`, serving none of their calls until it is started.
    pub fn new(buckets: &[(&str, Layout)]) -> Self {
        let state = State {
            rewrite_every: Mutex::new(crate::object_bucket::GCS_REWRITE_EVERY),
            ..State::default()
        };
        let mut held = state.buckets.lock().unwrap();
        for (name, layout) in buckets {
            let bucket =
                Bucket { layout: *layout, objects: BTreeMap::new(), written: HashMap::new() };
            held.insert((*name).to_owned(), bucket);
        }
        drop(held);
        Self { state: Arc::new(state), endpoint: Mutex::new(None) }
    }

    /// A server of `buckets` on 127.0.0.1, for as long as the runtime it started on runs.
    #[cfg(not(madsim))]
    pub fn start(buckets: &[(&str, Layout)]) -> Self {
        let server = Self::new(buckets);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port of 127.0.0.1");
        listener.set_nonblocking(true).expect("a listener not blocking");
        let address = listener.local_addr().expect("its address");
        let listener = tokio::net::TcpListener::from_std(listener).expect("a listener of tokio's");
        let incoming = tonic::transport::server::TcpIncoming::from(listener);
        let service = storage_server!(server.state);
        tokio::spawn(async move {
            let served = tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(incoming);
            if let Err(err) = served.await {
                log::warn!("cladefs: the GCS server in memory stopped: {err}");
            }
        });
        *server.endpoint.lock().unwrap() = Some(format!("http://{address}"));
        server
    }

    /// Has it serve at `address`, a node's of the simulation, once that node runs
    /// [`GcsServer::serving`]: where its buckets are reached from then on.
    #[cfg(madsim)]
    pub fn at(&self, address: std::net::SocketAddr) {
        *self.endpoint.lock().unwrap() = Some(format!("http://{address}"));
    }

    /// What serves its calls where [`GcsServer::at`] says, for as long as its node runs: the node's
    /// init, each time it starts.
    #[cfg(madsim)]
    pub fn serving(&self) -> impl std::future::Future<Output = ()> + Send + use<> {
        let endpoint = self.endpoint();
        let address: std::net::SocketAddr =
            endpoint.trim_start_matches("http://").parse().expect("a server's address");
        let service = storage_server!(self.state);
        async move {
            let served = tonic::transport::Server::builder().add_service(service).serve(address);
            if let Err(err) = served.await {
                log::warn!("cladefs: the simulated GCS at {address} stopped: {err}");
            }
        }
    }

    /// Where it serves: `http://ADDRESS`, once it does.
    pub fn endpoint(&self) -> String {
        self.endpoint.lock().unwrap().clone().expect("a GCS server serving")
    }

    /// The options a `gs://` bucket reaches it by ([`crate::object_bucket::reach`]): its endpoint,
    /// and no credentials.
    pub fn options(&self) -> Vec<(String, String)> {
        vec![
            ("google_base_url".to_owned(), self.endpoint()),
            ("google_skip_signature".to_owned(), "true".to_owned()),
            ("allow_http".to_owned(), "true".to_owned()),
        ]
    }

    /// Its bucket `name`, under `prefix`, as a host reaches it: by its `gs://` URL, through
    /// [`crate::object_bucket::reach`] and the gRPC client, over the network.
    pub fn reached(&self, name: &str, prefix: &str) -> crate::object_bucket::ObjectBucket {
        let url = format!("gs://{name}/{prefix}");
        let reached =
            crate::object_bucket::reach(&url, self.options(), &crate::client::Client::DEFAULT)
                .unwrap_or_else(|err| panic!("{url}: {err}"));
        crate::object_bucket::ObjectBucket::reached(reached)
    }

    /// [`GcsServer::reached`], shared.
    pub fn bucket(&self, name: &str, prefix: &str) -> Arc<crate::object_bucket::ObjectBucket> {
        Arc::new(self.reached(name, prefix))
    }

    /// Has bucket `name`'s calls ordered and failed by `gate` from now on.
    pub fn gate(&self, name: &str, gate: Arc<Gate>) {
        self.state.gates.lock().unwrap().insert(name.to_owned(), gate);
    }

    /// Has a write of an object refused within `every` of its last: zero refuses none.
    pub fn space_writes(&self, every: Duration) {
        *self.state.rewrite_every.lock().unwrap() = every;
    }

    /// How many calls of each kind it served.
    pub fn requests(&self) -> BTreeMap<&'static str, u64> {
        self.state.requests.lock().unwrap().clone()
    }

    /// The bytes of each object of bucket `name`, by name.
    pub fn objects(&self, name: &str) -> BTreeMap<String, Vec<u8>> {
        let buckets = self.state.buckets.lock().unwrap();
        let bucket = buckets.get(name).unwrap_or_else(|| panic!("no bucket {name}"));
        bucket.objects.iter().map(|(key, stored)| (key.clone(), stored.data.clone())).collect()
    }
}

/// The service of a [`GcsServer`]'s calls.
pub struct Service(Arc<State>);

/// `resource`'s bucket name: `projects/_/buckets/NAME`'s `NAME`.
fn bucket_name(resource: &str) -> Result<&str, Status> {
    resource
        .strip_prefix("projects/_/buckets/")
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Status::invalid_argument(format!("a bucket named {resource:?}")))
}

fn ts(time: SystemTime) -> prost_types::Timestamp {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    prost_types::Timestamp { seconds: since.as_secs() as i64, nanos: since.subsec_nanos() as i32 }
}

fn crc32c(bytes: &[u8]) -> u32 {
    crc_fast::checksum(crc_fast::CrcAlgorithm::Crc32Iscsi, bytes) as u32
}

impl Stored {
    /// Whether it is of `generation`, the one a call asks for (0: the live one's): a generation
    /// not live is none it holds (review 792 #4734).
    fn of_generation(&self, generation: i64, name: &str) -> Result<(), Status> {
        match generation == 0 || generation == self.generation {
            true => Ok(()),
            false => Err(Status::not_found(format!("{name} of generation {generation}"))),
        }
    }

    /// It as an answer says it, of bucket `bucket`, named `name`: its size its length, if
    /// `exact`; else as `GetObject` says it ([`Stored::reported`]).
    fn object(&self, bucket: &str, name: &str, exact: bool) -> v2::Object {
        let size = match exact || self.finalized.is_some() || !self.appendable {
            true => self.data.len(),
            false => self.reported,
        };
        v2::Object {
            name: name.to_owned(),
            bucket: format!("projects/_/buckets/{bucket}"),
            etag: self.generation.to_string(),
            generation: self.generation,
            metageneration: 1,
            storage_class: if self.appendable { "RAPID" } else { "STANDARD" }.to_owned(),
            size: size as i64,
            create_time: Some(ts(self.created)),
            update_time: Some(ts(self.updated)),
            finalize_time: self.finalized.map(ts),
            checksums: Some(v2::ObjectChecksums {
                crc32c: Some(crc32c(&self.data)),
                md5_hash: Default::default(),
            }),
            ..Default::default()
        }
    }

    /// Whether it meets a call's generation preconditions: `Err` a failed one's status.
    fn meets(
        &self,
        generation_match: Option<i64>,
        generation_not_match: Option<i64>,
    ) -> Result<(), Status> {
        if generation_match.is_some_and(|generation| generation != self.generation) {
            return Err(Status::failed_precondition("if_generation_match"));
        }
        if generation_not_match == Some(self.generation) {
            return Err(Status::aborted("if_generation_not_match: not modified"));
        }
        Ok(())
    }
}

/// Whether no object meets a call's generation preconditions: one asking a generation fails.
fn absent_meets(generation_match: Option<i64>) -> Result<(), Status> {
    match generation_match {
        Some(0) | None => Ok(()),
        Some(_) => Err(Status::failed_precondition("if_generation_match: no object")),
    }
}

impl State {
    fn count(&self, call: &'static str) {
        *self.requests.lock().unwrap().entry(call).or_default() += 1;
    }

    /// Waits as bucket `name`'s gate has a call wait, then fails it or doesn't: what is done after
    /// it lands.
    async fn admit(&self, name: &str) -> Result<Fate, Status> {
        let gate = self.gates.lock().unwrap().get(name).cloned();
        match gate {
            None => Ok(Fate::Answered),
            Some(gate) => gate.request().await.map_err(|err| Status::unavailable(err.to_string())),
        }
    }

    fn generation(&self) -> i64 {
        let now =
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_micros() as i64;
        let mut last = self.generation.lock().unwrap();
        *last = now.max(*last + 1);
        *last
    }

    /// Notes a write of `name` in `bucket` now, refused if its last was within
    /// [`GcsServer::space_writes`]' time.
    fn spaced(&self, bucket: &mut Bucket, name: &str) -> Result<(), Status> {
        let every = *self.rewrite_every.lock().unwrap();
        let now = tokio::time::Instant::now();
        if let Some(last) = bucket.written.get(name)
            && !every.is_zero()
            && now.duration_since(*last) < every
        {
            return Err(Status::resource_exhausted(
                "The object exceeded the rate limit for object mutation operations (create, update, \
                 and delete)",
            ));
        }
        bucket.written.insert(name.to_owned(), now);
        Ok(())
    }

    fn with_bucket<T>(
        &self,
        name: &str,
        f: impl FnOnce(&mut Bucket) -> Result<T, Status>,
    ) -> Result<T, Status> {
        let mut buckets = self.buckets.lock().unwrap();
        let bucket =
            buckets.get_mut(name).ok_or_else(|| Status::not_found(format!("no bucket {name}")))?;
        f(bucket)
    }
}

/// `result`, or, a call failed after it landed, its failure.
fn fated<T>(fate: Fate, result: Result<T, Status>) -> Result<T, Status> {
    match (fate, result) {
        (Fate::FailedAfter, Ok(_)) => Err(Status::unavailable("landed, then failed")),
        (_, result) => result,
    }
}

/// The range of an object of `len` bytes a read from `offset` of `limit` bytes holds: a negative
/// offset counts back from its end, a limit of 0 reads to it.
fn range(len: usize, offset: i64, limit: i64) -> Result<std::ops::Range<usize>, Status> {
    if limit < 0 {
        return Err(Status::out_of_range("a negative read limit"));
    }
    let start = match offset {
        offset if offset < 0 => len.saturating_sub(offset.unsigned_abs() as usize),
        offset => offset as usize,
    };
    if start > len {
        return Err(Status::out_of_range(format!("a read from {start} of {len} bytes")));
    }
    let end = match limit {
        0 => len,
        limit => start.saturating_add(limit as usize).min(len),
    };
    Ok(start..end)
}

type Answers<T> = Pin<Box<dyn futures::Stream<Item = Result<T, Status>> + Send + 'static>>;

/// What a call it doesn't serve is answered.
fn unserved(call: &str) -> Status {
    Status::unimplemented(format!("{call}: not served in memory"))
}

#[tonic::async_trait]
impl Storage for Service {
    type ReadObjectStream = Answers<v2::ReadObjectResponse>;
    type BidiReadObjectStream = Answers<v2::BidiReadObjectResponse>;
    type BidiWriteObjectStream = Answers<v2::BidiWriteObjectResponse>;

    async fn delete_bucket(
        &self,
        _: Request<v2::DeleteBucketRequest>,
    ) -> Result<Response<()>, Status> {
        Err(unserved("delete_bucket"))
    }

    async fn create_bucket(
        &self,
        _: Request<v2::CreateBucketRequest>,
    ) -> Result<Response<v2::Bucket>, Status> {
        Err(unserved("create_bucket"))
    }

    async fn list_buckets(
        &self,
        _: Request<v2::ListBucketsRequest>,
    ) -> Result<Response<v2::ListBucketsResponse>, Status> {
        Err(unserved("list_buckets"))
    }

    async fn lock_bucket_retention_policy(
        &self,
        _: Request<v2::LockBucketRetentionPolicyRequest>,
    ) -> Result<Response<v2::Bucket>, Status> {
        Err(unserved("lock_bucket_retention_policy"))
    }

    async fn get_iam_policy(
        &self,
        _: Request<gcs_proto::google::iam::v1::GetIamPolicyRequest>,
    ) -> Result<Response<gcs_proto::google::iam::v1::Policy>, Status> {
        Err(unserved("get_iam_policy"))
    }

    async fn set_iam_policy(
        &self,
        _: Request<gcs_proto::google::iam::v1::SetIamPolicyRequest>,
    ) -> Result<Response<gcs_proto::google::iam::v1::Policy>, Status> {
        Err(unserved("set_iam_policy"))
    }

    async fn test_iam_permissions(
        &self,
        _: Request<gcs_proto::google::iam::v1::TestIamPermissionsRequest>,
    ) -> Result<Response<gcs_proto::google::iam::v1::TestIamPermissionsResponse>, Status> {
        Err(unserved("test_iam_permissions"))
    }

    async fn update_bucket(
        &self,
        _: Request<v2::UpdateBucketRequest>,
    ) -> Result<Response<v2::Bucket>, Status> {
        Err(unserved("update_bucket"))
    }

    async fn compose_object(
        &self,
        _: Request<v2::ComposeObjectRequest>,
    ) -> Result<Response<v2::Object>, Status> {
        Err(unserved("compose_object"))
    }

    async fn restore_object(
        &self,
        _: Request<v2::RestoreObjectRequest>,
    ) -> Result<Response<v2::Object>, Status> {
        Err(unserved("restore_object"))
    }

    async fn cancel_resumable_write(
        &self,
        _: Request<v2::CancelResumableWriteRequest>,
    ) -> Result<Response<v2::CancelResumableWriteResponse>, Status> {
        Err(unserved("cancel_resumable_write"))
    }

    async fn update_object(
        &self,
        _: Request<v2::UpdateObjectRequest>,
    ) -> Result<Response<v2::Object>, Status> {
        Err(unserved("update_object"))
    }

    async fn start_resumable_write(
        &self,
        _: Request<v2::StartResumableWriteRequest>,
    ) -> Result<Response<v2::StartResumableWriteResponse>, Status> {
        Err(unserved("start_resumable_write"))
    }

    async fn query_write_status(
        &self,
        _: Request<v2::QueryWriteStatusRequest>,
    ) -> Result<Response<v2::QueryWriteStatusResponse>, Status> {
        Err(unserved("query_write_status"))
    }

    async fn move_object(
        &self,
        request: Request<v2::MoveObjectRequest>,
    ) -> Result<Response<v2::Object>, Status> {
        self.0.count("MoveObject");
        let request = request.into_inner();
        let name = bucket_name(&request.bucket)?;
        let fate = self.0.admit(name).await?;
        let generation = self.0.generation();
        let moved = self.0.with_bucket(name, |bucket| {
            let source = (bucket.objects.get(&request.source_object))
                .ok_or_else(|| Status::not_found(request.source_object.clone()))?;
            if request.if_source_generation_match.is_some_and(|of| of != source.generation) {
                return Err(Status::failed_precondition("if_source_generation_match"));
            }
            if source.appendable && source.finalized.is_none() {
                return Err(Status::failed_precondition("a move of an object not finalized"));
            }
            match bucket.objects.get(&request.destination_object) {
                Some(there) => {
                    there.meets(request.if_generation_match, request.if_generation_not_match)?
                }
                None => absent_meets(request.if_generation_match)?,
            }
            self.0.spaced(bucket, &request.destination_object)?;
            // Atomically: the source gone, the destination it, a generation of its own.
            let mut moved = bucket.objects.remove(&request.source_object).unwrap_or_else(|| {
                unreachable!("{} was there under the bucket's lock", request.source_object)
            });
            (moved.generation, moved.updated) = (generation, SystemTime::now());
            let object = moved.object(name, &request.destination_object, true);
            bucket.objects.insert(request.destination_object.clone(), moved);
            Ok(object)
        });
        fated(fate, moved).map(Response::new)
    }

    async fn write_object(
        &self,
        _: Request<Streaming<v2::WriteObjectRequest>>,
    ) -> Result<Response<v2::WriteObjectResponse>, Status> {
        Err(Status::unimplemented("write_object: cladefs writes by BidiWriteObject"))
    }

    async fn get_bucket(
        &self,
        request: Request<v2::GetBucketRequest>,
    ) -> Result<Response<v2::Bucket>, Status> {
        self.0.count("GetBucket");
        let request = request.into_inner();
        let name = bucket_name(&request.name)?;
        let layout = self.0.with_bucket(name, |bucket| Ok(bucket.layout))?;
        let (location_type, storage_class) = match layout {
            Layout::Zonal => ("zone", "RAPID"),
            Layout::Regional => ("region", "STANDARD"),
        };
        Ok(Response::new(v2::Bucket {
            name: request.name.clone(),
            bucket_id: name.to_owned(),
            location_type: location_type.to_owned(),
            storage_class: storage_class.to_owned(),
            ..Default::default()
        }))
    }

    async fn get_object(
        &self,
        request: Request<v2::GetObjectRequest>,
    ) -> Result<Response<v2::Object>, Status> {
        self.0.count("GetObject");
        let request = request.into_inner();
        let name = bucket_name(&request.bucket)?;
        let fate = self.0.admit(name).await?;
        let object = self.0.with_bucket(name, |bucket| {
            let stored = bucket
                .objects
                .get(&request.object)
                .ok_or_else(|| Status::not_found(request.object.clone()))?;
            stored.of_generation(request.generation, &request.object)?;
            stored.meets(request.if_generation_match, request.if_generation_not_match)?;
            Ok(stored.object(name, &request.object, false))
        });
        fated(fate, object).map(Response::new)
    }

    async fn read_object(
        &self,
        request: Request<v2::ReadObjectRequest>,
    ) -> Result<Response<Self::ReadObjectStream>, Status> {
        self.0.count("ReadObject");
        let request = request.into_inner();
        let name = bucket_name(&request.bucket)?;
        let fate = self.0.admit(name).await?;
        let read = self.0.with_bucket(name, |bucket| {
            let stored = bucket
                .objects
                .get(&request.object)
                .ok_or_else(|| Status::not_found(request.object.clone()))?;
            stored.of_generation(request.generation, &request.object)?;
            stored.meets(request.if_generation_match, request.if_generation_not_match)?;
            let held = range(stored.data.len(), request.read_offset, request.read_limit)?;
            let content_range = v2::ContentRange {
                start: held.start as i64,
                end: held.end as i64,
                complete_length: stored.data.len() as i64,
            };
            Ok((
                stored.object(name, &request.object, false),
                content_range,
                stored.data[held].to_vec(),
            ))
        });
        let (object, content_range, data) = fated(fate, read)?;
        let mut answers = Vec::new();
        let mut chunks = data.chunks(crate::gcs::MAX_WRITE_CHUNK).peekable();
        let mut first = v2::ReadObjectResponse {
            metadata: Some(object),
            content_range: Some(content_range),
            ..Default::default()
        };
        if let Some(chunk) = chunks.next() {
            first.checksummed_data = Some(checksummed(chunk));
        }
        answers.push(Ok(first));
        answers.extend(chunks.map(|chunk| {
            Ok(v2::ReadObjectResponse {
                checksummed_data: Some(checksummed(chunk)),
                ..Default::default()
            })
        }));
        Ok(Response::new(futures::stream::iter(answers).boxed()))
    }

    async fn bidi_read_object(
        &self,
        request: Request<Streaming<v2::BidiReadObjectRequest>>,
    ) -> Result<Response<Self::BidiReadObjectStream>, Status> {
        self.0.count("BidiReadObject");
        let state = self.0.clone();
        let mut requests = request.into_inner();
        let (mut answering, answers) = futures::channel::mpsc::channel(4);
        tokio::spawn(async move {
            let answered = bidi_read(&state, &mut requests, &mut answering).await;
            if let Err(status) = answered {
                let _ = futures::SinkExt::send(&mut answering, Err(status)).await;
            }
        });
        Ok(Response::new(answers.boxed()))
    }

    async fn bidi_write_object(
        &self,
        request: Request<Streaming<v2::BidiWriteObjectRequest>>,
    ) -> Result<Response<Self::BidiWriteObjectStream>, Status> {
        self.0.count("BidiWriteObject");
        let state = self.0.clone();
        let mut requests = request.into_inner();
        let (mut answering, answers) = futures::channel::mpsc::channel(4);
        tokio::spawn(async move {
            let stream = state.streams.fetch_add(1, Ordering::Relaxed) + 1;
            let written = bidi_write(&state, stream, &mut requests, &mut answering).await;
            if let Err(status) = written {
                let _ = futures::SinkExt::send(&mut answering, Err(status)).await;
            }
        });
        Ok(Response::new(answers.boxed()))
    }

    async fn delete_object(
        &self,
        request: Request<v2::DeleteObjectRequest>,
    ) -> Result<Response<()>, Status> {
        self.0.count("DeleteObject");
        let request = request.into_inner();
        let name = bucket_name(&request.bucket)?;
        let fate = self.0.admit(name).await?;
        let deleted = self.0.with_bucket(name, |bucket| {
            let stored = bucket
                .objects
                .get(&request.object)
                .ok_or_else(|| Status::not_found(request.object.clone()))?;
            stored.meets(request.if_generation_match, request.if_generation_not_match)?;
            bucket.objects.remove(&request.object);
            Ok(())
        });
        fated(fate, deleted).map(Response::new)
    }

    async fn list_objects(
        &self,
        request: Request<v2::ListObjectsRequest>,
    ) -> Result<Response<v2::ListObjectsResponse>, Status> {
        self.0.count("ListObjects");
        let request = request.into_inner();
        let name = bucket_name(&request.parent)?;
        let fate = self.0.admit(name).await?;
        let listed = self.0.with_bucket(name, |bucket| Ok(list(name, bucket, &request)));
        fated(fate, listed).map(Response::new)
    }

    async fn rewrite_object(
        &self,
        request: Request<v2::RewriteObjectRequest>,
    ) -> Result<Response<v2::RewriteResponse>, Status> {
        self.0.count("RewriteObject");
        let request = request.into_inner();
        let name = bucket_name(&request.source_bucket)?;
        let fate = self.0.admit(name).await?;
        if request.destination_bucket != request.source_bucket {
            return Err(Status::unimplemented("a copy across buckets: not served in memory"));
        }
        let generation = self.0.generation();
        let copied = self.0.with_bucket(name, |bucket| {
            if bucket.layout == Layout::Zonal {
                return Err(Status::invalid_argument(
                    "Object rewrites are not supported in zonal buckets",
                ));
            }
            let source = bucket
                .objects
                .get(&request.source_object)
                .ok_or_else(|| Status::not_found(request.source_object.clone()))?;
            let mut copy = source.clone();
            match bucket.objects.get(&request.destination_name) {
                Some(there) => {
                    there.meets(request.if_generation_match, request.if_generation_not_match)?
                }
                None => absent_meets(request.if_generation_match)?,
            }
            self.0.spaced(bucket, &request.destination_name)?;
            let now = SystemTime::now();
            (copy.generation, copy.created, copy.updated) = (generation, now, now);
            let object = copy.object(name, &request.destination_name, true);
            bucket.objects.insert(request.destination_name.clone(), copy);
            Ok(v2::RewriteResponse {
                total_bytes_rewritten: object.size,
                object_size: object.size,
                done: true,
                resource: Some(object),
                ..Default::default()
            })
        });
        fated(fate, copied).map(Response::new)
    }
}

fn checksummed(chunk: &[u8]) -> v2::ChecksummedData {
    v2::ChecksummedData {
        // Copied: it outlives the bucket's lock its object's bytes are held under.
        content: bytes::Bytes::from(chunk.to_vec()),
        crc32c: Some(crc32c(chunk)),
    }
}

/// A page of `bucket`'s objects and prefixes as `request` asks: in the order of their names, from
/// after its token (the last name or prefix of the page before) and from its
/// `lexicographic_start`; prefixes by its delimiter, each once.
fn list(name: &str, bucket: &Bucket, request: &v2::ListObjectsRequest) -> v2::ListObjectsResponse {
    let max = match request.page_size {
        size if size <= 0 => 1000,
        size => (size as usize).min(1000),
    };
    let delimiter = (!request.delimiter.is_empty()).then_some(request.delimiter.as_str());
    let after = (!request.page_token.is_empty()).then_some(request.page_token.as_str());
    let mut answer = v2::ListObjectsResponse::default();
    let mut items = 0;
    let mut last_prefix: Option<String> = None;
    let start = request.lexicographic_start.as_str().max(request.prefix.as_str());
    for (key, stored) in bucket
        .objects
        .range::<str, _>((std::ops::Bound::Included(start), std::ops::Bound::Unbounded))
    {
        if !key.starts_with(&request.prefix) {
            break;
        }
        // Past the page before's last: a name after it, not under it if it was a prefix.
        if let Some(after) = after
            && (key.as_str() <= after || (after.ends_with('/') && key.starts_with(after)))
        {
            continue;
        }
        let rest = &key[request.prefix.len()..];
        let item = match delimiter
            .and_then(|delimiter| rest.find(delimiter).map(|at| at + delimiter.len()))
        {
            Some(end) => {
                let prefix = format!("{}{}", request.prefix, &rest[..end]);
                if last_prefix.as_deref() == Some(prefix.as_str()) {
                    continue;
                }
                last_prefix = Some(prefix.clone());
                Err(prefix)
            }
            None => Ok((key, stored)),
        };
        if items == max {
            answer.next_page_token = match (answer.prefixes.last(), answer.objects.last()) {
                (Some(prefix), Some(object)) => prefix.clone().max(object.name.clone()),
                (Some(prefix), None) => prefix.clone(),
                (None, Some(object)) => object.name.clone(),
                (None, None) => String::new(),
            };
            break;
        }
        items += 1;
        match item {
            Ok((key, stored)) => answer.objects.push(stored.object(name, key, false)),
            Err(prefix) => answer.prefixes.push(prefix),
        }
    }
    answer
}

/// Serves a `BidiReadObject`: its first request's object, and the ranges it and each request after
/// asks, until its requests end.
async fn bidi_read(
    state: &State,
    requests: &mut Streaming<v2::BidiReadObjectRequest>,
    answering: &mut futures::channel::mpsc::Sender<Result<v2::BidiReadObjectResponse, Status>>,
) -> Result<(), Status> {
    let Some(first) = requests.message().await? else { return Ok(()) };
    let spec = first
        .read_object_spec
        .ok_or_else(|| Status::invalid_argument("a read without its object"))?;
    if spec.read_handle.is_some() || spec.routing_token.is_some() {
        return Err(Status::unimplemented("read handles and routing tokens: not served in memory"));
    }
    let name = bucket_name(&spec.bucket)?.to_owned();
    let fate = state.admit(&name).await?;
    let read = |ranges: &[v2::ReadRange], first: bool| {
        state.with_bucket(&name, |bucket| {
            let stored = bucket
                .objects
                .get(&spec.object)
                .ok_or_else(|| Status::not_found(spec.object.clone()))?;
            if first {
                stored.meets(spec.if_generation_match, spec.if_generation_not_match)?;
            }
            if spec.generation != 0 && spec.generation != stored.generation {
                return Err(Status::not_found(format!(
                    "{} of generation {}",
                    spec.object, spec.generation
                )));
            }
            let mut answers = Vec::new();
            let mut answer = v2::BidiReadObjectResponse {
                metadata: first.then(|| stored.object(&name, &spec.object, true)),
                ..Default::default()
            };
            for asked in ranges {
                let held = range(stored.data.len(), asked.read_offset, asked.read_length)?;
                let data = &stored.data[held.clone()];
                let mut chunks: Vec<&[u8]> = data.chunks(crate::gcs::MAX_WRITE_CHUNK).collect();
                if chunks.is_empty() {
                    chunks.push(&[]);
                }
                let mut at = held.start;
                let count = chunks.len();
                for (index, chunk) in chunks.into_iter().enumerate() {
                    answer.object_data_ranges.push(v2::ObjectRangeData {
                        checksummed_data: Some(checksummed(chunk)),
                        read_range: Some(v2::ReadRange {
                            read_offset: at as i64,
                            read_length: chunk.len() as i64,
                            read_id: asked.read_id,
                        }),
                        range_end: index + 1 == count,
                    });
                    at += chunk.len();
                    answers.push(std::mem::take(&mut answer));
                }
            }
            if answers.is_empty() {
                answers.push(answer);
            }
            Ok(answers)
        })
    };
    let answers = fated(fate, read(&first.read_ranges, true))?;
    for answer in answers {
        futures::SinkExt::send(answering, Ok(answer))
            .await
            .map_err(|_| Status::cancelled("its reader gone"))?;
    }
    while let Some(more) = requests.message().await? {
        for answer in read(&more.read_ranges, false)? {
            futures::SinkExt::send(answering, Ok(answer))
                .await
                .map_err(|_| Status::cancelled("its reader gone"))?;
        }
    }
    Ok(())
}

/// What a write stream writes: a regional bucket's object, held until it finishes; or an
/// appendable object, in the bucket as it goes.
enum Writing {
    Whole { spec: v2::WriteObjectSpec, data: Vec<u8> },
    Appendable { object: String },
}

/// Serves a `BidiWriteObject`, stream `stream`.
async fn bidi_write(
    state: &State,
    stream: u64,
    requests: &mut Streaming<v2::BidiWriteObjectRequest>,
    answering: &mut futures::channel::mpsc::Sender<Result<v2::BidiWriteObjectResponse, Status>>,
) -> Result<(), Status> {
    let Some(first) = requests.message().await? else { return Ok(()) };
    let (name, mut writing) = match &first.first_message {
        Some(v2::bidi_write_object_request::FirstMessage::WriteObjectSpec(spec)) => {
            let resource = spec
                .resource
                .as_ref()
                .ok_or_else(|| Status::invalid_argument("a write without its object"))?;
            let name = bucket_name(&resource.bucket)?.to_owned();
            let layout = state.with_bucket(&name, |bucket| Ok(bucket.layout))?;
            match (layout, spec.appendable == Some(true)) {
                (Layout::Zonal, false) => {
                    return Err(Status::invalid_argument(
                        "a zonal bucket takes appendable objects alone",
                    ));
                }
                (Layout::Regional, true) => {
                    return Err(Status::invalid_argument(
                        "appendable objects are a zonal bucket's",
                    ));
                }
                (Layout::Regional, false) => {
                    state.with_bucket(&name, |bucket| {
                        match bucket.objects.get(&resource.name) {
                            Some(there) => {
                                there.meets(spec.if_generation_match, spec.if_generation_not_match)
                            }
                            None => absent_meets(spec.if_generation_match),
                        }
                    })?;
                    (name, Writing::Whole { spec: spec.clone(), data: Vec::new() })
                }
                (Layout::Zonal, true) => {
                    // There from its first message: created now, on its preconditions.
                    let fate = state.admit(&name).await?;
                    let generation = state.generation();
                    let created = state.with_bucket(&name, |bucket| {
                        match bucket.objects.get(&resource.name) {
                            Some(there) => there
                                .meets(spec.if_generation_match, spec.if_generation_not_match)?,
                            None => absent_meets(spec.if_generation_match)?,
                        }
                        state.spaced(bucket, &resource.name)?;
                        let now = SystemTime::now();
                        let stored = Stored {
                            generation,
                            data: Vec::new(),
                            appendable: true,
                            finalized: None,
                            created: now,
                            updated: now,
                            writer: stream,
                            reported: 0,
                            flushed: 0,
                        };
                        bucket.objects.insert(resource.name.clone(), stored);
                        Ok(())
                    });
                    fated(fate, created)?;
                    (name, Writing::Appendable { object: resource.name.clone() })
                }
            }
        }
        Some(v2::bidi_write_object_request::FirstMessage::AppendObjectSpec(spec)) => {
            if spec.write_handle.is_some() || spec.routing_token.is_some() {
                return Err(Status::unimplemented(
                    "write handles and routing tokens: not served in memory",
                ));
            }
            let name = bucket_name(&spec.bucket)?.to_owned();
            let fate = state.admit(&name).await?;
            let taken = state.with_bucket(&name, |bucket| {
                let stored = bucket
                    .objects
                    .get_mut(&spec.object)
                    .ok_or_else(|| Status::not_found(spec.object.clone()))?;
                if stored.generation != spec.generation || !stored.appendable {
                    return Err(Status::not_found(format!(
                        "{} of generation {}",
                        spec.object, spec.generation
                    )));
                }
                if stored.finalized.is_some() {
                    return Err(Status::failed_precondition(
                        "Attempting to append to already-finalized object",
                    ));
                }
                // Taken over from whatever stream had it.
                stored.writer = stream;
                Ok(())
            });
            fated(fate, taken)?;
            (name, Writing::Appendable { object: spec.object.clone() })
        }
        Some(v2::bidi_write_object_request::FirstMessage::UploadId(_)) | None => {
            return Err(Status::unimplemented("resumable writes: not served in memory"));
        }
    };
    let mut answered_once = false;
    let mut message = Some(first);
    while let Some(request) = message.take() {
        let respond = request.flush || request.state_lookup || request.finish_write;
        // A flush or a finish lands as the gate lets it.
        let fate = match respond {
            true => state.admit(&name).await?,
            false => Fate::Answered,
        };
        let data = match request.data {
            Some(v2::bidi_write_object_request::Data::ChecksummedData(data)) => data,
            None => v2::ChecksummedData::default(),
        };
        if data.crc32c.is_some_and(|crc| crc != crc32c(&data.content)) {
            return Err(Status::invalid_argument("a message's crc32c mismatched"));
        }
        let answer = match &mut writing {
            Writing::Whole { spec, data: held } => {
                if request.write_offset != held.len() as i64 {
                    return Err(Status::out_of_range(format!(
                        "a write at {} of {} bytes",
                        request.write_offset,
                        held.len()
                    )));
                }
                held.extend_from_slice(&data.content);
                if !request.finish_write {
                    None
                } else {
                    let whole = request.object_checksums.as_ref().and_then(|sums| sums.crc32c);
                    if whole.is_some_and(|crc| crc != crc32c(held)) {
                        return Err(Status::invalid_argument("the object's crc32c mismatched"));
                    }
                    let resource = spec.resource.clone().unwrap_or_default();
                    let generation = state.generation();
                    let written = state.with_bucket(&name, |bucket| {
                        match bucket.objects.get(&resource.name) {
                            Some(there) => there
                                .meets(spec.if_generation_match, spec.if_generation_not_match)?,
                            None => absent_meets(spec.if_generation_match)?,
                        }
                        state.spaced(bucket, &resource.name)?;
                        let now = SystemTime::now();
                        let stored = Stored {
                            generation,
                            data: std::mem::take(held),
                            appendable: false,
                            finalized: Some(now),
                            created: now,
                            updated: now,
                            writer: 0,
                            reported: 0,
                            flushed: 0,
                        };
                        let object = stored.object(&name, &resource.name, true);
                        bucket.objects.insert(resource.name.clone(), stored);
                        Ok(object)
                    });
                    Some(v2::bidi_write_object_response::WriteStatus::Resource(fated(
                        fate, written,
                    )?))
                }
            }
            Writing::Appendable { object } => {
                let first_response = !answered_once;
                let written = state.with_bucket(&name, |bucket| {
                    let stored = bucket.objects.get_mut(object.as_str()).ok_or_else(|| Status::not_found(object.clone()))?;
                    if stored.writer != stream {
                        return Err(Status::aborted("the object's write stream was taken over by another"));
                    }
                    if stored.finalized.is_some() {
                        return Err(Status::failed_precondition("Attempting to append to already-finalized object"));
                    }
                    if request.write_offset != stored.data.len() as i64 {
                        return Err(Status::out_of_range(format!(
                            "Write request to appendable object at offset '{}', which does not match the \
                             object's current size '{}'",
                            request.write_offset,
                            stored.data.len()
                        )));
                    }
                    stored.data.extend_from_slice(&data.content);
                    stored.updated = SystemTime::now();
                    if request.flush || request.finish_write {
                        // As `GetObject` says it, as of the flush before.
                        stored.reported = stored.flushed;
                        stored.flushed = stored.data.len();
                    }
                    if request.finish_write {
                        let whole = request.object_checksums.as_ref().and_then(|sums| sums.crc32c);
                        if whole.is_some_and(|crc| crc != crc32c(&stored.data)) {
                            return Err(Status::invalid_argument("the object's crc32c mismatched"));
                        }
                        stored.finalized = Some(SystemTime::now());
                    }
                    let resource = request.finish_write || first_response;
                    Ok(match resource {
                        true => v2::bidi_write_object_response::WriteStatus::Resource(stored.object(&name, object, true)),
                        false => v2::bidi_write_object_response::WriteStatus::PersistedSize(stored.data.len() as i64),
                    })
                });
                match respond {
                    true => Some(fated(fate, written)?),
                    false => {
                        written?;
                        None
                    }
                }
            }
        };
        if let Some(status) = answer {
            answered_once = true;
            let answer =
                v2::BidiWriteObjectResponse { write_status: Some(status), ..Default::default() };
            futures::SinkExt::send(answering, Ok(answer))
                .await
                .map_err(|_| Status::cancelled("its writer gone"))?;
        }
        message = requests.message().await?;
    }
    Ok(())
}
