// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The CAS of hosts sharing a bucket, in one process (review 501): each host a [`Cas`] of its own
//! directory, their peers' calls answered by each other's handlers ([`Mesh`]), their bucket one in
//! memory that fails as a test says ([`Objects`]); on Linux, their disk failing as
//! `fault_injection` says. Each test reproduces a finding of review 501 or 509 and failed before its
//! fix; and every test checks that no task of a CAS ended, as a panic in one does ([`Node`]'s drop).

#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::format::{self, Table};
use super::peer::{CallError, Mesh, proto as peer_proto};
use super::*;
use bucket_cell::bucket::{Bucket as _, PutMode};
use object_store::list::{PaginatedListOptions, PaginatedListResult, PaginatedListStore};
use object_store::memory::InMemory;
use object_store::path::Path as ObjectPath;
use object_store::{
    CopyOptions, GetOptions, GetRange, GetResult, ListResult, MultipartUpload, ObjectMeta,
    ObjectStore, PutMultipartOptions, PutOptions, PutPayload, PutResult,
};
use std::path::PathBuf;
use tokio::task::JoinHandle;

/// A pack's interval long enough that none closes by it during a test.
const NEVER: Duration = Duration::from_secs(86_400);

/// How long a test waits for what the CAS does in the background.
const PATIENCE: Duration = Duration::from_secs(30);

/// A host's `[cas]` as tests start from: packs closed by flushes alone, manifests every second.
fn settings() -> Settings {
    Settings {
        prefix: "_cas/".to_owned(),
        disk: None,
        disk_bytes: 1 << 30,
        memory_bytes: 256 << 20,
        pack_bytes: 16 << 20,
        flush: NEVER,
        large_blob_bytes: 2 << 20,
        push_below_bytes: 64 << 10,
        index_entries: 1 << 20,
        manifest_every: Duration::from_secs(1),
        level: 3,
        action_patience: Duration::from_secs(600),
    }
}

/// `len` bytes of `seed`'s, which don't compress.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ seed.wrapping_mul(0x2545_f491_4f6c_dd1d);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn digest(blob: &[u8]) -> Digest {
    Digest { sha: format::sha256(blob), size: blob.len() as u64 }
}

/// Waits until `done` says so, [`PATIENCE`] at most: whether it did.
async fn eventually(mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        if Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

/// What the bucket does with a request of one kind under a prefix, [`Rule::times`] times.
#[derive(Clone)]
struct Rule {
    op: Op,
    under: String,
    times: u32,
    act: Act,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Put,
    Get,
    Head,
    List,
}

#[derive(Clone)]
enum Act {
    /// Failed, as a bucket out of service fails it: tried again by the bucket's callers.
    Fail,
    /// Refused, as a bucket refuses credentials it doesn't let in: never tried again by them.
    Refuse,
    /// A new object's put finds another object of its size there first, put just before.
    Collide,
    /// Held until the semaphore lets it go, the notify told as it is.
    Hold(Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>),
    /// Held until the semaphore lets it go, then returns a transient 503 bucket error.
    HoldFail(Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>),
    /// Held until the semaphore lets it go, persists the object into the bucket, and then returns
    /// a transient 503 error (simulating a lost PUT response after durable write; review 630 #3991).
    HoldPersistFail(Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>),
    /// Like `Hold`, but only matches a bounded range GET starting at the exact byte offset (used
    /// to pause payload verification right after suffix discovery; review 688 #4316).
    HoldAtOffset(u64, Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>),
}

/// The bucket's objects, in memory, as [`Rule`]s say.
#[derive(Debug)]
struct Objects {
    inner: Arc<InMemory>,
    rules: Mutex<Vec<Rule>>,
    /// Optional fixed ETag per key (simulating unversioned S3 content-hash ETags where restoring
    /// identical bytes yields the exact same ETag; review 769 #4620).
    pinned_etags: Mutex<HashMap<String, String>>,
    /// Optional `x-amz-version-id` returned ONLY on `HEAD`/`GET` while omitted on `LIST`
    /// (simulating versioned S3 `ListObjectsV2` vs `GET`/`HEAD`; review 769 #4618).
    get_versions: Mutex<HashMap<String, String>>,
    /// Count of `HEAD` requests seen by `get_opts` (for probe-budget tests; board 16551).
    head_count: AtomicU64,
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a rule of {}", self.under)
    }
}

impl std::fmt::Display for Objects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Objects")
    }
}

impl Objects {
    /// The act of the first rule of `op` under which `path` is, counted.
    fn act(&self, op: Op, path: &ObjectPath) -> Option<Act> {
        let mut rules = self.rules.lock().unwrap();
        let rule = rules.iter_mut().find(|rule| {
            rule.op == op && rule.times > 0 && path.as_ref().starts_with(&rule.under)
        })?;
        rule.times -= 1;
        Some(rule.act.clone())
    }

    /// Like [`Objects::act`], matching `Act::HoldAtOffset` only when `range` starts at that offset.
    fn act_get(&self, op: Op, path: &ObjectPath, range: &Option<GetRange>) -> Option<Act> {
        let mut rules = self.rules.lock().unwrap();
        let rule = rules.iter_mut().find(|rule| {
            if rule.op != op || rule.times == 0 || !path.as_ref().starts_with(&rule.under) {
                return false;
            }
            if let Act::HoldAtOffset(offset, _, _) = rule.act {
                return matches!(range, Some(GetRange::Bounded(r)) if r.start == offset);
            }
            true
        })?;
        rule.times -= 1;
        Some(rule.act.clone())
    }

    fn refusal() -> object_store::Error {
        let source = "Server returned non-2xx status code: 403 Forbidden".into();
        object_store::Error::PermissionDenied { path: String::new(), source }
    }

    fn failure() -> object_store::Error {
        let source = "HTTP status server error (503 Service Unavailable)".into();
        object_store::Error::Generic { store: "Objects", source }
    }

    fn rule(&self, op: Op, under: &str, times: u32, act: Act) {
        self.rules.lock().unwrap().push(Rule { op, under: under.to_owned(), times, act });
    }

    fn clear(&self) {
        self.rules.lock().unwrap().clear();
    }

    fn pin_etag(&self, key: &str, etag: &str) {
        self.pinned_etags.lock().unwrap().insert(key.to_owned(), etag.to_owned());
    }

    fn set_get_version(&self, key: &str, version: &str) {
        self.get_versions.lock().unwrap().insert(key.to_owned(), version.to_owned());
    }

    fn rewrite_list_meta(&self, meta: &mut ObjectMeta) {
        let key = meta.location.as_ref();
        if let Some(etag) = self.pinned_etags.lock().unwrap().get(key) {
            meta.e_tag = Some(etag.clone());
        }
    }
}

#[async_trait::async_trait]
impl ObjectStore for Objects {
    async fn put_opts(
        &self,
        location: &ObjectPath,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        match self.act(Op::Put, location) {
            Some(Act::Fail) => return Err(Self::failure()),
            Some(Act::Refuse) => return Err(Self::refusal()),
            Some(Act::Collide) if opts.mode == object_store::PutMode::Create => {
                let other = PutPayload::from(vec![0x5a; payload.content_length()]);
                self.inner.put_opts(location, other, PutOptions::default()).await?;
            }
            Some(Act::Hold(gate, held)) => {
                held.notify_one();
                gate.acquire().await.unwrap().forget();
            }
            Some(Act::HoldFail(gate, held)) => {
                held.notify_one();
                gate.acquire().await.unwrap().forget();
                return Err(Self::failure());
            }
            Some(Act::HoldPersistFail(gate, held)) => {
                held.notify_one();
                gate.acquire().await.unwrap().forget();
                let _ = self.inner.put_opts(location, payload, opts).await?;
                return Err(Self::failure());
            }
            _ => {}
        }
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &ObjectPath,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &ObjectPath,
        mut options: GetOptions,
    ) -> object_store::Result<GetResult> {
        let op = if options.head {
            self.head_count.fetch_add(1, Ordering::Relaxed);
            Op::Head
        } else {
            Op::Get
        };
        match self.act_get(op, location, &options.range) {
            Some(Act::Fail) => return Err(Self::failure()),
            Some(Act::Refuse) => return Err(Self::refusal()),
            Some(Act::Hold(gate, held) | Act::HoldAtOffset(_, gate, held)) => {
                held.notify_one();
                gate.acquire().await.unwrap().forget();
            }
            _ => {}
        }
        // A range of no bytes refused, as S3 refuses it (416), and as a bucket out of reach fails.
        if matches!(options.range, Some(GetRange::Suffix(0))) {
            return Err(Self::failure());
        }
        let pinned_etag = self.pinned_etags.lock().unwrap().get(location.as_ref()).cloned();
        let get_version = self.get_versions.lock().unwrap().get(location.as_ref()).cloned();
        if let Some(ref etag) = pinned_etag
            && let Some(want) = options.if_match.take()
            && want != *etag
        {
            return Err(object_store::Error::Precondition {
                path: location.to_string(),
                source: "pinned etag mismatch".into(),
            });
        }
        let mut res = self.inner.get_opts(location, options).await?;
        if let Some(etag) = pinned_etag {
            res.meta.e_tag = Some(etag);
        }
        if let Some(ver) = get_version {
            res.meta.version = Some(ver);
        }
        Ok(res)
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<'static, object_store::Result<ObjectPath>>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<ObjectPath>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&ObjectPath>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<ObjectMeta>> {
        let path = prefix.cloned().unwrap_or_default();
        match self.act(Op::List, &path) {
            Some(Act::Fail) => {
                return futures::stream::once(async { Err(Self::failure()) }).boxed();
            }
            Some(Act::Refuse) => {
                return futures::stream::once(async { Err(Self::refusal()) }).boxed();
            }
            _ => {}
        }
        let pinned = self.pinned_etags.lock().unwrap().clone();
        self.inner
            .list(prefix)
            .map(move |item| {
                item.map(|mut meta| {
                    if let Some(etag) = pinned.get(meta.location.as_ref()) {
                        meta.e_tag = Some(etag.clone());
                    }
                    meta
                })
            })
            .boxed()
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&ObjectPath>,
    ) -> object_store::Result<ListResult> {
        let path = prefix.cloned().unwrap_or_default();
        match self.act(Op::List, &path) {
            Some(Act::Fail) => return Err(Self::failure()),
            Some(Act::Refuse) => return Err(Self::refusal()),
            Some(Act::Hold(gate, held)) => {
                held.notify_one();
                gate.acquire().await.unwrap().forget();
            }
            _ => {}
        }
        let mut res = self.inner.list_with_delimiter(prefix).await?;
        for meta in &mut res.objects {
            self.rewrite_list_meta(meta);
        }
        Ok(res)
    }

    async fn copy_opts(
        &self,
        from: &ObjectPath,
        to: &ObjectPath,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

/// Mock cloud `PaginatedListStore` issuing reverse-ordered opaque continuation tokens
/// (`"opaque-tok-99999999"`, `"opaque-tok-99999998"`, ...) and rejecting ANY `page_token` that
/// was not issued by this store (such as a raw object key) with `403 PermissionDenied` (review 567
/// #3643).
#[derive(Debug)]
struct OpaquePages {
    objects: Arc<Objects>,
    tokens: Mutex<HashMap<(String, String), usize>>,
    seq: AtomicU64,
}

impl std::fmt::Display for OpaquePages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OpaquePages")
    }
}

#[async_trait::async_trait]
impl PaginatedListStore for OpaquePages {
    async fn list_paginated(
        &self,
        prefix: Option<&str>,
        opts: PaginatedListOptions,
    ) -> object_store::Result<PaginatedListResult> {
        let key_prefix = prefix.unwrap_or("").to_owned();
        let path = prefix.map(|p| ObjectPath::from(p.trim_end_matches('/')));
        let mut full = self.objects.list_with_delimiter(path.as_ref()).await?;
        full.common_prefixes.sort();
        full.objects.sort_by(|a, b| a.location.cmp(&b.location));
        let start = match opts.page_token {
            None => 0,
            Some(tok) => *self
                .tokens
                .lock()
                .unwrap()
                .get(&(key_prefix.clone(), tok))
                .ok_or_else(Objects::refusal)?,
        };
        let max = opts.max_keys.unwrap_or(1_000).max(1);
        let p_len = full.common_prefixes.len();
        let total = p_len + full.objects.len();
        let end = (start + max).min(total);
        let common_prefixes = if start < p_len {
            full.common_prefixes[start..end.min(p_len)].to_vec()
        } else {
            Vec::new()
        };
        let objects = if end > p_len {
            let o_start = start.saturating_sub(p_len);
            let o_end = end - p_len;
            full.objects[o_start..o_end].to_vec()
        } else {
            Vec::new()
        };
        let page_token = if end < total {
            let n = self.seq.fetch_add(1, Ordering::Relaxed);
            // Strictly decreasing lexically so any lexical ordering of page tokens fails!
            let tok = format!("opaque-tok-{:08}", 99_999_999u64.saturating_sub(n));
            self.tokens.lock().unwrap().insert((key_prefix, tok.clone()), end);
            Some(tok)
        } else {
            None
        };
        Ok(PaginatedListResult {
            result: ListResult { common_prefixes, objects, ..full },
            page_token,
        })
    }
}

/// What the hosts of a cluster share: who is among them, each host's CAS, the calls made.
#[derive(Default)]
struct Shared {
    members: Mutex<Vec<String>>,
    /// Monotonic topology generation bumped on every membership change so `FakeMesh` enforces
    /// ring-generation checks across multi-chunk batches (review 554 #3573).
    peer_gen: AtomicU64,
    hosts: Mutex<HashMap<String, Arc<Cas>>>,
    /// Each call of a peer's made, to whom, of what.
    calls: Mutex<Vec<(String, &'static str)>>,
    /// The hosts no call reaches, as a crashed host's.
    unreachable: Mutex<HashSet<String>>,
    /// What every `CasLocate` is answered, if anything: a hostile peer's answer.
    locate_answer: Mutex<Option<peer_proto::CasLocateResponse>>,
    /// Optional callback fired right before dispatching a peer call `(address, what)`.
    on_call: Mutex<Option<Box<dyn FnMut(&str, &'static str) + Send>>>,
    /// Optional one-shot hold gate `(what, gate, held)` for pausing a peer RPC mid-flight.
    hold_call: Mutex<Option<(&'static str, Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>)>>,
}

/// A host's peers, as its CAS asks them: the other hosts' handlers called directly.
struct FakeMesh {
    me: String,
    shared: Arc<Shared>,
}

impl FakeMesh {
    /// The CAS at `address`, a call of `what` noted, verifying the topology generation `peer_gen`
    /// still matches the active ring before dispatching (review 556 #3583).
    fn to_at(
        &self,
        address: &str,
        peer_gen: u64,
        what: &'static str,
    ) -> Result<Arc<Cas>, CallError> {
        if self.shared.peer_gen.load(Ordering::Acquire) != peer_gen {
            return Err(CallError::Removed);
        }
        self.shared.calls.lock().unwrap().push((address.to_owned(), what));
        if let Some(cb) = self.shared.on_call.lock().unwrap().as_mut() {
            cb(address, what);
        }
        if self.shared.unreachable.lock().unwrap().contains(address) {
            return Err(CallError::Transient(format!("{address}: unreachable")));
        }
        let hosts = self.shared.hosts.lock().unwrap();
        hosts
            .get(address)
            .cloned()
            .ok_or_else(|| CallError::Transient(format!("{address}: no such host")))
    }

    async fn maybe_hold(&self, what: &'static str) {
        let hold = {
            let mut slot = self.shared.hold_call.lock().unwrap();
            if slot.as_ref().is_some_and(|(w, _, _)| *w == what) { slot.take() } else { None }
        };
        if let Some((_, gate, held)) = hold {
            held.notify_one();
            gate.acquire().await.unwrap().forget();
        }
    }
}

fn said(status: Status) -> CallError {
    CallError::Transient(format!("{:?}: {}", status.code(), status.message()))
}

#[async_trait::async_trait]
impl Mesh for FakeMesh {
    fn members(&self) -> Option<(String, Vec<String>)> {
        (!self.me.is_empty())
            .then(|| (self.me.clone(), self.shared.members.lock().unwrap().clone()))
    }

    fn members_with_gen(&self) -> Option<(String, Vec<String>, u64)> {
        (!self.me.is_empty()).then(|| {
            let members = self.shared.members.lock().unwrap().clone();
            let peer_gen = self.shared.peer_gen.load(Ordering::Acquire);
            (self.me.clone(), members, peer_gen)
        })
    }

    fn asker(&self) -> Result<peer_proto::CasAsker, CallError> {
        Ok(peer_proto::CasAsker {
            bucket: "test".to_owned(),
            home: 0,
            root: 0,
            address: self.me.clone(),
            site: String::new(),
        })
    }

    async fn read(
        &self,
        address: &str,
        peer_gen: u64,
        request: peer_proto::CasReadRequest,
    ) -> Result<peer::MeshReadStream, CallError> {
        let cas = self.to_at(address, peer_gen, "read")?;
        let stream = peer::serve_read(&cas, request).await.map_err(said)?;
        Ok(Box::pin(stream.map(|item| item.map_err(said))))
    }

    async fn locate(
        &self,
        address: &str,
        peer_gen: u64,
        request: peer_proto::CasLocateRequest,
    ) -> Result<(peer_proto::CasLocateResponse, Option<u64>), CallError> {
        self.maybe_hold("locate").await;
        if let Some(answer) = self.shared.locate_answer.lock().unwrap().clone() {
            return Ok((answer, Some(0)));
        }
        peer::serve_locate(&*self.to_at(address, peer_gen, "locate")?, request)
            .map(|resp| (resp, Some(0)))
            .map_err(said)
    }

    async fn announce(
        &self,
        address: &str,
        peer_gen: u64,
        request: peer_proto::CasAnnounceRequest,
    ) -> Result<(), CallError> {
        self.maybe_hold("announce").await;
        peer::serve_announce(&*self.to_at(address, peer_gen, "announce")?, request)
            .map(drop)
            .map_err(said)
    }

    async fn get_action(
        &self,
        address: &str,
        peer_gen: u64,
        request: peer_proto::CasGetActionRequest,
    ) -> Result<peer_proto::CasGetActionResponse, CallError> {
        self.maybe_hold("get_action").await;
        peer::serve_get_action(&*self.to_at(address, peer_gen, "get_action")?, request)
            .map_err(said)
    }

    async fn put_action(
        &self,
        address: &str,
        peer_gen: u64,
        request: peer_proto::CasPutActionRequest,
    ) -> Result<(), CallError> {
        self.maybe_hold("put_action").await;
        peer::serve_put_action(&*self.to_at(address, peer_gen, "put_action")?, request)
            .map(drop)
            .map_err(said)
    }
}

/// Hosts sharing a bucket, each with a directory of its own.
struct Cluster {
    dir: tempfile::TempDir,
    objects: Arc<Objects>,
    bucket: Arc<ObjectBucket>,
    /// The bucket's objects as they are, no rule in their way: what a test looks at.
    raw: Arc<ObjectBucket>,
    host: Arc<bucket_cell::Host>,
    shared: Arc<Shared>,
}

/// A host's CAS, and its tasks: none of which may end while it lives, as a panic ends one.
struct Node {
    cas: Arc<Cas>,
    dir: PathBuf,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        let ended = self.tasks.iter().any(JoinHandle::is_finished);
        for task in &self.tasks {
            task.abort();
        }
        if !std::thread::panicking() {
            assert!(!ended, "a task of the CAS in {} ended", self.dir.display());
        }
    }
}

impl Cluster {
    fn new() -> Self {
        let _ = crate::logging::to_stderr();
        let inner = Arc::new(InMemory::new());
        let objects = Arc::new(Objects {
            inner: Arc::clone(&inner),
            rules: Mutex::default(),
            pinned_etags: Mutex::default(),
            get_versions: Mutex::default(),
            head_count: AtomicU64::new(0),
        });
        let bucket = Arc::new(ObjectBucket::new(Arc::clone(&objects) as _, ""));
        let raw = Arc::new(ObjectBucket::new(inner, ""));
        Self {
            dir: tempfile::tempdir().unwrap(),
            objects,
            bucket,
            raw,
            host: bucket_cell::Host::new(),
            shared: Arc::default(),
        }
    }

    fn new_opaque() -> Self {
        let _ = crate::logging::to_stderr();
        let inner = Arc::new(InMemory::new());
        let objects = Arc::new(Objects {
            inner: Arc::clone(&inner),
            rules: Mutex::default(),
            pinned_etags: Mutex::default(),
            get_versions: Mutex::default(),
            head_count: AtomicU64::new(0),
        });
        let pages = Arc::new(OpaquePages {
            objects: Arc::clone(&objects),
            tokens: Mutex::default(),
            seq: AtomicU64::new(0),
        });
        let bucket = Arc::new(ObjectBucket::paged(
            Arc::clone(&objects) as _,
            Some(pages as Arc<dyn PaginatedListStore>),
            "",
        ));
        let raw = Arc::new(ObjectBucket::new(inner, ""));
        Self {
            dir: tempfile::tempdir().unwrap(),
            objects,
            bucket,
            raw,
            host: bucket_cell::Host::new(),
            shared: Arc::default(),
        }
    }

    /// The peer address of host `name`.
    fn address(name: &str) -> String {
        format!("{name}:7000")
    }

    /// Has the hosts sharing the bucket be `names`.
    fn members(&self, names: &[&str]) {
        let mut members = self.shared.members.lock().unwrap();
        *members = names.iter().map(|name| Self::address(name)).collect();
        self.shared.peer_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// Host `name`'s CAS, as `settings` say, in its directory (its packs there kept from before):
    /// a peer of the others if `peer`. Its tasks running.
    fn node(&self, name: &str, settings: Settings, peer: bool) -> Node {
        let dir = self.dir.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let me = if peer { Self::address(name) } else { String::new() };
        let mesh = Arc::new(FakeMesh { me: me.clone(), shared: Arc::clone(&self.shared) });
        let (cas, tasks) = self.open(&dir, mesh, settings).unwrap();
        if peer {
            self.shared.hosts.lock().unwrap().insert(me, Arc::clone(&cas));
        }
        let Tasks { writing, uploading } = tasks;
        let tasks = vec![
            tokio::spawn(store::write(Arc::clone(&cas), writing)),
            tokio::spawn(upload::run(Arc::clone(&cas), uploading)),
            tokio::spawn(remote::keep_up(Arc::clone(&cas))),
        ];
        Node { cas, dir, tasks }
    }

    /// Host `name`'s CAS with custom origin bucket and memory backlog limits (boards 15950, 15952).
    fn node_with_limits(
        &self,
        name: &str,
        settings: Settings,
        peer: bool,
        origin_bucket: &str,
        writer_queue_bytes: u64,
        max_pending_action_bytes: u64,
        cache_fill_bytes: u64,
    ) -> Node {
        let dir = self.dir.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let me = if peer { Self::address(name) } else { String::new() };
        let mesh = Arc::new(FakeMesh { me: me.clone(), shared: Arc::clone(&self.shared) });
        let (cas, tasks) = self
            .open_with_origin_and_limits(
                &dir,
                mesh,
                settings,
                origin_bucket,
                writer_queue_bytes,
                max_pending_action_bytes,
                cache_fill_bytes,
            )
            .unwrap();
        if peer {
            self.shared.hosts.lock().unwrap().insert(me, Arc::clone(&cas));
        }
        let Tasks { writing, uploading } = tasks;
        let tasks = vec![
            tokio::spawn(store::write(Arc::clone(&cas), writing)),
            tokio::spawn(upload::run(Arc::clone(&cas), uploading)),
            tokio::spawn(remote::keep_up(Arc::clone(&cas))),
        ];
        Node { cas, dir, tasks }
    }

    /// A CAS of the packs in `dir`, as [`Cas::open`] opens it.
    fn open(
        &self,
        dir: &Path,
        mesh: Arc<dyn Mesh>,
        settings: Settings,
    ) -> std::io::Result<(Arc<Cas>, Tasks)> {
        let bucket = Arc::clone(&self.bucket);
        local_cell::upload::blocking(|| {
            let disk = HostDisk::of_on(&self.host, dir)?;
            Cas::open(
                mesh,
                settings,
                bucket,
                "memory:///test-bucket",
                None,
                &dir.join("cas"),
                disk,
                crate::run::Runtime::current(),
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn open_with_origin_and_limits(
        &self,
        dir: &Path,
        mesh: Arc<dyn Mesh>,
        settings: Settings,
        origin_bucket: &str,
        writer_queue_bytes: u64,
        max_pending_action_bytes: u64,
        cache_fill_bytes: u64,
    ) -> std::io::Result<(Arc<Cas>, Tasks)> {
        let bucket = Arc::clone(&self.bucket);
        let origin = origin_bucket.to_owned();
        local_cell::upload::blocking(|| {
            let disk = HostDisk::of_on(&self.host, dir)?;
            Cas::open_with_limits(
                mesh,
                settings,
                bucket,
                &origin,
                None,
                &dir.join("cas"),
                disk,
                crate::run::Runtime::current(),
                writer_queue_bytes,
                max_pending_action_bytes,
                cache_fill_bytes,
            )
        })
    }

    /// The keys of the bucket's objects under `prefix`.
    async fn keys(&self, prefix: &str) -> Vec<String> {
        let listed = self.raw.list(prefix).await.unwrap();
        listed.into_iter().map(|meta| meta.key).collect()
    }

    /// The object at `key`, as it is.
    async fn object(&self, key: &str) -> Vec<u8> {
        self.raw.get(key).await.unwrap().bytes.to_vec()
    }

    /// The tables of the packs in the bucket, by key: each read as a cold reader reads it.
    async fn tables(&self) -> BTreeMap<String, Result<Table, format::Corrupt>> {
        let mut tables = BTreeMap::new();
        for key in self.keys("_cas/packs/").await {
            let bytes = self.object(&key).await;
            tables.insert(key, Table::decode(&bytes, bytes.len() as u64));
        }
        tables
    }

    /// The blobs `blob`s are in the bucket's packs, each checked: by key, those whole.
    async fn packed(&self) -> BTreeMap<String, Vec<Sha>> {
        let mut packed = BTreeMap::new();
        for key in self.keys("_cas/packs/").await {
            let bytes = self.object(&key).await;
            let table = Table::decode(&bytes, bytes.len() as u64).unwrap();
            let mut whole = Vec::new();
            for (sha, stored) in &table.entries {
                let range = stored.offset as usize..(stored.offset + stored.len) as usize;
                stored.unpack(sha, &bytes[range]).unwrap_or_else(|err| {
                    panic!("{key}: {}: {err}", format::hex(sha));
                });
                whole.push(*sha);
            }
            packed.insert(key, whole);
        }
        packed
    }
}

impl Node {
    async fn put<B: AsRef<[u8]>>(&self, blobs: &[B]) {
        let given =
            blobs.iter().map(|blob| (digest(blob.as_ref()), blob.as_ref().to_vec())).collect();
        let answers = self.cas.put(given).await;
        for answer in answers {
            answer.unwrap();
        }
    }

    async fn get(&self, blob: &[u8]) -> Result<Vec<u8>, tonic::Code> {
        let mut got = self.cas.get(&[digest(blob)], "").await;
        got.remove(0).map(|blob| blob.to_vec()).map_err(|status| status.code())
    }

    async fn flush(&self) {
        self.cas.flush().await.unwrap();
    }

    /// Its packs' files on its disk, by name.
    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.join("cas"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != ".origin" && name != ".origin.tmp")
            .collect();
        names.sort();
        names
    }

    /// What its index says of `blob`.
    fn entry(&self, blob: &[u8]) -> Option<Entry> {
        self.cas.index.lock().unwrap().peek(&format::sha256(blob)).cloned()
    }
}

/// A blob of `len` bytes whose owner among `members` is `owner`, and, if given, among `then` is
/// `then_owner`.
fn owned(len: usize, members: &[&str], owner: &str, then: Option<(&[&str], &str)>) -> Vec<u8> {
    let addresses = |names: &[&str]| -> Vec<String> {
        names.iter().map(|name| Cluster::address(name)).collect()
    };
    for seed in 0.. {
        let blob = noise(seed, len);
        let sha = format::sha256(&blob);
        if Cas::owner_of(&addresses(members), &sha) != Some(Cluster::address(owner).as_str()) {
            continue;
        }
        if let Some((then, then_owner)) = then
            && Cas::owner_of(&addresses(then), &sha) != Some(Cluster::address(then_owner).as_str())
        {
            continue;
        }
        return blob;
    }
    unreachable!()
}

/// A peer's call's asker, host `name`.
fn asker(name: &str) -> Option<peer_proto::CasAsker> {
    Some(peer_proto::CasAsker { address: Cluster::address(name), ..Default::default() })
}

/// A place in the bucket of a blob of `len` bytes, raw, where no pack is.
fn lie(len: u64) -> Remote {
    let crc = format::crc(&[]);
    Remote {
        key: "_cas/packs/20261204/0123456789abcdef0123456789abcdef.pack".into(),
        stored: Stored::checked(64, len, len, format::Encoding::Raw, crc).unwrap(),
    }
}

/// An action whose owner among `members` is `owner`.
fn action_owned(members: &[&str], owner: &str) -> Sha {
    let addresses: Vec<String> = members.iter().map(|name| Cluster::address(name)).collect();
    (0u32..)
        .map(|at| format::sha256(&at.to_le_bytes()))
        .find(|action| Cas::owner_of(&addresses, action) == Some(Cluster::address(owner).as_str()))
        .unwrap()
}

/// A gate to hold the bucket's next put under `under` with, and what says it is held.
fn hold(cluster: &Cluster, under: &str) -> (Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>) {
    let (gate, held) =
        (Arc::new(tokio::sync::Semaphore::new(0)), Arc::new(tokio::sync::Notify::new()));
    cluster.objects.rule(Op::Put, under, 1, Act::Hold(Arc::clone(&gate), Arc::clone(&held)));
    (gate, held)
}

/// Finding 3146: packs given back past `[cas].disk_bytes` are given back off the runtime's workers
/// (a debug build panicked as the first was, on the uploader's task), and the store's count of
/// them falls to within it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packs_past_the_disk_are_given_back_off_the_runtime() {
    let cluster = Cluster::new();
    let node = cluster.node(
        "a",
        Settings { disk_bytes: 1 << 20, large_blob_bytes: 64 << 10, ..settings() },
        false,
    );
    let blobs: Vec<Vec<u8>> = (0..8).map(|seed| noise(seed, 256 << 10)).collect();
    for blob in &blobs {
        node.put(&[blob]).await;
        node.flush().await;
    }
    assert!(eventually(|| node.cas.store.bytes() <= 1 << 20).await, "{}", node.cas.store.bytes());
    assert!(node.files().len() <= 4, "{:?}", node.files());
    for blob in &blobs {
        assert_eq!(node.get(blob).await.as_deref(), Ok(&blob[..]), "read from the bucket");
    }
}

/// Finding 3168: however many packs a host keeps, its CAS holds a few descriptors: none of a pack
/// at rest, as it keeps them, and as it opens them again.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packs_kept_hold_no_descriptors() {
    let descriptors = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let cluster = Cluster::new();
    let tight = Settings { large_blob_bytes: 64 << 10, ..settings() };
    let before = descriptors();
    let blobs: Vec<Vec<u8>> = (0..120).map(|seed| noise(seed, 64 << 10)).collect();
    {
        let node = cluster.node("a", tight.clone(), false);
        for blob in &blobs {
            node.put(&[blob]).await;
        }
        node.flush().await;
        assert_eq!(node.files().iter().filter(|name| name.ends_with(".up")).count(), 120);
        let held = descriptors();
        assert!(held <= before + 16, "{held} descriptors held, {before} before");
    }
    let node = cluster.node("a", tight, false);
    let held = descriptors();
    assert!(held <= before + 16, "{held} descriptors held as it opened again, {before} before");
    for blob in &blobs[..10] {
        assert_eq!(node.get(blob).await.as_deref(), Ok(&blob[..]));
    }
}

/// Finding 3161: results of actions with no bytes and no outputs weigh something: the governor's
/// trimming to nothing leaves none held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_action_results_are_trimmed_too() {
    let cluster = Cluster::new();
    let node = cluster.node("a", settings(), false);
    for at in 0..10_000u32 {
        let action = format::sha256(&at.to_le_bytes());
        node.cas.put_action(action, Vec::new(), &[]).await.unwrap();
    }
    assert!(node.cas.memory_bytes() > 0);
    node.cas.trim_memory(0);
    assert_eq!(node.cas.actions.lock().unwrap().map.len(), 0);
    assert_eq!(node.cas.memory_bytes(), 0);
}

/// Finding 3172: a pack the writer makes holds no more records than its table may say, however
/// many small blobs come before it reaches `[cas].pack_bytes`: each pack in the bucket read back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packs_hold_no_more_blobs_than_a_table_may() {
    let cluster = Cluster::new();
    let node = cluster.node(
        "a",
        Settings { pack_bytes: 256 << 20, memory_bytes: 0, index_entries: 1024, ..settings() },
        false,
    );
    let count = format::MAX_ENTRIES as u32 + 5000;
    let blobs: Vec<[u8; 4]> = (0..count).map(u32::to_le_bytes).collect();
    for batch in blobs.chunks(MOST_DIGESTS) {
        let given = batch.iter().map(|blob| (digest(blob), blob.to_vec())).collect();
        for answer in node.cas.put(given).await {
            answer.unwrap();
        }
    }
    node.flush().await;
    let tables = cluster.tables().await;
    assert_eq!(tables.len(), 2, "{:?}", tables.keys());
    let mut entries = 0;
    for (key, table) in tables {
        let table = table.unwrap_or_else(|err| panic!("{key}: {err}"));
        assert!(table.entries.len() as u64 <= format::MAX_ENTRIES);
        entries += table.entries.len();
    }
    assert_eq!(entries, count as usize);
}

/// Finding 3171: BatchPutBlobs takes as many blobs as a call names at most, and refuses more
/// before it looks at any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_puts_take_as_many_blobs_as_a_call_names() {
    use proto::cas_server::Cas as _;
    let cluster = Cluster::new();
    let node = cluster.node("a", settings(), false);
    let service = Service::new(Arc::clone(&node.cas));
    let batch = |count: usize| {
        let blob = proto::PutBlobRequest {
            digest: Some(digest(&[]).proto()),
            data: Vec::new(),
            offset: 0,
        };
        tonic::Request::new(proto::BatchPutBlobsRequest { blobs: vec![blob; count] })
    };
    let refused = service.batch_put_blobs(batch(MOST_DIGESTS + 1)).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    let taken = service.batch_put_blobs(batch(MOST_DIGESTS)).await.unwrap().into_inner();
    assert_eq!(taken.statuses.len(), MOST_DIGESTS);
    assert!(taken.statuses.iter().all(|status| status.code == 0));
}

/// Finding 3158: an owner's answer to `CasLocate` carries as many small blobs' bytes as it may,
/// and the holders and places of all: within what a peer's message may be, however many asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locate_answers_fit_a_message() {
    use prost::Message as _;
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let node = cluster.node("a", Settings { memory_bytes: 1 << 30, ..settings() }, true);
    let blobs: Vec<Vec<u8>> = (0..1500).map(|seed| noise(seed, 60 << 10)).collect();
    for batch in blobs.chunks(500) {
        let batch: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
        node.put(&batch).await;
    }
    let request = peer_proto::CasLocateRequest {
        asker: asker("b"),
        digests: blobs.iter().map(|blob| format::sha256(blob).to_vec()).collect(),
    };
    let answer = peer::serve_locate(&node.cas, request).unwrap();
    assert!(answer.encoded_len() <= 16 << 20, "{} bytes", answer.encoded_len());
    assert_eq!(answer.locations.len(), blobs.len());
    let me = Cluster::address("a");
    assert!(answer.locations.iter().all(|location| location.peers.contains(&me)));
    assert!(answer.locations.iter().any(|location| location.has_data));
}

/// Finding 3163: a blob wanted twice in a batch, found through its owner, is answered at both
/// places, and found by FindMissingBlobs at both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blobs_wanted_twice_are_found_twice() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let a = cluster.node("a", settings(), true);
    let b = cluster.node("b", settings(), true);
    let blob = owned(1000, &["a", "b"], "a", None);
    a.put(&[&blob]).await;
    let wanted = [digest(&blob), digest(&blob)];
    let got: Vec<Result<Vec<u8>, tonic::Code>> = b
        .cas
        .get(&wanted, "")
        .await
        .into_iter()
        .map(|got| got.map(|blob| blob.to_vec()).map_err(|status| status.code()))
        .collect();
    assert_eq!(got, vec![Ok(blob.clone()), Ok(blob.clone())]);
    let other = noise(99, 1000);
    let missing =
        b.cas.find_missing(&[digest(&other), digest(&blob), digest(&blob)], false).await.unwrap();
    assert_eq!(missing, vec![digest(&other)]);
}

/// Finding 3165: a host removed from the peers is asked nothing, though an index names it a
/// holder; and a host none of the peers is never noted as one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_peers_are_asked_nothing() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b", "c"]);
    let unpushed = Settings { push_below_bytes: 0, ..settings() };
    let a = cluster.node("a", unpushed.clone(), true);
    let b = cluster.node("b", unpushed.clone(), true);
    let blob = owned(1000, &["a", "b", "c"], "a", Some((&["a", "c"], "a")));
    b.put(&[&blob]).await;
    assert_eq!(a.entry(&blob).unwrap().holders, vec![Arc::<str>::from(Cluster::address("b"))]);
    cluster.members(&["a", "c"]);
    let asked_before = cluster.shared.calls.lock().unwrap().len();
    assert_eq!(a.get(&blob).await, Err(tonic::Code::NotFound));
    let calls = cluster.shared.calls.lock().unwrap()[asked_before..].to_vec();
    assert!(calls.iter().all(|(to, _)| *to != Cluster::address("b")), "{calls:?}");
    // B, none of the peers now, tells the owner of another it holds it: refused.
    let other = noise(77, 1000);
    b.put(&[&other]).await;
    assert!(a.entry(&other).is_none_or(|entry| entry.holders.is_empty()));
    let request = peer_proto::CasAnnounceRequest {
        asker: Some(peer_proto::CasAsker { address: Cluster::address("b"), ..Default::default() }),
        locations: vec![peer::location(&digest(&other), None, None)],
    };
    let refused = peer::serve_announce(&a.cas, request).unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
}

/// Finding 3164: blobs found through their writer alone reach their owners when the peers change:
/// a host added, now a blob's owner, finds the blob through the writer, which told it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blobs_reach_their_new_owners_as_the_peers_change() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let unpushed = Settings { push_below_bytes: 0, ..settings() };
    let a = cluster.node("a", unpushed.clone(), true);
    let _b = cluster.node("b", unpushed.clone(), true);
    let c = cluster.node("c", unpushed, true);
    let blob = owned(1000, &["a", "b"], "a", Some((&["a", "b", "c"], "c")));
    a.put(&[&blob]).await;
    cluster.members(&["a", "b", "c"]);
    assert!(
        eventually(|| c.entry(&blob).is_some_and(|entry| !entry.holders.is_empty())).await,
        "the new owner never told"
    );
    assert_eq!(c.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Finding 3175: a result whose output its sole writer held, and which crashed since, is no
/// result: the owner's note of the holder is asked again, and found stale.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn results_whose_outputs_left_with_their_writer_are_none() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b", "c"]);
    let unpushed = Settings { push_below_bytes: 0, ..settings() };
    let a = cluster.node("a", unpushed.clone(), true);
    let b = cluster.node("b", unpushed.clone(), true);
    let c = cluster.node("c", unpushed, true);
    let output = noise(5, 1000);
    b.put(&[&output]).await;
    // An action whose result A keeps, as its owner.
    let members = cluster.shared.members.lock().unwrap().clone();
    let action = (0u32..)
        .map(|at| format::sha256(&at.to_le_bytes()))
        .find(|action| Cas::owner_of(&members, action) == Some(Cluster::address("a").as_str()))
        .unwrap();
    b.cas.put_action(action, b"a result".to_vec(), &[digest(&output)]).await.unwrap();
    assert!(a.cas.held_action(&action).is_some());
    assert!(c.cas.get_action(action).await.unwrap().is_some(), "while its writer lives");
    cluster.shared.unreachable.lock().unwrap().insert(Cluster::address("b"));
    assert!(c.cas.get_action(action).await.unwrap().is_none());
}

/// Finding 3152: where a peer says an output is in the bucket counts for nothing toward writing an
/// action's result there until read there: a place of no pack forgotten, the result never written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_word_writes_no_result_to_the_bucket() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let unpushed = Settings { push_below_bytes: 0, ..settings() };
    let a = cluster.node("a", unpushed.clone(), true);
    let b = cluster.node("b", unpushed, true);
    // B holds the output, and says it is where no pack is.
    let output = owned(1000, &["a", "b"], "a", None);
    b.put(&[&output]).await;
    let request = peer_proto::CasAnnounceRequest {
        asker: asker("b"),
        locations: vec![peer::location(&digest(&output), Some(&lie(1000)), None)],
    };
    peer::serve_announce(&a.cas, request).unwrap();
    let action = format::sha256(b"an action");
    a.cas.put_action(action, b"a result".to_vec(), &[digest(&output)]).await.unwrap();
    assert!(
        eventually(|| a.entry(&output).is_some_and(|entry| entry.hinted.is_none())).await,
        "the peer's place never read"
    );
    assert!(a.entry(&output).unwrap().remote.is_none());
    assert_eq!(cluster.keys("_cas/ac/").await, Vec::<String>::new());
}

/// Finding 3154: two results of one action, the first's outputs reaching the bucket after the
/// second's, leave the second in the bucket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_result_of_an_action_is_the_one_kept() {
    let cluster = Cluster::new();
    let node = cluster.node("a", Settings { large_blob_bytes: 64 << 10, ..settings() }, false);
    let small = noise(1, 1000);
    let large = noise(2, 100 << 10);
    node.put(&[&small]).await;
    node.put(&[&large]).await;
    let action = format::sha256(b"an action");
    node.cas.put_action(action, b"first".to_vec(), &[digest(&small)]).await.unwrap();
    node.cas.put_action(action, b"second".to_vec(), &[digest(&large)]).await.unwrap();
    assert!(
        eventually(|| node.cas.counts.actions_published.load(Ordering::Relaxed) >= 1).await,
        "the second never written"
    );
    node.flush().await;
    let bytes = cluster.object(&node.cas.settings.action_key(&action)).await;
    let kept = ActionResult::decode(&bytes, "_cas/packs/").unwrap();
    assert_eq!(kept.result, b"second");
}

/// Finding 3150: a manifest whose write fails is written again with its flush, which returns once
/// the bucket takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flushes_get_over_a_manifest_that_failed() {
    let cluster = Cluster::new();
    let node = cluster.node("a", settings(), false);
    node.put(&[&noise(1, 1000)]).await;
    cluster.objects.rule(Op::Put, "_cas/index/", 2, Act::Fail);
    tokio::time::timeout(PATIENCE, node.flush()).await.expect("the flush never returned");
    assert_eq!(cluster.keys("_cas/index/").await.len(), 1);
}

/// Finding 3155: a flush returns only once the results kept before it are in the bucket, waiting
/// out the bucket's refusals of them (an answer its callers never try again), rather than taking
/// them for written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flushes_wait_for_results_the_bucket_refuses() {
    let cluster = Cluster::new();
    let node = cluster.node("a", settings(), false);
    let output = noise(1, 1000);
    node.put(&[&output]).await;
    let action = format::sha256(b"an action");
    cluster.objects.rule(Op::Put, "_cas/ac/", u32::MAX, Act::Refuse);
    node.cas.put_action(action, b"a result".to_vec(), &[digest(&output)]).await.unwrap();
    let flushed = tokio::time::timeout(Duration::from_secs(3), node.flush()).await;
    assert!(flushed.is_err(), "a flush returned, its result not in the bucket");
    cluster.objects.clear();
    tokio::time::timeout(PATIENCE, node.flush()).await.expect("the flush never returned");
    assert_eq!(cluster.keys("_cas/ac/").await.len(), 1);
}

/// Finding 3151: blobs changed on the host's disk after they were given never reach the bucket:
/// the pack's other blobs do, in another, and every pack in the bucket is whole. Review 509
/// findings 3218, 3219: the flush, the daemon's drain's, fails, its blobs not all in the bucket;
/// the next flush is of what was given since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blobs_flipped_on_the_disk_never_reach_the_bucket() {
    use std::os::unix::fs::FileExt as _;
    let cluster = Cluster::new();
    let node = cluster.node("a", settings(), false);
    let (flipped, kept) = (noise(1, 5000), noise(2, 5000));
    node.put(&[&flipped, &kept]).await;
    let local = node.entry(&flipped).unwrap().local.unwrap();
    let files = node.files();
    let [open] = &files[..] else { panic!("{files:?}") };
    let file =
        std::fs::OpenOptions::new().write(true).open(node.dir.join("cas").join(open)).unwrap();
    file.write_all_at(&[0xff ^ noise(1, 5000)[100]], local.stored.offset + 100).unwrap();
    file.sync_all().unwrap();
    let failed = node.cas.drain().await.unwrap_err();
    assert_eq!(failed.code(), tonic::Code::DataLoss, "{failed:?}");
    let packed = cluster.packed().await;
    let shas: Vec<Sha> = packed.into_values().flatten().collect();
    assert_eq!(shas, vec![format::sha256(&kept)]);
    assert!(node.cas.counts.corrupt.load(Ordering::Relaxed) >= 1);
    node.flush().await;
}

/// Finding 3174: a pack's key held by another object of its size is never taken for it, nor
/// overwritten: its blobs go to the bucket under another key, which a cold host reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_another_object_holds_is_left_to_it() {
    let cluster = Cluster::new();
    let node = cluster.node("a", settings(), false);
    let blob = noise(1, 5000);
    cluster.objects.rule(Op::Put, "_cas/packs/", 1, Act::Collide);
    node.put(&[&blob]).await;
    node.flush().await;
    let tables = cluster.tables().await;
    assert_eq!(tables.len(), 2, "{:?}", tables.keys());
    let other: Vec<&String> =
        tables.iter().filter(|(_, table)| table.is_err()).map(|(key, _)| key).collect();
    assert_eq!(other.len(), 1, "the other object, left as it was");
    assert!(cluster.object(other[0]).await.iter().all(|byte| *byte == 0x5a));
    let cold = cluster.node("cold", settings(), false);
    assert_eq!(cold.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Finding 3162: a pack the bucket holds corrupt, or not at all, is forgotten as a blob's place
/// once read: FindMissingBlobs says the blob is missing, and its put keeps it again. A bucket that
/// doesn't answer says nothing of it: UNAVAILABLE, the place kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn places_the_bucket_denies_are_forgotten() {
    let cluster = Cluster::new();
    let writer = cluster.node("writer", settings(), false);
    let blob = noise(1, 5000);
    writer.put(&[&blob]).await;
    writer.flush().await;
    let cold = cluster.node("cold", settings(), false);
    assert!(cold.cas.find_missing(&[digest(&blob)], false).await.unwrap().is_empty());
    cluster.objects.rule(Op::Get, "_cas/packs/", 1, Act::Fail);
    assert_eq!(cold.get(&blob).await, Err(tonic::Code::Unavailable));
    assert!(cold.entry(&blob).unwrap().remote.is_some(), "kept, the bucket saying nothing");
    let keys = cluster.keys("_cas/packs/").await;
    let [key] = &keys[..] else { panic!("{keys:?}") };
    let mut bytes = cluster.object(key).await;
    bytes[100] ^= 0x10;
    cluster.raw.put(key, bytes.into(), PutMode::Overwrite).await.unwrap();
    assert_eq!(cold.get(&blob).await, Err(tonic::Code::NotFound));
    assert_eq!(cold.cas.find_missing(&[digest(&blob)], false).await.unwrap(), vec![digest(&blob)]);
    cold.put(&[&blob]).await;
    assert_eq!(cold.cas.counts.kept_already.load(Ordering::Relaxed), 0);
    cold.flush().await;
    let fresh = cluster.node("fresh", settings(), false);
    assert_eq!(fresh.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Finding 3167: a pack no manifest lists whose table a host fails to read as it starts, the
/// bucket not answering, is read again: its blobs are found.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tables_the_bucket_failed_to_give_are_read_again() {
    let cluster = Cluster::new();
    let blob = noise(1, 5000);
    let record = format::Record::of(format::sha256(&blob), &blob, 3);
    let mut pack = record.encode();
    let end = pack.len() as u64;
    pack.extend_from_slice(&Table { entries: vec![(record.sha, record.stored_at(0))] }.encode(end));
    let key = "_cas/packs/20261204/0123456789abcdef0123456789abcdef.pack";
    cluster.raw.put(key, pack.into(), PutMode::Create).await.unwrap();
    cluster.objects.rule(Op::Get, "_cas/packs/", 2, Act::Fail);
    let cold = cluster.node("cold", settings(), false);
    assert_eq!(cold.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Finding 3170: two files of one pack's ID on the host's disk refuse the CAS's opening, neither
/// touched: which is the pack is the operator's to say.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_files_of_one_pack_refuse_the_opening() {
    let cluster = Cluster::new();
    let dir = cluster.dir.path().join("a");
    let cas = dir.join("cas");
    std::fs::create_dir_all(&cas).unwrap();
    let id = "0123456789abcdef0123456789abcdef";
    let files = [format!("20261204-{id}.open"), format!("20261203-{id}.up")];
    for (at, name) in files.iter().enumerate() {
        std::fs::write(cas.join(name), noise(at as u64, 1000)).unwrap();
    }
    let mesh: Arc<dyn peer::Mesh> =
        Arc::new(FakeMesh { me: String::new(), shared: Arc::clone(&cluster.shared) });
    let refused = cluster.open(&dir, mesh, settings()).err().expect("opened");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData, "{refused}");
    for (at, name) in files.iter().enumerate() {
        assert_eq!(std::fs::read(cas.join(name)).unwrap(), noise(at as u64, 1000), "{name}");
    }
}

/// Finding 3156: a pack's file of any length is recovered holding a record at a time: a sparse
/// file of 10 GiB, open or with no table, is read within a few MiB of heap, and dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_holds_a_record_at_a_time() {
    let cluster = Cluster::new();
    let dir = cluster.dir.path().join("a");
    let cas = dir.join("cas");
    std::fs::create_dir_all(&cas).unwrap();
    local_cell::upload::blocking(|| {
        store::write_origin_for_test(&cas, "memory:///test-bucket", "_cas/")
    })
    .unwrap();
    let blob = noise(1, 5000);
    let record = format::Record::of(format::sha256(&blob), &blob, 3).encode();
    for (name, head) in [
        ("20261204-0123456789abcdef0123456789abcdef.open", Vec::new()),
        ("20261204-1123456789abcdef0123456789abcdef.pack", Vec::new()),
        ("20261204-2123456789abcdef0123456789abcdef.open", record.clone()),
    ] {
        let file = std::fs::File::create(cas.join(name)).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&file, &head, 0).unwrap();
        file.set_len(10 << 30).unwrap();
    }
    let mesh: Arc<dyn peer::Mesh> =
        Arc::new(FakeMesh { me: String::new(), shared: Arc::clone(&cluster.shared) });
    let held = cladefs_core::heap::held();
    *cladefs_core::heap::CASE.lock().unwrap() = "recovering sparse packs".to_owned();
    cladefs_core::heap::LIMIT.store(held + (64 << 20), Ordering::Relaxed);
    let opened = cluster.open(&dir, mesh, settings());
    cladefs_core::heap::LIMIT.store(0, Ordering::Relaxed);
    let (cas_opened, _tasks) = opened.unwrap();
    let mut names: Vec<String> = std::fs::read_dir(&cas)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![".origin".to_owned(), "20261204-2123456789abcdef0123456789abcdef.pack".to_owned()]
    );
    assert!(cas_opened.index.lock().unwrap().peek(&format::sha256(&blob)).is_some());
}

/// Finding 3157: a manifest or an action's result in the bucket larger than its format's largest
/// is read no further, whatever its length: passed over as corrupt within a bounded heap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_metadata_is_read_no_further() {
    let cluster = Cluster::new();
    let huge = vec![7u8; 200 << 20];
    let action = format::sha256(b"an action");
    let manifest = format!("_cas/index/{}/0-0.idx", format::date(0));
    cluster.raw.put(&manifest, huge.clone().into(), PutMode::Create).await.unwrap();
    let ac = settings().action_key(&action);
    cluster.raw.put(&ac, huge.into(), PutMode::Create).await.unwrap();
    let held = cladefs_core::heap::held();
    *cladefs_core::heap::CASE.lock().unwrap() = "reading oversized metadata".to_owned();
    cladefs_core::heap::LIMIT.store(held + (190 << 20), Ordering::Relaxed);
    let cold = cluster.node("cold", settings(), false);
    assert_eq!(cold.get(&noise(1, 10)).await, Err(tonic::Code::NotFound), "indexed");
    assert!(cold.cas.get_action(action).await.unwrap().is_none());
    cladefs_core::heap::LIMIT.store(0, Ordering::Relaxed);
    assert_eq!(cold.cas.counts.corrupt.load(Ordering::Relaxed), 2);
}

/// Finding 3148: a blob cached from a peer stands for no put of it: the put keeps it as given, and
/// a flush puts it in the bucket, which a cold host reads it from.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cached_copy_stands_for_no_put() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let unpushed = Settings { push_below_bytes: 0, ..settings() };
    let a = cluster.node("a", unpushed.clone(), true);
    let b = cluster.node("b", unpushed, true);
    let blob = noise(1, 5000);
    a.put(&[&blob]).await;
    assert_eq!(b.get(&blob).await.as_deref(), Ok(&blob[..]));
    assert!(
        eventually(|| b.entry(&blob).is_some_and(|entry| entry.local.is_some())).await,
        "never cached"
    );
    b.put(&[&blob]).await;
    assert_eq!(b.cas.counts.kept_already.load(Ordering::Relaxed), 0);
    b.flush().await;
    let cold = cluster.node("cold", settings(), false);
    assert_eq!(cold.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Finding 3176: blobs cached as their packs are given back at once are never noted on the disk in
/// a pack given back: every place the index holds is a pack's the store holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn places_noted_are_of_packs_held() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let a = cluster.node("a", Settings { push_below_bytes: 0, ..settings() }, true);
    let b = cluster.node(
        "b",
        Settings { disk_bytes: 0, pack_bytes: 1, push_below_bytes: 0, ..settings() },
        true,
    );
    let blobs: Vec<Vec<u8>> = (0..300).map(|seed| noise(seed, 3000)).collect();
    for batch in blobs.chunks(50) {
        let batch: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
        a.put(&batch).await;
    }
    for blob in &blobs {
        assert_eq!(b.get(blob).await.as_deref(), Ok(&blob[..]));
    }
    // Every blob read placed on the disk as a cache (or its pack found given back first), and
    // every giving back done, before the index is looked at (review 509 finding 3233).
    let cached = || b.cas.counts.cached.load(Ordering::Relaxed);
    assert!(eventually(|| cached() == blobs.len() as u64).await, "{} cached", cached());
    assert!(eventually(|| !b.cas.evicting.running.load(Ordering::SeqCst)).await, "never done");
    let index = b.cas.index.lock().unwrap();
    let places: Vec<Local> =
        blobs.iter().filter_map(|blob| index.peek(&format::sha256(blob))?.local).collect();
    let stale = places.iter().filter(|local| !b.cas.store.holds(local.pack)).count();
    assert_eq!(stale, 0, "{stale} of {} places of packs given back", places.len());
}

/// Review 509 finding 3215: a flush once a result was given up, nothing of it outstanding,
/// returns, as the next does: none of it panics.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flushes_after_a_result_given_up_return() {
    let cluster = Cluster::new();
    let impatient = Settings { action_patience: Duration::from_millis(200), ..settings() };
    let node = cluster.node("a", impatient, false);
    let output = noise(1, 1000);
    node.put(&[&output]).await;
    let action = format::sha256(b"an action");
    node.cas.put_action(action, b"a result".to_vec(), &[digest(&output)]).await.unwrap();
    let given_up = || node.cas.counts.actions_given_up.load(Ordering::Relaxed);
    assert!(eventually(|| given_up() == 1).await, "never given up");
    node.flush().await;
    node.flush().await;
}

/// Review 509 finding 3216: results written at once, their writes answering in any order, never
/// leave a flush waiting for one written already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flushes_return_however_results_land() {
    let cluster = Cluster::new();
    let node = cluster.node("a", settings(), false);
    let output = noise(1, 1000);
    node.put(&[&output]).await;
    node.flush().await;
    for round in 0..50u32 {
        for at in 0..32u32 {
            let action = format::sha256(&[round.to_le_bytes(), at.to_le_bytes()].concat());
            node.cas.put_action(action, Vec::new(), &[digest(&output)]).await.unwrap();
        }
        tokio::time::timeout(PATIENCE, node.flush()).await.expect("a flush left waiting");
    }
    assert_eq!(cluster.keys("_cas/ac/").await.len(), 50 * 32);
}

/// Review 509 finding 3217: a result outstanding as a flush began, given up while the flush waits
/// for a pack, fails the flush, though a later result is written meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn results_given_up_during_a_flush_fail_it() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let unpushed =
        Settings { push_below_bytes: 0, action_patience: Duration::from_millis(500), ..settings() };
    let a = cluster.node("a", unpushed.clone(), true);
    let b = cluster.node("b", unpushed, true);
    // An output B alone holds, never in the bucket; and one A gives the bucket.
    let held = owned(1000, &["a", "b"], "a", None);
    b.put(&[&held]).await;
    let given = noise(2, 1000);
    a.put(&[&given]).await;
    a.cas.put_action(format::sha256(b"first"), Vec::new(), &[digest(&held)]).await.unwrap();
    let (gate, put) = hold(&cluster, "_cas/packs/");
    let cas = Arc::clone(&a.cas);
    let flushing = tokio::spawn(async move { cas.flush().await });
    put.notified().await;
    let given_up = || a.cas.counts.actions_given_up.load(Ordering::Relaxed);
    assert!(eventually(|| given_up() == 1).await, "never given up");
    a.cas.put_action(format::sha256(b"second"), Vec::new(), &[digest(&given)]).await.unwrap();
    gate.add_permits(1);
    let failed = flushing.await.unwrap().unwrap_err();
    assert_eq!(failed.code(), tonic::Code::FailedPrecondition, "{failed:?}");
}

/// Review 509 finding 3235: a result in place of one a flush waits for holds the flush until it
/// is written, or given up, which fails the flush: the first was never written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn results_in_place_of_others_hold_the_flush() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let unpushed =
        Settings { push_below_bytes: 0, action_patience: Duration::from_secs(1), ..settings() };
    let a = cluster.node("a", unpushed.clone(), true);
    let b = cluster.node("b", unpushed, true);
    let (first, second) =
        (owned(1000, &["a", "b"], "a", None), owned(1001, &["a", "b"], "a", None));
    b.put(&[&first, &second]).await;
    let action = format::sha256(b"an action");
    a.cas.put_action(action, b"first".to_vec(), &[digest(&first)]).await.unwrap();
    let flush = a.cas.uploads.flush();
    a.cas.put_action(action, b"second".to_vec(), &[digest(&second)]).await.unwrap();
    let failed = tokio::time::timeout(PATIENCE, flush.wait()).await.unwrap().unwrap_err();
    assert_eq!(failed.code(), tonic::Code::FailedPrecondition, "{failed:?}");
    assert_eq!(cluster.keys("_cas/ac/").await, Vec::<String>::new());
}

/// Board 16031: `find_missing` (for both `FindMissingBlobs` and `PutActionResult`) discovers a
/// pack flushed to `_cas/packs/` before its uploader writes an index manifest, even when the
/// uploading peer is gone / unreachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn find_missing_and_put_action_discover_flushed_pack_without_manifest() {
    let cluster = Cluster::new();
    let unmanifested = Settings {
        flush: Duration::from_millis(20),
        manifest_every: Duration::from_secs(3600),
        ..settings()
    };
    let writer = cluster.node("writer", unmanifested.clone(), false);
    let reader = cluster.node("reader", unmanifested, false);
    let blob = noise(7, 2048);
    writer.put(&[&blob]).await;
    let deadline = Instant::now() + PATIENCE;
    while cluster.keys("_cas/packs/").await.is_empty() {
        assert!(Instant::now() < deadline, "pack never uploaded to _cas/packs/");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(cluster.keys("_cas/index/").await.is_empty());
    drop(writer);
    let wanted = [digest(&blob)];
    assert_eq!(reader.cas.find_missing(&wanted, false).await.unwrap(), Vec::<Digest>::new());
    assert_eq!(reader.cas.find_missing(&wanted, true).await.unwrap(), Vec::<Digest>::new());
    let action = format::sha256(b"action-on-unmanifested-pack");
    reader.cas.put_action(action, b"ok".to_vec(), &wanted).await.unwrap();
}

/// Review 509 finding 3221: an output's place a read found gone after its result was kept is in
/// no result written: the result waits, and is given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn places_found_gone_are_in_no_result_written() {
    let cluster = Cluster::new();
    let writer = cluster.node("writer", settings(), false);
    let gone = noise(1, 1000);
    writer.put(&[&gone]).await;
    writer.flush().await;
    cluster.members(&["a", "b"]);
    let unpushed =
        Settings { push_below_bytes: 0, action_patience: Duration::from_secs(3), ..settings() };
    let a = cluster.node("a", unpushed.clone(), true);
    let b = cluster.node("b", unpushed, true);
    let later = owned(1000, &["a", "b"], "a", None);
    b.put(&[&later]).await;
    let action = format::sha256(b"an action");
    a.cas.put_action(action, b"a result".to_vec(), &[digest(&gone), digest(&later)]).await.unwrap();
    let keys = cluster.keys("_cas/packs/").await;
    let [key] = &keys[..] else { panic!("{keys:?}") };
    cluster.raw.delete(key).await.unwrap();
    assert_eq!(a.get(&gone).await, Err(tonic::Code::NotFound));
    b.flush().await;
    let failed = a.cas.flush().await.unwrap_err();
    assert_eq!(failed.code(), tonic::Code::FailedPrecondition, "{failed:?}");
    assert_eq!(cluster.keys("_cas/ac/").await, Vec::<String>::new());
}

/// Review 509 finding 3222: the empty blob, every host's, is in no pack: a peer's place for it is
/// in no result written, and a cold host reads it, and the result, of nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_empty_blob_is_in_no_pack() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let a = cluster.node("a", settings(), true);
    let _b = cluster.node("b", settings(), true);
    let empty = digest(&[]);
    let request = peer_proto::CasAnnounceRequest {
        asker: asker("b"),
        locations: vec![peer::location(&empty, Some(&lie(0)), None)],
    };
    peer::serve_announce(&a.cas, request).unwrap();
    let action = format::sha256(b"an action");
    a.cas.put_action(action, b"a result".to_vec(), &[empty]).await.unwrap();
    a.flush().await;
    let bytes = cluster.object(&a.cas.settings.action_key(&action)).await;
    let kept = ActionResult::decode(&bytes, "_cas/packs/").unwrap();
    assert_eq!(kept.outputs, vec![Output { sha: empty.sha, size: 0, at: None }]);
    assert!(a.entry(&[]).is_none_or(|entry| entry.remote.is_none()));
    let cold = cluster.node("cold", settings(), false);
    assert_eq!(cold.get(&[]).await, Ok(Vec::new()));
    assert!(cold.cas.find_missing(&[empty], true).await.unwrap().is_empty());
    assert!(cold.cas.get_action(action).await.unwrap().is_some());
}

/// Review 509 finding 3223: a pack the bucket holds cut short of a blob is no place of it once
/// read: FindMissingBlobs says it is missing, a put keeps it again, and a fresh host reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packs_cut_short_are_forgotten() {
    let cluster = Cluster::new();
    let writer = cluster.node("writer", settings(), false);
    let blob = noise(1, 5000);
    writer.put(&[&blob]).await;
    writer.flush().await;
    let cold = cluster.node("cold", settings(), false);
    assert!(cold.cas.find_missing(&[digest(&blob)], false).await.unwrap().is_empty());
    let keys = cluster.keys("_cas/packs/").await;
    let [key] = &keys[..] else { panic!("{keys:?}") };
    let bytes = cluster.object(key).await;
    cluster.raw.put(key, bytes[..10].to_vec().into(), PutMode::Overwrite).await.unwrap();
    assert_eq!(cold.get(&blob).await, Err(tonic::Code::NotFound));
    assert_eq!(cold.cas.find_missing(&[digest(&blob)], false).await.unwrap(), vec![digest(&blob)]);
    cold.put(&[&blob]).await;
    assert_eq!(cold.cas.counts.kept_already.load(Ordering::Relaxed), 0);
    cold.flush().await;
    let fresh = cluster.node("fresh", settings(), false);
    assert_eq!(fresh.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Review 509 finding 3224: a result its owner holds naming an output by a peer's word alone, a
/// place no pack holds, is no result: read there, the place forgotten, and not noted again as the
/// result is asked for again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn results_on_a_peers_word_alone_are_none() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let a = cluster.node("a", settings(), true);
    let _b = cluster.node("b", settings(), true);
    let output = noise(9, 1000);
    let action = action_owned(&["a", "b"], "a");
    let request = peer_proto::CasPutActionRequest {
        asker: asker("b"),
        action: action.to_vec(),
        result: b"a result".to_vec(),
        outputs: vec![peer_proto::CasOutput {
            digest: format::sha256(&output).to_vec(),
            size: 1000,
            pack: Some(peer::pack_location(&lie(1000))),
        }],
    };
    peer::serve_put_action(&a.cas, request).unwrap();
    assert!(a.cas.get_action(action).await.unwrap().is_none());
    let entry = a.entry(&output).unwrap();
    assert!(entry.hinted.is_none() && entry.remote.is_none(), "{entry:?}");
    assert!(a.cas.get_action(action).await.unwrap().is_none());
    assert!(a.entry(&output).unwrap().hinted.is_none(), "noted again");
}

/// Review 509 finding 3225: a peer's word of another length of a blob this host holds is no word
/// of it: the blob is found, of its length, and a result naming it written with its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lengths_a_peer_misstates_are_refused() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let a = cluster.node("a", settings(), true);
    let _b = cluster.node("b", settings(), true);
    let blob = noise(3, 1000);
    a.put(&[&blob]).await;
    let misstated = Digest { sha: format::sha256(&blob), size: 999 };
    let request = peer_proto::CasAnnounceRequest {
        asker: asker("b"),
        locations: vec![peer::location(&misstated, None, None)],
    };
    peer::serve_announce(&a.cas, request).unwrap();
    assert_eq!(a.entry(&blob).unwrap().size, 1000);
    assert!(a.cas.find_missing(&[digest(&blob)], false).await.unwrap().is_empty());
    let action = format::sha256(b"an action");
    a.cas.put_action(action, b"a result".to_vec(), &[digest(&blob)]).await.unwrap();
    a.flush().await;
    let bytes = cluster.object(&a.cas.settings.action_key(&action)).await;
    let kept = ActionResult::decode(&bytes, "_cas/packs/").unwrap();
    let placed = kept.outputs[0].at.as_ref().map(|(_, stored)| stored.raw_len);
    assert_eq!(placed, Some(1000));
}

/// Review 509 finding 3229: an empty object where a pack would be, whose end a backend refuses to
/// read, keeps no host from reading the bucket's index as it starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_pack_objects_are_passed_over() {
    let cluster = Cluster::new();
    let key = "_cas/packs/20261204/0123456789abcdef0123456789abcdef.pack";
    cluster.raw.put(key, Vec::<u8>::new().into(), PutMode::Create).await.unwrap();
    let cold = cluster.node("cold", settings(), false);
    let mut indexed = cold.cas.indexed.subscribe();
    let read = tokio::time::timeout(Duration::from_secs(10), indexed.wait_for(|read| *read)).await;
    assert!(read.is_ok_and(|read| read.is_ok()), "the bucket's index never read");
    assert_eq!(cold.cas.counts.corrupt.load(Ordering::Relaxed), 1);
}

/// Review 509 finding 3230: a host removed from the peers is served none of the CAS's calls,
/// though its credentials still let it in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_peers_are_served_nothing() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let a = cluster.node("a", settings(), true);
    let blob = noise(1, 1000);
    a.put(&[&blob]).await;
    let action = format::sha256(b"an action");
    a.cas.put_action(action, b"a result".to_vec(), &[digest(&blob)]).await.unwrap();
    cluster.members(&["a"]);
    let sha = format::sha256(&blob).to_vec();
    let refused = [
        peer::serve_read(
            &a.cas,
            peer_proto::CasReadRequest {
                asker: asker("b"),
                digests: vec![sha.clone()],
                offset: 0,
                limit: 0,
            },
        )
        .await
        .map(drop),
        peer::serve_locate(
            &a.cas,
            peer_proto::CasLocateRequest { asker: asker("b"), digests: vec![sha] },
        )
        .map(drop),
        peer::serve_get_action(
            &a.cas,
            peer_proto::CasGetActionRequest { asker: asker("b"), action: action.to_vec() },
        )
        .map(drop),
        peer::serve_put_action(
            &a.cas,
            peer_proto::CasPutActionRequest {
                asker: asker("b"),
                action: action.to_vec(),
                result: b"another".to_vec(),
                outputs: Vec::new(),
            },
        )
        .map(drop),
        peer::serve_announce(
            &a.cas,
            peer_proto::CasAnnounceRequest { asker: asker("b"), locations: Vec::new() },
        )
        .map(drop),
    ];
    for (at, refused) in refused.into_iter().enumerate() {
        assert_eq!(refused.unwrap_err().code(), tonic::Code::FailedPrecondition, "call {at}");
    }
    assert_eq!(a.cas.held_action(&action).unwrap().result, b"a result");
}

/// Review 509 finding 3232: confirming the outputs of a result as large as one may be, held by
/// peers alone, takes a look at each, not at every pair of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirming_many_outputs_is_linear() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b"]);
    let a = cluster.node("a", settings(), true);
    let _b = cluster.node("b", settings(), true);
    let wanted: Vec<Digest> = (0..format::MAX_OUTPUTS as u32)
        .map(|at| Digest { sha: format::sha256(&at.to_le_bytes()), size: 1 })
        .collect();
    for chunk in wanted.chunks(MOST_PEER_DIGESTS) {
        let locations = chunk.iter().map(|digest| peer::location(digest, None, None)).collect();
        let request = peer_proto::CasAnnounceRequest { asker: asker("b"), locations };
        peer::serve_announce(&a.cas, request).unwrap();
    }
    let began = Instant::now();
    let missing = a.cas.find_missing(&wanted, true).await.unwrap();
    let took = began.elapsed();
    assert_eq!(missing.len(), wanted.len());
    assert!(took < Duration::from_secs(20), "{took:?}");
}

/// Review 509 finding 3237: an owner's answer naming a blob over and over, and its holders over
/// and over, is one place of it, of each holder once, wherever it is wanted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_answers_are_one() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b", "c"]);
    let a = cluster.node("a", settings(), true);
    let blob = owned(10, &["a", "b", "c"], "b", None);
    let sha = format::sha256(&blob);
    let (b, c) = (Cluster::address("b"), Cluster::address("c"));
    let peers: Vec<String> = [b.clone(), c.clone(), "nobody:7000".to_owned()]
        .iter()
        .cycle()
        .take(300)
        .cloned()
        .collect();
    let location = peer_proto::CasLocation {
        digest: sha.to_vec(),
        size: 10,
        peers,
        pack: None,
        data: Vec::new(),
        has_data: false,
    };
    let other =
        peer_proto::CasLocation { digest: format::sha256(b"another").to_vec(), ..location.clone() };
    let mut locations = vec![location; 1000];
    locations.push(other);
    *cluster.shared.locate_answer.lock().unwrap() =
        Some(peer_proto::CasLocateResponse { locations, site: String::new() });
    let holders = vec![Arc::<str>::from(b.as_str()), Arc::from(c.as_str())];
    let (answers, _) = peer::locate(&a.cas, &b, a.cas.peer_gen(), &[sha]).await.unwrap();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].1.holders, holders);
    let located = a.cas.locate(vec![sha; 3]).await;
    for location in located {
        assert_eq!(location.unwrap().holders, holders);
    }
}

/// Verifies `PeerCircuits` transitions: Closed -> Open (exponential backoff) -> Half-Open
/// (single concurrent probe, others fast-fail; dropped/cancelled probe releases slot) ->
/// Closed on success, stale-guard epoch/ring isolation (review 517 #3318), and `prune`.
#[test]
fn peer_circuit_breaker_backoff_half_open_and_cancel_safety() {
    let circuits = PeerCircuits::default();
    let peer = "10.0.0.2:9185";
    let t0 = Instant::now();

    // Closed state admits concurrent calls.
    let stale_closed = circuits.acquire_at(peer, 1, Some(1), t0).expect("closed admits first");
    let g2 = circuits.acquire_at(peer, 1, Some(1), t0).expect("closed admits concurrent");
    drop(g2);

    // Transition to Open (bumping state epoch) while `stale_closed` is still in flight.
    {
        let mut inner = circuits.inner.lock().unwrap();
        inner.next_state_epoch += 1;
        let epoch = inner.next_state_epoch;
        let st = inner.states.entry(peer.to_owned()).or_default();
        st.epoch = epoch;
        st.failures = 1;
        st.open_until = Some(t0 + CIRCUIT_BASE);
    }
    assert!(
        circuits.acquire_at(peer, 1, Some(1), t0 + Duration::from_secs(1)).is_none(),
        "open circuit must fast-fail"
    );

    // Half-open after backoff expiry: admits ONE probe, rejects concurrent callers.
    let half_open = t0 + CIRCUIT_BASE;
    let probe =
        circuits.acquire_at(peer, 1, Some(1), half_open).expect("half-open admits single probe");
    // Review 517 #3318: stale Closed guard finishing `Ok` must NOT clear the active Half-Open probe.
    stale_closed.succeeded();
    assert!(
        circuits.acquire_at(peer, 1, Some(1), half_open).is_none(),
        "half-open must still reject concurrent callers after stale Closed success"
    );

    // Dropping the probe without settling (cancellation) must release the probe slot.
    drop(probe);
    let probe2 = circuits
        .acquire_at(peer, 1, Some(1), half_open)
        .expect("cancelled probe must release half-open slot");
    // Review 526 #3382: pruning with `peer` still active must NOT strand the active Half-Open
    // probe; completing it closes the circuit cleanly.
    circuits.prune(&[peer.to_owned()], 2);
    probe2.succeeded();

    // Review 526 #3391: admissions from an older `peer_gen` (< installed_peer_gen) are rejected
    // without recreating circuit state for removed peers.
    assert!(circuits.acquire_at("10.0.0.99:9185", 1, Some(1), half_open).is_none());

    // Back to Closed: admits concurrent calls again at the current peer_gen.
    let mut pre_prune = circuits.acquire_at(peer, 2, Some(1), half_open).expect("closed admits");
    assert!(!pre_prune.is_site_verified(Some(1)));
    assert!(circuits.acquire_at(peer, 2, Some(1), half_open).is_some());

    // Review 556 #3584: a late reply from an older `peer_gen` must NOT restore site verification
    // cleared by `prune` for a retained peer address.
    circuits.prune(&[peer.to_owned()], 3);
    pre_prune.mark_site_verified(Some(1));
    pre_prune.succeeded();
    let mut gen3 = circuits.acquire_at(peer, 3, Some(1), half_open).expect("gen 3 admits");
    assert!(
        !gen3.is_site_verified(Some(1)),
        "stale gen 2 reply must not restore site verification for gen 3"
    );
    gen3.mark_site_verified(Some(1));
    gen3.succeeded();
    let gen3_again =
        circuits.acquire_at(peer, 3, Some(1), half_open).expect("gen 3 admits verified");
    assert!(gen3_again.is_site_verified(Some(1)), "current gen 3 incarnation 1 must be cached");
    // Board 15986: a reconnect (new transport incarnation 2) must immediately invalidate site
    // verification even on the same `peer_gen` and with no intervening circuit failure.
    assert!(
        !gen3_again.is_site_verified(Some(2)),
        "new transport incarnation must require fresh site verification"
    );
    let gen3_inc2 = circuits.acquire_at(peer, 3, Some(2), half_open).expect("gen 3 inc 2 admits");
    assert!(
        !gen3_inc2.is_site_verified(Some(2)),
        "new transport incarnation must not inherit prior incarnation's site verification"
    );
    drop(gen3_inc2);
    // Board 15986: even a same-`peer_gen` `prune` bumps `verify_epoch`, preventing an earlier
    // admitted guard (`gen3_again`) from restoring cleared verification on `succeeded()`.
    circuits.prune(&[peer.to_owned()], 3);
    gen3_again.succeeded();
    let post_same_gen_prune =
        circuits.acquire_at(peer, 3, Some(1), half_open).expect("post same-gen prune admits");
    assert!(
        !post_same_gen_prune.is_site_verified(Some(1)),
        "same-gen prune must not allow an earlier guard to restore site verification"
    );
    drop(post_same_gen_prune);

    // And a new gen 4 admission must not reuse gen 3 verification even before `prune`.
    let gen4 = circuits.acquire_at(peer, 4, Some(1), half_open).expect("gen 4 admits");
    assert!(
        !gen4.is_site_verified(Some(1)),
        "gen 4 must re-verify site rather than trusting gen 3"
    );
    drop(gen4);

    // Foreign peers are rejected until pruned by SetPeers, and stale pre-prune guards cannot
    // alter the new ring's circuit state.
    let pre_foreign_prune = circuits.acquire_at(peer, 4, Some(1), half_open).expect("gen 4 admits");
    {
        let mut inner = circuits.inner.lock().unwrap();
        inner.states.entry(peer.to_owned()).or_default().foreign = true;
    }
    assert!(circuits.acquire_at(peer, 4, Some(1), half_open + Duration::from_secs(3600)).is_none());
    circuits.prune(&[], 5);
    pre_foreign_prune.succeeded();
    assert!(circuits.acquire_at(peer, 5, Some(1), half_open).is_some());
}

/// Board 15987: a pack whose upload completed (even within the 2-day recent window, e.g. a
/// yesterday-dated pack uploaded today) stays `.pack` on disk until its batched index manifest is
/// durably written to `_cas/index/`. If the writer crashes before manifest publication, recovery
/// re-advertises the pack and `Flush` publishes its durable manifest before renaming it `.up`, so
/// a peerless reader discovers it through `_cas/index/` even without scanning `_cas/packs/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writer_crash_before_manifest_preserves_pack_across_date_rollover() {
    let cluster = Cluster::new();
    let unmanifested =
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() };
    let reader = cluster.node("reader", unmanifested.clone(), false);
    // Ensure reader finishes initial empty bootstrap BEFORE the pack uploads.
    reader.cas.indexed().await;

    let blob = noise(87, 2048);
    // Put blob on writer1 with `manifest_every = NEVER` so the pack uploads to `_cas/packs/`
    // without publishing a manifest yet, then simulate a crash before manifest publication.
    let writer1 = cluster.node("writer", unmanifested.clone(), false);
    writer1.put(&[&blob]).await;
    let deadline = Instant::now() + PATIENCE;
    while cluster.keys("_cas/packs/").await.is_empty() || writer1.cas.store.dirty() != 0 {
        assert!(Instant::now() < deadline, "pack never finished uploading and releasing dirty");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(cluster.keys("_cas/index/").await.is_empty(), "manifest must not have published yet");
    assert_eq!(writer1.cas.store.dirty(), 0, "dirty budget must be released after PUT");
    assert!(
        writer1.cas.store.pending_manifest() >= blob.len() as u64,
        "unmanifested pack must stay charged to pending_manifest with physical pack size until \
         manifest lands (got {})",
        writer1.cas.store.pending_manifest()
    );
    // The local file must STILL be `.pack` (NOT `.up`) because its manifest is not yet durable!
    let files_before_crash = writer1.files();
    assert_eq!(files_before_crash.len(), 1, "{files_before_crash:?}");
    assert!(
        files_before_crash[0].ends_with(".pack"),
        "pack must stay .pack until its manifest is durable: {files_before_crash:?}"
    );
    drop(writer1);

    // Simulate date rollover on the recovered pack file by renaming it to 3 days ago while keeping
    // the uploaded object at the same date key (or verifying recovery re-publishes a manifest for
    // the recovered `.pack` on restart): restart writer and run `Flush`.
    let writer2 = cluster.node("writer", unmanifested, false);
    writer2.flush().await;
    assert!(
        !cluster.keys("_cas/index/").await.is_empty(),
        "restarted writer Flush must publish durable manifest for unmanifested .pack"
    );
    assert!(
        writer2.files().iter().all(|name| name.ends_with(".up")),
        "pack must be renamed .up once its manifest is durable: {:?}",
        writer2.files()
    );

    // Block `_cas/packs/` LIST on the peerless reader (simulating date rollover past the 2-day
    // pack-scan window) and prove the reader still discovers the blob solely via `_cas/index/`!
    cluster.objects.rule(Op::List, "_cas/packs/", 8, Act::Refuse);
    assert_eq!(reader.get(&blob).await.as_deref(), Ok(&blob[..]));
    assert_eq!(
        reader.cas.find_missing(&[digest(&blob)], true).await.unwrap(),
        Vec::<Digest>::new()
    );
}

/// Boards 15954 & 15979: when the bounded digest index (`index_entries = 1`) evicts older entries,
/// durable blobs in already-seen manifests AND unmanifested packs (as well as local disk packs)
/// remain discoverable on `GetBlob` and `FindMissingBlobs` — including multi-digest requests
/// larger than `index_entries` — and bucket outages propagate `UNAVAILABLE` rather than
/// `NOT_FOUND`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_index_entries_remain_discoverable_on_get_and_find_missing() {
    let cluster = Cluster::new();
    let tiny_index = Settings {
        index_entries: 1,
        memory_bytes: 0,
        flush: Duration::from_millis(20),
        manifest_every: NEVER,
        ..settings()
    };

    // 1. Two durable blobs in manifested packs + a third durable blob in an unmanifested pack.
    let writer = cluster.node("writer", tiny_index.clone(), false);
    let b1 = noise(101, 2048);
    let b2 = noise(102, 2048);
    let b3 = noise(103, 2048);
    writer.put(&[&b1]).await;
    writer.flush().await;
    writer.put(&[&b2]).await;
    writer.flush().await;

    // Reader with `index_entries = 1` bootstraps both manifests: learning `b2` evicts `b1`!
    let reader = cluster.node("reader", tiny_index.clone(), false);
    reader.cas.indexed().await;
    assert!(reader.cas.index_has_evictions(), "1-entry index must have evicted older entry");

    // Both single-digest gets AND a multi-digest batch exceeding `index_entries = 1` succeed.
    assert_eq!(reader.get(&b1).await.as_deref(), Ok(&b1[..]));
    assert_eq!(reader.get(&b2).await.as_deref(), Ok(&b2[..]));
    let batch = reader.cas.get(&[digest(&b1), digest(&b2)], "").await;
    assert_eq!(batch[0].as_deref().ok(), Some(&b1[..]));
    assert_eq!(batch[1].as_deref().ok(), Some(&b2[..]));

    // `FindMissingBlobs` with both `confirm = false` and `confirm = true` reports neither missing.
    assert_eq!(
        reader.cas.find_missing(&[digest(&b1), digest(&b2)], false).await.unwrap(),
        Vec::<Digest>::new()
    );
    assert_eq!(
        reader.cas.find_missing(&[digest(&b1), digest(&b2)], true).await.unwrap(),
        Vec::<Digest>::new()
    );

    // 2. Third blob in an UNMANIFESTED pack (uploaded without manifest): after reader learns it
    //    and evicts it again by reading `b1`, reader still recovers `b3` from the already-seen
    //    unmanifested pack!
    let manifests_before = cluster.keys("_cas/index/").await.len();
    writer.put(&[&b3]).await;
    let deadline = Instant::now() + PATIENCE;
    while cluster.keys("_cas/packs/").await.len() < 3 {
        assert!(Instant::now() < deadline, "third pack never uploaded");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(cluster.keys("_cas/index/").await.len(), manifests_before);
    assert_eq!(reader.get(&b3).await.as_deref(), Ok(&b3[..]));
    // Evict `b3` from reader's 1-entry index by reading `b1`, then recover `b3` again!
    assert_eq!(reader.get(&b1).await.as_deref(), Ok(&b1[..]));
    assert_eq!(reader.get(&b3).await.as_deref(), Ok(&b3[..]));
    assert_eq!(
        reader.cas.find_missing(&[digest(&b1), digest(&b2), digest(&b3)], true).await.unwrap(),
        Vec::<Digest>::new()
    );

    // 3. Local-only (un-uploaded) evicted blob on writer is recovered from local pack table.
    let paused_writer = cluster.node(
        "local_only",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    let l1 = noise(104, 1024);
    let l2 = noise(105, 1024);
    paused_writer.put(&[&l1]).await;
    paused_writer.put(&[&l2]).await;
    assert!(paused_writer.cas.index_has_evictions());
    assert_eq!(paused_writer.get(&l1).await.as_deref(), Ok(&l1[..]));
    assert_eq!(
        paused_writer.cas.find_missing(&[digest(&l1), digest(&l2)], true).await.unwrap(),
        Vec::<Digest>::new()
    );

    // 4. Bucket outage during evicted recovery returns `UNAVAILABLE`, never `NOT_FOUND`.
    let cold_tiny = cluster.node("cold_tiny", tiny_index, false);
    cold_tiny.cas.indexed().await;
    // Ensure `b1` is evicted by touching `b2`.
    assert_eq!(cold_tiny.get(&b2).await.as_deref(), Ok(&b2[..]));
    cluster.objects.rule(Op::List, "_cas/index/", 8, Act::Refuse);
    let err = cold_tiny.get(&b1).await.unwrap_err();
    assert_eq!(err, tonic::Code::Unavailable, "outage during evicted scan must be UNAVAILABLE");
}

/// Review 562 #3604 & review 563 #3619: when pack PUTs succeed but `_cas/index/` manifest PUTs
/// fail (index-only outage), non-evictable `.pack` files stay bounded by `disk_bytes` via
/// `pending_manifest` charging actual physical `.pack` file bytes (including record headers, TOC,
/// and trailer, exercised with both large and tiny 16-byte blobs), returning `RESOURCE_EXHAUSTED`
/// instead of filling the host filesystem, and recover cleanly once manifest PUTs succeed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn index_only_outage_bounds_pending_manifest_disk_admission() {
    let cluster = Cluster::new();
    let tight = Settings {
        disk_bytes: 2560,
        large_blob_bytes: 1024,
        flush: Duration::from_millis(20),
        manifest_every: Duration::from_millis(50),
        ..settings()
    };
    let writer = cluster.node("writer", tight, false);
    // Refuse every manifest PUT while letting pack PUTs succeed.
    cluster.objects.rule(Op::Put, "_cas/index/", 100, Act::Refuse);

    let b1 = noise(201, 1024);
    let b2 = noise(202, 1024);
    let b3 = noise(203, 1024);
    writer.put(&[&b1]).await;
    writer.put(&[&b2]).await;
    let deadline = Instant::now() + PATIENCE;
    while cluster.keys("_cas/packs/").await.len() < 2 || writer.cas.store.dirty() != 0 {
        assert!(Instant::now() < deadline, "packs never uploaded under index-only outage");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let on_disk_bytes: u64 = writer
        .files()
        .iter()
        .map(|name| std::fs::metadata(writer.dir.join("cas").join(name)).unwrap().len())
        .sum();
    assert_eq!(
        writer.cas.store.pending_manifest(),
        on_disk_bytes,
        "pending_manifest must charge full physical .pack size (headers + TOC + trailer)"
    );
    assert!(on_disk_bytes > 2048, "physical sealed .pack files must exceed raw payload sum (2048)");

    // Third put MUST be rejected with RESOURCE_EXHAUSTED because physical pending-manifest bytes
    // leave no room for 1024 more bytes under `disk_bytes = 2560`.
    let res = writer.cas.put(vec![(digest(&b3), b3.clone())]).await;
    assert_eq!(
        res[0].as_ref().unwrap_err().code(),
        tonic::Code::ResourceExhausted,
        "pending manifests must count against disk_bytes admission"
    );

    // Clear the index outage: periodic/kicked manifest publication drains `pending_manifest` and
    // admits `b3`.
    cluster.objects.clear();
    let deadline = Instant::now() + PATIENCE;
    while writer.cas.store.pending_manifest() != 0 {
        assert!(Instant::now() < deadline, "pending_manifest never drained after outage cleared");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    writer.put(&[&b3]).await;
    writer.flush().await;
    assert_eq!(writer.get(&b3).await.as_deref(), Ok(&b3[..]));

    // Small-record subtest (#3619): tiny 16-byte blobs under index-only outage still charge their
    // full physical sealed `.pack` size (headers + TOC + trailer >> 16 B) to `pending_manifest`,
    // bounding pinned on-disk bytes rather than allowing unbounded packs.
    let small_writer = cluster.node(
        "small_writer",
        Settings {
            disk_bytes: 512,
            pack_bytes: 1,
            flush: Duration::from_millis(20),
            manifest_every: Duration::from_millis(50),
            ..settings()
        },
        false,
    );
    cluster.objects.rule(Op::Put, "_cas/index/", 100, Act::Refuse);
    let mut exhausted = false;
    for i in 0u64..16 {
        let tiny_blob = noise(300 + i, 16);
        let r = small_writer.cas.put(vec![(digest(&tiny_blob), tiny_blob)]).await;
        if let Err(status) = &r[0] {
            assert_eq!(status.code(), tonic::Code::ResourceExhausted);
            exhausted = true;
            break;
        }
        // Wait for the tiny sealed pack to finish PUTting so its physical size moves to
        // `pending_manifest`.
        let d = Instant::now() + PATIENCE;
        while small_writer.cas.store.dirty() != 0 {
            assert!(Instant::now() < d, "small pack never finished uploading");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    assert!(
        exhausted,
        "tiny 16-byte blobs must hit RESOURCE_EXHAUSTED via physical pending_manifest"
    );
    assert!(
        small_writer.cas.store.pending_manifest() >= 256,
        "physical pending_manifest must include record headers, TOC, and trailer: {}",
        small_writer.cas.store.pending_manifest()
    );
    cluster.objects.clear();
}

/// Review 562 #3606 & review 563 #3617/#3618: after `GetBlob` detects a corrupt local-only blob
/// and forgets it via `forget_placed`, `FindMissingBlobs` must NOT resurrect the corrupt
/// coordinate from `Pack.entries` even after index eviction, `Flush` must STILL return `DATA_LOSS`
/// because `Pack.entries` keeps the original upload inventory intact, and a repair `PutBlob` must
/// write a fresh readable copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_local_blob_not_resurrected_by_evicted_local_lookup() {
    let cluster = Cluster::new();
    let local_only = Settings {
        index_entries: 1,
        memory_bytes: 0,
        flush: NEVER,
        manifest_every: NEVER,
        ..settings()
    };
    let node = cluster.node("node", local_only, false);
    let b1 = noise(211, 2048);
    let b2 = noise(212, 2048);
    node.put(&[&b1]).await;
    node.put(&[&b2]).await;
    assert!(node.cas.index_has_evictions());

    // Corrupt `b1`'s bytes inside the local `.open` pack on disk (keeping `b2` intact).
    let pack_name = node.files().into_iter().find(|n| n.ends_with(".open")).unwrap();
    let pack_path = node.dir.join("cas").join(pack_name);
    let mut raw = std::fs::read(&pack_path).unwrap();
    // Flip a byte inside record 0 (`b1` starts right after the 64-byte record header).
    raw[80] ^= 0xff;
    std::fs::write(&pack_path, &raw).unwrap();

    // `GetBlob(b1)` detects corruption and marks `(pack, b1, stored_corrupt)` corrupt without
    // deleting it from `Pack.entries`.
    assert_eq!(node.get(&b1).await, Err(tonic::Code::NotFound));
    // `FindMissingBlobs` must report `b1` missing (never restored by `lookup_local_batch`).
    assert_eq!(
        node.cas.find_missing(&[digest(&b1), digest(&b2)], true).await.unwrap(),
        vec![digest(&b1)]
    );
    // Review 564 #3631: a repair `PutBlob(b1)` BEFORE `Flush` appends healthy `b1` at a fresh
    // offset in the SAME still-open `.open` pack. The earlier per-offset corruption marker must
    // NOT hide the repaired record — neither on immediate `GetBlob(b1)` nor after evicting `b1`
    // from the 1-entry index via `b2`!
    node.put(&[&b1]).await;
    assert_eq!(node.get(&b1).await.as_deref(), Ok(&b1[..]));
    assert_eq!(node.get(&b2).await.as_deref(), Ok(&b2[..]));
    assert!(node.entry(&b1).is_none(), "touching b2 must evict repaired b1 from 1-entry index");
    assert_eq!(node.get(&b1).await.as_deref(), Ok(&b1[..]));
    assert_eq!(
        node.cas.find_missing(&[digest(&b1), digest(&b2)], true).await.unwrap(),
        Vec::<Digest>::new(),
        "repaired b1 in the same open pack must remain discoverable after index eviction"
    );
    // `Flush` MUST still report `DATA_LOSS` for the original corrupt record (#3617) while
    // repacking and uploading intact `b2` AND the repaired `b1` record into the bucket.
    let flush_err = node.cas.flush().await.expect_err("Flush must report DATA_LOSS for corrupt b1");
    assert_eq!(flush_err.code(), tonic::Code::DataLoss, "{flush_err:?}");
    let cold = cluster.node("cold", settings(), false);
    assert_eq!(cold.get(&b1).await.as_deref(), Ok(&b1[..]));
    assert_eq!(cold.get(&b2).await.as_deref(), Ok(&b2[..]));
}

/// Review 562 #3607 & #3608 & #3609 & #3611, review 563 #3620 & #3622 & #3623 & #3625 & #3627:
/// - Retired bucket coordinates survive `index_entries = 1` eviction so old manifests never
///   resurrect a deleted pack in `FindMissingBlobs`.
/// - When a newer manifest's pack is deleted while an older manifest's pack still holds an intact
///   copy, evicted `GetBlob` deterministically tries & retires the dead newer pack first, resumes
///   the scan, and returns the older intact blob.
/// - Exhausting `EvictedBudget` reports an error (surfaced as `UNAVAILABLE`), and the resumable
///   manifest cursor advances across retries to reach later manifests on a busy day (#3625).
/// - `PutActionResult` + `Flush` on a peerless host succeeds both when outputs are already durable
///   AND when `outputs.len() > index_entries` outputs are still local-only and upload after
///   admission (#3620).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_retirement_fallback_budget_and_action_flush() {
    let cluster = Cluster::new();
    let tiny = Settings {
        index_entries: 1,
        memory_bytes: 0,
        flush: NEVER,
        manifest_every: NEVER,
        ..settings()
    };

    // 1. Write `b1` on both `writer` and `writer_dup` before either flushes (with `flush: NEVER`,
    //    no auto-flush timer can reorder them; #3627) so `pack1` lands in older manifest 1 and
    //    `pack2` lands in strictly newer manifest 2, then `b2` in pack 3 + manifest 3.
    let writer = cluster.node("writer", tiny.clone(), false);
    let writer_dup = cluster.node("writer_dup", tiny.clone(), false);
    let b1 = noise(221, 2048);
    let b2 = noise(222, 2048);
    writer.put(&[&b1]).await;
    writer_dup.put(&[&b1]).await;
    writer.flush().await;
    let pack1 = cluster.keys("_cas/packs/").await.into_iter().next().unwrap();
    // Ensure manifest 2 has a strictly larger millisecond prefix than manifest 1.
    tokio::time::sleep(Duration::from_millis(5)).await;
    writer_dup.flush().await;
    let packs_after_dup = cluster.keys("_cas/packs/").await;
    assert_eq!(packs_after_dup.len(), 2);
    let pack2 = packs_after_dup.into_iter().find(|k| k != &pack1).unwrap();

    tokio::time::sleep(Duration::from_millis(5)).await;
    writer.put(&[&b2]).await;
    writer.flush().await;

    // 2. Delete newer `pack2` while keeping older `pack1` intact (#3608, #3627).
    use bucket_cell::bucket::Bucket as _;
    cluster.raw.delete(&pack2).await.unwrap();
    let reader = cluster.node("reader", tiny.clone(), false);
    reader.cas.indexed().await;
    // Touch `b2` so `b1` is evicted from the 1-entry index.
    assert_eq!(reader.get(&b2).await.as_deref(), Ok(&b2[..]));
    assert!(reader.cas.index_has_evictions());
    // `GetBlob(b1)` must deterministically try dead newer `pack2` first, retire it, resume
    // `lookup_evicted`, find intact `pack1`, and succeed!
    assert_eq!(reader.get(&b1).await.as_deref(), Ok(&b1[..]));
    assert!(
        reader.cas.is_pack_retired(&pack2),
        "stale newer pack2 must have been tried and retired before falling back to pack1"
    );

    // 3. Now delete `pack1` too (#3607, #3623): read `b1` (retires `pack1`), touch `b2` (evicts
    //    `b1` from `index`), then `FindMissingBlobs(b1)` MUST report `b1` missing rather than
    //    resurrecting `pack1` or `pack2` from the old manifests!
    cluster.raw.delete(&pack1).await.unwrap();
    let reader2 = cluster.node("reader2", tiny.clone(), false);
    reader2.cas.indexed().await;
    assert_eq!(reader2.get(&b1).await, Err(tonic::Code::NotFound));
    assert_eq!(reader2.get(&b2).await.as_deref(), Ok(&b2[..]));
    assert_eq!(
        reader2.cas.find_missing(&[digest(&b1)], true).await.unwrap(),
        vec![digest(&b1)],
        "evicted retirement must prevent old manifests from resurrecting deleted packs"
    );

    // 4. Budget exhaustion & resumable cursor in `lookup_evicted_with_budget` (#3609, #3625):
    //    with `max_manifests = 1` across 3 manifests, an absent digest returns an error, AND
    //    repeated calls for `b2` (which lives in manifest 3, the oldest-cursor's third step)
    //    advance the cursor and discover `b2` instead of repeating manifest 1 forever!
    let absent = noise(223, 512);
    let wanted_absent = HashSet::from([digest(&absent)]);
    let empty_exclude = HashSet::new();
    let tiny_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 1,
        max_pages: 1,
        max_manifests: 1,
        max_packs: 1,
        max_seen_packs: 8,
    };
    let (found, err) = remote::lookup_evicted_with_budget(
        &reader2.cas,
        &wanted_absent,
        &empty_exclude,
        tiny_budget,
    )
    .await;
    assert!(found.is_empty());
    assert!(
        err.is_some(),
        "exhausting evicted-scan budget with unresolved digests must return an error"
    );

    // Resumable cursor (#3625): give enough page budget to list day + 1 manifest page, but cap
    // `max_manifests = 1`; searching for `b2` (which is in the 3rd manifest) across at most 4
    // retries must advance the cursor and find `b2`!
    let cursor_node = cluster.node("cursor_node", tiny.clone(), false);
    cursor_node.cas.indexed().await;
    // Evict `b2` from `cursor_node`'s 1-entry index by learning a dummy digest.
    let d_dummy = noise(229, 128);
    cursor_node.put(&[&d_dummy]).await;
    let wanted_b2 = HashSet::from([digest(&b2)]);
    let step_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 128,
        max_pages: 8,
        max_manifests: 1,
        max_packs: 0,
        max_seen_packs: 64,
    };
    let mut found_b2 = false;
    for _ in 0..4 {
        let (found, _err) = remote::lookup_evicted_with_budget(
            &cursor_node.cas,
            &wanted_b2,
            &empty_exclude,
            step_budget,
        )
        .await;
        if found.contains_key(&digest(&b2)) {
            found_b2 = true;
            break;
        }
    }
    assert!(found_b2, "resumable evicted cursor must advance past earlier manifests to find b2");

    // 5. `PutActionResult` + `Flush` with `outputs.len() > index_entries` on a peerless host:
    //    (a) already-durable outputs (#3611), AND
    //    (b) local-only UNFLUSHED outputs uploaded AFTER admission (#3620)!
    let o1 = noise(224, 1024);
    let o2 = noise(225, 1024);
    writer.put(&[&o1]).await;
    writer.flush().await;
    writer.put(&[&o2]).await;
    writer.flush().await;
    let action_node = cluster.node("action_node", tiny.clone(), false);
    action_node.cas.indexed().await;
    assert!(action_node.cas.index_has_evictions());
    let action_sha = format::sha256(b"action-with-two-evicted-outputs");
    action_node
        .cas
        .put_action(action_sha, b"ok-result".to_vec(), &[digest(&o1), digest(&o2)])
        .await
        .expect("put_action must admit durable outputs exceeding index_entries");
    action_node.flush().await;
    let got = action_node.cas.get_action(action_sha).await.unwrap().expect("action must persist");
    assert_eq!(got.result, b"ok-result");

    // (b) Unflushed local-only outputs admitted BEFORE upload on a peerless host with
    //     `index_entries = 1` (#3620): `confirm_remote` attaches each uploaded output directly
    //     onto the queued action so `Flush` succeeds rather than timing out on `action_patience`.
    let action_post = cluster.node(
        "action_post_upload",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            pack_bytes: 512,
            action_patience: Duration::from_secs(3),
            ..settings()
        },
        false,
    );
    let u1 = noise(226, 1024);
    let u2 = noise(227, 1024);
    action_post.put(&[&u1]).await;
    action_post.put(&[&u2]).await;
    assert!(action_post.cas.index_has_evictions());
    let action_sha2 = format::sha256(b"action-with-two-unflushed-outputs");
    action_post
        .cas
        .put_action(action_sha2, b"post-upload-ok".to_vec(), &[digest(&u1), digest(&u2)])
        .await
        .expect("put_action must admit unflushed local outputs exceeding index_entries");
    action_post.flush().await;
    let got2 = action_post
        .cas
        .get_action(action_sha2)
        .await
        .unwrap()
        .expect("post-upload action persists");
    assert_eq!(got2.result, b"post-upload-ok");
}

/// Review 562 #3612: a peer holding local-only blobs with `memory_bytes = 0` and `index_entries = 1`
/// must still serve evicted local-only blobs on both `CasRead` (hinted read) and `CasLocate`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_reads_and_locate_serve_evicted_local_only_blobs() {
    let cluster = Cluster::new();
    let tiny_local = Settings {
        index_entries: 1,
        memory_bytes: 0,
        flush: NEVER,
        manifest_every: NEVER,
        ..settings()
    };
    let holder = cluster.node("holder", tiny_local.clone(), true);
    let requester = cluster.node("requester", tiny_local, true);
    cluster.members(&["holder", "requester"]);

    let b1 = noise(231, 2048);
    let b2 = noise(232, 2048);
    holder.put(&[&b1]).await;
    holder.put(&[&b2]).await;
    assert!(holder.cas.index_has_evictions());

    // Direct hinted peer read (`CasRead` -> `Cas::held_with`) serves evicted `b1`.
    let holder_addr = Cluster::address("holder");
    let got = requester.cas.get(&[digest(&b1)], &holder_addr).await;
    assert_eq!(got[0].as_deref().ok(), Some(&b1[..]));

    // Review 564 #3630: a single batched `CasRead` requesting BOTH evicted `b1` AND currently
    // indexed `b2` (with `index_entries = 1`, `memory_bytes = 0`) must return BOTH blobs —
    // placing recovered `b1` into the 1-entry index must NOT evict and drop `b2` from the same
    // batch!
    holder.put(&[&b2]).await; // Ensure `b2` is the sole entry in `holder`'s 1-entry index.
    assert!(holder.entry(&b2).is_some() && holder.entry(&b1).is_none());
    let mut batch_stream = peer::serve_read(
        &holder.cas,
        peer_proto::CasReadRequest {
            asker: Some(peer_proto::CasAsker {
                bucket: "test".to_owned(),
                home: 0,
                root: 0,
                address: Cluster::address("requester"),
                site: String::new(),
            }),
            digests: vec![digest(&b1).sha.to_vec(), digest(&b2).sha.to_vec()],
            offset: 0,
            limit: 0,
        },
    )
    .await
    .unwrap();
    let mut assembled: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    while let Some(chunk) = batch_stream.next().await {
        let chunk = chunk.unwrap();
        assembled.entry(chunk.digest).or_default().extend_from_slice(&chunk.data);
    }
    let returned: HashSet<Vec<u8>> = assembled.into_values().collect();
    assert!(returned.contains(&b1), "batched peer read must include evicted b1");
    assert!(returned.contains(&b2), "batched peer read must not evict and omit indexed b2");

    // `CasLocate` on `holder` directly also reports `b1` with `holder` listed as a peer holder.
    let loc_resp = peer::serve_locate(
        &holder.cas,
        peer_proto::CasLocateRequest {
            asker: Some(peer_proto::CasAsker {
                bucket: "test".to_owned(),
                home: 0,
                root: 0,
                address: Cluster::address("requester"),
                site: String::new(),
            }),
            digests: vec![digest(&b1).sha.to_vec()],
        },
    )
    .unwrap();
    assert_eq!(loc_resp.locations.len(), 1);
    assert_eq!(loc_resp.locations[0].size, b1.len() as u64);
    assert!(loc_resp.locations[0].peers.iter().any(|p| p == &holder_addr));
}

/// Review 564 #3628: when a 404 on blob `b1` retires its bucket pack in `retired_packs`, every
/// sibling blob `b2` still present in the in-memory `index` pointing to that same deleted pack
/// must immediately be treated as absent by `FindMissingBlobs`, `located_here`, `PutBlob`, and
/// pending action uploads so a repair `PutBlob(b2)` writes a fresh copy instead of silently
/// deduplicating against the deleted pack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_pack_invalidates_sibling_puts_and_find_missing() {
    let cluster = Cluster::new();
    let base = Settings {
        index_entries: 100,
        memory_bytes: 0,
        flush: NEVER,
        manifest_every: NEVER,
        ..settings()
    };
    let writer = cluster.node("writer", base.clone(), false);
    let b1 = noise(241, 1024);
    let b2 = noise(242, 1024);
    // Put both siblings in the SAME pack and flush.
    writer.put(&[&b1, &b2]).await;
    writer.flush().await;
    let packs = cluster.keys("_cas/packs/").await;
    assert_eq!(packs.len(), 1, "both siblings must share one pack");
    let shared_pack = packs[0].clone();

    // Reader with large `index_entries = 100` (no eviction) learns both `b1` and `b2` from the
    // shared pack.
    let reader = cluster.node("reader", base, false);
    reader.cas.indexed().await;
    assert!(!reader.cas.index_has_evictions());
    assert!(reader.entry(&b1).is_some() && reader.entry(&b2).is_some());

    // Delete the shared pack; reading `b1` hits 404 and retires `shared_pack`.
    cluster.raw.delete(&shared_pack).await.unwrap();
    assert_eq!(reader.get(&b1).await, Err(tonic::Code::NotFound));
    assert!(reader.cas.is_pack_retired(&shared_pack));

    // Sibling `b2` is still in `index`, but its pack is retired: `FindMissingBlobs` must report
    // `b2` missing, `located_here` must not advertise the dead pack, and a repair `PutBlob(b2)`
    // MUST write a new copy rather than deduplicating against `shared_pack`.
    assert_eq!(
        reader.cas.find_missing(&[digest(&b2)], true).await.unwrap(),
        vec![digest(&b2)],
        "sibling in retired pack must be reported missing"
    );
    assert!(
        reader.cas.located_here(&format::sha256(&b2)).is_none(),
        "sibling in retired pack must not be advertised by located_here"
    );
    reader.put(&[&b2]).await;
    reader.flush().await;

    let cold = cluster.node("cold", settings(), false);
    assert_eq!(cold.get(&b2).await.as_deref(), Ok(&b2[..]));
}

/// Review 564 #3629: with 257 manifests (`> 256` default `EVICTED_BUDGET.max_manifests`) and an
/// unmanifested pack on a host with evicted index entries (`index_entries = 1`):
/// - `FindMissingBlobs` and `GetBlob` for a brand-new absent digest must return missing /
///   `NOT_FOUND` immediately (via the lock-free `BucketBloom`), never looping on `UNAVAILABLE`.
/// - `FindMissingBlobs` and `GetBlob` for an evicted digest in an unlisted pack must succeed on
///   the first call because Phase 2 runs independently of Phase 1 exhausting `max_manifests`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_manifests_do_not_starve_negative_lookups_or_unlisted_packs() {
    let cluster = Cluster::new();
    let writer = cluster.node(
        "writer",
        Settings {
            index_entries: 16,
            memory_bytes: 0,
            flush: Duration::from_millis(20),
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    let day = format::date(writer.cas.bucket_now());

    // Seed 257 distinct manifests (`> 256` default `max_manifests`) into the bucket.
    for i in 0..257u64 {
        let sha = format::sha256(&format!("many-manifests-blob-{i}").into_bytes());
        let pack_key: Arc<str> = Arc::from(format!("_cas/packs/{day}/{i:032x}.pack"));
        let table = Table {
            entries: vec![(
                sha,
                format::Stored {
                    offset: format::HEADER,
                    len: 16,
                    raw_len: 16,
                    encoding: format::Encoding::Raw,
                    crc: 0,
                },
            )],
        };
        let manifest_key = format!("_cas/index/{day}/{i:016x}-0000000000000001.idx");
        let bytes = format::encode_manifest(&[format::Listed { key: pack_key, table }]);
        cluster.raw.put(&manifest_key, bytes.into(), PutMode::Create).await.unwrap();
    }
    assert_eq!(cluster.keys("_cas/index/").await.len(), 257);

    // Upload one real UNMANIFESTED pack via `writer`'s auto-flush (`manifest_every: NEVER`).
    let unlisted_blob = noise(251, 2048);
    writer.put(&[&unlisted_blob]).await;
    let deadline = Instant::now() + PATIENCE;
    while cluster.keys("_cas/packs/").await.is_empty() {
        assert!(Instant::now() < deadline, "unlisted pack never uploaded");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(cluster.keys("_cas/index/").await.len(), 257);

    // Boot a reader with `index_entries = 1`: bootstrap ingests all 257 manifests + the unlisted
    // pack, causing index evictions and marking `BucketBloom` complete.
    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    assert_eq!(
        reader.cas.counts.corrupt.load(Ordering::Relaxed),
        0,
        "all 257 seeded manifests must decode cleanly"
    );
    assert!(reader.cas.index_has_evictions());

    // 1. Brand-new absent digest must return missing / NOT_FOUND immediately, never UNAVAILABLE.
    let brand_new = noise(252, 512);
    assert_eq!(
        reader.cas.find_missing(&[digest(&brand_new)], true).await.unwrap(),
        vec![digest(&brand_new)],
        "new digest must not fail UNAVAILABLE with 257 manifests"
    );
    assert_eq!(reader.get(&brand_new).await, Err(tonic::Code::NotFound));

    // 2. Evict `unlisted_blob` from `reader`'s 1-entry index, then verify BOTH `FindMissingBlobs`
    //    and `GetBlob` recover it from the unlisted pack on the first call despite 257 manifests.
    reader.put(&[&noise(253, 512)]).await;
    assert!(reader.entry(&unlisted_blob).is_none());
    assert_eq!(
        reader.cas.find_missing(&[digest(&unlisted_blob)], true).await.unwrap(),
        Vec::<Digest>::new(),
        "evicted blob in unlisted pack must be found by FindMissingBlobs despite 257 manifests"
    );
    reader.put(&[&noise(254, 512)]).await;
    assert!(reader.entry(&unlisted_blob).is_none());
    assert_eq!(
        reader.get(&unlisted_blob).await.as_deref(),
        Ok(&unlisted_blob[..]),
        "evicted blob in unlisted pack must be readable by GetBlob despite 257 manifests"
    );
}

fn encode_single_blob_pack(raw: &[u8]) -> (Vec<u8>, Table) {
    let sha = format::sha256(raw);
    let record = format::Record::of(sha, raw, 0);
    let stored = record.stored_at(0);
    let mut bytes = record.encode();
    let records_end = bytes.len() as u64;
    let table = Table { entries: vec![(sha, stored)] };
    bytes.extend_from_slice(&table.encode(records_end));
    (bytes, table)
}

/// Board 16053 (review 565 #3632): after a writer flushes `A` and `B` in one pack and that bucket
/// pack disappears (404 retiring the pack), the writer's local `.up` copy is evictable and will
/// NOT be re-uploaded by `Flush`. A repair `PutBlob(B)` MUST NOT deduplicate on `local.own` — it
/// must write a fresh pinned copy that `Flush` uploads so `B` survives local disk eviction!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repair_put_does_not_deduplicate_on_evictable_retired_own_pack() {
    let cluster = Cluster::new();
    let writer = cluster.node(
        "writer",
        Settings {
            index_entries: 100,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    let a_blob = noise(261, 1024);
    let b_blob = noise(262, 1024);
    writer.put(&[&a_blob, &b_blob]).await;
    writer.flush().await;
    let packs = cluster.keys("_cas/packs/").await;
    assert_eq!(packs.len(), 1);
    let dead_pack = packs[0].clone();

    // Delete the bucket pack and retire it on `writer` (as happens after a local read error on A
    // falls through to the bucket and observes 404). `writer` still holds its evictable local
    // `.up` pack with `entry.local.own == true` for `b_blob`.
    cluster.raw.delete(&dead_pack).await.unwrap();
    writer.cas.retire_pack(&Arc::from(dead_pack.as_str()));
    assert!(writer.cas.is_pack_retired(&dead_pack));

    // Repair `PutBlob(b_blob)` + `Flush` must write and upload a NEW pack (not deduplicate against
    // the evictable `.up` copy).
    writer.put(&[&b_blob]).await;
    writer.flush().await;
    assert_eq!(
        cluster.keys("_cas/packs/").await.len(),
        1,
        "repair PutBlob + Flush must upload a fresh bucket pack for b_blob"
    );

    // Evict all local disk packs on `writer` and verify a cold reader retrieves `b_blob` from the
    // bucket.
    writer.cas.evict_soon(0);
    assert!(eventually(|| writer.cas.store.bytes() == 0).await);
    let cold = cluster.node("cold", settings(), false);
    assert_eq!(cold.get(&b_blob).await.as_deref(), Ok(&b_blob[..]));
}

/// Board 16054 (review 565 #3633): the public `FindMissingBlobs` RPC uses `confirm = false`. When
/// reader 1 has retired a missing pack (via 404 on sibling `A`) and asks sibling `B`'s owner
/// (reader 2, which still advertises the stale remote pack with no local copy/bytes), `Cas::locate`
/// must filter out the locally retired remote coordinate so `FindMissingBlobs([B], false)` reports
/// `B` missing and allows the client to upload a repair.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unconfirmed_find_missing_ignores_peers_retired_pack_coordinate() {
    let cluster = Cluster::new();
    let cfg = Settings {
        index_entries: 100,
        memory_bytes: 0,
        flush: NEVER,
        manifest_every: NEVER,
        ..settings()
    };
    let writer = cluster.node("writer", cfg.clone(), false);
    let r1 = cluster.node("r1", cfg.clone(), true);
    let r2 = cluster.node("r2", cfg, true);
    cluster.members(&["r1", "r2"]);
    let r2_addr = Cluster::address("r2");
    let members = vec![Cluster::address("r1"), r2_addr.clone()];

    // Pick `b_blob` owned by `r2` so `r1` queries `r2` during `Cas::locate`.
    let a_blob = noise(270, 512);
    let mut seed = 271u64;
    let b_blob = loop {
        let candidate = noise(seed, 512);
        seed += 1;
        if Cas::owner_of(&members, &format::sha256(&candidate)) == Some(r2_addr.as_str()) {
            break candidate;
        }
    };
    writer.put(&[&a_blob, &b_blob]).await;
    writer.flush().await;
    let packs = cluster.keys("_cas/packs/").await;
    assert_eq!(packs.len(), 1);
    let shared_pack = packs[0].clone();

    // Both readers bootstrap and index `shared_pack` (remote-only, no local copies).
    r1.cas.indexed().await;
    r2.cas.indexed().await;
    assert_eq!(r1.cas.find_missing(&[digest(&b_blob)], false).await.unwrap(), Vec::<Digest>::new());
    assert_eq!(r2.cas.find_missing(&[digest(&b_blob)], false).await.unwrap(), Vec::<Digest>::new());

    // Delete `shared_pack`; `r1` observes 404 on `a_blob` and retires `shared_pack`, while `r2`
    // still holds the stale coordinate for `b_blob`.
    cluster.raw.delete(&shared_pack).await.unwrap();
    assert_eq!(r1.get(&a_blob).await, Err(tonic::Code::NotFound));
    assert!(r1.cas.is_pack_retired(&shared_pack));

    // Public RPC path (`confirm = false`) on `r1` must report `b_blob` missing even though owner
    // `r2` still advertises the retired `shared_pack`.
    assert_eq!(
        r1.cas.find_missing(&[digest(&b_blob)], false).await.unwrap(),
        vec![digest(&b_blob)],
        "unconfirmed FindMissingBlobs must not trust a peer's locally-retired pack coordinate"
    );
}

/// Board 16055 (review 565 #3634): a bootstrapped reader with evicted index entries that is
/// disconnected for multiple days (> 2 days) must catch up all missed day prefixes for BOTH
/// manifests and unlisted packs upon reconnecting so `BucketBloom` never hides durable blobs
/// written during the outage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_after_multi_day_gap_catches_up_missed_days() {
    let cluster = Cluster::new();
    let day_ms: u64 = 86_400_000;
    let day1_ms: u64 =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64;
    let d0_str = format::date(day1_ms - day_ms);
    let d1_str = format::date(day1_ms);
    let day2_str = format::date(day1_ms + day_ms);
    let day5_ms = day1_ms + 4 * day_ms;

    // Seed two Day 1 blobs so reader with `index_entries = 1` has evictions after bootstrap.
    for (idx, seed) in [(1u64, 281u64), (2u64, 282u64)] {
        let blob = noise(seed, 512);
        let (pack_bytes, table) = encode_single_blob_pack(&blob);
        let pack_key: Arc<str> = Arc::from(format!("_cas/packs/{d1_str}/{idx:032x}.pack"));
        cluster.raw.put(&pack_key, pack_bytes.into(), PutMode::Create).await.unwrap();
        let idx_bytes = format::encode_manifest(&[format::Listed { key: pack_key, table }]);
        let idx_key = format!("_cas/index/{d1_str}/{idx:016x}-0000000000000001.idx");
        cluster.raw.put(&idx_key, idx_bytes.into(), PutMode::Create).await.unwrap();
    }

    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    assert!(reader.cas.index_has_evictions());

    // Simulate a multi-day disconnect: another host writes a manifested blob AND an unlisted-pack
    // blob on Day 2 (`day2_str`), then reader wakes up on Day 5 (3 days later — outside
    // `[Day 5, Day 4]`!).
    let day2_manifested = noise(283, 1024);
    let (m_pack_bytes, m_table) = encode_single_blob_pack(&day2_manifested);
    let m_pack_key: Arc<str> = Arc::from(format!("_cas/packs/{day2_str}/{:032x}.pack", 3u64));
    cluster.raw.put(&m_pack_key, m_pack_bytes.into(), PutMode::Create).await.unwrap();
    let m_idx_bytes =
        format::encode_manifest(&[format::Listed { key: m_pack_key, table: m_table }]);
    let m_idx_key = format!("_cas/index/{day2_str}/{:016x}-0000000000000001.idx", 3u64);
    cluster.raw.put(&m_idx_key, m_idx_bytes.into(), PutMode::Create).await.unwrap();

    let day2_unlisted = noise(284, 1024);
    let (u_pack_bytes, _) = encode_single_blob_pack(&day2_unlisted);
    let u_pack_key = format!("_cas/packs/{day2_str}/{:032x}.pack", 4u64);
    cluster.raw.put(&u_pack_key, u_pack_bytes.into(), PutMode::Create).await.unwrap();

    // Review 566 #3638: also upload a LATE previous-day (`d0_str`, Day 0) unlisted pack AFTER
    // Day 1 bootstrap completed (modeling a writer uploading a Sunday-dated pack on Monday after
    // Monday's refresh, without writing a manifest because `is_recent_day(Monday, Sunday)` is
    // true). On Day 5, catch-up must include `d0_str` too!
    let day0_late_unlisted = noise(285, 1024);
    let (d0_pack_bytes, _) = encode_single_blob_pack(&day0_late_unlisted);
    let d0_pack_key = format!("_cas/packs/{d0_str}/{:032x}.pack", 5u64);
    cluster.raw.put(&d0_pack_key, d0_pack_bytes.into(), PutMode::Create).await.unwrap();

    // Advance reader's clock to Day 5 and verify ALL missed blobs (Day 0 late, Day 2 manifested,
    // Day 2 unlisted) are discovered!
    reader.cas.test_now_ms.store(day5_ms, Ordering::Release);
    assert_eq!(
        reader.get(&day2_manifested).await.as_deref(),
        Ok(&day2_manifested[..]),
        "manifested Day 2 blob must be caught up after multi-day disconnect"
    );
    assert_eq!(
        reader.get(&day2_unlisted).await.as_deref(),
        Ok(&day2_unlisted[..]),
        "unlisted-pack Day 2 blob must be caught up after multi-day disconnect"
    );
    assert_eq!(
        reader.get(&day0_late_unlisted).await.as_deref(),
        Ok(&day0_late_unlisted[..]),
        "late previous-day unlisted pack uploaded after Day 1 bootstrap must be caught up (#3638)"
    );
}

/// Board 16056 (review 565 #3635): when an absent digest hits a `BucketBloom` false positive on a
/// bucket with 257 manifests (`> 256` default `max_manifests`), per-digest monotonic continuation
/// preserves completed manifest coverage across retries so `FindMissingBlobs` proves absence on
/// retry 2 instead of looping forever on `UNAVAILABLE`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bloom_positive_miss_above_256_manifests_finishes_on_retry() {
    let cluster = Cluster::new();
    let day = "20261205";

    // Exact counterexample from review 565 #3635: 257 manifests x 256 blobs each (payloads
    // 0..65792u64 LE) makes absent payload 77836u64 LE a Bloom false positive.
    for m in 0..257u64 {
        let mut entries = Vec::with_capacity(256);
        let mut offset = format::HEADER;
        for j in 0..256u64 {
            let val = m * 256 + j;
            let sha = format::sha256(&val.to_le_bytes());
            entries.push((
                sha,
                format::Stored {
                    offset,
                    len: 8,
                    raw_len: 8,
                    encoding: format::Encoding::Raw,
                    crc: 0,
                },
            ));
            offset += 8 + format::HEADER;
        }
        let pack_key: Arc<str> = Arc::from(format!("_cas/packs/{day}/{m:032x}.pack"));
        let manifest_key = format!("_cas/index/{day}/{m:016x}-0000000000000001.idx");
        let bytes =
            format::encode_manifest(&[format::Listed { key: pack_key, table: Table { entries } }]);
        cluster.raw.put(&manifest_key, bytes.into(), PutMode::Create).await.unwrap();
    }

    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    assert_eq!(reader.cas.counts.corrupt.load(Ordering::Relaxed), 0);
    assert!(reader.cas.index_has_evictions());

    let fp_payload = 77_836u64.to_le_bytes();
    let fp_digest = digest(&fp_payload);
    assert!(
        reader.cas.refresher.might_be_in_bucket(&fp_digest),
        "test precondition: payload 77836 must be Bloom-positive after 257x256 manifests"
    );

    // First attempt exhausts the 256-manifest budget (saving progress after manifest 255); second
    // attempt reads only manifest 256, proves absence, and returns `[fp_digest]` cleanly!
    let mut proved_missing = false;
    for _ in 0..2 {
        match reader.cas.find_missing(&[fp_digest], true).await {
            Ok(missing) => {
                assert_eq!(missing, vec![fp_digest]);
                proved_missing = true;
                break;
            }
            Err(status) => assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}"),
        }
    }
    assert!(proved_missing, "Bloom-positive miss above 256 manifests must finish within 2 calls");
}

/// Board 16057 (review 565 #3636): with 257 unmanifested packs in one day (`> 256` default
/// `max_packs`), an evicted blob residing only in the 257th sorted pack key must be recovered on
/// retry via Phase 2's per-digest monotonic continuation instead of repeating the first 256 packs
/// forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_pack_recovery_reaches_257th_unlisted_pack_on_retry() {
    let cluster = Cluster::new();
    let day = "20261205";

    let mut target_blob = Vec::new();
    for i in 0..257u64 {
        let blob = noise(1000 + i, 64);
        let (pack_bytes, _) = encode_single_blob_pack(&blob);
        let pack_key = format!("_cas/packs/{day}/{i:032x}.pack");
        cluster.raw.put(&pack_key, pack_bytes.into(), PutMode::Create).await.unwrap();
        if i == 256 {
            target_blob = blob;
        }
    }
    assert_eq!(cluster.keys("_cas/packs/").await.len(), 257);

    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    assert_eq!(reader.cas.counts.corrupt.load(Ordering::Relaxed), 0);
    assert!(reader.cas.index_has_evictions());

    // Evict `target_blob` from `reader`'s 1-entry index.
    reader.put(&[&noise(9999, 64)]).await;
    assert!(reader.entry(&target_blob).is_none());

    // First attempt scans packs 0..256 and saves Phase 2 continuation; second attempt resumes on
    // page 3, reads pack 256 (the 257th key), and returns `target_blob`!
    let mut recovered = None;
    for _ in 0..2 {
        match reader.get(&target_blob).await {
            Ok(bytes) => {
                recovered = Some(bytes);
                break;
            }
            Err(code) => assert_eq!(code, tonic::Code::Unavailable),
        }
    }
    assert_eq!(
        recovered.as_deref(),
        Some(&target_blob[..]),
        "Phase 2 pack recovery must reach the 257th unlisted pack on retry"
    );

    // Review 566 #3637: a legal batch of 1,025 digests all residing in the 257th unlisted pack
    // (exceeding the old 1,024-entry progress cap) must NOT restart from pack 0 on retry — it
    // advances through pack 256 and resolves every digest within 2 attempts!
    let mut big_records = Vec::with_capacity(1_025);
    let mut big_digests = Vec::with_capacity(1_025);
    let mut big_pack_bytes = Vec::new();
    let mut big_entries = Vec::with_capacity(1_025);
    for k in 0..1_025u64 {
        let payload = format!("batch-1025-item-{k:04}").into_bytes();
        let d = digest(&payload);
        let rec = format::Record::of(d.sha, &payload, 0);
        let stored = rec.stored_at(big_pack_bytes.len() as u64);
        big_pack_bytes.extend_from_slice(&rec.encode());
        big_entries.push((d.sha, stored));
        big_records.push(payload);
        big_digests.push(d);
    }
    let big_records_end = big_pack_bytes.len() as u64;
    let big_table = Table { entries: big_entries };
    big_pack_bytes.extend_from_slice(&big_table.encode(big_records_end));
    let big_pack_key = format!("_cas/packs/{day}/{:032x}.pack", 257u64);
    cluster.raw.put(&big_pack_key, big_pack_bytes.into(), PutMode::Create).await.unwrap();

    let reader_big = cluster.node(
        "reader_big",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader_big.cas.indexed().await;
    reader_big.put(&[&noise(9998, 64)]).await;
    let mut batch_found = false;
    for _ in 0..2 {
        match reader_big.cas.find_missing(&big_digests, true).await {
            Ok(missing) => {
                assert!(missing.is_empty(), "all 1,025 digests must be found: {missing:?}");
                batch_found = true;
                break;
            }
            Err(status) => assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}"),
        }
    }
    assert!(batch_found, "1,025-digest batch in 258th unlisted pack must complete within 2 calls");
}

/// Review 566 #3639 & #3640:
/// - Pre-registering `wanted` in `evicted_progress` before Phase 1/2 means a concurrent
///   `remote::learn` behind the scan cursor during the FIRST scan still delivers the coordinate
///   to the caller even when `index_entries = 1` evicts it before the scan completes.
/// - On a slow multi-batch page where batch 1 completes cleanly and batch 2 hits the scan
///   deadline (`Unread::TimedOut`), batch 1's continuation is preserved so retry 2 resumes at
///   batch 2 and recovers the blob in the last pack on the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_scan_captures_concurrent_discovery_and_advances_across_slow_page_batches() {
    let cluster = Cluster::new();
    let day = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );

    // 1. Slow multi-batch page (#3640): 33 unlisted packs (3 batches: 1..=16, 17..=32, 33) in one
    //    128-key page. Hold pack #17 (first pack of batch 2) past the short 120ms deadline so
    //    batch 1 completes cleanly and batch 2 times out (`Unread::TimedOut`) before batch 3
    //    starts. Retry 2 (unblocked) must resume strictly after pack #16 (skipping batch 1) and
    //    reach batch 3 to find `last_blob` in pack #33!
    let mut last_blob = Vec::new();
    for i in 0..33u64 {
        let blob = noise(3000 + i, 64);
        let (pack_bytes, _) = encode_single_blob_pack(&blob);
        let pack_key = format!("_cas/packs/{day}/{:032x}.pack", i + 1);
        cluster.raw.put(&pack_key, pack_bytes.into(), PutMode::Create).await.unwrap();
        if i == 32 {
            last_blob = blob;
        }
    }
    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    reader.put(&[&noise(3999, 64)]).await;
    assert!(reader.entry(&last_blob).is_none());

    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    let pack16_key = format!("_cas/packs/{day}/{:032x}.pack", 17u64);
    cluster.objects.rule(Op::Get, &pack16_key, 1, Act::Hold(Arc::clone(&gate), Arc::clone(&held)));
    let wanted = HashSet::from([digest(&last_blob)]);
    let empty_exclude = HashSet::new();
    let slow_budget = remote::EvictedBudget {
        deadline: Duration::from_millis(120),
        list_page: 128,
        max_pages: 8,
        max_manifests: 16,
        max_packs: 128,
        max_seen_packs: 128,
    };
    let (found1, err1) =
        remote::lookup_evicted_with_budget(&reader.cas, &wanted, &empty_exclude, slow_budget).await;
    assert!(found1.is_empty());
    assert!(err1.is_some(), "timed-out batch 2 must return budget error");
    // Release the held background get future cleanly.
    gate.add_permits(1);

    // Retry 2: install a Fail rule on pack #1 (in batch 1!) to PROVE retry 2 resumed after batch
    // 1 and never re-read batch 1, then verify `last_blob` in pack #31 is found!
    let pack1_key = format!("_cas/packs/{day}/{:032x}.pack", 1u64);
    cluster.objects.rule(Op::Get, &pack1_key, 4, Act::Refuse);
    let fast_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 128,
        max_pages: 8,
        max_manifests: 16,
        max_packs: 128,
        max_seen_packs: 128,
    };
    let (found2, err2) =
        remote::lookup_evicted_with_budget(&reader.cas, &wanted, &empty_exclude, fast_budget).await;
    assert!(err2.is_none(), "retry 2 must skip batch 1 and succeed: {err2:?}");
    assert!(
        found2.contains_key(&digest(&last_blob)),
        "retry 2 must resume at batch 2 and find pack #31"
    );
    cluster.objects.clear();

    // 2. Concurrent discovery behind the cursor during the FIRST scan (#3639):
    //    Pause `lookup_evicted` on pack #17 while `refresh_packs()` learns a brand-new pack at key
    //    `0000...0000.pack` (strictly BEFORE pack #17!) containing `late_blob` + a second blob
    //    that evicts `late_blob` from `reader`'s 1-entry index. Even though the scan cursor is
    //    already past `0000...0000.pack`, pre-registration captures `late_blob` on the first scan!
    let late_blob = noise(4001, 64);
    let evictor_blob = noise(4002, 64);
    let late_digest = digest(&late_blob);
    let gate2 = Arc::new(tokio::sync::Semaphore::new(0));
    let held2 = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Get,
        &pack16_key,
        1,
        Act::Hold(Arc::clone(&gate2), Arc::clone(&held2)),
    );
    let cas_scan = Arc::clone(&reader.cas);
    let scan_task = tokio::spawn(async move {
        let w = HashSet::from([late_digest]);
        let ex = HashSet::new();
        remote::lookup_evicted_with_budget(&cas_scan, &w, &ex, fast_budget).await
    });
    tokio::time::timeout(PATIENCE, held2.notified()).await.unwrap();

    // Now publish `0000...0000.pack` containing `[late_blob, evictor_blob]` behind the cursor and
    // run `refresh_packs()` so `remote::learn` ingests both (evicting `late_blob` from the 1-entry
    // index!) while `scan_task` is paused at pack #17.
    let mut behind_bytes = Vec::new();
    let rec1 = format::Record::of(late_digest.sha, &late_blob, 0);
    let s1 = rec1.stored_at(0);
    behind_bytes.extend_from_slice(&rec1.encode());
    let rec2 = format::Record::of(format::sha256(&evictor_blob), &evictor_blob, 0);
    let s2 = rec2.stored_at(behind_bytes.len() as u64);
    behind_bytes.extend_from_slice(&rec2.encode());
    let behind_end = behind_bytes.len() as u64;
    let behind_table = Table { entries: vec![(late_digest.sha, s1), (rec2.sha, s2)] };
    behind_bytes.extend_from_slice(&behind_table.encode(behind_end));
    let behind_key = format!("_cas/packs/{day}/{:032x}.pack", 0u64);
    cluster.raw.put(&behind_key, behind_bytes.into(), PutMode::Create).await.unwrap();
    reader.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        reader.entry(&late_blob).is_none(),
        "evictor_blob in the same pack must evict late_blob from 1-entry index"
    );

    gate2.add_permits(1);
    let (found_conc, err_conc) = tokio::time::timeout(PATIENCE, scan_task).await.unwrap().unwrap();
    assert!(err_conc.is_none(), "concurrent discovery capture must succeed: {err_conc:?}");
    assert!(
        found_conc.contains_key(&late_digest),
        "first scan must harvest concurrently discovered coordinate behind its cursor (#3639)"
    );
}

/// Review 567 #3643: `lookup_evicted` must forward exact opaque cloud continuation tokens to
/// `ObjectBucket::list_delimited`, never send an object key as `Page::after`, and order pages by
/// monotonic `page_index` even when cloud tokens sort reverse-lexically, across both mid-page
/// truncation and multi-page continuation in Phase 1 (manifests) and Phase 2 (unlisted packs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_scan_opaque_cloud_tokens_advance_across_pages_and_mid_page_truncation() {
    let cluster = Cluster::new_opaque();
    let day = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );

    // Seed 20 single-blob manifests and 20 separate unlisted packs (3 pages each at list_page=8).
    let mut last_manifest_blob = Vec::new();
    for i in 0..20u64 {
        let blob = noise(5000 + i, 64);
        let (pack_bytes, table) = encode_single_blob_pack(&blob);
        let pack_key = format!("_cas/packs/{day}/1{:031x}.pack", i);
        cluster.raw.put(&pack_key, pack_bytes.into(), PutMode::Create).await.unwrap();
        let manifest_bytes =
            format::encode_manifest(&[format::Listed { key: Arc::from(pack_key), table }]);
        let manifest_key = format!("_cas/index/{day}/{i:016x}-0000000000000001.idx");
        cluster.raw.put(&manifest_key, manifest_bytes.into(), PutMode::Create).await.unwrap();
        if i == 19 {
            last_manifest_blob = blob;
        }
    }
    let mut last_pack_blob = Vec::new();
    for i in 0..20u64 {
        let blob = noise(6000 + i, 64);
        let (pack_bytes, _) = encode_single_blob_pack(&blob);
        let pack_key = format!("_cas/packs/{day}/2{:031x}.pack", i);
        cluster.raw.put(&pack_key, pack_bytes.into(), PutMode::Create).await.unwrap();
        if i == 19 {
            last_pack_blob = blob;
        }
    }

    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    reader.put(&[&noise(6999, 64)]).await;

    // 1. Phase 1 manifests: list_page=8, max_manifests=5 forces BOTH mid-page truncation (after_key
    //    re-listing the SAME opaque page token) AND reverse-ordered opaque page-token transitions!
    let m_target = digest(&last_manifest_blob);
    let m_absent = digest(&noise(6998, 64));
    let m_wanted = HashSet::from([m_target, m_absent]);
    let empty_exclude = HashSet::new();
    let m_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 8,
        max_pages: 16,
        max_manifests: 5,
        max_packs: 0,
        max_seen_packs: 64,
    };
    let mut m_done = false;
    for _ in 0..8 {
        let (found, err) =
            remote::lookup_evicted_with_budget(&reader.cas, &m_wanted, &empty_exclude, m_budget)
                .await;
        if let Some(why) = err {
            assert!(
                !why.contains("403") && !why.contains("PermissionDenied"),
                "opaque token rejected (object key sent as page_token?): {why}"
            );
            continue;
        }
        assert!(found.contains_key(&m_target), "must find manifest #19 across opaque pages");
        assert!(!found.contains_key(&m_absent), "absent digest must be proved absent cleanly");
        m_done = true;
        break;
    }
    assert!(m_done, "Phase 1 opaque-token scan must complete within 8 retries");

    // 2. Phase 2 unlisted packs: list_page=8, max_packs=5 exercises mid-page truncation and
    //    reverse-ordered opaque page tokens across 20 manifests + 20 unlisted packs (40 packs).
    let p_target = digest(&last_pack_blob);
    let p_absent = digest(&noise(6997, 64));
    let p_wanted = HashSet::from([p_target, p_absent]);
    let p_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 8,
        max_pages: 16,
        max_manifests: 64,
        max_packs: 5,
        max_seen_packs: 64,
    };
    let mut p_done = false;
    for _ in 0..8 {
        let (found, err) =
            remote::lookup_evicted_with_budget(&reader.cas, &p_wanted, &empty_exclude, p_budget)
                .await;
        if let Some(why) = err {
            assert!(
                !why.contains("403") && !why.contains("PermissionDenied"),
                "opaque token rejected in Phase 2: {why}"
            );
            continue;
        }
        assert!(found.contains_key(&p_target), "must find unlisted pack #19 across opaque pages");
        assert!(!found.contains_key(&p_absent), "absent digest must be proved absent cleanly");
        p_done = true;
        break;
    }
    assert!(p_done, "Phase 2 opaque-token scan must complete within 8 retries");
}

/// Review 567 #3644 & #3646:
/// - `FindMissingBlobs` over a batch whose hits are split across budget windows (pack 0 and pack
///   257) with `index_entries = 1` must retain partial hits in `evicted_progress` across
///   `UNAVAILABLE` retries so retry 2 succeeds instead of alternating windows forever.
/// - If a retained coordinate is retired before retry, the retry invalidates the stale coordinate
///   and recovers an alternate live copy.
/// - Rejected refresh metadata (a retired pack for the same digest) must NEVER overwrite a live
///   captured coordinate in `evicted_progress` (#3646).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn find_missing_preserves_partial_hits_and_ignores_rejected_refresh_metadata() {
    let cluster = Cluster::new();
    let day = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );

    // Pack #0 holds `early_a` and `early_b`; pack #1 holds an alternate copy of `early_a`;
    // packs #2..#257 are filler; pack #257 holds `late_a` and `late_b`.
    let early_a = noise(7001, 64);
    let early_b = noise(7002, 64);
    let late_a = noise(7003, 64);
    let late_b = noise(7004, 64);
    let encode_two = |b1: &[u8], b2: &[u8]| {
        let mut bytes = Vec::new();
        let r1 = format::Record::of(format::sha256(b1), b1, 0);
        let s1 = r1.stored_at(0);
        bytes.extend_from_slice(&r1.encode());
        let r2 = format::Record::of(format::sha256(b2), b2, 0);
        let s2 = r2.stored_at(bytes.len() as u64);
        bytes.extend_from_slice(&r2.encode());
        let end = bytes.len() as u64;
        let table = Table { entries: vec![(r1.sha, s1), (r2.sha, s2)] };
        bytes.extend_from_slice(&table.encode(end));
        (bytes, table)
    };

    let (p0_bytes, p0_table) = encode_two(&early_a, &early_b);
    let p0_key = format!("_cas/packs/{day}/{:032x}.pack", 0u64);
    cluster.raw.put(&p0_key, p0_bytes.into(), PutMode::Create).await.unwrap();

    let (p1_bytes, p1_table) = encode_single_blob_pack(&early_a);
    let p1_key = format!("_cas/packs/{day}/{:032x}.pack", 1u64);
    cluster.raw.put(&p1_key, p1_bytes.into(), PutMode::Create).await.unwrap();

    for i in 2..257u64 {
        let (bytes, _) = encode_single_blob_pack(&noise(7100 + i, 64));
        let key = format!("_cas/packs/{day}/{:032x}.pack", i);
        cluster.raw.put(&key, bytes.into(), PutMode::Create).await.unwrap();
    }

    let (p257_bytes, _) = encode_two(&late_a, &late_b);
    let p257_key = format!("_cas/packs/{day}/{:032x}.pack", 257u64);
    cluster.raw.put(&p257_key, p257_bytes.into(), PutMode::Create).await.unwrap();

    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    reader.put(&[&noise(7999, 64)]).await;

    // 1. Split-window batch with `index_entries = 1` (#3644): must converge within 2 calls!
    let batch = [digest(&early_a), digest(&early_b), digest(&late_a), digest(&late_b)];
    let mut converged = false;
    for _ in 0..2 {
        match reader.cas.find_missing(&batch, true).await {
            Ok(missing) => {
                assert!(
                    missing.is_empty(),
                    "split-window batch must find all 4 blobs: {missing:?}"
                );
                converged = true;
                break;
            }
            Err(status) => assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}"),
        }
    }
    assert!(converged, "split-window FindMissingBlobs must converge within 2 calls (#3644)");

    // 2. Rejected refresh metadata (#3646) + stale retained coordinate recovery (#3644):
    //    Evict everything, run 1 partial scan that finds `early_a` in `p0` while `late_a` is
    //    incomplete (so `early_a` is retained in `evicted_progress` pointing at `p0`).
    reader.put(&[&noise(7998, 64)]).await;
    let partial_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 128,
        max_pages: 8,
        max_manifests: 16,
        max_packs: 1,
        max_seen_packs: 64,
    };
    let wanted2 = HashSet::from([digest(&early_a), digest(&late_a)]);
    let empty_exclude = HashSet::new();
    let (found1, err1) =
        remote::lookup_evicted_with_budget(&reader.cas, &wanted2, &empty_exclude, partial_budget)
            .await;
    assert_eq!(found1.get(&digest(&early_a)).map(|r| r.key.as_ref()), Some(p0_key.as_str()));
    assert!(err1.is_some(), "max_packs=1 must leave late_a incomplete");

    // Now retire a bogus pack `dead_key`, then call `learn_remote` with `dead_key` for `early_a`:
    // it MUST be rejected and must NOT overwrite `p0` in `evicted_progress` (#3646)!
    let dead_key: Arc<str> = Arc::from(format!("_cas/packs/{day}/{:032x}.pack", 9999u64));
    reader.cas.retire_pack(&dead_key);
    let dead_remote = Remote { key: Arc::clone(&dead_key), stored: p0_table.entries[0].1 };
    reader.cas.learn_remote(digest(&early_a).sha, dead_remote);
    // Single-digest lookup for `early_a` immediately returns `p0` (still intact and uncorrupted)!
    let (found_live, err_live) = remote::lookup_evicted_with_budget(
        &reader.cas,
        &HashSet::from([digest(&early_a)]),
        &empty_exclude,
        partial_budget,
    )
    .await;
    assert!(err_live.is_none());
    assert_eq!(
        found_live.get(&digest(&early_a)).map(|r| r.key.as_ref()),
        Some(p0_key.as_str()),
        "rejected retired refresh must not overwrite live captured coordinate (#3646)"
    );

    // Now repeat partial retention of `p0`, then RETIRE `p0` before retry: retry must invalidate
    // the stale retained `p0` coordinate and discover the alternate live copy in `p1`!
    reader.put(&[&noise(7997, 64)]).await;
    let (_, err_p) =
        remote::lookup_evicted_with_budget(&reader.cas, &wanted2, &empty_exclude, partial_budget)
            .await;
    assert!(err_p.is_some());
    reader.cas.retire_pack(&Arc::<str>::from(p0_key.as_str()));
    let _ = p1_table;
    let recover_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 128,
        max_pages: 8,
        max_manifests: 16,
        max_packs: 2,
        max_seen_packs: 64,
    };
    let (found_alt, err_alt) = remote::lookup_evicted_with_budget(
        &reader.cas,
        &HashSet::from([digest(&early_a)]),
        &empty_exclude,
        recover_budget,
    )
    .await;
    assert!(err_alt.is_none(), "retired retained coordinate must rescan cleanly: {err_alt:?}");
    assert_eq!(
        found_alt.get(&digest(&early_a)).map(|r| r.key.as_ref()),
        Some(p1_key.as_str()),
        "must recover alternate live copy in pack #1 after pack #0 is retired"
    );
}

/// Review 568 #3650: two digests that independently hit the same `page_index` boundary on a
/// mutable day (after earlier keys were inserted between their scans) have different `covered_key`
/// and `page_token` cursors. A combined retry must advance ONLY the digest whose cursor was
/// actually scanned, never falsely crediting the lagging digest with the ahead token and marking a
/// durable blob missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_scan_equal_page_numbers_on_mutable_day_never_skip_blobs() {
    let cluster = Cluster::new();
    let day = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );

    // Seed 260 packs starting at key index 32..292, leaving room for 32 earlier packs (0..32).
    // `target_b` lives in pack index 282 (the 250th initial pack: covered by scan A's first 256
    // packs 32..288, NOT covered by scan B's first 256 packs 0..256 after inserting 32 packs!).
    let target_b = noise(8001, 64);
    let absent_a = noise(8002, 64);
    let target_b_key = format!("_cas/packs/{day}/{:032x}.pack", 282u64);
    for i in 32..292u64 {
        let blob = if i == 282 { target_b.clone() } else { noise(8100 + i, 64) };
        let (bytes, _) = encode_single_blob_pack(&blob);
        let key = format!("_cas/packs/{day}/{:032x}.pack", i);
        cluster.raw.put(&key, bytes.into(), PutMode::Create).await.unwrap();
    }

    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    reader.put(&[&noise(8999, 64)]).await;

    let empty_exclude = HashSet::new();
    let budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 128,
        max_pages: 16,
        max_manifests: 16,
        max_packs: 256,
        max_seen_packs: 64,
    };

    // 1. Scan for `absent_a` alone: scans packs 32..288 (2 pages of 128 -> page_index = 2,
    //    covered_key = pack 287).
    let d_a = digest(&absent_a);
    let d_b = digest(&target_b);
    let (found_a1, err_a1) = remote::lookup_evicted_with_budget(
        &reader.cas,
        &HashSet::from([d_a]),
        &empty_exclude,
        budget,
    )
    .await;
    assert!(found_a1.is_empty());
    assert!(err_a1.is_some(), "scan A must exhaust max_packs=256 at page 2");

    // 2. Insert 32 new packs earlier in key order (0..32) so page 2 shifts back to pack 255!
    for i in 0..32u64 {
        let (bytes, _) = encode_single_blob_pack(&noise(8500 + i, 64));
        let key = format!("_cas/packs/{day}/{:032x}.pack", i);
        cluster.raw.put(&key, bytes.into(), PutMode::Create).await.unwrap();
    }

    // 3. Independently scan for `target_b` alone: scans packs 0..256 (2 pages of 128 -> ALSO
    //    page_index = 2, but covered_key = pack 255, still BEFORE pack 282!).
    let (found_b1, err_b1) = remote::lookup_evicted_with_budget(
        &reader.cas,
        &HashSet::from([d_b]),
        &empty_exclude,
        budget,
    )
    .await;
    assert!(found_b1.is_empty(), "pack 282 is beyond the first 256 packs after 32 earlier inserts");
    assert!(err_b1.is_some(), "scan B must exhaust max_packs=256 at page 2");

    // 4. Combined retry for `[d_a, d_b]`: must NEVER skip packs 256..288 for `d_b` or falsely
    //    report `d_b` missing; within bounded retries it must return `d_b` at `target_b_key`!
    let both = HashSet::from([d_a, d_b]);
    let mut resolved = None;
    for _ in 0..5 {
        let (found, err) =
            remote::lookup_evicted_with_budget(&reader.cas, &both, &empty_exclude, budget).await;
        if err.is_none() {
            resolved = Some(found);
            break;
        }
    }
    let found = resolved.expect("combined retry must converge within 5 calls");
    assert_eq!(
        found.get(&d_b).map(|r| r.key.as_ref()),
        Some(target_b_key.as_str()),
        "durable blob in pack 282 must be found despite equal page_index across mutable day (#3650)"
    );
    assert!(!found.contains_key(&d_a), "absent digest A must be proved absent");
}

/// Board 16065 / review 569 #3653: two absent, Bloom-positive digests that independently scan
/// across a mutable day (257 manifests + 260 unlisted packs + 32 earlier packs) must converge to
/// proving both absent instead of discarding completed progress on retry and cycling indefinitely.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_scan_two_absent_digests_on_mutable_day_converge_without_cycling() {
    let cluster = Cluster::new();
    let day = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );

    // 257 manifests referencing packs distinct from the 260 unlisted packs.
    for i in 0..257u64 {
        let blob = noise(9000 + i, 64);
        let (_, table) = encode_single_blob_pack(&blob);
        let pack_key = format!("_cas/packs/{day}/1{:031x}.pack", i);
        let manifest_bytes =
            format::encode_manifest(&[format::Listed { key: Arc::from(pack_key), table }]);
        let manifest_key = format!("_cas/index/{day}/{i:016x}-0000000000000001.idx");
        cluster.raw.put(&manifest_key, manifest_bytes.into(), PutMode::Create).await.unwrap();
    }
    // 260 unlisted packs starting at key index 32..292.
    for i in 32..292u64 {
        let (bytes, _) = encode_single_blob_pack(&noise(9500 + i, 64));
        let key = format!("_cas/packs/{day}/2{:031x}.pack", i);
        cluster.raw.put(&key, bytes.into(), PutMode::Create).await.unwrap();
    }

    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    reader.put(&[&noise(9999, 64)]).await;

    let d_a = digest(&noise(10_001, 64));
    let d_b = digest(&noise(10_002, 64));
    let empty_exclude = HashSet::new();
    let budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 128,
        max_pages: 16,
        max_manifests: 256,
        max_packs: 256,
        max_seen_packs: 512,
    };

    // Scan A alone (1 attempt -> manifests=1, packs=1_A), insert 32 earlier unlisted packs, then
    // scan B alone (1 attempt -> manifests=1, packs=1_B != 1_A).
    let (_, err_a) = remote::lookup_evicted_with_budget(
        &reader.cas,
        &HashSet::from([d_a]),
        &empty_exclude,
        budget,
    )
    .await;
    assert!(err_a.is_some());

    for i in 0..32u64 {
        let (bytes, _) = encode_single_blob_pack(&noise(10_100 + i, 64));
        let key = format!("_cas/packs/{day}/2{:031x}.pack", i);
        cluster.raw.put(&key, bytes.into(), PutMode::Create).await.unwrap();
    }

    let (_, err_b) = remote::lookup_evicted_with_budget(
        &reader.cas,
        &HashSet::from([d_b]),
        &empty_exclude,
        budget,
    )
    .await;
    assert!(err_b.is_some());

    // Combined retry of `[d_a, d_b]` on the now-stationary bucket must terminate cleanly in <= 4
    // attempts instead of repeating the 6-state cycle indefinitely!
    let both = HashSet::from([d_a, d_b]);
    let mut converged = false;
    for _ in 0..4 {
        let (found, err) =
            remote::lookup_evicted_with_budget(&reader.cas, &both, &empty_exclude, budget).await;
        if err.is_none() {
            assert!(found.is_empty(), "both digests are absent: {found:?}");
            converged = true;
            break;
        }
    }
    assert!(converged, "two absent digests must converge cleanly without cycling (board 16065)");
}

/// Board 16064 / review 567 #3649: when root day-prefix enumeration exceeds `max_pages` per call,
/// retries must preserve root pagination progress instead of restarting from `after = None`, and
/// recover durable blobs stored in the oldest day.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evicted_scan_root_day_enumeration_resumes_past_page_budget() {
    let cluster = Cluster::new_opaque();
    let days = ["20261201", "20261202", "20261203", "20261204", "20261205", "20261206"];
    let mut oldest_blob = Vec::new();
    let mut oldest_key = String::new();
    for (idx, day) in days.iter().enumerate() {
        let blob = noise(11_000 + idx as u64, 64);
        let (bytes, _) = encode_single_blob_pack(&blob);
        let key = format!("_cas/packs/{day}/{:032x}.pack", idx as u64 + 1);
        cluster.raw.put(&key, bytes.into(), PutMode::Create).await.unwrap();
        if idx == 0 {
            oldest_blob = blob;
            oldest_key = key;
        }
    }

    let reader = cluster.node(
        "reader",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;
    reader.put(&[&noise(11_999, 64)]).await;

    // 6 day prefixes with `list_page = 2` takes 3 root pages, exceeding `max_pages = 2`!
    let target = digest(&oldest_blob);
    let wanted = HashSet::from([target]);
    let empty_exclude = HashSet::new();
    let tight_root_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 2,
        max_pages: 2,
        max_manifests: 16,
        max_packs: 16,
        max_seen_packs: 64,
    };
    let mut resolved = None;
    for _ in 0..8 {
        let (found, err) = remote::lookup_evicted_with_budget(
            &reader.cas,
            &wanted,
            &empty_exclude,
            tight_root_budget,
        )
        .await;
        if err.is_none() {
            resolved = Some(found);
            break;
        }
    }
    let found =
        resolved.expect("root day-prefix enumeration must resume and converge (board 16064)");
    assert_eq!(found.get(&target).map(|r| r.key.as_ref()), Some(oldest_key.as_str()));
}

/// Board 15950: local `.up` and `.cache` packs are bound to their originating bucket and CAS
/// prefix via `.origin`. Restarting with a different `cas.prefix` purges stale `.up` packs so
/// deduplication and action publication never claim blobs exist under the new prefix; restarting
/// against a different bucket while un-uploaded dirty packs exist refuses with `InvalidData`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovered_packs_reject_wrong_prefix_and_bucket_origin() {
    let cluster = Cluster::new();
    let blob = noise(12_001, 2048);

    // 1. Put and flush under `_cas/` so a `.up` pack and `.origin` exist on disk.
    let node_v1 = cluster.node("host", settings(), false);
    node_v1.put(&[&blob]).await;
    node_v1.flush().await;
    assert!(node_v1.files().iter().any(|n| n.ends_with(".up")));
    drop(node_v1);

    // 2. Restart the same local directory with a new `cas.prefix = "_cas_v2/"`: old `.up` pack
    //    must be purged, `FindMissingBlobs` must report `blob` missing, and `PutBlob` + `Flush`
    //    must re-upload `blob` under `_cas_v2/`.
    let v2_settings = Settings { prefix: "_cas_v2/".to_owned(), ..settings() };
    let node_v2 = cluster.node("host", v2_settings.clone(), false);
    node_v2.cas.indexed().await;
    assert!(
        node_v2.files().is_empty(),
        "stale .up packs from old prefix must be purged on restart: {:?}",
        node_v2.files()
    );
    assert_eq!(
        node_v2.cas.find_missing(&[digest(&blob)], true).await.unwrap(),
        vec![digest(&blob)],
        "blob must NOT appear present under new prefix _cas_v2/"
    );
    node_v2.put(&[&blob]).await;
    node_v2.flush().await;
    let cold_v2 = cluster.node("cold_v2", v2_settings.clone(), false);
    assert_eq!(cold_v2.get(&blob).await.as_deref(), Ok(&blob[..]));
    drop(cold_v2);

    // 3. Leave a dirty un-uploaded `.open` pack on disk, then attempt to open the same directory
    //    against a DIFFERENT bucket origin: must fail with `InvalidData` without deleting the pack.
    let dirty_blob = noise(12_002, 2048);
    node_v2.put(&[&dirty_blob]).await;
    assert!(node_v2.files().iter().any(|n| n.ends_with(".open")));
    let dir = node_v2.dir.clone();
    drop(node_v2);

    let mesh: Arc<dyn peer::Mesh> =
        Arc::new(FakeMesh { me: String::new(), shared: Arc::clone(&cluster.shared) });
    let err = cluster
        .open_with_origin_and_limits(
            &dir,
            Arc::clone(&mesh),
            v2_settings.clone(),
            "memory:///different-bucket",
            64 << 20,
            ACTIONS_BYTES,
            4 << 20,
        )
        .err()
        .expect("opening dirty CAS packs against a different bucket must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");

    // 4. Review 570 #3655 & review 571 #3668/#3670: changing ONLY `cas.prefix` while a dirty
    //    `.open`/`.pack` exists, malformed/empty prefix in `.origin`, oversized `.origin`, or
    //    missing `.origin` with dirty packs must all fail closed with `InvalidData` without
    //    deleting dirty packs.
    let v3_settings = Settings { prefix: "_cas_v3/".to_owned(), ..v2_settings.clone() };
    let prefix_dirty_err = cluster
        .open_with_origin_and_limits(
            &dir,
            Arc::clone(&mesh),
            v3_settings,
            "memory:///test-bucket",
            64 << 20,
            ACTIONS_BYTES,
            4 << 20,
        )
        .err()
        .expect("changing cas.prefix with dirty packs must fail closed (#3668)");
    assert_eq!(prefix_dirty_err.kind(), std::io::ErrorKind::InvalidData, "{prefix_dirty_err}");

    let origin_path = dir.join("cas/.origin");
    std::fs::write(&origin_path, "corrupt-no-prefix\n").unwrap();
    let corrupt_err = cluster
        .open_with_origin_and_limits(
            &dir,
            Arc::clone(&mesh),
            v2_settings.clone(),
            "memory:///test-bucket",
            64 << 20,
            ACTIONS_BYTES,
            4 << 20,
        )
        .err()
        .expect("corrupt .origin must fail closed");
    assert_eq!(corrupt_err.kind(), std::io::ErrorKind::InvalidData, "{corrupt_err}");

    let valid_hash = format::hex(&format::sha256(b"memory:///test-bucket"));
    for bad_prefix in ["", "a//b/", "../escape/", "tenants/", "ephemeral_x/"] {
        std::fs::write(&origin_path, format!("bucket={valid_hash}\nprefix={bad_prefix}\n"))
            .unwrap();
        let bad_prefix_err = cluster
            .open_with_origin_and_limits(
                &dir,
                Arc::clone(&mesh),
                v2_settings.clone(),
                "memory:///test-bucket",
                64 << 20,
                ACTIONS_BYTES,
                4 << 20,
            )
            .err()
            .unwrap_or_else(|| panic!("invalid prefix {bad_prefix:?} in .origin must fail closed"));
        assert_eq!(
            bad_prefix_err.kind(),
            std::io::ErrorKind::InvalidData,
            "prefix={bad_prefix:?}: {bad_prefix_err}"
        );
    }

    {
        let oversized = std::fs::File::create(&origin_path).unwrap();
        oversized.set_len(10 << 20).unwrap();
    }
    let oversized_err = cluster
        .open_with_origin_and_limits(
            &dir,
            Arc::clone(&mesh),
            v2_settings.clone(),
            "memory:///test-bucket",
            64 << 20,
            ACTIONS_BYTES,
            4 << 20,
        )
        .err()
        .expect("oversized sparse .origin must be rejected without exhausting memory (#3670)");
    assert_eq!(oversized_err.kind(), std::io::ErrorKind::InvalidData, "{oversized_err}");

    std::fs::remove_file(&origin_path).unwrap();
    let missing_err = cluster
        .open_with_origin_and_limits(
            &dir,
            mesh,
            v2_settings,
            "memory:///test-bucket",
            64 << 20,
            ACTIONS_BYTES,
            4 << 20,
        )
        .err()
        .expect("missing .origin with dirty packs must fail closed");
    assert_eq!(missing_err.kind(), std::io::ErrorKind::InvalidData, "{missing_err}");
    assert!(
        std::fs::read_dir(dir.join("cas"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().ends_with(".open")),
        "dirty .open pack must not be deleted on origin refusal"
    );

    // 5. Review 571 #3669: two formatted buckets at the same URL/endpoint, or two endpoints for
    //    the same unformatted URL, must produce distinct origin provenance strings.
    let b_one = ObjectBucket::new(Arc::new(InMemory::new()), "");
    let b_two = ObjectBucket::new(Arc::new(InMemory::new()), "");
    bucket_cell::identity::format(&b_one, &bucket_cell::identity::Details::default())
        .await
        .unwrap();
    bucket_cell::identity::format(&b_two, &bucket_cell::identity::Details::default())
        .await
        .unwrap();
    let orig_one = resolve_bucket_origin(&b_one, "s3://same-bucket", "https://ep-a").await.unwrap();
    let orig_two = resolve_bucket_origin(&b_two, "s3://same-bucket", "https://ep-a").await.unwrap();
    assert_ne!(orig_one, orig_two, "distinct formatted buckets must have distinct origins (#3669)");
    let unfmt = ObjectBucket::new(Arc::new(InMemory::new()), "");
    let ep_a = resolve_bucket_origin(&unfmt, "s3://same-bucket", "https://ep-a").await.unwrap();
    let ep_b = resolve_bucket_origin(&unfmt, "s3://same-bucket", "https://ep-b").await.unwrap();
    assert_ne!(ep_a, ep_b, "distinct endpoints must have distinct origins (#3669)");
}

/// Board 15951: disk admission must reserve physical pack bytes (record headers, stored payload,
/// TOC entries, and trailer) and consult the managed `HostDisk`'s write policy (`ReadOnly`) and
/// spare allowance (`HostDisk::govern`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disk_admission_accounts_for_packed_size_and_disk_policy() {
    let cluster = Cluster::new();
    // 1. Tiny 1-byte blobs with uploads blocked: each single-blob put takes 1 + 64 + 64 + 32 = 161
    //    physical bytes, so `disk_bytes = 512` admits at most 3 puts (483 B) and rejects the 4th
    //    (644 > 512) with `RESOURCE_EXHAUSTED`, instead of allowing 512 tiny packs!
    let tiny_writer = cluster.node(
        "tiny",
        Settings { disk_bytes: 512, pack_bytes: 1, flush: NEVER, ..settings() },
        false,
    );
    cluster.objects.rule(Op::Put, "_cas/packs/", 100, Act::Refuse);
    let mut admitted = 0usize;
    let mut refused = false;
    for i in 0u64..8 {
        let b = vec![(i as u8).wrapping_add(1)];
        let res = tiny_writer.cas.put(vec![(digest(&b), b)]).await;
        match &res[0] {
            Ok(()) => admitted += 1,
            Err(status) => {
                assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
                refused = true;
                break;
            }
        }
    }
    assert!(refused, "tiny blobs must hit physical packed-size disk_bytes cap");
    assert!(
        admitted <= 3,
        "512 B disk_bytes must admit at most 3 tiny packs (161 B each), got {admitted}"
    );
    cluster.objects.clear();

    // 2. Managed disk marked `ReadOnly` must refuse `PutBlob` with `RESOURCE_EXHAUSTED` and skip
    //    best-effort disk cache fills.
    let ro_node = cluster.node("ro", settings(), false);
    let disk = ro_node.cas.store.disk().clone();
    disk.set_placement(bucket_cell::host_disk::DiskPlacement::ReadOnly);
    let b = noise(13_001, 1024);
    let ro_res = ro_node.cas.put(vec![(digest(&b), b.clone())]).await;
    assert_eq!(
        ro_res[0].as_ref().unwrap_err().code(),
        tonic::Code::ResourceExhausted,
        "ReadOnly managed disk must refuse CAS puts"
    );
    disk.set_placement(bucket_cell::host_disk::DiskPlacement::ReadWrite);

    // 3. Managed disk spare allowance below physical packed size must refuse `PutBlob` with
    //    `RESOURCE_EXHAUSTED`, and succeed once allowance is restored.
    disk.govern(512, 0, false);
    let big = noise(13_002, 1024);
    let cap_res = ro_node.cas.put(vec![(digest(&big), big.clone())]).await;
    assert_eq!(
        cap_res[0].as_ref().unwrap_err().code(),
        tonic::Code::ResourceExhausted,
        "managed disk spare allowance below packed size must refuse CAS puts"
    );
    disk.govern(u64::MAX, 0, false);
    ro_node.put(&[&big]).await;
}

/// Board 15952: pending action bytes, concurrent action bucket writes, writer queue backlog bytes,
/// and detached `Cas::cache` memory fills are all bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn action_writer_and_cache_backlogs_respect_memory_and_concurrency_caps() {
    let cluster = Cluster::new();

    // 1. Pending action byte cap: tighten cap to 4 KiB while pack uploads are blocked so queued
    //    actions wait for their output. Submitting 2 KiB actions hits `RESOURCE_EXHAUSTED` once
    //    over 4 KiB, then recovers cleanly once actions drain.
    let node = cluster.node_with_limits(
        "bounded",
        Settings { manifest_every: NEVER, flush: NEVER, ..settings() },
        false,
        "memory:///test-bucket",
        4 << 10, // writer_queue_bytes = 4 KiB
        4 << 10, // max_pending_action_bytes = 4 KiB
        4 << 10, // cache_fill_bytes = 4 KiB
    );
    let out_blob = noise(14_001, 512);
    node.put(&[&out_blob]).await;
    let out_d = digest(&out_blob);
    let mut act_exhausted = false;
    for i in 0u64..8 {
        let action = format::sha256(&i.to_le_bytes());
        let res = node.cas.put_action(action, vec![0xab; 2048], &[out_d]).await;
        if let Err(status) = res {
            assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
            act_exhausted = true;
            break;
        }
    }
    assert!(act_exhausted, "pending action backlog must reject past max_pending_action_bytes");
    node.flush().await;
    assert_eq!(
        node.cas.uploads.pending_action_bytes(),
        0,
        "pending_action_bytes must drain cleanly to 0 after flush"
    );

    // 2. Writer queue byte cap (`4 KiB`): both incompressible AND highly compressible (all-zero)
    //    8 KiB foreground appends exceed the 4 KiB writer backlog cap, returning
    //    `RESOURCE_EXHAUSTED` while releasing their disk admission (`dirty == 0`; review 570 #3663).
    let oversized_small = noise(14_002, 8192);
    let w_res = node.cas.put(vec![(digest(&oversized_small), oversized_small)]).await;
    assert_eq!(
        w_res[0].as_ref().unwrap_err().code(),
        tonic::Code::ResourceExhausted,
        "writer queue byte cap must reject oversized append backlog"
    );
    assert_eq!(node.cas.store.dirty(), 0, "rejected append must release its disk admission");

    let compressible_small = vec![0u8; 8192];
    let c_res = node.cas.put(vec![(digest(&compressible_small), compressible_small)]).await;
    assert_eq!(
        c_res[0].as_ref().unwrap_err().code(),
        tonic::Code::ResourceExhausted,
        "compressible payload must still respect writer backlog byte cap (#3663)"
    );
    assert_eq!(
        node.cas.store.dirty(),
        0,
        "rejected compressible append must release its disk admission"
    );

    // 2b. Review 571 #3676: a mixed batch carrying an already-deduped inline `told` payload plus
    //     a tiny new small blob must charge the `told` payload against `writer_queue_bytes` (`4 KiB`).
    let dedup_1800 = noise(14_012, 1800);
    let tiny_new = noise(14_011, 512);
    node.cas.put(vec![(digest(&dedup_1800), dedup_1800.clone())]).await.remove(0).unwrap();
    // Now `dedup_1800` is dirty-owned (`dirty = true`) and `< push_below_bytes`, so a batch with
    // `[dedup_1800, dedup_1800, tiny_new]` copies `dedup_1800` twice into `told` (~3600 B) plus
    // `tiny_new` raw + record (~1088 B) > 4 KiB -> rejected by writer backlog limit!
    let mixed_res = node
        .cas
        .put(vec![
            (digest(&dedup_1800), dedup_1800.clone()),
            (digest(&dedup_1800), dedup_1800.clone()),
            (digest(&tiny_new), tiny_new),
        ])
        .await;
    assert!(mixed_res[0].is_ok() && mixed_res[1].is_ok());
    assert_eq!(
        mixed_res[2].as_ref().unwrap_err().code(),
        tonic::Code::ResourceExhausted,
        "retained inline `told` buffers must be charged against writer backlog cap (#3676)"
    );
    node.flush().await;

    // 3. Detached `Cas::cache` byte cap (`4 KiB`): reading a 16 KiB remote blob returns the blob
    //    to the caller while skipping the oversized detached disk cache fill.
    let writer = cluster.node("writer", settings(), false);
    let remote_blob = noise(14_003, 16 << 10);
    writer.put(&[&remote_blob]).await;
    writer.flush().await;
    assert_eq!(node.get(&remote_blob).await.as_deref(), Ok(&remote_blob[..]));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        node.cas.counts.cached.load(Ordering::Relaxed),
        0,
        "detached cache fill exceeding cache_fill_bytes must be skipped"
    );

    // 4. Action publisher concurrency cap (`ACTION_WRITES_AT_ONCE = 16`): hold `_cas/ac/` PUTs
    //    while 24 ready actions are queued and verify `writing_actions()` never exceeds 16, then
    //    release and verify all 24 publish cleanly.
    node.cas.uploads.set_max_action_bytes(ACTIONS_BYTES);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(Op::Put, "_cas/ac/", 24, Act::Hold(Arc::clone(&gate), Arc::clone(&held)));
    for i in 100u64..124 {
        let action = format::sha256(&i.to_le_bytes());
        node.cas.put_action(action, vec![0xcd; 64], &[out_d]).await.unwrap();
    }
    held.notified().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let in_flight = node.cas.uploads.writing_actions();
    assert!(in_flight > 0, "at least one action write must be in flight");
    assert!(
        in_flight <= upload::ACTION_WRITES_AT_ONCE,
        "concurrent action writes ({in_flight}) must not exceed ACTION_WRITES_AT_ONCE ({})",
        upload::ACTION_WRITES_AT_ONCE
    );
    gate.add_permits(24);
    node.flush().await;
    assert_eq!(node.cas.uploads.writing_actions(), 0);
    assert_eq!(node.cas.uploads.pending_action_bytes(), 0);
}

/// Review 570 #3659/#3660/#3661/#3662/#3664:
/// - Small puts sharing an open pack reserve `format::TRAILER` once per pack, not once per put.
/// - Aggregate best-effort cache fills stay bounded by `spare_for_cas()`, and `disk.cache`
///   occupancy subtracts from CAS's available disk allowance (`disk.cas_pinned` mirrors dirty CAS).
/// - Repacking a collided pack enforces managed-disk `ReadOnly` policy without dropping the old
///   pack, and succeeds once writable again.
/// - Dropping an uncommitted `DirtyReservation` (simulating a canceled put) releases `dirty`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_open_pack_trailer_cache_reservation_part_cache_coordination_and_repack_policy() {
    let cluster = Cluster::new();

    // 1. #3659: two sequential 1-byte puts sharing an open pack take 161 + 129 = 290 B <= 300 B,
    //    not 161 + 161 = 322 B; the 3rd put (419 B > 300 B) is rejected.
    let shared_node = cluster.node(
        "shared",
        Settings { disk_bytes: 300, pack_bytes: 16 << 20, flush: NEVER, ..settings() },
        false,
    );
    let b1 = vec![1u8];
    let b2 = vec![2u8];
    let b3 = vec![3u8];
    shared_node.cas.put(vec![(digest(&b1), b1)]).await.remove(0).unwrap();
    shared_node.cas.put(vec![(digest(&b2), b2)]).await.remove(0).unwrap();
    assert_eq!(shared_node.cas.store.dirty(), 290, "two 1-byte puts share one 32-byte trailer");
    let third = shared_node.cas.put(vec![(digest(&b3), b3)]).await.remove(0).unwrap_err();
    assert_eq!(third.code(), tonic::Code::ResourceExhausted, "{third:?}");
    assert_eq!(shared_node.cas.store.dirty(), 290);

    // 2. #3664: dropping an uncommitted `DirtyReservation` releases `dirty` and `disk.cas_pinned`.
    let raii_node = cluster.node("raii", settings(), false);
    {
        let _res = raii_node.cas.store.admit(4096).unwrap();
        assert_eq!(raii_node.cas.store.dirty(), 4096);
        assert_eq!(raii_node.cas.store.disk().cas_pinned.get(), 4096);
    }
    assert_eq!(raii_node.cas.store.dirty(), 0);
    assert_eq!(raii_node.cas.store.disk().cas_pinned.get(), 0);

    // 3. #3660 & #3661: aggregate cache reservations cannot double-spend `spare_for_cas()`, and
    //    part-cache bytes (`disk.cache`) reduce CAS's available disk allowance.
    let disk = raii_node.cas.store.disk().clone();
    disk.govern(1 << 20, 0, false);
    let r1 = raii_node.cas.store.reserve_cache(600 << 10);
    assert!(r1.is_some(), "first 600 KiB cache fill fits in 1 MiB spare");
    let r2 = raii_node.cas.store.reserve_cache(600 << 10);
    assert!(r2.is_none(), "second concurrent 600 KiB cache fill must not exceed 1 MiB spare");
    drop(r1);
    assert_eq!(disk.cas_pinned.get(), 0);

    disk.cache.add(800 << 10);
    let blob_300k = noise(15_001, 300 << 10);
    let pc_err = raii_node
        .cas
        .put(vec![(digest(&blob_300k), blob_300k.clone())])
        .await
        .remove(0)
        .unwrap_err();
    assert_eq!(
        pc_err.code(),
        tonic::Code::ResourceExhausted,
        "part-cache occupancy must reduce CAS spare allowance (#3661)"
    );
    disk.cache.sub(800 << 10);
    disk.govern(u64::MAX, 0, false);

    // 4. #3662: repacking a collided pack enforces `ReadOnly` policy without losing the old pack,
    //    then completes cleanly once `ReadWrite` is restored.
    let repacker = cluster.node("repack", Settings { flush: NEVER, ..settings() }, false);
    let rb = noise(15_002, 2048);
    repacker.put(&[&rb]).await;
    let pack_name = repacker.files().into_iter().find(|n| n.ends_with(".open")).unwrap();
    let stem = pack_name.trim_end_matches(".open");
    let (date, id) = stem.split_once('-').unwrap();
    let collide_key = format!("_cas/packs/{date}/{id}.pack");
    cluster
        .raw
        .put(&collide_key, b"another host's bytes".to_vec().into(), PutMode::Create)
        .await
        .unwrap();

    // Seal so the pack enters upload, then switch disk to ReadOnly before the upload completes.
    let (gate, held) = (Arc::new(tokio::sync::Semaphore::new(0)), Arc::default());
    cluster.objects.rule(
        Op::Put,
        "_cas/packs/",
        1,
        Act::Hold(Arc::clone(&gate), Arc::clone(&held)),
    );
    let flushing_cas = Arc::clone(&repacker.cas);
    let flush_task = tokio::spawn(async move { flushing_cas.flush().await });
    held.notified().await;
    repacker.cas.store.disk().set_placement(bucket_cell::host_disk::DiskPlacement::ReadOnly);
    gate.add_permits(1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        !flush_task.is_finished(),
        "repack must not succeed while managed disk is ReadOnly (#3662)"
    );
    assert!(
        repacker.files().iter().any(|n| n.ends_with(".pack")),
        "original pack must be retained when ReadOnly blocks repack"
    );
    repacker.cas.store.disk().set_placement(bucket_cell::host_disk::DiskPlacement::ReadWrite);
    tokio::time::timeout(PATIENCE, flush_task).await.unwrap().unwrap().unwrap();
    let cold = cluster.node("cold_repack", settings(), false);
    assert_eq!(cold.get(&rb).await.as_deref(), Ok(&rb[..]));

    // 5. #3672 & #3677: partial `.copen` cache packs respect `disk_bytes`, get reclaimed when
    //    durable puts need space under a tight managed allowance, and queued cache fills respect
    //    a lowered `HostDisk::set_cap` before writing.
    let cap_node = cluster.node(
        "copen_reclaim",
        Settings { disk_bytes: 256 << 10, pack_bytes: 16 << 20, flush: NEVER, ..settings() },
        false,
    );
    let cap_disk = cap_node.cas.store.disk().clone();
    // Reserve > disk_bytes (256 KiB) for cache fails even when managed allowance is uncapped (#3672).
    assert!(
        cap_node.cas.store.reserve_cache(300 << 10).is_none(),
        "reserve_cache must enforce CAS disk_bytes cap (#3672)"
    );
    // Lowering hard cap via `set_cap` after reserving makes `cache_write_allowed()` return false
    // and rejects `writer.cache` with WouldBlock, releasing `cache_pinned` (#3677).
    let res_before_cap = cap_node.cas.store.reserve_cache(64 << 10).unwrap();
    cap_disk.set_cap(Some(1024));
    assert!(!cap_node.cas.store.cache_write_allowed());
    let dummy_rec = format::Record::of(format::sha256(b"r571-cap"), b"r571-cap", 0);
    let cache_err = cap_node.cas.writer.cache(dummy_rec, res_before_cap).await.unwrap_err();
    assert_eq!(cache_err.kind(), std::io::ErrorKind::WouldBlock, "{cache_err}");
    assert_eq!(cap_node.cas.store.cache_pinned(), 0);
    cap_disk.set_cap(None);

    // Fill a partial `.copen` pack (~180 KiB) under a 220 KiB managed allowance, then verify a
    // durable 100 KiB `Cas::put` reclaims the `.copen` pack and succeeds (#3672).
    let remote_src = cluster.node("remote_src", settings(), false);
    let cached_blob = noise(15_003, 180 << 10);
    remote_src.put(&[&cached_blob]).await;
    remote_src.flush().await;
    cap_disk.govern(220 << 10, 0, false);
    assert_eq!(cap_node.get(&cached_blob).await.as_deref(), Ok(&cached_blob[..]));
    assert!(
        eventually(|| cap_node.cas.counts.cached.load(Ordering::Relaxed) == 1).await,
        "cached blob must write into open .copen pack"
    );
    assert!(cap_node.cas.store.cache_pinned() > 150 << 10, "partial .copen pack is pinned");
    let durable_blob = noise(15_004, 100 << 10);
    cap_node.cas.put(vec![(digest(&durable_blob), durable_blob.clone())]).await.remove(0).unwrap();
    assert_eq!(
        cap_node.cas.store.cache_pinned(),
        0,
        "durable put must reclaim partial .copen pack (#3672)"
    );
    // Review 578 #3718: reclaiming the partial cache pack must also physically unlink the evicted
    // `.cache` file before the durable write so total on-disk CAS bytes stay within `220 KiB`!
    assert!(
        cap_node.cas.store.bytes() <= 220 << 10,
        "evicted cache file must be unlinked physically before writing: {} > {}",
        cap_node.cas.store.bytes(),
        220 << 10
    );
    cap_disk.govern(u64::MAX, 0, false);

    // Review 578 #3717: even on an uncapped managed disk, durable standalone puts must count
    // `cache_pinned` against `disk_bytes` (`256 KiB`) so a 180 KiB `.copen` + 120 KiB large put
    // triggers cache reclaim and physical unlink instead of exceeding `disk_bytes`.
    let cap_large = cluster.node(
        "copen_cas_cap",
        Settings {
            disk_bytes: 256 << 10,
            pack_bytes: 16 << 20,
            large_blob_bytes: 64 << 10,
            flush: NEVER,
            ..settings()
        },
        false,
    );
    assert_eq!(cap_large.get(&cached_blob).await.as_deref(), Ok(&cached_blob[..]));
    assert!(eventually(|| cap_large.cas.counts.cached.load(Ordering::Relaxed) == 1).await);
    assert!(cap_large.cas.store.cache_pinned() > 150 << 10);
    let large_120k = noise(15_007, 120 << 10);
    cap_large.cas.put(vec![(digest(&large_120k), large_120k.clone())]).await.remove(0).unwrap();
    assert_eq!(cap_large.cas.store.cache_pinned(), 0, "large put must reclaim partial .copen");
    assert!(
        cap_large.cas.store.bytes() <= 256 << 10,
        "large put must unlink evicted cache file to stay within disk_bytes: {}",
        cap_large.cas.store.bytes()
    );

    // 6. #3678: a damaged pack with one intact blob and one corrupt blob whose repack is blocked
    //    by ReadOnly and retried must increment `counts.corrupt` and flush lost-blob count ONCE,
    //    not once per retry. Place `bad_b` (4 KiB) first so its payload lies in block 0 before
    //    `direct::Tail`'s trailing partial block.
    let dmg = cluster.node("dmg_once", Settings { flush: NEVER, ..settings() }, false);
    dmg.cas.indexed().await;
    let corrupt_before = dmg.cas.counts.corrupt.load(Ordering::Relaxed);
    let bad_b = noise(15_006, 4096);
    let good_b = noise(15_005, 4096);
    dmg.put(&[&bad_b, &good_b]).await;
    let open_name = dmg.files().into_iter().find(|n| n.ends_with(".open")).unwrap();
    let open_path = dmg.dir.join("cas").join(&open_name);
    let mut raw_pack = std::fs::read(&open_path).unwrap();
    raw_pack[100] ^= 0xff;
    std::fs::write(&open_path, &raw_pack).unwrap();
    dmg.cas.store.disk().set_placement(bucket_cell::host_disk::DiskPlacement::ReadOnly);
    let dmg_cas = Arc::clone(&dmg.cas);
    let dmg_flush = tokio::spawn(async move { dmg_cas.flush().await });
    // Let upload retry `repack` multiple times while ReadOnly.
    tokio::time::sleep(Duration::from_millis(150)).await;
    dmg.cas.store.disk().set_placement(bucket_cell::host_disk::DiskPlacement::ReadWrite);
    let dmg_err = tokio::time::timeout(PATIENCE, dmg_flush).await.unwrap().unwrap().unwrap_err();
    assert_eq!(dmg_err.code(), tonic::Code::DataLoss, "{dmg_err:?}");
    assert_eq!(
        dmg.cas.counts.corrupt.load(Ordering::Relaxed) - corrupt_before,
        1,
        "repack retries must count the single damaged blob exactly once (#3678)"
    );
    assert!(
        dmg_err.message().contains("1 "),
        "flush DataLoss must report 1 lost blob, got: {}",
        dmg_err.message()
    );
}

/// Review 570 #3657 & #3658:
/// - Fresh evicted lookups must not inherit a cached root day-prefix listing created before a new
///   day was uploaded.
/// - One lookup finishing must not clear another active lookup's partial root pagination cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn root_enum_generation_fencing_and_concurrent_cursor_preservation() {
    let cluster = Cluster::new_opaque();

    // Populate 6 distinct day prefixes so root listing takes 3 pages at 2 keys/page.
    for day in 1u32..=6 {
        let day_str = format!("202601{day:02}");
        let key = format!("_cas/index/{day_str}/000001-01.idx");
        let body = format::encode_manifest(&[]);
        cluster.raw.put(&key, body.into(), PutMode::Create).await.unwrap();
    }

    let reader = cluster.node(
        "reader",
        Settings { index_entries: 1, manifest_every: NEVER, ..settings() },
        false,
    );
    reader.cas.indexed().await;

    // 1. #3658: Start absent lookup `A` with `max_pages = 1` so it saves a partial root cursor
    //    after page 1. Then complete an unrelated lookup `B` (already in index) and verify `A`'s
    //    partial cursor survives so `A` finishes in 2 more pages rather than restarting.
    let absent_a = Digest { sha: format::sha256(b"r570-absent-a"), size: 12 };
    let b_blob = noise(16_001, 256);
    let b_d = digest(&b_blob);
    let b_key: Arc<str> = "_cas/packs/20260101/00000000000000000000000000000001.pack".into();
    let b_rec = format::Record::of(b_d.sha, &b_blob, 0);
    let b_stored = b_rec.stored_at(0);
    let mut b_bytes = b_rec.encode();
    let b_table = format::Table { entries: vec![(b_d.sha, b_stored)] };
    b_bytes.extend_from_slice(&b_table.encode(b_bytes.len() as u64));
    cluster.raw.put(&b_key, b_bytes.into(), PutMode::Create).await.unwrap();
    let b_remote = Remote { key: Arc::clone(&b_key), stored: b_stored };
    reader.cas.learn_remote(b_d.sha, b_remote.clone());

    let one_page = remote::EvictedBudget {
        list_page: 2,
        max_pages: 1,
        max_manifests: 16,
        max_packs: 0,
        max_seen_packs: 64,
        deadline: Duration::from_secs(5),
    };
    let set_a: HashSet<Digest> = [absent_a].into_iter().collect();
    let (_, err1) =
        remote::lookup_evicted_with_budget(&reader.cas, &set_a, &HashSet::new(), one_page).await;
    assert!(err1.is_some(), "first 1-page attempt must pause mid-root-listing");

    // Unrelated lookup for already-indexed `B` succeeds immediately — must NOT clear `A`'s cursor.
    let set_b: HashSet<Digest> = [b_d].into_iter().collect();
    let (found_b, err_b) =
        remote::lookup_evicted_with_budget(&reader.cas, &set_b, &HashSet::new(), one_page).await;
    assert!(err_b.is_none() && found_b.contains_key(&b_d));

    // Keeping `max_pages = 1` while interleaving `B` on every retry would loop forever if `B`
    // cleared `A`'s partial root cursor; with cursor preservation `A` completes all 3 root pages
    // and 6 day listings cleanly.
    let mut converged_a = false;
    for _ in 0..16 {
        let (_, e) =
            remote::lookup_evicted_with_budget(&reader.cas, &set_a, &HashSet::new(), one_page)
                .await;
        if e.is_none() {
            converged_a = true;
            break;
        }
        let (fb, eb) =
            remote::lookup_evicted_with_budget(&reader.cas, &set_b, &HashSet::new(), one_page)
                .await;
        assert!(eb.is_none() && fb.contains_key(&b_d));
    }
    assert!(converged_a, "A must converge at max_pages=1 despite interleaved B (#3658)");

    // 2. #3657: Populate `complete` root listing for `A2` (paused during day scan), then upload a
    //    brand new day `20260109/` holding `C`. Fresh lookup `[C]` must NOT inherit `A2`'s stale
    //    `complete` root listing and must discover `C` in `20260109/`.
    let absent_a2 = Digest { sha: format::sha256(b"r570-absent-a2"), size: 12 };
    let set_a2: HashSet<Digest> = [absent_a2].into_iter().collect();
    let pause_after_root = remote::EvictedBudget {
        list_page: 2,
        max_pages: 4,
        max_manifests: 1,
        max_packs: 0,
        max_seen_packs: 64,
        deadline: Duration::from_secs(5),
    };
    let (_, err_a2) =
        remote::lookup_evicted_with_budget(&reader.cas, &set_a2, &HashSet::new(), pause_after_root)
            .await;
    assert!(err_a2.is_some(), "A2 pauses with a cached complete root snapshot");

    // Upload brand new day `20260109/` containing `C`.
    let c_blob = noise(16_002, 512);
    let c_d = digest(&c_blob);
    let c_pack_key: Arc<str> = "_cas/packs/20260109/00000000000000000000000000000009.pack".into();
    let c_rec = format::Record::of(c_d.sha, &c_blob, 0);
    let c_stored = c_rec.stored_at(0);
    let mut c_bytes = c_rec.encode();
    let c_table = format::Table { entries: vec![(c_d.sha, c_stored)] };
    c_bytes.extend_from_slice(&c_table.encode(c_bytes.len() as u64));
    cluster.raw.put(&c_pack_key, c_bytes.into(), PutMode::Create).await.unwrap();
    let c_manifest =
        format::encode_manifest(&[format::Listed { key: Arc::clone(&c_pack_key), table: c_table }]);
    cluster
        .raw
        .put("_cas/index/20260109/000001-09.idx", c_manifest.into(), PutMode::Create)
        .await
        .unwrap();

    // Fresh lookup `[C]` must ignore `A2`'s stale complete root listing and discover `C`.
    let set_c: HashSet<Digest> = [c_d].into_iter().collect();
    let (found_c, err_c) = remote::lookup_evicted_with_budget(
        &reader.cas,
        &set_c,
        &HashSet::new(),
        remote::EvictedBudget {
            list_page: 2,
            max_pages: 16,
            max_manifests: 16,
            max_packs: 0,
            max_seen_packs: 64,
            deadline: Duration::from_secs(5),
        },
    )
    .await;
    assert!(err_c.is_none(), "fresh lookup for C must not fail: {err_c:?}");
    assert_eq!(
        found_c.get(&c_d).map(|r| r.key.as_ref()),
        Some(c_pack_key.as_ref()),
        "fresh lookup must discover newly uploaded day 20260109 (#3657)"
    );

    // 3. #3671: Retrying absent digest `A3` at `max_pages = 1` while adding a brand-new unresolved
    //    digest `B_k` to the batch on EVERY retry must NOT starve `A3`'s partial root cursor.
    let absent_a3 = Digest { sha: format::sha256(b"r571-absent-a3"), size: 12 };
    let mut a3_batch = HashSet::from([absent_a3]);
    let mut a3_advanced = false;
    for k in 0u64..12 {
        let (_, err) =
            remote::lookup_evicted_with_budget(&reader.cas, &a3_batch, &HashSet::new(), one_page)
                .await;
        if err.is_none() {
            a3_advanced = true;
            break;
        }
        // Verify A3 advances past NotStarted once its 4-page root listing completes, despite a
        // newly registered digest being added on every single retry.
        if reader.cas.refresher.manifest_advanced(&absent_a3) {
            a3_advanced = true;
            break;
        }
        let fresh_b = Digest { sha: format::sha256(&k.to_le_bytes()), size: 12 };
        a3_batch.insert(fresh_b);
    }
    assert!(
        a3_advanced,
        "newly added batch members must not starve an older digest's partial root cursor (#3671)"
    );
}

/// Review 517 #3312: temporary R2 LIST failure during on-demand discovery returns UNAVAILABLE
/// from `GetBlob` and `FindMissingBlobs` rather than falsely reporting durable blobs missing,
/// while preserving successful per-digest reads in the same batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_outage_returns_unavailable_not_not_found() {
    let cluster = Cluster::new();
    let writer = cluster.node("writer", Settings { manifest_every: NEVER, ..settings() }, false);
    let reader = cluster.node("reader", Settings { manifest_every: NEVER, ..settings() }, false);
    let present = noise(10, 4096);
    let newer = noise(11, 4096);
    writer.put(&[&present]).await;
    writer.flush().await;
    assert_eq!(reader.get(&present).await.as_deref(), Ok(&present[..]));

    // Upload a second blob, then inject LIST errors on `_cas/index/` so discovery fails immediately
    // (ObjectBucket retries 503 internally; 403 surfaces without retry).
    writer.put(&[&newer]).await;
    writer.flush().await;
    cluster.objects.rule(Op::List, "_cas/index/", 4, Act::Refuse);

    let batch = reader.cas.get(&[digest(&present), digest(&newer)], "").await;
    assert_eq!(batch[0].as_deref().ok(), Some(&present[..]), "already-known blob still succeeds");
    assert_eq!(
        batch[1].as_ref().unwrap_err().code(),
        tonic::Code::Unavailable,
        "unresolved blob during discovery outage must be UNAVAILABLE, not NOT_FOUND"
    );

    cluster.objects.clear();
    cluster.objects.rule(Op::List, "_cas/index/", 4, Act::Refuse);
    let fm_err = reader.cas.find_missing(&[digest(&newer)], false).await.unwrap_err();
    assert_eq!(fm_err.code(), tonic::Code::Unavailable);

    // Once bucket recovers, immediate retry discovers and reads the durable blob.
    cluster.objects.clear();
    assert!(reader.cas.find_missing(&[digest(&newer)], false).await.unwrap().is_empty());
    assert_eq!(reader.get(&newer).await.as_deref(), Ok(&newer[..]));
}

/// Review 517 #3314: an empty-scan cooldown must not cause a stale `NOT_FOUND` on the first read
/// after another DC's `Flush` completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_flush_read_is_linearizable_inside_empty_cooldown() {
    let cluster = Cluster::new();
    let writer = cluster.node("writer", Settings { manifest_every: NEVER, ..settings() }, false);
    let reader = cluster.node("reader", Settings { manifest_every: NEVER, ..settings() }, false);
    let blob = noise(20, 4096);

    // Prime an empty-scan cooldown on `reader`.
    assert_eq!(reader.get(&blob).await, Err(tonic::Code::NotFound));
    // Immediately write + flush on `writer` inside the 250ms cooldown window.
    writer.put(&[&blob]).await;
    writer.flush().await;
    // The VERY FIRST read after Flush must succeed (linearizable, no stale NOT_FOUND).
    assert_eq!(reader.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Review 517 #3320: a stale/deleted peer coordinate hint must be retired on read failure and
/// immediately fall through to on-demand R2 discovery of a valid pack on the same `GetBlob` call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_peer_hint_falls_through_to_r2_discovery() {
    let cluster = Cluster::new();
    let writer = cluster.node("writer", Settings { manifest_every: NEVER, ..settings() }, false);
    let reader = cluster.node("reader", Settings { manifest_every: NEVER, ..settings() }, false);
    let blob = noise(30, 4096);

    // Seed a bogus peer hint pointing to a nonexistent pack on `reader`.
    let bogus = Remote {
        key: "_cas/packs/20261204/deadbeefdeadbeefdeadbeefdeadbeef.pack".into(),
        stored: format::Record::of(format::sha256(&blob), &blob, 3).stored_at(0),
    };
    reader.cas.learn_hint(format::sha256(&blob), bogus);

    // Writer uploads the real pack in another DC.
    writer.put(&[&blob]).await;
    writer.flush().await;

    // Single GetBlob retires the stale hint and discovers + reads the real pack from R2.
    assert_eq!(reader.get(&blob).await.as_deref(), Ok(&blob[..]));

    // Review 526 #3392: an out-of-range hint pointing past EOF of an EXISTING shorter pack must
    // also be retired and fall through to R2 discovery rather than returning UNAVAILABLE.
    let blob2 = noise(31, 4096);
    let short_key = "_cas/packs/20261204/00000000000000000000000000000001.pack";
    cluster.raw.put(short_key, vec![0u8; 64].into(), PutMode::Create).await.unwrap();
    let past_eof = Remote {
        key: short_key.into(),
        stored: format::Record::of(format::sha256(&blob2), &blob2, 3).stored_at(10_000),
    };
    reader.cas.learn_hint(format::sha256(&blob2), past_eof);
    writer.put(&[&blob2]).await;
    writer.flush().await;
    assert_eq!(reader.get(&blob2).await.as_deref(), Ok(&blob2[..]));
}

/// Review 527 finding 3393: blobs dropped as their pack, closed at its interval, was found damaged
/// before any flush began fail the next flush to return: not one let go of before it returns,
/// and not the one after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losses_before_a_flush_fail_the_next() {
    use std::os::unix::fs::FileExt as _;
    let cluster = Cluster::new();
    let node = cluster.node("a", Settings { flush: Duration::from_secs(1), ..settings() }, false);
    let blob = noise(1, 5000);
    node.put(&[&blob]).await;
    let local = node.entry(&blob).unwrap().local.unwrap();
    let files = node.files();
    let [open] = &files[..] else { panic!("{files:?}") };
    let file =
        std::fs::OpenOptions::new().write(true).open(node.dir.join("cas").join(open)).unwrap();
    file.write_all_at(&[0xff ^ blob[100]], local.stored.offset + 100).unwrap();
    file.sync_all().unwrap();
    let corrupt = || node.cas.counts.corrupt.load(Ordering::Relaxed);
    assert!(eventually(|| corrupt() >= 1).await, "never found damaged");
    // A flush let go of before it returns says nothing, and takes nothing from the next.
    drop(node.cas.uploads.flush());
    let failed = node.cas.flush().await.unwrap_err();
    assert_eq!(failed.code(), tonic::Code::DataLoss, "{failed:?}");
    node.flush().await;
}

/// Review 527 finding 3395: an output's place a read found gone stays gone for a result waiting to
/// be written, though the index forgets the blob since: the result is given up, never written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn places_found_gone_stay_gone_once_the_index_forgets() {
    let cluster = Cluster::new();
    let writer = cluster.node("writer", settings(), false);
    let gone = noise(1, 1000);
    writer.put(&[&gone]).await;
    writer.flush().await;
    cluster.members(&["a", "b"]);
    let small = Settings {
        push_below_bytes: 0,
        index_entries: 512,
        action_patience: Duration::from_secs(3),
        ..settings()
    };
    let a = cluster.node("a", small.clone(), true);
    let b = cluster.node("b", small, true);
    let later = owned(1000, &["a", "b"], "a", None);
    b.put(&[&later]).await;
    let action = format::sha256(b"an action");
    a.cas.put_action(action, b"a result".to_vec(), &[digest(&gone), digest(&later)]).await.unwrap();
    let keys = cluster.keys("_cas/packs/").await;
    let [key] = &keys[..] else { panic!("{keys:?}") };
    cluster.raw.delete(key).await.unwrap();
    assert_eq!(a.get(&gone).await, Err(tonic::Code::NotFound));
    // Blobs enough that the index forgets the one gone.
    let churn: Vec<Digest> =
        (0..4096u32).map(|at| Digest { sha: format::sha256(&at.to_le_bytes()), size: 1 }).collect();
    let locations = churn.iter().map(|digest| peer::location(digest, None, None)).collect();
    let request = peer_proto::CasAnnounceRequest { asker: asker("b"), locations };
    peer::serve_announce(&a.cas, request).unwrap();
    assert!(a.entry(&gone).is_none(), "never forgotten");
    b.flush().await;
    let failed = a.cas.flush().await.unwrap_err();
    assert_eq!(failed.code(), tonic::Code::FailedPrecondition, "{failed:?}");
    assert_eq!(cluster.keys("_cas/ac/").await, Vec::<String>::new());
}

/// Review 527 finding 3396: a blob whose bytes a peer gives, wanted many times over, is checked
/// and kept on the disk once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blobs_wanted_many_times_are_kept_once() {
    let cluster = Cluster::new();
    cluster.members(&["a", "b", "c"]);
    let a = cluster.node("a", settings(), true);
    let b = cluster.node("b", settings(), true);
    let c = cluster.node("c", settings(), true);
    // B's put gives its owner, A, its bytes, which A answers C's look with.
    let blob = owned(1000, &["a", "b", "c"], "a", None);
    b.put(&[&blob]).await;
    assert!(a.cas.memory.lock().unwrap().peek(&format::sha256(&blob)).is_some());
    let wanted = vec![digest(&blob); 200];
    assert!(c.cas.find_missing(&wanted, true).await.unwrap().is_empty());
    let cached = || c.cas.counts.cached.load(Ordering::Relaxed);
    let settled = || cached() >= 1 && c.cas.caching.lock().unwrap().is_empty();
    assert!(eventually(settled).await, "never kept");
    assert_eq!(cached(), 1);
    assert!(c.entry(&blob).is_some_and(|entry| entry.local.is_some()));
}

/// Review 527 finding 3397: an action's results replacing each other, however many, hold one
/// number outstanding; a flush waiting for the first waits for the last, and fails as it is
/// given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn results_replacing_each_other_hold_one_number() {
    let cluster = Cluster::new();
    let impatient = Settings { action_patience: Duration::from_secs(1), ..settings() };
    let node = cluster.node("a", impatient, false);
    // An output nowhere: none of them is ever written.
    let output = Output { sha: format::sha256(&noise(1, 1000)), size: 1000, at: None };
    let kept = |at: u32| {
        Arc::new(ActionResult { result: at.to_le_bytes().to_vec(), outputs: vec![output.clone()] })
    };
    let action = format::sha256(b"an action");
    node.cas.uploads.publish(action, kept(0));
    let flush = node.cas.uploads.flush();
    for at in 1..500 {
        node.cas.uploads.publish(action, kept(at));
    }
    assert_eq!(node.cas.uploads.outstanding(), 1);
    let failed = tokio::time::timeout(PATIENCE, flush.wait()).await.unwrap().unwrap_err();
    assert_eq!(failed.code(), tonic::Code::FailedPrecondition, "{failed:?}");
    assert_eq!(node.cas.uploads.outstanding(), 0);
    assert_eq!(cluster.keys("_cas/ac/").await, Vec::<String>::new());
}

/// Board 15983 & review 554 #3573: if a peer is removed from `SetPeers` (or removed and re-added
/// at the same address, bumping the ring generation) while the first chunk of a multi-chunk
/// `announce`, `read_from`, `locate`, or `confirm_held` batch is in flight, later chunks must
/// never be sent before fresh admission and site verification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_peer_receives_no_later_chunks() {
    let cluster = Cluster::new();
    let a = cluster.node("a", settings(), true);
    let _b = cluster.node("b", settings(), true);
    cluster.members(&["a", "b"]);
    let b_addr = Cluster::address("b");

    let remove_b_on_first_call = |shared: &Arc<Shared>, target: String| {
        let members = Arc::clone(shared);
        *shared.on_call.lock().unwrap() = Some(Box::new(move |addr, _| {
            if addr == target {
                members.members.lock().unwrap().retain(|m| m != &target);
                members.peer_gen.fetch_add(1, Ordering::AcqRel);
            }
        }));
    };
    let replace_b_same_addr_on_first_call =
        |shared: &Arc<Shared>, cas: Arc<Cas>, target: String| {
            let members = Arc::clone(shared);
            *shared.on_call.lock().unwrap() = Some(Box::new(move |addr, _| {
                if addr == target {
                    // Remove and immediately re-add at the same address, bumping `peer_gen` and
                    // pruning circuit state (clearing `verified_site`).
                    let active = members.members.lock().unwrap().clone();
                    let new_gen = members.peer_gen.fetch_add(1, Ordering::AcqRel) + 1;
                    cas.prune_peers(&active, new_gen);
                }
            }));
        };
    let restore_b = |cluster: &Cluster| {
        *cluster.shared.on_call.lock().unwrap() = None;
        cluster.shared.calls.lock().unwrap().clear();
        cluster.members(&["a", "b"]);
    };
    let calls_to_b = |shared: &Arc<Shared>, kind: &str| {
        shared
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(addr, w)| *addr == b_addr && *w == kind)
            .count()
    };

    // 1. `peer::announce`: > MOST_PEER_DIGESTS locations split across 2 chunks (removal).
    restore_b(&cluster);
    remove_b_on_first_call(&cluster.shared, b_addr.clone());
    let locations: Vec<peer_proto::CasLocation> = (0..(MOST_PEER_DIGESTS + 16))
        .map(|i| {
            let d = Digest { sha: format::sha256(&(i as u64).to_le_bytes()), size: 8 };
            peer::location(&d, None, None)
        })
        .collect();
    let err =
        peer::announce(&a.cas, &b_addr, a.cas.peer_gen(), locations.clone()).await.unwrap_err();
    assert_eq!(err, CallError::Removed);
    assert_eq!(calls_to_b(&cluster.shared, "announce"), 1);

    // 1b. `peer::announce`: remove and re-add at the SAME address mid-batch (review 554 #3573).
    restore_b(&cluster);
    replace_b_same_addr_on_first_call(&cluster.shared, Arc::clone(&a.cas), b_addr.clone());
    let err = peer::announce(&a.cas, &b_addr, a.cas.peer_gen(), locations).await.unwrap_err();
    assert_eq!(err, CallError::Removed);
    assert_eq!(calls_to_b(&cluster.shared, "announce"), 1);

    // 2. `Cas::fetch_from` (`read_from`): > MOST_PEER_DIGESTS digests split across 2 chunks.
    restore_b(&cluster);
    remove_b_on_first_call(&cluster.shared, b_addr.clone());
    let digests: Vec<Digest> = (0..(MOST_PEER_DIGESTS + 16))
        .map(|i| Digest { sha: format::sha256(&(i as u64).to_le_bytes()), size: 8 })
        .collect();
    let _ = a.cas.fetch_from(&b_addr, &digests).await;
    assert_eq!(calls_to_b(&cluster.shared, "read"), 1);
    assert_eq!(a.cas.counts.peer_fast_fails.load(Ordering::Relaxed), 0);

    // 3. `Cas::locate`: > MOST_PEER_DIGESTS digests owned by "b" split across 2 chunks.
    restore_b(&cluster);
    let members = vec![Cluster::address("a"), b_addr.clone()];
    let mut owned_by_b = Vec::with_capacity(MOST_PEER_DIGESTS + 16);
    let mut seed = 0u64;
    while owned_by_b.len() < MOST_PEER_DIGESTS + 16 {
        let sha = format::sha256(&seed.to_le_bytes());
        seed += 1;
        if Cas::owner_of(&members, &sha) == Some(b_addr.as_str()) {
            owned_by_b.push(sha);
        }
    }
    remove_b_on_first_call(&cluster.shared, b_addr.clone());
    let _ = a.cas.locate(owned_by_b.clone()).await;
    assert_eq!(calls_to_b(&cluster.shared, "locate"), 1);

    // 4. `Cas::confirm_held`: > MOST_PEER_DIGESTS shas held by "b" split across 2 chunks.
    restore_b(&cluster);
    remove_b_on_first_call(&cluster.shared, b_addr.clone());
    let holder: Arc<str> = Arc::from(b_addr.as_str());
    let held: Vec<(Sha, Vec<Arc<str>>)> =
        owned_by_b.into_iter().map(|sha| (sha, vec![Arc::clone(&holder)])).collect();
    let _ = a.cas.confirm_held(&held).await;
    assert_eq!(calls_to_b(&cluster.shared, "locate"), 1);
}

/// Board 15995: when `check_actions` snapshots an expired action `seq 1`, awaits peer discovery,
/// and `seq 2` replaces `seq 1` (inheriting `earliest = 1`) before discovery returns, expiring
/// stale `seq 1` must NOT remove marker `1` or release a `Flush` barrier waiting for `seq 2`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_expiry_does_not_release_replacement_flush_barrier() {
    let cluster = Cluster::new();
    let impatient = Settings { action_patience: Duration::from_millis(300), ..settings() };
    let a = cluster.node("a", impatient, true);
    let _b = cluster.node("b", settings(), true);
    cluster.members(&["a", "b"]);
    let b_addr = Cluster::address("b");

    let members = vec![Cluster::address("a"), b_addr.clone()];
    let find_b_owned = |mut seed: u64| loop {
        let data = noise(seed, 64);
        seed += 1;
        let sha = format::sha256(&data);
        if Cas::owner_of(&members, &sha) == Some(b_addr.as_str()) {
            return (seed, data, sha);
        }
    };
    let (next_seed, blob1, sha1) = find_b_owned(100);
    let (_, blob2, sha2) = find_b_owned(next_seed);
    let out1 = Output { sha: sha1, size: blob1.len() as u64, at: None };
    let out2 = Output { sha: sha2, size: blob2.len() as u64, at: None };
    let action = format::sha256(b"board-15995-action");

    let gate1 = Arc::new(tokio::sync::Semaphore::new(0));
    let held1 = Arc::new(tokio::sync::Notify::new());
    *cluster.shared.hold_call.lock().unwrap() =
        Some(("locate", Arc::clone(&gate1), Arc::clone(&held1)));

    // Enqueue seq 1; uploader's `check_actions` snapshots seq 1 and pauses in `peer::locate`.
    a.cas
        .uploads
        .publish(action, Arc::new(ActionResult { result: b"v1".to_vec(), outputs: vec![out1] }));
    tokio::time::timeout(PATIENCE, held1.notified()).await.unwrap();

    // Let seq 1 pass `action_patience` while check_actions #1 is paused.
    tokio::time::sleep(Duration::from_millis(340)).await;

    // Replace seq 1 with seq 2 (which inherits `earliest = 1` and gets a fresh `since`) and start
    // a Flush waiting for seq 2.
    a.cas
        .uploads
        .publish(action, Arc::new(ActionResult { result: b"v2".to_vec(), outputs: vec![out2] }));
    let flush_cas = Arc::clone(&a.cas);
    let mut flush_task = tokio::spawn(async move { flush_cas.uploads.flush().wait().await });

    // Install a second hold on `locate` so we know deterministically when check_actions #1 has
    // finished running the stale expiry branch and check_actions #2 has started for seq 2.
    let gate2 = Arc::new(tokio::sync::Semaphore::new(0));
    let held2 = Arc::new(tokio::sync::Notify::new());
    *cluster.shared.hold_call.lock().unwrap() =
        Some(("locate", Arc::clone(&gate2), Arc::clone(&held2)));
    gate1.add_permits(1);
    tokio::time::timeout(PATIENCE, held2.notified()).await.unwrap();

    // Stale expiry of seq 1 must NOT have released marker 1, raised `published`, bumped
    // `actions_given_up`, or allowed `flush_task` to finish early.
    assert_eq!(a.cas.uploads.outstanding(), 1);
    assert_eq!(a.cas.uploads.published_mark(), 0);
    assert_eq!(a.cas.counts.actions_given_up.load(Ordering::Relaxed), 0);
    assert!(!flush_task.is_finished(), "Flush returned early after stale seq 1 expiry");

    // Now make seq 2's output durable in the bucket, release gate2 so uploader finishes, and
    // verify `flush_task` resolves Ok once seq 2 publishes.
    a.put(&[&blob2]).await;
    gate2.add_permits(1);
    a.flush().await;
    let flush_res = tokio::time::timeout(PATIENCE, &mut flush_task).await.unwrap().unwrap();
    flush_res.unwrap();
    assert_eq!(a.cas.uploads.outstanding(), 0);
    assert_eq!(cluster.keys("_cas/ac/").await.len(), 1);
}

/// Board 15996 & review 554 #3572/#3575/#3577/#3578: retiring a pack must prevent publishing an
/// action that referenced it across all three windows, even after bounded-index churn evicts
/// `entry.retired`, and unrelated retirements must NOT discard unrelated durable locations:
/// (a) mid-`check_actions` peer-discovery await,
/// (b) while an in-flight bucket write (`writing == true`) fails transiently (503) and retries,
/// (c) during `Cas::put_action`'s peer-await window between `resolve_and_admit` and enqueue, and
/// (d) 20,000 unrelated retirements during admission preserve valid durable outputs after churn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_output_not_published_across_await_retry_or_admission() {
    let cluster = Cluster::new();
    let tiny_index = Settings {
        index_entries: 16,
        action_patience: Duration::from_millis(500),
        manifest_every: NEVER,
        ..settings()
    };
    let a = cluster.node("a", tiny_index, true);
    let _b = cluster.node("b", settings(), true);
    cluster.members(&["a", "b"]);
    let b_addr = Cluster::address("b");

    let churn_index = |cas: &Cas, base: u64| {
        for i in 0..32u64 {
            let sha = format::sha256(&(base + i).to_le_bytes());
            let remote = Remote {
                key: Arc::from("_cas/packs/2026-01-01/churn.pack"),
                stored: format::Stored {
                    offset: 0,
                    len: 16,
                    raw_len: 16,
                    encoding: format::Encoding::Raw,
                    crc: 0,
                },
            };
            cas.confirm_remote(sha, remote);
        }
    };

    let members = vec![Cluster::address("a"), b_addr.clone()];
    let find_b_owned_sha = |mut seed: u64| loop {
        let sha = format::sha256(&seed.to_le_bytes());
        seed += 1;
        if Cas::owner_of(&members, &sha) == Some(b_addr.as_str()) {
            return (seed, sha);
        }
    };

    // --- Gap A: retired + index-evicted while `check_actions` awaits peer discovery ---
    let blob_a = noise(10, 512);
    a.put(&[&blob_a]).await;
    a.flush().await;
    let remote_a = a.entry(&blob_a).unwrap().remote.unwrap();
    let (next_seed, pre_b_sha) = find_b_owned_sha(500);
    let (_, missing_b_sha) = find_b_owned_sha(next_seed);

    // Pause uploader in `check_actions #0` so both `act_wait` and `act_a` are queued before
    // `check_actions #1` snapshots them together.
    let pre_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let pre_held = Arc::new(tokio::sync::Notify::new());
    *cluster.shared.hold_call.lock().unwrap() =
        Some(("locate", Arc::clone(&pre_gate), Arc::clone(&pre_held)));
    a.cas.uploads.publish(
        format::sha256(b"board-15996-pre"),
        Arc::new(ActionResult {
            result: b"pre".to_vec(),
            outputs: vec![Output { sha: pre_b_sha, size: 64, at: None }],
        }),
    );
    tokio::time::timeout(PATIENCE, pre_held.notified()).await.unwrap();

    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    *cluster.shared.hold_call.lock().unwrap() =
        Some(("locate", Arc::clone(&gate), Arc::clone(&held)));

    let act_a = format::sha256(b"board-15996-gap-a");
    let act_wait = format::sha256(b"board-15996-gap-a-waiter");
    a.cas.uploads.publish(
        act_wait,
        Arc::new(ActionResult {
            result: b"wait".to_vec(),
            outputs: vec![Output { sha: missing_b_sha, size: 64, at: None }],
        }),
    );
    a.cas.uploads.publish(
        act_a,
        Arc::new(ActionResult {
            result: b"a".to_vec(),
            outputs: vec![Output {
                sha: format::sha256(&blob_a),
                size: blob_a.len() as u64,
                at: Some((Arc::clone(&remote_a.key), remote_a.stored)),
            }],
        }),
    );
    pre_gate.add_permits(1);
    tokio::time::timeout(PATIENCE, held.notified()).await.unwrap();

    // Delete the pack, retire `remote_a`, and churn the bounded index so `entry.retired` is
    // evicted before `check_actions #1` resumes.
    cluster.raw.delete(&remote_a.key).await.unwrap();
    a.cas.retire(&format::sha256(&blob_a), &remote_a);
    churn_index(&a.cas, 10_000);
    assert!(a.entry(&blob_a).is_none(), "index churn must evict entry.retired");

    let flush_a = a.cas.uploads.flush();
    gate.add_permits(1);
    let err_a = tokio::time::timeout(PATIENCE, flush_a.wait()).await.unwrap().unwrap_err();
    assert_eq!(err_a.code(), tonic::Code::FailedPrecondition, "{err_a:?}");
    assert_eq!(
        cluster.keys("_cas/ac/").await,
        Vec::<String>::new(),
        "Gap A published retired pack"
    );

    // --- Gap B: retired + index-evicted while `writing == true`, then transient 503 retry ---
    let blob_b = noise(20, 512);
    a.put(&[&blob_b]).await;
    a.flush().await;
    let remote_b = a.entry(&blob_b).unwrap().remote.unwrap();

    let put_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let put_held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/ac/",
        1,
        Act::HoldFail(Arc::clone(&put_gate), Arc::clone(&put_held)),
    );
    let act_b = format::sha256(b"board-15996-gap-b");
    a.cas.uploads.publish(
        act_b,
        Arc::new(ActionResult {
            result: b"b".to_vec(),
            outputs: vec![Output {
                sha: format::sha256(&blob_b),
                size: blob_b.len() as u64,
                at: Some((Arc::clone(&remote_b.key), remote_b.stored)),
            }],
        }),
    );
    let flush_b = a.cas.uploads.flush();
    tokio::time::timeout(PATIENCE, put_held.notified()).await.unwrap();

    // Delete pack, retire while `writing == true`, churn index, then return transient 503 so
    // `upload::action_failed` retries through `check_actions` (review 554 #3572/#3577).
    cluster.raw.delete(&remote_b.key).await.unwrap();
    a.cas.retire(&format::sha256(&blob_b), &remote_b);
    churn_index(&a.cas, 20_000);
    assert!(a.entry(&blob_b).is_none());
    put_gate.add_permits(1);

    // Wait for Flush to observe retry + expiry (proving check_actions ran after backoff and
    // refused to publish the retired pack).
    let err_b = tokio::time::timeout(PATIENCE, flush_b.wait()).await.unwrap().unwrap_err();
    assert_eq!(err_b.code(), tonic::Code::FailedPrecondition, "{err_b:?}");
    assert_eq!(
        cluster.keys("_cas/ac/").await,
        Vec::<String>::new(),
        "Gap B published retired pack on transient retry"
    );

    // --- Gap C: retired + index-evicted during `Cas::put_action` peer await before enqueue ---
    let blob_c = noise(30, 512);
    a.put(&[&blob_c]).await;
    a.flush().await;
    let remote_c = a.entry(&blob_c).unwrap().remote.unwrap();
    let (next_seed, act_c) = find_b_owned_sha(900);

    let adm_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let adm_held = Arc::new(tokio::sync::Notify::new());
    *cluster.shared.hold_call.lock().unwrap() =
        Some(("put_action", Arc::clone(&adm_gate), Arc::clone(&adm_held)));

    let cas_c = Arc::clone(&a.cas);
    let digest_c = digest(&blob_c);
    let put_task =
        tokio::spawn(async move { cas_c.put_action(act_c, b"c".to_vec(), &[digest_c]).await });
    tokio::time::timeout(PATIENCE, adm_held.notified()).await.unwrap();

    // Delete pack, retire `remote_c`, and evict `entry.retired` while `put_action` awaits peer
    // delivery.
    cluster.raw.delete(&remote_c.key).await.unwrap();
    a.cas.retire(&format::sha256(&blob_c), &remote_c);
    churn_index(&a.cas, 30_000);
    assert!(a.entry(&blob_c).is_none());

    adm_gate.add_permits(1);
    put_task.await.unwrap().unwrap();
    let flush_c = a.cas.uploads.flush();
    a.cas.uploads.kick();
    let err_c = tokio::time::timeout(PATIENCE, flush_c.wait()).await.unwrap().unwrap_err();
    assert_eq!(err_c.code(), tonic::Code::FailedPrecondition, "{err_c:?}");
    assert_eq!(
        cluster.keys("_cas/ac/").await,
        Vec::<String>::new(),
        "Gap C published retired pack admitted before retirement"
    );

    // --- Gap D (review 554 #3575/#3578): 20,000 unrelated retirements during admission must NOT
    // discard an unrelated durable output even after bounded-index eviction ---
    let blob_d = noise(40, 512);
    a.put(&[&blob_d]).await;
    a.flush().await;
    let (_, act_d) = find_b_owned_sha(next_seed);

    let adm_gate_d = Arc::new(tokio::sync::Semaphore::new(0));
    let adm_held_d = Arc::new(tokio::sync::Notify::new());
    *cluster.shared.hold_call.lock().unwrap() =
        Some(("put_action", Arc::clone(&adm_gate_d), Arc::clone(&adm_held_d)));

    let cas_d = Arc::clone(&a.cas);
    let digest_d = digest(&blob_d);
    let put_task_d =
        tokio::spawn(async move { cas_d.put_action(act_d, b"d".to_vec(), &[digest_d]).await });
    tokio::time::timeout(PATIENCE, adm_held_d.notified()).await.unwrap();

    let dummy_remote = Remote {
        key: Arc::from("_cas/packs/2026-01-01/unrelated.pack"),
        stored: format::Stored {
            offset: 0,
            len: 16,
            raw_len: 16,
            encoding: format::Encoding::Raw,
            crc: 0,
        },
    };
    for i in 0..20_000u64 {
        let sha = format::sha256(&(50_000 + i).to_le_bytes());
        a.cas.retire(&sha, &dummy_remote);
    }
    churn_index(&a.cas, 90_000);
    assert!(a.entry(&blob_d).is_none(), "index churn must evict blob_d");

    adm_gate_d.add_permits(1);
    put_task_d.await.unwrap().unwrap();
    let flush_d = a.cas.uploads.flush();
    a.cas.uploads.kick();
    tokio::time::timeout(PATIENCE, flush_d.wait()).await.unwrap().unwrap();
    assert_eq!(cluster.keys("_cas/ac/").await.len(), 1, "Gap D discarded unrelated durable output");

    // --- Gap E (review 556 #3585): duplicate outputs in queued actions retire & unindex in O(N) ---
    let blob_e = noise(50, 512);
    a.put(&[&blob_e]).await;
    a.flush().await;
    let remote_e = a.entry(&blob_e).unwrap().remote.unwrap();
    let sha_e = format::sha256(&blob_e);
    let dup_outputs: Vec<Output> = (0..2_000)
        .map(|_| Output {
            sha: sha_e,
            size: blob_e.len() as u64,
            at: Some((Arc::clone(&remote_e.key), remote_e.stored)),
        })
        .collect();
    let dup_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let dup_held = Arc::new(tokio::sync::Notify::new());
    *cluster.shared.hold_call.lock().unwrap() =
        Some(("locate", Arc::clone(&dup_gate), Arc::clone(&dup_held)));
    a.cas.uploads.publish(
        format::sha256(b"board-15996-dup-waiter"),
        Arc::new(ActionResult {
            result: b"dup-wait".to_vec(),
            outputs: vec![Output { sha: missing_b_sha, size: 64, at: None }],
        }),
    );
    tokio::time::timeout(PATIENCE, dup_held.notified()).await.unwrap();
    a.cas.uploads.publish(
        format::sha256(b"board-15996-dup-1"),
        Arc::new(ActionResult { result: b"dup1".to_vec(), outputs: dup_outputs.clone() }),
    );
    a.cas.uploads.publish(
        format::sha256(b"board-15996-dup-2"),
        Arc::new(ActionResult { result: b"dup2".to_vec(), outputs: dup_outputs }),
    );
    // Retiring `remote_e` clears all 2,000 duplicate slots in both queued actions and cleanly
    // unindexes them without quadratic scanning.
    cluster.raw.delete(&remote_e.key).await.unwrap();
    a.cas.retire(&sha_e, &remote_e);
    churn_index(&a.cas, 120_000);
    let flush_e = a.cas.uploads.flush();
    dup_gate.add_permits(1);
    let err_e = tokio::time::timeout(PATIENCE, flush_e.wait()).await.unwrap().unwrap_err();
    assert_eq!(err_e.code(), tonic::Code::FailedPrecondition, "{err_e:?}");
    assert_eq!(
        cluster.keys("_cas/ac/").await.len(),
        1,
        "Gap E published retired duplicate-output actions"
    );
}

/// Board 16099 (review 582 #3730, review 595 #3773): two concurrent puts that each individually
/// fit alongside a sealed cache pack, but together exceed `disk_bytes`, must evict the sealed
/// cache pack before writing so physical disk usage never exceeds `disk_bytes` even while the
/// sibling put's `DirtyReservation` has not yet hit `store.bytes()`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_puts_evict_shared_physical_headroom() {
    let cluster = Cluster::new();
    let cap: u64 = 100 << 10;
    let tight = Settings {
        disk_bytes: cap,
        large_blob_bytes: 16 << 10,
        memory_bytes: 0,
        flush: NEVER,
        manifest_every: NEVER,
        ..settings()
    };
    let node = cluster.node("a", tight, false);
    // Seed a 60 KiB uploaded & manifested `.up` evictable pack on disk.
    let cache_blob = noise(901, 60 << 10);
    node.put(&[&cache_blob]).await;
    node.flush().await;
    let evictable_before = node.cas.store.committed_parts().0;
    assert!(evictable_before >= 60 << 10, "expected >= 60 KiB evictable, got {evictable_before}");

    // Block uploads so dirty packs remain on disk throughout.
    let (_gate, _held) = hold(&cluster, "_cas/packs/");

    // Deterministically simulate Put A having acquired its `DirtyReservation` BEFORE its bytes are
    // written to disk (`store.bytes()` is still ~60 KiB <= cap - 30 KiB, which previously fooled
    // `bytes() + packed <= cap` into skipping eviction when Put B arrived).
    let blob_a = noise(902, 30 << 10);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let packed_a = store::packed_bytes(std::slice::from_ref(&rec_a));
    let res_a = node.cas.store.admit(packed_a).unwrap();
    assert!(
        node.cas.store.bytes().saturating_add(packed_a) <= cap,
        "precondition: store.bytes() alone must still look <= cap - packed_b before Put B runs"
    );

    // Put B arrives while Put A holds an unwritten `DirtyReservation`: Put B MUST see
    // `evictable_bytes (~60 KiB) + non_evictable (~60 KiB) > 100 KiB` and evict the 60 KiB `.up`
    // pack before writing.
    let blob_b = noise(903, 30 << 10);
    let put_b = node.cas.put(vec![(digest(&blob_b), blob_b)]).await;
    assert!(put_b[0].is_ok(), "put B failed: {:?}", put_b[0]);
    assert_eq!(
        node.cas.store.committed_parts().0,
        0,
        "sealed 60 KiB pack must be evicted while Put A's reservation is still unwritten"
    );

    // Now Put A writes its reserved pack to disk: total physical bytes stay <= cap.
    let pack_a = local_cell::upload::blocking(|| {
        node.cas.store.pack_of(std::slice::from_ref(&rec_a), res_a.total())
    })
    .unwrap();
    let _ = res_a.commit();
    node.cas.learn_pack(&pack_a);
    assert!(
        node.cas.store.bytes() <= cap,
        "physical disk bytes {} exceeded cap {cap} after both concurrent puts wrote",
        node.cas.store.bytes()
    );
}

/// Review 595 #3775: best-effort `Cas::cache` fills must respect physical disk headroom
/// (`evictable_bytes + non_evictable <= disk_bytes`) when sealed `.up` cache packs and a
/// concurrent dirty put reservation are already present.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_fill_respects_physical_disk_cap_with_sealed_cache_and_dirty_put() {
    let cluster = Cluster::new();
    let cap: u64 = 100 << 10;

    // Seed a remote 30 KiB blob from a separate publisher so `reader` fetches and caches it.
    let remote_blob = noise(911, 30 << 10);
    let publisher = cluster.node("publisher", settings(), false);
    publisher.put(&[&remote_blob]).await;
    publisher.flush().await;
    drop(publisher);

    let reader = cluster.node(
        "reader",
        Settings {
            disk_bytes: cap,
            large_blob_bytes: 16 << 10,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    reader.cas.indexed().await;

    // Seed a 60 KiB uploaded & manifested `.up` pack on `reader`'s disk.
    let local_blob = noise(912, 60 << 10);
    reader.put(&[&local_blob]).await;
    reader.flush().await;
    assert!(reader.cas.store.committed_parts().0 >= 60 << 10);

    // Hold a 25 KiB unwritten dirty reservation (leaves 75 KiB non-evictable room, so 60 KiB
    // evictable + 25 KiB dirty + 30 KiB cache = 115 KiB > 100 KiB cap).
    let res = reader.cas.store.admit(25 << 10).unwrap();

    // Reading `remote_blob` triggers detached `Cas::cache`, which must synchronously evict the
    // 60 KiB `.up` pack before writing the 30 KiB cache record so physical + reserved <= cap.
    assert_eq!(reader.get(&remote_blob).await.as_deref(), Ok(&remote_blob[..]));
    assert!(
        eventually(|| reader.cas.counts.cached.load(Ordering::Relaxed) >= 1).await,
        "remote blob should finish caching on disk after evicting sealed pack"
    );
    let (evictable, non_evictable) = reader.cas.store.committed_parts();
    assert!(
        evictable.saturating_add(non_evictable) <= cap,
        "committed bytes (evictable={evictable} + non_evictable={non_evictable}) exceeded cap {cap}"
    );
    drop(res);
}

/// Board 15953 (review 595 #3769): `bootstrap` streams day-by-day, prunes historical `< yesterday`
/// discovery keys from `Known` once ingested, keeps single-day `Known` state strictly bounded,
/// performs ZERO manifest GETs on unchanged high-volume days after `Known` eviction, and still
/// discovers a late manifest added anywhere in the day's keyspace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_prunes_historical_known_keys_and_bounds_discovery_state() {
    let cluster = Cluster::new();
    let mut historical_blobs = Vec::new();
    // Seed 10 historical days (older than yesterday) with both manifests and unlisted packs.
    for day_idx in 1..=10u32 {
        let day = format!("202501{:02}", day_idx);
        let blob = noise(1000 + day_idx as u64, 512);
        let rec = format::Record::of(format::sha256(&blob), &blob, 0);
        let pack_bytes = {
            let mut b = rec.encode();
            let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
            b.extend_from_slice(&table.encode(b.len() as u64));
            b
        };
        let pack_key: Arc<str> = Arc::from(format!("_cas/packs/{day}/{day_idx:032x}.pack"));
        cluster.raw.put(&pack_key, pack_bytes.into(), PutMode::Create).await.unwrap();
        if day_idx % 2 == 0 {
            let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
            let mkey = format!("_cas/index/{day}/{day_idx:016x}-0000000000000001.idx");
            let mbytes = format::encode_manifest(&[format::Listed { key: pack_key, table }]);
            cluster.raw.put(&mkey, mbytes.into(), PutMode::Create).await.unwrap();
        }
        historical_blobs.push(blob);
    }

    // Seed one recent pack + manifest for today.
    let today_blob = noise(1099, 512);
    let today = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );
    let rec = format::Record::of(format::sha256(&today_blob), &today_blob, 0);
    let pack_bytes = {
        let mut b = rec.encode();
        let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
        b.extend_from_slice(&table.encode(b.len() as u64));
        b
    };
    let today_pack: Arc<str> = Arc::from(format!("_cas/packs/{today}/{:032x}.pack", 99u64));
    cluster.raw.put(&today_pack, pack_bytes.into(), PutMode::Create).await.unwrap();
    let today_manifest = format!("_cas/index/{today}/{:016x}-0000000000000001.idx", 99u64);
    let mbytes = format::encode_manifest(&[format::Listed {
        key: today_pack,
        table: Table { entries: vec![(rec.sha, rec.stored_at(0))] },
    }]);
    cluster.raw.put(&today_manifest, mbytes.into(), PutMode::Create).await.unwrap();

    let reader = cluster.node(
        "reader",
        Settings { index_entries: 64, memory_bytes: 0, manifest_every: NEVER, ..settings() },
        false,
    );
    reader.cas.indexed().await;
    let (known_manifests, known_packs) = reader.cas.refresher.known_counts();
    assert_eq!(
        known_manifests, 1,
        "all 5 historical manifests must be pruned after bootstrap; only today's remains"
    );
    assert_eq!(
        known_packs, 1,
        "all 10 historical packs must be pruned after bootstrap; only today's remains"
    );
    for blob in &historical_blobs {
        assert_eq!(reader.get(blob).await.as_deref(), Ok(&blob[..]));
    }
    assert_eq!(reader.get(&today_blob).await.as_deref(), Ok(&today_blob[..]));

    // Seed 1,100 manifests in today's prefix (> 1,024 min Known cap) and confirm Known stays capped.
    for i in 100..1_200u64 {
        let sha = format::sha256(&format!("bounded-known-{i}").into_bytes());
        let pkey: Arc<str> = Arc::from(format!("_cas/packs/{today}/{i:032x}.pack"));
        let table = Table {
            entries: vec![(
                sha,
                format::Stored {
                    offset: format::HEADER,
                    len: 16,
                    raw_len: 16,
                    encoding: format::Encoding::Raw,
                    crc: 0,
                },
            )],
        };
        let mkey = format!("_cas/index/{today}/{i:016x}-0000000000000001.idx");
        let bytes = format::encode_manifest(&[format::Listed { key: pkey, table }]);
        cluster.raw.put(&mkey, bytes.into(), PutMode::Create).await.unwrap();
    }
    let reader2 = cluster.node(
        "reader2",
        Settings { index_entries: 1_024, memory_bytes: 0, manifest_every: NEVER, ..settings() },
        false,
    );
    reader2.cas.indexed().await;
    let (km2, kp2) = reader2.cas.refresher.known_counts();
    assert!(km2 <= 1_024, "Known.manifests must stay bounded at <= 1,024, got {km2}");
    assert!(kp2 <= 1_024, "Known.packs must stay bounded at <= 1,024, got {kp2}");

    // Review 595 #3769: with >1,024 manifests in today's prefix (so `Known.manifests` has evicted),
    // an unchanged refresh must perform ZERO `_cas/index/` GETs — refusing all index GETs proves
    // the streaming DayDigest short-circuits cleanly.
    cluster.objects.rule(Op::Get, "_cas/index/", u32::MAX, Act::Refuse);
    let absent = digest(b"absent-on-unchanged-high-volume-day");
    let missing = reader2.cas.find_missing(&[absent], false).await.unwrap();
    assert_eq!(
        missing,
        vec![absent],
        "unchanged high-volume day must not re-GET evicted manifests"
    );

    // Adding ONE late manifest with an early lexicographic key MUST invalidate the DayDigest and
    // be discovered SOLELY via `_cas/index/` (block `_cas/packs` LIST so pack discovery cannot
    // mask a broken manifest fingerprint; review 605 #3839).
    cluster.objects.clear();
    cluster.objects.rule(Op::List, "_cas/packs", u32::MAX, Act::Refuse);
    let late_blob = noise(1098, 512);
    let late_rec = format::Record::of(format::sha256(&late_blob), &late_blob, 0);
    let late_pack_bytes = {
        let mut b = late_rec.encode();
        let table = Table { entries: vec![(late_rec.sha, late_rec.stored_at(0))] };
        b.extend_from_slice(&table.encode(b.len() as u64));
        b
    };
    let late_pack: Arc<str> = Arc::from(format!("_cas/packs/{today}/{:032x}.pack", 1u64));
    cluster.raw.put(&late_pack, late_pack_bytes.into(), PutMode::Create).await.unwrap();
    let late_manifest = format!("_cas/index/{today}/{:016x}-0000000000000001.idx", 1u64);
    let late_mbytes = format::encode_manifest(&[format::Listed {
        key: late_pack,
        table: Table { entries: vec![(late_rec.sha, late_rec.stored_at(0))] },
    }]);
    cluster.raw.put(&late_manifest, late_mbytes.into(), PutMode::Create).await.unwrap();
    // Wait past empty-scan cooldown before fetching the newly added manifest.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(reader2.get(&late_blob).await.as_deref(), Ok(&late_blob[..]));
    assert_eq!(
        reader2.cas.counts.packs_discovered.load(Ordering::Relaxed),
        0,
        "late manifest must be discovered via _cas/index/ without scanning _cas/packs/"
    );
    cluster.objects.clear();

    // Review 605 #3839: separately exercise the pack DayDigest (`Known.packs` > 1,024): an
    // unchanged high-volume pack day must perform ZERO `_cas/packs/` suffix GETs, while adding ONE
    // late unlisted pack with an early key invalidates the pack DayDigest and IS discovered.
    let pack_cluster = Cluster::new();
    for i in 100..1_200u64 {
        let payload = format!("pack-digest-{i}").into_bytes();
        let rec = format::Record::of(format::sha256(&payload), &payload, 0);
        let mut pbytes = rec.encode();
        let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
        pbytes.extend_from_slice(&table.encode(pbytes.len() as u64));
        let pkey = format!("_cas/packs/{today}/{i:032x}.pack");
        pack_cluster.raw.put(&pkey, pbytes.into(), PutMode::Create).await.unwrap();
    }
    let reader3 = pack_cluster.node(
        "reader3",
        Settings { index_entries: 1_024, memory_bytes: 0, manifest_every: NEVER, ..settings() },
        false,
    );
    reader3.cas.indexed().await;
    pack_cluster.objects.rule(Op::Get, "_cas/packs/", u32::MAX, Act::Refuse);
    let missing3 = reader3.cas.find_missing(&[absent], false).await.unwrap();
    assert_eq!(
        missing3,
        vec![absent],
        "unchanged high-volume pack day must not re-GET evicted pack suffixes"
    );

    pack_cluster.objects.clear();
    let late_unlisted_blob = noise(1097, 512);
    let late_unlisted_rec =
        format::Record::of(format::sha256(&late_unlisted_blob), &late_unlisted_blob, 0);
    let late_unlisted_bytes = {
        let mut b = late_unlisted_rec.encode();
        let table =
            Table { entries: vec![(late_unlisted_rec.sha, late_unlisted_rec.stored_at(0))] };
        b.extend_from_slice(&table.encode(b.len() as u64));
        b
    };
    let late_unlisted_key = format!("_cas/packs/{today}/{:032x}.pack", 1u64);
    pack_cluster
        .raw
        .put(&late_unlisted_key, late_unlisted_bytes.into(), PutMode::Create)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(reader3.get(&late_unlisted_blob).await.as_deref(), Ok(&late_unlisted_blob[..]));
    assert!(
        reader3.cas.counts.packs_discovered.load(Ordering::Relaxed) >= 1,
        "late unlisted pack must be discovered via invalidated pack DayDigest"
    );
}

/// Board 16051 (review 562 #3616, review 595 #3774): a legacy `.up` pack recovered after upgrading
/// from a binary that renamed `.pack -> .up` before writing its manifest must be reconciled
/// against durable bucket manifests before `Flush` succeeds, while normal restarts where `.up`
/// packs are already manifested cause zero additional manifest writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovered_legacy_up_pack_without_manifest_is_reconciled_before_flush() {
    let cluster = Cluster::new();
    let blob = noise(1101, 2048);

    // Start a peerless reader on the EMPTY bucket before `writer1` writes `blob` so `reader` has
    // zero prior knowledge of the pack when `writer2.flush()` publishes its manifest (review 595
    // #3774).
    let reader = cluster.node(
        "reader",
        Settings { memory_bytes: 0, manifest_every: NEVER, ..settings() },
        false,
    );
    reader.cas.indexed().await;

    // Put blob on `writer` with `manifest_every = NEVER` so the pack uploads to `_cas/packs/`
    // without publishing any manifest in `_cas/index/`.
    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob]).await;
    let deadline = Instant::now() + PATIENCE;
    while cluster.keys("_cas/packs/").await.is_empty() || writer1.cas.store.dirty() != 0 {
        assert!(Instant::now() < deadline, "pack never uploaded");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(cluster.keys("_cas/index/").await.is_empty(), "no manifest should exist yet");
    drop(writer1);

    // Simulate a legacy pre-board-15987 crash: rename the local `.pack` file to `.up` on disk
    // while `_cas/index/` still has no manifest for it.
    let mut renamed = 0usize;
    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            let up = path.with_extension("up");
            std::fs::rename(&path, &up).unwrap();
            renamed += 1;
        }
    }
    assert_eq!(renamed, 1, "expected exactly one .pack file to convert to legacy .up");

    // Restart into the new build and immediately call `flush()`. Reconciliation must publish a
    // durable manifest for the legacy `.up` pack before `flush()` returns.
    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );
    writer2.flush().await;
    let manifests_after = cluster.keys("_cas/index/").await.len();
    assert_eq!(manifests_after, 1, "legacy .up pack must be published in _cas/index/ before Flush");

    // Block `_cas/packs` LIST BEFORE `reader` asks for `blob` so discovery can succeed ONLY via
    // the manifest published by `writer2.flush()`.
    cluster.objects.rule(Op::List, "_cas/packs", u32::MAX, Act::Refuse);
    assert_eq!(reader.get(&blob).await.as_deref(), Ok(&blob[..]));
    assert_eq!(
        reader.cas.counts.packs_discovered.load(Ordering::Relaxed),
        0,
        "reader must discover the blob through _cas/index/ without scanning _cas/packs/"
    );
    cluster.objects.clear();
    drop(writer2);

    // Normal restart where the `.up` pack IS already manifested must produce ZERO additional
    // manifest writes (no R2 manifest churn).
    let writer3 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );
    writer3.cas.indexed().await;
    writer3.flush().await;
    assert_eq!(
        cluster.keys("_cas/index/").await.len(),
        manifests_after,
        "already-manifested .up pack must not trigger redundant manifest writes on restart"
    );
}

/// Review 595 #3765: a recovered legacy `.up` pack whose manifest has not yet been confirmed or
/// published must remain pinned (`pending_manifest > 0`, `evictable == 0`) under disk-pressure
/// eviction until reconciliation completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unverified_recovered_up_pack_stays_pinned_under_disk_pressure() {
    let cluster = Cluster::new();
    let blob = noise(1102, 4096);

    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob]).await;
    assert!(
        eventually(|| writer1.cas.store.dirty() == 0).await
            && !cluster.keys("_cas/packs/").await.is_empty()
    );
    drop(writer1);

    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            std::fs::rename(&path, path.with_extension("up")).unwrap();
        }
    }

    // Block `_cas/index` LIST (matching both root prefix `_cas/index` and day subprefixes) so
    // startup reconciliation cannot confirm/reconcile yet.
    cluster.objects.rule(Op::List, "_cas/index", u32::MAX, Act::Refuse);
    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );
    // Urge full disk eviction (`evict_soon(0)`): the unverified `.up` pack must stay pinned!
    bucket_cell::host_disk::Urge::urge(&*writer2.cas);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        writer2.cas.store.pending_manifest() > 0,
        "unverified recovered .up pack must remain pinned in pending_manifest"
    );
    assert_eq!(
        writer2.cas.store.committed_parts().0,
        0,
        "unverified recovered .up pack must not be evictable before manifest reconciliation"
    );

    // Unblock `_cas/index/`: reconciliation publishes the manifest and unpins `.up` to evictable.
    cluster.objects.clear();
    writer2.flush().await;
    assert_eq!(writer2.cas.store.pending_manifest(), 0);
    assert!(writer2.cas.store.committed_parts().0 > 0);
    assert_eq!(cluster.keys("_cas/index/").await.len(), 1);
}

/// Review 595 #3766: if a recovered legacy `.up` pack's remote object was deleted (`404 NotFound`)
/// from the bucket before restart, reconciliation must retire its key and drop the stale local
/// `.up` pack so `FindMissingBlobs` reports it absent and a subsequent `PutBlob` + `Flush`
/// re-uploads it durably.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_bucket_object_for_recovered_up_pack_retires_and_allows_reput() {
    let cluster = Cluster::new();
    let blob = noise(1103, 2048);

    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob]).await;
    assert!(
        eventually(|| writer1.cas.store.dirty() == 0).await
            && !cluster.keys("_cas/packs/").await.is_empty()
    );
    let uploaded_key = cluster.keys("_cas/packs/").await.pop().unwrap();
    drop(writer1);

    // Delete the remote pack from the bucket and convert local `.pack` -> legacy `.up`.
    cluster.raw.delete(&uploaded_key).await.unwrap();
    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            std::fs::rename(&path, path.with_extension("up")).unwrap();
        }
    }

    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    writer2.cas.indexed().await;
    assert!(
        writer2.cas.is_pack_retired(&uploaded_key),
        "missing bucket pack {uploaded_key} must be retired during startup reconciliation"
    );
    assert_eq!(
        writer2.cas.find_missing(&[digest(&blob)], true).await.unwrap(),
        vec![digest(&blob)],
        "retired recovered .up blob must be reported missing"
    );

    // Re-putting the same blob must write durably into a new pack and upload to the bucket.
    writer2.put(&[&blob]).await;
    writer2.flush().await;
    assert!(!cluster.keys("_cas/packs/").await.is_empty(), "re-put blob must upload a new pack");
    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    reader.cas.indexed().await;
    assert_eq!(reader.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Review 595 #3768 & review 605 #3833: a stalled/hung `_cas/packs` LIST during startup
/// `bootstrap` must not delay manifest scanning, legacy `.up` reconciliation, or `Flush`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pack_list_outage_does_not_block_flush_for_reconciled_up_pack() {
    let cluster = Cluster::new();
    let blob = noise(1104, 2048);

    // Put + flush so the pack is already uploaded, manifested, and renamed to `.up`.
    let writer1 = cluster.node("writer", settings(), false);
    writer1.put(&[&blob]).await;
    writer1.flush().await;
    assert_eq!(cluster.keys("_cas/index/").await.len(), 1);
    drop(writer1);

    // Hold `_cas/packs` LIST open indefinitely before restarting `writer`.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(Op::List, "_cas/packs", u32::MAX, Act::Hold(Arc::clone(&gate), held));
    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );
    // `flush()` must succeed promptly once `_cas/index/` confirms the recovered `.up` pack,
    // even while `_cas/packs` LIST remains stalled open.
    tokio::time::timeout(Duration::from_secs(5), writer2.cas.flush())
        .await
        .expect("flush must not hang on stalled _cas/packs LIST")
        .unwrap();
    gate.add_permits(8);
}

/// Review 605 #3830 & #3831:
/// 1. A same-length replacement pack in the bucket with different records must NOT cause startup
///    reconciliation to publish false manifest coordinates for the old local `.up` digest, and
///    must leave the valid replacement pack discoverable.
/// 2. A damaged local `.up` trailer must NOT erase the legacy manifest obligation: startup must
///    keep it pinned, reconcile from the verified remote suffix table, publish its manifest, and
///    discard the damaged local file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_length_replacement_pack_and_corrupt_local_up_reconcile_safely() {
    // Part 1 (#3831): same-length replacement pack with different digest.
    {
        let cluster = Cluster::new();
        let blob_a = noise(1110, 2048);
        let blob_b = noise(1111, 2048);

        let writer1 = cluster.node(
            "writer",
            Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
            false,
        );
        let cas_dir = writer1.dir.join("cas");
        writer1.put(&[&blob_a]).await;
        assert!(
            eventually(|| writer1.cas.store.dirty() == 0).await
                && !cluster.keys("_cas/packs/").await.is_empty()
        );
        let key = cluster.keys("_cas/packs/").await.pop().unwrap();
        let orig_len = cluster.object(&key).await.len();
        drop(writer1);

        // Overwrite `key` with a valid pack of the EXACT same byte length containing `blob_b`.
        let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
        let mut pack_b = rec_b.encode();
        let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
        pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
        assert_eq!(pack_b.len(), orig_len, "replacement pack must match original length");
        cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();

        for entry in std::fs::read_dir(&cas_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("pack") {
                std::fs::rename(&path, path.with_extension("up")).unwrap();
            }
        }

        let writer2 = cluster.node(
            "writer",
            Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
            false,
        );
        writer2.cas.indexed().await;
        writer2.flush().await;
        assert!(
            cluster.keys("_cas/index/").await.is_empty(),
            "same-length replacement pack must not publish a false manifest for blob_a"
        );
        assert_eq!(
            writer2.cas.find_missing(&[digest(&blob_a)], true).await.unwrap(),
            vec![digest(&blob_a)],
            "old blob_a must be reported missing after mismatching replacement pack"
        );
        assert_eq!(
            writer2.get(&blob_b).await.as_deref(),
            Ok(&blob_b[..]),
            "valid replacement pack blob_b must remain discoverable (key not blacklisted)"
        );
    }

    // Part 2 (#3830): corrupt local `.up` trailer reconciles from verified remote suffix table.
    {
        let cluster = Cluster::new();
        let blob_c = noise(1112, 2048);

        let reader = cluster.node(
            "reader",
            Settings { memory_bytes: 0, manifest_every: NEVER, ..settings() },
            false,
        );
        reader.cas.indexed().await;

        let writer1 = cluster.node(
            "writer",
            Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
            false,
        );
        let cas_dir = writer1.dir.join("cas");
        writer1.put(&[&blob_c]).await;
        assert!(
            eventually(|| writer1.cas.store.dirty() == 0).await
                && !cluster.keys("_cas/packs/").await.is_empty()
        );
        drop(writer1);

        let mut up_path = None;
        for entry in std::fs::read_dir(&cas_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("pack") {
                let up = path.with_extension("up");
                std::fs::rename(&path, &up).unwrap();
                // Corrupt the trailer bytes at the end of the local `.up` file.
                let mut bytes = std::fs::read(&up).unwrap();
                let len = bytes.len();
                for b in &mut bytes[len - 16..] {
                    *b ^= 0xff;
                }
                std::fs::write(&up, &bytes).unwrap();
                up_path = Some(up);
            }
        }
        let up_path = up_path.expect("expected one .up file");

        let writer2 = cluster.node(
            "writer",
            Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
            false,
        );
        writer2.flush().await;
        assert_eq!(
            cluster.keys("_cas/index/").await.len(),
            1,
            "corrupt local .up must still publish manifest from verified remote suffix table"
        );
        assert!(
            !up_path.exists(),
            "damaged local .up file must be discarded once its remote manifest is published"
        );
        cluster.objects.rule(Op::List, "_cas/packs", u32::MAX, Act::Refuse);
        assert_eq!(reader.get(&blob_c).await.as_deref(), Ok(&blob_c[..]));
    }
}

/// Board 16140 (review 615 #3863): if a recovered damaged-local `.up` pack is replaced at the
/// same key by a same-length pack containing different blobs between startup reconciliation and
/// manifest retry, `write_manifests` must detect the table fingerprint mismatch, discard the
/// stale local `.up` without confirming the old blob or blacklisting the key, and ensure
/// `find_missing` reports the old blob missing while the replacement remains discoverable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn damaged_local_up_same_size_replacement_before_manifest_retry_does_not_confirm_stale_blob()
{
    let blob_a = noise(1120, 2048);
    let blob_b = noise(1121, 2048);

    // 1. Upload a pack containing `blob_a` without a manifest, rename local `.pack` -> `.up`,
    //    and corrupt its local trailer so recovery must verify via remote suffix table.
    let cluster = Cluster::new();
    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob_a]).await;
    assert!(
        eventually(|| writer1.cas.store.dirty() == 0).await
            && !cluster.keys("_cas/packs/").await.is_empty()
    );
    let key = cluster.keys("_cas/packs/").await.pop().unwrap();
    let orig_len = cluster.object(&key).await.len();
    drop(writer1);

    let mut up_path = None;
    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            let up = path.with_extension("up");
            std::fs::rename(&path, &up).unwrap();
            let mut bytes = std::fs::read(&up).unwrap();
            let len = bytes.len();
            for b in &mut bytes[len - 16..] {
                *b ^= 0xff;
            }
            std::fs::write(&up, &bytes).unwrap();
            up_path = Some(up);
        }
    }
    let up_path = up_path.expect("expected one .up file");

    // 2. Hold and fail the initial `_cas/index/` PUT while writer2 boots and completes
    //    reconciliation (including Phase 2 unlisted-pack scan) so `write_manifests` #1 verifies
    //    the original pack, pauses at the manifest PUT, and then fails with a transient 503 after
    //    we replace `key` — forcing a manifest retry via `put_once`.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/index/",
        1,
        Act::HoldFail(Arc::clone(&gate), Arc::clone(&held)),
    );
    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    writer2.cas.indexed().await;
    tokio::time::timeout(PATIENCE, held.notified())
        .await
        .expect("initial reconciled manifest write must reach _cas/index/ PUT");
    // Review 620 #3910: while the recovered `.up` pack is still awaiting manifest publication,
    // unlisted-pack discovery must NOT mark `blob_a` authoritatively present for deduplication.
    assert_eq!(
        writer2.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "pending recovered .up pack must stay out of authoritative deduplication before manifest \
         publication"
    );

    // 3. Replace `key` in the bucket with a same-length pack holding `blob_b`.
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let stale_remote = Remote { key: Arc::from(key.as_str()), stored: rec_a.stored_at(0) };
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    assert_eq!(pack_b.len(), orig_len, "replacement pack must match original byte length");
    cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();

    // Review 620 #3910: a repair `PutBlob(blob_a)` arriving AFTER replacement and BEFORE the
    // manifest retry must NOT deduplicate against the pending `.up` key — it must write a fresh
    // pack so the subsequent `Flush` makes `blob_a` durable for cold readers.
    writer2.put(&[&blob_a]).await;

    // 4. Release the held first manifest attempt (which fails with 503) and flush: the retry of
    //    `write_manifests` must detect the table fingerprint mismatch on `key`, discard the stale
    //    local `.up` without blacklisting `key`, record `key`'s replacement table in
    //    `replaced_packs`, and publish the fresh repair pack for `blob_a`.
    gate.add_permits(1);
    writer2.flush().await;

    assert!(
        !up_path.exists(),
        "stale damaged local .up must be discarded once replacement is detected"
    );
    assert!(
        !writer2.cas.is_pack_retired(&key),
        "valid replacement pack key must not be blacklisted in retired_packs"
    );

    // Review 620 #3911: even if an old durable action wrapper or peer later cites the replaced
    // pack's stale `(blob_a, stale_remote)` coordinate (e.g. for an evicted digest), `is_retired`
    // and `learn_remote` must reject it against `replaced_packs` without blocking `blob_b`.
    assert!(
        writer2.cas.is_retired(&rec_a.sha, &stale_remote),
        "stale coordinate for replaced pack must be rejected even if evicted"
    );
    let stale_other = noise(1122, 1024);
    let rec_other = format::Record::of(format::sha256(&stale_other), &stale_other, 0);
    let stale_other_remote =
        Remote { key: Arc::from(key.as_str()), stored: rec_other.stored_at(0) };
    writer2.cas.learn_remote(rec_other.sha, stale_other_remote);
    assert_eq!(
        writer2.cas.find_missing(&[digest(&stale_other)], false).await.unwrap(),
        vec![digest(&stale_other)],
        "learn_remote must not resurrect an evicted/unindexed coordinate for a replaced pack"
    );

    // Cold reader must retrieve both the repaired `blob_a` AND the replacement `blob_b`.
    let cold = cluster.node("cold", Settings { memory_bytes: 0, ..settings() }, false);
    cold.cas.indexed().await;
    assert_eq!(cold.get(&blob_a).await.as_deref(), Ok(&blob_a[..]));
    assert_eq!(cold.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));

    // Review 620 #3912: if a larger valid replacement overwrites `key` between `HEAD` and the
    // suffix range read during `read_reconciled_table`, verification must retry against the new
    // HEAD metadata and return `Replaced` rather than misclassifying it as corrupt and
    // blacklisting `key`.
    {
        let cluster = Cluster::new();
        let small_blob = noise(1130, 1024);
        let big_blob = noise(1131, 8192);
        let rec_small = format::Record::of(format::sha256(&small_blob), &small_blob, 0);
        let mut pack_small = rec_small.encode();
        let table_small = Table { entries: vec![(rec_small.sha, rec_small.stored_at(0))] };
        pack_small.extend_from_slice(&table_small.encode(pack_small.len() as u64));

        let rec_big = format::Record::of(format::sha256(&big_blob), &big_blob, 0);
        let mut pack_big = rec_big.encode();
        let table_big = Table { entries: vec![(rec_big.sha, rec_big.stored_at(0))] };
        pack_big.extend_from_slice(&table_big.encode(pack_big.len() as u64));
        assert!(pack_big.len() > pack_small.len());

        let key = "_cas/packs/20261205/00000000000000000000000000003912.pack";
        cluster.raw.put(key, pack_small.clone().into(), PutMode::Overwrite).await.unwrap();
        let node = cluster.node("check", Settings { memory_bytes: 0, ..settings() }, false);
        node.cas.indexed().await;

        // Pause the first `get_range` on `key` (right after `HEAD` observed `pack_small.len()`),
        // overwrite `key` with the larger `pack_big`, then release the range read.
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let held = Arc::new(tokio::sync::Notify::new());
        cluster.objects.rule(Op::Get, key, 1, Act::Hold(Arc::clone(&gate), Arc::clone(&held)));
        let cas = Arc::clone(&node.cas);
        let expected_fp = super::remote::table_fingerprint(&table_small);
        let verify = tokio::spawn(async move {
            super::remote::read_reconciled_table(&cas, key, pack_small.len() as u64, expected_fp)
                .await
        });
        held.notified().await;
        cluster.raw.put(key, pack_big.into(), PutMode::Overwrite).await.unwrap();
        gate.add_permits(4);
        let res = verify.await.unwrap().expect("stable verification must retry after HEAD change");
        assert!(
            matches!(res, super::remote::ReconciledTable::Replaced { table: t, .. } if t.entries == table_big.entries),
            "concurrent larger replacement must resolve as Replaced, never GoneOrCorrupt"
        );
    }
}

/// Review 622 #3920-#3924:
/// 1. (#3920, #3924) With an INTACT recovered `.up` pack (valid local trailer) and a delayed
///    SUCCEEDING `_cas/index/` PUT (`Act::Hold`), `FindMissingBlobs` must still report `blob_a`
///    missing while the `.up` is pending so a repair put writes a fresh pack; replacing `key`
///    with `pack_b` while the manifest PUT is in flight must be caught post-PUT so the writer
///    never confirms `blob_a` at `key`, publishes a follow-up replacement manifest, and a cold
///    reader retrieves both repaired `blob_a` and replacement `blob_b` (without `known.packs`
///    hiding `blob_b`).
/// 2. (#3921) A delayed `confirm_remote` from a pre-replacement read must neither install a stale
///    coordinate nor erase `replaced_packs`; peer announcements citing a replaced or pending pack
///    must not install hints.
/// 3. (#3922) A replacement table exceeding `RETIRED_LIMIT` (65,537 entries) must fall back to
///    `RejectAll` without evicting itself, continuing to reject stale coordinates in `is_retired`
///    and `learn_remote`.
/// 4. (#3923) `outputs_known` must reject captured coordinates for replaced or pending packs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconciled_up_replacement_guards_delayed_put_intact_up_peer_confirm_and_large_pack() {
    let blob_a = noise(1140, 2048);
    let blob_b = noise(1141, 2048);

    // 1. Upload a pack containing `blob_a` without a manifest and rename `.pack` -> intact `.up`.
    let cluster = Cluster::new();
    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob_a]).await;
    assert!(
        eventually(|| writer1.cas.store.dirty() == 0).await
            && !cluster.keys("_cas/packs/").await.is_empty()
    );
    let key = cluster.keys("_cas/packs/").await.pop().unwrap();
    let orig_len = cluster.object(&key).await.len();
    drop(writer1);

    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            std::fs::rename(&path, path.with_extension("up")).unwrap();
        }
    }

    // 2. Hold the first `_cas/index/` PUT with `Act::Hold` (so it SUCCEEDS when released!).
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/index/",
        1,
        Act::Hold(Arc::clone(&gate), Arc::clone(&held)),
    );
    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    writer2.cas.indexed().await;
    tokio::time::timeout(PATIENCE, held.notified())
        .await
        .expect("initial reconciled manifest write must reach _cas/index/ PUT");

    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let stale_remote = Remote { key: Arc::from(key.as_str()), stored: rec_a.stored_at(0) };

    // #3924: even with an intact local `.up` pack, `find_missing` must report `blob_a` missing
    // while reconciliation/manifest publication is still pending.
    assert_eq!(
        writer2.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "intact pending .up pack must not suppress repair upload in find_missing"
    );

    // #3921: `confirm_remote` while `key` is still in `pending_reconcile_packs` must not promote.
    writer2.cas.confirm_remote(rec_a.sha, stale_remote.clone());
    assert!(
        writer2.entry(&blob_a).and_then(|e| e.remote).is_none(),
        "confirm_remote must not promote a key still in pending_reconcile_packs"
    );

    // #3923: `outputs_known` must reject a captured coordinate for a pending pack.
    let captured = vec![Output {
        sha: rec_a.sha,
        size: rec_a.raw_len,
        at: Some((Arc::clone(&stale_remote.key), stale_remote.stored)),
    }];
    assert!(
        writer2.cas.outputs_known(&captured)[0].at.is_none(),
        "outputs_known must reject coordinates for pending reconciled packs"
    );

    // 3. Overwrite `key` with same-length `pack_b` WHILE the `_cas/index/` PUT is in flight!
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    assert_eq!(pack_b.len(), orig_len);
    cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();

    // Release the held manifest PUT (it SUCCEEDS!) and do a repair put + flush.
    writer2.put(&[&blob_a]).await;
    gate.add_permits(1);
    writer2.flush().await;

    // #3920: post-PUT verification must have detected the replacement, recorded `replaced_packs`,
    // and rejected stale `(blob_a, key)`.
    assert!(
        writer2.cas.is_retired(&rec_a.sha, &stale_remote),
        "delayed succeeding manifest PUT must still reject stale coordinate post-PUT"
    );

    // #3921: a delayed `confirm_remote` from the old generation must NOT erase `replaced_packs`
    // or restore the stale coordinate.
    writer2.cas.confirm_remote(rec_a.sha, stale_remote.clone());
    assert!(
        writer2.cas.is_retired(&rec_a.sha, &stale_remote),
        "delayed confirm_remote must not erase replaced_packs allowlist"
    );

    // #3923: `outputs_known` must also reject stale coordinates after replacement.
    let stale_other = noise(1142, 512);
    let rec_other = format::Record::of(format::sha256(&stale_other), &stale_other, 0);
    let stale_output = vec![Output {
        sha: rec_other.sha,
        size: rec_other.raw_len,
        at: Some((Arc::from(key.as_str()), rec_other.stored_at(0))),
    }];
    assert!(
        writer2.cas.outputs_known(&stale_output)[0].at.is_none(),
        "outputs_known must reject stale coordinates of a replaced pack"
    );

    // #3920: cold reader reading BOTH the delayed stale manifest and the follow-up replacement
    // manifest in chronological order must retrieve both repaired `blob_a` AND replacement
    // `blob_b` (even without re-scanning `_cas/packs/`).
    let cold = cluster.node("cold", Settings { memory_bytes: 0, ..settings() }, false);
    cold.cas.indexed().await;
    assert_eq!(cold.get(&blob_a).await.as_deref(), Ok(&blob_a[..]));
    assert_eq!(cold.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));

    // #3922 & #3929: a replacement table with 65,537 entries (> RETIRED_LIMIT) must NOT evict
    // itself from `replaced_packs` (falls back to `RejectAll` and rejects stale coordinates in
    // `is_retired` / `learn_remote`), while valid blobs whose ONLY copy is in that live pack
    // remain readable via `GetBlob` -> `lookup_evicted` Phase 2 direct suffix scan.
    let valid_huge_blob = noise(1149, 1024);
    let rec_valid = format::Record::of(format::sha256(&valid_huge_blob), &valid_huge_blob, 0);
    let valid_stored = rec_valid.stored_at(0);
    let mut huge_pack_bytes = rec_valid.encode();
    let base_off = huge_pack_bytes.len() as u64;
    let stride = format::HEADER + 1;
    let mut huge_entries: Vec<(Sha, Stored)> = Vec::with_capacity(65_537);
    huge_entries.push((rec_valid.sha, valid_stored));
    for i in 1u64..65_537 {
        let mut sha = [0u8; 32];
        sha[..8].copy_from_slice(&i.to_le_bytes());
        huge_entries.push((
            sha,
            Stored {
                offset: base_off + (i - 1) * stride + format::HEADER,
                len: 1,
                raw_len: 1,
                encoding: format::Encoding::Raw,
                crc: 0,
            },
        ));
    }
    huge_pack_bytes.resize((base_off + 65_536 * stride) as usize, 0);
    let huge_table = Table { entries: huge_entries };
    huge_pack_bytes.extend_from_slice(&huge_table.encode(huge_pack_bytes.len() as u64));
    let today = format::date(writer2.cas.bucket_now());
    let huge_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000003922.pack"));
    cluster.raw.put(&huge_key, huge_pack_bytes.into(), PutMode::Overwrite).await.unwrap();
    // Board 16175 (review 626 #3958): pre-index BOTH `valid_huge_blob` (retained at the exact
    // same coordinate in the large replacement pack) AND a stale blob `evicted_sha` before
    // `replace_pack_entries` falls back to `RejectAll`. `replace_pack_entries` must strip both
    // from `index` without inserting into `self.retired`, so `valid_huge_blob` stays readable via
    // `GetBlob` (`lookup_evicted` Phase 2 direct suffix scan) while stale `evicted_sha` is
    // rejected.
    let evicted_stale = Remote {
        key: Arc::clone(&huge_key),
        stored: Stored { offset: 0, len: 32, raw_len: 32, encoding: format::Encoding::Raw, crc: 0 },
    };
    let evicted_sha = [0xffu8; 32];
    writer2
        .cas
        .learn_remote(rec_valid.sha, Remote { key: Arc::clone(&huge_key), stored: valid_stored });
    writer2.cas.learn_remote(evicted_sha, evicted_stale.clone());
    writer2.cas.replace_pack_entries(&huge_key, &huge_table);
    assert!(
        writer2.cas.is_retired(&evicted_sha, &evicted_stale),
        "large (>65,536 entry) replacement pack must retain RejectAll record instead of evicting"
    );
    writer2.cas.learn_remote(evicted_sha, evicted_stale);
    assert!(
        writer2
            .cas
            .index
            .lock()
            .unwrap()
            .peek(&evicted_sha)
            .and_then(|e| e.remote.as_ref())
            .is_none(),
        "learn_remote must reject stale coordinate under RejectAll for >65,536-entry replacement"
    );
    assert_eq!(
        writer2.get(&valid_huge_blob).await.as_deref(),
        Ok(&valid_huge_blob[..]),
        "valid blob in >65,536-entry RejectAll replacement pack must stay readable via GetBlob even when previously indexed"
    );

    // #3930: on a fresh node after restart (with no process-local `replaced_packs` record),
    // reading a durable action wrapper citing stale `(blob_a_old, key)` must verify the output
    // coordinate before trusting it, return `Ok(None)`, and NOT let `PutBlob` deduplicate.
    {
        let cluster = Cluster::new();
        let old_blob = noise(1150, 2048);
        let new_blob = noise(1151, 2048);
        let rec_old = format::Record::of(format::sha256(&old_blob), &old_blob, 0);
        let rec_new = format::Record::of(format::sha256(&new_blob), &new_blob, 0);
        let mut pack_new = rec_new.encode();
        let table_new = Table { entries: vec![(rec_new.sha, rec_new.stored_at(0))] };
        pack_new.extend_from_slice(&table_new.encode(pack_new.len() as u64));
        let key = format!("_cas/packs/{today}/00000000000000000000000000003930.pack");
        cluster.raw.put(&key, pack_new.into(), PutMode::Overwrite).await.unwrap();

        let action_sha = format::sha256(b"action-3930");
        let stale_wrapper = ActionResult {
            result: b"stale-result".to_vec(),
            outputs: vec![Output {
                sha: rec_old.sha,
                size: rec_old.raw_len,
                at: Some((Arc::from(key.as_str()), rec_old.stored_at(0))),
            }],
        };
        cluster
            .raw
            .put(
                &settings().action_key(&action_sha),
                stale_wrapper.encode().into(),
                PutMode::Overwrite,
            )
            .await
            .unwrap();

        let fresh = cluster.node("fresh", Settings { memory_bytes: 0, ..settings() }, false);
        fresh.cas.indexed().await;
        assert!(
            fresh.cas.get_action(action_sha).await.unwrap().is_none(),
            "durable action wrapper citing replaced pack must fail output verification"
        );
        // Subsequent PutBlob(old_blob) + Flush must NOT deduplicate against the stale wrapper.
        fresh.put(&[&old_blob]).await;
        fresh.flush().await;
        let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
        reader.cas.indexed().await;
        assert_eq!(reader.get(&old_blob).await.as_deref(), Ok(&old_blob[..]));
    }

    // #3928: if an older stale manifest's GET fails on pass 1 while a newer replacement manifest
    // succeeds, retrying the older manifest on pass 2 must reconcile against the live bucket pack
    // rather than replacing the newer table with the older stale table.
    {
        let cluster = Cluster::new();
        let old_blob = noise(1152, 2048);
        let new_blob = noise(1153, 2048);
        let rec_old = format::Record::of(format::sha256(&old_blob), &old_blob, 0);
        let rec_new = format::Record::of(format::sha256(&new_blob), &new_blob, 0);
        let table_old = Table { entries: vec![(rec_old.sha, rec_old.stored_at(0))] };
        let table_new = Table { entries: vec![(rec_new.sha, rec_new.stored_at(0))] };
        let mut pack_new = rec_new.encode();
        pack_new.extend_from_slice(&table_new.encode(pack_new.len() as u64));
        let key: Arc<str> =
            Arc::from(format!("_cas/packs/{today}/00000000000000000000000000003928.pack"));
        cluster.raw.put(&key, pack_new.into(), PutMode::Overwrite).await.unwrap();

        let m_old = format!("_cas/index/{today}/0000000000000001-0000000000000001.idx");
        let m_new = format!("_cas/index/{today}/0000000000000002-0000000000000002.idx");
        cluster
            .raw
            .put(
                &m_old,
                format::encode_manifest(&[format::Listed {
                    key: Arc::clone(&key),
                    table: table_old,
                }])
                .into(),
                PutMode::Overwrite,
            )
            .await
            .unwrap();
        cluster
            .raw
            .put(
                &m_new,
                format::encode_manifest(&[format::Listed {
                    key: Arc::clone(&key),
                    table: table_new,
                }])
                .into(),
                PutMode::Overwrite,
            )
            .await
            .unwrap();

        // Fail the older manifest GET once so pass 1 ingests `m_new` first, then retry ingests
        // `m_old` and hits the fingerprint conflict.
        cluster.objects.rule(Op::Get, &m_old, 1, Act::Refuse);
        let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
        reader.cas.indexed().await;
        assert_eq!(
            reader.cas.find_missing(&[digest(&old_blob)], false).await.unwrap(),
            vec![digest(&old_blob)],
            "retried older manifest must not restore superseded table"
        );
        assert_eq!(reader.get(&new_blob).await.as_deref(), Ok(&new_blob[..]));
    }
}

/// Board 16173 (review 626 #3956): if a reconciled `.up` manifest PUT succeeds, its post-PUT
/// verification `HEAD` fails transiently (re-queueing with `manifest_published = true`), and the
/// retry observes that the bucket pack was replaced, `write_manifests` must still publish a
/// corrective manifest for the replacement table before `Flush` completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconciled_up_post_put_verification_retry_publishes_corrective_manifest() {
    let blob_a = noise(1160, 2048);
    let blob_b = noise(1161, 2048);

    let cluster = Cluster::new();
    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob_a]).await;
    assert!(
        eventually(|| writer1.cas.store.dirty() == 0).await
            && !cluster.keys("_cas/packs/").await.is_empty()
    );
    let key = cluster.keys("_cas/packs/").await.pop().unwrap();
    let orig_len = cluster.object(&key).await.len();
    drop(writer1);

    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            std::fs::rename(&path, path.with_extension("up")).unwrap();
        }
    }

    // Hold the initial `_cas/index/` PUT for `pack_a` so we can inject a transient post-PUT `HEAD`
    // failure and overwrite `key` with `pack_b` while the stale manifest PUT is in flight.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/index/",
        1,
        Act::Hold(Arc::clone(&gate), Arc::clone(&held)),
    );
    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    writer2.cas.indexed().await;
    tokio::time::timeout(PATIENCE, held.notified())
        .await
        .expect("initial reconciled manifest write must reach _cas/index/ PUT");

    // Overwrite `key` with same-length `pack_b` AND fail the next `HEAD` on `key` once so
    // post-PUT verification re-queues `item` with `manifest_published = true`.
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    assert_eq!(pack_b.len(), orig_len);
    cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();
    cluster.objects.rule(Op::Head, &key, 1, Act::Refuse);

    // Release the held stale manifest PUT and await `flush()`: the post-PUT `HEAD` fails once,
    // re-queues the item with `manifest_published = true`, and the retry must publish a corrective
    // manifest for `pack_b` before `flush()` returns.
    gate.add_permits(1);
    writer2.flush().await;

    let manifests = cluster.keys("_cas/index/").await;
    assert!(
        manifests.len() >= 2,
        "expected both stale and corrective manifests to be durable, got {manifests:?}"
    );
    let cold = cluster.node("cold", Settings { memory_bytes: 0, ..settings() }, false);
    cold.cas.indexed().await;
    assert_eq!(cold.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
    assert_eq!(
        cold.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "cold reader must not trust stale blob_a after corrective replacement manifest"
    );
}

/// Board 16174 (review 626 #3957): when `read_manifests` observes two manifests disagreeing on a
/// pack's table fingerprint and the live `HEAD` fails transiently, it must quarantine `pack_key`
/// immediately so a repair `PutBlob` cannot deduplicate against stale entries from manifest A.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflicting_manifest_with_failing_head_quarantines_pack_before_put() {
    let cluster = Cluster::new();
    let blob_a = noise(1162, 2048);
    let blob_b = noise(1163, 2048);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let table_a = Table { entries: vec![(rec_a.sha, rec_a.stored_at(0))] };
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    let mut pack_a = rec_a.encode();
    pack_a.extend_from_slice(&table_a.encode(pack_a.len() as u64));
    let mut pack_b = rec_b.encode();
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));

    let today = format::date(cluster.raw.now());
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000016174.pack"));
    let m_a = format!("_cas/index/{today}/0000000000000001-0000000000016174.idx");
    let m_b = format!("_cas/index/{today}/0000000000000002-0000000000016174.idx");
    cluster.raw.put(&key, pack_a.into(), PutMode::Overwrite).await.unwrap();
    cluster
        .raw
        .put(
            &m_a,
            format::encode_manifest(&[format::Listed { key: Arc::clone(&key), table: table_a }])
                .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();

    // Warm node indexes manifest A (`blob_a` at `key`).
    let node = cluster.node(
        "node",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    node.cas.indexed().await;
    assert!(node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap().is_empty());

    // Replace `key` with `pack_b`, publish conflicting manifest B, and make `HEAD(key)` fail once
    // during conflict reconciliation.
    cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();
    cluster
        .raw
        .put(
            &m_b,
            format::encode_manifest(&[format::Listed { key: Arc::clone(&key), table: table_b }])
                .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    cluster.objects.rule(Op::Head, &*key, 1, Act::Refuse);

    // Refresh sees manifest B's conflict, fails on `HEAD`, and must have quarantined `key` before
    // returning the error so `blob_a` is no longer deduplicated.
    assert!(node.cas.refresher.refresh_manifests().await.is_err());
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "conflicting pack must be quarantined immediately even when live HEAD fails"
    );

    // Repair PutBlob(blob_a) + Flush must write a fresh pack rather than deduplicating against
    // stale manifest A.
    node.put(&[&blob_a]).await;
    node.flush().await;

    let cold = cluster.node("cold", Settings { memory_bytes: 0, ..settings() }, false);
    cold.cas.indexed().await;
    assert_eq!(cold.get(&blob_a).await.as_deref(), Ok(&blob_a[..]));
    assert_eq!(cold.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
}

/// Review 630 #3991: if the initial `write_manifest` PUT persists stale manifest A in the bucket
/// but its HTTP response is lost (`Err`), and the pack is replaced by B before the retry runs, the
/// retry must still publish a corrective manifest for B before `Flush` completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconciled_up_lost_put_response_still_publishes_corrective_manifest() {
    let blob_a = noise(1164, 2048);
    let blob_b = noise(1165, 2048);

    let cluster = Cluster::new();
    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob_a]).await;
    assert!(
        eventually(|| writer1.cas.store.dirty() == 0).await
            && !cluster.keys("_cas/packs/").await.is_empty()
    );
    let key = cluster.keys("_cas/packs/").await.pop().unwrap();
    let orig_len = cluster.object(&key).await.len();
    drop(writer1);

    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            std::fs::rename(&path, path.with_extension("up")).unwrap();
        }
    }

    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/index/",
        1,
        Act::HoldPersistFail(Arc::clone(&gate), Arc::clone(&held)),
    );
    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    writer2.cas.indexed().await;
    tokio::time::timeout(PATIENCE, held.notified())
        .await
        .expect("initial manifest PUT must reach _cas/index/");

    // Overwrite `key` with same-length `pack_b`, then release the held PUT: the stale manifest A
    // IS persisted in the bucket, yet `write_manifest` returns Err (lost response).
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    assert_eq!(pack_b.len(), orig_len);
    cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();

    gate.add_permits(1);
    writer2.flush().await;

    let manifests = cluster.keys("_cas/index/").await;
    assert!(
        manifests.len() >= 2,
        "lost-response stale manifest must be followed by a durable corrective manifest, got {manifests:?}"
    );
    let cold = cluster.node("cold", Settings { memory_bytes: 0, ..settings() }, false);
    cold.cas.indexed().await;
    assert_eq!(cold.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
    assert_eq!(
        cold.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "cold reader must not trust stale blob_a from lost-response manifest A"
    );
}

/// Review 630 #3992 & review 641 #4032/#4033/#4034: evicting `pack_key`'s fingerprint from the
/// bounded `known.packs` LRU (cap 1,024) after a conflict + failed `HEAD` must NOT strand
/// `pack_key` quarantined when manifest B retries or is deleted (even with an unchanged pack-day
/// digest), and a concurrent `clear_pending_reconcile` from a recovered upload must not clear an
/// active conflict quarantine or allow `confirm_remote` to reinstall stale coordinates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflicting_manifest_recovers_after_known_packs_fingerprint_eviction() {
    let cluster = Cluster::new();
    let blob_a = noise(1166, 2048);
    let blob_b = noise(1167, 2048);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let table_a = Table { entries: vec![(rec_a.sha, rec_a.stored_at(0))] };
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    let mut pack_a = rec_a.encode();
    pack_a.extend_from_slice(&table_a.encode(pack_a.len() as u64));
    let mut pack_b = rec_b.encode();
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    assert_eq!(pack_a.len(), pack_b.len(), "same-size replacement keeps pack-day digest identical");

    let today = format::date(cluster.raw.now());
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000003992.pack"));
    let m_a = format!("_cas/index/{today}/0000000000000001-0000000000003992.idx");
    let m_b = format!("_cas/index/{today}/0000000000000002-0000000000003992.idx");
    let m_evict = format!("_cas/index/{today}/0000000000000003-0000000000003992.idx");

    cluster.raw.put(&key, pack_a.clone().into(), PutMode::Overwrite).await.unwrap();
    cluster
        .raw
        .put(
            &m_a,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&key),
                table: table_a.clone(),
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();

    // Set `index_entries = 1_024` so `Known::packs` actually has cap 1,024 (review 641 #4034).
    let node = cluster.node(
        "node",
        Settings {
            flush: NEVER,
            manifest_every: NEVER,
            memory_bytes: 0,
            index_entries: 1_024,
            ..settings()
        },
        false,
    );
    node.cas.indexed().await;
    assert!(node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap().is_empty());

    // Replace `key` with same-length `pack_b`, publish conflicting `m_b`, AND publish a third
    // manifest naming 1,100 other packs (> `known.packs` cap of 1,024) in the same scan while
    // `HEAD(key)` fails twice (once in `read_manifests`, once in `reconcile_conflict_quarantined`).
    cluster.raw.put(&key, pack_b.clone().into(), PutMode::Overwrite).await.unwrap();
    cluster
        .raw
        .put(
            &m_b,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&key),
                table: table_b.clone(),
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    let filler_listed: Vec<format::Listed> = (0u64..1100)
        .map(|i| {
            let mut sha = [0u8; 32];
            sha[..8].copy_from_slice(&(0x3992_0000 + i).to_le_bytes());
            format::Listed {
                key: Arc::from(format!("_cas/packs/{today}/{i:032x}.pack")),
                table: Table {
                    entries: vec![(
                        sha,
                        Stored {
                            offset: format::HEADER,
                            len: 1,
                            raw_len: 1,
                            encoding: format::Encoding::Raw,
                            crc: 0,
                        },
                    )],
                },
            }
        })
        .collect();
    cluster
        .raw
        .put(&m_evict, format::encode_manifest(&filler_listed).into(), PutMode::Overwrite)
        .await
        .unwrap();
    cluster.objects.rule(Op::Head, &*key, 2, Act::Refuse);

    // First refresh: `m_b` hits conflict -> quarantines `key` -> `HEAD` fails; `m_evict` evicts
    // `key`'s fingerprint from the 1,024-entry `known.packs` cache.
    assert!(node.cas.refresher.refresh_manifests().await.is_err());
    assert!(node.cas.is_conflict_quarantined(&key));
    assert_eq!(
        node.cas.refresher.known_counts().1,
        1_024,
        "known.packs must reach its 1,024-entry cap and evict key's fingerprint"
    );

    // Review 641 #4032 & review 645 #4047/#4048: a concurrent recovered-upload
    // `clear_pending_reconcile` or a stale generation-checked `replace_pack_entries_if_current` /
    // `retire_pack_if_current` captured BEFORE the quarantine must NOT clear the active conflict
    // quarantine or reinstall stale `blob_a`.
    node.cas.clear_pending_reconcile(&key);
    assert!(
        node.cas.is_pending_reconcile(&key),
        "clear_pending_reconcile must preserve active conflict quarantine"
    );
    assert!(
        !node.cas.replace_pack_entries_if_current(&key, &table_a, 0),
        "stale replace_pack_entries_if_current must be rejected while newer quarantine is active"
    );
    assert!(
        !node.cas.retire_pack_if_current(&key, 0),
        "stale retire_pack_if_current must be rejected while newer quarantine is active"
    );
    assert!(
        node.cas.is_conflict_quarantined(&key) && node.cas.is_pending_reconcile(&key),
        "rejected stale observations must leave conflict quarantine intact"
    );
    node.cas
        .confirm_remote(rec_a.sha, Remote { key: Arc::clone(&key), stored: rec_a.stored_at(0) });
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "confirm_remote must not reinstall stale blob_a while conflict quarantine is active"
    );

    // Second refresh (now `HEAD` succeeds): even though `known.packs` evicted `key`, `m_b` must
    // still reconcile `key` against the live bucket, clear quarantine, and make `blob_b` readable!
    node.cas.refresher.refresh_manifests().await.unwrap();
    assert!(
        !node.cas.is_conflict_quarantined(&key) && !node.cas.is_pending_reconcile(&key),
        "retry must reconcile and clear conflict quarantine even after known.packs eviction"
    );
    assert_eq!(node.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "stale blob_a must stay rejected after reconciliation"
    );

    // Review 641 #4033: if `m_b` is deleted before retry AND the pack-day digest is unchanged
    // (same-length replacement), `refresh_packs()` must STILL reconcile the quarantined pack
    // independently of day digests and directory listings.
    let key2: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004033.pack"));
    let m2_a = format!("_cas/index/{today}/0000000000000001-0000000000004033.idx");
    let m2_b = format!("_cas/index/{today}/0000000000000002-0000000000004033.idx");
    let cluster2 = Cluster::new();
    cluster2.raw.put(&key2, pack_a.into(), PutMode::Overwrite).await.unwrap();
    cluster2
        .raw
        .put(
            &m2_a,
            format::encode_manifest(&[format::Listed { key: Arc::clone(&key2), table: table_a }])
                .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    let node2 = cluster2.node(
        "node2",
        Settings {
            flush: NEVER,
            manifest_every: NEVER,
            memory_bytes: 0,
            index_entries: 1_024,
            ..settings()
        },
        false,
    );
    node2.cas.indexed().await;
    // Now overwrite `key2` with same-length `pack_b`, publish `m2_b` + 1,100 filler entries so
    // `known.packs.evictions() > 0` activates the pack-day digest fast path while `HEAD(key2)`
    // fails twice.
    cluster2.raw.put(&key2, pack_b.into(), PutMode::Overwrite).await.unwrap();
    cluster2
        .raw
        .put(
            &m2_b,
            format::encode_manifest(&[format::Listed { key: Arc::clone(&key2), table: table_b }])
                .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    let m2_evict = format!("_cas/index/{today}/0000000000000003-0000000000004033.idx");
    cluster2
        .raw
        .put(&m2_evict, format::encode_manifest(&filler_listed).into(), PutMode::Overwrite)
        .await
        .unwrap();
    cluster2.objects.rule(Op::Head, &*key2, 2, Act::Refuse);
    assert!(node2.cas.refresher.refresh_manifests().await.is_err());
    assert!(node2.cas.is_conflict_quarantined(&key2));

    // Delete `m2_b` so manifest retry won't see `key2` again; pack-day digest is unchanged because
    // `pack_a.len() == pack_b.len()`. `refresh_packs()` must still reconcile `key2`!
    cluster2.raw.delete(&m2_b).await.unwrap();
    node2.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        !node2.cas.is_conflict_quarantined(&key2) && !node2.cas.is_pending_reconcile(&key2),
        "refresh_packs must reconcile conflict-quarantined pack despite unchanged day digest and deleted manifest"
    );
    assert_eq!(node2.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
}

/// Board 16219: evicting a pack key's fingerprint from `known.packs` while `cas.index` still
/// retains digests pointing to that pack key must NOT hide a first manifest or unlisted-pack
/// conflict. Discovery must still quarantine and reconcile against the live bucket pack, strip
/// stale digests from `cas.index`, and allow a repair `PutBlob` to store and upload the replaced
/// blob instead of deduplicating against stale coordinates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_manifest_conflict_is_detected_after_known_packs_fingerprint_eviction() {
    let cluster = Cluster::new();
    let blob_a = noise(0x1621_9a, 2048);
    let blob_b = noise(0x1621_9b, 2048);
    let blob_b_unread = noise(0x1621_9e, 1536);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let rec_b_unread = format::Record::of(format::sha256(&blob_b_unread), &blob_b_unread, 0);
    let table_a = Table { entries: vec![(rec_a.sha, rec_a.stored_at(0))] };
    let rec_b_bytes = rec_b.encode();
    let table_b = Table {
        entries: vec![
            (rec_b.sha, rec_b.stored_at(0)),
            (rec_b_unread.sha, rec_b_unread.stored_at(rec_b_bytes.len() as u64)),
        ],
    };
    let mut pack_a = rec_a.encode();
    pack_a.extend_from_slice(&table_a.encode(pack_a.len() as u64));
    let mut pack_b = rec_b_bytes;
    pack_b.extend_from_slice(&rec_b_unread.encode());
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));

    let today = format::date(cluster.raw.now());
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000016219.pack"));
    let m_a = format!("_cas/index/{today}/0000000000000001-0000000000016219.idx");
    let m_evict = format!("_cas/index/{today}/0000000000000002-0000000000016219.idx");
    let m_b = format!("_cas/index/{today}/0000000000000003-0000000000016219.idx");

    cluster.raw.put(&key, pack_a.clone().into(), PutMode::Overwrite).await.unwrap();
    cluster
        .raw
        .put(
            &m_a,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&key),
                table: table_a.clone(),
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();

    let node = cluster.node(
        "node",
        Settings {
            flush: NEVER,
            manifest_every: NEVER,
            memory_bytes: 0,
            index_entries: 1_024,
            ..settings()
        },
        false,
    );
    node.cas.indexed().await;
    assert!(node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap().is_empty());

    // Evict `key`'s fingerprint from `known.packs` (cap 1,024) using 1,100 other pack keys that
    // reuse a single filler digest so `blob_a` remains indexed in `cas.index`.
    let filler_rec = format::Record::of(format::sha256(b"filler-16219"), b"filler-16219", 0);
    let filler_entry = (filler_rec.sha, filler_rec.stored_at(0));
    let filler_listed: Vec<format::Listed> = (0u64..1_100)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/f{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    cluster
        .raw
        .put(&m_evict, format::encode_manifest(&filler_listed).into(), PutMode::Overwrite)
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    assert_eq!(node.cas.refresher.known_counts().1, 1_024);
    assert!(
        node.cas
            .index
            .lock()
            .unwrap()
            .peek(&rec_a.sha)
            .and_then(|e| e.remote.as_ref())
            .is_some_and(|r| r.key == key),
        "blob_a must still be indexed under key after known.packs evicts key's fingerprint"
    );

    // Replace `key` in the bucket with `pack_b` and publish conflicting manifest `m_b`.
    cluster.raw.put(&key, pack_b.clone().into(), PutMode::Overwrite).await.unwrap();
    cluster
        .raw
        .put(
            &m_b,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&key),
                table: table_b.clone(),
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();

    node.cas.refresher.refresh_manifests().await.unwrap();
    assert_eq!(node.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "stale blob_a must be stripped even though known.packs evicted key's fingerprint first"
    );

    // Repair `PutBlob(blob_a)` must NOT deduplicate against stale coordinates; after `Flush()`,
    // a clean reader must retrieve both `blob_a` and `blob_b` from the bucket.
    let kept_before = node.cas.counts.kept_already.load(Ordering::Relaxed);
    node.put(&[&blob_a]).await;
    assert_eq!(
        node.cas.counts.kept_already.load(Ordering::Relaxed),
        kept_before,
        "repair PutBlob(blob_a) must store and upload blob_a instead of deduplicating"
    );
    node.cas.flush().await.unwrap();
    let fresh = cluster.node(
        "fresh",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    fresh.cas.indexed().await;
    assert_eq!(fresh.get(&blob_a).await.as_deref(), Ok(&blob_a[..]));
    assert_eq!(fresh.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));

    // Also verify the unlisted-pack (`refresh_packs`) path when `pack_key` is replaced with a
    // different-sized pack without a manifest after `known.packs` evicts its fingerprint.
    let blob_c = noise(0x1621_9c, 4096);
    let blob_c_unread = noise(0x1621_9f, 1536);
    let rec_c = format::Record::of(format::sha256(&blob_c), &blob_c, 0);
    let rec_c_unread = format::Record::of(format::sha256(&blob_c_unread), &blob_c_unread, 0);
    let rec_c_bytes = rec_c.encode();
    let table_c = Table {
        entries: vec![
            (rec_c.sha, rec_c.stored_at(0)),
            (rec_c_unread.sha, rec_c_unread.stored_at(rec_c_bytes.len() as u64)),
        ],
    };
    let mut pack_c = rec_c_bytes;
    pack_c.extend_from_slice(&rec_c_unread.encode());
    pack_c.extend_from_slice(&table_c.encode(pack_c.len() as u64));
    let m_evict2 = format!("_cas/index/{today}/0000000000000004-0000000000016219.idx");
    let filler_listed2: Vec<format::Listed> = (1_100u64..2_200)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/f{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    cluster
        .raw
        .put(&m_evict2, format::encode_manifest(&filler_listed2).into(), PutMode::Overwrite)
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    cluster.raw.put(&key, pack_c.into(), PutMode::Overwrite).await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert_eq!(node.get(&blob_c).await.as_deref(), Ok(&blob_c[..]));
    assert!(
        node.cas.index.lock().unwrap().peek(&rec_b.sha).and_then(|e| e.remote.as_ref()).is_none(),
        "stale remote coordinate for blob_b must be stripped by refresh_packs"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_b_unread)], false).await.unwrap(),
        vec![digest(&blob_b_unread)],
        "stale unread blob_b_unread must be stripped by refresh_packs after known.packs eviction"
    );

    // Review 702 #4359: after `known.packs` evicts `key` while `blob_c` stays indexed, a delayed
    // stale superset manifest advertising `{blob_c (same offset), blob_d}` must NOT be trusted or
    // suppress a repair `PutBlob(blob_d)`.
    let blob_d = noise(0x1621_9d, 1024);
    let rec_d = format::Record::of(format::sha256(&blob_d), &blob_d, 0);
    let stale_superset_table = Table {
        entries: vec![
            (rec_c.sha, rec_c.stored_at(0)),
            (rec_c_unread.sha, rec_c_unread.stored_at(rec_c.encode().len() as u64)),
            (
                rec_d.sha,
                rec_d.stored_at((rec_c.encode().len() + rec_c_unread.encode().len()) as u64),
            ),
        ],
    };
    let m_evict3 = format!("_cas/index/{today}/0000000000000005-0000000000016219.idx");
    let m_stale_superset = format!("_cas/index/{today}/0000000000000006-0000000000016219.idx");
    let filler_listed3: Vec<format::Listed> = (2_200u64..3_300)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/f{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    cluster
        .raw
        .put(&m_evict3, format::encode_manifest(&filler_listed3).into(), PutMode::Overwrite)
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    cluster
        .raw
        .put(
            &m_stale_superset,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&key),
                table: stale_superset_table,
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_d)], false).await.unwrap(),
        vec![digest(&blob_d)],
        "stale superset manifest must be reconciled against live pack so blob_d stays missing (#4359)"
    );

    // Review 702 #4360: a healthy pack containing duplicate records for the same digest at
    // distinct non-overlapping offsets must NOT falsely conflict when a hint points at the first
    // offset and `known.packs` has no fingerprint.
    let dup_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004360.pack"));
    let dup_blob = noise(0x4360, 512);
    let dup_rec = format::Record::of(format::sha256(&dup_blob), &dup_blob, 0);
    let dup_rec_bytes = dup_rec.encode();
    let dup_stored0 = dup_rec.stored_at(0);
    let dup_stored1 = dup_rec.stored_at(dup_rec_bytes.len() as u64);
    let dup_table = Table { entries: vec![(dup_rec.sha, dup_stored0), (dup_rec.sha, dup_stored1)] };
    node.cas.learn_hint(dup_rec.sha, Remote { key: Arc::clone(&dup_key), stored: dup_stored0 });
    assert!(
        !node.cas.pack_table_conflicts(&dup_key, remote::table_fingerprint(&dup_table), &dup_table),
        "duplicate digest records at distinct offsets must not falsely conflict (#4360)"
    );

    // Review 702 #4363: after `known.packs` evicts `key` while `blob_c` stays indexed, corrupting
    // `key` with a changed size and running `refresh_packs()` must retire `key` and strip stale
    // `blob_c` rather than leaving stale coordinates live.
    let m_evict4 = format!("_cas/index/{today}/0000000000000007-0000000000016219.idx");
    let filler_listed4: Vec<format::Listed> = (3_300u64..4_400)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/f{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    cluster
        .raw
        .put(&m_evict4, format::encode_manifest(&filler_listed4).into(), PutMode::Overwrite)
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    cluster.raw.put(&key, b"corrupt-short-pack".to_vec().into(), PutMode::Overwrite).await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        node.cas.index.lock().unwrap().peek(&rec_c.sha).and_then(|e| e.remote.as_ref()).is_none(),
        "corrupt unlisted pack after known.packs eviction must strip stale remote blob_c (#4363)"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_c_unread)], false).await.unwrap(),
        vec![digest(&blob_c_unread)],
        "corrupt unlisted pack after known.packs eviction must retire stale blob_c_unread (#4363)"
    );

    // Review 705 #4375 & #4381: on a single-record pack with NO prior replacement, reading the
    // blob calls `confirm_remote_if_current` (`DigestIndex::update`) on the same remote key. The
    // pinned table fingerprint MUST survive that update so that after `known.packs` eviction:
    // (1) a first conflicting stale superset manifest is rejected & reconciled (#4375), and
    // (2) targeted `lookup_evicted` manifest scans also refuse the conflicting superset (#4381).
    let single_cluster = Cluster::new();
    let single_node = single_cluster.node(
        "single",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    let single_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004375.pack"));
    let blob_s = noise(0x4375_01, 2048);
    let blob_ghost = noise(0x4375_02, 1024);
    let rec_s = format::Record::of(format::sha256(&blob_s), &blob_s, 0);
    let rec_ghost = format::Record::of(format::sha256(&blob_ghost), &blob_ghost, 0);
    let table_s = Table { entries: vec![(rec_s.sha, rec_s.stored_at(0))] };
    let mut pack_s = rec_s.encode();
    pack_s.extend_from_slice(&table_s.encode(pack_s.len() as u64));
    single_cluster.raw.put(&single_key, pack_s.into(), PutMode::Overwrite).await.unwrap();
    let m_single = format!("_cas/index/{today}/0000000000000001-0000000000004375.idx");
    single_cluster
        .raw
        .put(
            &m_single,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&single_key),
                table: table_s.clone(),
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    single_node.cas.refresher.refresh_manifests().await.unwrap();
    // Read `blob_s` to exercise `confirm_remote_if_current` -> `DigestIndex::update` on a 1-SHA pack.
    assert_eq!(single_node.get(&blob_s).await.as_deref(), Ok(&blob_s[..]));
    // Evict `single_key` from `known.packs` without touching `single_key` in `index`.
    let m_single_evict = format!("_cas/index/{today}/0000000000000002-0000000000004375.idx");
    let single_fillers: Vec<format::Listed> = (0u64..1_100)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/e{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    single_cluster
        .raw
        .put(&m_single_evict, format::encode_manifest(&single_fillers).into(), PutMode::Overwrite)
        .await
        .unwrap();
    single_node.cas.refresher.refresh_manifests().await.unwrap();
    // Publish a stale superset manifest `{blob_s, blob_ghost}` for `single_key`.
    let m_single_superset = format!("_cas/index/{today}/0000000000000003-0000000000004375.idx");
    let superset_table = Table {
        entries: vec![
            (rec_s.sha, rec_s.stored_at(0)),
            (rec_ghost.sha, rec_ghost.stored_at(rec_s.encode().len() as u64)),
        ],
    };
    single_cluster
        .raw
        .put(
            &m_single_superset,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&single_key),
                table: superset_table,
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    // First test targeted `lookup_evicted` (#4381) BEFORE regular refresh reconciles it:
    let (targeted, _) = remote::lookup_evicted(
        &single_node.cas,
        &HashSet::from([digest(&blob_ghost)]),
        &HashSet::new(),
    )
    .await;
    assert!(
        targeted.is_empty(),
        "targeted manifest scan must reject stale superset against pinned fingerprint (#4381)"
    );
    // Now run regular `refresh_manifests()` (#4375): first conflict with no prior replacement must
    // still detect the fingerprint mismatch and keep `blob_ghost` missing.
    single_node.cas.refresher.refresh_manifests().await.unwrap();
    assert_eq!(
        single_node.cas.find_missing(&[digest(&blob_ghost)], false).await.unwrap(),
        vec![digest(&blob_ghost)],
        "first superset conflict after single-SHA update must keep blob_ghost missing (#4375)"
    );

    // Review 705 #4379: a waiting action holding a coordinate in a pack whose indexed SHAs and
    // `known.packs` entry have BOTH been evicted must still have that coordinate stripped when
    // `refresh_packs()` discovers the pack is corrupt.
    let q_cluster = Cluster::new();
    let q_node = q_cluster.node(
        "queued",
        Settings {
            flush: NEVER,
            manifest_every: NEVER,
            memory_bytes: 0,
            index_entries: 4,
            action_patience: Duration::from_millis(200),
            ..settings()
        },
        false,
    );
    let q_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004379.pack"));
    let blob_q1 = noise(0x4379_01, 2048);
    let blob_q2 = noise(0x4379_02, 1024);
    let rec_q1 = format::Record::of(format::sha256(&blob_q1), &blob_q1, 0);
    let table_q1 = Table { entries: vec![(rec_q1.sha, rec_q1.stored_at(0))] };
    let mut pack_q1 = rec_q1.encode();
    pack_q1.extend_from_slice(&table_q1.encode(pack_q1.len() as u64));
    q_cluster.raw.put(&q_key, pack_q1.into(), PutMode::Overwrite).await.unwrap();
    let m_q1 = format!("_cas/index/{today}/0000000000000001-0000000000004379.idx");
    q_cluster
        .raw
        .put(
            &m_q1,
            format::encode_manifest(&[format::Listed { key: Arc::clone(&q_key), table: table_q1 }])
                .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    q_node.cas.refresher.refresh_manifests().await.unwrap();
    // Buffer `blob_q2` in the un-sealed local pack (`flush: NEVER`) and queue an action referencing
    // `blob_q1` (already known in `q_key`) + `blob_q2` (not yet uploaded, so action waits in
    // `cas.uploads.progress.waiting`).
    q_node.put(&[&blob_q2]).await;
    let q_action = format::sha256(b"action-4379");
    q_node
        .cas
        .put_action(q_action, b"res-4379".to_vec(), &[digest(&blob_q1), digest(&blob_q2)])
        .await
        .unwrap();
    // Evict BOTH `blob_q1` from `DigestIndex` (cap 4) and `q_key` from `known.packs` (cap 1024).
    let q_fillers: Vec<format::Listed> = (0u64..1_100)
        .map(|i| {
            let b = noise(0x4379_1000 + i, 64);
            let r = format::Record::of(format::sha256(&b), &b, 0);
            format::Listed {
                key: Arc::from(format!("_cas/packs/{today}/d{i:031x}.pack")),
                table: Table { entries: vec![(r.sha, r.stored_at(0))] },
            }
        })
        .collect();
    let m_q_evict = format!("_cas/index/{today}/0000000000000002-0000000000004379.idx");
    q_cluster
        .raw
        .put(&m_q_evict, format::encode_manifest(&q_fillers).into(), PutMode::Overwrite)
        .await
        .unwrap();
    q_node.cas.refresher.refresh_manifests().await.unwrap();
    assert!(
        q_node.cas.index.lock().unwrap().peek(&rec_q1.sha).is_none(),
        "blob_q1 must be evicted from DigestIndex before refresh_packs (#4379)"
    );
    // Corrupt `q_key` (different size) and discover via `refresh_packs()`.
    q_cluster
        .raw
        .put(&q_key, b"corrupt-queued-pack".to_vec().into(), PutMode::Overwrite)
        .await
        .unwrap();
    q_node.cas.refresher.refresh_packs().await.unwrap();
    // Now flush (`blob_q2` uploads to the bucket): the waiting action MUST NOT be published
    // pointing at corrupt `q_key` because `retire_pack` stripped `q_key`'s coordinate from the
    // waiting action, so `flush()` gives up on the incomplete action and returns an error.
    assert!(
        q_node.cas.flush().await.is_err(),
        "flush must report given-up action after corrupt pack coordinate is stripped (#4379)"
    );
    let fresh_q = q_cluster.node(
        "fresh-q",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    assert!(
        fresh_q.cas.get_action(q_action).await.unwrap().is_none(),
        "action must not publish with coordinates in a corrupt pack evicted from DigestIndex (#4379)"
    );

    // Review 713: same evicted-index waiting-action scenario, but replacing the pack with a VALID
    // pack holding a different blob (`blob_v_other`, different size) instead of corrupt bytes.
    // `learn_table` must still detect the mismatch against waiting outputs, trigger reconciliation
    // + `uploads.retire_pack`, and prevent publishing the action with the missing output.
    let v_cluster = Cluster::new();
    let v_node = v_cluster.node(
        "valid-repl",
        Settings {
            flush: NEVER,
            manifest_every: NEVER,
            memory_bytes: 0,
            index_entries: 4,
            action_patience: Duration::from_millis(200),
            ..settings()
        },
        false,
    );
    let v_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004382.pack"));
    let blob_v1 = noise(0x4382_01, 2048);
    let blob_v2 = noise(0x4382_02, 1024);
    let blob_v_other = noise(0x4382_03, 4096);
    let rec_v1 = format::Record::of(format::sha256(&blob_v1), &blob_v1, 0);
    let rec_v_other = format::Record::of(format::sha256(&blob_v_other), &blob_v_other, 0);
    let table_v1 = Table { entries: vec![(rec_v1.sha, rec_v1.stored_at(0))] };
    let table_v_other = Table { entries: vec![(rec_v_other.sha, rec_v_other.stored_at(0))] };
    let mut pack_v1 = rec_v1.encode();
    pack_v1.extend_from_slice(&table_v1.encode(pack_v1.len() as u64));
    let mut pack_v_other = rec_v_other.encode();
    pack_v_other.extend_from_slice(&table_v_other.encode(pack_v_other.len() as u64));
    v_cluster.raw.put(&v_key, pack_v1.into(), PutMode::Overwrite).await.unwrap();
    let m_v1 = format!("_cas/index/{today}/0000000000000001-0000000000004382.idx");
    v_cluster
        .raw
        .put(
            &m_v1,
            format::encode_manifest(&[format::Listed { key: Arc::clone(&v_key), table: table_v1 }])
                .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    v_node.cas.refresher.refresh_manifests().await.unwrap();
    v_node.put(&[&blob_v2]).await;
    let v_action = format::sha256(b"action-4382");
    v_node
        .cas
        .put_action(v_action, b"res-4382".to_vec(), &[digest(&blob_v1), digest(&blob_v2)])
        .await
        .unwrap();
    let m_v_evict = format!("_cas/index/{today}/0000000000000002-0000000000004382.idx");
    v_cluster
        .raw
        .put(&m_v_evict, format::encode_manifest(&q_fillers).into(), PutMode::Overwrite)
        .await
        .unwrap();
    v_node.cas.refresher.refresh_manifests().await.unwrap();
    assert!(
        v_node.cas.index.lock().unwrap().peek(&rec_v1.sha).is_none(),
        "blob_v1 must be evicted from DigestIndex before valid-pack replacement refresh"
    );
    v_cluster.raw.put(&v_key, pack_v_other.into(), PutMode::Overwrite).await.unwrap();
    v_node.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        v_node.cas.flush().await.is_err(),
        "flush must report given-up action after valid replacement strips waiting output"
    );
    let fresh_v = v_cluster.node(
        "fresh-v",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    assert!(
        fresh_v.cas.get_action(v_action).await.unwrap().is_none(),
        "action must not publish with coordinates in a validly replaced pack evicted from DigestIndex"
    );
}

/// Board 16397 (review 702 #4364): on an overflowing day (`known.packs.evictions() > 0`) whose
/// `pack_day_digests` entry is populated, replacing a pack with a same-length pack under the same
/// key with no manifest must invalidate the day digest (via object ETag/version/mtime), reconcile
/// against the live pack, and strip stale coordinates so repair puts are not suppressed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_size_unlisted_pack_replacement_invalidates_day_digest() {
    let cluster = Cluster::new();
    // Use `index_entries: 1024` so `Known::packs` caps at `KNOWN_MIN_ENTRIES` (1024) and 1,100
    // fillers genuinely evict `key` from `known.packs` (review 719 #4439) while keeping
    // `blob_old` indexed in `DigestIndex` (evicted separately only when `key` is reconciled).
    let node = cluster.node(
        "same-size",
        Settings {
            flush: NEVER,
            manifest_every: NEVER,
            memory_bytes: 0,
            index_entries: 1_024,
            ..settings()
        },
        false,
    );
    node.cas.indexed().await;
    let today = format::date(cluster.raw.now());
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000016397.pack"));

    let blob_old = noise(0x16397_01, 1024);
    let blob_new = noise(0x16397_02, 1024);
    let rec_old = format::Record::of(format::sha256(&blob_old), &blob_old, 0);
    let rec_new = format::Record::of(format::sha256(&blob_new), &blob_new, 0);
    let table_old = Table { entries: vec![(rec_old.sha, rec_old.stored_at(0))] };
    let table_new = Table { entries: vec![(rec_new.sha, rec_new.stored_at(0))] };
    let mut pack_old = rec_old.encode();
    pack_old.extend_from_slice(&table_old.encode(pack_old.len() as u64));
    let mut pack_new = rec_new.encode();
    pack_new.extend_from_slice(&table_new.encode(pack_new.len() as u64));
    let pack_old_len = pack_old.len();
    assert_eq!(pack_old_len, pack_new.len(), "test requires exact same-length replacement pack");

    cluster.raw.put(&key, pack_old.into(), PutMode::Overwrite).await.unwrap();
    let m1 = format!("_cas/index/{today}/0000000000000001-0000000000016397.idx");
    cluster
        .raw
        .put(
            &m1,
            format::encode_manifest(&[format::Listed { key: Arc::clone(&key), table: table_old }])
                .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();

    // 1. Populate `pack_day_digests[today]` via `refresh_packs()`, then overflow `known.packs`
    //    (> 1024 entries) via `m_evict` so `key` is evicted from `known.packs` while `blob_old`
    //    remains indexed and `pack_day_digests[today]` holds the pre-replacement digest.
    node.cas.refresher.refresh_packs().await.unwrap();
    let filler_blob = noise(0x16397_99, 64);
    let filler_rec = format::Record::of(format::sha256(&filler_blob), &filler_blob, 0);
    let filler_entry = (filler_rec.sha, filler_rec.stored_at(0));
    let fillers: Vec<format::Listed> = (0u64..1_100)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/f{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    let m_evict = format!("_cas/index/{today}/0000000000000002-0000000000016397.idx");
    cluster
        .raw
        .put(&m_evict, format::encode_manifest(&fillers).into(), PutMode::Overwrite)
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    assert!(
        node.cas.refresher.known_packs_evictions() > 0,
        "review 719 #4439: test must genuinely evict key from known.packs before same-size overwrite"
    );
    assert!(
        node.cas.find_missing(&[digest(&blob_old)], false).await.unwrap().is_empty(),
        "blob_old must still be indexed before same-size overwrite"
    );

    // Replace `key` in place with a DIFFERENT pack of the EXACT SAME byte length and no manifest.
    cluster.raw.put(&key, pack_new.into(), PutMode::Overwrite).await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();

    assert!(
        node.cas.index.lock().unwrap().peek(&rec_old.sha).and_then(|e| e.remote.as_ref()).is_none(),
        "board 16397: same-size unlisted replacement must strip stale blob_old from DigestIndex"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_old)], false).await.unwrap(),
        vec![digest(&blob_old)],
        "board 16397: same-size unlisted replacement must report blob_old missing for repair"
    );
    assert_eq!(
        node.get(&blob_new).await.as_deref(),
        Ok(&blob_new[..]),
        "board 16397: same-size unlisted replacement must index blob_new"
    );

    // 2. Also verify a second same-size in-place replacement while `key` IS still cached in
    //    `known.packs` (via `KnownPack::meta_hash`).
    let blob_third = noise(0x16397_03, 1024);
    let rec_third = format::Record::of(format::sha256(&blob_third), &blob_third, 0);
    let table_third = Table { entries: vec![(rec_third.sha, rec_third.stored_at(0))] };
    let mut pack_third = rec_third.encode();
    pack_third.extend_from_slice(&table_third.encode(pack_third.len() as u64));
    assert_eq!(pack_third.len(), pack_old_len);
    cluster.raw.put(&key, pack_third.into(), PutMode::Overwrite).await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        node.cas.index.lock().unwrap().peek(&rec_new.sha).and_then(|e| e.remote.as_ref()).is_none(),
        "board 16397: in-place same-size replacement while cached in known.packs must strip blob_new"
    );
    assert_eq!(
        node.get(&blob_third).await.as_deref(),
        Ok(&blob_third[..]),
        "board 16397: in-place same-size replacement must index blob_third"
    );

    // 3. Review 719 #4433: corrupt `key` so `refresh_packs()` retires it, then repair `key` in
    //    place with a valid pack (`blob_repaired`): next `refresh_packs()` must clear whole-pack
    //    retirement and index `blob_repaired`.
    cluster.raw.put(&key, b"corrupt-4433".to_vec().into(), PutMode::Overwrite).await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert!(node.cas.is_pack_retired(&key), "corrupt pack must be whole-pack retired");
    let blob_repaired = noise(0x16397_04, 1024);
    let rec_repaired = format::Record::of(format::sha256(&blob_repaired), &blob_repaired, 0);
    let table_repaired = Table { entries: vec![(rec_repaired.sha, rec_repaired.stored_at(0))] };
    let mut pack_repaired = rec_repaired.encode();
    pack_repaired.extend_from_slice(&table_repaired.encode(pack_repaired.len() as u64));
    cluster.raw.put(&key, pack_repaired.into(), PutMode::Overwrite).await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        !node.cas.is_pack_retired(&key),
        "review 719 #4433: repaired pack replacement must clear whole-pack retirement"
    );
    assert_eq!(
        node.get(&blob_repaired).await.as_deref(),
        Ok(&blob_repaired[..]),
        "review 719 #4433: repaired pack must become readable after discovery"
    );

    // 4. Review 724 #4462: a pack first learned via manifest (`KnownPack::Manifest`) whose live
    //    bucket object already holds a same-length replacement (WITHOUT evicting `known.packs`)
    //    must still be live-verified on its first `refresh_packs()` listing.
    let key_m: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/0000000000000000000000000004462a.pack"));
    let blob_ma = noise(0x4462_01, 1024);
    let blob_mb = noise(0x4462_02, 1024);
    let rec_ma = format::Record::of(format::sha256(&blob_ma), &blob_ma, 0);
    let rec_mb = format::Record::of(format::sha256(&blob_mb), &blob_mb, 0);
    let table_ma = Table { entries: vec![(rec_ma.sha, rec_ma.stored_at(0))] };
    let table_mb = Table { entries: vec![(rec_mb.sha, rec_mb.stored_at(0))] };
    let mut pack_mb = rec_mb.encode();
    pack_mb.extend_from_slice(&table_mb.encode(pack_mb.len() as u64));
    // Bucket holds `pack_mb`, while manifest advertises `table_ma`.
    cluster.raw.put(&key_m, pack_mb.into(), PutMode::Overwrite).await.unwrap();
    let m_stale = format!("_cas/index/{today}/0000000000000003-000000000004462a.idx");
    cluster
        .raw
        .put(
            &m_stale,
            format::encode_manifest(&[format::Listed { key: Arc::clone(&key_m), table: table_ma }])
                .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_ma)], false).await.unwrap(),
        vec![digest(&blob_ma)],
        "review 724 #4462: first listing of manifest-derived pack must reconcile stale blob_ma"
    );
    assert_eq!(
        node.get(&blob_mb).await.as_deref(),
        Ok(&blob_mb[..]),
        "review 724 #4462: first listing of manifest-derived pack must index live blob_mb"
    );

    // 5. Review 724 #4463: corrupt a pack so it is retired, evict its `known.packs` entry, then
    //    repair the pack in place: next `refresh_packs()` must still recognize the repair via
    //    `retired_packs` evidence and unmask it.
    cluster.raw.put(&key_m, b"corrupt-4463".to_vec().into(), PutMode::Overwrite).await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert!(node.cas.is_pack_retired(&key_m), "corrupt key_m must be retired");
    let evict_before = node.cas.refresher.known_packs_evictions();
    let fillers2: Vec<format::Listed> = (0u64..1_100)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/e{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    let m_evict2 = format!("_cas/index/{today}/0000000000000004-000000000004463a.idx");
    cluster
        .raw
        .put(&m_evict2, format::encode_manifest(&fillers2).into(), PutMode::Overwrite)
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    assert!(
        node.cas.refresher.known_packs_evictions() > evict_before,
        "review 724 #4463: fillers2 must evict key_m from known.packs before repair"
    );
    let blob_mc = noise(0x4463_03, 1024);
    let rec_mc = format::Record::of(format::sha256(&blob_mc), &blob_mc, 0);
    let table_mc = Table { entries: vec![(rec_mc.sha, rec_mc.stored_at(0))] };
    let mut pack_mc = rec_mc.encode();
    pack_mc.extend_from_slice(&table_mc.encode(pack_mc.len() as u64));
    cluster.raw.put(&key_m, pack_mc.into(), PutMode::Overwrite).await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        !node.cas.is_pack_retired(&key_m),
        "review 724 #4463: repaired pack must clear retirement even after known.packs eviction"
    );
    assert_eq!(
        node.get(&blob_mc).await.as_deref(),
        Ok(&blob_mc[..]),
        "review 724 #4463: repaired pack after known.packs eviction must become readable"
    );

    // 6. Review 730 #4472: after `pack_day_digests[today]` is cached and `known.packs` has
    //    evicted entries, a newly learned stale manifest advertising absent `blob_ghost` under
    //    existing `key_m` (without modifying any pack object!) must invalidate `pack_day_digests`
    //    so the next `refresh_packs()` verifies `key_m` live and strips `blob_ghost`.
    let blob_ghost = noise(0x4472_01, 1024);
    let rec_ghost = format::Record::of(format::sha256(&blob_ghost), &blob_ghost, 0);
    let table_ghost = Table { entries: vec![(rec_ghost.sha, rec_ghost.stored_at(0))] };
    let fillers3: Vec<format::Listed> = (0u64..1_100)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/d{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    let m_evict3 = format!("_cas/index/{today}/0000000000000005-000000000004472a.idx");
    cluster
        .raw
        .put(&m_evict3, format::encode_manifest(&fillers3).into(), PutMode::Overwrite)
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    // Re-cache `pack_day_digests[today]` with `key_m` holding `blob_mc`.
    node.cas.refresher.refresh_packs().await.unwrap();
    // Evict `key_m` again while keeping `pack_day_digests[today]` cached, then publish a NEW stale
    // manifest advertising `blob_ghost` under `key_m` (bucket pack object unchanged!).
    let fillers4: Vec<format::Listed> = (0u64..1_100)
        .map(|i| format::Listed {
            key: Arc::from(format!("_cas/packs/{today}/c{i:031x}.pack")),
            table: Table { entries: vec![filler_entry] },
        })
        .collect();
    let m_evict4 = format!("_cas/index/{today}/0000000000000006-000000000004472b.idx");
    cluster
        .raw
        .put(&m_evict4, format::encode_manifest(&fillers4).into(), PutMode::Overwrite)
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    let m_ghost = format!("_cas/index/{today}/0000000000000007-000000000004472c.idx");
    cluster
        .raw
        .put(
            &m_ghost,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&key_m),
                table: table_ghost,
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    node.cas.refresher.refresh_manifests().await.unwrap();
    node.cas.refresher.refresh_packs().await.unwrap();
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_ghost)], false).await.unwrap(),
        vec![digest(&blob_ghost)],
        "review 730 #4472: newly learned stale manifest must invalidate day digest so next refresh_packs strips absent blob_ghost"
    );
}

/// Board 16410 (review 714 #4420): a resumed `lookup_evicted` manifest scan (whose per-pack
/// `manifest_fps` map starts empty on retry) must verify candidate packs against the live bucket
/// before trusting a stale manifest, so an uploader can never attach and publish an action whose
/// output is missing from the live pack.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resumed_manifest_scan_rejects_stale_manifest_and_reconciles_live_pack() {
    let cluster = Cluster::new();
    let node = cluster.node(
        "resumed",
        Settings {
            flush: NEVER,
            manifest_every: NEVER,
            memory_bytes: 0,
            index_entries: 1,
            action_patience: Duration::from_millis(200),
            ..settings()
        },
        false,
    );
    // Synchronize bootstrap on the EMPTY bucket BEFORE writing fixtures so bootstrap cannot
    // pre-ingest both manifests and mask the resumed-scan check via an existing allowlist
    // (review 719 #4440).
    node.cas.indexed().await;
    let today = format::date(cluster.raw.now());
    let pack_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000016410.pack"));

    let blob_a = noise(0x16410_01, 1024);
    let blob_b = noise(0x16410_02, 1024);
    let blob_c = noise(0x16410_03, 512);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let table_a = Table { entries: vec![(rec_a.sha, rec_a.stored_at(0))] };
    let stale_table_ab = Table {
        entries: vec![
            (rec_a.sha, rec_a.stored_at(0)),
            (rec_b.sha, rec_b.stored_at(rec_a.encode().len() as u64)),
        ],
    };

    // Live pack holds ONLY `blob_a`.
    let mut pack_a = rec_a.encode();
    pack_a.extend_from_slice(&table_a.encode(pack_a.len() as u64));
    cluster.raw.put(&pack_key, pack_a.into(), PutMode::Overwrite).await.unwrap();

    // Manifest 1 (read first on truncated scan) has live `{A}`; Manifest 2 (resumed on retry with
    // empty `manifest_fps`) has stale `{A, B}`.
    let m1 = format!("_cas/index/{today}/0000000000000001-0000000000016410.idx");
    let m2 = format!("_cas/index/{today}/0000000000000002-0000000000016410.idx");
    cluster
        .raw
        .put(
            &m1,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&pack_key),
                table: table_a,
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    cluster
        .raw
        .put(
            &m2,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&pack_key),
                table: stale_table_ab.clone(),
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();

    // Buffer an unrelated local blob `blob_c` (index_entries = 1) and confirm neither `A` nor `B`
    // is indexed or pre-retired before Call 1 (#4440).
    node.put(&[&blob_c]).await;
    assert!(node.cas.index.lock().unwrap().peek(&rec_a.sha).is_none());
    assert!(node.cas.index.lock().unwrap().peek(&rec_b.sha).is_none());
    let stale_b_remote = Remote { key: Arc::clone(&pack_key), stored: stale_table_ab.entries[1].1 };
    assert!(
        !node.cas.is_retired(&rec_b.sha, &stale_b_remote),
        "review 719 #4440: blob_b must NOT be pre-retired before the resumed scan runs"
    );

    let wanted = HashSet::from([digest(&blob_b)]);
    let empty_exclude = HashSet::new();
    let step_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 128,
        max_pages: 8,
        max_manifests: 1,
        max_packs: 16,
        max_seen_packs: 64,
    };

    // Call 1 reads Manifest 1 (`{A}`), hits `max_manifests = 1`, saves cursor after Manifest 1.
    let (found1, err1) =
        remote::lookup_evicted_with_budget(&node.cas, &wanted, &empty_exclude, step_budget).await;
    assert!(found1.is_empty());
    assert!(err1.is_some(), "call 1 must exhaust max_manifests=1 and save cursor");
    assert!(
        !node.cas.is_retired(&rec_b.sha, &stale_b_remote),
        "call 1 must not have reconciled pack_key yet"
    );

    // Call 2 resumes at stale Manifest 2 (`{A, B}`) with an empty `manifest_fps` map: live-pack
    // verification MUST read `pack_key`, reject `blob_b`, and reconcile `pack_key` to live `{A}`.
    let (found2, err2) =
        remote::lookup_evicted_with_budget(&node.cas, &wanted, &empty_exclude, step_budget).await;
    assert!(
        found2.is_empty(),
        "board 16410: resumed scan must not return missing blob_b from stale manifest: {found2:?}"
    );
    assert!(
        err2.is_none(),
        "call 2 should finish cleanly once stale manifest is rejected: {err2:?}"
    );
    assert!(
        node.cas.is_retired(&rec_b.sha, &stale_b_remote),
        "review 719 #4440: call 2 must have read live pack_key and reconciled its allowlist against blob_b"
    );

    // Confirm `put_action` refuses to admit an action depending on missing `blob_b` (which the
    // stale manifest advertised), and nothing is published to the bucket.
    let action = format::sha256(b"action-16410");
    let put_err = node
        .cas
        .put_action(action, b"res-16410".to_vec(), &[digest(&blob_b), digest(&blob_c)])
        .await
        .expect_err("board 16410: put_action must refuse missing blob_b from stale manifest");
    assert_eq!(put_err.code(), tonic::Code::FailedPrecondition, "{put_err:?}");
    let fresh = cluster.node(
        "fresh-16410",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    assert!(
        fresh.cas.get_action(action).await.unwrap().is_none(),
        "board 16410: action must not be published with missing output blob_b"
    );

    // Review 730 #4474: an unverified stale manifest that OMITS the live blob (`blob_live`) in a
    // pack must NOT cause Phase 2 to skip that pack and miss `blob_live`.
    let omit_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/0000000000000000000000000004474a.pack"));
    let blob_stale_only = noise(0x4474_01, 1024);
    let blob_live = noise(0x4474_02, 1024);
    let rec_stale_only = format::Record::of(format::sha256(&blob_stale_only), &blob_stale_only, 0);
    let rec_live = format::Record::of(format::sha256(&blob_live), &blob_live, 0);
    let table_stale_only =
        Table { entries: vec![(rec_stale_only.sha, rec_stale_only.stored_at(0))] };
    let table_live = Table { entries: vec![(rec_live.sha, rec_live.stored_at(0))] };
    let mut pack_live = rec_live.encode();
    pack_live.extend_from_slice(&table_live.encode(pack_live.len() as u64));
    cluster.raw.put(&omit_key, pack_live.into(), PutMode::Overwrite).await.unwrap();
    let m_omit = format!("_cas/index/{today}/0000000000000003-000000000004474a.idx");
    cluster
        .raw
        .put(
            &m_omit,
            format::encode_manifest(&[format::Listed {
                key: Arc::clone(&omit_key),
                table: table_stale_only,
            }])
            .into(),
            PutMode::Overwrite,
        )
        .await
        .unwrap();
    let full_budget = remote::EvictedBudget {
        deadline: Duration::from_secs(5),
        list_page: 128,
        max_pages: 8,
        max_manifests: 16,
        max_packs: 16,
        max_seen_packs: 64,
    };
    let (found_live, err_live) = remote::lookup_evicted_with_budget(
        &node.cas,
        &HashSet::from([digest(&blob_live)]),
        &empty_exclude,
        full_budget,
    )
    .await;
    assert!(err_live.is_none(), "lookup for omitted live blob failed: {err_live:?}");
    assert!(
        found_live.contains_key(&digest(&blob_live)),
        "review 730 #4474: Phase 2 must inspect uncertified pack omitted by stale manifest and find blob_live"
    );
}

/// Board 16235 (review 648 #4054) & board 16236 (review 648 #4055):
/// 1. Resolving a conflict quarantine advances `conflict_quarantined_packs.next_gen`, so a delayed
///    bucket read from an earlier quarantine generation is still rejected by
///    `replace_pack_entries_if_current` and `retire_pack_if_current` even after the newer
///    quarantine entry has been removed from `quarantined.keys`.
/// 2. `confirm_reconciled_pack_if_current` atomically guards against a pack retirement that landed
///    after `quarantine_gen()` was captured, leaving `retired_packs` intact and refusing to index
///    the retired pack.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflicting_manifest_resolved_quarantine_and_concurrent_retire_are_fenced() {
    let cluster = Cluster::new();
    let blob_a = noise(0x4054, 512);
    let blob_b = noise(0x4055, 512);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let table_a = Table { entries: vec![(rec_a.sha, rec_a.stored_at(0))] };
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    let mut pack_a = rec_a.encode();
    pack_a.extend_from_slice(&table_a.encode(pack_a.len() as u64));
    let mut pack_b = rec_b.encode();
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    let today = format::date(cluster.raw.now());
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004054.pack"));

    cluster.raw.put(&key, pack_b.clone().into(), PutMode::Overwrite).await.unwrap();
    let node = cluster.node(
        "node",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    node.cas.indexed().await;

    // 1. Board 16235: quarantine 1 (`q1`) reads old `pack_a` and stalls; quarantine 2 (`q2`)
    //    reads live `pack_b` and resolves, clearing `key` from `quarantined.keys`.
    let q1 = node.cas.quarantine_pack(&key);
    let q2 = node.cas.quarantine_pack(&key);
    assert!(
        node.cas.replace_pack_entries_if_current(&key, &table_b, q2),
        "current quarantine resolution must install replacement table_b"
    );
    assert!(!node.cas.is_conflict_quarantined(&key), "quarantine entry is removed once resolved");
    assert!(
        !node.cas.replace_pack_entries_if_current(&key, &table_a, q1),
        "stale replace_pack_entries_if_current must be rejected even after newer quarantine resolved"
    );
    assert!(
        !node.cas.retire_pack_if_current(&key, q1),
        "stale retire_pack_if_current must be rejected even after newer quarantine resolved"
    );
    assert!(!node.cas.is_pack_retired(&key), "stale retire must not retire live pack_b");
    assert_eq!(node.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "stale blob_a must not be reinstalled over verified replacement table_b"
    );

    // 2. Board 16236: a pack retired after `q_gen` was captured (between upload verification and
    //    confirmation) must make `confirm_reconciled_pack_if_current` fail atomically, keeping
    //    `retired_packs` intact and never indexing the missing pack.
    let key2: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004055.pack"));
    cluster.raw.put(&key2, pack_a.clone().into(), PutMode::Overwrite).await.unwrap();
    let q_before_retire = node.cas.quarantine_gen();
    cluster.raw.delete(&key2).await.unwrap();
    node.cas.retire_pack(&key2);
    assert!(node.cas.is_pack_retired(&key2));
    assert!(
        !node.cas.confirm_reconciled_pack_if_current(&key2, &table_a, q_before_retire),
        "confirm_reconciled_pack_if_current must reject confirmation superseded by pack retirement"
    );
    assert!(
        node.cas.is_pack_retired(&key2),
        "rejected confirmation must leave retired_packs intact"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_a)], false).await.unwrap(),
        vec![digest(&blob_a)],
        "rejected confirmation must not index retired pack's blob"
    );
    let _ = rec_a;

    // A fresh generation captured AFTER retirement (followed by restoring the pack and a live
    // bucket verification) can confirm `key2` once no newer quarantine/retirement intervenes.
    cluster.raw.put(&key2, pack_a.into(), PutMode::Overwrite).await.unwrap();
    let q_after_retire = node.cas.quarantine_gen();
    assert!(
        node.cas.confirm_reconciled_pack_if_current(&key2, &table_a, q_after_retire),
        "fresh confirmation with no intervening quarantine or retirement must succeed"
    );
    assert!(!node.cas.is_pack_retired(&key2));
    assert_eq!(node.get(&blob_a).await.as_deref(), Ok(&blob_a[..]));

    // 3. Review 652 #4079 & review 656 #4142: a per-coordinate payload-corruption retirement
    //    (`cas.retire`) MUST NOT be cleared by suffix-only `confirm_reconciled_pack_if_current`
    //    nor restored by `learn_pack` on an intact manifested local pack.
    let blob_c = noise(0x4079, 512);
    let rec_c = format::Record::of(format::sha256(&blob_c), &blob_c, 0);
    let table_c = Table { entries: vec![(rec_c.sha, rec_c.stored_at(0))] };
    let key3: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004079.pack"));
    let remote_c = Remote { key: Arc::clone(&key3), stored: rec_c.stored_at(0) };
    node.cas.retire(&rec_c.sha, &remote_c);
    assert!(node.cas.is_retired(&rec_c.sha, &remote_c));
    let q_corrupt = node.cas.quarantine_gen();
    assert!(
        node.cas.confirm_reconciled_pack_if_current(&key3, &table_c, q_corrupt),
        "suffix confirmation must still complete without stalling"
    );
    assert!(
        node.cas.is_retired(&rec_c.sha, &remote_c),
        "suffix-only confirmation must preserve per-coordinate payload-corruption retirement"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_c)], false).await.unwrap(),
        vec![digest(&blob_c)],
        "corrupt blob_c coordinate must remain missing after suffix confirmation"
    );

    // 4. Review 652 #4077: a large `RejectAll` replacement pack must let
    //    `confirm_reconciled_pack_if_current` complete cleanly instead of looping Flush forever,
    //    while still keeping `RejectAll` restrictions against indexing.
    let huge_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004077.pack"));
    let huge_blob = noise(0x4077, 64);
    let huge_rec = format::Record::of(format::sha256(&huge_blob), &huge_blob, 0);
    let mut huge_entries = Vec::with_capacity(65_540);
    huge_entries.push((huge_rec.sha, huge_rec.stored_at(0)));
    for i in 1u64..65_540 {
        let mut sha = [0u8; 32];
        sha[..8].copy_from_slice(&i.to_le_bytes());
        huge_entries.push((
            sha,
            Stored {
                offset: format::HEADER + i,
                len: 1,
                raw_len: 1,
                encoding: format::Encoding::Raw,
                crc: 0,
            },
        ));
    }
    let huge_table = Table { entries: huge_entries };
    node.cas.replace_pack_entries(&huge_key, &huge_table);
    assert!(node.cas.is_replaced_reject_all(&huge_key));
    let q_huge = node.cas.quarantine_gen();
    assert!(
        node.cas.confirm_reconciled_pack_if_current(
            &huge_key,
            &Table { entries: huge_table.entries[..1].to_vec() },
            q_huge,
        ),
        "RejectAll pack confirmation must return true so Flush completes"
    );
    assert!(node.cas.is_replaced_reject_all(&huge_key));
    assert_eq!(
        node.cas.find_missing(&[digest(&huge_blob)], false).await.unwrap(),
        vec![digest(&huge_blob)],
        "RejectAll confirmation must not index coordinates into Cas::index"
    );

    // 5. Review 652 #4080: unverified/manifest replacement (`replace_pack_entries`) must never
    //    clear an existing whole-pack retirement in `retired_packs`.
    let retired_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004080.pack"));
    node.cas.retire_pack(&retired_key);
    assert!(node.cas.is_pack_retired(&retired_key));
    node.cas.replace_pack_entries(&retired_key, &table_b);
    assert!(
        node.cas.is_pack_retired(&retired_key),
        "manifest/unconditional replace_pack_entries must not clear whole-pack retirement"
    );

    // 6. Review 656 #4143: lifting a whole-pack retirement via `confirm_reconciled_pack_if_current`
    //    must strip stale sibling coordinates absent from the confirmed live table BEFORE unmasking
    //    `retired_packs`.
    let sib_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004143.pack"));
    let blob_keep = noise(0x4143, 256);
    let blob_stale = noise(0x4144, 256);
    let rec_keep = format::Record::of(format::sha256(&blob_keep), &blob_keep, 0);
    let rec_stale = format::Record::of(format::sha256(&blob_stale), &blob_stale, 0);
    let keep_stored = rec_keep.stored_at(0);
    let stale_stored = rec_stale.stored_at(rec_keep.encode().len() as u64);
    node.cas.learn_remote(rec_keep.sha, Remote { key: Arc::clone(&sib_key), stored: keep_stored });
    node.cas
        .learn_remote(rec_stale.sha, Remote { key: Arc::clone(&sib_key), stored: stale_stored });
    node.cas.retire_pack(&sib_key);
    let q_sib = node.cas.quarantine_gen();
    let keep_only_table = Table { entries: vec![(rec_keep.sha, keep_stored)] };
    assert!(
        node.cas.confirm_reconciled_pack_if_current(&sib_key, &keep_only_table, q_sib),
        "confirming a live table for a previously retired pack must succeed"
    );
    assert!(!node.cas.is_pack_retired(&sib_key));
    assert!(
        node.cas.find_missing(&[digest(&blob_keep)], false).await.unwrap().is_empty(),
        "confirmed blob_keep must be indexed"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_stale)], false).await.unwrap(),
        vec![digest(&blob_stale)],
        "stale sibling blob_stale must be stripped before unmasking retired_packs"
    );

    // 7. Review 656 #4144: when `replaced_packs` holds an obsolete `Exact` allowlist (e.g.
    //    `table_y`) and the live bucket pack matches `table_x`, `confirm_reconciled_pack_if_current`
    //    must reconcile the allowlist to `table_x` and return `true` so `Flush` completes.
    let flip_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004144.pack"));
    let blob_x = noise(0x4145, 256);
    let blob_y = noise(0x4146, 256);
    let rec_x = format::Record::of(format::sha256(&blob_x), &blob_x, 0);
    let rec_y = format::Record::of(format::sha256(&blob_y), &blob_y, 0);
    let table_x = Table { entries: vec![(rec_x.sha, rec_x.stored_at(0))] };
    let table_y = Table { entries: vec![(rec_y.sha, rec_y.stored_at(0))] };
    let q_y = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&flip_key, &table_y, q_y));
    let q_x = node.cas.quarantine_gen();
    assert!(
        node.cas.confirm_reconciled_pack_if_current(&flip_key, &table_x, q_x),
        "fresh live table_x must reconcile obsolete Exact(table_y) allowlist instead of stalling Flush"
    );
    assert!(
        node.cas.find_missing(&[digest(&blob_x)], false).await.unwrap().is_empty(),
        "blob_x from live verified table_x must be indexed"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_y)], false).await.unwrap(),
        vec![digest(&blob_y)],
        "obsolete blob_y must be stripped when live table_x replaces Exact(table_y)"
    );

    // 8. Review 656 #4142: `learn_pack` on an intact manifested local pack must install `local`
    //    without restoring a remote coordinate previously retired for payload corruption.
    let blob_d = noise(0x4142, 256);
    let rec_d = format::Record::of(format::sha256(&blob_d), &blob_d, 0);
    let local_pack = local_cell::upload::blocking(|| {
        let p = node.cas.store.pack_of(std::slice::from_ref(&rec_d), 4096).unwrap();
        node.cas.store.manifested(&p).unwrap();
        p
    });
    let local_remote_key = local_pack.uploaded_key(&node.cas.settings).unwrap();
    let local_stored = local_pack.entries()[0].1;
    let corrupt_remote = Remote { key: local_remote_key, stored: local_stored };
    node.cas.retire(&rec_d.sha, &corrupt_remote);
    node.cas.learn_pack(&local_pack);
    assert!(
        node.cas.find_missing(&[digest(&blob_d)], false).await.unwrap().is_empty(),
        "learn_pack must still index the intact local pack copy"
    );
    // Once the local pack is evicted, `blob_d` must report missing because `learn_pack` must not
    // have restored the retired corrupt remote coordinate (review 656 #4142).
    local_cell::upload::blocking(|| {
        node.cas.store.discard(&local_pack);
        node.cas.forget_local_pack(&local_pack);
    });
    assert!(node.cas.is_retired(&rec_d.sha, &corrupt_remote));
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_d)], false).await.unwrap(),
        vec![digest(&blob_d)],
        "learn_pack must not restore a remote coordinate retired for payload corruption"
    );

    // 9. Review 661 #4156: confirming a strict subset live table (`{A}` when `Exact` holds
    //    `{A, B}`) must update `replaced_packs` and strip removed blob `B` from `index`.
    let sub_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004156.pack"));
    let blob_sub_a = noise(0x4156, 256);
    let blob_sub_b = noise(0x4157, 256);
    let rec_sub_a = format::Record::of(format::sha256(&blob_sub_a), &blob_sub_a, 0);
    let rec_sub_b = format::Record::of(format::sha256(&blob_sub_b), &blob_sub_b, 0);
    let sub_a_stored = rec_sub_a.stored_at(0);
    let sub_b_stored = rec_sub_b.stored_at(rec_sub_a.encode().len() as u64);
    let table_ab =
        Table { entries: vec![(rec_sub_a.sha, sub_a_stored), (rec_sub_b.sha, sub_b_stored)] };
    let table_a_only = Table { entries: vec![(rec_sub_a.sha, sub_a_stored)] };
    let q_ab = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&sub_key, &table_ab, q_ab));
    assert!(
        node.cas
            .find_missing(&[digest(&blob_sub_a), digest(&blob_sub_b)], false)
            .await
            .unwrap()
            .is_empty()
    );
    let q_a_only = node.cas.quarantine_gen();
    assert!(node.cas.confirm_reconciled_pack_if_current(&sub_key, &table_a_only, q_a_only));
    assert!(
        node.cas.find_missing(&[digest(&blob_sub_a)], false).await.unwrap().is_empty(),
        "retained blob_sub_a must stay indexed"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_sub_b)], false).await.unwrap(),
        vec![digest(&blob_sub_b)],
        "removed blob_sub_b must be stripped when live table shrinks to subset A"
    );

    // 10. Review 661 #4157: index A, replace with B (marking A as `RetireReason::Replaced`), then
    //     restore live pack A at its original coordinate -> A must become indexed & readable
    //     again (whereas a `PayloadCorrupt` retirement in step 3 stays permanently blocked).
    let rest_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004157.pack"));
    let blob_orig = noise(0x4158, 256);
    let blob_temp = noise(0x4159, 256);
    let rec_orig = format::Record::of(format::sha256(&blob_orig), &blob_orig, 0);
    let rec_temp = format::Record::of(format::sha256(&blob_temp), &blob_temp, 0);
    let table_orig = Table { entries: vec![(rec_orig.sha, rec_orig.stored_at(0))] };
    let table_temp = Table { entries: vec![(rec_temp.sha, rec_temp.stored_at(0))] };
    let mut pack_orig = rec_orig.encode();
    pack_orig.extend_from_slice(&table_orig.encode(pack_orig.len() as u64));
    let mut pack_temp = rec_temp.encode();
    pack_temp.extend_from_slice(&table_temp.encode(pack_temp.len() as u64));
    cluster.raw.put(&rest_key, pack_orig.clone().into(), PutMode::Overwrite).await.unwrap();
    node.cas.learn_remote(
        rec_orig.sha,
        Remote { key: Arc::clone(&rest_key), stored: rec_orig.stored_at(0) },
    );
    cluster.raw.put(&rest_key, pack_temp.into(), PutMode::Overwrite).await.unwrap();
    let q_temp = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&rest_key, &table_temp, q_temp));
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_orig)], false).await.unwrap(),
        vec![digest(&blob_orig)],
        "replaced blob_orig must be missing while pack holds temp"
    );
    cluster.raw.put(&rest_key, pack_orig.into(), PutMode::Overwrite).await.unwrap();
    let q_rest = node.cas.quarantine_gen();
    assert!(node.cas.confirm_reconciled_pack_if_current(&rest_key, &table_orig, q_rest));
    assert!(
        node.cas.find_missing(&[digest(&blob_orig)], false).await.unwrap().is_empty(),
        "restored live pack must supersede RetireReason::Replaced and re-index blob_orig"
    );
    assert_eq!(node.get(&blob_orig).await.as_deref(), Ok(&blob_orig[..]));
}

/// Board 16272 (review 669 #4204): when a verified `RejectAll` replacement pack restores a blob
/// previously marked `RetireReason::Replaced` (e.g., after an intermediate `Exact` replacement
/// omitted it), both `replace_pack_entries_if_current` and `confirm_reconciled_pack_if_current`
/// must clear `RetireReason::Replaced` so `lookup_evicted` Phase 2 (`is_retired_pack_direct`) can
/// read the restored blob, while keeping `RetireReason::PayloadCorrupt` retired and keeping
/// unverified metadata blocked under `RejectAll`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reject_all_verified_restore_clears_replaced_not_payload_corrupt() {
    let cluster = Cluster::new();
    let node = cluster.node(
        "reject-all-restore",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    node.cas.indexed().await;
    let today = format::date(cluster.raw.now());

    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004204.pack"));
    let blob_a = noise(0x4204, 256);
    let blob_c = noise(0x4205, 256);
    let blob_b = noise(0x4206, 256);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_c = format::Record::of(format::sha256(&blob_c), &blob_c, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let enc_a = rec_a.encode();
    let enc_c = rec_c.encode();
    let stored_a = rec_a.stored_at(0);
    let stored_c = rec_c.stored_at(enc_a.len() as u64);
    let remote_a = Remote { key: Arc::clone(&key), stored: stored_a };
    let remote_c = Remote { key: Arc::clone(&key), stored: stored_c };

    // 1. Index A and C at `key`, retire C for payload corruption, then install an `Exact`
    //    replacement holding only B so A gets `RetireReason::Replaced`.
    node.cas.learn_remote(rec_a.sha, remote_a.clone());
    node.cas.learn_remote(rec_c.sha, remote_c.clone());
    node.cas.retire(&rec_c.sha, &remote_c);
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    let q_b = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key, &table_b, q_b));
    assert!(
        node.cas.is_retired_pack_direct(&rec_a.sha, &remote_a),
        "Exact replacement omitting A must mark A as Replaced"
    );
    assert!(
        node.cas.is_retired_pack_direct(&rec_c.sha, &remote_c),
        "PayloadCorrupt C must remain retired"
    );

    // 2. Restore a verified >RETIRED_LIMIT (`RejectAll`) live pack containing A and C at their
    //    original coordinates plus 65,535 non-overlapping filler entries.
    let base_off = (enc_a.len() + enc_c.len()) as u64;
    let stride = format::HEADER + 1;
    let mut entries = Vec::with_capacity(65_537);
    entries.push((rec_a.sha, stored_a));
    entries.push((rec_c.sha, stored_c));
    for i in 0u64..65_535 {
        let mut sha = [0u8; 32];
        sha[..8].copy_from_slice(&i.to_le_bytes());
        sha[8] = 0x7a;
        entries.push((
            sha,
            format::Stored {
                offset: base_off + i * stride + format::HEADER,
                len: 1,
                raw_len: 1,
                encoding: format::Encoding::Raw,
                crc: 0,
            },
        ));
    }
    let huge_table = Table { entries };
    let mut pack_bytes = Vec::with_capacity((base_off + 65_535 * stride) as usize + 4_000_000);
    pack_bytes.extend_from_slice(&enc_a);
    pack_bytes.extend_from_slice(&enc_c);
    pack_bytes.resize((base_off + 65_535 * stride) as usize, 0);
    let table_off = pack_bytes.len() as u64;
    pack_bytes.extend_from_slice(&huge_table.encode(table_off));
    cluster.raw.put(&key, pack_bytes.into(), PutMode::Overwrite).await.unwrap();

    let q_huge = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key, &huge_table, q_huge));
    assert!(
        !node.cas.is_retired_pack_direct(&rec_a.sha, &remote_a),
        "verified RejectAll restore must clear RetireReason::Replaced for A"
    );
    assert!(
        node.cas.is_retired_pack_direct(&rec_c.sha, &remote_c),
        "verified RejectAll restore must preserve RetireReason::PayloadCorrupt for C"
    );
    assert!(
        node.cas.is_retired(&rec_a.sha, &remote_a),
        "RejectAll must still block unverified metadata for A"
    );
    assert_eq!(
        node.get(&blob_a).await.as_deref(),
        Ok(&blob_a[..]),
        "GetBlob must recover restored A via live suffix lookup under RejectAll"
    );

    // 3. Also verify `confirm_reconciled_pack_if_current` on an already-`RejectAll` pack clears
    //    `Replaced` retirements while preserving `PayloadCorrupt`.
    let q_small = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key, &table_b, q_small));
    // Re-index A under an Exact table first so replacing with B marks A `Replaced` again, then
    // transition to RejectAll via an unverified manifest replacement (which keeps `Replaced`), and
    // finally confirm the live table via `confirm_reconciled_pack_if_current`.
    let q_restore_small = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(
        &key,
        &Table { entries: vec![(rec_a.sha, stored_a)] },
        q_restore_small,
    ));
    let q_omit = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key, &table_b, q_omit));
    assert!(node.cas.is_retired_pack_direct(&rec_a.sha, &remote_a));
    // Unverified (`live_pack_verified = false`) huge replacement installs RejectAll without
    // clearing A's `Replaced` retirement.
    node.cas.replace_pack_entries(&key, &huge_table);
    assert!(
        node.cas.is_retired_pack_direct(&rec_a.sha, &remote_a),
        "unverified RejectAll replacement must NOT clear Replaced retirement"
    );
    let q_confirm = node.cas.quarantine_gen();
    assert!(node.cas.confirm_reconciled_pack_if_current(&key, &huge_table, q_confirm));
    assert!(
        !node.cas.is_retired_pack_direct(&rec_a.sha, &remote_a),
        "confirm_reconciled_pack_if_current on RejectAll must clear Replaced retirement"
    );
    assert!(
        node.cas.is_retired_pack_direct(&rec_c.sha, &remote_c),
        "confirm_reconciled_pack_if_current on RejectAll must preserve PayloadCorrupt"
    );
}

/// Board 16259 (review 652 #4081): ordinary range GET metadata updates (`confirm_remote_if_current`,
/// `retire_pack_and_coord_if_current`, `retire_if_current`) are generation-fenced so delayed GETs
/// cannot clear a newer pack retirement or retire a newer verified replacement, and a single-blob
/// GET never unmasks a whole-pack retirement in `retired_packs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_bucket_reads_are_generation_fenced() {
    let cluster = Cluster::new();
    let node = cluster.node(
        "range-get-fenced",
        Settings { flush: NEVER, manifest_every: NEVER, memory_bytes: 0, ..settings() },
        false,
    );
    node.cas.indexed().await;
    let today = format::date(cluster.raw.now());

    // 1. Delayed successful GET after pack retirement must NOT clear `retired_packs` or re-index.
    let key1: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004081.pack"));
    let blob1 = noise(0x4081, 256);
    let rec1 = format::Record::of(format::sha256(&blob1), &blob1, 0);
    let remote1 = Remote { key: Arc::clone(&key1), stored: rec1.stored_at(0) };
    node.cas.learn_remote(rec1.sha, remote1.clone());

    let gen_before_retire = node.cas.quarantine_gen();
    node.cas.retire_pack(&key1);
    assert!(
        !node.cas.confirm_remote_if_current(rec1.sha, remote1.clone(), gen_before_retire).confirmed,
        "delayed GET from before pack retirement must not clear retired_packs"
    );
    // Even a fresh single-blob GET must NOT clear a whole-pack retirement (which masks siblings).
    let gen_after_retire = node.cas.quarantine_gen();
    assert!(
        !node.cas.confirm_remote_if_current(rec1.sha, remote1.clone(), gen_after_retire).confirmed,
        "single-blob GET must never unmask a whole-pack retirement in retired_packs"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob1)], false).await.unwrap(),
        vec![digest(&blob1)],
        "retired pack blob must stay missing after fenced confirm_remote_if_current"
    );

    // 2. Delayed 404 or corrupt GET from before a verified replacement must NOT retire the new
    //    replacement pack or mark its coordinate PayloadCorrupt.
    let key2: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004082.pack"));
    let blob2 = noise(0x4082, 256);
    let rec2 = format::Record::of(format::sha256(&blob2), &blob2, 0);
    let remote2 = Remote { key: Arc::clone(&key2), stored: rec2.stored_at(0) };
    let table2 = Table { entries: vec![(rec2.sha, rec2.stored_at(0))] };

    let gen_before_replace = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key2, &table2, gen_before_replace));
    assert!(
        !node.cas.retire_pack_and_coord_if_current(&key2, &rec2.sha, &remote2, gen_before_replace),
        "delayed 404 must not retire a replacement pack verified after the GET started"
    );
    assert!(
        !node.cas.retire_if_current(&rec2.sha, &remote2, gen_before_replace),
        "delayed corrupt read must not retire a coordinate verified after the GET started"
    );
    assert!(
        node.cas.find_missing(&[digest(&blob2)], false).await.unwrap().is_empty(),
        "replacement blob must stay indexed after stale 404/corrupt retirements are rejected"
    );

    // 3. Current-generation retirements succeed and advance the epoch so earlier GETs are fenced.
    let gen_current = node.cas.quarantine_gen();
    assert!(node.cas.retire_if_current(&rec2.sha, &remote2, gen_current));
    assert!(
        !node.cas.confirm_remote_if_current(rec2.sha, remote2.clone(), gen_current).confirmed,
        "confirm_remote_if_current from before retire_if_current must be rejected"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob2)], false).await.unwrap(),
        vec![digest(&blob2)],
    );

    // 4. Review 678 #4261: `confirm_reconciled_pack_if_current` must advance the pack's fence
    //    epoch on its matching-table branch too so a delayed 404 from before reconciliation cannot
    //    undo it.
    let key3: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004261.pack"));
    let blob3 = noise(0x4261, 256);
    let rec3 = format::Record::of(format::sha256(&blob3), &blob3, 0);
    let remote3 = Remote { key: Arc::clone(&key3), stored: rec3.stored_at(0) };
    let table3 = Table { entries: vec![(rec3.sha, rec3.stored_at(0))] };
    let gen_before_confirm = node.cas.quarantine_gen();
    assert!(node.cas.confirm_reconciled_pack_if_current(&key3, &table3, gen_before_confirm));
    assert!(
        !node.cas.retire_pack_and_coord_if_current(&key3, &rec3.sha, &remote3, gen_before_confirm),
        "delayed 404 from before confirm_reconciled_pack_if_current must be rejected (#4261)"
    );
    assert!(
        node.cas.find_missing(&[digest(&blob3)], false).await.unwrap().is_empty(),
        "reconciled blob3 must stay indexed after stale 404 is rejected"
    );

    // 5. Review 678 #4262: parallel 404s on unrelated packs sharing the same `seen_gen` must BOTH
    //    succeed rather than invalidating each other via a daemon-wide counter.
    let key_u1: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004262a.pack"));
    let key_u2: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004262b.pack"));
    let blob_u1 = noise(0x4262, 256);
    let blob_u2 = noise(0x4263, 256);
    let rec_u1 = format::Record::of(format::sha256(&blob_u1), &blob_u1, 0);
    let rec_u2 = format::Record::of(format::sha256(&blob_u2), &blob_u2, 0);
    let remote_u1 = Remote { key: Arc::clone(&key_u1), stored: rec_u1.stored_at(0) };
    let remote_u2 = Remote { key: Arc::clone(&key_u2), stored: rec_u2.stored_at(0) };
    node.cas.learn_remote(rec_u1.sha, remote_u1.clone());
    node.cas.learn_remote(rec_u2.sha, remote_u2.clone());
    let shared_gen = node.cas.quarantine_gen();
    assert!(node.cas.retire_pack_and_coord_if_current(
        &key_u1,
        &rec_u1.sha,
        &remote_u1,
        shared_gen
    ));
    assert!(
        node.cas.retire_pack_and_coord_if_current(&key_u2, &rec_u2.sha, &remote_u2, shared_gen),
        "unrelated pack retirement must not block a concurrent 404 on another pack (#4262)"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob_u1), digest(&blob_u2)], false).await.unwrap(),
        vec![digest(&blob_u1), digest(&blob_u2)],
    );

    // 6. Review 678 #4263: `remote::read` on a whole-pack-retired pack returns verified bytes
    //    with `confirmed == false` so byte readers succeed while location validators do not treat
    //    it as a durable location.
    let key4: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004263.pack"));
    let blob4 = noise(0x4264, 256);
    let rec4 = format::Record::of(format::sha256(&blob4), &blob4, 0);
    let remote4 = Remote { key: Arc::clone(&key4), stored: rec4.stored_at(0) };
    let table4 = Table { entries: vec![(rec4.sha, rec4.stored_at(0))] };
    let mut pack4 = rec4.encode();
    pack4.extend_from_slice(&table4.encode(pack4.len() as u64));
    cluster.raw.put(&key4, pack4.into(), PutMode::Overwrite).await.unwrap();
    node.cas.retire_pack(&key4);
    let outcome = super::remote::read(&node.cas, &digest(&blob4), &remote4)
        .await
        .unwrap()
        .expect("verified bytes must still be returned to byte readers");
    assert_eq!(&*outcome.bytes, &blob4[..]);
    assert!(
        !outcome.confirmed,
        "remote::read on a retired pack must report confirmed == false (#4263)"
    );
    assert!(!outcome.verified_direct);

    // 7. Review 680 #4289: per-coordinate corruption retirement must NOT mask a concurrent bad
    //    sibling or whole-pack 404 in the SAME pack started at the same `seen_gen`.
    let key5: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004289.pack"));
    let blob5a = noise(0x4289, 256);
    let blob5b = noise(0x428a, 256);
    let blob5c = noise(0x428b, 256);
    let rec5a = format::Record::of(format::sha256(&blob5a), &blob5a, 0);
    let rec5b = format::Record::of(format::sha256(&blob5b), &blob5b, 0);
    let rec5c = format::Record::of(format::sha256(&blob5c), &blob5c, 0);
    let off_b = rec5a.encode().len() as u64;
    let off_c = off_b + rec5b.encode().len() as u64;
    let remote5a = Remote { key: Arc::clone(&key5), stored: rec5a.stored_at(0) };
    let remote5b = Remote { key: Arc::clone(&key5), stored: rec5b.stored_at(off_b) };
    let remote5c = Remote { key: Arc::clone(&key5), stored: rec5c.stored_at(off_c) };
    node.cas.learn_remote(rec5a.sha, remote5a.clone());
    node.cas.learn_remote(rec5b.sha, remote5b.clone());
    node.cas.learn_remote(rec5c.sha, remote5c.clone());
    let same_pack_gen = node.cas.quarantine_gen();
    assert!(node.cas.retire_if_current(&rec5a.sha, &remote5a, same_pack_gen));
    assert!(
        node.cas.retire_if_current(&rec5b.sha, &remote5b, same_pack_gen),
        "retiring one bad coordinate must not mask a concurrent bad sibling in the same pack (#4289)"
    );
    assert!(
        node.cas.retire_pack_and_coord_if_current(&key5, &rec5c.sha, &remote5c, same_pack_gen),
        "per-coordinate retirement must not mask a concurrent whole-pack 404 on the same pack (#4289)"
    );

    // 8. Review 680 #4290: (a) fresh upload `confirm_remote` advances the pack epoch so a delayed
    //    pre-upload 404 cannot retire the newly uploaded pack; (b) a positive `confirm_remote_if_current`
    //    that clears a prior retirement advances the coordinate epoch so a delayed corrupt read
    //    cannot re-retire it.
    let key6: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004290.pack"));
    let blob6 = noise(0x4290, 256);
    let rec6 = format::Record::of(format::sha256(&blob6), &blob6, 0);
    let remote6 = Remote { key: Arc::clone(&key6), stored: rec6.stored_at(0) };
    let gen_pre_upload = node.cas.quarantine_gen();
    node.cas.confirm_remote(rec6.sha, remote6.clone());
    assert!(
        !node.cas.retire_pack_and_coord_if_current(&key6, &rec6.sha, &remote6, gen_pre_upload),
        "delayed 404 from before confirm_remote upload must not retire the uploaded pack (#4290)"
    );
    let gen_before_reval = node.cas.quarantine_gen();
    node.cas.retire(&rec6.sha, &remote6);
    let gen_after_ret = node.cas.quarantine_gen();
    assert!(node.cas.confirm_remote_if_current(rec6.sha, remote6.clone(), gen_after_ret).confirmed);
    assert!(
        !node.cas.retire_if_current(&rec6.sha, &remote6, gen_after_ret),
        "stale corrupt read from before positive retirement-clearing GET must be rejected (#4290)"
    );
    assert!(
        !node.cas.retire_if_current(&rec6.sha, &remote6, gen_before_reval),
        "older corrupt read must also be rejected"
    );

    // 9. Review 680 #4288: after a bounded retirement map overflows, `FindMissingBlobs` must still
    //    find a blob whose only copy lives in a verified `RejectAll` pack via Phase 2 live suffix
    //    provenance + `verified_direct` without promoting stale manifests.
    let key7: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004288.pack"));
    let blob7 = noise(0x4288, 256);
    let rec7 = format::Record::of(format::sha256(&blob7), &blob7, 0);
    let enc7 = rec7.encode();
    let stored7 = rec7.stored_at(0);
    let base_off = enc7.len() as u64;
    let stride = format::HEADER + 1;
    let mut entries7 = Vec::with_capacity(65_537);
    entries7.push((rec7.sha, stored7));
    for i in 0u64..65_536 {
        let mut sha = [0u8; 32];
        sha[..8].copy_from_slice(&i.to_le_bytes());
        sha[8] = 0x88;
        entries7.push((
            sha,
            format::Stored {
                offset: base_off + i * stride + format::HEADER,
                len: 1,
                raw_len: 1,
                encoding: format::Encoding::Raw,
                crc: 0,
            },
        ));
    }
    let table7 = Table { entries: entries7 };
    let mut pack7 = Vec::with_capacity((base_off + 65_536 * stride) as usize + 4_000_000);
    pack7.extend_from_slice(&enc7);
    pack7.resize((base_off + 65_536 * stride) as usize, 0);
    let off7 = pack7.len() as u64;
    pack7.extend_from_slice(&table7.encode(off7));
    cluster.raw.put(&key7, pack7.into(), PutMode::Overwrite).await.unwrap();
    let q7 = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key7, &table7, q7));
    // Force `retired_packs` overflow (>RETIRED_LIMIT = 65_536) so `retirement_overflowed()` is true.
    {
        let mut rp = node.cas.retired_packs.lock().unwrap();
        for i in 0u32..65_537 {
            rp.insert(
                Arc::from(format!("_cas/packs/20200101/{i:032x}.pack")),
                RetiredPack::NOT_FOUND,
            );
        }
    }
    assert!(
        node.cas.find_missing(&[digest(&blob7)], false).await.unwrap().is_empty(),
        "FindMissingBlobs after retirement overflow must still find live-suffix RejectAll blob (#4288)"
    );

    // 10. Review 683 #4302, review 685 #4304 (board 16309), and review 688 #4311/#4313:
    //     `try_confirm_uploaded_pack` publishes all siblings under ONE pack-epoch bump while
    //     fencing against any post-PUT 404, single-record retirement, or `replaced_packs`
    //     invalidation; unrelated uploads evicting older keys do NOT invalidate an in-flight
    //     fence (#4313); and a post-confirm 404 prevents batched manifest completion from marking
    //     the local pack evictable (#4311).
    let key8: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004302.pack"));
    let blob8a = noise(0x4302, 256);
    let blob8b = noise(0x4303, 256);
    let rec8a = format::Record::of(format::sha256(&blob8a), &blob8a, 0);
    let rec8b = format::Record::of(format::sha256(&blob8b), &blob8b, 0);
    let off8b = rec8a.encode().len() as u64;
    let stored8a = rec8a.stored_at(0);
    let stored8b = rec8b.stored_at(off8b);
    let remote8a = Remote { key: Arc::clone(&key8), stored: stored8a };
    let entries8 = [(rec8a.sha, stored8a), (rec8b.sha, stored8b)];
    let gen_before_put = node.cas.quarantine_gen();
    let fence_before_put = node.cas.pack_upload_fence();
    let confirmed_gen8 =
        match node.cas.try_confirm_uploaded_pack(&key8, None, &entries8, fence_before_put, false) {
            super::ConfirmUpload::Confirmed(g) => g,
            other => panic!("expected Confirmed, got {other:?}"),
        };
    assert_eq!(
        node.cas.check_local_upload_current(&key8, &entries8, confirmed_gen8),
        super::ConfirmUpload::Confirmed(confirmed_gen8),
    );
    assert!(
        !node.cas.retire_pack_and_coord_if_current(&key8, &rec8a.sha, &remote8a, gen_before_put),
        "pre-upload 404 must be rejected after try_confirm_uploaded_pack"
    );
    // Simulate a delayed upload completion racing a newer post-PUT 404 (#4304 / board 16309) AND
    // a post-confirm 404 before batched manifest completion (#4311):
    let fence_raced = node.cas.pack_upload_fence();
    let gen_after_put = node.cas.quarantine_gen();
    assert!(
        node.cas.retire_pack_and_coord_if_current(&key8, &rec8a.sha, &remote8a, gen_after_put),
        "post-upload 404 must retire the whole uploaded pack cleanly (#4302)"
    );
    assert_eq!(
        node.cas.check_local_upload_current(&key8, &entries8, confirmed_gen8),
        super::ConfirmUpload::Retry,
        "post-confirm 404 must reject batched manifest completion and keep local pack non-evictable (#4311)"
    );
    assert_eq!(
        node.cas.check_upload_fence(&key8, &entries8, fence_raced),
        super::ConfirmUpload::Retry,
        "delayed upload completion must detect newer post-PUT 404 (#4304)"
    );
    assert_eq!(
        node.cas.try_confirm_uploaded_pack(&key8, None, &entries8, fence_raced, false),
        super::ConfirmUpload::Retry,
        "delayed upload completion must NOT clear a newer post-PUT 404 retirement (#4304)"
    );
    assert_eq!(
        node.cas.find_missing(&[digest(&blob8a), digest(&blob8b)], false).await.unwrap(),
        vec![digest(&blob8a), digest(&blob8b)],
    );
    // Review 688 #4313: fill `pack_gens` to capacity BEFORE capturing a fresh fence, then bump
    // an unrelated pack to evict an older entry (`old_gen <= started_gen`) while the fresh upload
    // is in flight: the fresh pack's fence MUST still confirm without spurious retries.
    {
        let mut q = node.cas.conflict_quarantined_packs.lock().unwrap();
        for i in 0u32..65_540 {
            let k: Arc<str> = Arc::from(format!("_cas/packs/20200102/{i:032x}.pack"));
            q.bump_pack(&k);
        }
    }
    let fence_retry = node.cas.pack_upload_fence();
    {
        let mut q = node.cas.conflict_quarantined_packs.lock().unwrap();
        let unrelated: Arc<str> = Arc::from("_cas/packs/20200103/unrelated-evict.pack");
        q.bump_pack(&unrelated);
    }
    assert!(
        matches!(
            node.cas.try_confirm_uploaded_pack(&key8, None, &entries8, fence_retry, false),
            super::ConfirmUpload::Confirmed(_)
        ),
        "unrelated pack eviction of older generation must not invalidate fresh UploadFence (#4313)"
    );
    // A post-PUT single-record corruption retirement also rejects stale upload confirmation.
    let fence_corrupt = node.cas.pack_upload_fence();
    let gen_corrupt = node.cas.quarantine_gen();
    assert!(node.cas.retire_if_current(
        &rec8b.sha,
        &Remote { key: Arc::clone(&key8), stored: stored8b },
        gen_corrupt,
    ));
    assert_eq!(
        node.cas.try_confirm_uploaded_pack(&key8, None, &entries8, fence_corrupt, false),
        super::ConfirmUpload::Retry,
        "post-PUT single-record corruption must force revalidation (#4304)"
    );
    // A `replaced_packs` invalidation on `key8` forces repacking under a fresh key.
    let fence_repack = node.cas.pack_upload_fence();
    let q8_rep = node.cas.quarantine_gen();
    let other_blob8 = noise(0x4304, 128);
    let other_rec8 = format::Record::of(format::sha256(&other_blob8), &other_blob8, 0);
    let other_table8 = format::Table { entries: vec![(other_rec8.sha, other_rec8.stored_at(0))] };
    assert!(node.cas.replace_pack_entries_if_current(&key8, &other_table8, q8_rep));
    assert_eq!(
        node.cas.try_confirm_uploaded_pack(&key8, None, &entries8, fence_repack, false),
        super::ConfirmUpload::Repack,
        "invalidated pack key must trigger Repack instead of looping (#4304)"
    );

    // 11. Review 683 #4303, review 685 #4305 (board 16310), and review 688 #4316:
    //     (a) `read_at_gen` with a pre-replacement `suffix_gen` rejects `verified_direct` when
    //         bytes still match AND returns `ReadAtGen::Superseded` on checksum mismatch or
    //         range-past-EOF;
    //     (b) a single replacement reconciled BETWEEN Phase 2 suffix discovery and payload GET
    //         inside `find_missing` triggers `Superseded` -> rediscovery retry and succeeds;
    //     (c) two consecutive replacements across attempt 0 and attempt 1 return retriable
    //         `Status::unavailable` instead of falsely reporting a durable blob missing.
    let stale_suffix_gen = node.cas.quarantine_gen();
    let q7_new = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key7, &table7, q7_new));
    let remote7 = Remote { key: Arc::clone(&key7), stored: stored7 };
    let stale_outcome =
        match super::remote::read_at_gen(&node.cas, &digest(&blob7), &remote7, stale_suffix_gen)
            .await
            .unwrap()
        {
            super::remote::ReadAtGen::Found(outcome) => outcome,
            other => {
                panic!("expected ReadAtGen::Found when payload bytes still match, got {other:?}")
            }
        };
    assert!(!stale_outcome.confirmed);
    assert!(
        !stale_outcome.verified_direct,
        "read_at_gen with pre-replacement suffix_gen must reject RejectAll direct verification (#4303)"
    );

    let build_shifted_reject_all_pack = |prefix_count: usize, seed: u64, tag: u8| {
        let mut bytes = Vec::new();
        let mut entries = Vec::with_capacity(65_536 + prefix_count + 1);
        for p in 0..prefix_count {
            let p_blob = noise(seed + p as u64, 512);
            let p_rec = format::Record::of(format::sha256(&p_blob), &p_blob, 0);
            let p_off = bytes.len() as u64;
            bytes.extend_from_slice(&p_rec.encode());
            entries.push((p_rec.sha, p_rec.stored_at(p_off)));
        }
        let shifted_offset = bytes.len() as u64;
        bytes.extend_from_slice(&rec7.encode());
        let shifted_stored = rec7.stored_at(shifted_offset);
        entries.push((rec7.sha, shifted_stored));
        let base = bytes.len() as u64;
        for i in 0u64..65_536 {
            let mut s = [0u8; 32];
            s[..8].copy_from_slice(&i.to_le_bytes());
            s[8] = tag;
            entries.push((
                s,
                format::Stored {
                    offset: base + i * stride + format::HEADER,
                    len: 1,
                    raw_len: 1,
                    encoding: format::Encoding::Raw,
                    crc: 0,
                },
            ));
        }
        let table = Table { entries };
        bytes.resize((base + 65_536 * stride) as usize, 0);
        let end_off = bytes.len() as u64;
        bytes.extend_from_slice(&table.encode(end_off));
        (bytes, table, shifted_stored)
    };

    let (moved_bytes, moved_table7, moved_stored7) = build_shifted_reject_all_pack(1, 0x4305, 0x7E);
    let (moved2_bytes, moved2_table7, moved2_stored7) =
        build_shifted_reject_all_pack(2, 0x4316, 0x7D);
    let (moved3_bytes, moved3_table7, _) = build_shifted_reject_all_pack(3, 0x4327, 0x7C);

    // (b) Live interleaving inside a SINGLE `find_missing` call (#4316): pause payload GET at
    //     `stored7.offset` (0) AFTER Phase 2 suffix discovery, swap in `moved_bytes` (blob7 now
    //     at `moved_stored7.offset`), release, and verify `find_missing` retries and succeeds.
    let stale_move_gen = node.cas.quarantine_gen();
    let gate1 = Arc::new(tokio::sync::Semaphore::new(0));
    let held1 = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Get,
        &key7,
        1,
        Act::HoldAtOffset(stored7.offset, Arc::clone(&gate1), Arc::clone(&held1)),
    );
    let fm_one_swap = tokio::spawn({
        let cas = Arc::clone(&node.cas);
        let d = digest(&blob7);
        async move { cas.find_missing(&[d], false).await }
    });
    tokio::time::timeout(Duration::from_secs(5), held1.notified())
        .await
        .expect("find_missing must reach payload GET at offset 0");
    cluster
        .raw
        .put(&key7, bucket_cell::Bytes::from(moved_bytes.clone()), PutMode::Overwrite)
        .await
        .unwrap();
    let q7_move = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key7, &moved_table7, q7_move));
    gate1.add_permits(1);
    assert!(
        fm_one_swap.await.unwrap().unwrap().is_empty(),
        "find_missing must retry discovery on Superseded checksum mismatch and find shifted blob7 (#4305, #4316)"
    );

    // Verify direct `read_at_gen` returns `Superseded` on both checksum mismatch and range-past-EOF.
    assert!(
        matches!(
            super::remote::read_at_gen(&node.cas, &digest(&blob7), &remote7, stale_move_gen)
                .await
                .unwrap(),
            super::remote::ReadAtGen::Superseded
        ),
        "checksum mismatch at obsolete offset after replacement must return ReadAtGen::Superseded (#4305)"
    );
    let past_eof_remote = Remote {
        key: Arc::clone(&key7),
        stored: format::Stored { offset: moved_bytes.len() as u64 + 4096, ..stored7 },
    };
    assert!(
        matches!(
            super::remote::read_at_gen(
                &node.cas,
                &digest(&blob7),
                &past_eof_remote,
                stale_move_gen
            )
            .await
            .unwrap(),
            super::remote::ReadAtGen::Superseded
        ),
        "range past EOF after replacement must return ReadAtGen::Superseded (#4305)"
    );

    // (c) Two consecutive replacements across attempt 0 and attempt 1 inside a SINGLE
    //     `find_missing` call (#4316): must return retriable `Status::unavailable` instead of
    //     reporting durable `blob7` as missing.
    let gate_a = Arc::new(tokio::sync::Semaphore::new(0));
    let held_a = Arc::new(tokio::sync::Notify::new());
    let gate_b = Arc::new(tokio::sync::Semaphore::new(0));
    let held_b = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Get,
        &key7,
        1,
        Act::HoldAtOffset(moved_stored7.offset, Arc::clone(&gate_a), Arc::clone(&held_a)),
    );
    cluster.objects.rule(
        Op::Get,
        &key7,
        1,
        Act::HoldAtOffset(moved2_stored7.offset, Arc::clone(&gate_b), Arc::clone(&held_b)),
    );
    let fm_two_swaps = tokio::spawn({
        let cas = Arc::clone(&node.cas);
        let d = digest(&blob7);
        async move { cas.find_missing(&[d], false).await }
    });
    tokio::time::timeout(Duration::from_secs(5), held_a.notified())
        .await
        .expect("attempt 0 must reach payload GET at moved_stored7.offset");
    cluster
        .raw
        .put(&key7, bucket_cell::Bytes::from(moved2_bytes), PutMode::Overwrite)
        .await
        .unwrap();
    let q7_move2 = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key7, &moved2_table7, q7_move2));
    gate_a.add_permits(1);

    tokio::time::timeout(Duration::from_secs(5), held_b.notified())
        .await
        .expect("attempt 1 retry must reach payload GET at moved2_stored7.offset");
    cluster
        .raw
        .put(&key7, bucket_cell::Bytes::from(moved3_bytes), PutMode::Overwrite)
        .await
        .unwrap();
    let q7_move3 = node.cas.quarantine_gen();
    assert!(node.cas.replace_pack_entries_if_current(&key7, &moved3_table7, q7_move3));
    gate_b.add_permits(1);

    let err = fm_two_swaps
        .await
        .unwrap()
        .expect_err("second consecutive Superseded retry must return UNAVAILABLE (#4305, #4316)");
    assert_eq!(
        err.code(),
        tonic::Code::Unavailable,
        "expected retriable Unavailable after two superseded retries, got {err}"
    );
}

/// Review 690 #4319: when a `LocalUpload` pack's key is replaced in the bucket while its batched
/// `write_manifest` PUT is in flight, repacking the local blobs under a new key MUST also publish
/// a corrective manifest for the original key so a cold reader discovers the replacement pack's
/// blobs instead of trusting the stale manifest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_upload_repack_after_manifest_publishes_corrective_manifest() {
    let cluster = Cluster::new();
    let blob_a = noise(0x4319_01, 2048);
    let blob_b = noise(0x4319_02, 2048);
    let writer = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );

    writer.put(&[&blob_a]).await;
    assert!(
        eventually(|| writer.cas.counts.packs_uploaded.load(Ordering::Relaxed) >= 1).await,
        "writer must upload initial pack before manifest write"
    );
    let orig_key: Arc<str> = Arc::from(cluster.keys("_cas/packs/").await.pop().unwrap());

    // Pause the first batched manifest PUT (advertising `orig_key -> [blob_a]`) right after
    // pre-PUT validation so `orig_key` is replaced while `write_manifest` is in flight.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/index/",
        1,
        Act::Hold(Arc::clone(&gate), Arc::clone(&held)),
    );

    let flush_task = tokio::spawn({
        let cas = Arc::clone(&writer.cas);
        async move { cas.flush().await }
    });
    tokio::time::timeout(Duration::from_secs(5), held.notified())
        .await
        .expect("write_manifests must reach batched manifest PUT");

    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    cluster.raw.put(&orig_key, pack_b.into(), PutMode::Overwrite).await.unwrap();
    let q_gen = writer.cas.quarantine_gen();
    assert!(writer.cas.replace_pack_entries_if_current(&orig_key, &table_b, q_gen));

    gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), flush_task)
        .await
        .expect("flush must finish after corrective manifest and repack")
        .unwrap()
        .unwrap();

    let packs = cluster.keys("_cas/packs/").await;
    assert!(
        packs.len() >= 2 && packs.iter().any(|k| k.as_str() != &*orig_key),
        "blob_a must be repacked under a new key distinct from {orig_key}, got {packs:?}"
    );
    let manifests = cluster.keys("_cas/index/").await;
    assert!(
        manifests.len() >= 2,
        "stale manifest must be followed by a durable corrective manifest (#4319), got {manifests:?}"
    );

    let cold = cluster.node(
        "cold-reader",
        Settings {
            index_entries: 16,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    cold.cas.indexed().await;
    assert!(
        cold.cas.find_missing(&[digest(&blob_b), digest(&blob_a)], false).await.unwrap().is_empty(),
        "cold reader must discover both replacement blob_b and repacked blob_a (#4319)"
    );
    assert_eq!(cold.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
    assert_eq!(cold.get(&blob_a).await.as_deref(), Ok(&blob_a[..]));
}

/// Review 690 #4320: a later pack's manifest-driven retry must not block an earlier `Flush` once
/// every pack covered by that earlier `Flush` is uploaded and manifested, while a later `Flush`
/// covering the retrying pack must keep waiting until its retry and manifest complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn later_pack_manifest_reupload_does_not_block_earlier_flush() {
    let cluster = Cluster::new();
    let blob_1 = noise(0x4320_01, 2048);
    let blob_2 = noise(0x4320_02, 2048);
    let writer = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );

    // Put blob_1, hold pack 1's upload PUT, and start `flush1` so `flush1` records `packs == 1`.
    writer.put(&[&blob_1]).await;
    let p1_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let p1_held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/packs/",
        1,
        Act::Hold(Arc::clone(&p1_gate), Arc::clone(&p1_held)),
    );
    let flush1 = tokio::spawn({
        let cas = Arc::clone(&writer.cas);
        async move { cas.flush().await }
    });
    tokio::time::timeout(Duration::from_secs(5), p1_held.notified())
        .await
        .expect("pack 1 upload must be in flight after flush1 seals it");

    // Put blob_2 and seal it as pack 2 (`seq == 2`); it uploads immediately because the single
    // `Op::Put` hold was already consumed by pack 1.
    writer.put(&[&blob_2]).await;
    writer.cas.writer.seal().await.unwrap();
    assert!(
        eventually(|| writer.cas.counts.packs_uploaded.load(Ordering::Relaxed) >= 1).await,
        "pack 2 must upload while pack 1 is held"
    );
    let key2: Arc<str> = Arc::from(cluster.keys("_cas/packs/").await.pop().unwrap());

    // Delete pack 2 in the bucket, retire it on `writer`, and hold pack 2's re-upload PUT so
    // `write_manifests` must requeue pack 2 while manifesting pack 1.
    cluster.raw.delete(&key2).await.unwrap();
    let sha2 = format::sha256(&blob_2);
    let remote2 = {
        let idx = writer.cas.index.lock().unwrap();
        idx.peek(&sha2).and_then(|e| e.remote.clone()).expect("pack 2 remote location")
    };
    let q_gen = writer.cas.quarantine_gen();
    assert!(writer.cas.retire_pack_and_coord_if_current(&key2, &sha2, &remote2, q_gen));
    let p2_retry_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let p2_retry_held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        &key2,
        1,
        Act::Hold(Arc::clone(&p2_retry_gate), Arc::clone(&p2_retry_held)),
    );

    // Release pack 1: `flush1` MUST complete promptly even though pack 2's re-upload is stalled!
    p1_gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), p2_retry_held.notified())
        .await
        .expect("pack 2 re-upload must be scheduled and stalled on retry gate");
    tokio::time::timeout(Duration::from_secs(5), flush1)
        .await
        .expect("earlier flush1 must not be blocked by later pack 2 re-upload (#4320)")
        .unwrap()
        .unwrap();

    // A second flush covering pack 2 MUST still wait until pack 2's retry finishes.
    let mut flush2 = tokio::spawn({
        let cas = Arc::clone(&writer.cas);
        async move { cas.flush().await }
    });
    tokio::select! {
        res = &mut flush2 => panic!("flush2 must wait for pack 2 retry, finished early: {res:?}"),
        () = tokio::time::sleep(Duration::from_millis(100)) => {}
    }
    p2_retry_gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), flush2)
        .await
        .expect("flush2 must finish once pack 2 retry is released")
        .unwrap()
        .unwrap();
    assert_eq!(writer.get(&blob_2).await.as_deref(), Ok(&blob_2[..]));
}

/// Review 690 #4318: manifest-driven retries must re-enter the bounded `AT_ONCE` (4) upload queue
/// rather than launching unbounded concurrent upload futures directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manifest_reuploads_respect_at_once_concurrency_limit() {
    let cluster = Cluster::new();
    let writer = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );

    let mut blobs = Vec::new();
    for i in 0u64..5 {
        let b = noise(0x4318_00 + i, 2048);
        writer.put(&[&b]).await;
        writer.cas.writer.seal().await.unwrap();
        blobs.push(b);
    }
    assert!(
        eventually(|| writer.cas.counts.packs_uploaded.load(Ordering::Relaxed) >= 5).await,
        "all 5 initial packs must upload before manifest write"
    );

    // Delete and retire all 5 packs so one `write_manifests` pass requeues all 5 at once.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut forwarders = Vec::new();
    for (idx, b) in blobs.iter().enumerate() {
        let sha = format::sha256(b);
        let remote = {
            let idx = writer.cas.index.lock().unwrap();
            idx.peek(&sha).and_then(|e| e.remote.clone()).expect("remote location")
        };
        cluster.raw.delete(&remote.key).await.unwrap();
        let q_gen = writer.cas.quarantine_gen();
        assert!(writer.cas.retire_pack_and_coord_if_current(&remote.key, &sha, &remote, q_gen));
        let held = Arc::new(tokio::sync::Notify::new());
        cluster.objects.rule(
            Op::Put,
            &remote.key,
            1,
            Act::Hold(Arc::clone(&gate), Arc::clone(&held)),
        );
        let tx = tx.clone();
        forwarders.push(tokio::spawn(async move {
            held.notified().await;
            let _ = tx.send(idx);
        }));
    }
    drop(tx);

    let flush = tokio::spawn({
        let cas = Arc::clone(&writer.cas);
        async move { cas.flush().await }
    });

    // Wait for AT_ONCE (4) concurrent re-uploads to reach their PUT gates; the 5th MUST remain
    // queued until one of the first 4 finishes.
    for _ in 0..4 {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("4 concurrent re-uploads must start within 5s")
            .expect("forwarder channel open");
    }
    tokio::select! {
        extra = rx.recv() => {
            panic!("5th manifest re-upload bypassed AT_ONCE = 4 concurrency limit (#4318): {extra:?}")
        }
        () = tokio::time::sleep(Duration::from_millis(150)) => {}
    }

    gate.add_permits(5);
    tokio::time::timeout(Duration::from_secs(5), flush)
        .await
        .expect("flush must complete once re-upload gate is released")
        .unwrap()
        .unwrap();
    for handle in forwarders {
        let _ = handle.await;
    }
}

/// Review 691 #4321: when startup legacy `.up` reconciliation is delayed past an uploader tick,
/// `uploads.manifests` must stay at `0` until startup reconciliation finishes enqueuing every
/// `seq == 0` legacy `.up` pack and its manifest is durable so `Flush` never returns early.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_startup_up_reconciliation_does_not_let_flush_skip_legacy_manifest() {
    let cluster = Cluster::new();
    let blob = noise(0x4321_01, 2048);
    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob]).await;
    assert!(
        eventually(|| writer1.cas.counts.packs_uploaded.load(Ordering::Relaxed) >= 1).await,
        "initial pack must upload before restart"
    );
    let key: Arc<str> = Arc::from(cluster.keys("_cas/packs/").await.pop().unwrap());
    drop(writer1);

    // Rename `.pack` -> `.up` without writing any manifest, simulating an unmanifested legacy `.up`.
    let mut renamed = false;
    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            std::fs::rename(&path, path.with_extension("up")).unwrap();
            renamed = true;
        }
    }
    assert!(renamed, "expected one .pack file to convert to legacy .up");

    // Hold startup `.up` HEAD verification past an uploader tick (`ACTIONS_EVERY = 1s`), and hold
    // the legacy `.up` manifest PUT so we can verify `Flush` waits for it.
    let head_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let head_held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Head,
        &key,
        1,
        Act::Hold(Arc::clone(&head_gate), Arc::clone(&head_held)),
    );
    let put_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let put_held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/index/",
        1,
        Act::Hold(Arc::clone(&put_gate), Arc::clone(&put_held)),
    );

    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );
    tokio::time::timeout(Duration::from_secs(5), head_held.notified())
        .await
        .expect("startup .up reconciliation must reach HEAD(key)");

    // Kick the uploader AND let at least one `ACTIONS_EVERY` (1s) tick run while startup
    // reconciliation is still in progress (`up_reconciled == false`).
    writer2.cas.uploads.kick();
    tokio::time::sleep(Duration::from_millis(1_150)).await;

    // Release startup HEAD so the `.up` pack is enqueued (`seq == 0`) and `mark_up_reconciled()`
    // runs, while the `.up` manifest PUT remains held.
    head_gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), put_held.notified())
        .await
        .expect("legacy .up manifest PUT must start");

    let mut flush = tokio::spawn({
        let cas = Arc::clone(&writer2.cas);
        async move { cas.flush().await }
    });
    tokio::select! {
        res = &mut flush => {
            panic!("Flush returned before legacy .up manifest was durable (#4321): {res:?}")
        }
        () = tokio::time::sleep(Duration::from_millis(150)) => {}
    }

    put_gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), flush)
        .await
        .expect("Flush must finish once legacy .up manifest PUT completes")
        .unwrap()
        .unwrap();
    assert!(
        !cluster.keys("_cas/index/").await.is_empty(),
        "legacy .up manifest must be durable before Flush returns"
    );
}

/// Review 691 #4322: if a prior process published a manifest for `K -> [blob_a]` and exited before
/// renaming its local `.pack` to `.up`, and `K` is replaced in the bucket by `[blob_b]`, restarting
/// must publish a corrective manifest for `K -> [blob_b]` alongside repacking `blob_a` under a new
/// key so cold readers discover both blobs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarted_pack_collision_publishes_corrective_manifest_for_replaced_key() {
    let cluster = Cluster::new();
    let blob_a = noise(0x4322_01, 2048);
    let blob_b = noise(0x4322_02, 2048);
    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    writer1.put(&[&blob_a]).await;
    assert!(
        eventually(|| writer1.cas.counts.packs_uploaded.load(Ordering::Relaxed) >= 1).await,
        "initial pack must upload before crash"
    );
    let orig_key: Arc<str> = Arc::from(cluster.keys("_cas/packs/").await.pop().unwrap());
    let orig_bytes = cluster.raw.get(&orig_key).await.unwrap().bytes;
    let orig_table = Table::decode(&orig_bytes, orig_bytes.len() as u64).unwrap();
    let today = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );
    // Simulate a stale manifest published by the prior process right before crashing (local `.pack`
    // remains on disk).
    let stale_mkey = format!("_cas/index/{today}/0000000000000001-0000000000004322.idx");
    let stale_mbytes = format::encode_manifest(&[format::Listed {
        key: Arc::clone(&orig_key),
        table: orig_table,
    }]);
    cluster.raw.put(&stale_mkey, stale_mbytes.into(), PutMode::Create).await.unwrap();
    drop(writer1);

    // Replace `orig_key` in the bucket with a valid pack holding `blob_b`.
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    cluster.raw.put(&orig_key, pack_b.into(), PutMode::Overwrite).await.unwrap();

    // Restart writer on the same directory and flush.
    let writer2 = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );
    tokio::time::timeout(Duration::from_secs(5), writer2.cas.flush())
        .await
        .expect("restarted writer flush must finish")
        .unwrap();

    let cold = cluster.node(
        "cold-reader",
        Settings {
            index_entries: 16,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    cold.cas.indexed().await;
    assert!(
        cold.cas.find_missing(&[digest(&blob_b), digest(&blob_a)], false).await.unwrap().is_empty(),
        "cold reader must discover replacement blob_b and repacked blob_a after restart (#4322)"
    );
    assert_eq!(cold.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
    assert_eq!(cold.get(&blob_a).await.as_deref(), Ok(&blob_a[..]));
}

/// Review 691 #4323: a persistent key-specific read failure on a later pack's corrective manifest
/// must not abort the manifest chunk or starve an earlier `Flush` whose packs are ready to publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failing_later_corrective_manifest_does_not_starve_earlier_flush() {
    let cluster = Cluster::new();
    let blob_1 = noise(0x4323_01, 2048);
    let blob_2 = noise(0x4323_02, 2048);
    let blob_b = noise(0x4323_03, 2048);
    let writer = cluster.node(
        "writer",
        Settings { flush: NEVER, manifest_every: Duration::from_millis(50), ..settings() },
        false,
    );

    // Put blob_1, hold pack 1's upload PUT, and start `flush1` (`packs == 1`).
    writer.put(&[&blob_1]).await;
    let p1_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let p1_held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/packs/",
        1,
        Act::Hold(Arc::clone(&p1_gate), Arc::clone(&p1_held)),
    );
    let flush1 = tokio::spawn({
        let cas = Arc::clone(&writer.cas);
        async move { cas.flush().await }
    });
    tokio::time::timeout(Duration::from_secs(5), p1_held.notified())
        .await
        .expect("pack 1 upload must be in flight");

    // Hold the first manifest PUT (which will be for pack 2), then seal pack 2 so it uploads and
    // enters `write_manifests` while pack 1 is still held.
    let m_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let m_held = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::Put,
        "_cas/index/",
        1,
        Act::Hold(Arc::clone(&m_gate), Arc::clone(&m_held)),
    );
    writer.put(&[&blob_2]).await;
    writer.cas.writer.seal().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), m_held.notified())
        .await
        .expect("pack 2 must reach batched manifest PUT");
    let key2: Arc<str> = Arc::from(cluster.keys("_cas/packs/").await.pop().unwrap());

    // Replace `key2` while its manifest PUT is in flight AND inject persistent `HEAD(key2)`
    // failures so the queued corrective manifest for `key2` (`seq == 2`) fails every read.
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    cluster.raw.put(&key2, pack_b.into(), PutMode::Overwrite).await.unwrap();
    let q_gen = writer.cas.quarantine_gen();
    assert!(writer.cas.replace_pack_entries_if_current(&key2, &table_b, q_gen));
    cluster.objects.rule(Op::Head, &key2, 100, Act::Fail);

    // Release pack 2's manifest PUT (queuing failing `corrective_for(key2, seq=2)`), then release
    // pack 1 (`seq=1`): `flush1` MUST complete promptly despite `HEAD(key2)` failing persistently.
    m_gate.add_permits(1);
    p1_gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), flush1)
        .await
        .expect("earlier flush1 must not starve behind failing later corrective manifest (#4323)")
        .unwrap()
        .unwrap();
}

/// Review 595 #3761: upgrading a formatted bucket whose `.origin` marker used the legacy endpoint
/// format must preserve existing dirty `.pack` and `.up` files and atomically upgrade `.origin`,
/// whereas an unformatted bucket with a mismatched `.origin` still refuses dirty `.pack` files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn formatted_bucket_legacy_origin_upgrade_preserves_dirty_packs() {
    let cluster = Cluster::new();
    let formatted_bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
    bucket_cell::identity::format(&*formatted_bucket, &bucket_cell::identity::Details::default())
        .await
        .unwrap();

    let (current_origin, legacy_origin) = resolve_bucket_origins(
        &formatted_bucket,
        "s3://upgrade-bucket",
        "https://new-endpoint.example",
        "https://legacy-endpoint.example",
    )
    .await
    .unwrap();
    assert!(legacy_origin.is_some(), "formatted bucket must emit legacy origin for upgrade");

    // Seed a directory with a dirty `.pack` written under the legacy origin marker.
    let dir = cluster.dir.path().join("upgrade-node");
    std::fs::create_dir_all(&dir).unwrap();
    let cas_dir = dir.join("cas");
    let disk = local_cell::upload::blocking(|| HostDisk::of_on(&cluster.host, &dir)).unwrap();
    let legacy_str = legacy_origin.as_deref().unwrap();
    let runtime = crate::run::Runtime::current();
    local_cell::upload::blocking(|| {
        let (cas, _tasks) = Cas::open(
            Arc::new(FakeMesh { me: String::new(), shared: Arc::clone(&cluster.shared) }),
            settings(),
            Arc::clone(&formatted_bucket),
            legacy_str,
            None,
            &cas_dir,
            Arc::clone(&disk),
            runtime.clone(),
        )
        .unwrap();
        let blob = noise(1105, 4096);
        let rec = format::Record::of(format::sha256(&blob), &blob, 0);
        let packed = store::packed_bytes(std::slice::from_ref(&rec));
        let res = cas.store.admit(packed).unwrap();
        let _pack = cas.store.pack_of(&[rec], res.total()).unwrap();
        let _ = res.commit();
    });

    // Reopening with `(current_origin, legacy_origin)` must preserve the dirty pack and rewrite
    // `.origin` to the canonical new marker.
    local_cell::upload::blocking(|| {
        let (reopened, _tasks) = Cas::open(
            Arc::new(FakeMesh { me: String::new(), shared: Arc::clone(&cluster.shared) }),
            settings(),
            Arc::clone(&formatted_bucket),
            &current_origin,
            legacy_origin.as_deref(),
            &cas_dir,
            Arc::clone(&disk),
            runtime.clone(),
        )
        .unwrap();
        assert!(
            reopened.store.dirty() > 0,
            "dirty pack must be preserved across legacy .origin upgrade"
        );
    });

    // Reopening again with `legacy_origin = None` succeeds because `.origin` was atomically
    // upgraded on disk.
    local_cell::upload::blocking(|| {
        let (upgraded, _tasks) = Cas::open(
            Arc::new(FakeMesh { me: String::new(), shared: Arc::clone(&cluster.shared) }),
            settings(),
            Arc::clone(&formatted_bucket),
            &current_origin,
            None,
            &cas_dir,
            Arc::clone(&disk),
            runtime.clone(),
        )
        .unwrap();
        assert!(upgraded.store.dirty() > 0);
    });

    // Contrast: an unformatted bucket NEVER produces a legacy origin and MUST still refuse dirty
    // packs if the endpoint changed OR if the `.origin` marker came from the pre-v2 encoding
    // (review 605 #3827: path-style custom endpoint `E` vs virtual-host `E`).
    let unformatted = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
    let (unfmt_cur, unfmt_legacy) = resolve_bucket_origins(
        &unformatted,
        "s3://unformatted-bucket",
        "https://ep.example",
        "https://ep.example",
    )
    .await
    .unwrap();
    assert!(unfmt_legacy.is_none(), "unformatted bucket must not allow legacy-origin upgrade");
    let pre_v2_unfmt_dir = cluster.dir.path().join("pre-v2-unfmt");
    std::fs::create_dir_all(&pre_v2_unfmt_dir).unwrap();
    let pre_v2_cas_dir = pre_v2_unfmt_dir.join("cas");
    let pre_v2_disk =
        local_cell::upload::blocking(|| HostDisk::of_on(&cluster.host, &pre_v2_unfmt_dir)).unwrap();
    local_cell::upload::blocking(|| {
        let (cas, _tasks) = Cas::open(
            Arc::new(FakeMesh { me: String::new(), shared: Arc::clone(&cluster.shared) }),
            settings(),
            Arc::clone(&unformatted),
            "unformatted\nurl:s3://unformatted-bucket\nendpoint:https://ep.example",
            None,
            &pre_v2_cas_dir,
            Arc::clone(&pre_v2_disk),
            runtime.clone(),
        )
        .unwrap();
        let blob = noise(1106, 4096);
        let rec = format::Record::of(format::sha256(&blob), &blob, 0);
        let packed = store::packed_bytes(std::slice::from_ref(&rec));
        let res = cas.store.admit(packed).unwrap();
        let _pack = cas.store.pack_of(&[rec], res.total()).unwrap();
        let _ = res.commit();
    });
    let err = local_cell::upload::blocking(|| {
        Cas::open(
            Arc::new(FakeMesh { me: String::new(), shared: Arc::clone(&cluster.shared) }),
            settings(),
            Arc::clone(&unformatted),
            &unfmt_cur,
            unfmt_legacy.as_deref(),
            &pre_v2_cas_dir,
            pre_v2_disk,
            runtime.clone(),
        )
    })
    .err()
    .expect("unformatted v2 origin must refuse ambiguous pre-v2 .origin with dirty packs");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // Review 612 #3862: unformatted non-cloud (`file://`) buckets have an empty, unchanged
    // endpoint and must preserve their pre-upgrade `.origin` encoding so upgrades keep dirty packs
    // and legacy `.up` files intact.
    let (file_cur, file_legacy) =
        resolve_bucket_origins(&unformatted, "file:///tmp/bkt", "", "").await.unwrap();
    assert!(file_legacy.is_none());
    assert_eq!(file_cur, "unformatted\nurl:file:///tmp/bkt\nendpoint:");
}

/// Review 612 #3859: a small put that assumed sharing the open pack's trailer (`trailer_bytes == 0`)
/// and rolls over onto a fresh pack after `seal()` must reserve the extra trailer and run
/// `evict_for_write_blocking` without deadlocking on `store.packs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollover_trailer_eviction_does_not_deadlock_writer() {
    let cluster = Cluster::new();
    let node = cluster.node(
        "writer",
        Settings {
            disk_bytes: 1 << 20,
            pack_bytes: 1 << 20,
            large_blob_bytes: 1 << 20,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    // Open an active `Kind::Own` pack so `open_own_trailer_held == true`.
    let first = noise(1120, 512);
    node.put(&[&first]).await;

    // Reserve a small append while the open pack is active (`trailer_bytes == 0`).
    let second = noise(1121, 512);
    let rec = format::Record::of(format::sha256(&second), &second, 0);
    let rec_bytes = store::records_disk_bytes(std::slice::from_ref(&rec));
    let reservation =
        node.cas.store.admit_for_open(rec_bytes, 1, node.cas.settings.pack_bytes).unwrap();
    let permit = node.cas.writer.try_reserve_memory(4096).unwrap();

    // Seal the open pack BEFORE the queued append runs, forcing `append_own_chunk` onto the
    // `needs_trailer && queued_trailers < format::TRAILER` rollover path.
    node.cas.writer.seal().await.unwrap();
    let placed = tokio::time::timeout(
        Duration::from_secs(5),
        node.cas.writer.append_with_permit(vec![rec], reservation, permit),
    )
    .await
    .expect("rollover trailer reservation must not deadlock store.packs")
    .unwrap();
    assert_eq!(placed.len(), 1);
}

/// Review 612 #3860: an existing bucket manifest whose table lists a replacement pack at the same
/// key as a recovered local `.up` pack must NOT mark the stale local `.up` pack verified; instead
/// it discards the stale local `.up` pack so evicted-index lookups cannot resurrect false remote
/// coordinates for the old digest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manifest_for_replacement_pack_discards_stale_local_up() {
    let cluster = Cluster::new();
    let blob_a = noise(1130, 2048);
    let blob_b = noise(1131, 2048);

    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob_a]).await;
    assert!(
        eventually(|| writer1.cas.store.dirty() == 0).await
            && !cluster.keys("_cas/packs/").await.is_empty()
    );
    let key: Arc<str> = Arc::from(cluster.keys("_cas/packs/").await.pop().unwrap());
    drop(writer1);

    // Replace `key` in the bucket with a pack containing `blob_b` AND publish a manifest for `blob_b`.
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();
    let today = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );
    let mkey = format!("_cas/index/{today}/0000000000000001-0000000000000001.idx");
    let mbytes =
        format::encode_manifest(&[format::Listed { key: Arc::clone(&key), table: table_b }]);
    cluster.raw.put(&mkey, mbytes.into(), PutMode::Create).await.unwrap();

    // Leave local `.up` containing `blob_a` on disk.
    let mut up_path = None;
    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            let up = path.with_extension("up");
            std::fs::rename(&path, &up).unwrap();
            up_path = Some(up);
        }
    }
    let up_path = up_path.expect("expected one .up file");

    let writer2 = cluster.node(
        "writer",
        Settings {
            index_entries: 1,
            memory_bytes: 0,
            flush: NEVER,
            manifest_every: NEVER,
            ..settings()
        },
        false,
    );
    writer2.cas.indexed().await;
    assert!(
        !up_path.exists(),
        "stale local .up pack mismatched with manifest must be discarded on startup"
    );
    assert_eq!(
        writer2.cas.find_missing(&[digest(&blob_a)], true).await.unwrap(),
        vec![digest(&blob_a)],
        "stale local blob_a must be reported missing"
    );
    assert_eq!(writer2.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));
}

/// Board 16454 (review 732 #4477): startup `reconcile_unverified_up` encountering a corrupt remote
/// pack must retire it as corrupt (preserving repair eligibility and honoring `q_gen`) rather than
/// `NOT_FOUND`, so repairing the pack before bootstrap's first pack listing makes its blobs
/// discoverable and readable on subsequent polls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconcile_unverified_up_corrupt_pack_remains_repairable_before_first_listing() {
    let cluster = Cluster::new();
    let blob_a = noise(1645401, 2048);
    let blob_b = noise(1645402, 2048);

    let writer1 = cluster.node(
        "writer",
        Settings { flush: Duration::from_millis(20), manifest_every: NEVER, ..settings() },
        false,
    );
    let cas_dir = writer1.dir.join("cas");
    writer1.put(&[&blob_a]).await;
    assert!(
        eventually(|| writer1.cas.store.dirty() == 0).await
            && !cluster.keys("_cas/packs/").await.is_empty()
    );
    let key: Arc<str> = Arc::from(cluster.keys("_cas/packs/").await.pop().unwrap());
    drop(writer1);

    // Leave local `.up` on disk and corrupt the remote pack in place (no manifest exists).
    let mut up_path = None;
    for entry in std::fs::read_dir(&cas_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            let up = path.with_extension("up");
            std::fs::rename(&path, &up).unwrap();
            up_path = Some(up);
        }
    }
    let up_path = up_path.expect("expected one .up file");
    cluster.raw.put(&key, vec![0xFF; 64].into(), PutMode::Overwrite).await.unwrap();

    // Pause bootstrap's first pack listing (`_cas/packs/`) right after `reconcile_unverified_up`
    // retires the corrupt pack, then repair the object in place before releasing the listing.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let listed = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(
        Op::List,
        "_cas/packs",
        1,
        Act::Hold(Arc::clone(&gate), Arc::clone(&listed)),
    );

    let writer2 = cluster.node(
        "writer",
        Settings { memory_bytes: 0, flush: NEVER, manifest_every: NEVER, ..settings() },
        false,
    );
    listed.notified().await;
    assert!(!up_path.exists(), "corrupt recovered .up pack must be discarded on startup");
    assert!(writer2.cas.is_pack_retired(&key), "corrupt remote pack must be retired");

    // Repair `key` in place with a valid pack containing `blob_b` before releasing the first list.
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();
    gate.add_permits(1);

    writer2.cas.indexed().await;
    assert_eq!(
        writer2.get(&blob_b).await.as_deref(),
        Ok(&blob_b[..]),
        "board 16454: pack repaired after startup .up corruption retirement must be discovered and readable"
    );
}

/// Board 16455 (review 732 #4478): if a pack is overwritten in place with a same-sized replacement
/// B between `LIST` (seeing version A) and the suffix range read (reading B), discovery must NOT
/// certify B's table fingerprint under A's version hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_unlisted_packs_does_not_certify_replacement_under_listed_version() {
    let cluster = Cluster::new();
    let blob_a = noise(1645501, 2048);
    let blob_b = noise(1645502, 2048);

    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let mut pack_a = rec_a.encode();
    let table_a = Table { entries: vec![(rec_a.sha, rec_a.stored_at(0))] };
    pack_a.extend_from_slice(&table_a.encode(pack_a.len() as u64));

    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    let fp_b = remote::table_fingerprint(&table_b);
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));
    assert_eq!(pack_a.len(), pack_b.len(), "test packs must have identical byte length");

    let today = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000000001.pack"));
    cluster.raw.put(&key, pack_a.into(), PutMode::Create).await.unwrap();
    let meta_a = cluster.raw.head(&key).await.unwrap();
    let mh_a = remote::meta_version_hash(&meta_a).expect("InMemory bucket must supply ETag");

    // Pause the very first suffix GET on `key` (after `LIST` already saw version A) and overwrite
    // `key` with same-sized `pack_b` before letting the suffix read proceed.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let reading = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(Op::Get, &key, 1, Act::Hold(Arc::clone(&gate), Arc::clone(&reading)));

    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    reading.notified().await;
    cluster.raw.put(&key, pack_b.into(), PutMode::Overwrite).await.unwrap();
    let meta_b = cluster.raw.head(&key).await.unwrap();
    let mh_b = remote::meta_version_hash(&meta_b).expect("InMemory bucket must supply ETag");
    assert_ne!(mh_a, mh_b, "replacement pack must carry a distinct object version hash");
    gate.add_permits(1);

    reader.cas.indexed().await;
    assert!(
        !reader.cas.refresher.is_pack_certified_at(&key, fp_b, mh_a),
        "board 16455: replacement B's table fingerprint must NEVER be certified under listed version A's hash"
    );
    assert!(
        reader.cas.refresher.is_pack_certified_at(&key, fp_b, mh_b),
        "board 16455: replacement B's table fingerprint should be certified under its verified version B hash"
    );
    assert_eq!(reader.get(&blob_b).await.as_deref(), Ok(&blob_b[..]));

    // Review 765 Finding #1 & review 769 #4618: `meta_version_hash` must ignore sub-second
    // `modified` differences between S3 LIST (ms) and HEAD/GET (whole-second HTTP-date), and
    // optional `x-amz-version-id` omitted by S3 ListObjectsV2 when ETag is present.
    let mut meta_list = meta_b.clone();
    meta_list.modified = 1_700_000_000_456;
    meta_list.version.version = None;
    let mut meta_head = meta_b.clone();
    meta_head.modified = 1_700_000_000_000;
    meta_head.version.version = Some("s3-version-id-1".to_owned());
    assert_eq!(
        remote::meta_version_hash(&meta_list),
        remote::meta_version_hash(&meta_head),
        "review 765/769: LIST (ms, no versionId) and HEAD/GET (whole-s, with versionId) must hash identically"
    );
}

/// Review 769 #4618: on versioned S3 (`ListObjectsV2` omits `version`, while `HEAD`/`GET` return
/// `x-amz-version-id`), discovering an unchanged pack must certify it directly without taking the
/// `VersionChanged` quarantine path, and subsequent polls must not re-read or re-quarantine it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn versioned_s3_list_without_version_id_does_not_quarantine_pack() {
    let cluster = Cluster::new();
    let blob = noise(7694618, 2048);
    let rec = format::Record::of(format::sha256(&blob), &blob, 0);
    let mut pack = rec.encode();
    let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
    let fp = remote::table_fingerprint(&table);
    pack.extend_from_slice(&table.encode(pack.len() as u64));

    let today = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004618.pack"));
    cluster.raw.put(&key, pack.into(), PutMode::Create).await.unwrap();
    cluster.objects.set_get_version(&key, "s3-ver-4618");

    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    reader.cas.indexed().await;
    assert_eq!(
        reader.cas.quarantine_gen(),
        0,
        "review 769 #4618: unchanged versioned S3 pack must NOT trigger quarantine_pack"
    );
    let meta = cluster.raw.head(&key).await.unwrap();
    let mh = remote::meta_version_hash(&meta).expect("ETag present");
    assert!(
        reader.cas.refresher.is_pack_certified_at(&key, fp, mh),
        "review 769 #4618: unchanged versioned S3 pack must be certified"
    );

    // Subsequent poll must perform zero extra quarantines and keep the blob readable.
    reader.cas.refresher.refresh_packs().await.unwrap();
    assert_eq!(
        reader.cas.quarantine_gen(),
        0,
        "review 769 #4618: subsequent poll of unchanged versioned S3 pack must not quarantine"
    );
    assert_eq!(reader.get(&blob).await.as_deref(), Ok(&blob[..]));
}

/// Review 769 #4620 & review 776 #4634: an indexed pack deleted from the bucket whose absence is
/// observed by a payload GET (`404 NotFound` -> `retire_pack_and_coord_if_current`) and then
/// restored with identical bytes (same size and exact same ETag) must be unretired and readable on
/// the next pack poll / `GetBlob`, BOTH for a pack in today's prefix and for a historical pack at
/// least two days old outside the recent polling window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_404_then_same_etag_restore_becomes_readable_on_next_poll() {
    let cluster = Cluster::new();
    let blob = noise(7694620, 2048);
    let rec = format::Record::of(format::sha256(&blob), &blob, 0);
    let mut pack = rec.encode();
    let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
    pack.extend_from_slice(&table.encode(pack.len() as u64));

    let old_blob = noise(7764634, 2048);
    let old_rec = format::Record::of(format::sha256(&old_blob), &old_blob, 0);
    let mut old_pack = old_rec.encode();
    let old_table = Table { entries: vec![(old_rec.sha, old_rec.stored_at(0))] };
    old_pack.extend_from_slice(&old_table.encode(old_pack.len() as u64));

    let now_ms =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64;
    let today = format::date(now_ms);
    let three_days_ago = format::date(now_ms.saturating_sub(3 * 86_400_000));
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000004620.pack"));
    let old_key: Arc<str> =
        Arc::from(format!("_cas/packs/{three_days_ago}/00000000000000000000000000004634.pack"));
    cluster.objects.pin_etag(&key, "\"same-content-md5-4620\"");
    cluster.objects.pin_etag(&old_key, "\"same-content-md5-4634\"");
    cluster.raw.put(&key, pack.clone().into(), PutMode::Create).await.unwrap();
    cluster.raw.put(&old_key, old_pack.clone().into(), PutMode::Create).await.unwrap();

    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    reader.cas.indexed().await;
    // Verify both packs were indexed at startup without warming the local disk cache, so the
    // subsequent `get()` after bucket deletion deterministically hits `404` on the bucket.
    assert_eq!(
        reader.entry(&blob).and_then(|e| e.remote.map(|r| r.key)),
        Some(Arc::clone(&key)),
        "today's pack must be indexed at startup"
    );
    assert_eq!(
        reader.entry(&old_blob).and_then(|e| e.remote.map(|r| r.key)),
        Some(Arc::clone(&old_key)),
        "historical pack must be indexed at startup"
    );

    // 1. Today's pack: delete, observe payload `404` (`retire_pack_and_coord_if_current`), restore
    //    identical bytes (same size + exact same pinned ETag), and verify next poll unretires it.
    cluster.raw.delete(&key).await.unwrap();
    assert_eq!(reader.get(&blob).await, Err(tonic::Code::NotFound));
    assert!(reader.cas.is_pack_retired(&key), "404 payload GET must retire today's pack");
    cluster.raw.put(&key, pack.into(), PutMode::Create).await.unwrap();
    reader.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        !reader.cas.is_pack_retired(&key),
        "review 769 #4620: same-ETag restored pack after payload 404 must be unretired"
    );
    assert_eq!(
        reader.get(&blob).await.as_deref(),
        Ok(&blob[..]),
        "review 769 #4620: same-ETag restored pack blobs must be readable after next poll"
    );

    // 2. Historical pack (3 days old, outside today/yesterday listing window): delete, observe
    //    payload `404`, restore identical bytes (same size + exact same ETag), and verify a
    //    subsequent `GetBlob` unretires and reads it without needing bootstrap (review 776 #4634).
    cluster.raw.delete(&old_key).await.unwrap();
    assert_eq!(reader.get(&old_blob).await, Err(tonic::Code::NotFound));
    assert!(reader.cas.is_pack_retired(&old_key), "404 payload GET must retire historical pack");
    cluster.raw.put(&old_key, old_pack.into(), PutMode::Create).await.unwrap();
    assert_eq!(
        reader.get(&old_blob).await.as_deref(),
        Ok(&old_blob[..]),
        "review 776 #4634: restored historical pack must be unretired and readable on GetBlob"
    );
    assert!(
        !reader.cas.is_pack_retired(&old_key),
        "review 776 #4634: restored historical pack must no longer be retired"
    );
}

/// Board 16551 (review 781 #4657, review 787 #4686/#4688): historical `404 NotFound`-retired pack
/// HEAD probes in `poll_recent_packs` must be strictly bounded per refresh (<= 32 probes) so
/// thousands of deleted historical packs never starve foreground `GetBlob`, transient probe errors
/// on a requested pack must return `UNAVAILABLE` rather than `NOT_FOUND`, and a sibling digest in
/// the same pack must prioritize and recover the restored pack on the very first call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn historical_404_probes_are_bounded_and_prioritize_requested_digest() {
    let cluster = Cluster::new();
    let blob_a = noise(1655101, 2048);
    let blob_b = noise(1655102, 2048);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack = rec_a.encode();
    let off_b = pack.len() as u64;
    pack.extend_from_slice(&rec_b.encode());
    let table = Table {
        entries: vec![(rec_a.sha, rec_a.stored_at(0)), (rec_b.sha, rec_b.stored_at(off_b))],
    };
    pack.extend_from_slice(&table.encode(pack.len() as u64));

    let now_ms =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64;
    let three_days_ago = format::date(now_ms.saturating_sub(3 * 86_400_000));
    // Place the target pack lexicographically AFTER 100 unrelated retired historical packs (`ff...`),
    // strictly beyond 3 full 32-key round-robin passes so only prioritization can reach it on call 1.
    let target_key: Arc<str> =
        Arc::from(format!("_cas/packs/{three_days_ago}/ffffffffffffffffffffffffffffffff.pack"));
    cluster.objects.pin_etag(&target_key, "\"same-etag-16551\"");
    cluster.raw.put(&target_key, pack.clone().into(), PutMode::Create).await.unwrap();

    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    reader.cas.indexed().await;
    assert_eq!(
        reader.entry(&blob_a).and_then(|e| e.remote.map(|r| r.key)),
        Some(Arc::clone(&target_key))
    );
    assert_eq!(
        reader.entry(&blob_b).and_then(|e| e.remote.map(|r| r.key)),
        Some(Arc::clone(&target_key))
    );

    // Retire 100 unrelated deleted historical packs (`0000...0000` .. `0000...0063`).
    for i in 0u64..100 {
        let dead_key: Arc<str> = Arc::from(format!("_cas/packs/{three_days_ago}/{i:032x}.pack"));
        reader.cas.retire_pack(&dead_key);
    }

    // 1. A single `refresh_packs()` must issue at most 32 HEAD probes (NOT all 100).
    let heads_before = cluster.objects.head_count.load(Ordering::Relaxed);
    reader.cas.refresher.refresh_packs().await.unwrap();
    let heads_after = cluster.objects.head_count.load(Ordering::Relaxed);
    let delta = heads_after - heads_before;
    assert!(
        delta <= 32,
        "board 16551: single refresh_packs() issued {delta} HEAD probes across 100 retired historical packs (expected <= 32)"
    );

    // 2. Delete `target_key`, observe payload 404 via `blob_a` (so `blob_a` gets `entry.retired`
    //    while sibling `blob_b` retains `entry.remote`), then restore identical bytes at
    //    `target_key`.
    cluster.raw.delete(&target_key).await.unwrap();
    assert_eq!(reader.get(&blob_a).await, Err(tonic::Code::NotFound));
    assert!(reader.cas.is_pack_retired(&target_key));
    cluster.raw.put(&target_key, pack.into(), PutMode::Create).await.unwrap();

    // 3. Review 787 #4686: if the prioritized HEAD probe fails transiently (503), requesting
    //    sibling `blob_b` must return `UNAVAILABLE` (never false `NOT_FOUND`).
    cluster.objects.rule(Op::Head, &target_key, 1, Act::Fail);
    assert_eq!(
        reader.get(&blob_b).await,
        Err(tonic::Code::Unavailable),
        "review 787 #4686: transient HEAD failure on prioritized retired pack must return UNAVAILABLE"
    );
    assert!(reader.cas.is_pack_retired(&target_key));

    // 4. Review 787 #4688: once the transient fault clears, a single `GetBlob` for sibling `blob_b`
    //    must prioritize `target_key` behind 100 dead packs and recover it immediately within <= 32
    //    HEAD probes.
    let heads_before = cluster.objects.head_count.load(Ordering::Relaxed);
    assert_eq!(
        reader.get(&blob_b).await.as_deref(),
        Ok(&blob_b[..]),
        "board 16551 / review 787 #4688: sibling GetBlob must prioritize and recover restored historical pack behind 100 dead packs"
    );
    let delta = cluster.objects.head_count.load(Ordering::Relaxed) - heads_before;
    assert!(delta <= 33, "expected bounded HEAD probes plus verification HEAD, got {delta}");
    assert!(!reader.cas.is_pack_retired(&target_key));

    // 5. Review 799 #4757: `FindMissingBlobs` over 33 digests from distinct 404-retired historical
    //    packs (> 32 single-pass probe budget) must make forward progress across passes and report
    //    all 33 missing cleanly instead of looping on `UNAVAILABLE`.
    let mut thirty_three_digests = Vec::with_capacity(33);
    for i in 0u64..33 {
        let b = noise(1655150 + i, 512);
        let d = digest(&b);
        let key: Arc<str> =
            Arc::from(format!("_cas/packs/{three_days_ago}/{:032x}.pack", 1000 + i));
        let rec = format::Record::of(d.sha, &b, 0);
        // Install an indexed coordinate pointing at the historical pack key, then retire it.
        reader.cas.learn_remote(d.sha, Remote { key: Arc::clone(&key), stored: rec.stored_at(0) });
        reader.cas.retire_pack(&key);
        thirty_three_digests.push(d);
    }
    let missing = reader.cas.find_missing(&thirty_three_digests, false).await.expect(
        "review 799 #4757: FindMissingBlobs over 33 retired historical packs must complete",
    );
    assert_eq!(missing.len(), 33);
}

/// Board 16481: when a blob exists in two packs (one corrupt, one intact) and `entry.remote`
/// points at the corrupt pack with zero index evictions, `GetBlob` must retire the corrupt
/// coordinate and fail over to the intact pack instead of returning `NOT_FOUND`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_pack_coordinate_fails_over_to_intact_duplicate_pack() {
    let cluster = Cluster::new();
    let blob = noise(1648101, 4096);
    let rec = format::Record::of(format::sha256(&blob), &blob, 0);
    let mut intact_pack = rec.encode();
    let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
    intact_pack.extend_from_slice(&table.encode(intact_pack.len() as u64));

    let mut corrupt_pack = intact_pack.clone();
    corrupt_pack[100] ^= 0x55; // Corrupt payload CRC while keeping suffix table intact.

    let now_ms =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64;
    let today = format::date(now_ms);
    let intact_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000016481.pack"));
    let corrupt_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/fffffffffffffffffffffffffff16481.pack"));
    cluster.raw.put(&intact_key, intact_pack.into(), PutMode::Create).await.unwrap();
    cluster.raw.put(&corrupt_key, corrupt_pack.into(), PutMode::Create).await.unwrap();

    let fresh = cluster.node("fresh", Settings { memory_bytes: 0, ..settings() }, false);
    fresh.cas.indexed().await;
    // Deterministically point `entry.remote` at `corrupt_key` (with zero index evictions).
    fresh
        .cas
        .learn_remote(rec.sha, Remote { key: Arc::clone(&corrupt_key), stored: rec.stored_at(0) });
    assert!(!fresh.cas.index_has_evictions());
    assert_eq!(
        fresh.entry(&blob).and_then(|e| e.remote.map(|r| r.key)),
        Some(Arc::clone(&corrupt_key))
    );

    // Single `GetBlob` must retire `corrupt_key`, fail over to `intact_key`, and return `blob`.
    assert_eq!(
        fresh.get(&blob).await.as_deref(),
        Ok(&blob[..]),
        "board 16481: GetBlob must fail over from corrupt pack coordinate to intact duplicate pack"
    );
    assert_eq!(
        fresh.entry(&blob).and_then(|e| e.remote.map(|r| r.key)),
        Some(Arc::clone(&intact_key)),
        "board 16481: index must be updated to the intact duplicate pack"
    );
}

/// Board 16481 / review 787 #4689: if the first `GetBlob` retires a corrupt coordinate and then
/// encounters a transient error during alternate-pack `lookup_evicted` discovery, a subsequent
/// retry (with zero index evictions and an empty per-call `failed_coords`) must still resume
/// `lookup_evicted` and recover the blob from the intact duplicate pack instead of returning
/// `NOT_FOUND`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_pack_coordinate_failover_resumes_after_transient_discovery_error() {
    let cluster = Cluster::new();
    let blob = noise(1648102, 4096);
    let rec = format::Record::of(format::sha256(&blob), &blob, 0);
    let mut intact_pack = rec.encode();
    let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
    intact_pack.extend_from_slice(&table.encode(intact_pack.len() as u64));

    let mut corrupt_pack = intact_pack.clone();
    corrupt_pack[100] ^= 0x55;

    let now_ms =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64;
    let today = format::date(now_ms);
    let intact_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/0000000000000000000000000004689a.pack"));
    let corrupt_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/fffffffffffffffffffffffffff4689b.pack"));
    cluster.raw.put(&intact_key, intact_pack.into(), PutMode::Create).await.unwrap();
    cluster.raw.put(&corrupt_key, corrupt_pack.into(), PutMode::Create).await.unwrap();

    let fresh = cluster.node("fresh", Settings { memory_bytes: 0, ..settings() }, false);
    fresh.cas.indexed().await;
    fresh
        .cas
        .learn_remote(rec.sha, Remote { key: Arc::clone(&corrupt_key), stored: rec.stored_at(0) });
    assert!(!fresh.cas.index_has_evictions());

    // Fail the suffix GET on `intact_key` once so Request 1 retires `corrupt_key` and returns
    // `UNAVAILABLE` during `lookup_evicted` without finding `intact_key`.
    cluster.objects.rule(Op::Get, &intact_key, 1, Act::Fail);
    assert_eq!(
        fresh.get(&blob).await,
        Err(tonic::Code::Unavailable),
        "review 787 #4689: Request 1 must retire corrupt_key and return UNAVAILABLE on transient discovery error"
    );
    assert!(
        fresh.entry(&blob).and_then(|e| e.remote).is_none(),
        "corrupt_key must already be retired after Request 1"
    );
    assert!(!fresh.cas.index_has_evictions());

    // Review 790 #4716: a wrong-size lookup for the same SHA (rejected by Bloom) must NOT clear
    // the real digest's `pending_alternate_lookup` marker.
    let wrong_size = Digest { sha: rec.sha, size: blob.len() as u64 + 1 };
    let wrong_res = fresh.cas.get(&[wrong_size], "").await;
    assert_eq!(wrong_res[0].as_ref().unwrap_err().code(), tonic::Code::NotFound);

    // Request 2 starts with no live coordinate and zero index evictions, yet must still resume
    // `lookup_evicted` and recover `blob` from `intact_key`.
    assert_eq!(
        fresh.get(&blob).await.as_deref(),
        Ok(&blob[..]),
        "review 787 #4689: Request 2 must resume duplicate-pack recovery after prior transient failure"
    );
    assert_eq!(
        fresh.entry(&blob).and_then(|e| e.remote.map(|r| r.key)),
        Some(Arc::clone(&intact_key))
    );

    // Review 790 #4715 & Review 799 #4758: quarantining a distinct valid pack (which actually
    // strips `entry.remote` before replacement enumerates `pack_shas`), followed by a mixed `get`
    // where this blob hits the RAM cache while another misses to the bucket, must NOT clear
    // `pending_alternate_lookup` and must still recover `blob` from `intact_key` once RAM cache
    // is absent, with zero index evictions.
    let quarantined_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/eeeeeeeeeeeeeeeeeeeeeeeeeee4689c.pack"));
    let mut quarantined_pack = rec.encode();
    quarantined_pack.extend_from_slice(&table.encode(quarantined_pack.len() as u64));
    cluster.raw.put(&quarantined_key, quarantined_pack.into(), PutMode::Create).await.unwrap();
    fresh.cas.learn_remote(
        rec.sha,
        Remote { key: Arc::clone(&quarantined_key), stored: rec.stored_at(0) },
    );
    assert_eq!(
        fresh.entry(&blob).and_then(|e| e.remote.map(|r| r.key)),
        Some(Arc::clone(&quarantined_key)),
        "precondition: fresh valid pack must be installed before quarantine"
    );
    let q_gen = fresh.cas.quarantine_pack(&quarantined_key);
    assert!(
        fresh.entry(&blob).and_then(|e| e.remote).is_none(),
        "precondition: quarantine_pack must strip entry.remote"
    );
    assert!(fresh.cas.replace_pack_entries_if_current(
        &quarantined_key,
        &Table { entries: Vec::new() },
        q_gen
    ));
    assert!(!fresh.cas.index_has_evictions());
    assert_eq!(
        fresh.get(&blob).await.as_deref(),
        Ok(&blob[..]),
        "review 790 #4715: quarantine_pack + replacement lacking blob must still fail over to intact duplicate pack"
    );
}

/// Board 16446: an unverified manifest learned via `learn_table(..., false)` must NOT bypass
/// live pack verification in `lookup_evicted`, `put_action`/`find_missing(confirm=true)`, or
/// `outputs_known` (review 787 #4690).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unverified_manifest_learn_does_not_bypass_lookup_evicted_verification() {
    let cluster = Cluster::new();
    let blob_a = noise(1644601, 1024);
    let blob_b = noise(1644602, 1024);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);

    // Live bucket pack contains ONLY `blob_a`.
    let mut pack_a = rec_a.encode();
    let table_a = Table { entries: vec![(rec_a.sha, rec_a.stored_at(0))] };
    pack_a.extend_from_slice(&table_a.encode(pack_a.len() as u64));

    // Stale manifest falsely claims `pack_key` contains BOTH `blob_a` and `blob_b`.
    let stale_table = Table {
        entries: vec![(rec_a.sha, rec_a.stored_at(0)), (rec_b.sha, rec_b.stored_at(1024))],
    };
    let stale_fp = remote::table_fingerprint(&stale_table);

    let now_ms =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64;
    let today = format::date(now_ms);
    let pack_key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000016446.pack"));
    let node = cluster.node("node", Settings { memory_bytes: 0, ..settings() }, false);
    node.cas.indexed().await;

    // Upload live `pack_a` (only `blob_a`) AFTER bootstrap so `node.cas.index` holds no prior
    // fingerprint for `pack_key`, then ingest unverified `stale_table` (claiming `blob_a`+`blob_b`).
    cluster.raw.put(&pack_key, pack_a.into(), PutMode::Create).await.unwrap();
    let outcome = node.cas.learn_table(&pack_key, stale_table.clone(), stale_fp, false);
    assert!(
        matches!(outcome, LearnOutcome::Applied),
        "test precondition: unverified manifest table must install into index"
    );
    let entry_b = node.entry(&blob_b).expect("blob_b must be present in index from manifest");
    assert!(entry_b.remote.is_some() && !entry_b.remote_verified);

    // 1. Review 787 #4690: `outputs_known` must NOT treat an unverified manifest-only entry as
    //    placed for waiting action publication.
    let unplaced_b = [format::Output { sha: rec_b.sha, size: blob_b.len() as u64, at: None }];
    assert!(
        node.cas.outputs_known(&unplaced_b)[0].at.is_none(),
        "review 787 #4690: outputs_known must reject unverified manifest-only coordinates"
    );

    // 2. `lookup_evicted` for `blob_b` must NOT trust the unverified manifest entry in `cas.index`
    //    or `evicted_progress`; it must verify against the live pack (which lacks `blob_b`) and
    //    return empty.
    let wanted: HashSet<Digest> = [digest(&blob_b)].into_iter().collect();
    let (found, err) = remote::lookup_evicted(&node.cas, &wanted, &HashSet::new()).await;
    assert_eq!(err, None);
    assert!(
        !found.contains_key(&digest(&blob_b)),
        "board 16446: lookup_evicted must not return unverified manifest coordinate for missing blob_b: {found:?}"
    );

    // 3. Review 787 #4690: `put_action` (via `find_missing_with_remotes(confirm=true)`) must
    //    reject stale manifest-only `blob_b` with `FAILED_PRECONDITION`, while live-verifying and
    //    accepting genuinely present `blob_a` from the same manifest.
    let action_bad = format::sha256(b"action-stale-manifest-16446");
    let err = node
        .cas
        .put_action(action_bad, b"res-bad".to_vec(), &[digest(&blob_b)])
        .await
        .expect_err("review 787 #4690: put_action must refuse stale manifest-only output");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);

    let action_ok = format::sha256(b"action-valid-manifest-16446");
    node.cas
        .put_action(action_ok, b"res-ok".to_vec(), &[digest(&blob_a)])
        .await
        .expect("review 787 #4690: put_action must live-verify and accept genuinely present manifest output");
    assert!(
        node.entry(&blob_a).is_some_and(|e| e.remote_verified),
        "live verification must promote genuinely present manifest output to remote_verified"
    );
}

/// Board 16446 / review 787 #4691: `Store::lookup_local_batch` for a recovered `.up` pack matched
/// only by a manifest (`mark_up_manifested`, never live-verified against the bucket) must preserve
/// `remote_verified == false` instead of promoting it to live-verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_batch_lookup_preserves_unverified_recovered_up_provenance() {
    let cluster = Cluster::new();
    let blob_a = noise(1644611, 1024);
    let blob_b = noise(1644612, 1024);

    // Upload a pack via `writer`, flush so its `.up` file and manifest exist, then DELETE the pack
    // object from the bucket while leaving its `.up` file on local disk and its manifest in the
    // bucket (simulating a missing historical pack whose `.up` and old manifest survive restart).
    let writer = cluster.node("writer", Settings { memory_bytes: 0, ..settings() }, false);
    writer.put(&[&blob_a, &blob_b]).await;
    writer.cas.flush().await.unwrap();
    let pack_key = writer.entry(&blob_a).and_then(|e| e.remote.map(|r| r.key)).unwrap();
    drop(writer);

    cluster.raw.delete(&pack_key).await.unwrap();

    // Restart with `index_entries: 1` so `mark_up_manifested` matches the recovered `.up` pack
    // purely against the surviving manifest (setting `remote_verified == false`) and evicts
    // `blob_a` when `blob_b` is learned.
    let restarted =
        cluster.node("writer", Settings { memory_bytes: 0, index_entries: 1, ..settings() }, false);
    restarted.cas.indexed().await;
    assert!(restarted.cas.index_has_evictions());

    // Read `blob_a` (served from local `.up` via `lookup_local_batch` fallback): it succeeds from
    // local disk, yet MUST NOT promote the unverified bucket coordinate to `remote_verified == true`
    // or mark it placed in `outputs_known`.
    assert_eq!(restarted.get(&blob_a).await.as_deref(), Ok(&blob_a[..]));
    let entry_a = restarted.entry(&blob_a).expect("blob_a placed by lookup_local_batch");
    assert!(
        !entry_a.remote_verified,
        "review 787 #4691: lookup_local_batch must not promote manifest-only recovered .up pack to remote_verified"
    );
    let out_a = [format::Output { sha: digest(&blob_a).sha, size: blob_a.len() as u64, at: None }];
    assert!(
        restarted.cas.outputs_known(&out_a)[0].at.is_none(),
        "review 787 #4691: outputs_known must not treat manifest-only recovered .up pack as durable in bucket"
    );
}

/// Board 16606 (review 807 #4795): an independent `GetBlob` after a pack is restored must not
/// reuse a 404 proof recorded by an earlier partial batch that failed transiently on another pack.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_get_reprobes_restored_pack_after_partial_batch() {
    let cluster = Cluster::new();
    let blob_a = noise(166061, 1024);
    let blob_b = noise(166062, 1024);
    let (pack_a_bytes, table_a) = encode_single_blob_pack(&blob_a);
    let (pack_b_bytes, table_b) = encode_single_blob_pack(&blob_b);
    let key_a: Arc<str> = Arc::from("_cas/packs/20260101/0000000000000000000000000016606a.pack");
    let key_b: Arc<str> = Arc::from("_cas/packs/20260101/0000000000000000000000000016606b.pack");
    cluster.raw.put(&key_a, pack_a_bytes.clone().into(), PutMode::Create).await.unwrap();
    cluster.raw.put(&key_b, pack_b_bytes.clone().into(), PutMode::Create).await.unwrap();

    // Also create 40 unrelated historical retired packs so the round-robin slice can omit `key_a`.
    let mut filler_keys = Vec::new();
    for i in 0..40u32 {
        let filler = noise(1660600 + i as u64, 128);
        let (bytes, _) = encode_single_blob_pack(&filler);
        let key: Arc<str> =
            Arc::from(format!("_cas/packs/20260101/00000000000000000000000000f{i:05x}.pack"));
        cluster.raw.put(&key, bytes.into(), PutMode::Create).await.unwrap();
        filler_keys.push(key);
    }

    let node = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    node.cas.indexed().await;
    let fp_a = remote::table_fingerprint(&table_a);
    let fp_b = remote::table_fingerprint(&table_b);
    node.cas.learn_table(&key_a, table_a, fp_a, true);
    node.cas.learn_table(&key_b, table_b, fp_b, true);

    // Delete packs A, B, and all 40 fillers and retire them as 404.
    cluster.raw.delete(&key_a).await.unwrap();
    cluster.raw.delete(&key_b).await.unwrap();
    for key in &filler_keys {
        cluster.raw.delete(key).await.unwrap();
        let q_gen = node.cas.quarantine_gen();
        node.cas.retire_pack_if_current(key, q_gen);
    }
    assert!(node.get(&blob_a).await.is_err());
    assert!(node.get(&blob_b).await.is_err());

    // Fail HEAD on pack B transiently while pack A returns 404 in a partial batch.
    cluster.objects.rule(Op::Head, &key_b, 1, Act::Fail);
    let batch_err = node
        .cas
        .find_missing(&[digest(&blob_a), digest(&blob_b)], false)
        .await
        .expect_err("partial batch with transient HEAD error on B must return UNAVAILABLE");
    assert_eq!(batch_err.code(), tonic::Code::Unavailable);

    // Now restore pack A under the exact same key and issue an independent singleton `GetBlob(A)`.
    cluster.raw.put(&key_a, pack_a_bytes.into(), PutMode::Create).await.unwrap();
    assert_eq!(
        node.get(&blob_a).await.as_deref(),
        Ok(&blob_a[..]),
        "board 16606: independent GetBlob must reprobe restored pack A instead of reusing earlier batch 404"
    );
}

/// Board 16607 (review 807 #4796, review 826 #4883): `confirm_remote_if_current` must clear
/// `pending_alternate_lookup` atomically under the same lock block as the index update so a
/// concurrent `read_bucket_batch` GET paused after confirmation cannot erase a newer
/// `quarantine_pack` marker when it resumes and prevent duplicate-pack failover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quarantine_marker_survives_concurrent_get_confirmation_and_recovers_duplicate() {
    let cluster = Cluster::new();
    let blob_a = noise(166071, 1024);
    let blob_other = noise(166072, 1024);
    let (pack_a_bytes, table_a) = encode_single_blob_pack(&blob_a);
    let (pack_b_bytes, _table_b) = encode_single_blob_pack(&blob_a);
    let (pack_a_replacement_bytes, table_a_replacement) = encode_single_blob_pack(&blob_other);

    let key_a: Arc<str> = Arc::from("_cas/packs/20260101/0000000000000000000000000016607a.pack");
    let key_b: Arc<str> = Arc::from("_cas/packs/20260101/0000000000000000000000000016607b.pack");
    cluster.raw.put(&key_b, pack_b_bytes.into(), PutMode::Create).await.unwrap();
    cluster.raw.put(&key_a, pack_a_bytes.into(), PutMode::Create).await.unwrap();

    let node =
        cluster.node("reader", Settings { memory_bytes: 0, disk_bytes: 0, ..settings() }, false);
    node.cas.indexed().await;
    // Point index at pack A (pack B holds the intact duplicate on an older day).
    let fp_a = remote::table_fingerprint(&table_a);
    node.cas.learn_table(&key_a, table_a.clone(), fp_a, true);

    // 1. Arm a deterministic pause right after `remote::read` (and `confirm_remote_if_current`)
    //    returns inside `read_bucket_batch`, then issue a real `GetBlob(blob_a)`.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (proceed_tx, proceed_rx) = tokio::sync::oneshot::channel();
    *node.cas.after_bucket_read_pause.lock().unwrap() = Some((entered_tx, proceed_rx));

    let cas_reader = Arc::clone(&node.cas);
    let blob_a_copy = blob_a.clone();
    let reader_task =
        tokio::spawn(async move { cas_reader.get(&[digest(&blob_a_copy)], "").await });

    // Wait until the real GET has executed `confirm_remote_if_current` and paused right where the
    // old post-lock clear in `read_bucket_batch` used to run.
    entered_rx.await.expect("real GET must hit read_bucket_batch pause hook");

    // 2. While the real GET is paused after confirmation, quarantine pack A (setting a newer
    //    `pending_alternate_lookup` marker) and replace pack A with one omitting `blob_a`.
    let q_gen = node.cas.quarantine_pack(&key_a);
    assert!(
        node.cas.needs_alternate_lookup(&digest(&blob_a)),
        "quarantine_pack must set pending_alternate_lookup for stripped digest"
    );
    cluster.raw.delete(&key_a).await.unwrap();
    cluster.raw.put(&key_a, pack_a_replacement_bytes.into(), PutMode::Create).await.unwrap();
    assert!(node.cas.replace_pack_entries_if_current(&key_a, &table_a_replacement, q_gen));

    // 3. Resume the paused real GET and verify it returns `blob_a` WITHOUT erasing the newer
    //    quarantine marker set after its confirmation.
    proceed_tx.send(()).unwrap();
    let first = reader_task.await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].as_deref().ok(), Some(blob_a.as_slice()));
    assert!(
        node.cas.needs_alternate_lookup(&digest(&blob_a)),
        "board 16607: resuming read_bucket_batch must not erase a newer quarantine marker"
    );

    // 4. With zero index evictions and zero local/RAM cache, a subsequent `GetBlob(blob_a)` must
    //    use the surviving quarantine marker to scan and recover `blob_a` from duplicate pack B.
    assert!(!node.cas.index_has_evictions());
    assert_eq!(
        node.get(&blob_a).await.as_deref(),
        Ok(&blob_a[..]),
        "board 16607: GetBlob must recover blob_a from duplicate pack B after quarantine + replacement"
    );
    assert_eq!(
        node.entry(&blob_a).and_then(|e| e.remote).map(|r| r.key),
        Some(key_b),
        "board 16607: recovered digest must point at intact duplicate pack B"
    );
}

/// Board 16453 (review 732 #4476): `PutBlob` must not deduplicate and discard supplied bytes
/// against an unverified manifest-only index entry whose pack does not hold the blob.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_blob_does_not_deduplicate_against_unverified_manifest_entry() {
    let cluster = Cluster::new();
    let blob_a = noise(164531, 1024);
    let blob_b = noise(164532, 1024);
    let (pack_a_bytes, _) = encode_single_blob_pack(&blob_a);
    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let stale_table = format::Table {
        entries: vec![(rec_a.sha, rec_a.stored_at(0)), (rec_b.sha, rec_b.stored_at(1024))],
    };
    let stale_fp = remote::table_fingerprint(&stale_table);
    let pack_key: Arc<str> = Arc::from("_cas/packs/20260101/00000000000000000000000000016453.pack");
    let node = cluster.node("writer", Settings { memory_bytes: 0, ..settings() }, false);
    node.cas.indexed().await;
    // Upload `pack_a` (only `blob_a`) AFTER bootstrap so `node.cas.index` has no prior
    // fingerprint for `pack_key`, then ingest the unverified stale manifest claiming `blob_b`.
    cluster.raw.put(&pack_key, pack_a_bytes.into(), PutMode::Create).await.unwrap();
    node.cas.learn_table(&pack_key, stale_table, stale_fp, false);
    let before = node.entry(&blob_b).expect("unverified manifest entry installed");
    assert!(before.remote.is_some() && !before.remote_verified);

    // Supply `blob_b` via `PutBlob`: must NOT deduplicate on the unverified manifest coordinate.
    let kept_before = node.cas.counts.kept_already.load(Ordering::Relaxed);
    node.put(&[&blob_b]).await;
    assert_eq!(
        node.cas.counts.kept_already.load(Ordering::Relaxed),
        kept_before,
        "board 16453: PutBlob must not deduplicate against unverified manifest-only entry"
    );
    assert!(
        node.entry(&blob_b).is_some_and(|e| e.local.is_some()),
        "board 16453: PutBlob must durably store blob_b locally"
    );

    // Flush and verify a fresh reader recovers `blob_b` from the bucket.
    node.cas.flush().await.unwrap();
    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    assert_eq!(
        reader.get(&blob_b).await.as_deref(),
        Ok(&blob_b[..]),
        "board 16453: flushed blob_b must be readable by a fresh reader"
    );
}

/// Review 765 Finding #3: a pack that disappears (`404`) during discovery (retired as `NOT_FOUND`
/// and recorded as `KnownPack::Absent`) and is later recreated at the same key must be reconciled,
/// unretired, and readable on the next poll.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleted_then_recreated_pack_becomes_readable_on_next_poll() {
    let cluster = Cluster::new();
    let blob_a = noise(7650301, 2048);
    let blob_b = noise(7650302, 2048);

    let rec_a = format::Record::of(format::sha256(&blob_a), &blob_a, 0);
    let mut pack_a = rec_a.encode();
    let table_a = Table { entries: vec![(rec_a.sha, rec_a.stored_at(0))] };
    pack_a.extend_from_slice(&table_a.encode(pack_a.len() as u64));

    let rec_b = format::Record::of(format::sha256(&blob_b), &blob_b, 0);
    let mut pack_b = rec_b.encode();
    let table_b = Table { entries: vec![(rec_b.sha, rec_b.stored_at(0))] };
    pack_b.extend_from_slice(&table_b.encode(pack_b.len() as u64));

    let today = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000007653.pack"));
    cluster.raw.put(&key, pack_a.into(), PutMode::Create).await.unwrap();

    // Pause the suffix GET after LIST sees A, delete A so discovery confirms `404` and records
    // `KnownPack::Absent` + `RetiredPack::NOT_FOUND`.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let reading = Arc::new(tokio::sync::Notify::new());
    cluster.objects.rule(Op::Get, &key, 1, Act::Hold(Arc::clone(&gate), Arc::clone(&reading)));

    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    reading.notified().await;
    cluster.raw.delete(&key).await.unwrap();
    gate.add_permits(1);
    reader.cas.indexed().await;
    assert!(reader.cas.is_pack_retired(&key), "missing pack must be retired");

    // Recreate `key` with `pack_b` and trigger a fresh pack refresh: `pack_b` must be reconciled
    // and readable rather than remaining retired.
    cluster.raw.put(&key, pack_b.into(), PutMode::Create).await.unwrap();
    reader.cas.refresher.refresh_packs().await.unwrap();
    assert!(
        !reader.cas.is_pack_retired(&key),
        "review 765: recreated pack at previously-404 key must be unretired"
    );
    assert_eq!(
        reader.get(&blob_b).await.as_deref(),
        Ok(&blob_b[..]),
        "review 765: recreated pack blobs must be readable after next poll"
    );
}

/// Board 16643 (review 841 #4935): a day listing that skips a `pending_reconcile` pack must NOT
/// certify that pack as absent, so once `pending_reconcile` clears, `GetBlob` reconciles and reads
/// the intact pack instead of returning false `NOT_FOUND`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn day_listing_skipping_pending_reconcile_pack_never_certifies_it_absent() {
    let cluster = Cluster::new();
    let blob = noise(1664301, 2048);
    let rec = format::Record::of(format::sha256(&blob), &blob, 0);
    let mut pack = rec.encode();
    let table = Table { entries: vec![(rec.sha, rec.stored_at(0))] };
    pack.extend_from_slice(&table.encode(pack.len() as u64));

    let today = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );
    let key: Arc<str> =
        Arc::from(format!("_cas/packs/{today}/00000000000000000000000000016643.pack"));
    cluster.raw.put(&key, pack.into(), PutMode::Create).await.unwrap();

    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    reader.cas.indexed().await;
    assert_eq!(reader.get(&blob).await.as_deref(), Ok(&blob[..]));

    // Simulate a `404 NotFound` retirement while `key` is also marked `pending_reconcile` (e.g.
    // recovered `.up` or concurrent reconciliation).
    let q_gen = reader.cas.quarantine_pack(&key);
    assert!(reader.cas.retire_pack_if_current(&key, q_gen));
    reader.cas.pending_reconcile_packs.lock().unwrap().insert(Arc::clone(&key));

    let retired_baseline = reader.cas.refresher.retired_probe_pass();
    reader.cas.refresher.refresh_packs().await.unwrap();

    // Clear `pending_reconcile`: the prior day listing skipped `key` and must NOT have certified
    // it absent.
    reader.cas.clear_pending_reconcile(&key);
    assert!(
        !reader.cas.refresher.was_retired_pack_proved_absent_since(&key, retired_baseline),
        "board 16643: skipped pending-reconcile pack must never be certified absent"
    );
    assert_eq!(
        reader.get(&blob).await.as_deref(),
        Ok(&blob[..]),
        "board 16643: GetBlob must recover intact pack once pending_reconcile clears"
    );
}

/// Review 840 #4934 + board 16643: >32,768 `404`-retired packs under one cleanly listed day prefix
/// must all receive absence proofs without evicting each other from `retired_probe_absent_gen`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn day_listing_proves_over_32k_retired_packs_absent_without_eviction() {
    let cluster = Cluster::new();
    let reader = cluster.node("reader", Settings { memory_bytes: 0, ..settings() }, false);
    reader.cas.indexed().await;

    let today = format::date(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
            as u64,
    );
    let count: usize = 32_769;
    let first_key: Arc<str> = Arc::from(format!("_cas/packs/{today}/{:032x}.pack", 0usize));
    let last_key: Arc<str> = Arc::from(format!("_cas/packs/{today}/{:032x}.pack", count - 1));
    {
        let mut retired = reader.cas.retired_packs.lock().unwrap();
        for i in 0..count {
            let k: Arc<str> = Arc::from(format!("_cas/packs/{today}/{i:032x}.pack"));
            retired.insert(k, RetiredPack::NOT_FOUND);
        }
    }
    reader.cas.not_found_retire_gen.fetch_add(1, Ordering::Release);

    let baseline = reader.cas.refresher.retired_probe_pass();
    // Queue a today-day key as a foreground priority probe too: after the clean day listing proves
    // all keys absent and returns early, the satisfied priority must be drained so subsequent
    // ordinary misses do not bypass the empty-scan cooldown (review 850 #4987).
    reader.cas.refresher.prioritize_retired_probes(vec![Arc::clone(&first_key)]);
    reader.cas.refresher.refresh_packs().await.unwrap();

    assert!(
        reader.cas.refresher.was_retired_pack_proved_absent_since(&first_key, baseline),
        "board 16643 / #4934: first of 32,769 retired packs must retain absence proof"
    );
    assert!(
        reader.cas.refresher.was_retired_pack_proved_absent_since(&last_key, baseline),
        "board 16643 / #4934: last of 32,769 retired packs must retain absence proof"
    );
    assert!(
        !reader.cas.refresher.has_prioritized_retired_probes(),
        "review 850 #4987: satisfied day-listed priority probes must be drained"
    );
}

/// The disk failing as `fault_injection` says, for the CAS's runtime alone: built after the
/// injector, so that its threads are filtered; the test's own thread exempt.
#[cfg(target_os = "linux")]
mod disk {
    use super::*;
    use fault_injection::seccomp::Call;
    use fault_injection::syscalls::{Injector, Rule, Threads};

    /// The calls that rename a file.
    fn renames() -> Vec<Call> {
        let mut calls = vec![Call::any(libc::SYS_renameat), Call::any(libc::SYS_renameat2)];
        #[cfg(target_arch = "x86_64")]
        calls.push(Call::any(libc::SYS_rename));
        calls
    }

    /// The calls that remove a file.
    fn removals() -> Vec<Call> {
        let mut calls = vec![Call::any(libc::SYS_unlinkat)];
        #[cfg(target_arch = "x86_64")]
        calls.push(Call::any(libc::SYS_unlink));
        calls
    }

    fn failing(calls: Vec<Call>) -> Rule {
        Rule::new(calls.into_iter().map(|call| (call, vec![libc::EIO]))).threads(Threads::All)
    }

    /// An injector of the calls of `rules`, and a runtime made after it.
    fn rig(rules: &[&Rule]) -> (Arc<Injector>, tokio::runtime::Runtime) {
        let injector = Injector::install(rules.iter().copied(), fault_injection::seed());
        injector.exempt();
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build();
        (injector, runtime.unwrap())
    }

    /// Finding 3147: the first put into a new pack answers once the pack's name is durable: its
    /// directory synced (an `fsync` of it) before it answers.
    #[test]
    fn a_new_packs_name_is_durable_before_its_puts_answer() {
        let counted = Rule::new([(Call::any(libc::SYS_fsync), vec![libc::EIO])]);
        let (injector, runtime) = rig(&[&counted]);
        runtime.block_on(async {
            let cluster = Cluster::new();
            let node = cluster.node("a", settings(), false);
            let synced = || injector.asked().get(&libc::SYS_fsync).copied().unwrap_or(0);
            let before = synced();
            node.put(&[&noise(1, 1000)]).await;
            assert!(synced() > before, "no directory synced as the pack was made");
        });
    }

    /// Finding 3149: a pack that fails to close fails the flush, and is closed and uploaded by a
    /// later one once the disk answers again.
    #[test]
    fn a_pack_that_fails_to_close_fails_the_flush_until_it_closes() {
        let syncs = Rule::new(
            fault_injection::syscalls::sync_calls().into_iter().map(|call| (call, vec![libc::EIO])),
        );
        let (injector, runtime) = rig(&[&syncs]);
        runtime.block_on(async {
            let cluster = Cluster::new();
            let node = cluster.node("a", settings(), false);
            let blob = noise(1, 1000);
            node.put(&[&blob]).await;
            let window = injector.fault(syncs.clone().under(&node.dir.join("cas")));
            let failed = node.cas.flush().await.unwrap_err();
            assert_eq!(failed.code(), tonic::Code::Unavailable, "{failed:?}");
            assert_eq!(cluster.keys("_cas/packs/").await, Vec::<String>::new());
            assert!(window.end().total() > 0);
            node.flush().await;
            let cold = cluster.node("cold", settings(), false);
            assert_eq!(cold.get(&blob).await.as_deref(), Ok(&blob[..]));
        });
    }

    /// Finding 3169: a pack in the bucket gives back what it was admitted for though its file
    /// fails to be renamed so, which is tried again until it is.
    #[test]
    fn uploaded_packs_are_released_though_renaming_fails() {
        let renaming = failing(renames());
        let (injector, runtime) = rig(&[&renaming]);
        runtime.block_on(async {
            let cluster = Cluster::new();
            let node = cluster.node("a", settings(), false);
            node.put(&[&noise(1, 1000)]).await;
            let (gate, held) = (Arc::new(tokio::sync::Semaphore::new(0)), Arc::default());
            let hold = Act::Hold(Arc::clone(&gate), Arc::clone(&held));
            cluster.objects.rule(Op::Put, "_cas/packs/", 1, hold);
            let cas = Arc::clone(&node.cas);
            let flushing = tokio::spawn(async move { cas.flush().await });
            held.notified().await;
            let window = injector.fault(renaming.clone());
            gate.add_permits(1);
            flushing.await.unwrap().unwrap();
            assert_eq!(node.cas.store.dirty(), 0);
            assert!(node.files().iter().all(|name| name.ends_with(".pack")), "{:?}", node.files());
            assert!(window.end().total() > 0);
            assert!(
                eventually(|| node.files().iter().all(|name| name.ends_with(".up"))).await,
                "{:?}",
                node.files()
            );
        });
    }

    /// Finding 3177 & board 16099 (review 582 #3730): a pack whose file fails to be removed stays
    /// counted, a put that requires unlinking it to stay within `disk_bytes` is refused rather
    /// than exceeding the physical disk cap, and once removal answers again the pack is given back
    /// and new puts succeed.
    #[test]
    fn packs_whose_removal_fails_stay_counted() {
        let removing = failing(removals());
        let (injector, runtime) = rig(&[&removing]);
        runtime.block_on(async {
            let cluster = Cluster::new();
            let tight = Settings { disk_bytes: 1 << 20, large_blob_bytes: 64 << 10, ..settings() };
            let node = cluster.node("a", tight, false);
            let window = injector.fault(removing.clone());
            // First 3 x 256 KiB packs fit within 1 MiB.
            for seed in 0..3 {
                node.put(&[&noise(seed, 256 << 10)]).await;
            }
            node.flush().await;
            assert_eq!(node.files().len(), 3);
            assert!(node.cas.store.bytes() > 3 * (256 << 10), "{}", node.cas.store.bytes());
            // A 4th 256 KiB put requires unlinking an uploaded pack; with unlink failing, it must
            // be refused with RESOURCE_EXHAUSTED and all 3 packs must stay counted on disk.
            let fourth = noise(3, 256 << 10);
            let res = node.cas.put(vec![(digest(&fourth), fourth.clone())]).await;
            assert_eq!(
                res[0].as_ref().unwrap_err().code(),
                tonic::Code::ResourceExhausted,
                "put requiring failed unlink must be refused: {:?}",
                res[0]
            );
            node.cas.evict_soon(0);
            assert!(
                eventually(|| !node.cas.evicting.running.load(Ordering::SeqCst)).await,
                "never done"
            );
            assert_eq!(node.files().len(), 3);
            assert!(node.cas.store.bytes() > 3 * (256 << 10), "{}", node.cas.store.bytes());
            assert!(window.end().total() > 0);
            node.cas.evict_soon(512 << 10);
            assert!(eventually(|| node.cas.store.bytes() <= 512 << 10).await);
            assert!(node.files().len() < 3);
            // Once unlinks work again, the 4th put succeeds cleanly within the 1 MiB cap.
            node.put(&[&fourth]).await;
            assert!(node.cas.store.bytes() <= 1 << 20, "{}", node.cas.store.bytes());
        });
    }

    /// Review 509 finding 3228: packs that fail to close hold no descriptor each: however many,
    /// the CAS holds a few; closed once the disk answers, every blob is in the bucket.
    #[test]
    fn packs_that_fail_to_close_hold_no_descriptors() {
        let renaming = failing(renames());
        let (injector, runtime) = rig(&[&renaming]);
        runtime.block_on(async {
            let descriptors = || std::fs::read_dir("/proc/self/fd").unwrap().count();
            let cluster = Cluster::new();
            let node = cluster.node("a", settings(), false);
            let before = descriptors();
            let window = injector.fault(renaming.clone());
            let blobs: Vec<Vec<u8>> = (0..64).map(|seed| noise(seed, 1000)).collect();
            for blob in &blobs {
                node.put(&[blob]).await;
                let failed = node.cas.flush().await.unwrap_err();
                assert_eq!(failed.code(), tonic::Code::Unavailable, "{failed:?}");
            }
            let held = descriptors();
            assert!(held <= before + 16, "{held} descriptors held, {before} before");
            assert!(window.end().total() > 0);
            node.flush().await;
            let cold = cluster.node("cold", settings(), false);
            for blob in &blobs {
                assert_eq!(cold.get(blob).await.as_deref(), Ok(&blob[..]));
            }
        });
    }

    /// Review 509 finding 3226: a pack given back while its renaming as uploaded fails is renamed
    /// no more: nothing is left to rename, its file gone.
    #[test]
    fn packs_given_back_are_renamed_no_more() {
        let renaming = failing(renames());
        let (injector, runtime) = rig(&[&renaming]);
        runtime.block_on(async {
            let cluster = Cluster::new();
            let node = cluster.node("a", Settings { disk_bytes: 1200, ..settings() }, false);
            node.put(&[&noise(1, 1000)]).await;
            let (gate, held) = hold(&cluster, "_cas/packs/");
            let cas = Arc::clone(&node.cas);
            let flushing = tokio::spawn(async move { cas.flush().await });
            held.notified().await;
            let window = injector.fault(renaming.clone());
            gate.add_permits(1);
            flushing.await.unwrap().unwrap();
            node.cas.evict_soon(0);
            assert!(eventually(|| node.files().is_empty()).await, "{:?}", node.files());
            assert!(window.end().total() > 0);
            assert!(
                eventually(|| !node.cas.store.rename_uploaded()).await,
                "a pack given back renamed again for ever"
            );
        });
    }

    /// Review 509 finding 3236: a blob read from the host's disk while the process is out of
    /// descriptors is read once it has them again: its place there kept.
    #[test]
    fn blobs_read_out_of_descriptors_are_read_again() {
        let opening = Rule::new([(Call::any(libc::SYS_openat), vec![libc::EMFILE])]);
        let (injector, runtime) = rig(&[&opening]);
        runtime.block_on(async {
            let cluster = Cluster::new();
            let node = cluster.node("a", Settings { memory_bytes: 0, ..settings() }, false);
            let blob = noise(1, 1000);
            node.put(&[&blob]).await;
            let (cas, wanted) = (Arc::clone(&node.cas), [digest(&blob)]);
            let window = injector.fault(opening.clone());
            let read = tokio::spawn(async move { cas.get(&wanted, "").await.remove(0).is_ok() });
            let read = read.await.unwrap();
            assert!(window.end().total() > 0);
            assert!(!read, "read with no descriptors");
            assert_eq!(node.get(&blob).await.as_deref(), Ok(&blob[..]));
        });
    }
}
