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
    /// Refused, as a bucket refuses credentials it doesn't let in: never tried again by them.
    Refuse,
    /// Held until the semaphore lets it go, the notify told as it is.
    Hold(Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Notify>),
}

/// The bucket's objects, in memory, as [`Rule`]s say.
#[derive(Debug)]
struct Objects {
    inner: Arc<InMemory>,
    rules: Mutex<Vec<Rule>>,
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
            Some(Act::Refuse) => return Err(Self::refusal()),
            Some(Act::Hold(gate, held)) => {
                held.notify_one();
                gate.acquire().await.unwrap().forget();
            }
            None => {}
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
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        let op = if options.head {
            self.head_count.fetch_add(1, Ordering::Relaxed);
            Op::Head
        } else {
            Op::Get
        };
        match self.act(op, location) {
            Some(Act::Refuse) => return Err(Self::refusal()),
            Some(Act::Hold(gate, held)) => {
                held.notify_one();
                gate.acquire().await.unwrap().forget();
            }
            None => {}
        }
        // A range of no bytes refused, as S3 refuses it (416), and as a bucket out of reach fails.
        if matches!(options.range, Some(GetRange::Suffix(0))) {
            return Err(Self::failure());
        }
        self.inner.get_opts(location, options).await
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
        if let Some(Act::Refuse) = self.act(Op::List, &path) {
            return futures::stream::once(async { Err(Self::refusal()) }).boxed();
        }
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&ObjectPath>,
    ) -> object_store::Result<ListResult> {
        let path = prefix.cloned().unwrap_or_default();
        match self.act(Op::List, &path) {
            Some(Act::Refuse) => return Err(Self::refusal()),
            Some(Act::Hold(gate, held)) => {
                held.notify_one();
                gate.acquire().await.unwrap().forget();
            }
            None => {}
        }
        self.inner.list_with_delimiter(prefix).await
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
