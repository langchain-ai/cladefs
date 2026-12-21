// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what tests of the protocol need (the `testing` feature, TASK-88): a bucket whose
//! requests take effect when the test says ([`SimBucket`]): in any order, failing before or after
//! taking effect, or after whoever made them has gone; a writer's creates of segments, if it says,
//! only once an object at their keys was deleted. local_cell's simulation of doc-7's protocol runs
//! on it, as this crate's own tests do. cladefs: and a DEK objects framed outside a writer are
//! encrypted under, and a ring holding it ([`encrypting`], [`ring`]): nothing is framed in the
//! clear (TASK-411.28).

use crate::bucket::{Bucket, ByteRange, Error, Listing, Meta, Object, Page, PutMode, Version};
use crate::layout::{self, CellId, Kind};
use futures::channel::oneshot;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

enum Op {
    Get(String),
    GetRange(String, ByteRange),
    Head(String),
    List(String),
    /// cladefs: a page of a level of keys (TASK-395.5): where the page before ended, if any, and
    /// how many it holds at most.
    ListDelimited(String, Option<String>, usize),
    Put(String, Vec<u8>, PutMode),
    Delete(String),
}

enum Reply {
    Object(Object),
    Bytes(Vec<u8>),
    Meta(Meta),
    List(Vec<Meta>),
    Listing(Listing),
    Version(Version),
    Done,
}

struct Stored {
    bytes: Vec<u8>,
    version: u64,
    modified: u64,
}

struct Request {
    op: Op,
    reply: oneshot::Sender<Result<Reply, Error>>,
}

#[derive(Default)]
struct Inner {
    objects: BTreeMap<String, Stored>,
    versions: u64,
    clock: u64,
    queue: Vec<Request>,
    /// The writers whose creates of segments are held ([`SimBucket::hold`]): of each cell, those
    /// of this epoch and before.
    held: BTreeMap<CellId, u64>,
    /// The creates held, out of the queue, each until an object at its key is deleted.
    parked: Vec<Request>,
    /// Each request completed, in order, and what it gave ([`SimBucket::journal`]).
    journal: Vec<String>,
    /// cladefs: deterministic PRNG state for [`Bucket::random_u64`] so simulation seeds replay
    /// identically (board 12982).
    random_state: u64,
}

/// How a request the simulation completes fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    /// It fails without taking effect.
    Before,
    /// It takes effect, then fails.
    After,
}

/// Simulated in-memory bucket whose requests take effect in any order the test chooses.
pub struct SimBucket {
    inner: Arc<Mutex<Inner>>,
    /// cladefs: per-host storage-version ratchet (doc-28).
    ratchet: Arc<formats::Ratchet>,
}

impl Default for SimBucket {
    fn default() -> Self {
        Self { inner: Arc::default(), ratchet: Arc::new(crate::object_bucket::default_ratchet()) }
    }
}

impl SimBucket {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// cladefs: the same bucket, with a custom storage-version ratchet (doc-28).
    pub fn with_ratchet(&self, ratchet: Arc<formats::Ratchet>) -> Arc<Self> {
        Arc::new(Self { inner: self.inner.clone(), ratchet })
    }

    fn request(&self, op: Op) -> impl Future<Output = Result<Reply, Error>> + Send + use<> {
        let (reply, receiver) = oneshot::channel();
        self.inner.lock().unwrap().enqueue(Request { op, reply });
        // A request dropped unanswered failed.
        async move { receiver.await.unwrap_or(Err(Error::Unavailable)) }
    }

    /// How many requests wait, but for those held.
    pub fn waiting(&self) -> usize {
        self.inner.lock().unwrap().queue.len()
    }

    /// Holds the creates of segments of `cell` by its writers of epoch `epoch` and before, cladefs:
    /// of fast WAL segments too,
    /// those waiting and those to come, each until a delete of an object at its key takes effect,
    /// when it waits again: a writer taken over, whose creates are in flight while the next one's
    /// segments take their places, which the collector deletes, landing then
    /// (TASK-79.18).
    pub fn hold(&self, cell: CellId, epoch: u64) {
        let inner = &mut *self.inner.lock().unwrap();
        let held = inner.held.entry(cell).or_default();
        *held = (*held).max(epoch);
        for request in std::mem::take(&mut inner.queue) {
            inner.enqueue(request);
        }
    }

    /// Lets every create held wait again, and holds none from now on.
    pub fn release(&self) {
        let inner = &mut *self.inner.lock().unwrap();
        inner.held.clear();
        inner.queue.append(&mut inner.parked);
    }

    /// Completes waiting request `index`, failing it as `fault` says.
    pub fn complete(&self, index: usize, fault: Fault) {
        let mut inner = self.inner.lock().unwrap();
        let request = inner.queue.swap_remove(index);
        let asked = request.op.describe();
        let result = match fault {
            Fault::Before => Err(Error::Unavailable),
            Fault::None => inner.apply(request.op),
            Fault::After => inner.apply(request.op).and(Err(Error::Unavailable)),
        };
        let gave = match &result {
            Ok(_) => "done".to_owned(),
            Err(error) => format!("{error:?}"),
        };
        inner.journal.push(format!("{asked} {fault:?}: {gave}"));
        drop(inner);
        // Its maker may have gone; it took effect regardless.
        let _ = request.reply.send(result);
    }

    /// What waiting request `index` asks: `get KEY START..END` for a ranged read, `get KEY last N`
    /// for its end, and the operation and key for the others.
    pub fn describe(&self, index: usize) -> String {
        let inner = self.inner.lock().unwrap();
        inner.queue[index].op.describe_key()
    }

    /// Every request completed, in the order they were, each as [`SimBucket::describe`] says,
    /// a put's with its bytes' length, and how it failed, if it did: what a run of a seed of a
    /// simulation asked of the bucket, which another run of that seed must ask the same.
    pub fn journal(&self) -> Vec<String> {
        self.inner.lock().unwrap().journal.clone()
    }

    /// Runs `future`, completing its requests as they come, none failing: what it gives, and what
    /// they asked, in order ([`SimBucket::describe`]).
    pub fn served<T>(&self, future: impl Future<Output = T>) -> (T, Vec<String>) {
        let mut future = std::pin::pin!(future);
        let mut context = Context::from_waker(futures::task::noop_waker_ref());
        let mut asked = Vec::new();
        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return (output, asked);
            }
            assert!(self.waiting() > 0, "waiting for no request");
            asked.push(self.describe(0));
            self.complete(0, Fault::None);
        }
    }

    /// The first waiting request whose description holds `text`.
    pub fn position(&self, text: &str) -> Option<usize> {
        (0..self.waiting()).find(|&index| self.describe(index).contains(text))
    }

    pub fn advance(&self, ticks: u64) {
        self.inner.lock().unwrap().clock += ticks;
    }

    /// The keys of every object, in order.
    pub fn keys(&self) -> Vec<String> {
        self.inner.lock().unwrap().objects.keys().cloned().collect()
    }

    /// The keys of every stored object, in order.
    pub fn stored(&self) -> Vec<String> {
        self.keys()
    }

    /// The size of every stored object.
    pub fn sizes(&self) -> BTreeMap<String, u64> {
        let inner = self.inner.lock().unwrap();
        (inner.objects.iter()).map(|(at, stored)| (at.clone(), stored.bytes.len() as u64)).collect()
    }
}

pub fn key_of(stored: &str) -> &str {
    stored
}

impl Op {
    /// cladefs: its key, or its prefix.
    fn key(&self) -> &str {
        match self {
            Op::Get(key)
            | Op::GetRange(key, _)
            | Op::Head(key)
            | Op::List(key)
            | Op::ListDelimited(key, ..)
            | Op::Put(key, ..)
            | Op::Delete(key) => key,
        }
    }

    /// The operation and its key ([`SimBucket::describe`]).
    fn describe_key(&self) -> String {
        match self {
            Op::GetRange(key, ByteRange::Bounded(range)) => format!("get {key} {range:?}"),
            Op::GetRange(key, ByteRange::Suffix(n)) => format!("get {key} last {n}"),
            Op::Get(key) => format!("get {key}"),
            Op::Head(key) => format!("head {key}"),
            Op::List(prefix) => format!("list {prefix}"),
            Op::ListDelimited(prefix, None, _) => format!("list-delimited {prefix}"),
            Op::ListDelimited(prefix, Some(after), _) => {
                format!("list-delimited {prefix} after {after}")
            }
            Op::Put(key, ..) => format!("put {key}"),
            Op::Delete(key) => format!("delete {key}"),
        }
    }

    /// As [`Op::describe_key`], a put's with its bytes' length and its mode, as the journal keeps
    /// it. cladefs: not a hash of its bytes, as before every object was encrypted (TASK-411.28):
    /// each is encrypted under keys and salts drawn at random, a run's bytes not another's, their
    /// lengths the same.
    fn describe(&self) -> String {
        match self {
            Op::Put(key, bytes, mode) => format!("put {key} {}B {mode:?}", bytes.len()),
            op => op.describe_key(),
        }
    }
}

impl Inner {
    /// Queues `request`, or holds it, if it is a create of a segment by a writer whose creates are
    /// held ([`SimBucket::hold`]).
    fn enqueue(&mut self, request: Request) {
        // A create's footer is read only for a cell whose creates are held, as only the
        // recreated profile's are.
        let held = |key: &str, bytes: &[u8]| {
            let Kind::Segment { cell, .. } = layout::kind(key) else { return false };
            let Some(&held) = self.held.get(&cell) else { return false };
            layout::Segment::footer(bytes).is_ok_and(|footer| footer.epoch <= held)
        };
        match &request.op {
            Op::Put(key, bytes, PutMode::Create) if held(key, bytes) => self.parked.push(request),
            _ => self.queue.push(request),
        }
    }

    /// The meta of the object kept at `at`, whose key is `key`.
    fn meta(&self, at: &str, key: &str) -> Option<Meta> {
        self.objects.get(at).map(|stored| Meta {
            key: key.to_owned(),
            version: Version { e_tag: Some(stored.version.to_string()), version: None },
            size: stored.bytes.len() as u64,
            modified: stored.modified,
        })
    }

    /// Applies `op` to the bucket.
    fn apply(&mut self, op: Op) -> Result<Reply, Error> {
        // cladefs: a key longer than buckets take, refused as they refuse it (board 5861).
        if op.key().len() > layout::MAX_KEY {
            return Err(Error::Refused(crate::bucket::Refusal::Request));
        }
        match op {
            Op::Get(key) => {
                let meta = self.meta(&key, &key).ok_or(Error::NotFound)?;
                Ok(Reply::Object(Object { bytes: self.objects[&key].bytes.clone(), meta }))
            }
            Op::GetRange(key, range) => {
                let bytes = &self.objects.get(&key).ok_or(Error::NotFound)?.bytes;
                let len = bytes.len() as u64;
                // Refused as `object_store` refuses it, as though the backend were out of reach: of
                // no bytes, or beginning past the object's end.
                let empty = matches!(&range, ByteRange::Bounded(range) if range.is_empty());
                if empty || !range.begins_within(len) {
                    return Err(Error::Unavailable);
                }
                let range = match range {
                    ByteRange::Bounded(range) => range.start..range.end.min(len),
                    ByteRange::Suffix(n) => len.saturating_sub(n)..len,
                };
                Ok(Reply::Bytes(bytes[range.start as usize..range.end as usize].to_vec()))
            }
            Op::Head(key) => self.meta(&key, &key).map(Reply::Meta).ok_or(Error::NotFound),
            Op::List(prefix) => Ok(Reply::List(
                (self.objects.range(prefix.clone()..))
                    .take_while(|(stored, _)| stored.starts_with(&prefix))
                    .map(|(stored, _)| self.meta(stored, stored).unwrap())
                    .collect(),
            )),
            Op::ListDelimited(prefix, after, max) => {
                assert!(prefix.is_empty() || prefix.ends_with('/'), "a prefix of keys: {prefix}");
                let mut listing = Listing::default();
                let under = self
                    .objects
                    .range(prefix.clone()..)
                    .take_while(|(stored, _)| stored.starts_with(&prefix));
                for (key, _) in under {
                    match key[prefix.len()..].find('/') {
                        Some(slash) => {
                            let common = &key[..prefix.len() + slash + 1];
                            if listing.prefixes.last().is_none_or(|last| last != common) {
                                listing.prefixes.push(common.to_owned());
                            }
                        }
                        None => listing.objects.push(self.meta(key, key).unwrap()),
                    }
                }
                Ok(Reply::Listing(listing.page(Page { after: after.as_deref(), max })))
            }
            Op::Put(key, bytes, mode) => {
                let existing = self.objects.get(&key).map(|stored| stored.version);
                match (mode, existing) {
                    (PutMode::Create, Some(_)) => return Err(Error::AlreadyExists),
                    (PutMode::Update(_), None) => return Err(Error::Precondition),
                    (PutMode::Update(Version { e_tag, .. }), Some(existing))
                        if e_tag != Some(existing.to_string()) =>
                    {
                        return Err(Error::Precondition);
                    }
                    _ => {}
                }
                self.versions += 1;
                let stored = Stored { bytes, version: self.versions, modified: self.clock };
                self.objects.insert(key, stored);
                Ok(Reply::Version(Version {
                    e_tag: Some(self.versions.to_string()),
                    version: None,
                }))
            }
            Op::Delete(key) => {
                // The creates held at its key wait again once an object there is deleted.
                if self.objects.remove(&key).is_some() {
                    let (unparked, parked) = std::mem::take(&mut self.parked)
                        .into_iter()
                        .partition(|request| matches!(&request.op, Op::Put(at, ..) if *at == key));
                    self.parked = parked;
                    self.queue.extend::<Vec<_>>(unparked);
                }
                Ok(Reply::Done)
            }
        }
    }
}

macro_rules! reply {
    ($future:expr, $variant:ident) => {{
        let future = $future;
        async move {
            match future.await? {
                Reply::$variant(value) => Ok(value),
                _ => unreachable!(),
            }
        }
    }};
}

impl Bucket for SimBucket {
    fn get(&self, key: &str) -> impl Future<Output = Result<Object, Error>> + Send {
        reply!(self.request(Op::Get(key.to_owned())), Object)
    }

    fn get_range(
        &self,
        key: &str,
        range: ByteRange,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        reply!(self.request(Op::GetRange(key.to_owned(), range)), Bytes)
    }

    fn head(&self, key: &str) -> impl Future<Output = Result<Meta, Error>> + Send {
        reply!(self.request(Op::Head(key.to_owned())), Meta)
    }

    fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<Meta>, Error>> + Send {
        reply!(self.request(Op::List(prefix.to_owned())), List)
    }

    fn list_delimited(
        &self,
        prefix: &str,
        page: Page<'_>,
    ) -> impl Future<Output = Result<Listing, Error>> + Send {
        let op = Op::ListDelimited(prefix.to_owned(), page.after.map(str::to_owned), page.max);
        reply!(self.request(op), Listing)
    }

    fn put(
        &self,
        key: &str,
        bytes: bytes::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, Error>> + Send {
        reply!(self.request(Op::Put(key.to_owned(), bytes.into(), mode)), Version)
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send {
        let future = self.request(Op::Delete(key.to_owned()));
        async move { future.await.map(|_| ()) }
    }

    fn now(&self) -> u64 {
        self.inner.lock().unwrap().clock
    }

    fn random_u64(&self) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        // SplitMix64 step from deterministic state so every replay of a seed produces the same
        // run IDs without touching process RNG (board 12982).
        inner.random_state = inner.random_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = inner.random_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A test's: no host's stop reaches it.
    fn stopping(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }

    fn ratchet(&self) -> &formats::Ratchet {
        &self.ratchet
    }

    fn ratchet_shared(&self) -> Arc<formats::Ratchet> {
        Arc::clone(&self.ratchet)
    }
}

/// The same bucket, its requests taking effect at once and never failing: the simulation's view,
/// to check what the cells hold.
pub struct Direct(pub Arc<SimBucket>);

impl Direct {
    fn apply(&self, op: Op) -> Result<Reply, Error> {
        self.0.inner.lock().unwrap().apply(op)
    }
}

impl Bucket for Direct {
    fn get(&self, key: &str) -> impl Future<Output = Result<Object, Error>> + Send {
        reply!(std::future::ready(self.apply(Op::Get(key.to_owned()))), Object)
    }

    fn get_range(
        &self,
        key: &str,
        range: ByteRange,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        reply!(std::future::ready(self.apply(Op::GetRange(key.to_owned(), range))), Bytes)
    }

    fn head(&self, key: &str) -> impl Future<Output = Result<Meta, Error>> + Send {
        reply!(std::future::ready(self.apply(Op::Head(key.to_owned()))), Meta)
    }

    fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<Meta>, Error>> + Send {
        reply!(std::future::ready(self.apply(Op::List(prefix.to_owned()))), List)
    }

    fn list_delimited(
        &self,
        prefix: &str,
        page: Page<'_>,
    ) -> impl Future<Output = Result<Listing, Error>> + Send {
        let op = Op::ListDelimited(prefix.to_owned(), page.after.map(str::to_owned), page.max);
        reply!(std::future::ready(self.apply(op)), Listing)
    }

    fn put(
        &self,
        key: &str,
        bytes: bytes::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, Error>> + Send {
        reply!(std::future::ready(self.apply(Op::Put(key.to_owned(), bytes.into(), mode))), Version)
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send {
        let result = self.apply(Op::Delete(key.to_owned())).map(|_| ());
        std::future::ready(result)
    }

    fn now(&self) -> u64 {
        self.0.now()
    }

    fn random_u64(&self) -> u64 {
        self.0.random_u64()
    }

    fn stopping(&self) -> impl Future<Output = ()> + Send {
        self.0.stopping()
    }

    fn ratchet(&self) -> &formats::Ratchet {
        self.0.ratchet()
    }

    fn ratchet_shared(&self) -> Arc<formats::Ratchet> {
        self.0.ratchet_shared()
    }
}

/// cladefs: the keys of the epochs of a cell: every epoch's under its own path (doc-33, Keys).
/// Tests of a cell their writer or head names key it by that's paths instead
/// ([`crate::Writer::paths`], [`layout::Head::paths`]).
pub fn paths() -> layout::Paths {
    layout::Paths::NEW
}

/// cladefs: the objects of every state of `cell`'s, of every epoch's path, sorted by their epochs
/// and numbers (doc-33).
pub async fn states(bucket: &impl Bucket, cell: CellId) -> Vec<crate::bucket::Meta> {
    let mut listed = Vec::new();
    for epoch in crate::epochs::of(bucket, cell).await.unwrap() {
        listed.extend(crate::bucket::list(bucket, &layout::states_of(cell, epoch)).await.unwrap());
    }
    crate::epochs::sorted(listed, |kind| match kind {
        layout::Kind::State { cell: of, epoch, n } if of == cell => Some((epoch, n)),
        _ => None,
    })
}

/// cladefs: the objects of `cell` of the kind `name` names ([`layout::Kind::name`]): `segment`,
/// `checkpoint`, `extent`, `state`, `wal`; listed by the cell's prefix, both layouts' keys (doc-33,
/// Keys), sorted by their epochs, then their numbers.
pub async fn objects(bucket: &impl Bucket, cell: CellId, name: &str) -> Vec<crate::bucket::Meta> {
    let listed = crate::bucket::list(bucket, &cell.prefix()).await.unwrap();
    crate::epochs::sorted(listed, |kind| match kind {
        Kind::Segment { cell: of, segment, epoch }
        | Kind::Checkpoint { cell: of, segment, epoch }
        | Kind::Extent { cell: of, epoch, segment, .. }
        | Kind::Wal { cell: of, epoch, segment }
        | Kind::State { cell: of, epoch, n: segment }
            if of == cell && kind.name() == name =>
        {
            Some((epoch, segment))
        }
        _ => None,
    })
}

/// cladefs: a ratchet at `storage`, for a bucket gated at a supported version (`OLDEST_STORAGE..=CURRENT_STORAGE`, doc-28).
pub fn ratchet_at(storage: u32) -> Arc<formats::Ratchet> {
    let gates =
        formats::gates::Gates { storage, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
    Arc::new(formats::Ratchet::from_gates(gates).expect("a storage version this build reads"))
}

/// cladefs: the ID of the version [`versioned`] names.
pub const VERSION: u64 = 0xa;

/// cladefs: what tests fork versions of (TASK-508.2): `cell`, made, its writer of epoch 10, which
/// commits `extents` in a segment that ends in the version [`VERSION`], uploaded and acknowledged.
/// The writer, and the version's origin.
pub async fn versioned<B: Bucket + 'static>(
    bucket: &Arc<B>,
    cell: CellId,
    extents: Vec<(extent_device::ExtentId, Vec<u8>)>,
) -> (crate::writer::Writer<B>, layout::Origin) {
    crate::lifecycle::create(&**bucket, cell, 0).await.unwrap();
    let writer = crate::writer::Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
    let at = versioned_by(&writer, extents, VERSION).await;
    let epoch = writer.epoch();
    (writer, layout::Origin { parent: cell, at, epoch })
}

/// cladefs: commits `extents` by `writer` in a segment that ends in the version `id`, uploaded and
/// acknowledged: the segment.
pub async fn versioned_by<B: Bucket + 'static>(
    writer: &crate::writer::Writer<B>,
    extents: Vec<(extent_device::ExtentId, Vec<u8>)>,
    id: u64,
) -> u64 {
    use crate::batch::{Commit, SegmentBuilder};
    let cut = layout::NewVersion { id, keep_last: None };
    let batch = SegmentBuilder::from(Commit { tag: id, extents, ..Commit::default() });
    // Framed at the format its bucket's gate writes, as a writer's own segments are (review 706).
    let cutting = batch.cut(cut, &mut writer.chain());
    let framed = cutting.frame_as(writer.keys().encrypting(), writer.framing());
    let at = writer.add_segment(framed).unwrap();
    writer.upload(at).await.unwrap();
    writer.acknowledge().await.unwrap();
    at
}

/// cladefs: a fork of the version `id` of `origin`'s cell to `child`, of `owner`, under the tests'
/// KMS ([`crate::lifecycle::fork_version`]).
pub async fn fork_version(
    bucket: &impl Bucket,
    child: CellId,
    id: u64,
    origin: layout::Origin,
    owner: u64,
) -> Result<(), crate::Error> {
    let kms = crate::keys::testing::host_kms();
    let parents = crate::keys::Parents::Kms(&kms, None);
    crate::lifecycle::fork_version(bucket, child, id, origin, owner, parents).await
}

/// cladefs: gives `child` what [`fork_version`] leaves, for tests that need a child recovering
/// from an origin, whatever version was there: the parent's checkpoint at the origin, which its
/// recovery reads (`recovery::checkpoint_at`); its reference, which keeps that state; and its
/// head, a clone's ([`crate::record::Made::Clone`]), never taken.
pub async fn forked_at(bucket: &impl Bucket, child: CellId, origin: layout::Origin) {
    let kms = crate::keys::testing::host_kms();
    let parents = crate::keys::Parents::Kms(&kms, None);
    crate::recovery::checkpoint_at(bucket, origin.parent, origin.at, parents).await.unwrap();
    let reference = layout::reference(origin.parent, origin.at, child);
    crate::bucket::create(bucket, &reference, layout::encode(&layout::Reference::of(0)))
        .await
        .unwrap();
    let head = layout::Head::of(crate::record::Made::Clone(origin), 0);
    make_head(bucket, child, head).await;
}

/// cladefs: makes `cell`'s head `head` ([`crate::head::birth`]), as a test's maker does: unless a
/// head is there already. The head as it made it.
pub async fn make_head(
    bucket: &impl Bucket,
    cell: CellId,
    head: layout::Head,
) -> Option<crate::head::Held> {
    crate::head::birth(bucket, cell, head).await.ok()
}

/// cladefs: takes `cell`'s head as `holder`, of the placement of `token`, giving it nothing
/// ([`crate::head::take`]): what a test's stale or late taker does.
pub async fn take(
    bucket: &impl Bucket,
    cell: CellId,
    holder: u64,
    token: u64,
) -> Result<crate::head::Held, crate::Error> {
    let taking = crate::head::Taking { holder, token, ..crate::head::Taking::default() };
    crate::head::take(bucket, cell, crate::head::read(bucket, cell).await?, &taking).await
}

/// cladefs: the live cells of every cell of `bucket`, as `cladefs-gc --cells` lists them
/// (TASK-395.4).
pub async fn live(bucket: &impl Bucket) -> Result<BTreeMap<CellId, layout::Head>, crate::Error> {
    use futures::StreamExt as _;
    let mut live = BTreeMap::new();
    let mut cells = std::pin::pin!(crate::cell::listed(bucket));
    while let Some(cell) = cells.next().await {
        let cell = cell?;
        if let Some(head) = crate::head::get(bucket, cell).await?.filter(|head| !head.deleted()) {
            live.insert(cell, head);
        }
    }
    Ok(live)
}

/// cladefs: sweeps of the collector over every cell of `bucket`, each as a holder of its own,
/// until two in a row delete nothing: their reports, summed. Two, as a pass
/// over a dead cell retires the references that kept what its parents' cells reclaim at their next,
/// and a pass retiring them again deletes nothing (TASK-395.4). It fails as a sweep fails, and
/// panics after [`SWEEPS`]: passes that never settle are a bug.
pub async fn collect_until_quiet(
    bucket: &impl Bucket,
) -> Result<crate::collector::Report, crate::Error> {
    let mut collector = crate::collector::Collector::new();
    let (mut total, mut quiet) = (crate::collector::Report::default(), 0);
    for sweep in 0..SWEEPS {
        let (report, left) = collector.collect_with_left(bucket, 1 << 40 | sweep).await?;
        total += report;
        // A sweep that left a cell (`Error::Left`, e.g. because a concurrent uploader/writer
        // updated its head mid-pass) or retired a reference (which frees objects under the
        // parent cell for the next sweep) did not establish quiescence (board 16472, board 16729).
        quiet = if report.deleted == 0 && report.retired == 0 && left == 0 { quiet + 1 } else { 0 };
        if quiet == 2 {
            return Ok(total);
        }
        if left > 0 {
            tokio::task::yield_now().await;
        }
    }
    panic!("{SWEEPS} sweeps of the collector, which kept doing something: {total:?}");
}

/// cladefs: how many sweeps [`collect_until_quiet`] runs at most.
pub const SWEEPS: u64 = 32;

/// cladefs: what the collector should have collected of `bucket` and left (TASK-390), once
/// passes ran alone, the cells' writers all done: each a line, `garbage left: KEY`, an object no
/// live cell needs. The live cells are those whose records say so, recovered as their
/// records say they were made; one that fails to recover is passed over, as a claim's may.
///
/// It works out what the live cells need as doc-7 says, not as the collector does, so that a
/// collector that keeps too much fails it, as one that loses what is live fails the tests' reads:
/// the space a pass frees, not only what it keeps, is checked. It was the simulation's end
/// checks.
///
/// cladefs: per cell and conservatively, as doc-7 has the collector since TASK-395: each origin
/// a reference names, or a live cell's fork to another cell, is needed whole, its state's extents
/// and what recovering it reads, whatever its
/// children hold of it; a reference is garbage once its child is deleted, of that origin, in
/// another cell holding no live cell and no reference; one whose child has no record is garbage
/// at once, but a live cell's fork's, whose writers record it yet: no pass would ever retire it
/// (TASK-395.10); so is one whose child's record names another origin, or none, and one marked
/// retired, which its parent's cell's pass deletes (TASK-395.13); the collector's leases
/// stay, and references' marks. cladefs: but a dead cell's, none marked under it, whose head is a
/// root's or a clone's made, deleted, of an ID an allocator gave, which goes whole, head and lease
/// (TASK-455); and the lease of a cell of no head once nothing else is left.
///
/// cladefs: what a daemon writes outside the protocol, the simulation of the protocol alone none
/// (board 14521), stays as long as a sweep leaves it, by the bucket's time: read evidence, each
/// tenant's newest of each version, for a week ([`crate::evidence::doomed`], as a pass that skips
/// its cell trims it, whatever the versions its head names); and a probe's own object, for an hour
/// ([`crate::bucket::probe_left`]).
pub async fn uncollected(bucket: &impl Bucket) -> Vec<String> {
    use layout::Head;
    let listed = crate::bucket::list(bucket, "").await.unwrap();
    let keys: BTreeSet<String> = listed.iter().map(|meta| meta.key.clone()).collect();
    let mut records: BTreeMap<CellId, Head> = BTreeMap::new();
    let mut references = Vec::new();
    // cladefs: the holds of mirrors of its cells' versions in other buckets, each kept for as long
    // as its mirror's copy there (TASK-633.8, [`uncollected_copies`]): which keep their versions
    // whole here, as references do.
    let mut holds = BTreeSet::new();
    for key in &keys {
        match layout::kind(key) {
            Kind::Head { cell, .. } if !records.contains_key(&cell) => {
                if let Ok(Some(head)) = crate::head::get(bucket, cell).await {
                    records.insert(cell, head);
                }
            }
            Kind::Reference { parent, at, child } => references.push((key, parent, at, child)),
            Kind::Hold { parent, at, .. } => drop(holds.insert((parent, at))),
            _ => {}
        }
    }
    // A cell no live cell and no reference keeps, whose pass retires its children's references.
    let dead = |cell: layout::CellId| {
        records.iter().filter(|(of, _)| **of == cell).all(|(_, record)| record.deleted())
            && !references.iter().any(|(_, parent, _, _)| *parent == cell)
            && !holds.iter().any(|&(parent, _)| parent == cell)
    };
    // Whether a cell goes whole: dead, no mark under it, its head one it may go with.
    let marked_under = |cell: layout::CellId| {
        keys.iter().any(|key| match layout::kind(key) {
            Kind::Retired { parent, .. } => parent == cell,
            _ => false,
        })
    };
    let removed = |cell: layout::CellId| {
        let mut held = records.iter().filter(|(of, _)| **of == cell).peekable();
        held.peek().is_some()
            && dead(cell)
            && !marked_under(cell)
            && held.all(|(_, record)| record.removable())
    };
    let recorded = |cell: layout::CellId| records.keys().any(|of| *of == cell);
    let mut needed = BTreeSet::new();
    let mut versions: BTreeSet<(CellId, u64)> = BTreeSet::new();
    let mut retirable = BTreeSet::new();
    for (&cell, record) in &records {
        // cladefs: its per-epoch states (doc-33): those from the newest on, a live cell's, or a
        // deleted one's while it is not dead, its references' origins reading it; every one of a
        // shredded cell's, until it is deleted.
        needed.extend(
            keys.iter()
                .filter(|key| match layout::kind(key) {
                    Kind::State { cell: of, epoch, n } if of == cell => {
                        let newest = record.state.is_none_or(|newest| (epoch, n) >= newest);
                        match record.deleted() {
                            true => !dead(cell) && newest,
                            false => record.shredded || newest,
                        }
                    }
                    _ => false,
                })
                .cloned(),
        );
        // Every cell's head stays, a deleted one's final, which fences its writers (TASK-174,
        // TASK-407): but that of a cell that goes whole (TASK-455).
        let head = layout::head(cell);
        if record.deleted() {
            if !removed(cell) {
                needed.insert(head);
            }
            continue;
        }
        needed.insert(head);
        // cladefs: a take of the cell mid-way (doc-33, rule `states_trusted`): the collector
        // deletes nothing under its prefix until a later take finishes or deletes it
        // (`Pass::taking`).
        if record.mid_take() && crate::rules().states_trusted {
            let prefix = cell.prefix();
            needed.extend(keys.iter().filter(|key| key.starts_with(&prefix)).cloned());
            continue;
        }
        let origin = record.origin();
        // cladefs: of a record of 39, recover to its newest state's end (doc-33,
        // `collectorToStateEnd`, board 18984), matching what a collector pass must keep rather than
        // walking uncheckpointed tail segments past `record.end`.
        let Ok(recovered) = crate::recovery::recover_under_named(
            bucket,
            cell,
            origin,
            Some(record.clone()),
            &crate::keys::Ring::keyless(),
        )
        .await
        else {
            continue;
        };
        let (epoch, end, checkpoint) = (recovered.epoch(), recovered.end(), recovered.checkpoint());
        // cladefs: its versions, each its state at the segment its head names it at, kept whole as
        // an origin is (TASK-476).
        for version in recovered.head.iter().flat_map(|head| &head.versions) {
            versions.insert((cell, version.at));
        }
        needed.extend(recovered.touched);
        // What its head may yet name: of its epoch, or a later one, its segments and extents of
        // their own at or past its end, and its checkpoints newer than its own (TASK-407).
        needed.extend(
            keys.iter()
                .filter(|key| match layout::kind(key) {
                    layout::Kind::Segment { cell: of, segment, epoch: by }
                    | layout::Kind::Extent { cell: of, segment, epoch: by, .. } => {
                        of == cell && by >= epoch && segment >= end
                    }
                    layout::Kind::Checkpoint { cell: of, segment, epoch: by } => {
                        of == cell && by >= epoch && checkpoint.is_none_or(|ck| (segment, by) > ck)
                    }
                    _ => false,
                })
                .cloned(),
        );
        needed.extend(recovered.state.extents.values().map(|location| location.key.to_string()));
    }
    // A reference stays while its child's record names its origin, until its cell's pass may
    // retire it, or while a live cell's fork may yet name it or take it back; any other is one
    // no pass retires, kept for ever with its origin (TASK-395.10), and garbage.
    let mut unnamed = BTreeSet::new();
    for &(key, parent, at, child) in &references {
        let named = records.get(&child).is_some_and(|record| {
            record.origin().is_some_and(|o| (o.parent, o.at) == (parent, at))
        });
        let retired = named && records[&child].deleted() && child != parent && dead(child);
        // Marked, retired or taken back before: a stale writer's, written after, garbage
        // (TASK-395.13, TASK-395.14).
        let marked = keys.contains(&layout::retired(parent, at, child));
        if retired {
            retirable.insert(key.clone());
        } else if !marked && named {
            versions.insert((parent, at));
        } else {
            unnamed.insert(key.clone());
        }
    }
    versions.extend(holds.iter().copied());
    // Each origin kept whole, once (TASK-395.4).
    let checkpoints = crate::recovery::Checkpoints::new(bucket, 0);
    for (parent, at) in versions {
        let Ok((state, read)) = crate::recovery::recover_at(&checkpoints, parent, at).await else {
            continue;
        };
        needed.extend(read);
        needed.extend(state.extents.values().map(|location| location.key.to_string()));
    }
    let now = bucket.now();
    let mut evident: BTreeSet<CellId> = BTreeSet::new();
    for key in &keys {
        if let Kind::Evidence { parent, .. } = layout::kind(key) {
            evident.insert(parent);
        }
    }
    let mut doomed: BTreeSet<&str> = BTreeSet::new();
    for &cell in &evident {
        let trimmed = crate::evidence::doomed(cell, &listed, None, &BTreeSet::new(), now);
        doomed.extend(trimmed.into_iter().map(|meta| meta.key.as_str()));
    }
    let probing: BTreeSet<&str> = (listed.iter())
        .filter(|meta| crate::bucket::probe(&meta.key) && !crate::bucket::probe_left(meta, now))
        .map(|meta| meta.key.as_str())
        .collect();
    let mut left = Vec::new();
    for key in &keys {
        // cladefs: blocks of object IDs taken, and the bucket's identity, for good (TASK-364,
        // TASK-633.9); and the collector's leases and marks, and references not yet retirable
        // (TASK-395); tenants' KEK objects, for good (TASK-411.27).
        let alone = |cell: layout::CellId| {
            let prefix = cell.prefix();
            keys.iter().filter(|other| other.starts_with(&prefix)).count() == 1
        };
        let kept = match layout::kind(key) {
            // cladefs: but a cell's that goes whole; and the lease of a cell of no head alone in
            // it, a removal stopped short of it (TASK-455).
            Kind::CollectorLease { cell } => !removed(cell) && (recorded(cell) || !alone(cell)),
            Kind::ObjectIds { .. }
            | Kind::Identity
            | Kind::Buckets
            | Kind::Kek { .. }
            | Kind::Retired { .. } => true,
            // cladefs: a host's tombstone, for good (board 8519).
            Kind::Decommissioned { .. } => true,
            // cladefs: as its mirror's copy says ([`uncollected_copies`]).
            Kind::Hold { .. } => true,
            // cladefs: fast WAL objects are managed by fast-WAL tombstones, never cold GC (doc-29).
            Kind::Wal { .. } | Kind::SharedWal { .. } => true,
            Kind::Reference { .. } => !retirable.contains(key) && !unnamed.contains(key),
            Kind::Evidence { .. } => !doomed.contains(key.as_str()),
            Kind::Unknown => {
                key == layout::EVENTS
                    || key == layout::FORMATS
                    || key == layout::METADATA
                    || probing.contains(key.as_str())
            }
            _ => false,
        };
        if !kept && !needed.contains(key) {
            left.push(format!("garbage left: {key}"));
        }
    }
    left
}

/// cladefs: the DEK tests frame objects under outside a writer, of every cell (TASK-411.28:
/// nothing is framed in the clear): a reader holding no key reads their metadata as ever, and one
/// holding [`ring`] their data.
pub fn dek() -> &'static extent_frame::Secret {
    static DEK: std::sync::LazyLock<extent_frame::Secret> =
        std::sync::LazyLock::new(|| extent_frame::Secret::from_bytes(&[0x7e; 32]));
    &DEK
}

/// cladefs: how a test frames an object of `cell` outside a writer: under [`dek`], as the cell's
/// DEK of the first generation.
pub fn encrypting(cell: CellId) -> layout::EncryptionKey<'static> {
    (dek(), extent_frame::KeyId { cell: cell.id, generation: crate::keys::FIRST })
}

/// cladefs: a ring holding [`dek`] as the DEK of each of `cells`, which a test's reader reads
/// what [`encrypting`] encrypted under, encrypting as the first's writer.
pub fn ring(cells: impl IntoIterator<Item = CellId>) -> Arc<crate::keys::Ring> {
    let mut cells = cells.into_iter();
    let first = cells.next().expect("a cell, at least");
    let key = |cell: CellId| encrypting(cell).1;
    let others = cells.map(|cell| (key(cell), extent_frame::Secret::from_bytes(dek().expose())));
    let dek = extent_frame::Secret::from_bytes(dek().expose());
    crate::keys::Ring::encrypting_for_tests(first.id, crate::keys::FIRST, dek, others)
}

/// cladefs: the cell whose object is at `key`, by its key.
fn cell_of_key(key: &str) -> Option<CellId> {
    match layout::kind(key) {
        Kind::Segment { cell, .. } | Kind::Extent { cell, .. } | Kind::Checkpoint { cell, .. } => {
            Some(cell)
        }
        _ => None,
    }
}

/// cladefs: the ring a reader of `cell` holds, as a host opening it reads it: its head,
/// its KEK unwrapped by the tests' KMS (`keys::testing`), which every test writer encrypts under
/// (TASK-411.28).
pub async fn ring_of(
    bucket: &impl Bucket,
    cell: CellId,
) -> Result<Arc<crate::keys::Ring>, crate::Error> {
    ring_under(bucket, cell, crate::keys::testing::host_kms()).await
}

/// cladefs: [`ring_of`], its KEK unwrapped by `kms`, a host's that its writer encrypted under.
async fn ring_under(
    bucket: &impl Bucket,
    cell: CellId,
    kms: Arc<crate::keys::CachingKms>,
) -> Result<Arc<crate::keys::Ring>, crate::Error> {
    let head = crate::head::get(bucket, cell).await?.ok_or(crate::Error::NoCell)?;
    let keys = crate::keys::CellKeys::of(cell, &head, kms);
    crate::keys::ring(bucket, &keys, cell, &head, false).await
}

/// cladefs: [`crate::fetch::read`] holding the ring of the cell whose object `location` names
/// ([`ring_of`]): what a test reads an extent's data by, as a host serving its cell would.
pub async fn read<B: Bucket>(
    bucket: &Arc<B>,
    extent: extent_device::ExtentId,
    location: &layout::Location,
) -> Result<Vec<u8>, crate::Error> {
    read_under(bucket, extent, location, crate::keys::testing::kms()).await
}

/// cladefs: [`read`], the cell's KEK unwrapped by `kms`, the KMS its writer encrypted under: a
/// daemon's of another crate's tests, whose host encrypts under its own tests' KMS rather than
/// [`crate::keys::testing::kms`] (board 13675).
pub async fn read_under<B: Bucket>(
    bucket: &Arc<B>,
    extent: extent_device::ExtentId,
    location: &layout::Location,
    kms: extent_keys::kms::Shared,
) -> Result<Vec<u8>, crate::Error> {
    let cell = cell_of_key(&location.key)
        .ok_or_else(|| crate::Error::Corrupt(format!("{} is of no cell", location.key)))?;
    let keys = ring_under(&**bucket, cell, crate::keys::CachingKms::new(kms)).await?;
    crate::fetch::read(bucket, &keys, extent, location).await
}
