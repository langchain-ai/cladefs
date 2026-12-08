// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A cell's writer: its commits, in segments, uploaded in parallel and acknowledged in order.
//!
//! A writer takes the cell's head ([`head`], doc-7, The head; TASK-407), swapping it to the
//! epoch after its last, and recovers the state it names, anew or on from what it found before
//! ([`Writer::open_recovered`]). Its segments are uploaded at keys naming its epoch, numbered on
//! from the head's end, each written once; it acknowledges them, once they and every one before
//! them are uploaded, by swapping the head to name them, with the condition that the head is still
//! the one it last wrote: its taking's. A writer taken over fails at that swap, and stops for good
//! ([`Writer::stopped`], [`Error::Fenced`]): what it uploaded since, no head names, nor ever will.
//! Only a writer taking the cell anew goes on with it.
//!
//! Its segments' footers are stamped by its chain ([`Writer::chain`]): those a local cell closed,
//! framed, which it uploads as they are (a cell's closed segment is the object, doc-7, decision
//! 1), and those of batches of commits it is given ([`SegmentBuilder`](crate::SegmentBuilder))
//! alike. It takes each one way ([`Writer::add_segment`]), admitting it only if its chain would
//! have stamped it so.
//!
//! The bytes of the objects it uploads are read only as their uploads go ([`Body`]), within a
//! budget it may share with other writers, a host's ([`Writer::uploading_within`]), and held only
//! while they go: what a host's writers hold at once is bounded, however far behind they are.
//!
//! cladefs: a writer holds its cell's ring ([`crate::keys::Ring`], TASK-411.3): it recovers the
//! cell reading under it, and encrypts its fences and authenticates its checkpoints under its
//! cell's newest DEK; the segments it is given come encrypted by their cell.
//!
//! cladefs: a writer whose taking is a record of bucket layout 39 (doc-33, board 16319;
//! [`crate::states`]) swaps no head. It opens its taking itself ([`Writer::holding`]): it freezes
//! where the epoch it goes on from ends, recovers to there, writes its first state and reads the
//! record. It acknowledges its segments, once they and every one before them are uploaded, by a
//! GET of the record sent after the last of them returned: the prefix fixed before the GET is sent
//! (rule `prefix_before_get`), counted only if the record is still its taking, whole. What it
//! acknowledged, the versions cut, dropped and shared, its checkpoints and its fast WAL, it names
//! in its states, written lazily, one at a time, each built on the one before, each counted by a
//! GET.
//!
//! cladefs: a take with something to carry may open lazily ([`Open::Lazy`], doc-33 Take steps 3-5,
//! board 16161): open once it froze and recovered, serving and committing with no state and no GET
//! on the open's path; its first state's PUT starts in the background ([`Writer::settle`] drives
//! it), and nothing is acknowledged, nor any other state written, before a GET of the record sent
//! after that PUT returned finds the claim still (rule `state_before_ack`).

use crate::bucket::{self, Bucket, Created};
use crate::fetch::{Budget, Limits, Priority};
use crate::head::{self, Held};
use crate::keys::Ring;
use crate::layout::{self, CellId, Chain, Footer, Keys as _, Location};
use crate::recovery::{self, Recovered, State};
use crate::states;
use crate::wal::TakenCell;
use crate::{EPOCH_SHIFT, Error, rules, trace};
use futures::{StreamExt as _, TryStreamExt as _};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use storage_device::ExtentId;

/// How many of a segment's extents of their own upload at once, within the writer's budget, which
/// bounds what they hold: a guest's sparse extents make thousands of little objects a commit, and
/// four at once, 60 a second at 15 ms a PUT, held commits up for minutes as they reached the bound
/// on their lag (GCE r353, pgbench's checkpoint at shutdown: TASK-142).
const OWN_AT_ONCE: usize = 32;

/// cladefs: how many segments a writer of layout 39 acknowledges before it writes a state naming
/// them, with nothing else to name (doc-33): so that a take's walk past the newest state's end
/// stays short.
const STATE_EVERY: u64 = 256;

/// cladefs: how a writer of a claim of a record of layout 39 with something to carry opens its
/// taking (doc-33, Take steps 3-5; specs/bucket's `openLazy`). A first claim, which opened the cell
/// at once, and a head of 38 open as they did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    /// Its first state written, then the record read, before it serves: what a host whose WAL
    /// holds some of the cell needs, as its open acknowledges and trims that WAL's prefix the cell
    /// holds (rule `wal_acks_after_state`), opens eagerly.
    /// `stateFirst`), whose takeover the lazy open is not modelled against.
    Eager,
    /// Open once recovered, its first state's PUT in the background, counted by its first
    /// acknowledgement's GET or by one of its own ([`Writer::settle`]): what a take on another
    /// host, holding no WAL of the cell, the migration, saves two round trips by. A cell with an
    /// active fast WAL opens eagerly though.
    Lazy,
}

/// cladefs: a lazy open's first state ([`Open::Lazy`]): its PUT, begun at the open, and whether a
/// GET of the record sent after it returned found the claim still.
struct First {
    put: futures::future::Shared<futures::future::BoxFuture<'static, Result<(), Error>>>,
    counted: std::sync::atomic::AtomicBool,
    /// The versions its claim found named, by the newest state, with no take mid-way:
    /// acknowledged, unlike those its take's walk found cut past that state's end, until the first
    /// state counts.
    named: Vec<layout::Version>,
}

/// cladefs: a state of a writer's, as [`Writer::write_state`] builds it: the head it names and
/// the versions it names that its writer cut; numbered once it is to be written
/// ([`Writer::numbered`]).
struct Prepared {
    next: layout::Head,
    named: BTreeSet<u64>,
    removed_named: BTreeSet<u64>,
    retire_through: Option<u64>,
}

/// Monotonic floor of a layout-39 state whose `states::create` was initiated but not yet counted
/// by `states::count` (review 850 #4978): if the caller's future is cancelled between `PUT state`
/// and `GET head`, any subsequent state publication builds on `head` instead of rolling back to
/// `held.head`.
struct UncountedPub {
    head: layout::Head,
    through: Option<u64>,
    named: BTreeSet<u64>,
    removed_named: BTreeSet<u64>,
}

/// RAII guard tracking an active layout-39 state publication under `Writer::held` (board 16672).
struct InFlightStateGuard<'a, B: Bucket>(&'a Writer<B>);

impl<B: Bucket> Drop for InFlightStateGuard<'_, B> {
    fn drop(&mut self) {
        self.0.inner().in_flight_state = false;
    }
}

/// The bytes of an object a writer uploads, read only as its upload goes, within the writer's
/// budget, and held only while it does.
#[derive(Clone)]
pub struct Body {
    /// About how many bytes it holds once read: what the budget counts.
    len: u64,
    read: Arc<dyn Fn() -> std::io::Result<Vec<u8>> + Send + Sync>,
}

impl Body {
    /// The bytes `read` reads, about `len` of them.
    pub fn new(
        len: u64,
        read: impl Fn() -> std::io::Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        Self { len, read: Arc::new(read) }
    }

    /// Its bytes.
    pub fn read(&self) -> std::io::Result<Vec<u8>> {
        (self.read)()
    }
}

impl From<Vec<u8>> for Body {
    /// `bytes`, held: each read copies them.
    fn from(bytes: Vec<u8>) -> Self {
        let bytes: Arc<[u8]> = bytes.into();
        Self::new(bytes.len() as u64, move || Ok(bytes.to_vec()))
    }
}

/// A segment's objects, as a writer uploads them ([`Writer::add_segment`]): its footer, which its
/// bytes end with; the segment's; and those of the extents its footer says are stored on their
/// own, by their keys, which go first. cladefs: and the length of the segment's data, framed
/// (`extent_frame::Frame::data_len`), which its checkpoints keep ([`State::lengths`]).
pub struct Objects {
    pub footer: Footer,
    pub segment: Body,
    pub own: Vec<(String, Body)>,
    pub data_len: u64,
}

pub struct Writer<B: Bucket> {
    bucket: Arc<B>,
    cell: CellId,
    epoch: u64,
    /// What its uploads may hold at once, with those of the writers it shares it with.
    budget: Arc<Budget>,
    /// What it found taking the cell over: the head as it took it.
    taken: TakenCell,
    /// The head as it last swapped it, which its next swap is conditional on: one at a time.
    held: futures::lock::Mutex<Held>,
    inner: Mutex<Inner>,
    /// cladefs: the keys it reads and encrypts under (TASK-411.3).
    keys: Arc<Ring>,
    /// cladefs: the decoded state its recovery started from, if any ([`Recovered::layer`]), which
    /// its state's map shares, as the cell opened with its state does (TASK-453).
    layer: Option<Arc<State>>,
    /// Highest segment past the starting checkpoint that freed extents during recovery
    /// (board 14284).
    recovered_freed: Option<u64>,
    /// Active storage gate version for `cell`'s owning bucket (board 15200).
    storage: std::sync::atomic::AtomicU32,
    /// cladefs: whether its taking is a record of layout 39 (doc-33): it acknowledges by GETs of
    /// the record, and names its progress in states.
    states: bool,
    /// cladefs: its taking's holder, which a GET counting its writes must find the record's.
    holder: u64,
    /// cladefs: the keys of its cell's epochs (doc-33, Keys), its own's among them.
    paths: layout::Paths,
    /// cladefs: its lazy open's first state, until a GET counted it ([`Open::Lazy`]).
    first: Option<First>,
}

/// Maximum recent version snapshots retained in memory per [`Writer`] so live forks pass
/// `CheckpointHint::State` without unbounded retention (board 16540, review 826 #4876/#4877).
const MAX_VERSION_STATES: usize = 8;

/// Maximum disjoint `Spent` runs cloned eagerly under the writer mutex when caching a version
/// snapshot; above this bound `retire` skips eager copying and `version_state` still serves
/// immediate live forks while `state.through == Some(at)` (review 826 #4877).
const MAX_VERSION_STATE_SPENT_RUNS: usize = 4096;

/// Maximum root payload bytes cloned eagerly under the writer mutex when caching a version
/// snapshot (review 826 #4877).
const MAX_VERSION_STATE_ROOT_BYTES: usize = 64 * 1024;

/// Structurally shared snapshot of [`State`] captured at a version's cutting segment: `extents`
/// and `lengths` use `imbl::OrdMap` (O(1) clone), and `spent` / `root` share `Arc` buffers across
/// unchanged version cuts so acknowledgments never duplicate them per version (review 826 #4877).
#[derive(Clone)]
struct VersionSnapshot {
    cell: CellId,
    extents: crate::recovery::Extents,
    next_sequence: u64,
    root: Option<Arc<[u8]>>,
    last_commit: Option<u64>,
    through: Option<u64>,
    spent: Arc<extent_frame::spent::Spent>,
    capacity: Option<u64>,
    begun: Option<crate::recovery::Begun>,
    lengths: crate::recovery::Lengths,
}

impl VersionSnapshot {
    fn into_state(self) -> Arc<State> {
        Arc::new(State {
            cell: self.cell,
            extents: self.extents,
            next_sequence: self.next_sequence,
            root: self.root.map(|bytes| bytes.to_vec()),
            last_commit: self.last_commit,
            through: self.through,
            spent: (*self.spent).clone(),
            capacity: self.capacity,
            begun: self.begun,
            lengths: self.lengths,
        })
    }
}

fn capture_version_snapshot(inner: &mut Inner) -> Option<VersionSnapshot> {
    if inner.state.spent.len() > MAX_VERSION_STATE_SPENT_RUNS
        || inner.state.root.as_ref().map_or(0, Vec::len) > MAX_VERSION_STATE_ROOT_BYTES
    {
        return None;
    }
    let spent =
        Arc::clone(inner.cached_spent.get_or_insert_with(|| Arc::new(inner.state.spent.clone())));
    let root =
        inner.cached_root.get_or_insert_with(|| inner.state.root.as_deref().map(Arc::from)).clone();
    Some(VersionSnapshot {
        cell: inner.state.cell,
        extents: inner.state.extents.clone(),
        next_sequence: inner.state.next_sequence,
        root,
        last_commit: inner.state.last_commit,
        through: inner.state.through,
        spent,
        capacity: inner.state.capacity,
        begun: inner.state.begun.clone(),
        lengths: inner.state.lengths.clone(),
    })
}

fn insert_version_snapshot(inner: &mut Inner, id: u64, snapshot: VersionSnapshot) {
    if inner.version_states.insert(id, snapshot).is_some() {
        inner.version_state_order.retain(|&existing| existing != id);
    }
    inner.version_state_order.push_back(id);
    while inner.version_states.len() > MAX_VERSION_STATES {
        let Some(oldest) = inner.version_state_order.pop_front() else {
            break;
        };
        inner.version_states.remove(&oldest);
    }
}

fn prune_version_states(inner: &mut Inner, head: &layout::Head) {
    inner.version_states.retain(|id, snap| {
        !inner.dropped.contains(id)
            && (snap.through.is_some_and(|at| at >= head.end)
                || head.version(*id).is_some()
                || inner.cuts.iter().any(|(_, cut)| cut.id == *id))
    });
    inner.version_state_order.retain(|id| inner.version_states.contains_key(id));
}

struct Inner {
    /// As of the last segment acknowledged.
    state: State,
    /// Where its next segment goes: its number, the segment it follows, the last it took, and the
    /// cell's next sequence number as of that.
    chain: Chain,
    /// The segments taken and not yet acknowledged.
    pending: BTreeMap<u64, Pending>,
    /// The newest checkpoint, its own or the one the head named as it took it.
    checkpoint: Option<u64>,
    /// Why it stopped, if it did.
    stopped: Option<Error>,
    /// cladefs: the versions dropped, which no acknowledgement names, local ones among them, cut
    /// by segments not yet acknowledged (TASK-476).
    dropped: BTreeSet<u64>,
    /// cladefs (layout 39): dropped IDs inherited from `held.head.dropped` across takes or
    /// same-epoch continuations so cuts not yet uploaded to the bucket stay suppressed when local
    /// WAL replays on a new epoch, while fresh retries of already-gone IDs are omitted (review 853
    /// #5000, review 855 #5003).
    inherited_dropped: BTreeSet<u64>,
    /// cladefs (layout 39): what its next state is numbered: past every number it handed out
    /// ([`Writer::numbered`]), whether or not that state landed or counted.
    next_state: u64,
    /// cladefs (layout 39): the versions cut by segments acknowledged, each with its segment,
    /// that no state counted names yet.
    cuts: Vec<(u64, layout::NewVersion)>,
    /// cladefs (layout 39): the segments acknowledged since the newest state counted.
    since_state: u64,
    /// cladefs (layout 39): the segment cutting each version, as its writer took it: which of
    /// those dropped a state's `end` covers, so that it names them dropped no more.
    cut_at: BTreeMap<u64, u64>,
    /// cladefs (layout 39): any state whose `PUT` was initiated but not yet counted (review 850
    /// #4978), preventing a cancelled `acknowledge` or `write_state` from rolling back published
    /// bucket state.
    uncounted_pub: Option<UncountedPub>,
    /// Whether a layout-39 state publication (`write_state` or fused `acknowledge_by_get`) is
    /// currently executing under `self.held`, so concurrent non-version-cutting `acknowledge_by_get`
    /// calls do not mistake its in-flight `uncounted_pub` for a cancelled publication and stall on
    /// `self.held` (board 16672).
    in_flight_state: bool,
    /// cladefs: bounded, structurally shared snapshots captured when each version's cutting
    /// segment is acknowledged and pruned on explicit drops, rolling `keep_last` retention, and
    /// FIFO cap so live forks (`Uploader::fork_version`) pass `CheckpointHint::State` without
    /// re-reading checkpoints or segments or leaking memory (board 16540, review 826 #4876/#4877).
    version_states: BTreeMap<u64, VersionSnapshot>,
    version_state_order: std::collections::VecDeque<u64>,
    /// Shared copy of `state.spent` reused across version cuts while no own extent is freed.
    cached_spent: Option<Arc<extent_frame::spent::Spent>>,
    /// Shared copy of `state.root` reused across version cuts while `root` is unchanged.
    cached_root: Option<Option<Arc<[u8]>>>,
    /// Mirror of `held.head.wal` for lock-free/sync reads (`Writer::wal`).
    wal: Option<[u8; 16]>,
    /// True after a `Writer::set_wal` future was dropped while its `head::swap` was in flight
    /// (review 899 #5288): the next `set_wal` must reconcile against `head::read` before
    /// short-circuiting or swapping, and `held_for_handoff` returns `None`.
    wal_uncertain: bool,
}

/// What an acknowledgement names ([`Writer::naming`]): the last segment and the versions cut at
/// the ends of those it names, each with its segment.
struct Naming {
    through: u64,
    cuts: Vec<(u64, layout::NewVersion)>,
}

struct Pending {
    footer: Footer,
    /// The length of its data ([`Objects::data_len`]).
    data_len: u64,
    /// Its object, and those of its extents stored on their own, uploaded first, until they are
    /// uploaded.
    objects: Option<(Body, Vec<(String, Body)>)>,
}

impl<B: Bucket> Writer<B> {
    /// Takes `cell` over: its head, as `holder`, which must differ from every other taking's, of
    /// the placement whose fencing token is `token`, given the keys it lacks
    /// ([`crate::keys::taking`]): its KEK unwrapped by `kms`, the host's; then its state, recovered
    /// from it once it holds it. What takes a cell outside the daemon: tools, tests.
    pub async fn open_under(
        bucket: Arc<B>,
        cell: CellId,
        (holder, token): (u64, u64),
        kms: &Arc<crate::keys::CachingKms>,
    ) -> Result<Self, Error> {
        let read = head::read(&*bucket, cell).await?;
        let taking = head::Taking { holder, token, ..head::Taking::default() };
        let (held, keys) = crate::keys::taking(&*bucket, kms, cell, read, taking).await?;
        let ring = crate::keys::ring(&*bucket, &keys, cell, &held.head, true).await?;
        Self::holding(bucket, cell, held, None, ring, Open::Eager).await
    }

    /// [`Writer::open_under`], opening lazily ([`Open::Lazy`]): its first state, written in the
    /// background, counted by its first acknowledgement or [`Writer::settle`].
    #[cfg(any(test, feature = "testing"))]
    pub async fn open_lazily(
        bucket: Arc<B>,
        cell: CellId,
        holder: u64,
        token: u64,
    ) -> Result<Self, Error> {
        let kms = crate::keys::testing::host_kms();
        let read = head::read(&*bucket, cell).await?;
        let taking = head::Taking { holder, token, ..head::Taking::default() };
        let (held, keys) = crate::keys::taking(&*bucket, &kms, cell, read, taking).await?;
        let ring = crate::keys::ring(&*bucket, &keys, cell, &held.head, true).await?;
        Self::holding(bucket, cell, held, None, ring, Open::Lazy).await
    }

    /// [`Writer::open_under`] the tests' KMS (`keys::testing`): every test's writer encrypts
    /// (TASK-411.28).
    #[cfg(any(test, feature = "testing"))]
    pub async fn open(
        bucket: Arc<B>,
        cell: CellId,
        holder: u64,
        token: u64,
    ) -> Result<Self, Error> {
        let kms = crate::keys::testing::host_kms();
        Self::open_under(bucket, cell, (holder, token), &kms).await
    }

    /// Takes an unpromoted ephemeral-promotion head (`end == 0`, `token == u64::MAX`) under the
    /// tests' KMS (board 14975, review 231 finding 1171).
    #[cfg(any(test, feature = "testing"))]
    pub async fn open_for_promotion(
        bucket: Arc<B>,
        cell: CellId,
        holder: u64,
    ) -> Result<Self, Error> {
        let kms = crate::keys::testing::host_kms();
        let read = head::read(&*bucket, cell).await?;
        let taking =
            head::Taking { holder, token: 0, for_promotion: true, ..head::Taking::default() };
        let (held, keys) = crate::keys::taking(&*bucket, &kms, cell, read, taking).await?;
        let ring = crate::keys::ring(&*bucket, &keys, cell, &held.head, true).await?;
        Self::holding(bucket, cell, held, None, ring, Open::Eager).await
    }

    /// The writer of `cell`, whose head its taking took, `held`, holding `keys`, its cell's ring
    /// (TASK-411.3): its state recovered from the head it took, anew, or on from `before`, a
    /// recovery of it made before the taking ([`recovery::recover_on`]), which reads only what came
    /// since (TASK-165.11).
    ///
    /// cladefs: of a claim of a record of layout 39 (doc-33, Take steps 2-5), it opens the taking
    /// first: freezes where the epoch it goes on from ends ([`states::freeze`]), recovers to there,
    /// writes its first state, carrying what it froze, and reads the record, which must be its
    /// claim still; it acknowledges nothing before. A first claim, which opened the cell at once,
    /// has nothing to freeze. Opening lazily (`open`, [`Open::Lazy`]), it is open once recovered,
    /// its first state's PUT begun but not awaited.
    pub async fn holding(
        bucket: Arc<B>,
        cell: CellId,
        mut held: Held,
        before: Option<Recovered>,
        keys: Arc<Ring>,
        open: Open,
    ) -> Result<Self, Error> {
        // Its take's steps boxed, the freeze, the recovery and the first state (board 16360): each
        // holds a walk or a recovery of the cell's objects, which inline would make this future,
        // and every future up an opening's chain holding it, as large, each copied two or three
        // times into its poll's frame in a debug build: past a madsim test thread's stack.
        let opens_later = std::mem::take(&mut held.opens_later);
        // The versions its claim's read found named, acknowledged if no take was mid-way then: the
        // newest state its predecessor's, the epoch before its own, or the 38 head this claim
        // converted. Else a newer predecessor's state may land yet, naming versions another
        // take loses (review 739): none listed until its first state counts.
        let trusted = match held.head.state {
            Some((of, _)) => of.checked_add(1) == Some(held.head.epoch),
            None => held.head.legacy.is_some() && held.head.paths.from == held.head.epoch,
        };
        let claimed_versions = if trusted { held.head.versions.clone() } else { Vec::new() };
        // The footers its freeze's walk read, which its recovery reads no more.
        let mut walked = recovery::Footers::new();
        if opens_later {
            let (mut frozen, footers) =
                Box::pin(states::freeze(&*bucket, cell, &held, &keys)).await?;
            if frozen.fast_wal.is_some() || frozen.level == Some(layout::Fsync::FastWal) {
                return Err(Error::Corrupt(format!(
                    "{cell}: cell state names Fast WAL (doc-29, hotbed question 711), which has \
                     been removed; refusing to open as a Standard cell because acknowledged \
                     commits may sit in a fast WAL bucket alone"
                )));
            }
            // cladefs: naming what it named, its versions among them (rule `versions_carried`).
            if !rules().versions_carried {
                frozen.versions.clear();
            }
            held.head = frozen;
            walked = footers;
        }
        let epoch = held.head.epoch;
        let (origin, named) = (held.head.origin(), Some(held.head.clone()));
        let recovered = match before {
            None => {
                let recovering =
                    recovery::recover_from_with(&*bucket, cell, origin, named, &keys, &walked);
                Box::pin(recovering).await
            }
            Some(before) => {
                let recovering =
                    recovery::recover_on_with(&*bucket, origin, before, named, &keys, &walked);
                Box::pin(recovering).await
            }
        };
        let Recovered { state, layer, freed: recovered_freed, .. } = recovered?;
        let chain = chain_of(cell, epoch, held.head.end, &state);
        let taken = TakenCell::of(held.head.clone(), &state, chain);
        let storage = bucket.storage_for(cell).await?;
        let checkpoint = held.head.checkpoint.map(|(segment, _)| segment);
        let (states, holder, paths) = (held.head.of_states(), held.head.holder, held.head.paths);
        let next_state = held.head.state.filter(|&(of, _)| of == epoch).map_or(0, |(_, n)| n + 1);
        let inherited_dropped: BTreeSet<u64> = held.head.dropped.iter().copied().collect();
        let dropped = inherited_dropped.clone();
        let initial_wal = held.head.wal;
        let lazy = open == Open::Lazy;
        let mut writer = Self {
            bucket,
            cell,
            epoch,
            budget: Budget::new(Limits::UNBOUNDED),
            taken,
            held: futures::lock::Mutex::new(held),
            inner: Mutex::new(Inner {
                state,
                chain,
                pending: BTreeMap::new(),
                checkpoint,
                stopped: None,
                dropped,
                inherited_dropped,
                next_state,
                cuts: Vec::new(),
                since_state: 0,
                cut_at: BTreeMap::new(),
                uncounted_pub: None,
                in_flight_state: false,
                version_states: BTreeMap::new(),
                version_state_order: std::collections::VecDeque::new(),
                cached_spent: None,
                cached_root: None,
                wal: initial_wal,
                wal_uncertain: false,
            }),
            keys,
            layer,
            recovered_freed,
            storage: std::sync::atomic::AtomicU32::new(storage),
            states,
            holder,
            paths,
            first: None,
        };
        match (opens_later, lazy) {
            (false, _) => {}
            // Its first state's PUT begun, counted before anything is acknowledged.
            (true, true) => writer.first = Some(writer.first_state(claimed_versions).await?),
            // Its first state, then the GET: open, or taken over since, opened nothing.
            (true, false) => Box::pin(writer.write_state(true, |head| head)).await?,
        }
        Ok(writer)
    }

    /// cladefs: a lazy open's first state ([`Open::Lazy`], doc-33 Take step 4): what it froze
    /// and carries, its `end` the frozen one, as an eager open's would be; its PUT begun in the
    /// background, the writer holding it as written, its next state numbered after it.
    async fn first_state(&self, named: Vec<layout::Version>) -> Result<First, Error> {
        let mut held = self.held.lock().await;
        let prepared = self.prepare_state(&held, |head| head)?;
        let n = self.numbered();
        let state = layout::EpochState::of(&prepared.next, self.epoch, n);
        let (bucket, cell) = (self.bucket.clone(), self.cell);
        let put = async move {
            failpoint!("writer::first_state");
            states::create(&*bucket, cell, &state).await
        };
        let put =
            futures::FutureExt::shared(Box::pin(put) as futures::future::BoxFuture<'static, _>);
        self.landed_state(&mut held, prepared, n)?;
        Ok(First { put, counted: std::sync::atomic::AtomicBool::new(false), named })
    }

    /// cladefs: whether its taking counts: opened eagerly, or its lazy open's first state counted
    /// by a GET ([`Writer::settle`]). Until then nothing it recovered may be told uploaded: the
    /// segments its take walked past the newest state's end may yet be lost to a take going on
    /// from a late state of an earlier epoch.
    pub fn counted(&self) -> bool {
        self.uncounted().is_none()
    }

    /// cladefs: its lazy open's first state, if no GET counted it yet.
    fn uncounted(&self) -> Option<&First> {
        let first = self.first.as_ref()?;
        (!first.counted.load(std::sync::atomic::Ordering::Acquire)).then_some(first)
    }

    /// cladefs: counts its lazy open's first state ([`Open::Lazy`], doc-33 Take step 5): its PUT
    /// awaited, then a GET of the record, which must find the claim still; a writer taken over
    /// stops, having acknowledged nothing. What a writer with nothing to commit counts it by, its
    /// host driving it at the open, so that a cell opened only to be read is not left mid-take.
    /// Nothing to do for one that opened eagerly, or whose first acknowledgement counted it.
    pub async fn settle(&self) -> Result<(), Error> {
        let Some(first) = self.uncounted() else { return Ok(()) };
        if let Some(error) = &self.inner().stopped {
            return Err(error.clone());
        }
        if let Err(error) = first.put.clone().await {
            return Err(self.stop(error));
        }
        if let Err(error) = states::count(&*self.bucket, self.cell, (self.epoch, self.holder)).await
        {
            return Err(self.stop(error));
        }
        self.count_first(first)
    }

    /// cladefs: `first`, counted by a GET that found the claim still: unless the writer stopped
    /// meanwhile, another of its GETs finding it taken over, whose answer then came first (review
    /// 739; specs/bucket's `Ready` where a GET's answer applies). Under the lock that stops it.
    fn count_first(&self, first: &First) -> Result<(), Error> {
        let inner = self.inner();
        if let Some(error) = &inner.stopped {
            return Err(error.clone());
        }
        first.counted.store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Uploads within `budget`, which it shares with other writers, a host's: each object read only
    /// once the budget has room for it, and held only while it goes. Alone, a writer's uploads are
    /// bounded only by how many at once it is asked for.
    pub fn uploading_within(self, budget: Arc<Budget>) -> Self {
        Self { budget, ..self }
    }

    /// cladefs: whether it is a writer of format 39, its progress in states (doc-33).
    pub fn of_states(&self) -> bool {
        self.states
    }

    /// The upload memory budget shared by this writer and its fast WAL path (doc-29).
    pub fn budget(&self) -> &Arc<Budget> {
        &self.budget
    }

    /// cladefs: the keys of its cell's epochs (doc-33, Keys): where its own objects go, and its
    /// cell's earlier ones are.
    pub fn paths(&self) -> layout::Paths {
        self.paths
    }

    /// cladefs: how it frames its segments' objects: its bucket's format and its cell's paths
    /// ([`layout::Framing`]).
    pub fn framing(&self) -> layout::Framing {
        layout::Framing { format: self.bucket_format(), paths: self.paths }
    }

    /// The active storage format ratchet version for this writer's cell's owning bucket
    /// (board 15200).
    pub fn storage(&self) -> u32 {
        self.storage.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The bucket layout format version gated by this writer's cell's owning bucket ratchet
    /// (doc-28, board 15048, board 15200).
    pub fn bucket_format(&self) -> u32 {
        layout::format_for_storage(self.storage())
    }

    /// Highest segment replayed past the starting checkpoint during takeover that freed extents
    /// (board 14284).
    pub fn recovered_freed(&self) -> Option<u64> {
        self.recovered_freed
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    /// The bucket it writes to: for tests.
    #[cfg(test)]
    pub(crate) fn bucket(&self) -> &B {
        &self.bucket
    }

    pub fn cell(&self) -> CellId {
        self.cell
    }

    /// cladefs: the keys it reads and encrypts under (TASK-411.3).
    pub fn keys(&self) -> &Arc<Ring> {
        &self.keys
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// What it found taking the cell over, the head as it took it: what a host's write-ahead
    /// log is put after ([`Wal::rebase`](crate::Wal::rebase)), before the writer takes a segment.
    pub fn taken(&self) -> &TakenCell {
        &self.taken
    }

    /// cladefs: the decoded state its recovery started from, if it started from one, whose map of
    /// the extents its state shares ([`Recovered::layer`], TASK-453).
    pub fn layer(&self) -> Option<Arc<State>> {
        self.layer.clone()
    }

    /// The cell's state as of the last segment acknowledged.
    pub fn state(&self) -> State {
        self.inner().state.clone()
    }

    /// Returns the authenticated [`State`] bound to `(self.cell, at)` for `version`, if this
    /// writer holds it in memory within the bounded snapshot caps (either captured when
    /// `version`'s cutting segment was acknowledged, or because `self.state()` is still at `at`)
    /// (board 16540).
    ///
    /// Only bounded, structurally shared [`VersionSnapshot`] clones occur under the writer mutex;
    /// materializing owned `Spent` / `root` buffers happens after releasing the lock, and states
    /// exceeding the inline caps return `None` so callers fall back to bucket recovery outside the
    /// lock (review 826 #4877, review 834 #4915).
    pub fn version_state(&self, version: u64, at: u64) -> Option<Arc<State>> {
        let snapshot = {
            let mut inner = self.inner();
            if let Some(snap) = inner
                .version_states
                .get(&version)
                .filter(|snap| snap.cell == self.cell && snap.through == Some(at))
            {
                Some(snap.clone())
            } else if inner.state.cell == self.cell && inner.state.through == Some(at) {
                capture_version_snapshot(&mut inner)
            } else {
                None
            }
        }?;
        Some(snapshot.into_state())
    }

    /// Number of version snapshots currently cached in this writer (for tests verifying rolling
    /// retention pruning and bounded memory; review 826 #4876/#4877).
    #[cfg(any(test, feature = "testing"))]
    pub fn version_state_count(&self) -> usize {
        self.inner().version_states.len()
    }

    /// The tag of the cell's last commit, as of the last segment acknowledged.
    pub fn last_commit(&self) -> Option<u64> {
        self.inner().state.last_commit
    }

    /// Where `extent` is, as of the last segment acknowledged, if the cell holds it.
    pub fn location(&self, extent: ExtentId) -> Option<Location> {
        self.inner().state.extents.get(&extent).cloned()
    }

    /// Where the writer's next segment goes: its chain, as of the last segment it took, which
    /// stamps the footer of the next, a cell's or a batch's ([`Writer::add_segment`]). The
    /// cell's next sequence number it names is what the guest mints from.
    pub fn chain(&self) -> Chain {
        self.inner().chain
    }

    /// Why the writer stopped, if it did.
    pub fn stopped(&self) -> Option<Error> {
        self.inner().stopped.clone()
    }

    /// The POSIX WAL UUIDv7 currently recorded on this writer's cell head, if any (board 16717).
    pub fn wal(&self) -> Option<[u8; 16]> {
        self.inner().wal
    }

    /// Reconciles `held` ETag and `Record::wal` against object storage after an earlier
    /// cancelled `set_wal` swap whose remote outcome was unknown (review 899 #5288).
    async fn reconcile_wal_if_uncertain(&self, held: &mut head::Held) -> Result<(), Error> {
        if !self.inner().wal_uncertain {
            return Ok(());
        }
        let read = match head::read(&*self.bucket, self.cell).await {
            Ok(read) => read,
            Err(error) => return Err(self.stop(Error::from(error))),
        };
        let refreshed = match read.into_held() {
            Ok(Some(refreshed))
                if (refreshed.head.epoch, refreshed.head.holder) == (self.epoch, self.holder)
                    && !refreshed.head.deleted()
                    && !refreshed.head.shredded =>
            {
                refreshed
            }
            Ok(_) => return Err(self.stop(Error::Fenced)),
            Err(error) => return Err(self.stop(error)),
        };
        let opens_later = held.opens_later;
        let remote_wal = refreshed.head.wal;
        *held = refreshed;
        held.opens_later = opens_later;
        let mut inner = self.inner();
        inner.wal = remote_wal;
        inner.wal_uncertain = false;
        Ok(())
    }

    /// Conditionally updates `Record::wal` on `<C>head` to `wal` (board 16717), respecting the
    /// bucket's rewrite pacing (`Bucket::rewritable`) and `storage >= STORAGE_WAL` ratchet gate.
    ///
    /// Returns `Ok(true)` if the head object was swapped, `Ok(false)` if `Record::wal` already
    /// equaled `wal`, `Err(Error::FormatGated)` if setting `Some(_)` before the bucket is ratcheted
    /// to storage v7, or `Err(Error::Fenced)` (stopping the writer) if another writer took the
    /// cell over.
    pub async fn set_wal(&self, wal: Option<[u8; 16]>) -> Result<bool, Error> {
        if let Some(error) = &self.inner().stopped {
            return Err(error.clone());
        }
        if let Some(uuid) = wal {
            if !layout::is_valid_wal_uuid(uuid) {
                return Err(Error::Corrupt(format!(
                    "{}: invalid WAL UUIDv7 {}",
                    self.cell,
                    layout::format_wal_uuid(uuid)
                )));
            }
            if !self.states {
                return Err(Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_WAL,
                    gated: self.storage(),
                });
            }
            let mut storage = self.storage();
            if storage < layout::STORAGE_WAL {
                storage = self.bucket.storage_for(self.cell).await?;
                self.storage.store(storage, std::sync::atomic::Ordering::Release);
            }
            if storage < layout::STORAGE_WAL {
                return Err(Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_WAL,
                    gated: storage,
                });
            }
        }
        {
            let inner = self.inner();
            if !inner.wal_uncertain && inner.wal == wal {
                return Ok(false);
            }
        }
        failpoint!("writer::set_wal");
        self.bucket.rewritable(&layout::head(self.cell)).await;
        let mut held = self.held.lock().await;
        if let Some(error) = &self.inner().stopped {
            return Err(error.clone());
        }
        let was_uncertain = self.inner().wal_uncertain;
        self.reconcile_wal_if_uncertain(&mut held).await?;
        // When an earlier `set_wal` was cancelled (`was_uncertain`), its delayed conditional PUT
        // could still land against the old ETag even if our GET saw `held.head.wal == wal`: always
        // execute a fencing `head::swap` to advance the ETag before acknowledging (review 916 #5345).
        if !was_uncertain && held.head.wal == wal {
            self.inner().wal = wal;
            return Ok(false);
        }
        let mut next = held.head.clone();
        next.wal = wal;
        struct UncertainGuard<'a, B: Bucket> {
            writer: &'a Writer<B>,
            armed: bool,
        }
        impl<B: Bucket> Drop for UncertainGuard<'_, B> {
            fn drop(&mut self) {
                if self.armed {
                    self.writer.inner().wal_uncertain = true;
                }
            }
        }
        let mut guard = UncertainGuard { writer: self, armed: true };
        let swapped = head::swap(&*self.bucket, self.cell, &held, next).await;
        guard.armed = false;
        match swapped {
            Ok(swapped) => {
                *held = swapped;
                let mut inner = self.inner();
                inner.wal = wal;
                inner.wal_uncertain = false;
                Ok(true)
            }
            Err(err @ Error::FormatGated { .. }) => Err(err),
            Err(error) => Err(self.stop(error)),
        }
    }

    fn stop(&self, error: Error) -> Error {
        let mut inner = self.inner();
        // Release any retained framed segment bodies immediately so a failed writer never holds
        // uncharged upload payloads in memory after its budget slot is dropped (board 15048,
        // review 241 finding 1253).
        for pending in inner.pending.values_mut() {
            pending.objects = None;
        }
        inner.stopped.get_or_insert(error).clone()
    }

    /// Takes a segment, `objects`, as the next to upload ([`Writer::upload`]): one a cell closed,
    /// or a segment builder's ([`SegmentBuilder`](crate::SegmentBuilder)), closed on the writer's
    /// chain. Its footer must be the next the chain would have stamped ([`Chain::admit`]), and the
    /// objects of the extents it says are stored on their own must come with it, by their keys.
    /// Returns its number.
    pub fn add_segment(&self, objects: Objects) -> Result<u64, Error> {
        let Objects { footer, segment: framed, own, data_len } = objects;
        let mut inner = self.inner();
        if let Some(error) = &inner.stopped {
            return Err(error.clone());
        }
        let chain = inner.chain.admit(&footer)?;
        let keys: BTreeSet<&str> = own.iter().map(|(key, _)| key.as_str()).collect();
        for (extent, location) in footer.own(self.paths) {
            if !keys.contains(&*location.key) {
                return Err(Error::Corrupt(format!("{extent:?} is stored at {}", location.key)));
            }
        }
        inner.chain = chain;
        let segment = footer.segment;
        for cut in &footer.contents.versions {
            inner.cut_at.insert(cut.id, segment);
        }
        let pending = Pending { footer, data_len, objects: Some((framed, own)) };
        inner.pending.insert(segment, pending);
        Ok(segment)
    }

    /// Uploads segment `segment`: its extents stored on their own, a few at once, then it, its
    /// bytes ending with the footer it was taken with, each at a key naming the writer's epoch,
    /// which no other writer writes. cladefs: in a span of its own, `upload.segment`, its bucket's
    /// requests children of it (`crate::trace`, TASK-258).
    pub async fn upload(&self, segment: u64) -> Result<(), Error> {
        let span = trace::Span::start("upload.segment");
        span.set_cell(self.cell);
        span.set_count(trace::SEGMENT, segment);
        let uploaded = span.around(self.upload_segment(segment, &span, false)).await;
        span.result(&uploaded);
        uploaded
    }

    /// cladefs: uploads `segment` using a [`fetch::Slot`] already acquired on [`Self::budget`]
    /// before the caller read and framed the in-memory segment body (board 15005, review 236
    /// finding 1223), keeping the slot held until the segment's in-memory `Body` is dropped on
    /// completion without double-charging `self.budget`.
    pub async fn upload_pregranted(
        &self,
        segment: u64,
        slot: crate::fetch::Slot,
    ) -> Result<(), Error> {
        let span = trace::Span::start("upload.segment");
        span.set_cell(self.cell);
        span.set_count(trace::SEGMENT, segment);
        let uploaded = span.around(self.upload_segment(segment, &span, true)).await;
        drop(slot);
        span.result(&uploaded);
        uploaded
    }

    /// Uploads segment `segment`, as [`Writer::upload`] says, saying its extents and bytes on
    /// `span`.
    async fn upload_segment(
        &self,
        segment: u64,
        span: &trace::Span,
        pregranted: bool,
    ) -> Result<(), Error> {
        let (footer, framed, own) = {
            let inner = self.inner();
            // Always surface a stored permanent error instead of reporting `Ok(())` for pending
            // segments whose bodies `Writer::stop` discarded (board 15127, review 243 #1278).
            if let Some(error) = &inner.stopped {
                return Err(error.clone());
            }
            let Some((footer, framed, own)) = inner.pending.get(&segment).and_then(|pending| {
                let (framed, own) = pending.objects.clone()?;
                Some((pending.footer.clone(), framed, own))
            }) else {
                return Ok(());
            };
            (footer, framed, own)
        };
        // Upload own-extents, validating each framed own-extent's part CRCs and structure before
        // publishing (board 12295).
        span.set_count(trace::EXTENTS, own.len() as u64);
        let bytes = framed.len + own.iter().map(|(_, body)| body.len).sum::<u64>();
        span.set_count(trace::BYTES, bytes);
        let creates = futures::stream::iter(own).map(|(key, body)| async move {
            let check = |bytes: &[u8]| {
                extent_frame::check(bytes).map_err(|err| Error::Corrupt(format!("{key}: {err}")))
            };
            match self.create(&key, &body, check).await? {
                Created::Created(_) => Ok(()),
                Created::Exists(_) => Err(Error::Corrupt(format!("{key} holds another extent"))),
            }
        });
        // cladefs: in a simulation, one at a time, as a host short of connections would (doc-24).
        let at_once = if crate::buggify!(0.5) { 1 } else { OWN_AT_ONCE };
        if let Err(error) = creates.buffer_unordered(at_once).try_collect::<()>().await {
            return Err(self.stop(error));
        }
        let key = self.paths.segment(self.cell, segment, self.epoch);
        let taken = |bytes: &[u8]| {
            let keys = self.keys.of(self.cell.id);
            match layout::Segment::footer_under(bytes, &keys)? == footer {
                true => Ok(()),
                false => Err(Error::Corrupt(format!("{key} ends with another footer than taken"))),
            }
        };
        failpoint!("writer::upload");
        let created = if pregranted {
            self.create_pregranted(&key, &framed, taken).await
        } else {
            self.create(&key, &framed, taken).await
        };
        match created {
            Err(error) => Err(self.stop(error)),
            Ok(Created::Created(_)) => {
                failpoint!("writer::uploaded");
                let mut inner = self.inner();
                if let Some(pending) = inner.pending.get_mut(&segment) {
                    pending.objects = None;
                }
                Ok(())
            }
            // Another object at its key, which only this writer writes: a key written twice.
            Ok(Created::Exists(_)) => {
                Err(self.stop(Error::Corrupt(format!("{key} holds another segment"))))
            }
        }
    }

    /// Maximum consecutive local `EIO` retries when reading an admitted upload [`Body`]
    /// (board 15186, matching `local_cell::upload::MAX_LOCAL_EIO_RETRIES`).
    const MAX_BODY_EIO_RETRIES: u32 = 20;

    /// Reads `body` for upload, retrying transient local resource shortages (`EMFILE`, `ENFILE`,
    /// `ENOMEM`, `ENOSPC`, `EDQUOT`, `ENOBUFS`, `EAGAIN`, `Interrupted`, `WouldBlock`) and bounded
    /// local `EIO` without permanently stopping the writer (board 15186). When `acquire_budget` is
    /// true, acquires the memory budget slot per attempt and drops it across retry pauses so other
    /// uploads can make progress and free descriptors/memory.
    async fn read_body_for_upload(
        &self,
        key: &str,
        body: &Body,
        acquire_budget: bool,
    ) -> Result<(Vec<u8>, Option<crate::fetch::Slot>), Error> {
        let mut failures: u32 = 0;
        let mut eio_attempts: u32 = 0;
        loop {
            if let Some(error) = &self.inner().stopped {
                return Err(error.clone());
            }
            let grant = if acquire_budget {
                Some(self.budget.enter(Priority::Demand, body.len).1.await)
            } else {
                None
            };
            match body.read() {
                Ok(bytes) => return Ok((bytes, grant)),
                Err(err) => {
                    drop(grant);
                    if transient_local_resource(&err) {
                        failures = failures.saturating_add(1);
                        if failures == 1 {
                            log::warn!(
                                "cladefs: transient local error reading upload body for {key}: \
                                 {err}; retrying"
                            );
                        }
                        self.bucket.pause(failures).await;
                    } else if is_local_eio(&err) && eio_attempts < Self::MAX_BODY_EIO_RETRIES {
                        eio_attempts += 1;
                        failures = failures.saturating_add(1);
                        log::warn!(
                            "cladefs: local EIO reading upload body for {key} \
                             (attempt {eio_attempts}/{}): {err}; retrying",
                            Self::MAX_BODY_EIO_RETRIES
                        );
                        self.bucket.pause(failures).await;
                    } else {
                        return Err(Error::Read(format!("{key}: {err}")));
                    }
                }
            }
        }
    }

    /// Creates the object at `key` of `body`'s bytes, unless an object is there
    /// ([`bucket::create`]), once `check` passes them: read once the writer's budget has room for
    /// them, and held only until the create is done.
    async fn create(
        &self,
        key: &str,
        body: &Body,
        check: impl FnOnce(&[u8]) -> Result<(), Error>,
    ) -> Result<Created, Error> {
        let (bytes, _grant) = self.read_body_for_upload(key, body, true).await?;
        check(&bytes)?;
        Ok(bucket::create(&*self.bucket, key, bytes).await?)
    }

    async fn create_pregranted(
        &self,
        key: &str,
        body: &Body,
        check: impl FnOnce(&[u8]) -> Result<(), Error>,
    ) -> Result<Created, Error> {
        let (bytes, _grant) = self.read_body_for_upload(key, body, false).await?;
        check(&bytes)?;
        Ok(bucket::create(&*self.bucket, key, bytes).await?)
    }

    /// cladefs: the head as it last swapped it, or took it. Of layout 39, as its newest state
    /// counted names it, with the segments it acknowledged since.
    pub async fn head(&self) -> layout::Head {
        let head = self.held.lock().await.head.clone();
        match (self.states, self.inner().state.through) {
            (true, Some(through)) => head.holding(self.epoch, through.saturating_add(1)),
            _ => head,
        }
    }

    /// cladefs: the head as it last swapped it, or took it, with its object's version: what a
    /// later opening of the cell on this host goes on from without taking it again, if the head is
    /// still that ([`head::Read::left_by`], board 16305).
    pub async fn held(&self) -> Held {
        self.held.lock().await.clone()
    }

    /// Returns `held` for a same-epoch clean-close handoff on this host (`board 16305`) only when
    /// no epoch state has been minted or published past `held.head.state` (review 853 #4994).
    pub async fn held_for_handoff(&self) -> Option<Held> {
        let held = self.held.lock().await;
        let inner = self.inner();
        if inner.stopped.is_some() || inner.uncounted_pub.is_some() || inner.wal_uncertain {
            return None;
        }
        let expected_next =
            held.head.state.filter(|&(of, _)| of == self.epoch).map_or(0, |(_, n)| n + 1);
        if inner.next_state != expected_next {
            return None;
        }
        Some(held.clone())
    }

    /// Acknowledges the segments uploaded with every one before them, by swapping the cell's head
    /// to name them, with the condition that it is the one this writer last wrote ([`head`], doc-7,
    /// The head; TASK-407): a writer taken over, or a deleted cell's, fails, and stops. Returns the
    /// last segment acknowledged. cladefs: to the last that goes on with no commit, a commit
    /// spanning segments acknowledged with the segment it ends in, not part of it
    /// (`extent_frame::segment::Continued`, TASK-92.41): what a cell lets go of, once acknowledged,
    /// the bucket has whole, and a head names no commit begun. cladefs: the swap names the versions
    /// cut at the ends of the segments it names too ([`layout::Head::naming`], doc-18, TASK-476): a
    /// version is uploaded once it does. cladefs: one swap names all that is uploaded until the
    /// bucket's backend takes the head's next write ([`Bucket::rewritable`]): a cell's head is
    /// swapped no faster than the backend takes it, GCS about once a second, however many segments
    /// upload meanwhile (TASK-690). cladefs: and the checkpoint this writer landed since the head
    /// last named one, which costs it no swap of its own (doc-27 step 4, [`Writer::checkpoint`]).
    pub async fn acknowledge(&self) -> Result<Option<u64>, Error> {
        if self.states {
            return self.acknowledge_by_get().await;
        }
        if self.naming()?.is_none() {
            return Ok(self.inner().state.through);
        }
        failpoint!("writer::acknowledge");
        // Waited for before the head is held, which its other changes and readers wait for: its
        // store's turn for a write of the head (TASK-690).
        self.bucket.rewritable(&layout::head(self.cell)).await;
        let (through, pruned_ids) = {
            let mut held = self.held.lock().await;
            let Some(Naming { through, cuts }) = self.naming()? else {
                return Ok(self.inner().state.through);
            };
            if held.head.end <= through {
                // cladefs: those not dropped, as of now, holding the head: a drop that took it
                // first, between, found no version of these to unname (TASK-569).
                let named: Vec<_> = {
                    let inner = self.inner();
                    let kept = cuts.iter().filter(|(_, cut)| !inner.dropped.contains(&cut.id));
                    kept.map(|(seq, cut)| (*seq, cut)).collect()
                };
                let next_end = through.checked_add(1).ok_or_else(|| {
                    self.stop(Error::Corrupt(format!(
                        "{}: segment end overflow at {through}",
                        self.cell
                    )))
                })?;
                let mut next = held.head.clone().holding(self.epoch, next_end).naming(named);
                if let Some(landed) = self.landed(&held.head) {
                    next.checkpoint = Some((landed, self.epoch));
                }
                match head::swap(&*self.bucket, self.cell, &held, next).await {
                    Ok(swapped) => *held = swapped,
                    Err(error) => return Err(self.stop(error)),
                }
            }
            // Only check snapshot survival when this acknowledgment actually cut versions (and
            // only over the bounded cached/cut candidates rather than rebuilding a full set of all
            // retained head versions on every data-only swap; review 834 #4920).
            let pruned_ids: Option<Vec<u64>> = if cuts.is_empty() {
                None
            } else {
                let mut candidates: Vec<u64> = {
                    let inner = self.inner();
                    inner.version_states.keys().copied().collect()
                };
                candidates.extend(cuts.iter().map(|(_, cut)| cut.id));
                candidates.retain(|&id| held.head.version(id).is_none());
                (!candidates.is_empty()).then_some(candidates)
            };
            (through, pruned_ids)
        };
        self.retire(through)?;
        if let Some(pruned_ids) = pruned_ids {
            let mut inner = self.inner();
            for id in &pruned_ids {
                inner.version_states.remove(id);
            }
            inner.version_state_order.retain(|id| !pruned_ids.contains(id));
        }
        failpoint!("writer::acknowledged");
        Ok(self.inner().state.through)
    }

    /// cladefs: lets go of the segments to `through`, acknowledged, applying them to its state;
    /// none once it stopped, its error then: an acknowledgement's GET answered after another of
    /// its GETs found it taken over applies nothing (specs/bucket's `AckApplyWith`, `Ready`;
    /// review 738).
    fn retire(&self, through: u64) -> Result<(), Error> {
        let mut inner = self.inner();
        self.retire_locked(&mut inner, through)
    }

    fn retire_locked(&self, inner: &mut Inner, through: u64) -> Result<(), Error> {
        if let Some(error) = &inner.stopped {
            return Err(error.clone());
        }
        while let Some(entry) = inner.pending.first_entry() {
            if *entry.key() > through {
                break;
            }
            let Pending { footer, data_len, .. } = entry.remove();
            if footer.contents.frees.iter().any(|extent| extent.cell == self.cell.id) {
                inner.cached_spent = None;
            }
            if footer.contents.root.is_some() {
                inner.cached_root = None;
            }
            inner.state.apply(&footer, data_len, self.paths);
            inner.since_state = inner.since_state.saturating_add(1);
            if !footer.contents.versions.is_empty()
                && let Some(snapshot) = capture_version_snapshot(inner)
            {
                for cut in &footer.contents.versions {
                    if !inner.dropped.contains(&cut.id) {
                        insert_version_snapshot(inner, cut.id, snapshot.clone());
                    }
                }
            }
        }
        Ok(())
    }

    /// cladefs: [`Writer::acknowledge`] of a writer of layout 39 (doc-33, Acknowledge): the
    /// segments uploaded with every one before them, to the last ending a commit, fixed before
    /// (rule `prefix_before_get`), then one GET of the record, which must find it this writer's
    /// taking still ([`states::count`]), with no lock nor spacing: a GET may be in flight while
    /// segments upload, and one covers every segment that returned before it was sent. A state
    /// follows inline only if what it acknowledged cuts a version (or an abandoned uncounted
    /// publication must be counted); the periodic [`STATE_EVERY`] state runs off the
    /// acknowledgement reply path via [`Writer::periodic_state_due`] and
    /// [`Writer::write_periodic_state`] (board 16672).
    ///
    /// Board 16543: when `prefix_before_get` holds, no lazy-open first state is uncounted
    /// (`~s.lazy`), and a state write is already due for `(through, cuts)` (such as a live fork's
    /// scratch version cut), fuse `PUT state` + `GET head` so a single confirmation `GET head`
    /// counts BOTH the uploaded segment prefix `..=through` AND the state naming it (3 sequential
    /// bucket requests `PUT seg -> PUT state -> GET head` instead of 4). The remaining 3 steps are
    /// each strictly required by `specs/bucket/Bucket.tla` (`MayAck`, `WriteState`,
    /// `prefix_before_get`, `states_trusted`): segments must land before a state names their `end`,
    /// and the confirmation `GET head` must follow `PUT state` to prove the writer was not taken
    /// over before either landed.
    async fn acknowledge_by_get(&self) -> Result<Option<u64>, Error> {
        let Some(Naming { through, cuts, .. }) = self.naming()? else {
            // Nothing new: what it recovered is acknowledged only once its lazy open's first
            // state counts (review 739), and any retired version cuts or previously abandoned
            // uncounted state publication must be counted before returning (review 850 #4978,
            // review 914 #5339). Capture `acked` under the SAME `inner` lock as the barrier check
            // so returning cannot race ahead to a newer segment whose version cut is still
            // unpublished (review 918 #5367).
            self.settle().await?;
            let (acked, due) = self.inline_barrier_snapshot();
            if due {
                self.write_state(false, |head| head).await?;
            }
            return Ok(acked);
        };
        failpoint!("writer::acknowledge");
        // A lazy open's first state returned first, so that this GET counts it with the prefix
        // (rule `state_before_ack`; specs/bucket's `MayAck`, `CountsFirst`).
        let first = self.uncounted().filter(|_| rules().state_before_ack);
        if first.is_none() && rules().prefix_before_get && self.state_due_for(through, &cuts)? {
            // Ensure any lazy-open first state is fully settled before writing a subsequent state
            // (`specs/bucket`'s `WriteState`, `~s.lazy`).
            self.settle().await?;
            let mut held = self.held.lock().await;
            let _in_flight = self.enter_in_flight_state();
            let prepared = self.prepare_state_with(&held, Some((through, &cuts)), |head| head)?;
            let needs_write = prepared.next != held.head || self.inner().uncounted_pub.is_some();
            if needs_write {
                let n = self.numbered();
                let state = layout::EpochState::of(&prepared.next, self.epoch, n);
                failpoint!("writer::state");
                // Record the monotonic publication floor BEFORE `states::create` so a future
                // cancelled after `PUT state` and before `GET head` can never roll back published
                // state on a subsequent `share_version` / `drop_versions` / `checkpoint` (review
                // 850 #4978).
                self.record_uncounted_pub(&prepared);
                let written = async {
                    states::create(&*self.bucket, self.cell, &state).await?;
                    states::count(&*self.bucket, self.cell, (self.epoch, self.holder)).await
                };
                if let Err(error) = written.await {
                    return Err(self.stop(error));
                }
                failpoint!("writer::counted");
                let acked = {
                    let mut inner = self.inner();
                    if let Some(error) = &inner.stopped {
                        return Err(error.clone());
                    }
                    self.landed_state_locked(&mut inner, &mut held, prepared, n)?;
                    Self::published_through_locked(&inner, &held)
                };
                drop(_in_flight);
                drop(held);
                failpoint!("writer::acknowledged");
                return Ok(acked);
            }
            let done = {
                let inner = self.inner();
                Self::published_through_locked(&inner, &held)
            };
            if let Some(done) = done
                && done >= through
            {
                drop(_in_flight);
                drop(held);
                failpoint!("writer::acknowledged");
                return Ok(Some(done));
            }
            drop(_in_flight);
            drop(held);
        }
        if let Some(first) = first
            && let Err(error) = first.put.clone().await
        {
            return Err(self.stop(error));
        }
        if let Err(error) = states::count(&*self.bucket, self.cell, (self.epoch, self.holder)).await
        {
            return Err(self.stop(error));
        }
        if let Some(first) = first {
            self.count_first(first)?;
        }
        failpoint!("writer::counted");
        // Without the rule, as specs/bucket's NoPrefixBeforeGet shows it needed: what was uploaded
        // by the GET's answer, segments that returned after it was sent among it.
        let (through, cuts) = match rules().prefix_before_get {
            true => (through, cuts),
            false => match self.naming()? {
                Some(now) if now.through > through => (now.through, now.cuts),
                _ => (through, cuts),
            },
        };
        let (acked, due) = {
            // Retire segments and publish their cuts under the same `inner` lock so a concurrent
            // `landed_state` cannot observe the snapshot before its cut is in `inner.cuts`
            // (review 834 #4916), and capture `acked` under that same lock so returning cannot
            // race ahead to a newer segment whose version cut is still unpublished (review 918
            // #5367).
            let mut inner = self.inner();
            let before = inner.state.through;
            self.retire_locked(&mut inner, through)?;
            let fresh = cuts.into_iter().filter(|(at, _)| before.is_none_or(|done| *at > done));
            let fresh: Vec<_> = fresh.filter(|(at, _)| *at <= through).collect();
            inner.cuts.extend(fresh);
            // Periodic `STATE_EVERY` state writes run asynchronously off the acknowledgement
            // reply path (`Writer::periodic_state_due` / `Writer::write_periodic_state`, board
            // 16672); only version cuts and abandoned uncounted publications stay inline.
            let due =
                !inner.cuts.is_empty() || (!inner.in_flight_state && inner.uncounted_pub.is_some());
            (inner.state.through, due)
        };
        if due {
            self.write_state(false, |head| head).await?;
        }
        failpoint!("writer::acknowledged");
        Ok(acked)
    }

    /// Snapshots `inner.state.through` together with whether an inline state barrier is required
    /// before returning (either a retired version cut is still awaiting publication in
    /// `inner.cuts`, or a previous state write was cancelled after `states::create` and before
    /// `states::count`; review 850 #4978, review 914 #5339, review 918 #5367).
    fn inline_barrier_snapshot(&self) -> (Option<u64>, bool) {
        let inner = self.inner();
        let due =
            !inner.cuts.is_empty() || (!inner.in_flight_state && inner.uncounted_pub.is_some());
        (inner.state.through, due)
    }

    /// Returns the highest segment through which every version cut is published in `held.head`
    /// (falling back to `inner.state.through` when no unpublished cuts are pending in
    /// `inner.cuts`; review 918 #5367).
    fn published_through_locked(inner: &Inner, held: &Held) -> Option<u64> {
        inner.state.through.map(|through| {
            if inner.cuts.is_empty() {
                through
            } else {
                through.min(held.head.end.saturating_sub(1))
            }
        })
    }

    /// Whether an inline state barrier is currently pending (used by tests to drive overlapping
    /// acknowledgements deterministically).
    #[cfg(test)]
    fn has_inline_state_work(&self) -> bool {
        self.inline_barrier_snapshot().1
    }

    /// Whether a previous state write was cancelled after initiating `states::create` and before
    /// `states::count` completed (as opposed to a state write currently in flight under
    /// `self.held`; review 850 #4978, board 16672).
    #[cfg(test)]
    fn has_abandoned_uncounted_pub(&self) -> bool {
        let inner = self.inner();
        !inner.in_flight_state && inner.uncounted_pub.is_some()
    }

    /// Marks a layout-39 state write in flight under `self.held` and clears the flag on drop.
    fn enter_in_flight_state(&self) -> InFlightStateGuard<'_, B> {
        self.inner().in_flight_state = true;
        InFlightStateGuard(self)
    }

    /// Records `prepared` as the monotonic uncounted publication floor before `states::create`
    /// begins (review 850 #4978).
    fn record_uncounted_pub(&self, prepared: &Prepared) {
        let mut inner = self.inner();
        inner.uncounted_pub = Some(UncountedPub {
            head: prepared.next.clone(),
            through: prepared.retire_through,
            named: prepared.named.clone(),
            removed_named: prepared.removed_named.clone(),
        });
    }

    /// Whether acknowledging segments through `through` (with version cuts `cuts`) requires an
    /// inline epoch state write (version cut or abandoned uncounted publication), so
    /// [`Writer::acknowledge_by_get`] can fuse `PUT state` + `GET head` (board 16543, board
    /// 16672). Periodic `STATE_EVERY` states are written off the reply path via
    /// [`Writer::write_periodic_state`].
    fn state_due_for(
        &self,
        through: u64,
        cuts: &[(u64, layout::NewVersion)],
    ) -> Result<bool, Error> {
        let inner = self.inner();
        if let Some(error) = &inner.stopped {
            return Err(error.clone());
        }
        let before = inner.state.through;
        let fresh_cuts =
            cuts.iter().any(|(at, _)| *at <= through && before.is_none_or(|done| *at > done));
        Ok(!inner.cuts.is_empty()
            || fresh_cuts
            || (!inner.in_flight_state && inner.uncounted_pub.is_some()))
    }

    /// Whether at least [`STATE_EVERY`] layout-39 segments have been acknowledged by GET since
    /// the last counted state (board 16672), so the caller can publish a periodic state off the
    /// commit acknowledgement reply path via [`Writer::write_periodic_state`].
    pub fn periodic_state_due(&self) -> bool {
        self.states && self.inner().since_state >= STATE_EVERY
    }

    /// Writes a periodic layout-39 state naming all segments acknowledged so far (board 16672),
    /// serialized one at a time under `self.held` just like any other [`Writer::write_state`]
    /// call. Rechecks `since_state >= STATE_EVERY` under `self.held` so a concurrent checkpoint or
    /// version state that already reset `since_state` skips a redundant PUT + GET (review 918
    /// #5368). No-op outside layout 39 or when nothing new needs naming.
    pub async fn write_periodic_state(&self) -> Result<(), Error> {
        if !self.states {
            return Ok(());
        }
        self.write_state_if(false, true, |head| head).await
    }

    /// cladefs: writes the writer's next state (layout 39, doc-33): what `change` makes of its
    /// head as its newest state counted names it, with the segments acknowledged since, the
    /// versions they cut but those dropped, its newest checkpoint landed, and its fast WAL switch
    /// if acknowledged past, unless it changes nothing (or `force`, its taking's first): one at a
    /// time, under the head, each built on the one before, so that a drop, a checkpoint and a
    /// switch written at once lose no change counted. Created, then counted by a GET of the record
    /// ([`states::count`]); a writer taken over stops. Never before its lazy open's first state
    /// counted ([`Writer::settle`]; specs/bucket's `WriteState`, `~s.lazy`).
    async fn write_state(
        &self,
        force: bool,
        change: impl FnOnce(layout::Head) -> layout::Head,
    ) -> Result<(), Error> {
        self.write_state_if(force, false, change).await
    }

    async fn write_state_if(
        &self,
        force: bool,
        only_if_periodic_due: bool,
        change: impl FnOnce(layout::Head) -> layout::Head,
    ) -> Result<(), Error> {
        self.settle().await?;
        let mut held = self.held.lock().await;
        if only_if_periodic_due && self.inner().since_state < STATE_EVERY {
            return Ok(());
        }
        let _in_flight = self.enter_in_flight_state();
        let prepared = self.prepare_state(&held, change)?;
        let has_uncounted = self.inner().uncounted_pub.is_some();
        if !force && prepared.next == held.head && !has_uncounted {
            return Ok(());
        }
        let n = self.numbered();
        let state = layout::EpochState::of(&prepared.next, self.epoch, n);
        failpoint!("writer::state");
        self.record_uncounted_pub(&prepared);
        let written = async {
            states::create(&*self.bucket, self.cell, &state).await?;
            states::count(&*self.bucket, self.cell, (self.epoch, self.holder)).await
        };
        if let Err(error) = written.await {
            return Err(self.stop(error));
        }
        self.landed_state(&mut held, prepared, n)
    }

    /// cladefs: the writer's next state ([`Writer::write_state`]), what `change` makes of `held`'s
    /// head: with the segments acknowledged since, the versions they cut but those dropped, its
    /// newest checkpoint landed, its fast WAL switch if acknowledged past, and the drops its `end`
    /// covers not; its `state` still the one counted, so that one changing nothing is `held`'s.
    fn prepare_state(
        &self,
        held: &Held,
        change: impl FnOnce(layout::Head) -> layout::Head,
    ) -> Result<Prepared, Error> {
        self.prepare_state_with(held, None, change)
    }

    /// Shared state-preparation helper for both [`Writer::write_state`] and the fused
    /// `PUT state -> GET head` path in [`Writer::acknowledge_by_get`] (board 16543, review 850
    /// #4978/#4988). When `acknowledging` is `Some((through, cuts))`, the pending prefix through
    /// `through` and its unretired `cuts` are folded into `Prepared` without mutating `inner`
    /// before `states::count` succeeds.
    fn prepare_state_with(
        &self,
        held: &Held,
        acknowledging: Option<(u64, &[(u64, layout::NewVersion)])>,
        change: impl FnOnce(layout::Head) -> layout::Head,
    ) -> Result<Prepared, Error> {
        let (mut next, prev_named, named, prior_removed, retire_through) = {
            let inner = self.inner();
            if let Some(error) = &inner.stopped {
                return Err(error.clone());
            }
            let base_head = inner.uncounted_pub.as_ref().map_or(&held.head, |p| &p.head);
            let mut next = base_head.clone();
            // `Record::wal` is owned by the head record (`held.head`), never by `EpochState`;
            // always carry `held.head.wal` so a concurrent `set_wal` is never reverted by an
            // uncounted state publication retry.
            next.wal = held.head.wal;
            let prev_named: BTreeSet<u64> = base_head.versions.iter().map(|v| v.id).collect();
            let prior_named: BTreeSet<u64> =
                inner.uncounted_pub.as_ref().map(|p| p.named.clone()).unwrap_or_default();
            let before = inner.state.through;
            let mut retire_through = inner.uncounted_pub.as_ref().and_then(|p| p.through);
            if let Some((through, _)) = acknowledging {
                retire_through = Some(retire_through.map_or(through, |done| done.max(through)));
            }
            let effective_through = before.into_iter().chain(retire_through).max();
            if let Some(through) = effective_through {
                next = next.holding(self.epoch, through.saturating_add(1));
            }
            let end = next.end;
            // Exclude cuts already applied to `uncounted_pub.head` so a retry after a cancelled
            // batched acknowledgement never re-applies (and resurrects) a version that was pruned
            // by a later `keep_last` cut in the same batch (review 853 #4993).
            let mut ready: Vec<(u64, layout::NewVersion)> = (inner.cuts.iter())
                .filter(|(at, cut)| *at < end && !prior_named.contains(&cut.id))
                .cloned()
                .collect();
            if let Some((through, cuts)) = acknowledging {
                for (at, cut) in cuts {
                    if *at <= through
                        && *at < end
                        && before.is_none_or(|done| *at > done)
                        && !prior_named.contains(&cut.id)
                        && !ready.iter().any(|(_, existing)| existing.id == cut.id)
                    {
                        ready.push((*at, *cut));
                    }
                }
            }
            let mut named: BTreeSet<u64> = prior_named;
            named.extend(ready.iter().map(|(_, cut)| cut.id));
            let kept = ready.iter().filter(|(_, cut)| !inner.dropped.contains(&cut.id));
            next = next.naming(kept.map(|(at, cut)| (*at, cut)));
            if let Some(landed) =
                inner.checkpoint.filter(|&at| next.checkpoint.is_none_or(|(had, _)| had < at))
            {
                next.checkpoint = Some((landed, self.epoch));
            }
            let prior_removed =
                inner.uncounted_pub.as_ref().map(|p| p.removed_named.clone()).unwrap_or_default();
            (next, prev_named, named, prior_removed, retire_through)
        };
        next = change(next);
        let end = next.end;
        // Any version that was already named in `base_head.versions` (cutting segment `< end`) and
        // is now removed from `next.versions` needs no `dropped` tombstone: no future taker can
        // re-walk its segment past `end` (review 850 #4988).
        let mut removed_named = prior_removed;
        for id in prev_named {
            if next.version(id).is_none() {
                removed_named.insert(id);
            }
        }
        next.dropped = match rules().dropped_named {
            true => {
                // Only emit `EpochState::dropped` tombstones for versions that may still appear
                // in an un-acknowledged segment at or past `end` (or were inherited across a take
                // before local WAL replay uploaded their cutting segment): retried drops of
                // already-gone versions and drops of already-named versions (`at < end`) need no
                // persistent tombstone (review 850 #4988, review 853 #5000, review 855 #5003).
                let inner = self.inner();
                inner
                    .dropped
                    .iter()
                    .copied()
                    .filter(|id| {
                        !removed_named.contains(id)
                            && match inner.cut_at.get(id) {
                                Some(&at) => at >= end,
                                None => inner.inherited_dropped.contains(id),
                            }
                    })
                    .collect()
            }
            // Without the rule, as specs/bucket's NoDroppedNamed shows it needed: none.
            false => Vec::new(),
        };
        next.state = held.head.state;
        Ok(Prepared { next, named, removed_named, retire_through })
    }

    /// cladefs: the number of the state about to be written, `next_state`'s, never handed out
    /// again, whatever comes of its writing: its create, once begun, may land though the call
    /// writing it is dropped mid-way (its caller's future dropped, as a VM's stop or a host's
    /// crash drops it) before its state is taken as landed ([`Writer::landed_state`]), and a later
    /// state numbered the same would find it at its key, other bytes, corrupt
    /// ([`states::create`]): the writer stopped for good (found by the simulation, board 16567).
    /// A number whose state never landed is a gap no reader minds: the newest state of an epoch is
    /// its highest numbered ([`states::newest`]). Under `held`, as states are written one at a
    /// time.
    fn numbered(&self) -> u64 {
        let mut inner = self.inner();
        let n = inner.next_state;
        inner.next_state = n.saturating_add(1);
        n
    }

    /// cladefs: `prepared`, written as its `n`-th state, the writer's newest: `held`'s head, what
    /// it named let go of. None once the writer stopped, its error then:
    /// a state counted by a GET answered after another GET found it taken over names nothing
    /// done (review 740; specs/bucket's `Ready` where a GET's answer applies).
    fn landed_state(&self, held: &mut Held, prepared: Prepared, n: u64) -> Result<(), Error> {
        let mut inner = self.inner();
        self.landed_state_locked(&mut inner, held, prepared, n)
    }

    fn landed_state_locked(
        &self,
        inner: &mut Inner,
        held: &mut Held,
        prepared: Prepared,
        n: u64,
    ) -> Result<(), Error> {
        if let Some(error) = &inner.stopped {
            return Err(error.clone());
        }
        let Prepared { mut next, named, removed_named, retire_through } = prepared;
        if let Some(through) = retire_through {
            self.retire_locked(inner, through)?;
        }
        inner.uncounted_pub = None;
        let end = next.end;
        next.state = Some((self.epoch, n));
        held.head = next;
        inner.cuts.retain(|(_, cut)| !named.contains(&cut.id));
        inner.since_state =
            inner.state.through.map_or(0, |through| through.saturating_add(1).saturating_sub(end));
        let covered: Vec<u64> =
            (inner.cut_at.iter()).filter(|&(_, &at)| at < end).map(|(&id, _)| id).collect();
        for id in covered {
            inner.cut_at.remove(&id);
            inner.dropped.remove(&id);
            inner.inherited_dropped.remove(&id);
        }
        for id in removed_named {
            inner.dropped.remove(&id);
            inner.inherited_dropped.remove(&id);
        }
        prune_version_states(inner, &held.head);
        Ok(())
    }

    /// cladefs: acknowledges all uploaded pending segments up to the last completed commit,
    /// writes a checkpoint at that segment with `extra_spent` merged into `state.spent` *before*
    /// swapping the head, and names the segments, checkpoint, and final placement `final_token` in
    /// a single atomic [`head::swap`] (board 14975, review 231 finding 1171). Used when promoting
    /// an ephemeral cell so its `Spent` set, full state, and hand-off from the `u64::MAX`
    /// pre-cutover sentinel token to `final_token` land atomically in one head swap.
    pub async fn acknowledge_with_checkpoint(
        &self,
        extra_spent: &extent_frame::spent::Spent,
        final_token: u64,
    ) -> Result<Option<u64>, Error> {
        let Some(Naming { through, .. }) = self.naming()? else {
            let held = self.held.lock().await;
            if held.head.token == final_token && held.head.promoting.is_none() {
                return Ok(self.inner().state.through);
            }
            return Err(self.stop(Error::Corrupt(format!(
                "{}: promote cutover had no uploaded pending segment to acknowledge (head token \
                 {}, promoting {:?})",
                self.cell, held.head.token, held.head.promoting
            ))));
        };
        // Reserve an upload budget grant BEFORE cloning state, encoding the checkpoint, and
        // issuing the bucket PUT, and keep it held through `head::swap` until `inner.state` takes
        // ownership so concurrent promotions cannot hold unbounded checkpoint/state bytes uncharged
        // (board 15127 #1277, board 15163 / review 246 findings 1323-1324).
        let est_bytes = {
            let inner = self.inner();
            let pending_extents: usize = inner
                .pending
                .range(..=through)
                .map(|(_, p)| {
                    p.footer.contents.extents.len().saturating_add(
                        p.footer.contents.continued.as_ref().map_or(0, |c| c.extents.len()),
                    )
                })
                .sum();
            let pending_root: usize = inner
                .pending
                .range(..=through)
                .filter_map(|(_, p)| p.footer.contents.root.as_ref().map(Vec::len))
                .max()
                .unwrap_or(0);
            let extents = inner.state.extents.len().saturating_add(pending_extents) as u64;
            let spent_runs = (inner.state.spent.runs().count() + extra_spent.runs().count()) as u64;
            let root_len = inner.state.root.as_ref().map_or(0, Vec::len).max(pending_root) as u64;
            extents
                .saturating_mul(96)
                .saturating_add(spent_runs.saturating_mul(32))
                .saturating_add(root_len)
                .saturating_add(8192)
                .saturating_mul(3)
                .max(1)
        };
        let storage = self.bucket.storage_for(self.cell).await?;
        self.storage.store(storage, std::sync::atomic::Ordering::Release);
        let format = layout::format_for_storage(storage);
        let _checkpoint_grant = self.budget.hold(Priority::Demand, est_bytes).await;
        let (state, checkpoint_bytes) = {
            let inner = self.inner();
            let mut state = inner.state.clone();
            for pending in inner.pending.range(..=through).map(|(_, p)| p) {
                state.apply(&pending.footer, pending.data_len, self.paths);
            }
            for (start, end) in extra_spent.runs() {
                state.spent.insert_run(start, end);
            }
            debug_assert!(state.begun.is_none(), "a checkpoint of a commit begun");
            let (checkpoint_bytes, _kept) =
                crate::checkpoint::encode_kept_as(&state, self.keys.try_encrypting()?, format);
            (state, checkpoint_bytes)
        };
        let key = self.paths.checkpoint(self.cell, through, self.epoch);
        match bucket::create(&*self.bucket, &key, checkpoint_bytes).await {
            Err(error) => return Err(self.stop(Error::from(error))),
            Ok(Created::Created(_)) => {}
            Ok(Created::Exists(_)) => {
                return Err(self.stop(Error::Corrupt(format!("{key} holds another checkpoint"))));
            }
        }
        failpoint!("writer::acknowledge");
        if self.states {
            return self.cut_over(through, state, final_token).await;
        }
        self.bucket.rewritable(&layout::head(self.cell)).await;
        {
            let mut held = self.held.lock().await;
            let Some(Naming { through: now_through, cuts }) = self.naming()? else {
                if held.head.token == final_token && held.head.promoting.is_none() {
                    return Ok(self.inner().state.through);
                }
                return Err(self.stop(Error::Corrupt(format!(
                    "{}: pending segments disappeared before promote cutover at {through} (head \
                     token {}, promoting {:?})",
                    self.cell, held.head.token, held.head.promoting
                ))));
            };
            if now_through != through {
                return Err(self.stop(Error::Corrupt(format!(
                    "pending segments moved during promote checkpoint ({through} -> {now_through})"
                ))));
            }
            if held.head.end <= through {
                let named: Vec<_> = {
                    let inner = self.inner();
                    let kept = cuts.iter().filter(|(_, cut)| !inner.dropped.contains(&cut.id));
                    kept.map(|(seq, cut)| (*seq, cut)).collect()
                };
                let next_end = through.checked_add(1).ok_or_else(|| {
                    self.stop(Error::Corrupt(format!(
                        "{}: segment end overflow at {through}",
                        self.cell
                    )))
                })?;
                let mut next = held.head.clone().holding(self.epoch, next_end).naming(named);
                next.checkpoint = Some((through, self.epoch));
                next.token = final_token;
                next.promoting = None;
                match head::swap(&*self.bucket, self.cell, &held, next).await {
                    Ok(swapped) => *held = swapped,
                    Err(error) => return Err(self.stop(error)),
                }
            } else if held.head.token != final_token || held.head.promoting.is_some() {
                return Err(self.stop(Error::Corrupt(format!(
                    "{}: promote cutover skipped: head end {} already past segment {through} \
                     while token={} promoting={:?}",
                    self.cell, held.head.end, held.head.token, held.head.promoting
                ))));
            }
        }
        {
            let mut inner = self.inner();
            let inner = &mut *inner;
            while let Some(entry) = inner.pending.first_entry() {
                if *entry.key() > through {
                    break;
                }
                entry.remove();
            }
            inner.state = state;
            inner.cached_spent = None;
            inner.cached_root = None;
            inner.checkpoint = inner.checkpoint.max(Some(through));
        }
        failpoint!("writer::acknowledged");
        Ok(self.inner().state.through)
    }

    /// cladefs: [`Writer::acknowledge_with_checkpoint`]'s cutover of a writer of layout 39
    /// (doc-33, Promotion): the segments to `through` and the checkpoint there, landed, counted by
    /// a GET, named by a state, then the record's cutover, a CAS of it publishing `final_token`
    /// and clearing `promoting`. `state`, the cell's as of `through`, with what the promotion
    /// spent.
    async fn cut_over(
        &self,
        through: u64,
        state: State,
        final_token: u64,
    ) -> Result<Option<u64>, Error> {
        if let Err(error) = states::count(&*self.bucket, self.cell, (self.epoch, self.holder)).await
        {
            return Err(self.stop(error));
        }
        {
            let mut inner = self.inner();
            let inner = &mut *inner;
            while let Some(entry) = inner.pending.first_entry() {
                if *entry.key() > through {
                    break;
                }
                entry.remove();
            }
            inner.state = state;
            inner.cached_spent = None;
            inner.cached_root = None;
            inner.checkpoint = inner.checkpoint.max(Some(through));
        }
        self.write_state(true, |head| head).await?;
        let mut held = self.held.lock().await;
        self.reconcile_wal_if_uncertain(&mut held).await?;
        let next = layout::Head { token: final_token, promoting: None, ..held.head.clone() };
        match head::swap(&*self.bucket, self.cell, &held, next).await {
            Ok(swapped) => *held = swapped,
            Err(error) => return Err(self.stop(error)),
        }
        drop(held);
        failpoint!("writer::acknowledged");
        Ok(self.inner().state.through)
    }

    /// What an acknowledgement now would name ([`Writer::acknowledge`]): none if no segment is
    /// uploaded to name; the writer's failure if it stopped.
    fn naming(&self) -> Result<Option<Naming>, Error> {
        let inner = self.inner();
        if let Some(error) = &inner.stopped {
            return Err(error.clone());
        }
        let created: Vec<_> =
            (inner.pending.iter()).take_while(|(_, pending)| pending.objects.is_none()).collect();
        let Some(end) =
            created.iter().rposition(|(_, pending)| pending.footer.contents.continued.is_none())
        else {
            return Ok(None);
        };
        let through = *created[end].0;
        // Without the rule, as a test shows it needed: every version taken, those of segments
        // this swap doesn't name among them.
        let cut = |(&seq, pending): (&u64, &Pending)| {
            let cuts = pending.footer.contents.versions.iter();
            cuts.map(move |cut| (seq, *cut)).collect::<Vec<_>>()
        };
        let cuts: Vec<_> = match rules().versions_acked {
            true => inner.pending.range(..=through).flat_map(cut).collect(),
            false => inner.pending.iter().flat_map(cut).collect(),
        };
        Ok(Some(Naming { through, cuts }))
    }

    /// cladefs: the checkpoint this writer landed that `head` names not, its newest, if any: one
    /// past the head's, its own (doc-27 step 4).
    fn landed(&self, head: &layout::Head) -> Option<u64> {
        let newest = self.inner().checkpoint?;
        head.checkpoint.is_none_or(|(at, _)| at < newest).then_some(newest)
    }

    /// cladefs: the cell's versions, as its head names them, as this writer last swapped it
    /// (doc-18, TASK-476): those its acknowledgements named, and those named before it took the
    /// cell, but those dropped. cladefs: of a lazy open whose first state no GET counted yet, only
    /// those its claim found named, by the newest state, acknowledged: a version cut by a segment
    /// its take walked past that state's end is uploaded only once its first state counts
    /// (doc-33 Take step 5, review 738).
    pub async fn versions(&self) -> Vec<layout::Version> {
        let versions = self.held.lock().await.head.versions.clone();
        self.counted_of(versions)
    }

    /// cladefs: `versions`, the writer's head's, but those not yet uploaded while its lazy open's
    /// first state is uncounted ([`Writer::versions`]).
    fn counted_of(&self, mut versions: Vec<layout::Version>) -> Vec<layout::Version> {
        if let Some(first) = self.uncounted() {
            versions.retain(|version| first.named.iter().any(|named| named.id == version.id));
        }
        versions
    }

    /// cladefs: [`Writer::versions`], unless what it holds is busy this instant: what a test reads
    /// of it without awaiting, its daemon's state taken at one instant (board 15001).
    #[cfg(madsim)]
    pub fn try_versions(&self) -> Option<Vec<layout::Version>> {
        let versions = self.held.try_lock()?.head.versions.clone();
        Some(self.counted_of(versions))
    }

    /// cladefs: drops the versions `ids` names, those the cell's head names of them, and those of
    /// segments it is yet to acknowledge, which its acknowledgements name not: the head
    /// swapped to name them no more, with the condition every swap has (rule `head_swap`), a writer
    /// taken over failing and stopping ([`Error::Fenced`]). The collector's next pass over the
    /// cell keeps their states no more (doc-18, TASK-476). Failing so, they may be dropped
    /// all the same: a swap that took effect, its answer lost, and the head taken over before its
    /// retry found it its own, fails as one that didn't (TASK-499); the head says which.
    pub async fn drop_versions(&self, ids: &BTreeSet<u64>) -> Result<(), Error> {
        {
            let mut inner = self.inner();
            inner.dropped.extend(ids);
            for id in ids {
                inner.version_states.remove(id);
            }
            inner.version_state_order.retain(|id| !ids.contains(id));
        }
        self.change_versions(|head| head.without(ids)).await
    }

    /// cladefs: shares the version `id`, if `shared`, or no longer, if the cell's head names it:
    /// forks of it may be of other tenants' cells while it is (doc-7, Shared versions). Fails with
    /// [`Error::NoCell`] if the head names no such version.
    pub async fn share_version(&self, id: u64, shared: bool) -> Result<(), Error> {
        let held = self.held.lock().await;
        let present = {
            let inner = self.inner();
            let base = inner.uncounted_pub.as_ref().map_or(&held.head, |p| &p.head);
            base.version(id).is_some()
        };
        drop(held);
        if !present {
            return Err(Error::NoCell);
        }
        self.change_versions(|head| head.sharing(id, shared)).await
    }

    /// cladefs: the cell's head swapped to what `change` makes of it, its versions alone changed,
    /// unless it makes it the same.
    async fn change_versions(
        &self,
        change: impl FnOnce(layout::Head) -> layout::Head,
    ) -> Result<(), Error> {
        if let Some(error) = &self.inner().stopped {
            return Err(error.clone());
        }
        if self.states {
            // cladefs: a state, counted by its GET (doc-33).
            return self.write_state(false, change).await;
        }
        let mut held = self.held.lock().await;
        let next = change(held.head.clone());
        if next == held.head {
            return Ok(());
        }
        match head::swap(&*self.bucket, self.cell, &held, next).await {
            Ok(swapped) => *held = swapped,
            Err(error) => return Err(self.stop(error)),
        }
        prune_version_states(&mut self.inner(), &held.head);
        Ok(())
    }

    /// Writes a checkpoint as of the last segment acknowledged, the cell's newest, for the head to
    /// name (TASK-407). cladefs: named by the next acknowledgement, in its swap, while segments are
    /// yet to be acknowledged; by a swap of its own only with none, as an idle cell's or a
    /// closing one's (doc-27 step 4). The collector keeps a checkpoint of the head's epoch it may
    /// yet name ([`crate::Rules::collector_epochs`]), so that naming it late loses nothing.
    /// cladefs: in a span of its own, `upload.checkpoint`, its bucket's requests children of it
    /// (`crate::trace`, TASK-258).
    /// cladefs: writes the writer's next state now, naming all it acknowledged (layout 39, doc-33),
    /// as it does lazily every [`STATE_EVERY`] segments, unless it would name nothing new: so that a test's collector, which goes by
    /// a cell's newest state alone, finds them named, as a head of 38 named each one acknowledged.
    /// A writer of 38 swaps its head as it acknowledges: nothing to do.
    #[cfg(any(test, feature = "testing"))]
    pub async fn state_now(&self) -> Result<(), Error> {
        match self.states {
            true => self.write_state(false, |head| head).await,
            false => Ok(()),
        }
    }

    pub async fn checkpoint(&self) -> Result<Option<u64>, Error> {
        let span = trace::Span::start("upload.checkpoint");
        span.set_cell(self.cell);
        let checkpointed = span.around(self.write_checkpoint(&span)).await;
        span.result(&checkpointed);
        checkpointed
    }

    /// Writes a checkpoint, as [`Writer::checkpoint`] says, saying what it is of on `span`.
    async fn write_checkpoint(&self, span: &trace::Span) -> Result<Option<u64>, Error> {
        let state = {
            let inner = self.inner();
            // A writer stopped names nothing more: its failure, each time.
            if let Some(error) = &inner.stopped {
                return Err(error.clone());
            }
            if inner.state.through.is_none() || inner.state.through <= inner.checkpoint {
                return Ok(inner.checkpoint);
            }
            // cladefs: acknowledged, its last segment ends its commits (TASK-92.41).
            debug_assert!(inner.state.begun.is_none(), "a checkpoint of a commit begun");
            inner.state.clone()
        };
        let segment = state.through.unwrap();
        span.set_count(trace::SEGMENT, segment);
        span.set_count(trace::EXTENTS, state.extents.len() as u64);
        failpoint!("writer::checkpoint");
        let key = self.paths.checkpoint(self.cell, segment, self.epoch);
        // One this writer wrote before, of the same segment, holds the same extents, perhaps
        // elsewhere: it stands, at its key, written once.
        let storage = self.bucket.storage_for(self.cell).await?;
        self.storage.store(storage, std::sync::atomic::Ordering::Release);
        let format = layout::format_for_storage(storage);
        let (checkpoint, kept) =
            crate::checkpoint::encode_kept_as(&state, self.keys.try_encrypting()?, format);
        bucket::create(&*self.bucket, &key, checkpoint).await?;
        if self.states {
            // cladefs: named by a state of its own, counted by its GET (doc-33).
            {
                let mut inner = self.inner();
                inner.checkpoint = inner.checkpoint.max(Some(segment));
            }
            self.write_state(false, |head| head).await?;
        } else {
            // Landed, and decided under the head, which acknowledgements hold as they swap it: a
            // segment taken that the head names not yet has an acknowledgement to come, which names
            // it; with none, this swap does. Those the head names, an acknowledgement lets go of
            // after it lets go of the head.
            let mut held = self.held.lock().await;
            let idle = {
                let mut inner = self.inner();
                inner.checkpoint = inner.checkpoint.max(Some(segment));
                inner.pending.range(held.head.end..).next().is_none()
            };
            if idle && let Some(landed) = self.landed(&held.head) {
                let next =
                    layout::Head { checkpoint: Some((landed, self.epoch)), ..held.head.clone() };
                match head::swap(&*self.bucket, self.cell, &held, next).await {
                    Ok(swapped) => *held = swapped,
                    Err(error) => return Err(self.stop(error)),
                }
            }
        }
        failpoint!("writer::checkpointed");
        let mut inner = self.inner();
        // cladefs: and lets go of those of segments it named none in as of it, which it names
        // none in again: what it applied since, it keeps (doc-27).
        for key in state.lengths.keys().filter(|key| !kept.contains_key(*key)) {
            inner.state.lengths.remove(key);
        }
        Ok(inner.checkpoint)
    }
}

/// Whether `err` is a transient local host resource shortage (`EMFILE`, `ENFILE`, `ENOMEM`,
/// `ENOSPC`, `EDQUOT`, `ENOBUFS`, `EAGAIN`, `Interrupted`, `WouldBlock`) that should be retried
/// when reading an admitted upload [`Body`] (board 15186).
/// The chain of the writer of epoch `epoch` of `cell`, whose head names `end` segments and whose
/// recovered state is `state`: its sequences minted from its epoch's range, past every earlier
/// writer's, as what it recovered is what the head it took names, no later writer's segment among
/// it.
fn chain_of(cell: CellId, epoch: u64, end: u64, state: &State) -> Chain {
    let floor = if rules().epoch_sequences { epoch << EPOCH_SHIFT } else { 0 };
    Chain::new(cell, epoch, end, state.next_sequence.max(floor))
}

/// cladefs: the chain of the writer of `cell` at `epoch`, its first, holding no segment yet, its
/// state `state`, as recovered before its taking (board 16305: a local fork's child, its state its
/// origin's).
pub fn newborn_of(cell: CellId, epoch: u64, state: &State) -> Chain {
    chain_of(cell, epoch, 0, state)
}

/// cladefs: the state and chain the writer of a new root cell's first taking, of epoch `epoch`,
/// opens on: what [`Writer::holding`] recovers of a head naming nothing, with no request, so that a
/// cell made on its host opens before its head is created (board 16305, doc-33 "Cells made off the
/// bucket path").
pub fn newborn(cell: CellId, epoch: u64) -> (State, Chain) {
    let state = State::new(cell);
    let chain = chain_of(cell, epoch, 0, &state);
    (state, chain)
}

fn transient_local_resource(err: &std::io::Error) -> bool {
    use std::io::ErrorKind::{Interrupted, OutOfMemory, QuotaExceeded, StorageFull, WouldBlock};
    matches!(err.kind(), StorageFull | QuotaExceeded | Interrupted | WouldBlock | OutOfMemory)
        || matches!(
            err.raw_os_error(),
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
}

/// Whether `err` is a local host `EIO` (retried up to `Writer::MAX_BODY_EIO_RETRIES`, board 15186).
fn is_local_eio(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::EIO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Rules;
    use crate::batch::{Commit, SegmentBuilder};
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::layout::test_cell;
    use crate::layout::{Contents, NewVersion, Segment};
    use crate::lifecycle;
    use crate::object_bucket::{ObjectBucket, Request};
    use object_store::memory::InMemory;

    /// A bucket of memory at the tests' storage gate: this build's current, or what
    /// `CLADEFS_TEST_STORAGE` names ([`crate::object_bucket::default_ratchet`]), so that what is
    /// of every layout runs at each.
    fn memory() -> Arc<ObjectBucket> {
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""))
    }

    /// A bucket of memory before the ratchet to layout 39 (storage 5), whose heads its writers
    /// swap: what the tests of swaps are of (`epoch_states` has 39's).
    fn swapped() -> Arc<ObjectBucket> {
        let ratchet = crate::testing::ratchet_at(layout::STORAGE_SHARED_FAST_WAL);
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").with_ratchet(ratchet))
    }

    /// A bucket of memory ratcheted to layout 39 (storage 6), whatever `CLADEFS_TEST_STORAGE`
    /// says, whose writers state their progress and count it by GETs of the record: what the
    /// tests of states are of (`epoch_states`; board 16382). Listing as a directory bucket does,
    /// in no order and with no StartAfter, as its cells' keys must take (doc-33, Keys).
    fn ratcheted() -> Arc<ObjectBucket> {
        let ratchet = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
        let bucket = ObjectBucket::new(Arc::new(InMemory::new()), "").with_ratchet(ratchet);
        Arc::new(bucket.as_directory())
    }

    /// Adds a segment of `commit` alone to `writer`, closed on its chain: returns its number.
    fn add<B: Bucket>(writer: &Writer<B>, commit: Commit) -> Result<u64, Error> {
        writer.add_segment(
            SegmentBuilder::from(commit)
                .close(&mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing()),
        )
    }

    /// A writer another took the cell from uploads its segment, at its own key, but its swap of
    /// the head fails: it stops, and says why; it takes no segment more (TASK-407).
    #[test]
    fn writers_taken_over_stop() {
        futures::executor::block_on(async {
            let bucket = memory();
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let first = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let _second = Writer::open(bucket.clone(), test_cell(1), 11, 0).await.unwrap();
            let segment = add(&first, Commit { tag: 1, ..Commit::default() }).unwrap();
            assert_eq!(first.upload(segment).await, Ok(()));
            assert_eq!(first.acknowledge().await, Err(Error::Fenced));
            assert_eq!(first.stopped(), Some(Error::Fenced));
            assert_eq!(add(&first, Commit { tag: 2, ..Commit::default() }), Err(Error::Fenced));
        });
    }

    /// Adds a segment of an empty commit tagged `tag` to `writer`, closed on its chain, the version
    /// `cut` cut at its end: returns its number.
    fn cut<B: Bucket>(writer: &Writer<B>, tag: u64, cut: NewVersion) -> Result<u64, Error> {
        let commit = Commit { tag, ..Commit::default() };
        writer.add_segment(
            SegmentBuilder::from(commit)
                .cut(cut, &mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing()),
        )
    }

    fn version(id: u64, keep_last: Option<u32>) -> NewVersion {
        NewVersion { id, keep_last }
    }

    /// The versions `head` names, by their IDs and the segments they are at.
    fn named(head: Option<layout::Head>) -> Vec<(u64, u64)> {
        let versions = head.map(|head| head.versions).unwrap_or_default();
        versions.iter().map(|version| (version.id, version.at)).collect()
    }

    /// TASK-476: a cell's head names a version once the acknowledgement naming the segment
    /// cutting it does, in the same swap; a window drops the oldest as a version asking for one is
    /// named; its writer drops a version by a swap; a takeover names what the head named; a
    /// deletion's final head names none.
    #[test]
    fn heads_name_versions_as_their_segments_are_acknowledged() {
        futures::executor::block_on(async {
            let bucket = memory();
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let a = cut(&writer, 1, version(0xa, None)).unwrap();
            let b = cut(&writer, 2, version(0xb, None)).unwrap();
            writer.upload(a).await.unwrap();
            writer.acknowledge().await.unwrap();
            assert_eq!(named(head::get(&*bucket, cell).await.unwrap()), [(0xa, a)]);
            writer.upload(b).await.unwrap();
            writer.acknowledge().await.unwrap();
            assert_eq!(named(head::get(&*bucket, cell).await.unwrap()), [(0xa, a), (0xb, b)]);
            let c = cut(&writer, 3, version(0xc, Some(2))).unwrap();
            writer.upload(c).await.unwrap();
            writer.acknowledge().await.unwrap();
            assert_eq!(named(head::get(&*bucket, cell).await.unwrap()), [(0xb, b), (0xc, c)]);
            writer.drop_versions(&BTreeSet::from([0xb, 0xd])).await.unwrap();
            assert_eq!(named(head::get(&*bucket, cell).await.unwrap()), [(0xc, c)]);
            let versions: Vec<_> = writer.versions().await.iter().map(|v| (v.id, v.at)).collect();
            assert_eq!(versions, [(0xc, c)]);
            writer.share_version(0xc, true).await.unwrap();
            assert_eq!(writer.share_version(0xb, true).await, Err(Error::NoCell));
            let shared = head::get(&*bucket, cell).await.unwrap().unwrap();
            assert!(shared.version(0xc).unwrap().shared);

            let next = Writer::open(bucket.clone(), cell, 11, 0).await.unwrap();
            assert_eq!(named(head::get(&*bucket, cell).await.unwrap()), [(0xc, c)]);
            assert_eq!(writer.drop_versions(&BTreeSet::from([0xc])).await, Err(Error::Fenced));
            drop(next);
            lifecycle::delete(&*bucket, cell, 12, 0).await.unwrap();
            let ended = head::get(&*bucket, cell).await.unwrap().unwrap();
            assert_eq!((ended.epoch, named(Some(ended))), (layout::Head::FINAL, vec![]));
        });
    }

    /// TASK-569: an acknowledgement that read the versions to name before a drop of one, then
    /// waited for the head, which the drop took first and found naming none of them, names no
    /// version dropped: the drop, told done, is not undone.
    #[test]
    fn acknowledgements_name_no_version_dropped_while_they_wait_for_the_head() {
        use futures::FutureExt;
        futures::executor::block_on(async {
            let bucket = memory();
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let a = cut(&writer, 1, version(0xa, None)).unwrap();
            writer.upload(a).await.unwrap();
            let waker = futures::task::noop_waker();
            let mut context = std::task::Context::from_waker(&waker);
            // The head held, as a control call's swap holds it across its write.
            let held = writer.held.lock().await;
            let mut acknowledging = Box::pin(writer.acknowledge());
            assert!(acknowledging.poll_unpin(&mut context).is_pending());
            let dropped = BTreeSet::from([0xa]);
            let mut dropping = Box::pin(writer.drop_versions(&dropped));
            assert!(dropping.poll_unpin(&mut context).is_pending());
            drop(held);
            // The drop takes the head first, which names no version yet.
            dropping.await.unwrap();
            acknowledging.await.unwrap();
            let head = head::get(&*bucket, cell).await.unwrap().unwrap();
            assert_eq!((head.end, named(Some(head))), (a + 1, vec![]));
        });
    }

    /// TASK-476, rule `versions_acked`: an acknowledgement names the versions of the segments it
    /// names alone. Without the rule, it names a version whose segment it does not, at a segment
    /// past the head's end, which no reader of the cell holds.
    #[test]
    fn heads_name_versions_with_their_segments_alone() {
        let (acked, unacked) = (Rules::ALL, Rules { versions_acked: false, ..Rules::ALL });
        let names = |rules: Rules| {
            crate::set_rules(rules);
            let named = futures::executor::block_on(async {
                let bucket = swapped();
                let cell = test_cell(1);
                lifecycle::create(&*bucket, cell, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
                let a = cut(&writer, 1, version(0xa, None)).unwrap();
                cut(&writer, 2, version(0xb, None)).unwrap();
                writer.upload(a).await.unwrap();
                writer.acknowledge().await.unwrap();
                let head = head::get(&*bucket, cell).await.unwrap().unwrap();
                (head.end, named(Some(head)))
            });
            crate::set_rules(Rules::ALL);
            named
        };
        assert_eq!(names(acked), (1, vec![(0xa, 0)]));
        assert_eq!(names(unacked), (1, vec![(0xa, 0), (0xb, 1)]), "0xb past the head's end");
    }

    /// TASK-476, rule `versions_carried`: a takeover names the versions the head named. Without
    /// the rule, the head it swaps names none, though no writer dropped them.
    #[test]
    fn takeovers_carry_versions() {
        let carries = |rules: Rules| {
            crate::set_rules(rules);
            let named = futures::executor::block_on(async {
                let bucket = memory();
                let cell = test_cell(1);
                lifecycle::create(&*bucket, cell, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
                let a = cut(&writer, 1, version(0xa, None)).unwrap();
                writer.upload(a).await.unwrap();
                writer.acknowledge().await.unwrap();
                let _next = Writer::open(bucket.clone(), cell, 11, 0).await.unwrap();
                named(head::get(&*bucket, cell).await.unwrap())
            });
            crate::set_rules(Rules::ALL);
            named
        };
        assert_eq!(carries(Rules::ALL), [(0xa, 0)]);
        assert_eq!(carries(Rules { versions_carried: false, ..Rules::ALL }), []);
    }

    /// An extent of its own a writer uploads again is its own; one that finds another's object
    /// at its key stops the writer.
    #[test]
    fn extents_of_their_own_found_uploaded_are_the_writers() {
        futures::executor::block_on(async {
            let bucket = memory();
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let first = writer.chain().next_sequence();
            let (again, other) = (ExtentId::new(1, first), ExtentId::new(1, first + 1));
            let again_key = writer.paths().extent(
                layout::TEST_CELL,
                writer.epoch(),
                writer.chain().next_segment(),
                again,
            );
            let own = vec![(again.sequence, b"again".to_vec())];
            let objects = SegmentBuilder::from(Commit { tag: 1, own, ..Commit::default() })
                .close(&mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing());
            // Its bytes, as this writer uploads them, there before: its own, landed though its
            // answer was lost (each framing encrypted under a salt of its own, TASK-411.28).
            let [(key, again_bytes)] = &objects.own[..] else { panic!("one of its own") };
            assert_eq!(key, &again_key);
            bucket::create(&*bucket, &again_key, again_bytes.read().unwrap()).await.unwrap();
            let segment = writer.add_segment(objects).unwrap();
            assert_eq!(writer.upload(segment).await, Ok(()));
            assert_eq!(writer.acknowledge().await, Ok(Some(segment)));

            let other_key = writer.paths().extent(
                layout::TEST_CELL,
                writer.epoch(),
                writer.chain().next_segment(),
                other,
            );
            bucket::create(
                &*bucket,
                &other_key,
                layout::with_footer(
                    b"another",
                    &(),
                    crate::testing::encrypting(layout::test_cell(1)),
                ),
            )
            .await
            .unwrap();
            let own = vec![(other.sequence, b"other".to_vec())];
            let segment = add(&writer, Commit { tag: 2, own, ..Commit::default() }).unwrap();
            let corrupt = Error::Corrupt(format!("{other_key} holds another extent"));
            assert_eq!(writer.upload(segment).await, Err(corrupt.clone()));
            assert_eq!(writer.stopped(), Some(corrupt));
        });
    }

    /// A checkpoint reads nothing: one at a time, each segment's moves read at 25 ms of latency
    /// held a cell of a few minutes' pgbench's uploader up for tens of seconds (TASK-91.2), and
    /// cladefs: the collector makes no moves now (doc-27).
    #[test]
    fn checkpoints_read_nothing() {
        // cladefs: of layout 39 (doc-33), but the GET of the record counting the state naming it.
        for (bucket, counted) in [(swapped(), 0), (ratcheted(), 1)] {
            checkpoints_read_nothing_but(bucket, counted);
        }
    }

    fn checkpoints_read_nothing_but(bucket: Arc<ObjectBucket>, counted: u64) {
        futures::executor::block_on(async {
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let first = writer.chain().next_sequence();
            for n in 0..64 {
                let extents = vec![(ExtentId::new(1, first + n), b"segment".to_vec())];
                let segment =
                    add(&writer, Commit { tag: n + 1, extents, ..Commit::default() }).unwrap();
                writer.upload(segment).await.unwrap();
                writer.acknowledge().await.unwrap();
            }
            let before = bucket.stats();
            writer.checkpoint().await.unwrap();
            let after = bucket.stats();
            let made = |request| after.requests(request) - before.requests(request);
            assert_eq!(
                [Request::List, Request::Get, Request::GetRange].map(made),
                [0, counted, 0],
                "the checkpoint's listings, reads and ranged reads"
            );
        });
    }

    /// doc-27 step 4 (board 6220's AC #3): a checkpoint landed while a segment is yet to be
    /// acknowledged costs no swap of its own: the acknowledgement after it names it, in its own
    /// swap. An idle cell's checkpoint, no acknowledgement to come, swaps on its own.
    #[test]
    fn checkpoints_are_named_by_the_acknowledgements_after_them() {
        futures::executor::block_on(async {
            let bucket = swapped();
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let swaps = || bucket.stats().requests(Request::Update);
            let named = || async { head::get(&*bucket, cell).await.unwrap().unwrap() };
            let first = add(&writer, Commit { tag: 1, ..Commit::default() }).unwrap();
            writer.upload(first).await.unwrap();
            writer.acknowledge().await.unwrap();
            let second = add(&writer, Commit { tag: 2, ..Commit::default() }).unwrap();
            let before = swaps();
            assert_eq!(writer.checkpoint().await, Ok(Some(first)));
            assert_eq!((swaps() - before, named().await.checkpoint), (0, None));
            writer.upload(second).await.unwrap();
            writer.acknowledge().await.unwrap();
            assert_eq!(swaps() - before, 1, "the acknowledgement's one swap");
            let head = named().await;
            assert_eq!((head.end, head.checkpoint), (second + 1, Some((first, writer.epoch()))));
            assert_eq!(writer.checkpoint().await, Ok(Some(second)));
            assert_eq!(swaps() - before, 2, "an idle cell's checkpoint's own swap");
            assert_eq!(named().await.checkpoint, Some((second, writer.epoch())));
        });
    }

    /// TASK-79.19: a segment's extents of their own upload a few at once, each holding its bytes
    /// while it goes, rather than all at once: the next goes as one is done.
    #[test]
    fn extents_of_their_own_upload_a_few_at_once() {
        use crate::testing::{Fault, SimBucket};
        use std::task::{Context, Poll};
        let bucket = SimBucket::new();
        let (writer, _) = bucket.served(async {
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap()
        });
        let first = writer.chain().next_sequence();
        let own = (0..2 * OWN_AT_ONCE as u64 + 1).map(|n| (first + n, vec![n as u8; 10])).collect();
        let commit = Commit { tag: 1, own, ..Commit::default() };
        let segment = writer.add_segment(
            SegmentBuilder::from(commit)
                .close(&mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing()),
        );
        let mut upload = std::pin::pin!(writer.upload(segment.unwrap()));
        let mut context = Context::from_waker(futures::task::noop_waker_ref());
        // The most creates waiting at once.
        let mut most = 0;
        while let Poll::Pending = upload.as_mut().poll(&mut context) {
            most = most.max(bucket.waiting());
            bucket.complete(0, Fault::None);
        }
        assert_eq!(most, OWN_AT_ONCE);
    }

    /// TASK-79.19: a writer uploading within a budget reads each object only once the budget has
    /// room for it, and gives the room up once the object is created: with room for one, the next
    /// is read only as the one before is done.
    #[test]
    fn uploads_read_their_objects_within_their_budget() {
        use crate::testing::{Fault, SimBucket};
        use std::task::{Context, Poll};
        let bucket = SimBucket::new();
        let (writer, _) = bucket.served(async {
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap()
        });
        let writer = writer.uploading_within(Budget::new(Limits { requests: 1, bytes: u64::MAX }));
        // Two segments, a commit's each, whose reads are noted.
        let reads = Arc::new(Mutex::new(Vec::new()));
        let mut segments = Vec::new();
        for tag in 1..=2 {
            let commit = Commit { tag, ..Commit::default() };
            let Objects { footer, segment, own, data_len } = SegmentBuilder::from(commit)
                .close(&mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing());
            let reads = reads.clone();
            let segment = Body::new(10, move || {
                reads.lock().unwrap().push(tag);
                segment.read()
            });
            let objects = Objects { footer, segment, own, data_len };
            segments.push(writer.add_segment(objects).unwrap());
        }
        let uploads =
            futures::future::join_all(segments.iter().map(|&segment| writer.upload(segment)));
        let mut uploads = std::pin::pin!(uploads);
        let mut context = Context::from_waker(futures::task::noop_waker_ref());
        let mut uploading = || match uploads.as_mut().poll(&mut context) {
            Poll::Ready(uploaded) => Some(uploaded),
            Poll::Pending => None,
        };
        assert!(uploading().is_none());
        assert_eq!((reads.lock().unwrap().clone(), bucket.waiting()), (vec![1], 1));
        bucket.complete(0, Fault::None);
        assert!(uploading().is_none());
        assert_eq!((reads.lock().unwrap().clone(), bucket.waiting()), (vec![1, 2], 1));
        bucket.complete(0, Fault::None);
        assert_eq!(uploading(), Some(vec![Ok(()), Ok(())]));
    }

    /// A segment taken with a footer its bytes do not end with stops its writer, which uploads
    /// nothing of it.
    #[test]
    fn segments_ending_with_another_footer_than_taken_stop_their_writers() {
        futures::executor::block_on(async {
            let bucket = memory();
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let close = |tag| {
                let commit = Commit { tag, ..Commit::default() };
                SegmentBuilder::from(commit)
                    .close(&mut writer.chain())
                    .frame_as(writer.keys().encrypting(), writer.framing())
            };
            let Objects { footer, own, data_len, .. } = close(1);
            let objects = Objects { footer, segment: close(2).segment, own, data_len };
            let segment = writer.add_segment(objects).unwrap();
            let key = crate::testing::paths().segment(test_cell(1), segment, 1);
            let corrupt = Error::Corrupt(format!("{key} ends with another footer than taken"));
            assert_eq!(writer.upload(segment).await, Err(corrupt.clone()));
            assert_eq!(writer.stopped(), Some(corrupt));
            assert_eq!(bucket.head(&key).await.map(|_| ()), Err(bucket::Error::NotFound));
        });
    }

    /// TASK-92.6: a writer taking over a cell recovered before it took the head recovers it on
    /// from there: it reads the head, takes it, then reads the segments the head names that came
    /// in between (TASK-165.11, TASK-407, TASK-515). Each round a round trip on a real bucket.
    #[test]
    fn writers_open_on_what_was_recovered_before_their_head() {
        use crate::testing::SimBucket;
        // The requests of a head of 38's: its take's, one swap.
        let bucket = SimBucket::new().with_ratchet(crate::testing::ratchet_at(5));
        let (first, _) = bucket.served(async {
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap()
        });
        let commit = |tag| {
            let objects = SegmentBuilder::from(Commit { tag, ..Commit::default() })
                .close(&mut first.chain())
                .frame_as(first.keys().encrypting(), first.framing());
            let segment = first.add_segment(objects).unwrap();
            bucket.served(first.upload(segment)).0.unwrap();
            bucket.served(first.acknowledge()).0.unwrap();
        };
        commit(1);
        let before = bucket.served(recovery::recover(&*bucket, test_cell(1), None)).0.unwrap();
        assert_eq!(before.end(), 1);
        // Committed in between.
        commit(2);
        let keys = first.keys().clone();
        let opening = async {
            let read = head::read(&*bucket, test_cell(1)).await.unwrap();
            let held = head::take(&*bucket, test_cell(1), read, &taking(11)).await?;
            Writer::holding(
                bucket.clone(),
                test_cell(1),
                held,
                Some(before),
                keys,
                crate::writer::Open::Eager,
            )
            .await
        };
        let (second, rounds) = bucket.served_in_rounds(opening);
        let second = second.unwrap();
        assert_eq!(second.last_commit(), Some(2));
        let tail = |segment| {
            format!(
                "get {} last {}",
                layout::Paths::FLAT.segment(test_cell(1), segment, 1),
                crate::object::TAIL
            )
        };
        // cladefs: the head read, then written in place.
        let head = layout::head(test_cell(1));
        assert_eq!(
            rounds,
            [vec![format!("get {head}")], vec![format!("put {head}")], vec![tail(1)]]
        );
        let anew = bucket.served(recovery::recover(&*bucket, test_cell(1), None)).0.unwrap();
        assert_eq!(second.state(), anew.state);
    }

    /// The taking of `holder`, of token 0, giving the head nothing.
    fn taking(holder: u64) -> head::Taking {
        head::Taking { holder, ..head::Taking::default() }
    }

    /// TASK-165.11: a writer taking over a cell from a read of its head made before takes the head
    /// from that read: its first round the head's update, a round trip less; and from a read gone
    /// stale, another writer having taken the head since, by reading it again once its update
    /// finds it changed, at the epoch after that writer's.
    #[test]
    fn writers_open_on_a_read_of_their_head_made_before() {
        use crate::testing::SimBucket;
        // The requests of a head of 38's: its take's, one swap.
        let bucket = SimBucket::new().with_ratchet(crate::testing::ratchet_at(5));
        let (first, _) = bucket.served(async {
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap()
        });
        assert_eq!(first.epoch(), 1);
        let found = || {
            let before = bucket.served(recovery::recover(&*bucket, test_cell(1), None)).0.unwrap();
            let read = bucket.served(head::read(&*bucket, test_cell(1))).0.unwrap();
            (before, read)
        };
        let opening = |(before, read): (Recovered, head::Read), holder| {
            let (bucket, keys) = (bucket.clone(), first.keys().clone());
            async move {
                let held = head::take(&*bucket, test_cell(1), read, &taking(holder)).await?;
                Writer::holding(
                    bucket,
                    test_cell(1),
                    held,
                    Some(before),
                    keys,
                    crate::writer::Open::Eager,
                )
                .await
            }
        };
        let head = layout::head(test_cell(1));
        let read = found();
        let (second, rounds) = bucket.served_in_rounds(opening(read, 11));
        let second = second.unwrap();
        assert_eq!(second.epoch(), 2);
        assert_eq!(rounds[0], [format!("put {head}")]);
        // A read of the head, then another writer's taking of it, then the opening.
        let read = found();
        let (third, _) = bucket.served(Writer::open(bucket.clone(), test_cell(1), 12, 0));
        assert_eq!(third.unwrap().epoch(), 3);
        let (fourth, rounds) = bucket.served_in_rounds(opening(read, 13));
        assert_eq!(fourth.unwrap().epoch(), 4);
        // Its update refused, its answer read back, as an update whose answer was lost is told
        // apart; then the head read again, and taken.
        let (put, get) = (vec![format!("put {head}")], vec![format!("get {head}")]);
        assert_eq!(rounds[..4], [put.clone(), get.clone(), get, put]);
    }

    /// A checkpoint as of the last one is not written again.
    #[test]
    fn checkpoints_are_written_once() {
        futures::executor::block_on(async {
            let bucket = memory();
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let segment = writer.checkpoint().await.unwrap();
            let requests = bucket.stats().requests;
            assert_eq!(writer.checkpoint().await, Ok(segment));
            assert_eq!(bucket.stats().requests, requests);
        });
    }

    /// A writer takes a segment a cell closed for it, and uploads it as it is; one numbered
    /// otherwise, of another writer, or without the objects of its extents of their own at the
    /// keys it names them at, it refuses, and goes on as before.
    #[test]
    fn writers_upload_segments_cells_closed() {
        futures::executor::block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let chain = writer.chain();
            let segment = chain.next_segment();
            let (small, large) = (ExtentId::new(1, 2), ExtentId::new(1, 3));
            let own_key = writer.paths().extent(layout::TEST_CELL, writer.epoch(), segment, large);
            let footer = Footer {
                cell: test_cell(1),
                segment,
                epoch: writer.epoch(),
                contents: Contents {
                    commits: vec![7],
                    extents: vec![(small, 0, 3)],
                    own: vec![(large.sequence, 5)],
                    frees: vec![],
                    root: Some(b"root".to_vec()),
                    next_sequence: 4,
                    capacity: None,
                    continued: None,
                    versions: vec![],
                },
            };
            let encoded = |footer: &Footer| -> Vec<u8> {
                Segment { data: b"abc".to_vec(), footer: footer.clone() }
                    .encode(writer.keys().encrypting())
            };
            let own = layout::own_extent(large, b"large", writer.keys().encrypting());
            let owns = || vec![(own_key.clone(), own.clone().into())];
            let objects = |footer: &Footer, own| {
                let segment = encoded(footer);
                let data_len = extent_frame::Frame::of(&segment).unwrap().data_len;
                Objects { footer: footer.clone(), segment: segment.into(), own, data_len }
            };
            let elsewhere = crate::testing::paths().extent(
                layout::TEST_CELL,
                writer.epoch() + 1,
                segment,
                large,
            );
            // Its chain's next place: segment 0 of epoch 1, the head's end.
            assert_eq!((writer.epoch(), segment), (1, 0));
            let wanted = format!("{:?}", (test_cell(1), 0, 1));
            let misplaced = |place: &str| {
                Error::Corrupt(format!("a segment of cell 1/1, {place}, not {wanted}"))
            };
            for (wrong, refused) in [
                (Footer { segment: segment + 1, ..footer.clone() }, misplaced("number 1, epoch 1")),
                (
                    Footer { epoch: writer.epoch() + 1, ..footer.clone() },
                    misplaced("number 0, epoch 2"),
                ),
            ] {
                assert_eq!(writer.add_segment(objects(&wrong, owns())), Err(refused), "{wrong:?}");
            }
            let elsewhere = vec![(elsewhere, own.clone().into())];
            let missing = Error::Corrupt(format!("{large:?} is stored at {own_key}"));
            assert_eq!(writer.add_segment(objects(&footer, elsewhere)), Err(missing));
            let missing = Error::Corrupt(format!("{large:?} is stored at {own_key}"));
            assert_eq!(writer.add_segment(objects(&footer, vec![])), Err(missing));
            assert_eq!(writer.chain(), chain);
            // Its bytes, encrypted once, under a salt of their own (TASK-411.28).
            let taken = objects(&footer, owns());
            let ours = taken.segment.read().unwrap();
            assert_eq!(writer.add_segment(taken), Ok(segment));
            let chain = writer.chain();
            assert_eq!(chain.next_segment(), segment + 1);
            writer.upload(segment).await.unwrap();
            assert_eq!(writer.acknowledge().await, Ok(Some(segment)));
            let object =
                bucket::get(&*bucket, &crate::testing::paths().segment(test_cell(1), segment, 1))
                    .await
                    .unwrap();
            assert_eq!(object.map(|object| object.bytes), Some(ours));
            let object = bucket::get(&*bucket, &own_key).await.unwrap();
            assert_eq!(object.map(|object| object.bytes), Some(own));
            let state = writer.state();
            assert_eq!((state.last_commit, state.root), (Some(7), Some(b"root".to_vec())));
            assert_eq!(
                crate::testing::read(&bucket, small, &state.extents[&small]).await.unwrap(),
                b"abc"
            );
            assert_eq!(
                crate::testing::read(&bucket, large, &state.extents[&large]).await.unwrap(),
                b"large"
            );
        });
    }

    #[test]
    fn writer_must_not_overflow_on_untrusted_head_end_u64_max() {
        futures::executor::block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let cell = test_cell(77);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let initial = Writer::open(bucket.clone(), cell, 1, 0).await.unwrap();
            let encrypting = initial.keys().encrypting().clone();

            // Write an authenticated checkpoint at segment `u64::MAX - 1` (covering `0..u64::MAX`)
            // and a head with `end == u64::MAX`, `runs == [(0, 1)]`.
            let cp_seg = u64::MAX - 1;
            let state = crate::recovery::State {
                through: Some(cp_seg),
                next_sequence: 1,
                ..crate::recovery::State::new(cell)
            };
            let cp_bytes = crate::checkpoint::encode(&state, &encrypting);
            bucket::create(
                &*bucket,
                &crate::testing::paths().checkpoint(cell, cp_seg, 1),
                cp_bytes,
            )
            .await
            .unwrap();

            let read = head::read(&*bucket, cell).await.unwrap();
            let mut crafted = read.head().unwrap().unwrap();
            crafted.end = u64::MAX;
            crafted.runs = vec![(0, 1)];
            crafted.checkpoint = Some((cp_seg, 1));
            bucket
                .put(
                    &layout::head(cell),
                    layout::encode_head(&crafted).into(),
                    bucket::PutMode::Overwrite,
                )
                .await
                .unwrap();

            // `Head::decode` or `Writer::open` must refuse `end == u64::MAX` cleanly rather than
            // returning a `Writer` whose `Chain::close` / `Writer::add_segment` panics on
            // `footer.segment + 1` in debug builds (or wraps `next_segment` to 0 in release).
            let opened = Writer::open(bucket.clone(), cell, 2, 1).await;
            let writer = match opened {
                Err(_) => return,
                Ok(writer) => writer,
            };
            let footer = Footer {
                cell,
                segment: writer.chain().next_segment(),
                epoch: writer.epoch(),
                contents: Contents {
                    commits: vec![1],
                    extents: vec![],
                    own: vec![],
                    frees: vec![],
                    root: Some(b"r".to_vec()),
                    next_sequence: writer.chain().next_sequence(),
                    capacity: None,
                    continued: None,
                    versions: vec![],
                },
            };
            let seg_bytes =
                Segment { data: Vec::new(), footer: footer.clone() }.encode(&encrypting);
            let data_len = extent_frame::Frame::of(&seg_bytes).unwrap().data_len;
            let objects = Objects { footer, segment: seg_bytes.into(), own: vec![], data_len };
            let res = writer.add_segment(objects);
            assert!(
                res.is_err(),
                "Writer::add_segment must refuse segment u64::MAX instead of wrapping next_segment to 0 (got {res:?}, next_segment={})",
                writer.chain().next_segment()
            );
        });
    }

    /// Board 15186: transient `EMFILE` errors reading an own-extent `Body` during `Writer::upload`
    /// must be retried without stopping the writer, while bounded `EIO` retries eventually fail
    /// permanently after `MAX_BODY_EIO_RETRIES`.
    #[test]
    fn transient_emfile_on_own_extent_body_read_recovers_without_stopping_writer() {
        use crate::layout::KeyArg as _;
        use std::sync::atomic::{AtomicU32, Ordering};

        struct InstantPause(ObjectBucket);
        impl Bucket for InstantPause {
            fn get(
                &self,
                key: &str,
            ) -> impl Future<Output = Result<bucket::Object, bucket::Error>> + Send {
                self.0.get(key)
            }
            fn get_range(
                &self,
                key: &str,
                range: bucket::ByteRange,
            ) -> impl Future<Output = Result<Vec<u8>, bucket::Error>> + Send {
                self.0.get_range(key, range)
            }
            fn head(
                &self,
                key: &str,
            ) -> impl Future<Output = Result<bucket::Meta, bucket::Error>> + Send {
                self.0.head(key)
            }
            fn list(
                &self,
                prefix: &str,
            ) -> impl Future<Output = Result<Vec<bucket::Meta>, bucket::Error>> + Send {
                self.0.list(prefix)
            }
            fn list_delimited(
                &self,
                prefix: &str,
                page: bucket::Page<'_>,
            ) -> impl Future<Output = Result<bucket::Listing, bucket::Error>> + Send {
                self.0.list_delimited(prefix, page)
            }
            fn put(
                &self,
                key: &str,
                bytes: bytes::Bytes,
                mode: bucket::PutMode,
            ) -> impl Future<Output = Result<bucket::Version, bucket::Error>> + Send {
                self.0.put(key, bytes, mode)
            }
            fn delete(&self, key: &str) -> impl Future<Output = Result<(), bucket::Error>> + Send {
                self.0.delete(key)
            }
            fn now(&self) -> u64 {
                self.0.now()
            }
            fn pause(&self, _failures: u32) -> impl Future<Output = ()> + Send {
                std::future::ready(())
            }
            fn ratchet(&self) -> &formats::Ratchet {
                self.0.ratchet()
            }
        }

        futures::executor::block_on(async {
            let bucket = Arc::new(InstantPause(ObjectBucket::new(Arc::new(InMemory::new()), "")));
            let cell = test_cell(42);
            lifecycle::create(&*bucket, cell, 1).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 1, 1).await.unwrap();
            let encrypting = writer.keys().encrypting();

            // Build a valid framed own-extent object and a segment referencing it.
            let seg_num = writer.chain().next_segment();
            let ext = ExtentId::new(cell.id, writer.chain().next_sequence());
            let own_key = writer.paths().extent(cell, writer.epoch(), seg_num, ext);
            let own_bytes = layout::with_footer(b"own-extent-payload", &(), encrypting.as_key());
            let own_len = own_bytes.len() as u64;
            let emfile_left = Arc::new(AtomicU32::new(3));
            let emfile_left_clone = Arc::clone(&emfile_left);
            let own_bytes_clone = own_bytes.clone();
            let flaky_own = Body::new(own_len, move || {
                if emfile_left_clone
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Err(std::io::Error::from_raw_os_error(libc::EMFILE));
                }
                Ok(own_bytes_clone.clone())
            });

            let mut chain = writer.chain();
            let footer = chain.close(Contents {
                commits: vec![1],
                extents: vec![],
                own: vec![(ext.sequence, 18)],
                frees: vec![],
                root: Some(b"root".to_vec()),
                next_sequence: ext.sequence + 1,
                capacity: None,
                continued: None,
                versions: vec![],
            });
            let seg_bytes =
                Segment { data: Vec::new(), footer: footer.clone() }.encode(&encrypting);
            let data_len = extent_frame::Frame::of(&seg_bytes).unwrap().data_len;
            let seg = writer
                .add_segment(Objects {
                    footer,
                    segment: seg_bytes.into(),
                    own: vec![(own_key, flaky_own)],
                    data_len,
                })
                .unwrap();

            writer.upload(seg).await.expect("upload should recover after transient EMFILE");
            assert_eq!(emfile_left.load(Ordering::SeqCst), 0);
            assert!(writer.stopped().is_none(), "writer must not stop on transient EMFILE");
            assert_eq!(writer.acknowledge().await.unwrap(), Some(seg));

            // Permanent EIO past `MAX_BODY_EIO_RETRIES` must still fail cleanly (bounded).
            let seg_num2 = writer.chain().next_segment();
            let ext2 = ExtentId::new(cell.id, writer.chain().next_sequence());
            let own_key2 = writer.paths().extent(cell, writer.epoch(), seg_num2, ext2);
            let eio_calls = Arc::new(AtomicU32::new(0));
            let eio_calls_clone = Arc::clone(&eio_calls);
            let eio_body = Body::new(own_len, move || {
                eio_calls_clone.fetch_add(1, Ordering::SeqCst);
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            });
            let mut chain2 = writer.chain();
            let footer2 = chain2.close(Contents {
                commits: vec![2],
                extents: vec![],
                own: vec![(ext2.sequence, 18)],
                frees: vec![],
                root: Some(b"root2".to_vec()),
                next_sequence: ext2.sequence + 1,
                capacity: None,
                continued: None,
                versions: vec![],
            });
            let seg_bytes2 =
                Segment { data: Vec::new(), footer: footer2.clone() }.encode(&encrypting);
            let data_len2 = extent_frame::Frame::of(&seg_bytes2).unwrap().data_len;
            let seg2 = writer
                .add_segment(Objects {
                    footer: footer2,
                    segment: seg_bytes2.into(),
                    own: vec![(own_key2, eio_body)],
                    data_len: data_len2,
                })
                .unwrap();
            let err = writer.upload(seg2).await.expect_err("persistent EIO must eventually fail");
            assert!(matches!(err, Error::Read(_)), "expected Error::Read, got {err:?}");
            assert_eq!(
                eio_calls.load(Ordering::SeqCst),
                Writer::<InstantPause>::MAX_BODY_EIO_RETRIES + 1,
                "EIO must retry exactly MAX_BODY_EIO_RETRIES times before failing"
            );
        });
    }

    /// Board 16168: `Writer::acknowledge_with_checkpoint` must never return `Ok` without performing
    /// the promotion cutover swap (unless the head already shows `final_token` with `promoting ==
    /// None`), and its checkpoint create must handle `Created::Exists` by stopping the writer with
    /// `Error::Corrupt`.
    #[test]
    fn acknowledge_with_checkpoint_refuses_skipped_cutover_and_existing_checkpoint() {
        use crate::bucket::PutMode;
        use crate::cell::Kind;
        use crate::lifecycle::PromoteKeys;

        async fn open_promoting(bucket: Arc<ObjectBucket>, cell: CellId) -> Writer<ObjectBucket> {
            let kms = crate::keys::testing::host_kms();
            let (kek_secret, kek) = crate::keys::new_cell_kek(&kms, cell).await.unwrap();
            let dek = crate::keys::wrap_dek(
                (&kek_secret, kek.generation),
                cell,
                1,
                &extent_frame::Secret::random(),
            );
            let pkeys =
                PromoteKeys { owner: 1, kek: Some(kek), deks: vec![dek], inherited: Vec::new() };
            lifecycle::promote_ephemeral(&*bucket, cell, Kind::Disk, None, 0x16168, &pkeys)
                .await
                .unwrap();
            Writer::open_for_promotion(bucket, cell, 7).await.unwrap()
        }

        futures::executor::block_on(async {
            // 1. No pending uploaded segment while `promoting` is still set: must error, not Ok!
            let bucket = memory();
            let cell = test_cell(16168);
            let w_empty = open_promoting(bucket.clone(), cell).await;
            let err = w_empty
                .acknowledge_with_checkpoint(&extent_frame::spent::Spent::default(), 5)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Corrupt(_)),
                "expected Corrupt when no pending segment exists for promote cutover, got {err:?}"
            );
            assert!(w_empty.stopped().is_some(), "writer must stop after failed cutover");

            // 2. Pre-existing checkpoint object (`Created::Exists`) must fail with `Corrupt` and
            //    stop the writer instead of blindly naming it in head.
            let bucket2 = memory();
            let cell2 = test_cell(16169);
            let w_exists = open_promoting(bucket2.clone(), cell2).await;
            let encrypting = w_exists.keys().encrypting();
            let mut chain = w_exists.chain();
            let footer = chain.close(Contents {
                commits: vec![1],
                extents: vec![],
                own: vec![],
                frees: vec![],
                root: Some(b"root".to_vec()),
                next_sequence: 2,
                capacity: Some(1 << 20),
                continued: None,
                versions: vec![],
            });
            let seg_bytes =
                Segment { data: Vec::new(), footer: footer.clone() }.encode(&encrypting);
            let data_len = extent_frame::Frame::of(&seg_bytes).unwrap().data_len;
            let seg = w_exists
                .add_segment(Objects { footer, segment: seg_bytes.into(), own: vec![], data_len })
                .unwrap();
            w_exists.upload(seg).await.unwrap();
            let ckpt_key = w_exists.paths().checkpoint(cell2, seg, w_exists.epoch());
            bucket2
                .put(&ckpt_key, b"colliding-checkpoint".as_slice().into(), PutMode::Create)
                .await
                .unwrap();
            let err = w_exists
                .acknowledge_with_checkpoint(&extent_frame::spent::Spent::default(), 5)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Corrupt(_)),
                "expected Corrupt on Created::Exists checkpoint, got {err:?}"
            );
            assert!(w_exists.stopped().is_some(), "writer must stop on colliding checkpoint");
            let head2 = head::get(&*bucket2, cell2).await.unwrap().unwrap();
            assert!(
                head2.promoting.is_some(),
                "head must remain promoting on checkpoint collision"
            );

            // 3. Plain `acknowledge()` already advanced `held.head.end > through` without
            //    clearing `promoting` / setting `final_token`: `acknowledge_with_checkpoint` must
            //    return `Err(Error::Corrupt(_))`, not `Ok`.
            let bucket3 = memory();
            let cell3 = test_cell(16170);
            let w_raced = open_promoting(bucket3.clone(), cell3).await;
            let encrypting3 = w_raced.keys().encrypting();
            let mut chain3 = w_raced.chain();
            let footer3 = chain3.close(Contents {
                commits: vec![1],
                extents: vec![],
                own: vec![],
                frees: vec![],
                root: Some(b"root3".to_vec()),
                next_sequence: 2,
                capacity: Some(1 << 20),
                continued: None,
                versions: vec![],
            });
            let seg_bytes3 =
                Segment { data: Vec::new(), footer: footer3.clone() }.encode(&encrypting3);
            let data_len3 = extent_frame::Frame::of(&seg_bytes3).unwrap().data_len;
            let seg3 = w_raced
                .add_segment(Objects {
                    footer: footer3,
                    segment: seg_bytes3.into(),
                    own: vec![],
                    data_len: data_len3,
                })
                .unwrap();
            w_raced.upload(seg3).await.unwrap();
            assert_eq!(w_raced.acknowledge().await.unwrap(), Some(seg3));
            let err = w_raced
                .acknowledge_with_checkpoint(&extent_frame::spent::Spent::default(), 5)
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Corrupt(_)),
                "expected Corrupt when head.end already advanced without cutover, got {err:?}"
            );
            assert!(w_raced.stopped().is_some(), "writer must stop when cutover did not run");
        });
    }

    /// Layout 39's tests (doc-33, board 16319): a cell's head object its taking record, its
    /// writer's progress its states, its commits acknowledged by GETs.
    mod epoch_states {
        use super::*;
        use crate::layout::{EpochState, Keys, Paths, Record};
        use object_store::ObjectStore;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        const CELL: CellId = layout::test_cell(1);

        /// `CELL`'s newest state as a reader reads it: its record, then its states, read anew while
        /// a take lands between.
        async fn newest(bucket: &ObjectBucket) -> Result<Option<EpochState>, Error> {
            for _ in 0..4 {
                let object = bucket::get(bucket, &layout::head(CELL)).await?.unwrap();
                let record = Record::decode(CELL, &object.bytes)?;
                let read = crate::states::newest(bucket, CELL, (&object.meta.version, &record));
                if let crate::states::Newest::Found(state) = read.await? {
                    return Ok(state);
                }
            }
            panic!("a take landed in each read of the states");
        }

        /// A claim of `epoch`, `CELL`'s record written to it alone, read by none of the states (as
        /// [`claim`], a take's, does): a failpoint's take, landing in a read of them.
        async fn claim_record(bucket: &ObjectBucket, epoch: u64) {
            let key = layout::head(CELL);
            let object = bucket::get(bucket, &key).await.unwrap().unwrap();
            let record = Record::decode(CELL, &object.bytes).unwrap();
            let next = Record { epoch, swaps: record.swaps + 1, ..record };
            let written = bucket::update(bucket, &key, next.encode(), &object.meta.version).await;
            assert!(matches!(written.unwrap(), bucket::Updated::Updated(_)));
        }

        /// A bucket of memory gated at `storage`, over `backend`: from 6 on, listing as a
        /// directory bucket does ([`ObjectBucket::as_directory`]).
        fn at(backend: &Arc<InMemory>, storage: u32) -> Arc<ObjectBucket> {
            let gates = formats::gates::Gates {
                storage,
                removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
            };
            let ratchet = formats::Ratchet::from_gates(gates).unwrap();
            let backend: Arc<dyn ObjectStore> = backend.clone();
            let bucket = ObjectBucket::new(backend, "").with_ratchet(Arc::new(ratchet));
            match storage >= layout::STORAGE_EPOCH_STATES {
                true => Arc::new(bucket.as_directory()),
                false => Arc::new(bucket),
            }
        }

        /// The record of `cell`, as a GET finds it.
        async fn record(bucket: &ObjectBucket) -> Record {
            let object = bucket::get(bucket, &layout::head(CELL)).await.unwrap().unwrap();
            Record::decode(CELL, &object.bytes).unwrap()
        }

        /// `cell`'s states, by their epochs and numbers.
        async fn states(bucket: &ObjectBucket) -> Vec<EpochState> {
            let listed = crate::testing::states(bucket, CELL).await;
            let mut states = Vec::new();
            for meta in listed {
                let layout::Kind::State { epoch, n, .. } = layout::kind(&meta.key) else {
                    panic!("{} is no state", meta.key)
                };
                let object = bucket::get(bucket, &meta.key).await.unwrap().unwrap();
                states.push(EpochState::decode(CELL, epoch, n, &object.bytes).unwrap());
            }
            states
        }

        /// A segment of commit `tag` alone, uploaded: its number.
        async fn uploaded(writer: &Writer<ObjectBucket>, tag: u64) -> u64 {
            let segment = add(writer, Commit { tag, ..Commit::default() }).unwrap();
            writer.upload(segment).await.unwrap();
            segment
        }

        /// A segment cutting version `id`, uploaded: its number.
        async fn cutting<B: Bucket>(writer: &Writer<B>, tag: u64, id: u64) -> u64 {
            let segment = cut(writer, tag, version(id, None)).unwrap();
            writer.upload(segment).await.unwrap();
            segment
        }

        /// A claim of the cell by `holder`, the take's first step alone: its writer opens nothing
        /// (a take mid-way).
        async fn claim(bucket: &ObjectBucket, holder: u64) -> head::Held {
            let read = head::read(bucket, CELL).await.unwrap();
            let taking = head::Taking { holder, ..head::Taking::default() };
            head::take(bucket, CELL, read, &taking).await.unwrap()
        }

        fn ids(head: &layout::Head) -> Vec<u64> {
            head.versions.iter().map(|version| version.id).collect()
        }

        /// A cell made at 39 is opened by its first claim, which writes no state; a commit is
        /// acknowledged by one GET of the record, no write of it; a version cut, by a state after.
        #[test]
        fn acknowledgements_are_gets_of_the_record() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                let found = record(&bucket).await;
                assert_eq!((found.format, found.epoch, found.opened), (39, 1, Some(1)));
                assert_eq!(states(&bucket).await, vec![], "a first claim opens at once");
                let a = uploaded(&writer, 1).await;
                let before = bucket.stats();
                assert_eq!(writer.acknowledge().await, Ok(Some(a)));
                let after = bucket.stats();
                let made = |request| after.requests(request) - before.requests(request);
                let asked = [Request::Get, Request::Update, Request::Create, Request::Overwrite];
                assert_eq!(asked.map(made), [1, 0, 0, 0], "one GET, no write");
                assert_eq!(record(&bucket).await, found, "the record unchanged");

                let b = cutting(&writer, 2, 0xa).await;
                writer.acknowledge().await.unwrap();
                let written = states(&bucket).await;
                assert_eq!(written.len(), 1, "a version cut, named by a state");
                assert_eq!((written[0].epoch, written[0].n, written[0].end), (1, 0, b + 1));
                let head = head::get(&*bucket, CELL).await.unwrap().unwrap();
                assert_eq!((head.end, ids(&head)), (b + 1, vec![0xa]));
            });
        }

        /// Board 16567: a writer's state whose write was dropped once its create landed, before
        /// the writer took it as landed (its caller's future dropped, as a VM's stop or a host's
        /// crash drops it), keeps its number: the writer's next state is numbered past it, rather
        /// than written at its key, found there holding other bytes, and the writer stopped,
        /// corrupt. Found by the simulation: a crashed host's checkpoint going on to write a state.
        #[test]
        fn states_whose_writes_were_dropped_keep_their_numbers() {
            use crate::testing::{Fault, SimBucket};
            use std::task::Context;
            let storage = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
            let bucket = SimBucket::new().with_ratchet(storage);
            let (writer, _) = bucket.served(async {
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap()
            });
            let a = cut(&writer, 1, version(0xa, None)).unwrap();
            bucket.served(writer.upload(a)).0.unwrap();
            // Its acknowledgement's state created, then the acknowledgement dropped, its GET
            // counting the state not yet answered.
            {
                let mut acknowledging = std::pin::pin!(writer.acknowledge());
                let mut context = Context::from_waker(futures::task::noop_waker_ref());
                let created = |journal: Vec<String>| {
                    journal.last().is_some_and(|done| done.contains("/state/0000000000000"))
                };
                while !created(bucket.journal()) {
                    assert!(acknowledging.as_mut().poll(&mut context).is_pending());
                    bucket.complete(0, Fault::None);
                }
            }
            let b = cut(&writer, 2, version(0xb, None)).unwrap();
            bucket.served(writer.upload(b)).0.unwrap();
            assert_eq!(bucket.served(writer.acknowledge()).0, Ok(Some(b)));
            let head = bucket.served(head::get(&*bucket, CELL)).0.unwrap().unwrap();
            assert_eq!(head.state, Some((1, 1)), "numbered past the state dropped");
            assert_eq!(ids(&head), vec![0xa, 0xb]);
        }

        /// A cell of `CELL` whose first writer, holder 10, cut version 0xa, acknowledged and named
        /// by a state, then a segment past it acknowledged with none: what a take carries.
        async fn carried() -> Arc<ObjectBucket> {
            let bucket = ratcheted();
            lifecycle::create(&*bucket, CELL, 0).await.unwrap();
            let first = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
            cutting(&first, 1, 0xa).await;
            first.acknowledge().await.unwrap();
            uploaded(&first, 2).await;
            first.acknowledge().await.unwrap();
            bucket
        }

        /// doc-33 Take steps 3-5 (board 16161): a lazy take opens with no state PUT and no GET of
        /// the record after its claim, two round trips fewer than an eager one; its first state,
        /// the one an eager open writes, is PUT and counted by [`Writer::settle`].
        #[test]
        fn lazy_takes_open_without_waiting_for_their_first_state() {
            futures::executor::block_on(async {
                let made = |bucket: &ObjectBucket, before: &crate::object_bucket::Stats| {
                    let after = bucket.stats();
                    [Request::Create, Request::Get].map(|r| after.requests(r) - before.requests(r))
                };
                let (eager, lazy) = (carried().await, carried().await);
                let before = eager.stats();
                let opened = Writer::open(eager.clone(), CELL, 11, 0).await.unwrap();
                let [eager_creates, eager_gets] = made(&eager, &before);
                let before = lazy.stats();
                let writer = Writer::open_lazily(lazy.clone(), CELL, 11, 0).await.unwrap();
                let [lazy_creates, lazy_gets] = made(&lazy, &before);
                assert_eq!((eager_creates, lazy_creates), (1, 0), "the first state's PUT");
                assert_eq!(eager_gets, lazy_gets + 1, "the GET counting it");
                assert_eq!(states(&lazy).await.len(), 1, "no state of its epoch yet: mid-take");

                let before = lazy.stats();
                writer.settle().await.unwrap();
                assert_eq!(made(&lazy, &before), [1, 1], "its PUT, then a GET of the record");
                let of = async |bucket: &ObjectBucket| -> Vec<_> {
                    let states = states(bucket).await.into_iter();
                    states
                        .map(|state| (state.epoch, state.n, state.end, state.closed_end))
                        .collect()
                };
                assert_eq!(of(&lazy).await, of(&eager).await, "the state an eager open wrote");
                let of = |head: layout::Head| (head.end, head.state, ids(&head));
                assert_eq!(of(writer.head().await), of(opened.head().await));
                let before = lazy.stats();
                writer.settle().await.unwrap();
                assert_eq!(made(&lazy, &before), [0, 0], "counted once");
            });
        }

        /// Review 738: a lazy writer lists as uploaded only the versions its claim found named by
        /// the newest state until its first state counts; one cut by a segment its take walked
        /// past that state's end, never acknowledged, is listed once it does.
        #[test]
        fn lazy_writers_list_walked_cuts_once_their_first_state_counts() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let first = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                cutting(&first, 1, 0xa).await;
                first.acknowledge().await.unwrap();
                cutting(&first, 2, 0xb).await;
                let lazy = Writer::open_lazily(bucket.clone(), CELL, 11, 0).await.unwrap();
                assert_eq!(ids(&lazy.head().await), vec![0xa, 0xb], "the walk found 0xb cut");
                let listed = |versions: Vec<layout::Version>| -> Vec<u64> {
                    versions.iter().map(|version| version.id).collect()
                };
                assert!(!lazy.counted());
                assert_eq!(listed(lazy.versions().await), vec![0xa], "0xb not yet uploaded");
                lazy.settle().await.unwrap();
                assert!(lazy.counted());
                assert_eq!(listed(lazy.versions().await), vec![0xa, 0xb]);
            });
        }

        /// Review 739: a lazy writer whose claim found a take mid-way, the newest state's epoch
        /// not the one before its own, lists no version until its first state counts, a newer
        /// predecessor's state yet to land maybe naming versions another take loses; and an
        /// acknowledgement with nothing new counts that state before it returns.
        #[test]
        fn lazy_writers_after_a_take_mid_way_list_versions_once_counted() {
            futures::executor::block_on(async {
                let bucket = carried().await;
                claim(&bucket, 11).await;
                let lazy = Writer::open_lazily(bucket.clone(), CELL, 12, 0).await.unwrap();
                assert_eq!(ids(&lazy.head().await), vec![0xa]);
                assert_eq!(lazy.versions().await, vec![], "none acknowledged for sure yet");
                assert!(lazy.acknowledge().await.is_ok());
                assert!(lazy.counted(), "counted by the acknowledgement, with nothing new");
                let listed: Vec<u64> = lazy.versions().await.iter().map(|v| v.id).collect();
                assert_eq!(listed, vec![0xa]);
            });
        }

        /// Rule `state_before_ack` (doc-33 Take step 5): a lazy writer's first acknowledgement's
        /// GET is sent once its first state's PUT returned, and counts it. Without the rule, it
        /// acknowledges with no state of its epoch; a taker after it goes on from the epoch before
        /// and loses what it acknowledged.
        #[test]
        fn lazy_writers_acknowledge_nothing_before_their_first_state_counts() {
            let kept = |rules: Rules| {
                crate::set_rules(rules);
                let kept = futures::executor::block_on(async {
                    let bucket = carried().await;
                    let lazy = Writer::open_lazily(bucket.clone(), CELL, 11, 0).await.unwrap();
                    let extent = ExtentId::new(CELL.id, lazy.chain().next_sequence());
                    let extents = vec![(extent, b"lazy".to_vec())];
                    let commit = Commit { tag: 3, extents, ..Commit::default() };
                    let segment = add(&lazy, commit).unwrap();
                    lazy.upload(segment).await.unwrap();
                    assert_eq!(lazy.acknowledge().await, Ok(Some(segment)), "told uploaded");
                    let next = Writer::open(bucket.clone(), CELL, 12, 0).await.unwrap();
                    next.location(extent).is_some()
                });
                crate::set_rules(Rules::ALL);
                kept
            };
            assert!(kept(Rules::ALL), "what the lazy writer acknowledged, its taker holds");
            let unordered = Rules { state_before_ack: false, ..Rules::ALL };
            assert!(!kept(unordered), "acknowledged with no state of its epoch, then lost");
        }

        /// doc-33 Take step 5 (specs/bucket's BucketLazyOpenRace): a lazy taker's first state
        /// landing after a later take froze the cell is a late state; its writer, its GET finding
        /// the later claim, acknowledges nothing, and every commit acknowledged before stays the
        /// cell's, for the later taker and for one after it.
        #[test]
        fn lazy_first_states_racing_a_later_take_lose_nothing_acknowledged() {
            futures::executor::block_on(async {
                let bucket = carried().await;
                let acknowledged = head::get(&*bucket, CELL).await.unwrap().unwrap();
                let lazy = Writer::open_lazily(bucket.clone(), CELL, 11, 0).await.unwrap();
                let (segment, through) = (uploaded(&lazy, 3).await, lazy.state().through);
                let later = Writer::open(bucket.clone(), CELL, 12, 0).await.unwrap();
                assert_eq!(later.taken().head.end, acknowledged.end + 1, "the walked segment too");
                assert_eq!(
                    lazy.acknowledge().await,
                    Err(Error::Fenced),
                    "its GET, the later claim"
                );
                assert_eq!(lazy.state().through, through, "nothing acknowledged");
                let landed = states(&bucket).await;
                assert!(
                    landed.iter().any(|state| (state.epoch, state.n) == (2, 0)),
                    "its first state landed, late: {landed:?}"
                );
                assert!(lazy.settle().await.is_err(), "stopped");
                let last = Writer::open(bucket.clone(), CELL, 13, 0).await.unwrap();
                let head = last.head().await;
                assert_eq!(head.end, segment, "on from the later take's end, past nothing lazy");
                assert_eq!(ids(&head), vec![0xa], "the version acknowledged, named still");
            });
        }

        /// A take freezes where the epoch it goes on from ends: its newest state, then its
        /// segments acknowledged past it, walked; its first state carries what it froze, and the
        /// writer taken over acknowledges nothing after.
        #[test]
        fn takes_freeze_recover_and_open_with_their_first_state() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let first = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                cutting(&first, 1, 0xa).await;
                first.acknowledge().await.unwrap();
                let b = uploaded(&first, 2).await;
                first.acknowledge().await.unwrap();
                let next = Writer::open(bucket.clone(), CELL, 11, 0).await.unwrap();
                assert_eq!(next.taken().head.end, b + 1, "the segment no state names, walked");
                let opened = states(&bucket).await.pop().unwrap();
                assert_eq!(
                    (opened.epoch, opened.n, opened.end, opened.closed_end),
                    (2, 0, b + 1, b + 1)
                );
                assert_eq!((opened.runs.clone(), opened.versions[0].id), (vec![(0, 1)], 0xa));
                uploaded(&first, 3).await;
                assert_eq!(first.acknowledge().await, Err(Error::Fenced));
            });
        }

        /// After the ratchet, a claim of a 38 head writes a record of 39 keeping the head's
        /// progress whole as its legacy: a taker crashing before its first state leaves the next
        /// all of it, read with no walk.
        #[test]
        fn claims_of_38_heads_keep_their_progress_as_legacy() {
            futures::executor::block_on(async {
                let backend = Arc::new(InMemory::new());
                let before = at(&backend, 5);
                lifecycle::create(&*before, CELL, 0).await.unwrap();
                let old = Writer::open(before.clone(), CELL, 10, 0).await.unwrap();
                let a = cutting(&old, 1, 0xa).await;
                old.acknowledge().await.unwrap();
                let was = head::get(&*before, CELL).await.unwrap().unwrap();
                assert_eq!((was.format, was.end), (38, a + 1));

                let after = at(&backend, 6);
                claim(&after, 11).await;
                let converted = record(&after).await;
                let legacy = converted.legacy.clone().unwrap();
                assert_eq!((converted.format, converted.epoch, converted.opened), (39, 2, None));
                assert_eq!((legacy.epoch, legacy.end, legacy.versions.len()), (1, a + 1, 1));
                // The taker crashed before its first state; the next goes on from the legacy.
                let next = Writer::open(after.clone(), CELL, 12, 0).await.unwrap();
                let taken = &next.taken().head;
                assert_eq!((taken.epoch, taken.end, ids(taken)), (3, a + 1, vec![0xa]));
                let opened = states(&after).await.pop().unwrap();
                assert_eq!(
                    (opened.epoch, opened.closed_end, opened.runs),
                    (3, a + 1, vec![(0, 1)])
                );
                // The writer of 38 fails at its next swap, the record's version changed.
                uploaded(&old, 2).await;
                assert_eq!(old.acknowledge().await, Err(Error::Fenced));
            });
        }

        /// Board 16447: a host's state recovered from a view walked past the newest state's end,
        /// counting a segment landed and not acknowledged, recovered on to a head a take froze
        /// before it, names what that head names alone, never the segment walked (which a taker's
        /// first state would then name as its own epoch's).
        #[test]
        fn recoveries_on_from_views_walked_past_a_takes_end_keep_to_its_head() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                let a = uploaded(&writer, 1).await;
                writer.acknowledge().await.unwrap();
                let b = uploaded(&writer, 2).await;
                let keys = Ring::keyless();
                let view = states::view(&*bucket, CELL, &keys).await.unwrap().unwrap();
                assert_eq!(view.end, b + 1, "the view walks what landed");
                let before =
                    recovery::recover_from(&*bucket, CELL, None, Some(view.clone()), &keys);
                let before = before.await.unwrap();
                assert_eq!(before.state.through, Some(b));
                let frozen = layout::Head { end: a + 1, ..view };
                let on = recovery::recover_on(&*bucket, None, before, Some(frozen), &keys).await;
                assert_eq!(on.unwrap().state.through, Some(a), "what the take's head names");
            });
        }

        /// Review 721: the newest state is read by two listings, the epochs then an epoch's
        /// states; a state of a newer epoch landing between, and a pass deleting the older
        /// epoch's then, leaves the epochs listed holding none: the epochs are listed again, and
        /// the newer state found, never none (which a take would open at the first segment).
        #[test]
        fn newest_states_landing_between_the_listings_are_found() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                cutting(&writer, 1, 0xa).await;
                writer.acknowledge().await.unwrap();
                let older = states(&bucket).await;
                assert_eq!(older.iter().map(|state| state.epoch).collect::<Vec<_>>(), [1]);
                let head = head::get(&*bucket, CELL).await.unwrap().unwrap();
                let (landing, once) = (bucket.clone(), AtomicBool::new(false));
                fail::cfg_callback("states::epochs_listed", move || {
                    if once.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let (bucket, head) = (landing.clone(), head.clone());
                    std::thread::spawn(move || {
                        futures::executor::block_on(async {
                            claim_record(&bucket, 2).await;
                            let newer = EpochState::of(&head, 2, 0);
                            crate::states::create(&*bucket, CELL, &newer).await.unwrap();
                            for state in crate::testing::states(&*bucket, CELL).await {
                                if matches!(
                                    layout::kind(&state.key),
                                    layout::Kind::State { epoch: 1, .. }
                                ) {
                                    bucket::delete(&*bucket, &state.key).await.unwrap();
                                }
                            }
                        })
                    })
                    .join()
                    .unwrap();
                })
                .unwrap();
                let newest = newest(&bucket).await;
                fail::remove("states::epochs_listed");
                assert_eq!(newest.unwrap().map(|state| state.epoch), Some(2));
            });
        }

        /// Review 728: an epoch listed before it wrote its first state, read with none, writes it
        /// before the epoch under it is read, and a pass deletes that epoch's: the newest is still
        /// the new epoch's, never none.
        #[test]
        fn first_states_landing_while_older_epochs_are_read_are_found() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                cutting(&writer, 1, 0xa).await;
                writer.acknowledge().await.unwrap();
                let head = head::get(&*bucket, CELL).await.unwrap().unwrap();
                claim_record(&bucket, 2).await;
                let listed = format!("{}{}listed", Paths::epoch(CELL, 2), layout::SEGMENTS);
                bucket::create(&*bucket, &listed, b"x".to_vec()).await.unwrap();
                let (landing, once) = (bucket.clone(), AtomicBool::new(false));
                fail::cfg_callback("states::epoch_read", move || {
                    if once.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let (bucket, head) = (landing.clone(), head.clone());
                    std::thread::spawn(move || {
                        futures::executor::block_on(async {
                            let newer = EpochState::of(&head, 2, 0);
                            crate::states::create(&*bucket, CELL, &newer).await.unwrap();
                            for state in crate::testing::states(&*bucket, CELL).await {
                                if matches!(
                                    layout::kind(&state.key),
                                    layout::Kind::State { epoch: 1, .. }
                                ) {
                                    bucket::delete(&*bucket, &state.key).await.unwrap();
                                }
                            }
                        })
                    })
                    .join()
                    .unwrap();
                })
                .unwrap();
                let newest = newest(&bucket).await;
                fail::remove("states::epoch_read");
                assert_eq!(newest.unwrap().map(|state| state.epoch), Some(2));
            });
        }

        /// doc-33, Keys (the user, 2026-12-06): a claim converting a cell of 38 names its own
        /// epoch the first under its own path; what its writer and those after write goes there,
        /// what the 38 writer wrote keeps its flat keys, read where it is, and no take after moves
        /// the line.
        #[test]
        fn converted_cells_write_new_epochs_under_their_paths() {
            futures::executor::block_on(async {
                let backend = Arc::new(InMemory::new());
                let before = at(&backend, 5);
                lifecycle::create(&*before, CELL, 0).await.unwrap();
                let old = Writer::open(before.clone(), CELL, 10, 0).await.unwrap();
                let a = ExtentId::new(CELL.id, old.chain().next_sequence());
                let extents = vec![(a, b"old".to_vec())];
                let first = add(&old, Commit { tag: 1, extents, ..Commit::default() }).unwrap();
                old.upload(first).await.unwrap();
                old.acknowledge().await.unwrap();

                let after = at(&backend, 6);
                let next = Writer::open(after.clone(), CELL, 11, 0).await.unwrap();
                assert_eq!((record(&after).await.paths_from, next.paths()), (2, Paths { from: 2 }));
                let b = ExtentId::new(CELL.id, next.chain().next_sequence());
                let extents = vec![(b, b"new".to_vec())];
                let second = add(&next, Commit { tag: 2, extents, ..Commit::default() }).unwrap();
                next.upload(second).await.unwrap();
                next.acknowledge().await.unwrap();
                next.checkpoint().await.unwrap();
                let keys: Vec<String> = (bucket::list(&*after, &CELL.prefix()).await.unwrap())
                    .into_iter()
                    .map(|meta| meta.key)
                    .collect();
                let (flat, own) = (layout::flat::segment(CELL, first, 1), Paths::epoch(CELL, 2));
                assert!(keys.contains(&flat), "the 38 writer's segment where it was: {keys:?}");
                let new = Keys::segment(next.paths(), CELL, second, 2);
                assert!(new.starts_with(&own) && keys.contains(&new), "{keys:?}");
                let checkpoint = Keys::checkpoint(next.paths(), CELL, second, 2);
                assert!(checkpoint.starts_with(&own) && keys.contains(&checkpoint), "{keys:?}");

                let third = Writer::open(after.clone(), CELL, 12, 0).await.unwrap();
                assert_eq!((record(&after).await.paths_from, third.paths().from), (2, 2));
                let state = recovery::recover(&*after, CELL, None).await.unwrap().state;
                for (extent, held) in [(a, &b"old"[..]), (b, &b"new"[..])] {
                    let location = state.extents.get(&extent).unwrap();
                    let read = crate::testing::read(&after, extent, location).await.unwrap();
                    assert_eq!(read, held, "{extent:?} at {}", location.key);
                }
            });
        }

        /// Review 731: takes one after another, each landing its first state while the newest is
        /// read and a pass then deleting the state before, leave each read of the epochs finding
        /// none: none found twice is still not none, the epochs above read again find the newest.
        #[test]
        fn first_states_of_takes_one_after_another_are_found() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                cutting(&writer, 1, 0xa).await;
                writer.acknowledge().await.unwrap();
                let head = head::get(&*bucket, CELL).await.unwrap().unwrap();
                let (landing, taken) = (bucket.clone(), AtomicU64::new(1));
                fail::cfg_callback("states::epochs_listed", move || {
                    let before = taken.fetch_add(1, Ordering::SeqCst);
                    if before > 2 {
                        return;
                    }
                    let (bucket, head) = (landing.clone(), head.clone());
                    std::thread::spawn(move || {
                        futures::executor::block_on(async {
                            claim_record(&bucket, before + 1).await;
                            let newer = EpochState::of(&head, before + 1, 0);
                            crate::states::create(&*bucket, CELL, &newer).await.unwrap();
                            for state in crate::testing::states(&*bucket, CELL).await {
                                if matches!(
                                    layout::kind(&state.key),
                                    layout::Kind::State { epoch, .. } if epoch <= before
                                ) {
                                    bucket::delete(&*bucket, &state.key).await.unwrap();
                                }
                            }
                        })
                    })
                    .join()
                    .unwrap();
                })
                .unwrap();
                let newest = newest(&bucket).await;
                fail::remove("states::epochs_listed");
                assert!(newest.unwrap().is_some_and(|state| state.epoch >= 2));
            });
        }

        /// Review 908: a trusted read lists the cell's epochs beside its first GET of the record,
        /// which may answer after. A cell of 38 converted by a take, its taker's first state landing
        /// after that listing, then a take after it claiming the record (its legacy let go, the
        /// state counted) before the GET, leaves the epochs listed holding none and the record's
        /// epoch no state: the epochs are listed again and the converting epoch's state found, a
        /// take mid-way, never a trusted head naming no version (which the collector, abandoning a
        /// fork of one, takes for dropped).
        #[test]
        fn converted_cells_states_landing_before_the_records_read_are_found() {
            futures::executor::block_on(async {
                let backend = Arc::new(InMemory::new());
                let before = at(&backend, 5);
                lifecycle::create(&*before, CELL, 0).await.unwrap();
                let old = Writer::open(before.clone(), CELL, 10, 0).await.unwrap();
                cutting(&old, 1, 0xa).await;
                old.acknowledge().await.unwrap();

                let after = at(&backend, 6);
                claim(&after, 11).await;
                let converted = record(&after).await;
                assert_eq!((converted.epoch, converted.paths_from, converted.opened), (2, 2, None));
                let head = head::get(&*after, CELL).await.unwrap().unwrap();
                assert_eq!(ids(&head), [0xa], "the legacy names the version");
                let (landing, once) = (after.clone(), AtomicBool::new(false));
                fail::cfg_callback("states::record_get", move || {
                    if once.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let (bucket, head) = (landing.clone(), head.clone());
                    std::thread::spawn(move || {
                        futures::executor::block_on(async {
                            let first = EpochState::of(&head, 2, 0);
                            crate::states::create(&*bucket, CELL, &first).await.unwrap();
                            claim(&bucket, 12).await;
                        })
                    })
                    .join()
                    .unwrap();
                })
                .unwrap();
                let read = states::trusted(&*after, CELL).await;
                fail::remove("states::record_get");
                let taken = record(&after).await;
                assert_eq!((taken.epoch, taken.legacy, taken.opened), (3, None, None));
                let head = read.unwrap().unwrap();
                assert_eq!(head.state.map(|(epoch, _)| epoch), Some(2), "{head:?}");
                assert!(!head.trusted(), "its taker's first state yet to land");
                assert_eq!(ids(&head), [0xa]);
            });
        }

        /// Review 728: recovery on from a view keeps what it read only while the take's head keys
        /// it alike; an epoch moved since to its own path (doc-33, Keys: the record's line
        /// lowered) is read anew where it now is, never by the flat keys it left.
        #[test]
        fn recoveries_on_across_an_epochs_move_read_it_where_it_is() {
            futures::executor::block_on(async {
                let backend = Arc::new(InMemory::new());
                let before = at(&backend, 5);
                lifecycle::create(&*before, CELL, 0).await.unwrap();
                let old = Writer::open(before.clone(), CELL, 10, 0).await.unwrap();
                let a = ExtentId::new(CELL.id, old.chain().next_sequence());
                let extents = vec![(a, b"old".to_vec())];
                let first = add(&old, Commit { tag: 1, extents, ..Commit::default() }).unwrap();
                old.upload(first).await.unwrap();
                old.acknowledge().await.unwrap();
                let after = at(&backend, 6);
                drop(Writer::open(after.clone(), CELL, 11, 0).await.unwrap());
                let was = recovery::recover(&*after, CELL, None).await.unwrap();
                assert!(was.state.extents[&a].key.starts_with(&layout::flat::segments(CELL)));

                for meta in bucket::list(&*after, &layout::flat::segments(CELL)).await.unwrap() {
                    let layout::Kind::Segment { segment, epoch, .. } = layout::kind(&meta.key)
                    else {
                        continue;
                    };
                    let bytes = bucket::get(&*after, &meta.key).await.unwrap().unwrap().bytes;
                    let moved = Keys::segment(Paths::NEW, CELL, segment, epoch);
                    bucket::create(&*after, &moved, bytes).await.unwrap();
                    bucket::delete(&*after, &meta.key).await.unwrap();
                }
                let head = head::get(&*after, CELL).await.unwrap().unwrap();
                let moved = layout::Head { paths: Paths::NEW, ..head };
                let keys = Ring::keyless();
                let on = recovery::recover_on(&*after, None, was, Some(moved), &keys).await;
                let state = on.unwrap().state;
                let location = &state.extents[&a];
                assert!(location.key.starts_with(&Paths::epoch(CELL, 1)), "{}", location.key);
                let read = crate::testing::read(&after, a, location).await.unwrap();
                assert_eq!(read, b"old");
            });
        }

        /// doc-33, Keys: a fork of a version a cell of 38 cut before a take converted it reads
        /// the parent's flat keys of that epoch, by the parent's record; the child, a new cell,
        /// has every epoch under its own path.
        #[test]
        fn forks_of_versions_cut_before_a_conversion_read_their_flat_keys() {
            futures::executor::block_on(async {
                let backend = Arc::new(InMemory::new());
                let before = at(&backend, 5);
                let extent = ExtentId::new(CELL.id, 1);
                let extents = vec![(extent, b"kept".to_vec())];
                let (old, origin) = crate::testing::versioned(&before, CELL, extents).await;
                drop(old);

                let after = at(&backend, 6);
                let next = Writer::open(after.clone(), CELL, 11, 0).await.unwrap();
                assert!(!next.paths().per_epoch(origin.epoch), "the version's epoch is flat");
                let child = layout::test_cell(2);
                let version = crate::testing::VERSION;
                crate::testing::fork_version(&*after, child, version, origin, 42).await.unwrap();
                let made = bucket::get(&*after, &layout::head(child)).await.unwrap().unwrap();
                assert_eq!(Record::decode(child, &made.bytes).unwrap().paths_from, 1);
                let state = recovery::recover(&*after, child, Some(origin)).await.unwrap().state;
                let location = state.extents.get(&extent).unwrap();
                assert!(location.key.starts_with(&layout::flat::segments(CELL)), "{location:?}");
                let read = crate::testing::read(&after, extent, location).await.unwrap();
                assert_eq!(read, b"kept");
            });
        }

        /// Rule `prefix_before_get`: the segments an acknowledgement names are fixed before its GET
        /// is sent. Without it, one landing between the GET and its answer, after a take froze the
        /// cell, is told uploaded, though the taker holds it not.
        #[test]
        fn acknowledgements_fix_their_prefix_before_their_get() {
            let acks = |rules: Rules| {
                crate::set_rules(rules);
                let told = futures::executor::block_on(async {
                    let bucket = ratcheted();
                    lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                    let writer = Arc::new(Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap());
                    let a = uploaded(&writer, 1).await;
                    let b = add(&writer, Commit { tag: 2, ..Commit::default() }).unwrap();
                    let taken = Arc::new(std::sync::Mutex::new(None));
                    let (late, held, once) =
                        (writer.clone(), taken.clone(), AtomicBool::new(false));
                    let bucket2 = bucket.clone();
                    // Between the GET and its answer: a take, then the next segment lands.
                    fail::cfg_callback("writer::counted", move || {
                        if once.swap(true, Ordering::SeqCst) {
                            return;
                        }
                        let (late, held, bucket) = (late.clone(), held.clone(), bucket2.clone());
                        std::thread::spawn(move || {
                            futures::executor::block_on(async {
                                let next = Writer::open(bucket, CELL, 11, 0).await.unwrap();
                                *held.lock().unwrap() = Some(next.taken().head.end);
                                late.upload(b).await.unwrap();
                            })
                        })
                        .join()
                        .unwrap();
                    })
                    .unwrap();
                    let told = writer.acknowledge().await;
                    fail::remove("writer::counted");
                    let held = taken.lock().unwrap().unwrap();
                    assert_eq!(held, a + 1, "the taker froze before the next segment landed");
                    told
                });
                crate::set_rules(Rules::ALL);
                told
            };
            assert_eq!(acks(Rules::ALL), Ok(Some(0)));
            let unfixed = Rules { prefix_before_get: false, ..Rules::ALL };
            assert_eq!(acks(unfixed), Ok(Some(1)), "told uploaded, which the taker holds not");
        }

        /// Rule `states_trusted`: a reader acts on states only with no take mid-way. Without it, a
        /// late share of the writer taken over, never counted, reads as the cell's.
        #[test]
        fn readers_trust_no_state_of_a_take_mid_way() {
            let reads = |rules: Rules| {
                crate::set_rules(rules);
                let read = futures::executor::block_on(async {
                    let bucket = ratcheted();
                    lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                    let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                    cutting(&writer, 1, 0xa).await;
                    writer.acknowledge().await.unwrap();
                    claim(&bucket, 11).await;
                    // Its state lands; its GET finds the claim.
                    assert_eq!(writer.share_version(0xa, true).await, Err(Error::Fenced));
                    let head = states::trusted(&*bucket, CELL).await.unwrap().unwrap();
                    (head.trusted(), head.version(0xa).unwrap().shared)
                });
                crate::set_rules(Rules::ALL);
                read
            };
            assert_eq!(reads(Rules::ALL), (false, true), "mid-way: not acted on");
            let trusting = Rules { states_trusted: false, ..Rules::ALL };
            assert_eq!(reads(trusting), (true, true), "a share never counted, acted on");
        }

        /// Rule `collector_reread`: a trusted read reads the record again after the states. Without
        /// it, a take landing after the record was read, then a late drop of the writer taken
        /// over, read as the cell's: the version gone, which its taker carries.
        #[test]
        fn trusted_reads_read_the_record_again() {
            let reads = |rules| read_past_a_late_drop_at("states::record_read", rules);
            assert_eq!(reads(Rules::ALL), (false, false), "read again: a take mid-way");
            let once = Rules { collector_reread: false, ..Rules::ALL };
            assert_eq!(reads(once), (true, false), "a drop never counted, trusted");
        }

        /// Rule `reread_after_listing` (board 16633): a trusted read reads the record again once
        /// the listing that placed the newest state returned, beside that state's read. Without
        /// it, the record read again before the listing, a take landing between the two, then a
        /// late drop of the writer taken over, read as the cell's: the version gone, which its
        /// taker carries.
        #[test]
        fn trusted_reads_read_the_record_again_after_the_listing() {
            let between = "states::between_listing_and_reread";
            let reads = |rules| read_past_a_late_drop_at(between, rules);
            assert_eq!(reads(Rules::ALL), (false, false), "read again after it: a take mid-way");
            let before = Rules { reread_after_listing: false, ..Rules::ALL };
            assert_eq!(reads(before), (true, false), "a drop never counted, trusted");
        }

        /// A trusted read of a cell under `rules`, a take landing at `failpoint` in it, then a
        /// late drop of version 0xa by the writer taken over: whether the read is trusted, and
        /// whether it names the version.
        fn read_past_a_late_drop_at(failpoint: &'static str, rules: Rules) -> (bool, bool) {
            crate::set_rules(rules);
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            let read = runtime.unwrap().block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Arc::new(Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap());
                cutting(&writer, 1, 0xa).await;
                writer.acknowledge().await.unwrap();
                let (late, bucket2, once) =
                    (writer.clone(), bucket.clone(), AtomicBool::new(false));
                fail::cfg_callback(failpoint, move || {
                    if once.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let (late, bucket) = (late.clone(), bucket2.clone());
                    std::thread::spawn(move || {
                        futures::executor::block_on(async {
                            claim(&bucket, 11).await;
                            let dropped = late.drop_versions(&BTreeSet::from([0xa])).await;
                            assert_eq!(dropped, Err(Error::Fenced));
                        })
                    })
                    .join()
                    .unwrap();
                })
                .unwrap();
                let head = states::trusted(&*bucket, CELL).await.unwrap().unwrap();
                fail::remove(failpoint);
                (head.trusted(), head.version(0xa).is_some())
            });
            crate::set_rules(Rules::ALL);
            read
        }

        /// board 16361: a take landing between a read's GET of the record and its listing of the
        /// states, its claim and its taker's first state, leaves a state of an epoch past the
        /// record read. A race, not corruption: the read reads the record again, and the take it
        /// was for goes on from the take that landed.
        #[test]
        fn takes_landing_between_a_reads_record_and_states_are_read_again() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let first = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                let a = cutting(&first, 1, 0xa).await;
                first.acknowledge().await.unwrap();
                let (bucket2, once) = (bucket.clone(), AtomicBool::new(false));
                // The failpoint is the process's: this test's read alone, on this thread, lands
                // the take, never another test's running beside it.
                let reader = std::thread::current().id();
                fail::cfg_callback("head::record_read", move || {
                    if std::thread::current().id() != reader || once.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let bucket = bucket2.clone();
                    std::thread::spawn(move || {
                        futures::executor::block_on(async {
                            let landed = Writer::open(bucket, CELL, 11, 0).await.unwrap();
                            assert_eq!(landed.epoch(), 2);
                        })
                    })
                    .join()
                    .unwrap();
                })
                .unwrap();
                let opened = Writer::open(bucket.clone(), CELL, 12, 0).await;
                fail::remove("head::record_read");
                let opened = opened.unwrap();
                let taken = &opened.taken().head;
                assert_eq!((opened.epoch(), taken.end, ids(taken)), (3, a + 1, vec![0xa]));
                let newest = states(&bucket).await.pop().unwrap();
                assert_eq!((newest.epoch, newest.n, newest.closed_end), (3, 0, a + 1));
            });
        }

        /// board 16361 (review 700): a state of an epoch past its record, the record read again
        /// unchanged, is no take's that landed between the reads, as no record before the claim
        /// of a state's epoch stands after it: corrupt, never read again without end.
        #[test]
        fn states_past_a_record_no_take_changed_are_corrupt() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let first = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                assert_eq!(first.epoch(), 1);
                let past = EpochState { epoch: 9, n: 0, ..EpochState::default() };
                states::create(&*bucket, CELL, &past).await.unwrap();
                let read = head::get(&*bucket, CELL).await;
                assert!(matches!(read, Err(Error::Corrupt(_))), "head::get: {read:?}");
                let trusted = states::trusted(&*bucket, CELL).await;
                assert!(matches!(trusted, Err(Error::Corrupt(_))), "states::trusted: {trusted:?}");
            });
        }

        /// board 16361: a taker whose claim another's take followed, that taker opening with its
        /// first state before this one freezes, finds a state of an epoch past its claim's: it was
        /// taken over ([`Error::Fenced`]), its cell not corrupt, and writes no state.
        #[test]
        fn takers_taken_over_before_they_freeze_are_fenced() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let first = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                cutting(&first, 1, 0xa).await;
                first.acknowledge().await.unwrap();
                let kms = crate::keys::testing::host_kms();
                let read = head::read(&*bucket, CELL).await.unwrap();
                let taking = head::Taking { holder: 11, ..head::Taking::default() };
                let (held, keys) =
                    crate::keys::taking(&*bucket, &kms, CELL, read, taking).await.unwrap();
                let ring = crate::keys::ring(&*bucket, &keys, CELL, &held.head, true).await;
                let after = Writer::open(bucket.clone(), CELL, 12, 0).await.unwrap();
                assert_eq!(after.epoch(), 3);
                let late = Writer::holding(
                    bucket.clone(),
                    CELL,
                    held,
                    None,
                    ring.unwrap(),
                    crate::writer::Open::Eager,
                )
                .await;
                assert_eq!(late.map(drop), Err(Error::Fenced));
                let epochs: Vec<_> = states(&bucket).await.iter().map(|s| s.epoch).collect();
                assert_eq!(epochs, [1, 3], "the late taker wrote no state");
            });
        }

        /// Rule `contiguous_prefix`: a take's walk stops at the first segment missing. Without it,
        /// it counts a segment past a gap, never acknowledged, and its recovery finds the gap.
        #[test]
        fn walks_stop_at_the_first_segment_missing() {
            let opens = |rules: Rules| {
                crate::set_rules(rules);
                let opened = futures::executor::block_on(async {
                    let bucket = ratcheted();
                    lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                    let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                    let a = uploaded(&writer, 1).await;
                    let _gap = add(&writer, Commit { tag: 2, ..Commit::default() }).unwrap();
                    uploaded(&writer, 3).await;
                    assert_eq!(writer.acknowledge().await, Ok(Some(a)));
                    let next = Writer::open(bucket.clone(), CELL, 11, 0).await;
                    next.map(|next| next.taken().head.end)
                });
                crate::set_rules(Rules::ALL);
                opened
            };
            assert_eq!(opens(Rules::ALL), Ok(1));
            let past = opens(Rules { contiguous_prefix: false, ..Rules::ALL });
            assert!(matches!(past, Err(Error::Lost(_))), "past the gap: {past:?}");
        }

        /// Rule `dropped_named`: a state names the versions dropped whose cutting segments its end
        /// covers not. Without it, a taker walking past the end brings a drop told done back from
        /// the footer.
        #[test]
        fn states_name_versions_dropped_past_their_end() {
            let carries = |rules: Rules| {
                crate::set_rules(rules);
                let carried = futures::executor::block_on(async {
                    let bucket = ratcheted();
                    lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                    let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                    cutting(&writer, 1, 0xa).await;
                    writer.drop_versions(&BTreeSet::from([0xa])).await.unwrap();
                    let next = Writer::open(bucket.clone(), CELL, 11, 0).await.unwrap();
                    ids(&next.taken().head)
                });
                crate::set_rules(Rules::ALL);
                carried
            };
            assert_eq!(carries(Rules::ALL), Vec::<u64>::new());
            let unnamed = Rules { dropped_named: false, ..Rules::ALL };
            assert_eq!(carries(unnamed), vec![0xa], "a drop told done, undone");
        }

        /// Rule `collector_to_state_end`: a trusted read takes a live cell to its newest state's
        /// end. Without it, it takes a segment landed past it, not acknowledged, for the cell's.
        #[test]
        fn trusted_reads_end_at_the_newest_state() {
            let ends = |rules: Rules| {
                crate::set_rules(rules);
                let end = futures::executor::block_on(async {
                    let bucket = ratcheted();
                    lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                    let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                    cutting(&writer, 1, 0xa).await;
                    writer.acknowledge().await.unwrap();
                    uploaded(&writer, 2).await;
                    states::trusted(&*bucket, CELL).await.unwrap().unwrap().end
                });
                crate::set_rules(Rules::ALL);
                end
            };
            assert_eq!(ends(Rules::ALL), 1);
            assert_eq!(ends(Rules { collector_to_state_end: false, ..Rules::ALL }), 2);
        }

        /// Board 16543 + review 850 #4978/#4988/#4989: on layout 39, acknowledging a
        /// version-cutting segment fuses `PUT state` BEFORE `GET head` into one confirmation
        /// `GET head` (exact ordered sequence `[PUT state, GET head]`), fails with `Fenced` if a
        /// takeover lands strictly between the landed `PUT state` and `GET head`, never rolls back
        /// published state when cancelled between `PUT state` and `GET head`, and never accumulates
        /// already-named dropped scratch IDs in `head.dropped`.
        #[test]
        fn acknowledging_version_cut_on_layout_39_fuses_state_put_and_single_head_get() {
            struct CountingStore {
                inner: InMemory,
                ops: std::sync::Mutex<Vec<(&'static str, String)>>,
                on_head_get: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
            }
            impl std::fmt::Debug for CountingStore {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("CountingStore")
                }
            }
            impl std::fmt::Display for CountingStore {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("CountingStore")
                }
            }
            impl object_store::ObjectStore for CountingStore {
                fn put_opts<'life0, 'life1, 'async_trait>(
                    &'life0 self,
                    location: &'life1 object_store::path::Path,
                    payload: object_store::PutPayload,
                    opts: object_store::PutOptions,
                ) -> futures::future::BoxFuture<
                    'async_trait,
                    object_store::Result<object_store::PutResult>,
                >
                where
                    'life0: 'async_trait,
                    'life1: 'async_trait,
                    Self: 'async_trait,
                {
                    self.ops.lock().unwrap().push(("PUT", location.to_string()));
                    self.inner.put_opts(location, payload, opts)
                }
                fn put_multipart_opts<'life0, 'life1, 'async_trait>(
                    &'life0 self,
                    location: &'life1 object_store::path::Path,
                    opts: object_store::PutMultipartOptions,
                ) -> futures::future::BoxFuture<
                    'async_trait,
                    object_store::Result<Box<dyn object_store::MultipartUpload>>,
                >
                where
                    'life0: 'async_trait,
                    'life1: 'async_trait,
                    Self: 'async_trait,
                {
                    self.inner.put_multipart_opts(location, opts)
                }
                fn get_opts<'life0, 'life1, 'async_trait>(
                    &'life0 self,
                    location: &'life1 object_store::path::Path,
                    options: object_store::GetOptions,
                ) -> futures::future::BoxFuture<
                    'async_trait,
                    object_store::Result<object_store::GetResult>,
                >
                where
                    'life0: 'async_trait,
                    'life1: 'async_trait,
                    Self: 'async_trait,
                {
                    let key = location.to_string();
                    let cb = if key.ends_with("/head") {
                        self.on_head_get.lock().unwrap().take()
                    } else {
                        None
                    };
                    if let Some(cb) = cb {
                        cb();
                    }
                    self.ops.lock().unwrap().push(("GET", key));
                    self.inner.get_opts(location, options)
                }
                fn delete_stream(
                    &self,
                    locations: futures::stream::BoxStream<
                        'static,
                        object_store::Result<object_store::path::Path>,
                    >,
                ) -> futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::path::Path>,
                > {
                    self.inner.delete_stream(locations)
                }
                fn list(
                    &self,
                    prefix: Option<&object_store::path::Path>,
                ) -> futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::ObjectMeta>,
                > {
                    self.inner.list(prefix)
                }
                fn list_with_delimiter<'life0, 'life1, 'async_trait>(
                    &'life0 self,
                    prefix: Option<&'life1 object_store::path::Path>,
                ) -> futures::future::BoxFuture<
                    'async_trait,
                    object_store::Result<object_store::ListResult>,
                >
                where
                    'life0: 'async_trait,
                    'life1: 'async_trait,
                    Self: 'async_trait,
                {
                    self.inner.list_with_delimiter(prefix)
                }
                fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
                    &'life0 self,
                    from: &'life1 object_store::path::Path,
                    to: &'life2 object_store::path::Path,
                    options: object_store::CopyOptions,
                ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
                where
                    'life0: 'async_trait,
                    'life1: 'async_trait,
                    'life2: 'async_trait,
                    Self: 'async_trait,
                {
                    self.inner.copy_opts(from, to, options)
                }
            }

            futures::executor::block_on(async {
                let store = Arc::new(CountingStore {
                    inner: InMemory::new(),
                    ops: Default::default(),
                    on_head_get: Default::default(),
                });
                let ratchet = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
                let bucket = Arc::new(
                    ObjectBucket::new(store.clone(), "").with_ratchet(ratchet).as_directory(),
                );
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                writer.settle().await.unwrap();

                // 1. Upload a version-cutting segment, clear recorded ops, and acknowledge: must
                //    issue strictly `[PUT e/*/state/*, GET head]` in that exact order (review 850
                //    #4989).
                let seg = cutting(&writer, 1, 0xa).await;
                store.ops.lock().unwrap().clear();
                assert_eq!(writer.acknowledge().await, Ok(Some(seg)));
                let recorded = store.ops.lock().unwrap().clone();
                let head_key = layout::head(CELL);
                assert_eq!(
                    recorded.len(),
                    2,
                    "board 16543: expected exactly [PUT state, GET head], got {recorded:?}"
                );
                assert_eq!(recorded[0].0, "PUT", "first op must be PUT state: {recorded:?}");
                assert!(
                    recorded[0].1.contains("/state/"),
                    "first op must target epoch state: {recorded:?}"
                );
                assert_eq!(
                    recorded[1],
                    ("GET", head_key.clone()),
                    "second op must be confirmation GET head: {recorded:?}"
                );
                let head = writer.head().await;
                assert_eq!(head.end, seg + 1);
                assert!(head.version(0xa).is_some(), "version 0xa must be named in head");

                // 2. Review 850 #4988 & review 853 #5000: dropping already-named scratch versions
                //    (including retrying a drop that already completed) must not accumulate
                //    obsolete IDs in `head.dropped`.
                writer.drop_versions(&BTreeSet::from([0xa])).await.unwrap();
                for i in 1u64..=6 {
                    cutting(&writer, 10 + i, 0x100 + i).await;
                    writer.acknowledge().await.unwrap();
                    writer.drop_versions(&BTreeSet::from([0x100 + i])).await.unwrap();
                }
                // Retry an already-completed drop, then write a fresh state via another cut+ack.
                writer.drop_versions(&BTreeSet::from([0x106])).await.unwrap();
                cutting(&writer, 18, 0x107).await;
                writer.acknowledge().await.unwrap();
                writer.drop_versions(&BTreeSet::from([0x107])).await.unwrap();
                assert!(
                    writer.head().await.dropped.is_empty(),
                    "review 850 #4988 / review 853 #5000: already-named or retried dropped \
                     versions must not accumulate in head.dropped: {:?}",
                    writer.head().await.dropped
                );

                // 3. Review 850 #4989: gate a takeover strictly BETWEEN the landed `PUT state` and
                //    its confirming `GET head`. Acknowledge must fail with `Fenced` without
                //    advancing `head.end` or naming `0xb`.
                let end_before = writer.head().await.end;
                let _seg2 = cutting(&writer, 20, 0xb).await;
                store.ops.lock().unwrap().clear();
                let bucket2 = bucket.clone();
                *store.on_head_get.lock().unwrap() = Some(Box::new(move || {
                    std::thread::spawn(move || {
                        futures::executor::block_on(async {
                            let _ = Writer::open(bucket2, CELL, 11, 0).await.unwrap();
                        });
                    })
                    .join()
                    .unwrap();
                }));
                let res = writer.acknowledge().await;
                let recorded = store.ops.lock().unwrap().clone();
                assert!(
                    recorded.first().is_some_and(|(op, k)| *op == "PUT" && k.contains("/state/")),
                    "review 850 #4989: state PUT must have landed before takeover: {recorded:?}"
                );
                assert!(
                    matches!(res, Err(Error::Fenced)),
                    "board 16543: fused acknowledge must fail when taken over between PUT state \
                     and GET head: {res:?}"
                );
                let head_after = writer.head().await;
                assert_eq!(head_after.end, end_before);
                assert!(head_after.version(0xb).is_none());
            });
        }

        /// Review 850 #4978: cancelling a fused `acknowledge` after its `PUT state` has landed and
        /// before `GET head` finishes must preserve the monotonic publication floor so a later
        /// `share_version` / state write on the live writer cannot resurrect pruned versions or
        /// roll back `head.end`.
        #[test]
        fn cancelled_fused_acknowledge_never_rolls_back_epoch_state() {
            use crate::testing::{Fault, SimBucket};
            use std::task::Context;

            let storage = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
            let bucket = SimBucket::new().with_ratchet(storage);
            let (writer, _) = bucket.served(async {
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap()
            });
            // Name versions A (0xa) and B (0xb).
            let a = cut(&writer, 1, version(0xa, None)).unwrap();
            bucket.served(writer.upload(a)).0.unwrap();
            bucket.served(writer.acknowledge()).0.unwrap();
            let b = cut(&writer, 2, version(0xb, None)).unwrap();
            bucket.served(writer.upload(b)).0.unwrap();
            bucket.served(writer.acknowledge()).0.unwrap();
            assert_eq!(ids(&bucket.served(writer.head()).0), vec![0xa, 0xb]);

            // Upload cut C (0xc) with `keep_last = Some(1)` (pruning A and B), poll `acknowledge`
            // until its state PUT lands in the bucket, then DROP the `acknowledge` future before
            // its confirming `GET head` completes.
            let c = cut(&writer, 3, version(0xc, Some(1))).unwrap();
            bucket.served(writer.upload(c)).0.unwrap();
            let states_before = bucket.journal().iter().filter(|k| k.contains("/state/")).count();
            {
                let mut acknowledging = std::pin::pin!(writer.acknowledge());
                let mut context = Context::from_waker(futures::task::noop_waker_ref());
                while bucket.journal().iter().filter(|k| k.contains("/state/")).count()
                    == states_before
                {
                    assert!(acknowledging.as_mut().poll(&mut context).is_pending());
                    bucket.complete(0, Fault::None);
                }
            }
            // Review 853 #4994: while a state publication is uncounted, `held_for_handoff()`
            // must refuse same-epoch reuse so a clean reopen cannot collide on `next_state`.
            assert!(
                bucket.served(writer.held_for_handoff()).0.is_none(),
                "review 853 #4994: held_for_handoff must return None while a publication is \
                 uncounted"
            );
            // Before any retry of `acknowledge`, `share_version(0xa, true)` must see that 0xa was
            // already pruned by the published state and return `Error::NoCell` instead of
            // republishing `[0xa, 0xb]` at a higher state number.
            let shared_a = bucket.served(writer.share_version(0xa, true)).0;
            assert_eq!(
                shared_a,
                Err(Error::NoCell),
                "review 850 #4978: share_version on version pruned by cancelled state must fail \
                 with NoCell"
            );
            // Sharing `0xc` must succeed without resurrecting 0xa/0xb or rolling back `end`, and
            // must also retire `c` cleanly and re-enable clean handoff.
            bucket.served(writer.share_version(0xc, true)).0.unwrap();
            assert!(
                bucket.served(writer.held_for_handoff()).0.is_some(),
                "review 853 #4994: held_for_handoff must succeed once publication settles"
            );
            let head = bucket.served(head::get(&*bucket, CELL)).0.unwrap().unwrap();
            assert_eq!(ids(&head), vec![0xc]);
            assert_eq!(head.end, c + 1);
            assert!(head.version(0xc).unwrap().shared);

            // Review 853 #4993: upload a two-cut batch (`0xd` then `0xe` with `keep_last = 1`,
            // pruning `0xc` and `0xd`) BEFORE acknowledging either, cancel fused `acknowledge`
            // after `PUT state` publishes `[0xe]`, and verify retrying `acknowledge` publishes
            // `[0xe]` without resurrecting `0xd` as `[0xe, 0xd]`.
            let d = cut(&writer, 4, version(0xd, None)).unwrap();
            bucket.served(writer.upload(d)).0.unwrap();
            let e = cut(&writer, 5, version(0xe, Some(1))).unwrap();
            bucket.served(writer.upload(e)).0.unwrap();
            let states_before2 = bucket.journal().iter().filter(|k| k.contains("/state/")).count();
            {
                let mut acknowledging = std::pin::pin!(writer.acknowledge());
                let mut context = Context::from_waker(futures::task::noop_waker_ref());
                while bucket.journal().iter().filter(|k| k.contains("/state/")).count()
                    == states_before2
                {
                    assert!(acknowledging.as_mut().poll(&mut context).is_pending());
                    bucket.complete(0, Fault::None);
                }
            }
            assert!(bucket.served(writer.held_for_handoff()).0.is_none());
            bucket.served(writer.acknowledge()).0.unwrap();
            let head2 = bucket.served(head::get(&*bucket, CELL)).0.unwrap().unwrap();
            assert_eq!(
                ids(&head2),
                vec![0xe],
                "review 853 #4993: retrying a cancelled batched acknowledge must not resurrect \
                 pruned version 0xd"
            );
            assert_eq!(head2.end, e + 1);
        }

        /// Review 855 #5003: a version dropped before its cutting segment is uploaded must stay
        /// suppressed across an epoch change when the surviving local WAL replays that cut with
        /// `keep_last = Some(1)`, preserving previously named versions and retiring the tombstone
        /// once the replayed segment is acknowledged past `end`.
        #[test]
        fn inherited_drop_survives_epoch_change_until_local_wal_replays() {
            futures::executor::block_on(async {
                let bucket = ratcheted();
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                cutting(&writer, 1, 0xa).await;
                writer.acknowledge().await.unwrap();
                assert_eq!(ids(&writer.head().await), vec![0xa]);

                // Add a local segment cutting `0xb` with `keep_last = Some(1)` WITHOUT uploading
                // it, then drop `0xb` so the writer persists `0xb` in `EpochState::dropped`.
                let _local_seg = cut(&writer, 2, version(0xb, Some(1))).unwrap();
                writer.drop_versions(&BTreeSet::from([0xb])).await.unwrap();
                assert!(
                    writer.head().await.dropped.contains(&0xb),
                    "dropped unuploaded cut must be persisted in EpochState::dropped"
                );

                // Restart on a new epoch: freeze stops before the unuploaded segment, so the new
                // writer's first state must preserve `0xb` in `dropped`.
                let reopened = Writer::open(bucket.clone(), CELL, 11, 0).await.unwrap();
                assert_eq!(ids(&reopened.head().await), vec![0xa]);
                assert!(
                    reopened.head().await.dropped.contains(&0xb),
                    "review 855 #5003: new epoch must preserve inherited drop for unuploaded cut"
                );

                // Replay the local WAL segment cutting `0xb` (`keep_last = Some(1)`) on the new
                // epoch: `0xb` must remain suppressed (so `0xa` is NOT pruned), and once
                // acknowledged past `end`, `0xb`'s tombstone is retired.
                let replayed = cut(&reopened, 2, version(0xb, Some(1))).unwrap();
                reopened.upload(replayed).await.unwrap();
                reopened.acknowledge().await.unwrap();
                let after = reopened.head().await;
                assert_eq!(
                    ids(&after),
                    vec![0xa],
                    "review 855 #5003: replaying dropped cut on new epoch must not name 0xb or \
                     prune 0xa"
                );
                assert!(
                    after.dropped.is_empty(),
                    "review 855 #5003: tombstone must retire once replayed cut is past end: {:?}",
                    after.dropped
                );
            });
        }

        /// Board 16672: cancelling `write_periodic_state` after `PUT state` lands and before
        /// `states::count` completes leaves `uncounted_pub` set with `in_flight_state == false`,
        /// so the next `acknowledge()` counts the abandoned state and never rolls back `end`.
        #[test]
        fn cancelled_periodic_state_write_is_counted_by_next_acknowledge() {
            use crate::testing::{Fault, SimBucket};
            use std::task::Context;

            let storage = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
            let bucket = SimBucket::new().with_ratchet(storage);
            let (writer, _) = bucket.served(async {
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap()
            });

            for i in 1..=STATE_EVERY {
                let seg = add(&writer, Commit { tag: i, ..Commit::default() }).unwrap();
                bucket.served(writer.upload(seg)).0.unwrap();
                bucket.served(writer.acknowledge()).0.unwrap();
            }
            assert!(
                writer.periodic_state_due(),
                "periodic_state_due must be true after STATE_EVERY acknowledged segments"
            );

            // Start `write_periodic_state`, let `PUT state` land, and drop the future before the
            // counting `GET head` completes.
            let states_before = bucket.journal().iter().filter(|k| k.contains("/state/")).count();
            {
                let mut writing = std::pin::pin!(writer.write_periodic_state());
                let mut context = Context::from_waker(futures::task::noop_waker_ref());
                while bucket.journal().iter().filter(|k| k.contains("/state/")).count()
                    == states_before
                {
                    assert!(writing.as_mut().poll(&mut context).is_pending());
                    bucket.complete(0, Fault::None);
                }
            }
            assert!(
                writer.has_abandoned_uncounted_pub(),
                "dropping write_periodic_state mid-flight must leave abandoned uncounted_pub"
            );
            assert!(bucket.served(writer.held_for_handoff()).0.is_none());

            // Next `acknowledge()` (even with no new segments) counts the abandoned state and
            // clears `uncounted_pub`.
            bucket.served(writer.acknowledge()).0.unwrap();
            assert!(!writer.has_abandoned_uncounted_pub());
            assert!(!writer.periodic_state_due());
            let head = bucket.served(head::get(&*bucket, CELL)).0.unwrap().unwrap();
            assert_eq!(head.end, STATE_EVERY);
        }

        /// Review 914 #5338: two overlapping `acknowledge()` calls selecting the same version cut
        /// must both complete cleanly without deadlocking on `self.inner()` when the second drops
        /// `InFlightStateGuard`.
        #[test]
        fn overlapping_version_acknowledgements_do_not_deadlock() {
            use crate::testing::{Fault, SimBucket};
            use std::task::{Context, Poll};

            let storage = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
            let bucket = SimBucket::new().with_ratchet(storage);
            let (writer, _) = bucket.served(async {
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap()
            });
            let a = cut(&writer, 1, version(0xa, None)).unwrap();
            bucket.served(writer.upload(a)).0.unwrap();

            let mut ack1 = std::pin::pin!(writer.acknowledge());
            let mut ack2 = std::pin::pin!(writer.acknowledge());
            let mut context = Context::from_waker(futures::task::noop_waker_ref());
            let (mut done1, mut done2) = (None, None);
            // Poll both once so both enter the fused path on `a` (`ack1` holds `held`, `ack2`
            // waits for `held`).
            assert!(ack1.as_mut().poll(&mut context).is_pending());
            assert!(ack2.as_mut().poll(&mut context).is_pending());
            while done1.is_none() || done2.is_none() {
                if bucket.waiting() > 0 {
                    bucket.complete(0, Fault::None);
                }
                if done1.is_none()
                    && let Poll::Ready(res) = ack1.as_mut().poll(&mut context)
                {
                    done1 = Some(res);
                }
                if done2.is_none()
                    && let Poll::Ready(res) = ack2.as_mut().poll(&mut context)
                {
                    done2 = Some(res);
                }
            }
            assert_eq!(done1.unwrap(), Ok(Some(a)));
            assert_eq!(done2.unwrap(), Ok(Some(a)));
            let head = bucket.served(head::get(&*bucket, CELL)).0.unwrap().unwrap();
            assert_eq!(ids(&head), vec![0xa]);
        }

        /// Review 914 #5339: when a lazy-take acknowledgement retires a version cut and enters its
        /// cut-state `PUT state`, an overlapping empty-prefix `acknowledge()` must stay pending
        /// until the cut state lands and counts rather than reporting the cut uploaded early.
        #[test]
        fn empty_prefix_acknowledge_waits_for_in_flight_version_cut() {
            use crate::testing::{Fault, SimBucket};
            use std::task::{Context, Poll};

            let storage = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
            let bucket = SimBucket::new().with_ratchet(storage);
            let (lazy, _) = bucket.served(async {
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let first = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                let s = add(&first, Commit { tag: 1, ..Commit::default() }).unwrap();
                first.upload(s).await.unwrap();
                first.acknowledge().await.unwrap();
                drop(first);
                Writer::open_lazily(bucket.clone(), CELL, 11, 0).await.unwrap()
            });
            let v = cut(&lazy, 2, version(0xa, None)).unwrap();
            bucket.served(lazy.upload(v)).0.unwrap();

            let mut ack1 = std::pin::pin!(lazy.acknowledge());
            let mut context = Context::from_waker(futures::task::noop_waker_ref());
            // Drive `ack1` until it has retired `v` into `inner.cuts` and entered its cut-state
            // `write_state`, with the cut-state PUT still pending in `bucket`.
            while !lazy.has_inline_state_work() {
                assert!(ack1.as_mut().poll(&mut context).is_pending());
                bucket.complete(0, Fault::None);
            }
            assert!(
                ack1.as_mut().poll(&mut context).is_pending(),
                "ack1 must still be awaiting its cut-state publication"
            );

            // An overlapping empty-prefix `acknowledge()` must wait for the cut state too.
            let mut ack2 = std::pin::pin!(lazy.acknowledge());
            assert!(
                ack2.as_mut().poll(&mut context).is_pending(),
                "review 914 #5339: empty-prefix acknowledge must not return while a retired \
                 version cut is still awaiting state publication"
            );

            let (mut done1, mut done2) = (None, None);
            while done1.is_none() || done2.is_none() {
                if bucket.waiting() > 0 {
                    bucket.complete(0, Fault::None);
                }
                if done1.is_none()
                    && let Poll::Ready(res) = ack1.as_mut().poll(&mut context)
                {
                    done1 = Some(res);
                }
                if done2.is_none()
                    && let Poll::Ready(res) = ack2.as_mut().poll(&mut context)
                {
                    done2 = Some(res);
                }
            }
            assert_eq!(done1.unwrap(), Ok(Some(v)));
            assert_eq!(done2.unwrap(), Ok(Some(v)));
            let head = bucket.served(head::get(&*bucket, CELL)).0.unwrap().unwrap();
            assert_eq!(ids(&head), vec![0xa]);
        }

        /// Review 918 #5367 & #5368:
        /// 1. An empty-prefix `acknowledge()` started before a lazy-take version cut uploads never
        ///    returns that newer cut segment before the cut state counts.
        /// 2. A queued `write_periodic_state()` rechecks `since_state >= STATE_EVERY` under
        ///    `self.held` so a concurrent state write that already reset `since_state` avoids a
        ///    redundant PUT + GET.
        #[test]
        fn periodic_state_skips_redundant_write_after_concurrent_state_resets_since_state() {
            use crate::testing::{Fault, SimBucket};
            use std::task::{Context, Poll};

            let storage = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
            let bucket = SimBucket::new().with_ratchet(storage);
            let (writer, _) = bucket.served(async {
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap()
            });

            // Acknowledge STATE_EVERY segments so `periodic_state_due()` is true.
            for i in 1..=STATE_EVERY {
                let seg = add(&writer, Commit { tag: i, ..Commit::default() }).unwrap();
                bucket.served(writer.upload(seg)).0.unwrap();
                bucket.served(writer.acknowledge()).0.unwrap();
            }
            assert!(writer.periodic_state_due());

            // Upload 1 more segment (unacknowledged for now), then start a checkpoint and drive it
            // until it acquires `self.held` (its checkpoint object PUT has finished and its
            // `/state/` PUT is pending in `bucket`), then queue `write_periodic_state()` behind
            // `self.held`.
            let extra = add(&writer, Commit { tag: STATE_EVERY + 1, ..Commit::default() }).unwrap();
            bucket.served(writer.upload(extra)).0.unwrap();

            let mut checkpointing = std::pin::pin!(writer.checkpoint());
            let mut periodic = std::pin::pin!(writer.write_periodic_state());
            let mut context = Context::from_waker(futures::task::noop_waker_ref());
            let states_before = bucket.journal().iter().filter(|k| k.contains("/state/")).count();
            // Advance `checkpointing` past its checkpoint PUT until its `/state/` PUT is waiting
            // in `bucket`, guaranteeing `checkpointing` holds `self.held`.
            assert!(checkpointing.as_mut().poll(&mut context).is_pending());
            while bucket.waiting() > 0 && !bucket.describe(0).contains("/state/") {
                bucket.complete(0, Fault::None);
                assert!(checkpointing.as_mut().poll(&mut context).is_pending());
            }
            assert!(
                bucket.waiting() > 0 && bucket.describe(0).contains("/state/"),
                "checkpoint must have reached its /state/ PUT under self.held"
            );
            // Queue `periodic` on `self.held` while `checkpointing` is mid-`write_state`.
            assert!(periodic.as_mut().poll(&mut context).is_pending());

            // Drive `checkpointing` to completion, then acknowledge `extra` so `since_state == 1`
            // (`prepared.next != held.head` even though `since_state < STATE_EVERY`).
            while checkpointing.as_mut().poll(&mut context).is_pending() {
                if bucket.waiting() > 0 {
                    bucket.complete(0, Fault::None);
                }
            }
            bucket.served(writer.acknowledge()).0.unwrap();
            let states_after_cp = bucket.journal().iter().filter(|k| k.contains("/state/")).count();
            assert_eq!(states_after_cp, states_before + 1);

            assert_eq!(
                periodic.as_mut().poll(&mut context),
                Poll::Ready(Ok(())),
                "review 918 #5368: queued write_periodic_state must return immediately without \
                 issuing a redundant PUT when since_state < STATE_EVERY"
            );
            let states_after_periodic =
                bucket.journal().iter().filter(|k| k.contains("/state/")).count();
            assert_eq!(states_after_periodic, states_after_cp);
        }

        /// Board 16717: `Writer::set_wal` gates on `storage >= 7`, attaches and detaches the
        /// UUIDv7 via conditional CAS, stays idempotent on repeat calls, preserves `wal` across
        /// `acknowledge` / `write_state`, and stops with `Error::Fenced` if another writer took
        /// over.
        #[test]
        fn set_wal_attaches_detaches_gates_and_fences() {
            futures::executor::block_on(async {
                let wal_id = layout::new_wal_uuid_v7();
                let ratchet = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
                let bucket = Arc::new(
                    ObjectBucket::new(Arc::new(InMemory::new()), "").with_ratchet(ratchet.clone()),
                );
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                assert_eq!(writer.wal(), None);

                // Before ratchet to storage v7: `set_wal(Some(..))` fails with FormatGated without
                // stopping the writer; `set_wal(None)` is a no-op.
                assert_eq!(writer.set_wal(None).await, Ok(false));
                assert!(matches!(
                    writer.set_wal(Some(wal_id)).await,
                    Err(Error::FormatGated {
                        family: "storage",
                        needed: layout::STORAGE_WAL,
                        gated: layout::STORAGE_EPOCH_STATES,
                    })
                ));
                assert_eq!(writer.stopped(), None);

                // Advance bucket ratchet to storage v7 live: `set_wal` now succeeds!
                ratchet.advance(formats::Gates::current()).unwrap();
                assert_eq!(writer.set_wal(Some(wal_id)).await, Ok(true));
                assert_eq!(writer.wal(), Some(wal_id));
                assert_eq!(writer.set_wal(Some(wal_id)).await, Ok(false));
                assert_eq!(head::get(&*bucket, CELL).await.unwrap().unwrap().wal, Some(wal_id));

                // Uploading and acknowledging segments preserves `Record::wal`.
                cutting(&writer, 1, 0xaa).await;
                writer.acknowledge().await.unwrap();
                assert_eq!(writer.wal(), Some(wal_id));
                assert_eq!(head::get(&*bucket, CELL).await.unwrap().unwrap().wal, Some(wal_id));

                // Detaching clears `Record::wal` via CAS.
                assert_eq!(writer.set_wal(None).await, Ok(true));
                assert_eq!(writer.wal(), None);
                assert_eq!(writer.set_wal(None).await, Ok(false));
                assert_eq!(head::get(&*bucket, CELL).await.unwrap().unwrap().wal, None);

                // Re-attach, then have a same-WAL successor take over: old writer's `set_wal`
                // fails with `Error::Fenced` and stops the old writer.
                assert_eq!(writer.set_wal(Some(wal_id)).await, Ok(true));
                let read = head::read(&*bucket, CELL).await.unwrap();
                let taking =
                    head::Taking { holder: 11, token: 0, wal: Some(wal_id), ..Default::default() };
                let successor = head::take(&*bucket, CELL, read, &taking).await.unwrap();
                assert_eq!(successor.head.wal, Some(wal_id));
                assert_eq!(writer.set_wal(None).await, Err(Error::Fenced));
                assert_eq!(writer.stopped(), Some(Error::Fenced));
            });
        }

        /// Review 899 #5288: after a cancelled `set_wal` leaves `wal_uncertain = true` while the
        /// remote PUT actually landed (advancing the head's ETag and clearing `Record::wal`),
        /// `held_for_handoff` returns `None` and the next `set_wal` reconciles via `head::read`
        /// instead of short-circuiting on stale local state or spuriously fencing.
        #[test]
        fn set_wal_reconciles_remote_head_after_in_flight_cancellation() {
            futures::executor::block_on(async {
                let wal_id = layout::new_wal_uuid_v7();
                let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
                lifecycle::create(&*bucket, CELL, 0).await.unwrap();
                let writer = Writer::open(bucket.clone(), CELL, 10, 0).await.unwrap();
                assert_eq!(writer.set_wal(Some(wal_id)).await, Ok(true));

                // Simulate a cancelled `set_wal(None)` whose remote CAS succeeded before the
                // local future was dropped: remote head now has `wal = None` and a newer ETag,
                // while `writer`'s local state still holds `wal = Some(wal_id)` + `wal_uncertain`.
                let remote =
                    head::read(&*bucket, CELL).await.unwrap().into_held().unwrap().unwrap();
                let cleared = layout::Head { wal: None, ..remote.head.clone() };
                head::swap(&*bucket, CELL, &remote, cleared).await.unwrap();
                writer.inner().wal_uncertain = true;

                // Handoff must refuse to cache a potentially stale ETag while uncertain.
                assert!(writer.held_for_handoff().await.is_none());

                // Next `set_wal(Some(wal_id))` must NOT short-circuit `Ok(false)` and must NOT
                // fail `Error::Fenced`: it reconciles via `head::read` and re-attaches `wal_id`!
                assert_eq!(writer.set_wal(Some(wal_id)).await, Ok(true));
                assert_eq!(writer.wal(), Some(wal_id));
                assert_eq!(head::get(&*bucket, CELL).await.unwrap().unwrap().wal, Some(wal_id));
                assert!(writer.held_for_handoff().await.is_some());

                // Review 916 #5345: if a cancelled `set_wal(None)` has NOT landed yet, the GET
                // sees `wal == Some(wal_id)` at the old ETag; `set_wal(Some(wal_id))` MUST still
                // perform a fencing swap so a delayed PUT against the old ETag gets `Changed`!
                let stale_held =
                    head::read(&*bucket, CELL).await.unwrap().into_held().unwrap().unwrap();
                writer.inner().wal_uncertain = true;
                assert_eq!(writer.set_wal(Some(wal_id)).await, Ok(true));
                let after = head::get(&*bucket, CELL).await.unwrap().unwrap();
                assert_eq!(after.wal, Some(wal_id));
                assert!(after.swaps > stale_held.head.swaps, "fencing swap must advance swaps");
                let delayed_detach = layout::Head { wal: None, ..stale_held.head.clone() };
                assert!(
                    matches!(
                        head::swap(&*bucket, CELL, &stale_held, delayed_detach).await,
                        Err(Error::Fenced)
                    ),
                    "delayed detach against old ETag must be fenced"
                );

                // Review 932 #5398: if the cell was shredded while `wal_uncertain` was true
                // (preserving `epoch` and `holder` while setting `shredded: true, wal: None`),
                // reconciliation MUST fence the writer instead of adopting the shredded ETag and
                // writing `wal = Some(wal_id)` onto a shredded record.
                let live_held =
                    head::read(&*bucket, CELL).await.unwrap().into_held().unwrap().unwrap();
                let shredded = layout::Head {
                    keks: Vec::new(),
                    shredded: true,
                    wal: None,
                    ..live_held.head.clone()
                };
                head::swap(&*bucket, CELL, &live_held, shredded).await.unwrap();
                writer.inner().wal_uncertain = true;
                assert_eq!(writer.set_wal(Some(wal_id)).await, Err(Error::Fenced));
                assert_eq!(writer.stopped(), Some(Error::Fenced));
                let after_shred = head::get(&*bucket, CELL).await.unwrap().unwrap();
                assert!(after_shred.shredded);
                assert_eq!(after_shred.wal, None);
            });
        }
    }
}
