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
use extent_device::ExtentId;
use futures::{StreamExt as _, TryStreamExt as _};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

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
    /// of it without awaiting, its daemon's state taken at one instant (board 15001, doc-33 Take
    /// step 5). Returns `(versions, settled)` where `settled` is `false` while lazy open's first
    /// state is still settling (`uncounted`) and `versions` holds the already-counted subset
    /// (review 1031 #5659).
    #[cfg(madsim)]
    pub fn try_versions(&self) -> Option<(Vec<layout::Version>, bool)> {
        let versions = self.held.try_lock()?.head.versions.clone();
        let settled = self.uncounted().is_none();
        Some((self.counted_of(versions), settled))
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
    use crate::object_bucket::ObjectBucket;
    use object_store::memory::InMemory;

    /// A bucket of memory at the tests' storage gate: this build's current, or what
    /// `CLADEFS_TEST_STORAGE` names ([`crate::object_bucket::default_ratchet`]), so that what is
    /// of every layout runs at each.
    fn memory() -> Arc<ObjectBucket> {
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""))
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
        use crate::layout::{EpochState, Record};
        use object_store::ObjectStore;

        const CELL: CellId = layout::test_cell(1);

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
