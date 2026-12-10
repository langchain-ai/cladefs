// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A cell's state, recovered from its objects: what a writer taking the cell starts from, and
//! what the collector keeps. Extents are read from where it says they are by fetchers
//! ([`crate::fetch`]).
//!
//! A cell's state is what its head names (doc-7, The head; TASK-407): its newest checkpoint, or,
//! with none, its parent's state where it was forked, then the footers of the segments the head
//! names after it, in order: read by their objects' tails, which hold them, many at once, every key
//! known. Each key is written once, so that what a reader reads at it is the one object it names,
//! ever. cladefs: a commit may span segments, each naming its runs of it, which a reader holds
//! until the segment ending it ([`Begun`], TASK-92.41): a head names whole commits alone. A state
//! recovered is recovered on by the segments the head names since ([`recover_on`]): a writer's,
//! once it holds the head, from what it found before.
//!
//! The collector deletes what no reader starting now needs: of what a head names, segments only
//! once its checkpoint covers them. A reader that finds something the head named gone reads the
//! head again: if it changed, a newer checkpoint may cover what went, and the reader starts again.
//!
//! cladefs: a recovery reads holding a ring ([`crate::keys::Ring`], TASK-411.3): its footers and
//! checkpoints are checked against their MACs under the keys it holds, and one whose encrypt says
//! the clear is corrupt (TASK-411.28). The collector's holds none, reading them as it did.

use crate::bucket::{self, Bucket, BucketFuture, ByteRange, Meta};
use crate::keys::Ring;
use crate::layout::{self, CellId, Contents, Footer, Head, Keys as _, Location, Origin};
use crate::{Error, head, object};
use extent_device::ExtentId;
use extent_frame::spent::Spent;
use extent_frame::table::TableFooter;
use formats::TypeFingerprint;
use futures::future::{FutureExt as _, Shared};
use futures::{StreamExt as _, TryStreamExt as _};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, Weak};

/// What a cell holds as of a segment: where its extents are, `P`, and the rest of its state. One
/// replay makes it, [`State::apply`], whoever reads the cell's history: its recovery, so its
/// writers, its collector, its versions and its deletion; a writer acknowledging its segments; and
/// a local cell rebuilding it from the footers of its closed segments (TASK-165.3). Each places the
/// extents as it keeps them ([`Places`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct State<P = Extents> {
    pub cell: CellId,
    pub extents: P,
    pub next_sequence: u64,
    pub root: Option<Vec<u8>>,
    /// The tag of the last commit, which may be the parent's, before the fork.
    pub last_commit: Option<u64>,
    /// The last segment applied.
    pub through: Option<u64>,
    /// The sequence numbers of the cell's own extents it freed, which it writes no more: one
    /// rule, every free of them a footer names (TASK-79.6, TASK-150.6, TASK-165.3).
    pub spent: Spent,
    /// The most bytes its extents may hold, as its last commit to set it set it, if one did: its
    /// own, or, before its first, its parent's at the fork (TASK-165.3).
    pub capacity: Option<u64>,
    /// cladefs: the runs of the commit the segments applied last went on with, which a later
    /// segment ends, if they did ([`Begun`], TASK-92.41): none in a state a head names, nor in any
    /// checkpoint, as writers acknowledge only segments ending their commits.
    pub begun: Option<Begun>,
    /// cladefs: the length of the data of each of the cell's own segments, by key, of those applied
    /// and those a checkpoint it started from kept ([`State::named_lengths`]): what its writer
    /// measures their density against, the bytes it holds in each, to choose what to relocate
    /// (doc-27), with no request to learn it. Kept in a checkpoint by number, not by key
    /// ([`crate::checkpoint`]).
    #[serde(skip)]
    pub lengths: Lengths,
}

/// cladefs: the length of the data of each of a cell's own segments, by key ([`State::lengths`]).
pub type Lengths = imbl::OrdMap<Arc<str>, u64>;

/// cladefs: the runs a commit sealed in segments applied that a later segment ends
/// (`extent_frame::segment::Continued`, TASK-92.41): sealed with it, where they are, once it does;
/// or never, if the next segment applied neither goes on with it nor ends it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Begun {
    pub commit: u64,
    pub runs: Vec<(ExtentId, Location)>,
}

impl TypeFingerprint for State {
    fn fingerprint() -> String {
        // Exhaustive destructure so adding, removing, or renaming any field fails to compile.
        let _fields = |s: &State| {
            let State {
                cell,
                extents,
                next_sequence,
                root,
                last_commit,
                through,
                spent,
                capacity,
                begun,
                lengths,
            } = s;
            let _: (
                &CellId,
                &Extents,
                &u64,
                &Option<Vec<u8>>,
                &Option<u64>,
                &Option<u64>,
                &Spent,
                &Option<u64>,
                &Option<Begun>,
                &Lengths,
            ) = (
                cell,
                extents,
                next_sequence,
                root,
                last_commit,
                through,
                spent,
                capacity,
                begun,
                lengths,
            );
        };
        format!(
            "struct {{cell:{},extents:OrdMap<{},{}>,next_sequence:{},root:{},last_commit:{},through:{},spent:{},capacity:{},begun:{}}}",
            CellId::fingerprint(),
            ExtentId::fingerprint(),
            Location::fingerprint(),
            u64::fingerprint(),
            Option::<Vec<u8>>::fingerprint(),
            Option::<u64>::fingerprint(),
            Option::<u64>::fingerprint(),
            Spent::fingerprint(),
            Option::<u64>::fingerprint(),
            Option::<Begun>::fingerprint(),
        )
    }
}

/// Where a cell's extents are in the bucket.
pub type Extents = imbl::OrdMap<ExtentId, Location>;

/// Where a cell's extents are, as a replay of its segments places them ([`State::apply`]).
pub trait Places {
    /// Whether [`State::apply`] and [`State::apply_contents`] populate `lengths` and `spent`.
    /// Keys-only collector replay ([`KeyReplay`]) never reads either and skips them to keep
    /// replay memory bounded (board 14553).
    const TRACK_METADATA: bool = true;

    /// Seals `extent` where `seal` says, in the segment applied.
    fn seal(&mut self, extent: ExtentId, seal: Seal);

    /// Seals all `extents` stored inside the segment object `key` (board 14553, board 2272 /
    /// TASK-472, review 494 #3111): shares one pre-interned `Arc<str>` across every extent in the
    /// segment (and any continued commit or length entry from the same segment).
    fn seal_segment(&mut self, key: &Arc<str>, extents: &[(ExtentId, u64, u64)]) {
        for &(extent, offset, len) in extents {
            self.seal(extent, Seal::Run(Location { key: Arc::clone(key), offset, len }));
        }
    }

    /// Frees `extent`.
    fn free(&mut self, extent: ExtentId);
}

/// Where a replay seals an extent, in the bucket: in a run of its segment's data, or in an object
/// of its own, which its writer uploaded before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seal {
    Run(Location),
    Own(Location),
}

impl Places for Extents {
    fn seal(&mut self, extent: ExtentId, (Seal::Run(location) | Seal::Own(location)): Seal) {
        self.insert(extent, location);
    }

    fn free(&mut self, extent: ExtentId) {
        self.remove(&extent);
    }
}

impl State {
    pub fn new(cell: CellId) -> Self {
        Self::of(cell, Extents::new())
    }
}

impl<P> State<P> {
    /// The state of `cell` before its first segment, its extents placed in `extents`.
    pub fn of(cell: CellId, extents: P) -> Self {
        Self {
            cell,
            extents,
            next_sequence: 0,
            root: None,
            last_commit: None,
            through: None,
            spent: Spent::default(),
            capacity: None,
            begun: None,
            lengths: Lengths::new(),
        }
    }

    /// The state of `child`, forked from this one, before its first segment, its extents placed
    /// in `extents`: what it inherits but its extents, its root, its last commit and its capacity.
    fn inheriting<Q>(&self, child: CellId, extents: Q) -> State<Q> {
        State {
            root: self.root.clone(),
            last_commit: self.last_commit,
            capacity: self.capacity,
            ..State::of(child, extents)
        }
    }

    /// The state, its extents placed in what `place` makes of them.
    pub fn placed<Q>(self, place: impl FnOnce(P) -> Q) -> State<Q> {
        let Self {
            cell,
            extents,
            next_sequence,
            root,
            last_commit,
            through,
            spent,
            capacity,
            begun,
            lengths,
        } = self;
        let extents = place(extents);
        State {
            cell,
            extents,
            next_sequence,
            root,
            last_commit,
            through,
            spent,
            capacity,
            begun,
            lengths,
        }
    }
}

impl State {
    /// cladefs: its lengths, but those of segments it holds no extent in: those a checkpoint of it
    /// keeps ([`State::lengths`]).
    pub fn named_lengths(&self) -> Lengths {
        let named: HashSet<&str> = self.extents.values().map(|at| &*at.key).collect();
        let lengths = self.lengths.iter().filter(|(key, _)| named.contains(&***key));
        lengths.map(|(key, len)| (Arc::clone(key), *len)).collect()
    }
}

impl<P: Places> State<P> {
    /// Applies `footer`'s segment, the next its head names, its data `len` bytes long, at the keys
    /// `paths`, its cell's, give it (doc-33, Keys).
    pub fn apply(&mut self, footer: &Footer, len: u64, paths: layout::Paths) {
        self.through = Some(footer.segment);
        let key =
            self.apply_contents_interned(footer.segment, footer.epoch, &footer.contents, paths);
        if P::TRACK_METADATA {
            self.lengths.insert(key, len);
        }
    }

    /// Applies `contents`, those of the cell's segment `segment`, of the writer of epoch `epoch`:
    /// what its commits sealed, where they sealed it, then what they freed; the root they set,
    /// their last commit, the cell's next sequence number, the largest named, and the capacity they
    /// set. Every free of the cell's own extents spends it, as the cell that freed it spent it: a
    /// footer frees only what a commit held, not what was freed while open (TASK-160.15), and one
    /// sealed and freed within the segment is a free and no seal (TASK-165.3). cladefs: first, the
    /// runs of a commit the segments before began ([`Begun`]), if this one ends it, or holding them
    /// on if it goes on with it; then, after its own, holding those of the commit it goes on with,
    /// if any (TASK-92.41).
    /// cladefs: its objects at the keys `paths`, its cell's, give its epoch (doc-33, Keys).
    pub fn apply_contents(
        &mut self,
        segment: u64,
        epoch: u64,
        contents: &Contents,
        paths: layout::Paths,
    ) {
        // The segment's key, interned, is for the callers that keep it; no error.
        let _ = self.apply_contents_interned(segment, epoch, contents, paths);
    }

    fn apply_contents_interned(
        &mut self,
        segment: u64,
        epoch: u64,
        contents: &Contents,
        paths: layout::Paths,
    ) -> Arc<str> {
        let key: Arc<str> = Arc::from(paths.segment(self.cell, segment, epoch));
        match self.begun.take() {
            Some(begun) if contents.ends(begun.commit) => {
                for (extent, location) in begun.runs {
                    self.extents.seal(extent, Seal::Run(location));
                }
            }
            Some(begun) if contents.continues(begun.commit) => self.begun = Some(begun),
            // Never ended: a writer's, never acknowledged. A head names none such: a cell's
            // replay of its own segments, closed again, may (wal::recover).
            Some(_) | None => {}
        }
        self.extents.seal_segment(&key, &contents.extents);
        for (extent, location) in contents.own_at(self.cell, epoch, segment, paths) {
            self.extents.seal(extent, Seal::Own(location));
        }
        for &extent in &contents.frees {
            self.extents.free(extent);
            if P::TRACK_METADATA && extent.cell == self.cell.id {
                self.spent.insert(extent.sequence);
            }
        }
        if let Some(root) = &contents.root {
            self.root = Some(root.clone());
        }
        if let Some(&commit) = contents.commits.last() {
            self.last_commit = Some(commit);
        }
        self.next_sequence = self.next_sequence.max(contents.next_sequence);
        if contents.capacity.is_some() {
            self.capacity = contents.capacity;
        }
        if let Some(continued) = &contents.continued {
            let runs = continued.extents.iter().map(|&(extent, offset, len)| {
                (extent, Location { key: Arc::clone(&key), offset, len })
            });
            match &mut self.begun {
                Some(begun) => begun.runs.extend(runs),
                None => {
                    let runs = runs.collect();
                    self.begun = Some(Begun { commit: continued.commit, runs });
                }
            }
        }
        key
    }
}

/// A cell's state as its head names it, and what reading it took: its [`State`], or its
/// [`Layers`].
#[derive(Clone, Debug)]
pub struct Recovered<S = State> {
    pub state: S,
    /// The head it was recovered from, as read: none if the cell has none, as a fork's child or
    /// a version before any writer took it. Its end is where the next writer's segments go.
    pub head: Option<Head>,
    /// The keys it read, which the collector keeps.
    pub touched: BTreeSet<String>,
    /// cladefs: the decoded state it started from, if it started from one: its newest checkpoint's,
    /// or the state its origin had where it was forked, which its extents' map shares, a
    /// persistent one, with every other recovery that started from it (TASK-453). Whoever keeps
    /// what it recovered holds it, so that what reads through the bucket after finds it decoded
    /// while it does ([`Decoded`]), and shares it too.
    pub layer: Option<Arc<State>>,
    /// Highest replayed segment number past the starting checkpoint that freed any extent
    /// (board 14284), so a subsequent clean close checkpoints frees uploaded by an earlier
    /// uncleanly stopped opening.
    pub freed: Option<u64>,
}

impl<S> Recovered<S> {
    /// The number of segments the cell holds, where the next writer's go.
    pub fn end(&self) -> u64 {
        self.head.as_ref().map_or(0, |head| head.end)
    }

    /// Its newest checkpoint, by its number and its writer's epoch, if it started from one.
    pub fn checkpoint(&self) -> Option<(u64, u64)> {
        self.head.as_ref().and_then(|head| head.checkpoint)
    }

    /// The epoch of its head as read: 0 if it has none.
    pub fn epoch(&self) -> u64 {
        self.head.as_ref().map_or(0, |head| head.epoch)
    }
}

/// cladefs: what recovering `child`, a fork whose origin's state is `parent`, finds before any
/// segment of its own: as [`recover_from`] finds it from its origin's checkpoint, its extents those
/// it inherits, its map sharing `parent`'s, which is its layer; read of no bucket (board 16305, a
/// local fork: its host holds the version's state, its cell kept open at the version).
pub fn forked(parent: Arc<State>, child: CellId) -> Recovered {
    let state = Layered::inheriting(parent.clone(), child);
    let touched = BTreeSet::new();
    Recovered { state, head: None, touched, layer: Some(parent), freed: None }.flatten()
}

impl Recovered<Layers> {
    /// The cell's state, its layers in one.
    pub(crate) fn flatten(self) -> Recovered {
        let Self { state, head, touched, layer, freed } = self;
        let state = state.placed(Layered::flatten);
        Recovered { state, head, touched, layer, freed }
    }
}

/// A cell's state in layers ([`Layered`]).
pub(crate) type Layers = State<Layered>;

/// Where a cell's extents are, in layers: what it inherited, if it has no checkpoint of its own,
/// its parent's state where it was forked, shared, as read, with the other forks of the parent
/// there; over it, what its segments made of it since. The collector, recovering many forks of a
/// base, takes what they inherited together once, not each fork's copy (TASK-92.7).
#[derive(Clone, Debug)]
pub(crate) struct Layered {
    pub inherited: Option<Arc<State>>,
    /// Where its extents are but those it inherited and holds still: all of them, with nothing
    /// inherited.
    pub own: Extents,
    /// The extents it inherited that it holds no longer where it inherited them: freed, or sealed
    /// again.
    pub shadowed: BTreeSet<ExtentId>,
}

impl Layered {
    /// `state`, in one layer.
    fn of(state: State) -> Layers {
        state.placed(|own| Self { inherited: None, own, shadowed: BTreeSet::new() })
    }

    /// The state of `child`, forked from `inherited`, before its segments.
    fn inheriting(inherited: Arc<State>, child: CellId) -> Layers {
        let extents = Self { inherited: None, own: Extents::new(), shadowed: BTreeSet::new() };
        let mut state = inherited.inheriting(child, extents);
        state.extents.inherited = Some(inherited);
        state
    }

    /// Shadows `extent` if it inherited it.
    fn shadow(&mut self, extent: ExtentId) {
        let inherited = self.inherited.as_ref();
        if inherited.is_some_and(|inherited| inherited.extents.contains_key(&extent)) {
            self.shadowed.insert(extent);
        }
    }

    /// Where its extents are, in one: what it inherited and holds still, and its own. What it
    /// inherited is shared, not copied: the map is persistent, so this costs what its own layer
    /// holds, not what it inherited (TASK-92.55).
    fn flatten(self) -> Extents {
        let Self { inherited, own, shadowed } = self;
        let Some(inherited) = inherited else { return own };
        let mut extents = inherited.extents.clone();
        for extent in &shadowed {
            extents.remove(extent);
        }
        own.union(extents)
    }
}

impl Places for Layered {
    fn seal(&mut self, extent: ExtentId, seal: Seal) {
        self.shadow(extent);
        self.own.seal(extent, seal);
    }

    fn free(&mut self, extent: ExtentId) {
        self.shadow(extent);
        self.own.free(extent);
    }
}

/// How often recovery starts again before it gives up on a cell as lost.
const RESTARTS: usize = 64;

/// The ring of a recovery holding no key.
// Immutable once made: the same for every simulated host of the process.
static KEYLESS: std::sync::LazyLock<Arc<Ring>> = std::sync::LazyLock::new(Ring::keyless);

/// How many segments' footers recovery reads at once, at most: their keys are known, the head
/// naming them, so that a recovery reads none it needs not.
const AT_ONCE: usize = 32;

enum Attempt {
    Restart,
    Failed(Error),
}

impl From<Error> for Attempt {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

impl From<crate::bucket::Refused> for Attempt {
    fn from(refused: crate::bucket::Refused) -> Self {
        Self::Failed(refused.into())
    }
}

/// The state of `cell`, forked from `origin`, as its head names it, read holding no key.
pub async fn recover(
    bucket: &impl Bucket,
    cell: CellId,
    origin: Option<Origin>,
) -> Result<Recovered, Error> {
    recover_under(bucket, cell, origin, &Ring::keyless()).await
}

/// cladefs: the state of `cell`, forked from `origin`, read holding `ring` (TASK-411.3).
pub async fn recover_under(
    bucket: &impl Bucket,
    cell: CellId,
    origin: Option<Origin>,
    ring: &Ring,
) -> Result<Recovered, Error> {
    let checkpoints = Checkpoints::new(bucket, 0).holding(ring);
    Ok(recover_layers(&checkpoints, cell, origin).await?.flatten())
}

/// cladefs: the state of `cell` as [`recover_under`] finds it, starting from `head`, what a read of
/// its head found, rather than a read of its own (TASK-449), walked past its newest state: as an opening cell reads its head at
/// once with its record, and a cell at a version knows it has none. The head read before is as good
/// as one read now: it names what the cell held as of that read, the recovery is of that, and
/// whatever takes the cell after goes on from what is there then (`Writer::take`). Something it
/// names gone, it starts again from a read of the head, as [`recover_under`] does.
pub async fn recover_under_from(
    bucket: &impl Bucket,
    cell: CellId,
    origin: Option<Origin>,
    head: Option<Head>,
    ring: &Ring,
) -> Result<Recovered, Error> {
    // cladefs: of a record of 39, past its newest state's end as a reader finds it (doc-33): what a
    // take of it would freeze, which a host's log is put after.
    let head = match head {
        Some(head) => Some(crate::states::walked(bucket, cell, head, ring).await?),
        None => None,
    };
    recover_under_named(bucket, cell, origin, head, ring).await
}

/// cladefs: [`recover_under_from`], not walked: the state of `cell` as `head`, read before, names
/// it, of a record of 39 to its newest state's end. What a taker whose host holds no log of the
/// cell recovers before its claim, no log to put after what the take will freeze: its freeze walks
/// the epoch it goes on from once, after the claim (doc-33, Take step 2), and its writer recovers
/// on from this to there.
pub async fn recover_under_named(
    bucket: &impl Bucket,
    cell: CellId,
    origin: Option<Origin>,
    head: Option<Head>,
    ring: &Ring,
) -> Result<Recovered, Error> {
    let checkpoints = Checkpoints::new(bucket, 0).holding(ring);
    Ok(recover_layers_from(&checkpoints, cell, origin, Some(head)).await?.flatten())
}

/// The state of `cell`, forked from `origin`, as `head` names it, a head its reader holds, as a
/// writer that took it does, or a deletion that ended it: nothing it names goes while it holds it,
/// but for a takeover since, which fails the writer at its next swap ([`Error::Fenced`]). What it
/// inherited may go meanwhile, an origin's state its parent's checkpoint covers: it starts
/// again. cladefs: read holding `ring` (TASK-411.3).
pub async fn recover_from(
    bucket: &impl Bucket,
    cell: CellId,
    origin: Option<Origin>,
    head: Option<Head>,
    ring: &Ring,
) -> Result<Recovered, Error> {
    recover_from_with(bucket, cell, origin, head, ring, &Footers::new()).await
}

/// cladefs: segments' footers read already, by their objects' keys, with their data's lengths:
/// what a take's freeze read walking the epoch it goes on from (doc-33, Take step 2), which its
/// recovery then reads no more, each segment's tail read once.
pub type Footers = BTreeMap<String, (Footer, u64)>;

/// cladefs: [`recover_from`], the footers of `known` read already.
pub async fn recover_from_with(
    bucket: &impl Bucket,
    cell: CellId,
    origin: Option<Origin>,
    head: Option<Head>,
    ring: &Ring,
    known: &Footers,
) -> Result<Recovered, Error> {
    let checkpoints = Checkpoints::new(bucket, 0).holding(ring);
    for _ in 0..RESTARTS {
        match attempt(&checkpoints, cell, origin, head.clone(), known).await {
            Ok(recovered) => return Ok(recovered.flatten()),
            Err(Attempt::Restart)
                if !head::unchanged(head::get(bucket, cell).await?.as_ref(), head.as_ref()) =>
            {
                return Err(Error::Fenced);
            }
            Err(Attempt::Restart) => {}
            Err(Attempt::Failed(error)) => return Err(error),
        }
    }
    Err(Error::Lost(format!("cell {cell}: what its recovery starts from keeps going")))
}

/// The state of `cell`, forked from `origin`, as [`recover`] finds it, in layers: reading the
/// checkpoint it starts from through `checkpoints`, which other recoveries share.
pub(crate) async fn recover_layers<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    origin: Option<Origin>,
) -> Result<Recovered<Layers>, Error> {
    recover_layers_from(checkpoints, cell, origin, None).await
}

/// [`recover_layers`], its first attempt from `first`, a head read before, if given
/// ([`recover_under_from`]).
async fn recover_layers_from<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    origin: Option<Origin>,
    mut first: Option<Option<Head>>,
) -> Result<Recovered<Layers>, Error> {
    for _ in 0..RESTARTS {
        let head = match first.take() {
            Some(head) => head,
            // cladefs: as a reader finds what the cell holds, past its newest state (doc-33).
            None => crate::states::view(checkpoints.bucket, cell, checkpoints.keys).await?,
        };
        match attempt(checkpoints, cell, origin, head, &Footers::new()).await {
            Ok(recovered) => return Ok(recovered),
            Err(Attempt::Restart) => {}
            Err(Attempt::Failed(error)) => return Err(error),
        }
    }
    Err(Error::Lost(format!("cell {cell}: what its recovery starts from keeps going")))
}

/// Retries a recovery walk up to [`RESTARTS`] times when `Attempt::Restart` signals a concurrently
/// deleted checkpoint/segment, returning `(value, touched)` or [`Error::Lost`].
macro_rules! retry_recovery {
    ($attempt:expr, $lost:expr) => {{
        for _ in 0..RESTARTS {
            let mut touched = BTreeSet::new();
            match ($attempt)(&mut touched).await {
                Ok(value) => return Ok((value, touched)),
                Err(Attempt::Restart) => {}
                Err(Attempt::Failed(error)) => return Err(error),
            }
        }
        Err(Error::Lost($lost))
    }};
}

/// cladefs: the state of `cell` as of the end of its segment `at`, which its head names: a fork
/// version's, as a fork made there inherits it; and what reading it read, which a mirror copies
/// (doc-23) and tests check what a pass kept against. Its newest checkpoint up to there, or its
/// origin's state, then its segments to there, starting again where it finds one gone that a
/// newer checkpoint covers: [`Error::Lost`] once it keeps going, or what it needs is gone. The
/// collector keeps such states keys-only ([`keys_at`]).
#[cfg(feature = "full")]
pub(crate) async fn recover_at<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    at: u64,
) -> Result<(Arc<State>, BTreeSet<String>), Error> {
    retry_recovery!(
        |touched| state_at(checkpoints, cell, at, touched, true),
        format!(
            "cell {cell} at {at}: what its recovery starts from keeps going",
            at = base32_id::Short(at)
        )
    )
}

/// cladefs: the state of `cell` as of its segment `at`, a version's (doc-18, TASK-476), as a copy
/// of the version holds it: its newest checkpoint up to there, then the segments its head names to
/// there, read holding `ring`; the decoded state it is, shared, its layer. No head: nothing writes
/// a version.
pub async fn recover_version(
    bucket: &impl Bucket,
    cell: CellId,
    at: u64,
    ring: &Ring,
) -> Result<Recovered, Error> {
    recover_version_with_head(bucket, cell, None, at, ring).await.map(|(recovered, _)| recovered)
}

/// Like [`recover_version`], reusing an already-fetched `head` on the first attempt (re-fetching
/// from `bucket` on restart), probing `layout::checkpoint(cell, at, epoch)` directly before
/// falling back to listing checkpoints, and returning `(recovered, exact_checkpoint)` where
/// `exact_checkpoint` is `true` iff the exact checkpoint object for `(cell, at, epoch)` was
/// loaded directly from `bucket` (board 15702).
pub async fn recover_version_with_head(
    bucket: &impl Bucket,
    cell: CellId,
    head: Option<&Head>,
    at: u64,
    ring: &Ring,
) -> Result<(Recovered, bool), Error> {
    let checkpoints = Checkpoints::new(bucket, 0).holding(ring);
    for attempt in 0..RESTARTS {
        let mut touched = BTreeSet::new();
        let initial_head = (attempt == 0).then_some(head).flatten();
        match state_at_with_head(&checkpoints, cell, at, &mut touched, false, true, initial_head)
            .await
        {
            Ok((state, exact_checkpoint)) => {
                let recovered = State::clone(&state);
                return Ok((
                    Recovered {
                        state: recovered,
                        head: None,
                        touched,
                        layer: Some(state),
                        freed: None,
                    },
                    exact_checkpoint,
                ));
            }
            Err(Attempt::Restart) => {}
            Err(Attempt::Failed(error)) => return Err(error),
        }
    }
    Err(Error::Lost(format!(
        "cell {cell} at {at}: what its recovery starts from keeps going",
        at = base32_id::Short(at)
    )))
}

/// Checkpoints read whole, for recoveries, each read once for those that start from it at once,
/// and for those after while it is among the last few read: a base's recovery and its forks',
/// those without checkpoints of their own starting from the base's, share one, as a pass of the
/// collector's recovering them all does (TASK-92.7).
pub(crate) struct Checkpoints<'a, B: Bucket> {
    bucket: &'a B,
    /// How many of those read it keeps, the last read.
    keep: usize,
    read: Mutex<Read<'a>>,
    /// cladefs: a listing of the cell, taken before the recoveries began, and those it gave a
    /// listing of checkpoints once: each cell's, and each origin's a pass keeps (TASK-395.16,
    /// TASK-395.19, [`Checkpoints::listed`]).
    listed: Option<&'a BTreeMap<String, Meta>>,
    served: Mutex<BTreeSet<(CellId, Option<u64>)>>,
    /// cladefs: the keys it reads under ([`Checkpoints::holding`], TASK-411.3).
    keys: &'a Ring,
}

/// The reads of checkpoints [`Checkpoints`] keeps, or that are in flight, by their keys; and the
/// keys in the order they were read.
#[derive(Default)]
struct Read<'a> {
    flights: HashMap<String, Flight<'a>>,
    order: VecDeque<String>,
}

/// A read of a checkpoint, or what it found: the state it holds, if it is there.
type Flight<'a> = Shared<BucketFuture<'a, Result<Option<Arc<State>>, Error>>>;

impl<'a, B: Bucket> Checkpoints<'a, B> {
    /// Reads checkpoints from `bucket`, keeping the last `keep` read.
    pub(crate) fn new(bucket: &'a B, keep: usize) -> Self {
        let keys = &**KEYLESS;
        Self { bucket, keep, read: Mutex::default(), listed: None, served: Mutex::default(), keys }
    }

    /// cladefs: these, reading their checkpoints and the footers of their segments holding `keys`
    /// (TASK-411.3).
    pub(crate) fn holding(self, keys: &'a Ring) -> Self {
        Self { keys, ..self }
    }

    /// cladefs: these, the first listing of each cell's checkpoints served by `listed`, a listing
    /// of the cell the collector's pass took before it read anything (TASK-395.16), if it has one:
    /// a LIST less a cell. An origin's state ([`state_at`]) is as right from the newest
    /// checkpoint up to it listed then as from one listed now: it reads its segments after it, and,
    /// finding one gone, lists the checkpoints again, starting over if a newer one has come; and a
    /// recovery starting over lists them anew, from the bucket. Each cell's once: what started
    /// over may be what the listing shows.
    ///
    /// And the first of each origin's state a pass keeps for the references and forks to other
    /// cells ([`recover_at`]), apart from its cell's and from one another's (TASK-395.19): a LIST
    /// less an origin, which a pass over a cell whose cell was forked at many versions made for
    /// each. A state as of a segment is the same from any checkpoint up to there, the newest listed
    /// then as the newest listed now, its segments to there read after it: one it finds gone, a
    /// newer checkpoint covering it, starts it over, listing anew. A checkpoint made since the
    /// listing, at or before the origin, which the recovery doesn't read, the pass doesn't
    /// delete either: what it deletes it listed. An origin's state a cell's recovery starts from
    /// goes by the cell's listing, as before: served anew, it would read none of the checkpoints
    /// made during the pass, keeping their segments instead, safe but hiding what the test
    /// `children_restored_from_points_keeping_their_origins_need_recoveries_by_origins` shows.
    pub(crate) fn listed(self, listed: Option<&'a BTreeMap<String, Meta>>) -> Self {
        Self { listed, ..self }
    }

    /// cladefs: the checkpoints of `cell`, in the order of their keys, for a recovery of it, or of
    /// the state of it as of its segment `at` a pass keeps: as the listing of its cell shows them,
    /// the first time one of that is asked, if it has one; listed now otherwise.
    /// cladefs: of both layouts `paths`, the cell's, give its epochs (doc-33, Keys), sorted by
    /// their places, not by their keys ([`crate::epochs::checkpoints`]).
    async fn list(
        &self,
        cell: CellId,
        paths: layout::Paths,
        at: Option<u64>,
    ) -> Result<Vec<Meta>, bucket::Refused> {
        match self.listed {
            Some(listed) if self.served.lock().unwrap().insert((cell, at)) => {
                // Its checkpoints alone cloned out of the cell's listing, not the whole cell's
                // (review 721): the keyless Worker's heap holds one listing.
                let prefix = cell.prefix();
                let range = listed.range::<str, _>((
                    std::ops::Bound::Included(&*prefix),
                    std::ops::Bound::Unbounded,
                ));
                let mut placed: Vec<((u64, u64), Meta)> = range
                    .take_while(|(key, _)| key.starts_with(&prefix))
                    .filter_map(|(key, meta)| match layout::kind(key) {
                        layout::Kind::Checkpoint { cell: of, segment, epoch } if of == cell => {
                            Some(((epoch, segment), meta.clone()))
                        }
                        _ => None,
                    })
                    .collect();
                placed.sort_by(|(a, _), (b, _)| a.cmp(b));
                Ok(placed.into_iter().map(|(_, meta)| meta).collect())
            }
            _ => crate::epochs::checkpoints(self.bucket, cell, paths).await,
        }
    }

    /// The state the checkpoint `listed` of `cell` holds, if it is there
    /// ([`Checkpoints::read_key`]).
    async fn read(
        &self,
        listed: &Meta,
        cell: CellId,
        paths: layout::Paths,
    ) -> Result<Option<Arc<State>>, Error> {
        self.read_key(&listed.key, cell, paths).await
    }

    /// The state the checkpoint at `key` of `cell` holds, if it is there: read now, or by the read
    /// of it in flight or kept, or as the bucket decoded it before ([`Bucket::decoded`]), by its
    /// key alone, written once (TASK-407). One gone, or that failed, is read anew the next time.
    /// cladefs: its segments at the keys `paths`, its cell's, give them (doc-33, Keys).
    async fn read_key(
        &self,
        key: &str,
        cell: CellId,
        paths: layout::Paths,
    ) -> Result<Option<Arc<State>>, Error> {
        let flight = {
            let mut read = self.read.lock().unwrap();
            match read.flights.get(key) {
                Some(flight) => flight.clone(),
                None => {
                    let (bucket, keys) = (self.bucket, self.keys);
                    let owned = key.to_owned();
                    let flight = async move {
                        let key = owned;
                        // Keyless reads never satisfy encrypted readers from the host-shared
                        // `Decoded` cache, revoked rings bypass the cache, and encrypted cache hits
                        // require proof that this cell's `RingView` holds the exact DEK that
                        // authenticated the checkpoint (board 15054, review 272 #1520).
                        let reader = keys.of(cell.id);
                        let decoded = (!keys.is_revoked()).then(|| bucket.decoded()).flatten();
                        if let Some(state) =
                            decoded.and_then(|decoded| decoded.get(&key, cell, &reader))
                        {
                            return Ok(Some(state));
                        }
                        let Some(object) = bucket::get(bucket, &key).await? else {
                            return Ok(None);
                        };
                        let (state, auth_key) = checkpoint(&key, &object.bytes, cell, keys, paths)?;
                        let auth = CachedAuth::from_decode(cell, &reader, auth_key);
                        Ok(Some(match decoded {
                            Some(decoded) => decoded.keep(&key, state, cell, &reader, auth),
                            None => Arc::new(state),
                        }))
                    };
                    #[cfg(not(target_arch = "wasm32"))]
                    let flight = flight.boxed().shared();
                    #[cfg(target_arch = "wasm32")]
                    let flight = flight.boxed_local().shared();
                    if self.keep > 0 {
                        read.flights.insert(key.to_owned(), flight.clone());
                        read.order.push_back(key.to_owned());
                        while read.order.len() > self.keep {
                            let oldest = read.order.pop_front().unwrap();
                            read.flights.remove(&oldest);
                        }
                    }
                    flight
                }
            }
        };
        let state = flight.await;
        if !matches!(state, Ok(Some(_))) {
            let mut read = self.read.lock().unwrap();
            read.flights.remove(key);
            read.order.retain(|kept| kept != key);
        }
        state
    }
}

/// cladefs: the states checkpoints hold, decoded, which the recoveries reading through a bucket
/// share ([`Bucket::decoded`]), by their checkpoints' keys, each written once (TASK-407). A
/// state's extents are a persistent map, which a recovery starting from it takes for nothing; the
/// last [`Decoded::KEEP`] decoded are kept: those the forks being opened start from (TASK-92.55).
///
/// cladefs: and every state decoded that something still holds, as an open cell holds the one it
/// started from ([`Recovered::layer`]), however many were decoded since (TASK-453): the forks of a
/// base opened after it find it, and share it, while one is open. And a state decoded anew shares
/// what it holds alike with the state held still that has the most of its extents' cells' in
/// common with it, its map made of that one's, changed where it differs ([`rebased`]): the
/// checkpoints a live cell's writer writes for each of its forks hold the same extents, and a
/// fork's own checkpoint, as it opens again, its base's but its own, each decoded apart a copy of
/// them all, 230 bytes an extent a fork (TASK-443.2). What they hold, each map once, and each made
/// of another held still by what it changed ([`Changes`]), it says ([`Decoded::held`]), which the
/// extent daemon counts.
#[derive(Default)]
pub struct Decoded {
    kept: Mutex<States>,
}

/// The states [`Decoded`] keeps, by their checkpoints' keys, and those, oldest first; and every one
/// it decoded others may hold still.
struct States {
    states: HashMap<String, Arc<State>>,
    order: VecDeque<String>,
    live: HashMap<String, Live>,
    /// Maximum estimated bytes held by strong references in `states` (board 11554).
    max_bytes: u64,
}

impl Default for States {
    fn default() -> Self {
        Self {
            states: HashMap::new(),
            order: VecDeque::new(),
            live: HashMap::new(),
            max_bytes: Decoded::DEFAULT_KEEP_BYTES,
        }
    }
}

impl States {
    /// Estimated heap bytes of the strong references currently retained in `self.states` if every
    /// external caller dropped its handle: a rebased state only counts its delta when the state it
    /// was rebased on is also retained strongly in `self.states`, so a small fork of an oversized
    /// base cannot pin that base's shared persistent map nodes in `self.states` after the base
    /// closes (board 11554).
    fn kept_bytes(&self) -> u64 {
        let items: Vec<(&Arc<State>, Option<&Rebased>)> = self
            .states
            .iter()
            .map(|(key, state)| {
                let rebased =
                    self.live.get(key).and_then(|live| live.made_of.as_ref()).filter(|made_of| {
                        made_of.base.strong_count() > 0
                            && self
                                .states
                                .values()
                                .any(|kept| std::ptr::eq(Arc::as_ptr(kept), made_of.base.as_ptr()))
                    });
                (state, rebased)
            })
            .collect();
        account_held(items).bytes()
    }

    /// Evicts oldest strong entries from `self.states` until both `order.len() <= Decoded::KEEP`
    /// and `kept_bytes() <= target`. Returns the removed `Arc<State>`s so callers can drop them
    /// outside the mutex lock.
    fn evict_to(&mut self, target: u64) -> Vec<Arc<State>> {
        let mut evicted = Vec::new();
        while self.order.len() > Decoded::KEEP
            || (!self.order.is_empty() && self.kept_bytes() > target)
        {
            let oldest = self.order.pop_front().unwrap();
            if let Some(state) = self.states.remove(&oldest) {
                evicted.push(state);
            }
        }
        evicted
    }
}

/// Authentication state recorded for a cached checkpoint in [`Decoded`] (board 15054, review 272
/// #1520).
#[derive(Clone, Copy, PartialEq, Eq)]
enum CachedAuth {
    /// Decoded unauthenticated (keyless reader); cannot satisfy an encrypted reader.
    Unauthenticated,
    /// MAC-verified under `key_id` whose DEK matches `dek_tag` via SHA-256.
    #[cfg(any(feature = "full", feature = "wasm-client"))]
    Keyed { key_id: extent_frame::KeyId, dek_tag: [u8; 32] },
}

#[cfg(any(feature = "full", feature = "wasm-client"))]
fn dek_tag(dek: &extent_keys::Secret, cell: CellId, key_id: extent_frame::KeyId) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    h.update(b"cladefs-checkpoint-cache-v1");
    h.update(cell.tenant.to_le_bytes());
    h.update(cell.id.to_le_bytes());
    h.update(key_id.cell.to_le_bytes());
    h.update(key_id.generation.to_le_bytes());
    h.update(dek.expose());
    h.finalize().into()
}

impl CachedAuth {
    #[cfg(any(feature = "full", feature = "wasm-client"))]
    fn from_decode(
        cell: CellId,
        reader: &dyn extent_frame::Keys,
        key_id: extent_frame::KeyId,
    ) -> Self {
        match reader.dek(key_id) {
            Some(dek) => Self::Keyed { key_id, dek_tag: dek_tag(dek, cell, key_id) },
            None => Self::Unauthenticated,
        }
    }

    #[cfg(not(any(feature = "full", feature = "wasm-client")))]
    fn from_decode(
        _cell: CellId,
        _reader: &dyn extent_frame::Keys,
        _key_id: extent_frame::KeyId,
    ) -> Self {
        Self::Unauthenticated
    }

    fn matches(self, cell: CellId, reader: &dyn extent_frame::Keys) -> bool {
        if !reader.encrypted() {
            return true;
        }
        #[cfg(any(feature = "full", feature = "wasm-client"))]
        if let Self::Keyed { key_id, dek_tag: cached } = self {
            return reader.dek(key_id).is_some_and(|dek| dek_tag(dek, cell, key_id) == cached);
        }
        let _ = cell;
        false
    }
}

/// Relationship between a rebased [`State`] and the live base it shares persistent map nodes with:
/// `extents` and `lengths` deltas are tracked separately so independent `lengths` maps attached to
/// a shared `extents` map (e.g. parent checkpoints rebased onto a fork with empty `lengths`,
/// review 496 #3121) are always accounted accurately.
#[derive(Clone)]
struct Rebased {
    base: Weak<State>,
    extents: Changes,
    lengths: Changes,
}

/// Computes [`Held`] for a collection of live or idle-cached `(state, active_rebased)` pairs,
/// deduplicating shared `extents` maps by `ptr_eq` AND charging every distinct non-empty `lengths`
/// map that is not pointer-shared with an already-counted `lengths` map (review 496 #3121).
fn account_held<'a>(
    items: impl IntoIterator<Item = (&'a Arc<State>, Option<&'a Rebased>)>,
) -> Held {
    let mut extent_groups: Vec<(&'a Arc<State>, Changes)> = Vec::new();
    // `(sample State for ptr_eq, owning extent_group index, worst-case own_len)`
    let mut length_maps: Vec<(&'a Arc<State>, usize, Changes)> = Vec::new();

    for (state, rebased) in items {
        let ext_len = state.extents.len();
        let own_ext = rebased.map_or(Changes::all(ext_len), |r| r.extents.within(ext_len));
        let group_idx = match extent_groups
            .iter_mut()
            .enumerate()
            .find(|(_, (other, _))| other.extents.ptr_eq(&state.extents))
        {
            Some((idx, (_, most))) => {
                if own_ext.bytes() > most.bytes() {
                    *most = own_ext;
                }
                idx
            }
            None => {
                let idx = extent_groups.len();
                extent_groups.push((state, own_ext));
                idx
            }
        };

        if !state.lengths.is_empty() {
            let len_len = state.lengths.len();
            let own_len = rebased.map_or(Changes::all(len_len), |r| r.lengths.within(len_len));
            match length_maps.iter_mut().find(|(other, _, _)| other.lengths.ptr_eq(&state.lengths))
            {
                Some((_, owner_group, most)) => {
                    if own_len.bytes() > most.bytes()
                        || (own_len.bytes() == most.bytes()
                            && extent_groups[group_idx].1.bytes()
                                > extent_groups[*owner_group].1.bytes())
                    {
                        *most = own_len;
                        *owner_group = group_idx;
                    }
                }
                None => length_maps.push((state, group_idx, own_len)),
            }
        }
    }

    // One non-empty `lengths` map per distinct `extents` group is covered by `ENTRY_BYTES` (384 B
    // >= 261 B/extent for 1 extent + 1 segment-length entry) up to the group's `own_ext.entries`;
    // any excess entries, any `lengths` delta runs, and EVERY additional distinct `lengths` map
    // attached to the same `extents` group are charged in full.
    let mut paired = vec![false; extent_groups.len()];
    let mut len_order: Vec<usize> = (0..length_maps.len()).collect();
    len_order.sort_unstable_by(|&a, &b| length_maps[b].2.bytes().cmp(&length_maps[a].2.bytes()));

    let mut entries = 0usize;
    let mut runs = 0usize;
    for (_, own_ext) in &extent_groups {
        entries += own_ext.entries;
        runs += own_ext.runs;
    }
    for idx in len_order {
        let (_, group_idx, own_len) = length_maps[idx];
        if !paired[group_idx] {
            paired[group_idx] = true;
            let own_ext = extent_groups[group_idx].1;
            entries += own_len.entries.saturating_sub(own_ext.entries);
            runs += own_len.runs;
        } else {
            entries += own_len.entries;
            runs += own_len.runs;
        }
    }
    Held { states: extent_groups.len(), entries, runs }
}

/// A state decoded, which others may hold still ([`Decoded`]): how many of its extents each cell
/// has, by its ID, which its likeness to another's is reckoned by; and, if it was made of another
/// ([`rebased`]), that one and what it changed of it.
struct Live {
    state: Weak<State>,
    cells: BTreeMap<u64, usize>,
    made_of: Option<Rebased>,
    auth: CachedAuth,
}

/// What the states a [`Decoded`] keeps, or others hold still, hold ([`Decoded::held`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// How many states, each map counted once.
    pub states: usize,
    /// The entries of their extents' maps, each held once however many share it: of a state made
    /// of another held still, those it changed; of the others, all of them.
    pub entries: usize,
    /// The runs the entries changed of maps made of others make ([`Changes`]).
    pub runs: usize,
}

impl Held {
    /// The most bytes of the heap they hold: [`ENTRY_BYTES`] an entry, [`RUN_BYTES`] a run.
    pub fn bytes(&self) -> u64 {
        self.entries as u64 * ENTRY_BYTES + self.runs as u64 * RUN_BYTES
    }
}

impl std::ops::Add for Held {
    type Output = Held;

    fn add(self, other: Held) -> Held {
        Held {
            states: self.states + other.states,
            entries: self.entries + other.entries,
            runs: self.runs + other.runs,
        }
    }
}

/// The most bytes of the process's heap an entry of a decoded state's map of its extents holds, its
/// share of the persistent map's nodes and its interned location key (`Arc<str>`, board 2272 /
/// TASK-472), plus any `lengths` entry sharing that key (review 494 #3107), or of the nodes a
/// change of a map made of another's copies: what [`Held::bytes`] counts each as. A bound, measured
/// by cladefs's `bench_fork_extent_memory` (107 B/extent at 32,768 extents) and `bucket_cell`'s
/// `checkpoints_hold_states` (261 B/extent worst case at 1 live extent per segment), which fail
/// past it.
pub const ENTRY_BYTES: u64 = 384;

/// The most bytes of the process's heap a run of changes to a map of extents shared with another
/// copies, past [`ENTRY_BYTES`] for each entry changed: a persistent map's change copies the path
/// to the leaf it is in, the leaf (16 entries, their locations' keys copied too) and the cells
/// over it, unless a change before copied them, and, a leaf left too small, its sibling. Changes
/// side by side share one path; scattered, each copies its own: measured 1.9-2.1 KB a change,
/// every 32nd entry of 32,768 changed (`bench_fork_extent_memory`, TASK-453), and bounded at every
/// spacing and size by `tests::changes_bound_what_maps_made_of_others_copy`. What
/// [`Changes::bytes`], and local_cell's count of what its cells' writers change of the maps
/// they share, count each run as.
pub const RUN_BYTES: u64 = 4096;

/// What a map of extents made of another changed of it ([`rebased`]): the entries, removed, added
/// or placed anew, and the runs they make, in order, no entry of the other's it kept between those
/// of a run, each copying a path of the persistent map's nodes ([`RUN_BYTES`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub entries: usize,
    pub runs: usize,
}

impl Changes {
    /// All of a map of `len` entries: made of none, or sharing nothing.
    pub fn all(len: usize) -> Self {
        Self { entries: len, runs: 0 }
    }

    /// The most bytes of the heap they hold: [`ENTRY_BYTES`] an entry, [`RUN_BYTES`] a run.
    pub fn bytes(&self) -> u64 {
        self.entries as u64 * ENTRY_BYTES + self.runs as u64 * RUN_BYTES
    }

    /// What a map of `len` entries made of another with these changes holds of its own: these,
    /// or all of it, if less: its changes copy each of its nodes once at most, the map made then
    /// one sharing nothing.
    pub fn within(self, len: usize) -> Self {
        let all = Self::all(len);
        if self.bytes() > all.bytes() { all } else { self }
    }
}

impl Decoded {
    /// How many states it keeps: a host's forks open from a few bases' newest checkpoints at once.
    const KEEP: usize = 16;

    /// Default byte cap on idle decoded states kept strongly in [`States::states`] (board 11554):
    /// large checkpoints (such as multi-million-extent workspace bases) are still shared across
    /// concurrent open cells via [`States::live`] weak references, but are freed once their last
    /// open cell closes rather than pinning gigabytes in the daemon indefinitely.
    pub const DEFAULT_KEEP_BYTES: u64 = 256 << 20;

    #[cfg(test)]
    fn with_max_bytes(max_bytes: u64) -> Self {
        Self { kept: Mutex::new(States { max_bytes, ..States::default() }) }
    }

    /// Estimated heap bytes of strong entries currently retained in the idle decoded cache.
    pub fn kept_bytes(&self) -> u64 {
        self.kept.lock().unwrap().kept_bytes()
    }

    /// Evicts oldest strong entries from the idle decoded cache until at most `target` bytes
    /// remain, returning the bytes evicted. Open cells still share live states via weak refs.
    pub fn evict_to(&self, target: u64) -> u64 {
        let (before, after, evicted) = {
            let mut kept = self.kept.lock().unwrap();
            let before = kept.kept_bytes();
            let evicted = kept.evict_to(target);
            let after = kept.kept_bytes();
            (before, after, evicted)
        };
        drop(evicted);
        before.saturating_sub(after)
    }

    /// The state the checkpoint at `key` holds, if it kept it, or another holds it still, and its
    /// cached authentication satisfies `reader` for `cell` (board 15054, review 272 #1520).
    fn get(&self, key: &str, cell: CellId, reader: &dyn extent_frame::Keys) -> Option<Arc<State>> {
        let kept = self.kept.lock().unwrap();
        if !kept.live.get(key).is_some_and(|live| live.auth.matches(cell, reader)) {
            return None;
        }
        let held = || kept.live.get(key).and_then(|live| live.state.upgrade());
        kept.states.get(key).cloned().or_else(held)
    }

    /// Keeps `state`, which the checkpoint at `key` holds, just decoded: its extents made of the
    /// most alike of the states others hold still, if one is alike ([`rebased`]). Returns it, or
    /// the one at `key` another decoded meanwhile, if one did. Made holding no lock: one walk of
    /// both.
    fn keep(
        &self,
        key: &str,
        mut state: State,
        cell: CellId,
        reader: &dyn extent_frame::Keys,
        auth: CachedAuth,
    ) -> Arc<State> {
        let cells = cells_of(&state.extents);
        let alike = {
            let kept = self.kept.lock().unwrap();
            let likeness = |live: &Live| -> usize {
                let common = live
                    .cells
                    .iter()
                    .filter_map(|(cell, held)| cells.get(cell).map(|holds| (*holds).min(*held)));
                common.sum()
            };
            // Never rebase onto the entry at `key` itself, which this insert may replace and
            // remove from `kept.live` (review 272 #1523). Prefer same-cell states on equal extent
            // likeness so parent checkpoints share both `extents` and `lengths` instead of rebasing
            // onto a higher-`through` fork whose `lengths` is empty (review 496 #3121).
            (kept.live.iter())
                .filter(|(other_key, _)| other_key.as_str() != key)
                .filter_map(|(_, live)| Some((likeness(live), live.state.upgrade()?)))
                .filter(|(likeness, _)| *likeness > 0)
                .max_by_key(|(likeness, held)| (*likeness, held.cell == state.cell, held.through))
                .map(|(_, held)| held)
        };
        let mut made_of = None;
        if let Some(alike) = alike
            && let Some((extents, extents_changes)) = rebased(&state.extents, &alike.extents)
        {
            state.extents = extents;
            // Rebase `state.lengths` onto `alike.lengths` as well so rebased checkpoints share
            // unchanged segment-length nodes and `Arc<str>` keys instead of retaining an uncharged
            // copy per checkpoint (review 495 #3115, review 496 #3121).
            let (lengths, lengths_changes) = rebased_lengths(&state.lengths, &alike.lengths);
            state.lengths = lengths;
            made_of = Some(Rebased {
                base: Arc::downgrade(&alike),
                extents: extents_changes,
                lengths: lengths_changes,
            });
        }
        let (state, replaced, evicted) = {
            let mut kept = self.kept.lock().unwrap();
            if let Some(live) = kept.live.get(key)
                && let Some(held) = live.state.upgrade()
                && live.auth.matches(cell, reader)
            {
                return held;
            }
            let state = Arc::new(state);
            kept.live.retain(|_, live| live.state.strong_count() > 0);
            let live = Live { state: Arc::downgrade(&state), cells, made_of, auth };
            kept.live.insert(key.to_owned(), live);
            let replaced = kept.states.insert(key.to_owned(), state.clone());
            if replaced.is_none() {
                kept.order.push_back(key.to_owned());
            }
            let max_bytes = kept.max_bytes;
            let evicted = kept.evict_to(max_bytes);
            (state, replaced, evicted)
        };
        drop(replaced);
        drop(evicted);
        state
    }

    /// What the states it keeps, and those others hold still, hold ([`Held`]): each map once,
    /// however many share it; of a state made of another held still, what it changed of it
    /// ([`Changes::within`] the map), counted with that one; of the others, made of none or of one
    /// no one holds any more, which they hold the rest of, all of it. And it lets go of what it
    /// knew of those no one holds, as each decoding does: their keys and weak references.
    pub fn held(&self) -> Held {
        let mut kept = self.kept.lock().unwrap();
        kept.live.retain(|_, live| live.state.strong_count() > 0);
        // Only discount a `made_of` base if that base is itself accounted for in `kept.live`
        // (so replacing a keyless entry never hides live extent memory, review 272 #1523).
        let live_states: Vec<(Arc<State>, Option<Rebased>)> = kept
            .live
            .values()
            .filter_map(|live| Some((live.state.upgrade()?, live.made_of.clone())))
            .collect();
        let live_ptrs: std::collections::HashSet<*const State> =
            live_states.iter().map(|(s, _)| Arc::as_ptr(s)).collect();
        let items = live_states.iter().map(|(state, made_of)| {
            let active = made_of.as_ref().filter(|rebased| {
                rebased.base.strong_count() > 0 && live_ptrs.contains(&rebased.base.as_ptr())
            });
            (state, active)
        });
        account_held(items)
    }
}

/// How many of `extents` each cell has, by its ID.
fn cells_of(extents: &Extents) -> BTreeMap<u64, usize> {
    let mut cells = BTreeMap::new();
    for extent in extents.keys() {
        *cells.entry(extent.cell).or_default() += 1;
    }
    cells
}

/// cladefs: `fresh`, a state's extents just decoded, made of `alike`'s, another's of its cell, as
/// persistent maps make one of another: `alike`'s changed where `fresh` differs from it, sharing
/// with it the rest, with what it changed ([`Changes`], TASK-453). None if it changes as many as
/// half of them, which share little. One walk of both in order, their keys the extents'.
fn rebased(fresh: &Extents, alike: &Extents) -> Option<(Extents, Changes)> {
    use std::cmp::Ordering;
    let most = fresh.len() / 2;
    let mut made = alike.clone();
    let mut changes = Changes::default();
    // Whether the last entry walked was a change: one after it is of its run.
    let mut changing = false;
    let (mut old, mut new) = (alike.iter().peekable(), fresh.iter().peekable());
    loop {
        let order = match (old.peek(), new.peek()) {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some((was, _)), Some((is, _))) => was.cmp(is),
        };
        match order {
            Ordering::Less => {
                let (extent, _) = old.next().unwrap();
                made.remove(extent);
            }
            Ordering::Greater => {
                let (extent, location) = new.next().unwrap();
                made.insert(*extent, location.clone());
            }
            Ordering::Equal => {
                let ((_, was), (extent, is)) = (old.next().unwrap(), new.next().unwrap());
                if was == is {
                    changing = false;
                    continue;
                }
                made.insert(*extent, is.clone());
            }
        }
        changes.runs += usize::from(!changing);
        changing = true;
        changes.entries += 1;
        if changes.entries > most {
            return None;
        }
    }
    Some((made, changes))
}

/// Rebuilds `fresh` by applying only the differences from `alike` onto a clone of `alike`, so
/// unchanged segment-length entries share both `imbl::OrdMap` nodes and `Arc<str>` keys with
/// `alike` (review 495 #3115, review 496 #3121).
fn rebased_lengths(fresh: &Lengths, alike: &Lengths) -> (Lengths, Changes) {
    use std::cmp::Ordering;
    if fresh.is_empty() {
        return (Lengths::new(), Changes::default());
    }
    let all = Changes::all(fresh.len());
    if alike.is_empty() {
        return (fresh.clone(), all);
    }
    let most = fresh.len() / 2;
    let mut made = alike.clone();
    let mut changes = Changes::default();
    let mut changing = false;
    let (mut old, mut new) = (alike.iter().peekable(), fresh.iter().peekable());
    loop {
        let order = match (old.peek(), new.peek()) {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some((was, _)), Some((is, _))) => was.cmp(is),
        };
        match order {
            Ordering::Less => {
                let (key, _) = old.next().unwrap();
                made.remove(key);
            }
            Ordering::Greater => {
                let (key, &len) = new.next().unwrap();
                made.insert(Arc::clone(key), len);
            }
            Ordering::Equal => {
                let ((_, &was), (key, &is)) = (old.next().unwrap(), new.next().unwrap());
                if was == is {
                    changing = false;
                    continue;
                }
                made.insert(Arc::clone(key), is);
            }
        }
        changes.runs += usize::from(!changing);
        changing = true;
        changes.entries += 1;
        if changes.entries > most {
            return (fresh.clone(), all);
        }
    }
    (made, changes.within(fresh.len()))
}

/// The state of the cell `before` recovered, forked from `origin`, recovered on from it to what
/// `head` names, a head its reader holds or read since: the segments it names from `before`'s end
/// applied to its state, rather than its state read anew. As recovering anew would find; but if
/// the head names a checkpoint as of `before`'s end or later, which may cover segments gone, it
/// recovers anew.
/// cladefs: read holding `ring` (TASK-411.3).
pub async fn recover_on(
    bucket: &impl Bucket,
    origin: Option<Origin>,
    before: Recovered,
    head: Option<Head>,
    ring: &Ring,
) -> Result<Recovered, Error> {
    recover_on_with(bucket, origin, before, head, ring, &Footers::new()).await
}

/// cladefs: [`recover_on`], the footers of `known` read already.
pub async fn recover_on_with(
    bucket: &impl Bucket,
    origin: Option<Origin>,
    before: Recovered,
    head: Option<Head>,
    ring: &Ring,
    known: &Footers,
) -> Result<Recovered, Error> {
    let Recovered { state, head: was, touched, layer, freed } = before;
    let cell = state.cell;
    let anew = |head| recover_from_with(bucket, cell, origin, head, ring, known);
    // cladefs: what `before` named a prefix of what `head` names, or recovered anew: a view walked
    // past its newest state's end (doc-33) may have counted segments a take since froze out,
    // which `head` names not, or names another epoch's (board 16447).
    if was.as_ref().is_some_and(|was| head.as_ref().is_none_or(|head| !names_prefix(was, head))) {
        return anew(head).await;
    }
    let from = was.as_ref().map_or(0, |was| was.end);
    // A checkpoint since, covering what it would follow on from: the collector, going by it, may
    // have deleted those segments, and it recovers anew.
    if head.as_ref().and_then(|head| head.checkpoint).is_some_and(|(segment, _)| segment >= from) {
        return anew(head).await;
    }
    let mut recovered =
        Recovered { state: Layered::of(state), head: head.clone(), touched, layer, freed };
    match follow((bucket, ring), &mut recovered, from, known).await {
        Ok(()) => Ok(recovered.flatten()),
        Err(Attempt::Restart) => anew(head).await,
        Err(Attempt::Failed(error)) => Err(error),
    }
}

/// cladefs: whether the segments `was` names are named by `head` too, each of the same epoch's:
/// its end not past `head`'s, each of its runs' first segments and its last of their epochs as
/// `head` says (board 16447).
///
/// And keyed alike: an epoch moved since to its own path changes the keys of what `was` named
/// (doc-33, Keys; review 728).
fn names_prefix(was: &Head, head: &Head) -> bool {
    let last = was.end.checked_sub(1);
    (was.paths, was.origin_paths) == (head.paths, head.origin_paths)
        && was.end <= head.end
        && was
            .runs
            .iter()
            .all(|&(from, epoch)| from >= was.end || head.epoch_of(from) == Some(epoch))
        && last.is_none_or(|last| head.epoch_of(last) == was.epoch_of(last))
}

/// The state `head`, `cell`'s, forked from `origin`, names: its checkpoint, or its origin's
/// state, then its segments after. Something it names gone, it starts again if the head changed.
async fn attempt<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    origin: Option<Origin>,
    head: Option<Head>,
    known: &Footers,
) -> Result<Recovered<Layers>, Attempt> {
    let bucket = checkpoints.bucket;
    let mut touched = BTreeSet::new();
    let checkpoint = head.as_ref().and_then(|head| head.checkpoint(cell));
    let paths = head.as_ref().map_or(layout::Paths::FLAT, |head| head.paths);
    let mut layer = None;
    let state = match checkpoint {
        Some(key) => {
            let Some(state) = checkpoints.read_key(&key, cell, paths).await? else {
                return Err(moved(bucket, cell, head.as_ref()).await);
            };
            touched.insert(key.clone());
            if state.through.is_none() {
                return Err(Attempt::Failed(Error::Corrupt(key)));
            }
            let of = Layered::of(State::clone(&state));
            layer = Some(state);
            of
        }
        None => match origin {
            None => Layered::of(State::new(cell)),
            Some(origin) => {
                let paths = head.as_ref().and_then(|head| head.origin_paths);
                let at = state_of_origin(checkpoints, (origin, paths), cell, &mut touched).await;
                match at {
                    Ok(at) => {
                        layer = Some(at.clone());
                        Layered::inheriting(at, cell)
                    }
                    // A checkpoint of its own since, which the collector going by may have let
                    // what it inherits go for: the head changed (TASK-177).
                    Err(Attempt::Failed(Error::Lost(lost))) => {
                        return Err(match moved(bucket, cell, head.as_ref()).await {
                            Attempt::Restart => Attempt::Restart,
                            Attempt::Failed(_) => Attempt::Failed(Error::Lost(lost)),
                        });
                    }
                    Err(failed) => return Err(failed),
                }
            }
        },
    };
    let from = match state.through {
        None => 0,
        Some(segment) => segment.checked_add(1).ok_or_else(|| {
            Attempt::Failed(Error::Corrupt(format!("{cell}: checkpoint through segment overflow")))
        })?,
    };
    let mut recovered = Recovered { state, head, touched, layer, freed: None };
    follow((bucket, checkpoints.keys), &mut recovered, from, known).await?;
    Ok(recovered)
}

/// `recovered`, the segments its head names from `from` on applied, read by their tails,
/// [`AT_ONCE`] at most at once, holding `keys`, but those whose footers `known` holds. One gone,
/// the head is read again: changed, a checkpoint newer may cover it, and the recovery starts
/// again; else what it names is lost.
async fn follow<B: Bucket>(
    (bucket, keys): (&B, &Ring),
    recovered: &mut Recovered<Layers>,
    from: u64,
    known: &Footers,
) -> Result<(), Attempt> {
    let Recovered { state, head, touched, freed, .. } = recovered;
    let Some(named) = head.as_ref() else { return Ok(()) };
    let (cell, paths) = (state.cell, named.paths);
    let mut footers = futures::stream::iter(named.segments(from))
        .map(|(segment, epoch)| async move {
            let key = paths.segment(cell, segment, epoch);
            let footer = match known.get(&key) {
                Some(footer) => Some(footer.clone()),
                None => segment_footer((bucket, keys), cell, (segment, epoch), paths).await?,
            };
            Ok::<_, Error>((key, footer))
        })
        .buffered(AT_ONCE);
    while let Some((key, footer)) = footers.try_next().await? {
        let Some((footer, len)) = footer else {
            drop(footers);
            return Err(moved(bucket, cell, head.as_ref()).await);
        };
        if !footer.contents.frees.is_empty() {
            *freed = (*freed).max(Some(footer.segment));
        }
        state.apply(&footer, len, paths);
        touched.insert(key);
    }
    Ok(())
}

/// What a recovery of `cell` from `head` that found something it names gone does: start again
/// if the head changed since, which a checkpoint newer may have; fail as lost otherwise.
async fn moved(bucket: &impl Bucket, cell: CellId, head: Option<&Head>) -> Attempt {
    match head::get(bucket, cell).await {
        Err(error) => Attempt::Failed(error),
        Ok(now) if !head::unchanged(now.as_ref(), head) => Attempt::Restart,
        Ok(_) => Attempt::Failed(Error::Lost(format!("cell {cell}: what its head names"))),
    }
}

/// The footer of segment `seq` of `cell` by the writer of `epoch`, if it is there, and the length
/// of its data, as its trailer says: read by its object's tail, a ranged read of its last bytes,
/// which hold them ([`object::tail`]), not by the segment whole. cladefs: checked against its MAC
/// if `keys` hold its key (TASK-411.3); in the clear, corrupt (TASK-411.28).
pub(crate) async fn segment_footer(
    (bucket, keys): (&impl Bucket, &Ring),
    cell: CellId,
    (segment, epoch): (u64, u64),
    paths: layout::Paths,
) -> Result<Option<(Footer, u64)>, Error> {
    let key = paths.segment(cell, segment, epoch);
    let Some(tail) = object::tail(bucket, &key).await? else { return Ok(None) };
    if !keys.is_empty() {
        tail.open(&keys.of(cell.id))?;
    }
    let footer = placed(&key, layout::decode_segment_footer(tail.footer())?, cell, segment, epoch)?;
    footer
        .validate_runs_within(tail.parts.frame.data_len)
        .map_err(|err| Error::Corrupt(format!("{key}: {err}")))?;
    Ok(Some((footer, tail.parts.frame.data_len)))
}

/// `footer`, that of the object at `key`, which holds segment `segment` of `cell` by the writer
/// of `epoch`, if it says so.
fn placed(
    key: &str,
    footer: Footer,
    cell: CellId,
    segment: u64,
    epoch: u64,
) -> Result<Footer, Error> {
    if footer.cell != cell || footer.segment != segment || footer.epoch != epoch {
        return Err(Error::Corrupt(format!(
            "{key} holds segment {} of {} by epoch {}",
            base32_id::Short(footer.segment),
            footer.cell,
            base32_id::Short(footer.epoch)
        )));
    }
    Ok(footer)
}

/// The state checkpoint `key` of `cell`, whose object holds `bytes`, holds: cladefs: read holding
/// `keys` (TASK-411.3), returning also the signing key ID (if encrypted) and verifying placement
/// (`state.cell == cell` and `state.through == Some(segment)`) (review 272 #1520, #1525).
fn checkpoint(
    key: &str,
    bytes: &[u8],
    cell: CellId,
    keys: &Ring,
    paths: layout::Paths,
) -> Result<(State, extent_frame::KeyId), Error> {
    let (state, auth_key) =
        crate::checkpoint::decode_under_with_key(bytes, &keys.of(cell.id), paths)?;
    if state.cell != cell {
        return Err(Error::Corrupt(format!("{key} holds a checkpoint of {}", state.cell)));
    }
    if let layout::Kind::Checkpoint { segment, .. } = layout::kind(key)
        && state.through != Some(segment)
    {
        return Err(Error::Corrupt(format!(
            "{key} holds a checkpoint through {:?}, not segment {}",
            state.through,
            base32_id::Short(segment)
        )));
    }
    Ok((state, auth_key))
}

/// The newest of `cell`'s checkpoints `listed` as of its segment `at` or before that is valid for
/// `head`'s acknowledged run covering that segment (`epoch >= head.epoch_of(segment)`, which also
/// excludes `segment >= head.end`): by number, then by its writer's epoch (board 15052).
fn newest_to<'a>(listed: &'a [Meta], head: &Head, at: u64) -> Option<&'a Meta> {
    listed
        .iter()
        .filter_map(|meta| match layout::kind(&meta.key) {
            layout::Kind::Checkpoint { segment, epoch, .. }
                if segment <= at && head.epoch_of(segment).is_some_and(|e| epoch >= e) =>
            {
                Some(((segment, epoch), meta))
            }
            _ => None,
        })
        .max_by_key(|(place, _)| *place)
        .map(|(_, meta)| meta)
}

/// cladefs: recovers the state of `origin` for a child `from`: when crossing cells
/// (`origin.parent != from`), GETs `checkpoint(origin.parent, origin.at, origin.epoch)` directly
/// without touching `origin.parent`'s head (board 6017).
///
/// cladefs: at the keys `paths`, those its child's record says its parent's epochs have
/// ([`at_origin`]).
async fn state_of_origin<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    (origin, paths): (Origin, Option<layout::Paths>),
    from: CellId,
    touched: &mut BTreeSet<String>,
) -> Result<Arc<State>, Attempt> {
    // A head naming its own cell as its origin is corrupt; never recurse into `state_at`
    // (board 14525).
    if origin.parent == from {
        return Err(own_origin(from));
    }
    let read =
        |key: String, paths| async move { checkpoints.read_key(&key, origin.parent, paths).await };
    match at_origin(checkpoints.bucket, origin, paths, read).await? {
        (key, Some(state)) if state.through != Some(origin.at) => {
            Err(Attempt::Failed(Error::Corrupt(format!("{key} holds another state"))))
        }
        (key, Some(state)) => {
            touched.insert(key);
            Ok(state)
        }
        (key, None) => Err(Attempt::Failed(Error::Lost(key))),
    }
}

/// cladefs: the key of the checkpoint of `origin`'s version, and what `read` finds there (doc-33,
/// Keys; hotbed question 694): at the keys `paths`, those its child's record says its parent's
/// epochs have; none known (a child of 38, its parent's bucket maybe gated apart), at format 38's
/// flat key, then at the version's epoch's own path. Read with no read of the parent's bucket, so
/// that a child of a version mirrored here opens with nothing of it. Finding nothing, its parent's
/// record read again, whose `paths_from` an offline move of the version's epoch may have lowered
/// since the fork (board 16396), and the key it gives read, if not tried yet. A parent of no
/// record leaves the first key: nothing else names one. A miss at the first of two keys tried,
/// its version mirrored here, is read on from its parent's bucket (board 16424).
async fn at_origin<T, Read, Found>(
    bucket: &impl Bucket,
    origin: Origin,
    paths: Option<layout::Paths>,
    read: Read,
) -> Result<(String, Option<T>), Error>
where
    Read: Fn(String, layout::Paths) -> Found,
    Found: std::future::Future<Output = Result<Option<T>, Error>>,
{
    let key_at = |paths: layout::Paths| paths.checkpoint(origin.parent, origin.at, origin.epoch);
    let tried = match paths {
        Some(paths) => vec![paths],
        None => vec![layout::Paths::FLAT, layout::Paths { from: origin.epoch }],
    };
    for &paths in &tried {
        if let Some(found) = read(key_at(paths), paths).await? {
            return Ok((key_at(paths), Some(found)));
        }
    }
    let first = key_at(paths.unwrap_or(layout::Paths::FLAT));
    match crate::head::paths(bucket, origin.parent).await {
        Ok(now) if tried.iter().all(|&paths| key_at(paths) != key_at(now)) => {
            let found = read(key_at(now), now).await?;
            Ok((key_at(now), found))
        }
        // Its record naming a key tried, or gone: the first key, not there.
        Ok(_) | Err(Error::Lost(_)) => Ok((first, None)),
        Err(error) => Err(error),
    }
}

/// The state of `cell` as of the end of its segment `at`, which its head names: its newest
/// checkpoint up to there, or its origin's state, then the segments its head names up to there. A
/// checkpoint at `at` itself is the state, as read, which the forks made there share.
///
/// cladefs: `kept`, an origin's state a pass keeps ([`recover_at`]), checks the checkpoint at `at`'s
/// exact key first and uses the pass's listing of the cell ([`Checkpoints::listed`]).
#[cfg(feature = "full")]
fn state_at<'a, B: Bucket>(
    checkpoints: &'a Checkpoints<'_, B>,
    cell: CellId,
    at: u64,
    touched: &'a mut BTreeSet<String>,
    kept: bool,
) -> BucketFuture<'a, Result<Arc<State>, Attempt>> {
    Box::pin(async move {
        state_at_with_head(checkpoints, cell, at, touched, kept, kept, None)
            .await
            .map(|(state, _)| state)
    })
}

fn state_at_with_head<'a, B: Bucket>(
    checkpoints: &'a Checkpoints<'_, B>,
    cell: CellId,
    at: u64,
    touched: &'a mut BTreeSet<String>,
    kept: bool,
    try_exact_checkpoint: bool,
    initial_head: Option<&'a Head>,
) -> BucketFuture<'a, Result<(Arc<State>, bool), Attempt>> {
    Box::pin(async move {
        let bucket = checkpoints.bucket;
        let fetched;
        let head = match initial_head {
            Some(head) => head,
            None => {
                // cladefs: no head, no segment named, whatever is kept (board 8543): the cell
                // removed, or being removed, its checkpoints listed still.
                let view = crate::states::view_to(bucket, cell, at, checkpoints.keys).await?;
                let Some(head) = view else {
                    return Err(Attempt::Failed(Error::Lost(layout::head(cell))));
                };
                fetched = head;
                &fetched
            }
        };
        let exact_key = if kept || try_exact_checkpoint {
            let Some(epoch) = head.epoch_of(at) else {
                return Err(Attempt::Failed(Error::Lost(format!(
                    "segment {at} of {cell}",
                    at = base32_id::Short(at)
                ))));
            };
            let key = head.paths.checkpoint(cell, at, epoch);
            match checkpoints.read_key(&key, cell, head.paths).await? {
                Some(state) if state.through != Some(at) => {
                    let corrupt = Error::Corrupt(format!("{key} holds another state"));
                    return Err(Attempt::Failed(corrupt));
                }
                Some(state) => {
                    touched.insert(key);
                    return Ok((state, true));
                }
                None => Some(key),
            }
        } else {
            None
        };
        let listed = checkpoints.list(cell, head.paths, kept.then_some(at)).await?;
        let state =
            walk(checkpoints, cell, head, newest_to(&listed, head, at), at, touched).await?;
        let exact_checkpoint =
            exact_key.is_some_and(|key| touched.len() == 1 && touched.contains(&key));
        Ok((state, exact_checkpoint))
    })
}

/// cladefs: the state of `cell` as of its segment `at`: from `start`, the newest checkpoint up to
/// it, or, with none, its origin's state, then the segments `head` names up to it ([`state_at`]).
async fn walk<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    head: &Head,
    start: Option<&Meta>,
    at: u64,
    touched: &mut BTreeSet<String>,
) -> Result<Arc<State>, Attempt> {
    let bucket = checkpoints.bucket;
    let mut state = match start {
        Some(meta) => {
            let Some(state) = checkpoints.read(meta, cell, head.paths).await? else {
                return Err(Attempt::Restart);
            };
            touched.insert(meta.key.clone());
            // At the checkpoint itself: the state, as read, which the forks made there share.
            if state.through == Some(at) {
                return Ok(state);
            }
            Layered::of(Arc::unwrap_or_clone(state))
        }
        None => {
            touched.insert(layout::head(cell));
            let inherited = match head.origin() {
                None => Ok(None),
                Some(origin) => {
                    let origin = (origin, head.origin_paths);
                    state_of_origin(checkpoints, origin, cell, touched).await.map(Some)
                }
            };
            match inherited {
                Ok(None) => Layered::of(State::new(cell)),
                Ok(Some(inherited)) => Layered::inheriting(inherited, cell),
                Err(failed) => return Err(unless_checkpointed(bucket, cell, at, failed).await),
            }
        }
    };
    let from = match state.through {
        None => 0,
        Some(segment) => segment.checked_add(1).ok_or_else(|| {
            Attempt::Failed(Error::Corrupt(format!("{cell}: checkpoint through segment overflow")))
        })?,
    };
    let paths = head.paths;
    let mut footers =
        futures::stream::iter(head.segments(from).take_while(|&(segment, _)| segment <= at))
            .map(|(segment, epoch)| async move {
                let key = paths.segment(cell, segment, epoch);
                Ok::<_, Error>((
                    key,
                    segment_footer((bucket, checkpoints.keys), cell, (segment, epoch), paths)
                        .await?,
                ))
            })
            .buffered(AT_ONCE);
    while let Some((key, footer)) = footers.try_next().await? {
        // A segment the head names goes only once a checkpoint covers it.
        let Some((footer, len)) = footer else { return Err(Attempt::Restart) };
        state.apply(&footer, len, paths);
        touched.insert(key);
    }
    drop(footers);
    // As of `at`; or, the head naming no segment that far, as of its end, as [`state_at`] has it.
    Ok(Arc::new(state.placed(Layered::flatten)))
}

/// cladefs: makes sure `cell` has a checkpoint as of its segment `at`, which its head names: the
/// state a fork made there to another cell inherits, which the fork's recovery reads by its key
/// alone, so that a pass over the fork's cell lists nothing of `cell`'s ([`state_at`],
/// TASK-395.4). Written, create-only, at the key of the epoch of that segment's writer, by
/// whoever records such a fork, before its reference and its record
/// ([`crate::lifecycle::record_fork`]), from the newest checkpoint up to there and the segments
/// after: the state any reader finds there, its extents named where they were sealed, never
/// further along their moves than a reader names them. One there stands, any writer's (TASK-407.6).
/// [`Error::Lost`] if the state there is gone: no reader recovers a fork from there either.
///
/// cladefs: authenticated under the DEK `keys` give, `cell`'s, if its objects are encrypted, as
/// its writers' checkpoints are: a fork's child reading it holding `cell`'s keys refuses one in
/// the clear (TASK-411.4). Asked for only if it is to be written.
#[cfg(feature = "full")]
pub async fn checkpoint_at(
    bucket: &impl Bucket,
    cell: CellId,
    at: u64,
    keys: crate::keys::Parents<'_>,
) -> Result<(), Error> {
    checkpoint_at_with(bucket, cell, at, keys, None, None).await
}

/// Like [`checkpoint_at`], reusing an already-fetched `known_head` and/or already-authenticated
/// `known_state` (at `state.through == Some(at)`), and probing the exact checkpoint key via
/// `bucket::head` instead of listing all checkpoints of `cell` (board 15702).
#[cfg(feature = "full")]
pub(crate) async fn checkpoint_at_with(
    bucket: &impl Bucket,
    cell: CellId,
    at: u64,
    keys: crate::keys::Parents<'_>,
    known_head: Option<&Head>,
    known_state: Option<&Arc<State>>,
) -> Result<(), Error> {
    let fetched;
    let head = match known_head {
        Some(head) => head,
        None => {
            let Some(head) = crate::states::view_to(bucket, cell, at, &Ring::keyless()).await?
            else {
                return Err(Error::Lost(format!(
                    "segment {at} of {cell}",
                    at = base32_id::Short(at)
                )));
            };
            fetched = head;
            &fetched
        }
    };
    let Some(epoch) = head.epoch_of(at) else {
        return Err(Error::Lost(format!("segment {at} of {cell}", at = base32_id::Short(at))));
    };
    let key = head.paths.checkpoint(cell, at, epoch);
    if bucket::head(bucket, &key).await?.is_some() {
        return Ok(());
    }
    let keys = keys.ring(bucket, cell).await?;
    let state = match known_state.filter(|state| state.cell == cell && state.through == Some(at)) {
        Some(state) => Arc::clone(state),
        None => {
            let checkpoints = Checkpoints::new(bucket, 0).holding(&keys);
            let mut recovered = None;
            for attempt in 0..RESTARTS {
                let initial_head = (attempt == 0).then_some(head);
                match state_at_with_head(
                    &checkpoints,
                    cell,
                    at,
                    &mut BTreeSet::new(),
                    false,
                    false,
                    initial_head,
                )
                .await
                {
                    Ok((state, _)) => {
                        recovered = Some(state);
                        break;
                    }
                    Err(Attempt::Restart) => {}
                    Err(Attempt::Failed(error)) => return Err(error),
                }
            }
            recovered.ok_or_else(|| {
                Error::Lost(format!(
                    "cell {cell} at {at}: what its recovery starts from keeps going",
                    at = base32_id::Short(at)
                ))
            })?
        }
    };
    // cladefs: refused, not a panic, for a ring its tenant's keys were forgotten from
    // meanwhile, revoked in place (board 14744).
    let encrypting = keys.try_encrypting()?;
    debug_assert_eq!(encrypting.1.cell, cell.id);
    let format = layout::format_for_storage(bucket.storage_for(cell).await?);
    let (checkpoint, _) = crate::checkpoint::encode_kept_as(&state, encrypting, format);
    bucket::create(bucket, &key, checkpoint).await?;
    Ok(())
}

/// What `failed` gives, a recovery of `cell` that found no checkpoint of it up to its segment
/// `at` and went to what it inherited instead: one that found that lost starts again if a
/// checkpoint of the cell up to there has come since, which the collector, going by it, may have
/// let what it found lost go for: the record of a parent deleted, which no other recovery reads
/// (doc-7, Checkpoints; TASK-177).
async fn unless_checkpointed(
    bucket: &impl Bucket,
    cell: CellId,
    at: u64,
    failed: Attempt,
) -> Attempt {
    if !matches!(failed, Attempt::Failed(Error::Lost(_))) {
        return failed;
    }
    let Some(head) = (match head::get(bucket, cell).await {
        Ok(head) => head,
        Err(error) => return Attempt::Failed(error),
    }) else {
        return failed;
    };
    let listed = match crate::epochs::checkpoints(bucket, cell, head.paths).await {
        Ok(listed) => listed,
        Err(refused) => return Attempt::Failed(refused.into()),
    };
    if newest_to(&listed, &head, at).is_some() { Attempt::Restart } else { failed }
}

/// cladefs: what the collector needs of a live cell's recovery (doc-7, A pass over a cell): its
/// head, the objects read to recover it, and the keys of the objects holding its extents; never the
/// map of its extents ([`State::extents`]), which a checkpoint of millions decodes to hundreds of
/// MiB. Keys-only recovery, the collector's only one, natively and in the Cloudflare Worker
/// (`gc_wasm`, whose isolate has 128 MiB): [`recover_keys`], [`keys_at`].
pub(crate) struct RecoveredKeys {
    pub head: Option<Head>,
    pub touched: BTreeSet<String>,
    pub named: FxHashSet<String>,
}

impl RecoveredKeys {
    pub fn end(&self) -> u64 {
        self.head.as_ref().map_or(0, |head| head.end)
    }

    pub fn checkpoint(&self) -> Option<(u64, u64)> {
        self.head.as_ref().and_then(|head| head.checkpoint)
    }

    /// The epoch whose segments past its end the cell may yet name: its head's; cladefs: of a
    /// record of 39, the one opened, its newest state's (doc-33, the spec's `CollectView`), the
    /// record's own but where a take is mid-way, which a pass acts on only by a rule turned off.
    pub fn epoch(&self) -> u64 {
        self.head.as_ref().map_or(0, |head| match head.of_states() {
            true => head.opened_epoch().unwrap_or(head.epoch),
            false => head.epoch,
        })
    }
}

/// Compact set of extent IDs shadowed by segments after a base checkpoint: splits extents owned by
/// the replayed cell (`u64` sequence alone, 9 B/slot) from foreign/inherited cell extents
/// (`ExtentId`, 17 B/slot) to keep keys-only collector memory well within the 128 MiB Worker
/// isolate budget (board 14553).
struct Shadowed {
    cell: u64,
    local: FxHashSet<u64>,
    other: FxHashSet<ExtentId>,
}

impl Shadowed {
    fn new(cell: u64) -> Self {
        Self { cell, local: FxHashSet::default(), other: FxHashSet::default() }
    }

    fn is_empty(&self) -> bool {
        self.local.is_empty() && self.other.is_empty()
    }

    fn insert(&mut self, extent: ExtentId) {
        if extent.cell == self.cell {
            self.local.insert(extent.sequence);
        } else {
            self.other.insert(extent);
        }
    }

    fn contains(&self, extent: &ExtentId) -> bool {
        if extent.cell == self.cell {
            self.local.contains(&extent.sequence)
        } else {
            self.other.contains(extent)
        }
    }
}

/// What keys-only recovery keeps of the segments it applies after its base checkpoint, the
/// [`Places`] of its [`State`]: a refcounted interned `u32` key ID for each extent they seal,
/// reclaimed immediately when its last referencing extent is freed or overwritten (avoiding both
/// a heap-allocated `String` per extent and unbounded retention of freed own-object keys in
/// memory-constrained collectors such as Cloudflare Workers isolates; board 14553, review 437
/// #2767); and, if `track_shadowed`, every extent they seal or free, whose place in the base
/// checkpoint is then no longer the cell's.
struct KeyReplay {
    cell: u64,
    /// Interned key slots: `Some((key, refcount))` while at least one live extent in `own_local` or
    /// `own_other` references the key; `None` once reclaimed into `free_ids`.
    keys: Vec<Option<(Arc<str>, u32)>>,
    free_ids: Vec<u32>,
    key_ids: FxHashMap<Arc<str>, u32>,
    last_key: Option<u32>,
    /// Extents whose `extent.cell == self.cell`, keyed by `sequence` (`(u64, u32)` = 16 B vs 24 B
    /// for `(ExtentId, u32)`).
    own_local: FxHashMap<u64, u32>,
    /// Relocated inherited extents whose `extent.cell != self.cell`.
    own_other: FxHashMap<ExtentId, u32>,
    shadowed: Shadowed,
    track_shadowed: bool,
}

impl KeyReplay {
    fn new(cell: CellId, track_shadowed: bool) -> Self {
        Self {
            cell: cell.id,
            keys: Vec::new(),
            free_ids: Vec::new(),
            key_ids: FxHashMap::default(),
            last_key: None,
            own_local: FxHashMap::default(),
            own_other: FxHashMap::default(),
            shadowed: Shadowed::new(cell.id),
            track_shadowed,
        }
    }

    /// Interns `key` into a compact `u32` ID with an initial reference count of `0` (callers must
    /// immediately retain via [`Self::insert_extent`]). Fast-paths the most recently interned key
    /// so repeated extents from the same segment avoid hashing and allocation.
    fn intern(&mut self, key: &str) -> u32 {
        if let Some(last) = self.last_key
            && let Some((existing, _)) = self.keys.get(last as usize).and_then(Option::as_ref)
            && existing.as_ref() == key
        {
            return last;
        }
        if let Some(&id) = self.key_ids.get(key) {
            self.last_key = Some(id);
            return id;
        }
        let interned: Arc<str> = Arc::from(key);
        let id = if let Some(reused) = self.free_ids.pop() {
            self.keys[reused as usize] = Some((Arc::clone(&interned), 0));
            reused
        } else {
            let id =
                u32::try_from(self.keys.len()).expect("more than u32::MAX distinct keys in replay");
            self.keys.push(Some((Arc::clone(&interned), 0)));
            id
        };
        self.key_ids.insert(interned, id);
        self.last_key = Some(id);
        id
    }

    fn insert_extent(&mut self, extent: ExtentId, id: u32) {
        if let Some((_, count)) = self.keys[id as usize].as_mut() {
            *count = count.checked_add(1).expect("more than u32::MAX extents sharing one key");
        }
        let prev = if extent.cell == self.cell {
            self.own_local.insert(extent.sequence, id)
        } else {
            self.own_other.insert(extent, id)
        };
        if let Some(prev) = prev {
            self.release_key(prev);
        }
    }

    fn release_key(&mut self, id: u32) {
        let Some((key, count)) = self.keys[id as usize].as_mut() else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            let dead = Arc::clone(key);
            self.keys[id as usize] = None;
            self.key_ids.remove(&dead);
            if self.last_key == Some(id) {
                self.last_key = None;
            }
            self.free_ids.push(id);
        }
    }

    /// Adds the distinct object keys of currently live extents to `named` in O(live distinct keys)
    /// without probing `named` per extent (board 14553, hotbed review 184).
    fn extend_named(&self, named: &mut FxHashSet<String>) {
        for (key, _) in self.keys.iter().flatten() {
            if !named.contains(key.as_ref()) {
                named.insert(key.to_string());
            }
        }
    }

    /// Emits all currently live keys into `named`, drops the replay maps and interner immediately,
    /// and returns `shadowed` so checkpoint decoding does not retain the completed replay tables
    /// in memory at peak (board 14553, review 437 #2768).
    fn into_named_and_shadowed(self, named: &mut FxHashSet<String>) -> Shadowed {
        self.extend_named(named);
        self.shadowed
    }

    /// Consumes `self`, dropping `own_local`, `own_other`, `keys`, and `key_ids` immediately
    /// before returning `shadowed` (review 437 #2768).
    fn into_shadowed(self) -> Shadowed {
        self.shadowed
    }
}

impl Places for KeyReplay {
    const TRACK_METADATA: bool = false;

    fn seal(&mut self, extent: ExtentId, (Seal::Run(location) | Seal::Own(location)): Seal) {
        if self.track_shadowed {
            self.shadowed.insert(extent);
        }
        let id = self.intern(&location.key);
        self.insert_extent(extent, id);
    }

    fn seal_segment(&mut self, key: &Arc<str>, extents: &[(ExtentId, u64, u64)]) {
        if extents.is_empty() {
            return;
        }
        let id = self.intern(key);
        for &(extent, _, _) in extents {
            if self.track_shadowed {
                self.shadowed.insert(extent);
            }
            self.insert_extent(extent, id);
        }
    }

    fn free(&mut self, extent: ExtentId) {
        if self.track_shadowed {
            self.shadowed.insert(extent);
        }
        let prev = if extent.cell == self.cell {
            self.own_local.remove(&extent.sequence)
        } else {
            self.own_other.remove(&extent)
        };
        if let Some(prev) = prev {
            self.release_key(prev);
        }
    }
}

/// cladefs: what keys-only recovery refuses, where the full one would recurse without bound
/// (board 14525): a cell whose head names the cell itself as its origin, with no checkpoint of its
/// own up to where it needs one. No writer makes such a head since forks are of versions alone, into
/// other cells (2026-11-18): a crafted or corrupt one.
fn own_origin(cell: CellId) -> Attempt {
    Attempt::Failed(Error::Corrupt(format!("{cell}'s head names the cell itself as its origin")))
}

/// Reads only a checkpoint's tail (`object::tail`) and decodes its `TableFooter` and extent-less
/// `State`, verifying `state.cell == cell` and `state.through == Some(segment)` (review 272
/// #1525).
async fn checkpoint_tail(
    bucket: &impl Bucket,
    key: &str,
    cell: CellId,
) -> Result<Option<(object::Tail, TableFooter, State)>, Error> {
    let Some(tail) = object::tail(bucket, key).await? else { return Ok(None) };
    let (footer, state) = crate::checkpoint::Table::decode(tail.footer())?.into_parts();
    if state.cell != cell {
        return Err(Error::Corrupt(format!("{key} holds a checkpoint of {}", state.cell)));
    }
    if let layout::Kind::Checkpoint { segment, .. } = layout::kind(key)
        && state.through != Some(segment)
    {
        return Err(Error::Corrupt(format!(
            "{key} holds a checkpoint through {:?}, not segment {}",
            state.through,
            base32_id::Short(segment)
        )));
    }
    Ok(Some((tail, footer, state)))
}

/// Returns the object keys referenced by entries of the checkpoint at `key` whose `ExtentId` is
/// not in `shadowed`.
///
/// When `shadowed` is empty, returns `footer.keys` directly without fetching any data parts.
/// Otherwise streams the checkpoint one `extent_frame::PART` (1 MiB) at a time via ranged reads,
/// keeping a `<= TABLE_BLOCK` (64 KiB) carry buffer across part boundaries and stopping early once
/// every key in `footer.keys` has been observed live.
async fn checkpoint_live_keys(
    bucket: &impl Bucket,
    key: &str,
    tail: &object::Tail,
    footer: &TableFooter,
    shadowed: &Shadowed,
) -> Result<Option<Vec<String>>, Error> {
    if shadowed.is_empty() || footer.keys.is_empty() {
        return Ok(Some(footer.keys.iter().map(|k| k.to_string()).collect()));
    }
    let mut alive = vec![false; footer.keys.len()];
    let mut remaining = footer.keys.len();
    let mut block_idx = 0usize;
    let mut carry: Vec<u8> = Vec::new();
    let mut part_offset = 0u64;
    let part_count = tail.parts.frame.parts();

    for part_idx in 0..part_count {
        if block_idx >= footer.blocks.len() || remaining == 0 {
            break;
        }
        let part = tail.parts.part(part_idx)?;
        let Some(stored) =
            bucket::get_range(bucket, key, ByteRange::Bounded(part.stored.range())).await?
        else {
            return Ok(None);
        };
        let unpacked = part.unpack(&stored)?;
        let part_end = part_offset
            .checked_add(unpacked.len() as u64)
            .ok_or_else(|| Error::Corrupt(format!("{key}: part offset overflow")))?;

        while block_idx < footer.blocks.len() && remaining > 0 {
            let blk = &footer.blocks[block_idx];
            let blk_len = usize::try_from(blk.len)
                .map_err(|_| Error::Corrupt(format!("{key}: block length overflow")))?;
            let blk_end = blk
                .offset
                .checked_add(u64::from(blk.len))
                .ok_or_else(|| Error::Corrupt(format!("{key}: block end overflow")))?;
            if blk.offset >= part_end {
                break;
            }
            if carry.is_empty() && blk.offset >= part_offset && blk_end <= part_end {
                let start = (blk.offset - part_offset) as usize;
                let end = (blk_end - part_offset) as usize;
                footer.visit_block(&unpacked[start..end], blk, |id, kidx| {
                    if !shadowed.contains(&id) && !alive[kidx] {
                        alive[kidx] = true;
                        remaining -= 1;
                    }
                })?;
                block_idx += 1;
                continue;
            }
            let need_from = blk
                .offset
                .checked_add(carry.len() as u64)
                .ok_or_else(|| Error::Corrupt(format!("{key}: carry offset overflow")))?;
            if need_from < part_offset || need_from > part_end {
                return Err(Error::Corrupt(format!("{key}: block {block_idx} misaligned")));
            }
            let take_start = (need_from - part_offset) as usize;
            let take_end = (blk_end.min(part_end) - part_offset) as usize;
            carry.extend_from_slice(&unpacked[take_start..take_end]);
            if carry.len() < blk_len {
                break;
            }
            footer.visit_block(&carry, blk, |id, kidx| {
                if !shadowed.contains(&id) && !alive[kidx] {
                    alive[kidx] = true;
                    remaining -= 1;
                }
            })?;
            carry.clear();
            block_idx += 1;
        }
        part_offset = part_end;
    }

    if remaining > 0 && block_idx < footer.blocks.len() {
        return Err(Error::Corrupt(format!("{key}: truncated checkpoint blocks")));
    }
    let kept = footer
        .keys
        .iter()
        .enumerate()
        .filter_map(|(idx, k)| alive[idx].then(|| k.to_string()))
        .collect();
    Ok(Some(kept))
}

/// cladefs: keys-only recovery of `cell`, forked from `origin`, as the collector needs it
/// ([`RecoveredKeys`]): as [`recover_layers`] recovers it, from its head, starting again where it
/// finds what its head names gone and its head changed; reading its base checkpoint's tail alone,
/// and its parts, a ranged read each, only if a segment since frees or seals again an extent it
/// names ([`checkpoint_live_keys`]).
///
/// cladefs: of a record of 39, from `view` alone, the head the pass read trusted (doc-33, the
/// spec's `CollectView`): to its newest state's end, as the pass decided to act on it. Something
/// it names gone, and the cell's head changed since, the pass gives up on the cell
/// ([`crate::Left::Reread`]) rather than read it anew, untrusted.
///
/// cladefs: of a record of 38 or older, read anew from its head, as before; but a head read anew
/// that is a record of 39 now, the cell converted by a take since the pass read it, the pass gives
/// up on the cell too ([`crate::Left::Reread`]): read so, untrusted, it is the record joined with
/// whatever state is newest, a take's late fenced state as well, whose versions a pass must not
/// go by (the mid-take check ran on the record of 38; rule `collector_reread`, review 909 #5328).
pub(crate) async fn recover_keys<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    origin: Option<Origin>,
    view: Option<&Head>,
) -> Result<RecoveredKeys, Error> {
    if let Some(view) = view {
        return match attempt_keys(checkpoints, cell, origin, Some(view.clone())).await {
            Ok(recovered) => Ok(recovered),
            Err(Attempt::Restart) => Err(Error::Left(crate::Left::Reread)),
            Err(Attempt::Failed(error)) => Err(error),
        };
    }
    for _ in 0..RESTARTS {
        let head = head::get(checkpoints.bucket, cell).await?;
        if crate::rules().collector_reread && head.as_ref().is_some_and(Head::of_states) {
            return Err(Error::Left(crate::Left::Reread));
        }
        match attempt_keys(checkpoints, cell, origin, head).await {
            Ok(recovered) => return Ok(recovered),
            Err(Attempt::Restart) => {}
            Err(Attempt::Failed(error)) => return Err(error),
        }
    }
    Err(Error::Lost(format!("cell {cell}: what its recovery starts from keeps going")))
}

/// [`recover_keys`]'s attempt from `head`, as [`attempt`] is [`recover_layers`]'s: its base the
/// checkpoint the head names, or the one of its origin's parent at the origin, read by its key
/// (board 6017); then the segments the head names after it.
async fn attempt_keys<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    origin: Option<Origin>,
    head: Option<Head>,
) -> Result<RecoveredKeys, Attempt> {
    let bucket = checkpoints.bucket;
    let mut touched = BTreeSet::new();
    let mut base: Option<(String, object::Tail, TableFooter)> = None;
    let mut from = 0u64;
    let mut replay_state = State::of(cell, KeyReplay::new(cell, false));

    match (head.as_ref().and_then(|head| head.checkpoint(cell)), origin) {
        (Some(key), _) => {
            let Some((tail, footer, cp_state)) = checkpoint_tail(bucket, &key, cell).await? else {
                return Err(moved(bucket, cell, head.as_ref()).await);
            };
            touched.insert(key.clone());
            let Some(through) = cp_state.through else {
                return Err(Attempt::Failed(Error::Corrupt(key)));
            };
            from = through.checked_add(1).ok_or_else(|| {
                Attempt::Failed(Error::Corrupt(format!(
                    "{key}: checkpoint through segment overflow"
                )))
            })?;
            replay_state = State {
                begun: cp_state.begun,
                through: Some(through),
                ..State::of(cell, KeyReplay::new(cell, true))
            };
            base = Some((key, tail, footer));
        }
        (None, None) => {}
        (None, Some(origin)) if origin.parent == cell => return Err(own_origin(cell)),
        (None, Some(origin)) => {
            let paths = head.as_ref().and_then(|head| head.origin_paths);
            let read =
                |key: String, _| async move { checkpoint_tail(bucket, &key, origin.parent).await };
            let (key, tail) = at_origin(bucket, origin, paths, read).await?;
            match tail {
                Some((tail, footer, cp_state)) if cp_state.through == Some(origin.at) => {
                    touched.insert(key.clone());
                    replay_state = State::of(cell, KeyReplay::new(cell, true));
                    base = Some((key, tail, footer));
                }
                Some(_) => {
                    return Err(Attempt::Failed(Error::Corrupt(format!(
                        "{key} holds another state"
                    ))));
                }
                None => {
                    return Err(match moved(bucket, cell, head.as_ref()).await {
                        Attempt::Restart => Attempt::Restart,
                        Attempt::Failed(_) => Attempt::Failed(Error::Lost(key)),
                    });
                }
            }
        }
    }

    if let Some(named_head) = head.as_ref() {
        let paths = named_head.paths;
        let mut footers = futures::stream::iter(named_head.segments(from))
            .map(|(segment, epoch)| async move {
                let key = paths.segment(cell, segment, epoch);
                let footer =
                    segment_footer((bucket, checkpoints.keys), cell, (segment, epoch), paths)
                        .await?;
                Ok::<_, Error>((key, footer))
            })
            .buffered(AT_ONCE);
        while let Some((key, footer)) = footers.try_next().await? {
            let Some((footer, len)) = footer else {
                drop(footers);
                return Err(moved(bucket, cell, head.as_ref()).await);
            };
            replay_state.apply(&footer, len, paths);
            touched.insert(key);
        }
    }

    let mut named: FxHashSet<String> = FxHashSet::default();
    // Consume `replay_state` and drop `own`/`keys`/`key_ids` before decoding the base checkpoint
    // so peak memory does not hold both the replay map and checkpoint decode buffers (review 437
    // #2768).
    let shadowed = replay_state.extents.into_named_and_shadowed(&mut named);
    if let Some((cp_key, cp_tail, cp_footer)) = base {
        let Some(kept) =
            checkpoint_live_keys(bucket, &cp_key, &cp_tail, &cp_footer, &shadowed).await?
        else {
            return Err(moved(bucket, cell, head.as_ref()).await);
        };
        named.extend(kept);
    }
    Ok(RecoveredKeys { head, touched, named })
}

/// cladefs: keys-only recovery of the states of `cell` as of each of its segments `ats`, which
/// its head names, a pass keeps (its versions', the origins its references name): the keys of the
/// objects holding the extents any of them names, read in one walk where they share a checkpoint,
/// and what reading them read, as [`recover_at`] has each. [`Error::Lost`] if any is.
///
/// cladefs: of a record of 39, by `view`, the head the pass read trusted (doc-33), never one read
/// anew, which may be a late state of a writer taken over since, its runs another taker's.
pub(crate) async fn keys_at<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    ats: &BTreeSet<u64>,
    view: Option<&Head>,
) -> Result<(FxHashSet<String>, BTreeSet<String>), Error> {
    retry_recovery!(
        |touched| attempt_keys_at(checkpoints, cell, (ats, view), touched),
        format!("cell {cell} at {ats:x?}: what its recovery starts from keeps going")
    )
}

/// [`keys_at`]'s attempt: the checkpoint at each of `ats`, by its exact key, its tail alone; the
/// rest walked from the newest checkpoint up to them ([`walk_keys`]). By `view`, if given, walked
/// past its newest state's end only for an origin there ([`crate::states::walked_to`]).
async fn attempt_keys_at<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    (ats, view): (&BTreeSet<u64>, Option<&Head>),
    touched: &mut BTreeSet<String>,
) -> Result<FxHashSet<String>, Attempt> {
    let bucket = checkpoints.bucket;
    let mut named = FxHashSet::default();
    let head = match (view, ats.last()) {
        (Some(view), Some(&last)) => {
            let walked =
                crate::states::walked_to(bucket, cell, view.clone(), last, checkpoints.keys);
            Some(walked.await?)
        }
        (Some(view), None) => Some(view.clone()),
        (None, _) => head::get(bucket, cell).await?,
    };
    let Some(head) = head else {
        return Err(Attempt::Failed(Error::Lost(layout::head(cell))));
    };

    let mut keys = Vec::with_capacity(ats.len());
    for &at in ats {
        let Some(epoch) = head.epoch_of(at) else {
            return Err(Attempt::Failed(Error::Lost(format!(
                "segment {at} of {cell}",
                at = base32_id::Short(at)
            ))));
        };
        keys.push((at, head.paths.checkpoint(cell, at, epoch)));
    }
    let mut reads = futures::stream::iter(keys)
        .map(|(at, key)| async move {
            let tail = checkpoint_tail(bucket, &key, cell).await;
            (at, key, tail)
        })
        .buffered(AT_ONCE);
    let mut unread = Vec::new();
    while let Some((at, key, tail)) = reads.next().await {
        match tail? {
            Some((_, _, cp_state)) if cp_state.through != Some(at) => {
                return Err(Attempt::Failed(Error::Corrupt(format!("{key} holds another state"))));
            }
            Some((_, cp_footer, _)) => {
                touched.insert(key);
                named.extend(cp_footer.keys.into_iter().map(|k| k.to_string()));
            }
            None => unread.push(at),
        }
    }

    let Some(&first) = unread.first() else { return Ok(named) };
    let listed = checkpoints.list(cell, head.paths, Some(first)).await?;
    // The states sharing their newest checkpoint up to them, in order: the newest only grows.
    let mut walks: Vec<(Option<&Meta>, Vec<u64>)> = Vec::new();
    for at in unread {
        let newest = newest_to(&listed, &head, at);
        match walks.last_mut() {
            Some((start, ats)) if start.map(|meta| &meta.key) == newest.map(|meta| &meta.key) => {
                ats.push(at);
            }
            _ => walks.push((newest, vec![at])),
        }
    }
    for (start, group_ats) in walks {
        walk_keys(checkpoints, cell, &head, start, &group_ats, touched, &mut named).await?;
    }
    Ok(named)
}

/// cladefs: the keys of the objects holding the extents the states of `cell` as of its segments
/// `ats`, ascending, name, into `named`: from `start`, the newest checkpoint up to each, or, with
/// none, its origin's parent's checkpoint at the origin; then the segments `head` names up to the
/// last, each footer read once ([`attempt_keys_at`]).
async fn walk_keys<B: Bucket>(
    checkpoints: &Checkpoints<'_, B>,
    cell: CellId,
    head: &Head,
    start: Option<&Meta>,
    ats: &[u64],
    touched: &mut BTreeSet<String>,
    named: &mut FxHashSet<String>,
) -> Result<(), Attempt> {
    let bucket = checkpoints.bucket;
    let (Some(&first), Some(&last)) = (ats.first(), ats.last()) else { return Ok(()) };
    let mut ats_iter = ats.iter().copied().peekable();
    let mut base: Option<(String, object::Tail, TableFooter)> = None;
    let mut from = 0u64;
    let mut replay_state = State::of(cell, KeyReplay::new(cell, false));

    match start {
        Some(meta) => {
            let Some((tail, footer, cp_state)) = checkpoint_tail(bucket, &meta.key, cell).await?
            else {
                return Err(Attempt::Restart);
            };
            touched.insert(meta.key.clone());
            if cp_state.through == Some(first) {
                named.extend(footer.keys.into_iter().map(|k| k.to_string()));
                ats_iter.next();
                if ats_iter.peek().is_none() {
                    return Ok(());
                }
                from = first.checked_add(1).ok_or_else(|| {
                    Attempt::Failed(Error::Corrupt(format!(
                        "{}: checkpoint through segment overflow",
                        meta.key
                    )))
                })?;
                replay_state = State {
                    begun: cp_state.begun,
                    through: Some(first),
                    ..State::of(cell, KeyReplay::new(cell, false))
                };
            } else {
                from = match cp_state.through {
                    None => 0,
                    Some(s) => s.checked_add(1).ok_or_else(|| {
                        Attempt::Failed(Error::Corrupt(format!(
                            "{}: checkpoint through segment overflow",
                            meta.key
                        )))
                    })?,
                };
                replay_state = State {
                    begun: cp_state.begun,
                    through: cp_state.through,
                    ..State::of(cell, KeyReplay::new(cell, true))
                };
                base = Some((meta.key.clone(), tail, footer));
            }
        }
        None => {
            touched.insert(layout::head(cell));
            match head.origin() {
                None => {}
                Some(origin) if origin.parent == cell => return Err(own_origin(cell)),
                Some(origin) => {
                    let read = |key: String, _| async move {
                        checkpoint_tail(bucket, &key, origin.parent).await
                    };
                    let (key, tail) = at_origin(bucket, origin, head.origin_paths, read).await?;
                    match tail {
                        Some((tail, footer, cp_state)) if cp_state.through == Some(origin.at) => {
                            touched.insert(key.clone());
                            replay_state = State::of(cell, KeyReplay::new(cell, true));
                            base = Some((key, tail, footer));
                        }
                        Some(_) => {
                            return Err(Attempt::Failed(Error::Corrupt(format!(
                                "{key} holds another state"
                            ))));
                        }
                        None => {
                            let lost = Attempt::Failed(Error::Lost(key));
                            return Err(unless_checkpointed(bucket, cell, first, lost).await);
                        }
                    }
                }
            }
        }
    }

    let paths = head.paths;
    let mut footers =
        futures::stream::iter(head.segments(from).take_while(|&(segment, _)| segment <= last))
            .map(|(segment, epoch)| async move {
                let key = paths.segment(cell, segment, epoch);
                Ok::<_, Error>((
                    key,
                    segment_footer((bucket, checkpoints.keys), cell, (segment, epoch), paths)
                        .await?,
                ))
            })
            .buffered(AT_ONCE);

    while let Some((key, footer)) = footers.try_next().await? {
        let Some((footer, len)) = footer else { return Err(Attempt::Restart) };
        replay_state.apply(&footer, len, paths);
        touched.insert(key);
        if ats_iter.next_if_eq(&footer.segment).is_some() {
            replay_state.extents.extend_named(named);
            // Any free/overwrite strictly after `first` cannot hide an extent still live at `first`.
            replay_state.extents.track_shadowed = false;
        }
    }
    drop(footers);
    let shadowed = if ats_iter.peek().is_some() {
        replay_state.extents.into_named_and_shadowed(named)
    } else {
        replay_state.extents.into_shadowed()
    };
    if let Some((cp_key, cp_tail, cp_footer)) = base {
        let Some(kept) =
            checkpoint_live_keys(bucket, &cp_key, &cp_tail, &cp_footer, &shadowed).await?
        else {
            return Err(Attempt::Restart);
        };
        named.extend(kept);
    }
    Ok(())
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::batch::{Commit, SegmentBuilder};
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::layout::test_cell;
    use crate::layout::{Continued, Segment};
    use crate::lifecycle;
    use crate::object_bucket::ObjectBucket;
    use crate::testing::SimBucket;
    use crate::writer::{Objects, Writer};
    use object_store::memory::InMemory;
    use std::sync::Arc;

    /// A segment's footer is decoded with nothing of what it names checked (`Footer::decode`,
    /// bincode alone), and replayed so (`State::apply_contents`): a footer freeing an extent of the
    /// last sequence panics the replay (`Spent::insert`'s "no extent is of the last sequence"), as
    /// a run ending past a u64 or a segment number of `u64::MAX` overflow where they are summed or
    /// followed (`Holding::of`, `Chain::follow`). A cell's recovery decodes its segments read back
    /// from its disk with their CRCs alone (`wal::recover`, `NoKeys`), and the keyless collector
    /// the bucket's, before any MAC: what one who can write the disk or the bucket, holding no key,
    /// halts. AGENTS.md: the decoder refuses "an extent of the last sequence".
    #[test]
    fn footers_naming_the_last_sequence_are_refused_as_decoded() {
        let cell = test_cell(1);
        let footer = layout::Footer {
            cell,
            segment: 0,
            epoch: 1,
            contents: layout::Contents {
                commits: vec![layout::tag(1, 1)],
                frees: vec![ExtentId::new(cell.id, u64::MAX)],
                ..layout::Contents::default()
            },
        };
        let decoded = layout::decode_segment_footer(&layout::encode_segment_footer(&footer));
        let replayed = decoded.as_ref().ok().map(|footer| {
            let footer = footer.clone();
            std::panic::catch_unwind(move || {
                State::new(cell).apply_contents(
                    footer.segment,
                    footer.epoch,
                    &footer.contents,
                    crate::testing::paths(),
                )
            })
            .is_err()
        });
        assert!(
            matches!(decoded, Err(_)),
            "a footer freeing an extent of the last sequence decoded; its replay panicked: {replayed:?}"
        );
    }

    /// Boards 14713, 14727: footers at edge values (`0`, `1`, `u64::MAX - 1`, `u64::MAX`, sums at
    /// and past `u64::MAX`) either fail decode as `Corrupt` or replay cleanly without panicking;
    /// `segment_footer` rejects runs past `data_len`, and `decode_own_extent_footer` rejects
    /// `u64::MAX`.
    #[test]
    fn footers_at_edges_decode_and_replay_without_panicking() {
        let cell = test_cell(1);
        // Own-extent footer rejects last sequence, accepts u64::MAX - 1.
        let own_ok = ExtentId::new(cell.id, u64::MAX - 1);
        assert_eq!(
            layout::decode_own_extent_footer(&layout::own_extent_footer(own_ok)).unwrap(),
            own_ok
        );
        let own_bad = ExtentId::new(cell.id, u64::MAX);
        assert!(matches!(
            layout::decode_own_extent_footer(&layout::own_extent_footer(own_bad)),
            Err(Error::Corrupt(_))
        ));

        // Edge footers through decode + State::apply_contents + Chain::admit.
        let edge_seqs = [0u64, 1, u64::MAX - 1, u64::MAX];
        for seg in edge_seqs {
            for seq in edge_seqs {
                let footer = layout::Footer {
                    cell,
                    segment: seg,
                    epoch: 1,
                    contents: layout::Contents {
                        commits: vec![layout::tag(1, 1)],
                        extents: vec![(ExtentId::new(cell.id, seq), 0, 4096)],
                        own: vec![(seq, 4096)],
                        frees: vec![ExtentId::new(cell.id, seq)],
                        ..layout::Contents::default()
                    },
                };
                let decoded =
                    layout::decode_segment_footer(&layout::encode_segment_footer(&footer));
                let should_succeed = seg != u64::MAX && seq != u64::MAX;
                assert_eq!(decoded.is_ok(), should_succeed, "seg={seg} seq={seq}: {decoded:?}");
                if let Ok(decoded) = decoded {
                    let mut state = State::new(cell);
                    state.apply_contents(
                        decoded.segment,
                        decoded.epoch,
                        &decoded.contents,
                        crate::testing::paths(),
                    );
                    let chain = layout::Chain::new(cell, 1, decoded.segment, 0);
                    assert!(chain.admit(&decoded).is_ok());
                }
            }
        }

        // `segment_footer` refuses a segment whose run extends past its frame `data_len`.
        let bucket = crate::testing::Direct(SimBucket::new());
        let key = crate::testing::paths().segment(cell, 0, 1);
        let bad_oob = layout::Footer {
            cell,
            segment: 0,
            epoch: 1,
            contents: layout::Contents {
                extents: vec![(ExtentId::new(cell.id, 1), 64, 64)],
                ..layout::Contents::default()
            },
        };
        let bytes = layout::Segment { data: vec![0u8; 64], footer: bad_oob }
            .encode(crate::testing::encrypting(cell));
        futures::executor::block_on(bucket.put(&key, bytes.into(), crate::bucket::PutMode::Create))
            .unwrap();
        let res = futures::executor::block_on(segment_footer(
            (&bucket, &Ring::keyless()),
            cell,
            (0, 1),
            crate::testing::paths(),
        ));
        assert!(matches!(res, Err(Error::Corrupt(_))), "expected Corrupt for OOB run, got {res:?}");
    }

    /// TASK-453: a map of extents made of another, `rebased`, holds no more of the heap past the
    /// other's than its changes count (`Changes::within` it): of maps of 1,024, 32,768 and 300,000
    /// entries, each its location's key a string of its own, as a checkpoint decodes them, changed
    /// every 3rd to every 16,384th entry, by turns removed, placed anew and joined by a new one
    /// after it; in one block of an eighth of them; and grown by as many new at its end.
    #[test]
    fn changes_bound_what_maps_made_of_others_copy() {
        let cell = test_cell(1);
        // The base's extents, every other sequence number, so that new ones go between; each its
        // segment's key, 64 extents a segment, a string of its own.
        let extent = |sequence: u64| ExtentId::new(cell.id, sequence);
        let at = |sequence: u64, epoch: u64| Location {
            key: Arc::from(crate::testing::paths().segment(cell, sequence / 128 + 1, epoch)),
            offset: sequence % 128 * 4096,
            len: 4096,
        };
        for len in [1_024u64, 32_768, 300_000] {
            let alike: Extents = (0..len).map(|n| (extent(2 * n), at(2 * n, 1))).collect();
            let scattered = [3u64, 4, 8, 32, 1024, 16_384].map(|every| {
                let mut fresh = alike.clone();
                for (turn, n) in (0..len).step_by(every as usize).enumerate() {
                    match turn % 3 {
                        0 => drop(fresh.remove(&extent(2 * n))),
                        1 => drop(fresh.insert(extent(2 * n), at(2 * n, 2))),
                        _ => drop(fresh.insert(extent(2 * n + 1), at(2 * n + 1, 2))),
                    }
                }
                (format!("one in {every}"), fresh)
            });
            let mut block = alike.clone();
            for n in len / 2..len / 2 + len / 8 {
                block.insert(extent(2 * n), at(2 * n, 2));
            }
            let mut grown = alike.clone();
            for n in len..len + len / 8 {
                grown.insert(extent(2 * n), at(2 * n, 1));
            }
            let cases = scattered.into_iter().chain([
                ("a block of an eighth".to_owned(), block),
                ("an eighth more at its end".to_owned(), grown),
            ]);
            for (case, fresh) in cases {
                // Decoded apart, as a checkpoint is: sharing nothing with `alike`.
                let fresh: Extents =
                    fresh.iter().map(|(extent, at)| (*extent, at.clone())).collect();
                let before = crate::heap::held();
                let (made, changes) = rebased(&fresh, &alike).expect(&case);
                let held = (crate::heap::held() - before) as u64;
                assert_eq!(made, fresh, "{len} entries, {case}: the map made");
                let counted = changes.within(made.len());
                println!(
                    "{len} entries, {case}: {changes:?}, {held} bytes held, {} a change, counted \
                     {counted:?}, {} bytes",
                    held / changes.entries as u64,
                    counted.bytes()
                );
                assert!(held <= counted.bytes(), "{len} entries, {case}: {held} bytes held");
            }
        }
    }

    /// Review 495 #3115: two independently decoded 1-extent-per-segment checkpoints kept in
    /// [`Decoded`] rebase BOTH `extents` and `lengths`, sharing unchanged `lengths` nodes and
    /// `Arc<str>` keys so `Decoded::held().bytes()` and `kept_bytes()` bound actual retained heap.
    #[test]
    fn rebased_checkpoints_share_lengths_within_counted_bytes() {
        let cell = test_cell(3);
        let mut base = State::new(cell);
        for seq in 0..2048u64 {
            let key: Arc<str> = Arc::from(crate::testing::paths().segment(cell, seq, 1));
            base.extents.insert(
                ExtentId::new(cell.id, seq),
                Location { key: Arc::clone(&key), offset: 0, len: 4096 },
            );
            base.lengths.insert(key, 4096);
        }
        base.root = Some(b"root-1".to_vec());
        base.through = Some(2047);
        let enc_a = crate::checkpoint::encode(&base, crate::testing::encrypting(cell));

        let mut root_only = base.clone();
        root_only.root = Some(b"root-2".to_vec());
        root_only.through = Some(2048);
        let enc_b = crate::checkpoint::encode(&root_only, crate::testing::encrypting(cell));

        let decoded = Decoded::default();
        let no_keys = extent_frame::NoKeys;
        let before = crate::heap::held();
        let kept_a = decoded.keep(
            "cp/a",
            crate::checkpoint::decode(&enc_a, crate::testing::paths()).unwrap(),
            cell,
            &no_keys,
            CachedAuth::Unauthenticated,
        );
        let kept_b = decoded.keep(
            "cp/b",
            crate::checkpoint::decode(&enc_b, crate::testing::paths()).unwrap(),
            cell,
            &no_keys,
            CachedAuth::Unauthenticated,
        );
        let held = (crate::heap::held() - before) as u64;
        assert!(kept_a.extents.ptr_eq(&kept_b.extents), "extents map must be shared");
        assert!(kept_a.lengths.ptr_eq(&kept_b.lengths), "lengths map must be shared");
        let bound = decoded.held().bytes();
        assert_eq!(bound, decoded.kept_bytes());
        assert!(
            held <= bound,
            "two 1-extent-per-segment rebased checkpoints held {held} bytes, past counted {bound}",
        );

        // Review 496 #3121 (case 1): a fork checkpoint with higher `through` and empty `lengths`
        // must not hijack rebase selection away from the parent's own checkpoint, so subsequent
        // root-only parent checkpoints still share both `extents` and `lengths`.
        let fork_cell = test_cell(4);
        let mut fork = State::new(fork_cell);
        fork.extents = base.extents.clone();
        fork.root = Some(b"fork-root".to_vec());
        fork.through = Some(9999);
        let enc_fork = crate::checkpoint::encode(&fork, crate::testing::encrypting(fork_cell));
        let kept_fork = decoded.keep(
            "cp/fork",
            crate::checkpoint::decode(&enc_fork, crate::testing::paths()).unwrap(),
            fork_cell,
            &no_keys,
            CachedAuth::Unauthenticated,
        );
        let mut root_only_c = base.clone();
        root_only_c.root = Some(b"root-3".to_vec());
        root_only_c.through = Some(2049);
        let enc_c = crate::checkpoint::encode(&root_only_c, crate::testing::encrypting(cell));
        let kept_c = decoded.keep(
            "cp/c",
            crate::checkpoint::decode(&enc_c, crate::testing::paths()).unwrap(),
            cell,
            &no_keys,
            CachedAuth::Unauthenticated,
        );
        assert!(kept_a.extents.ptr_eq(&kept_c.extents), "extents must remain shared");
        assert!(
            kept_a.lengths.ptr_eq(&kept_c.lengths),
            "parent checkpoint must share parent lengths instead of rebasing onto empty-lengths fork",
        );
        let held_with_fork = (crate::heap::held() - before) as u64;
        let bound_with_fork = decoded.held().bytes();
        assert_eq!(bound_with_fork, decoded.kept_bytes());
        assert!(
            held_with_fork <= bound_with_fork,
            "parent+fork+parent checkpoints held {held_with_fork} bytes, past counted {bound_with_fork}",
        );
        drop((kept_a, kept_b, kept_fork, kept_c, decoded));

        // Review 496 #3121 (case 2): even when multiple checkpoints DO share the exact same
        // `extents` map pointer while retaining independent non-empty `lengths` maps (e.g.
        // rebased onto a fork with empty `lengths` whose `lengths` differ), BOTH `Decoded::held()`
        // and `States::kept_bytes()` must charge every distinct `lengths` map and bound actual heap.
        let decoded2 = Decoded::default();
        let before2 = crate::heap::held();
        let kept_f = decoded2.keep(
            "cp/f",
            crate::checkpoint::decode(&enc_fork, crate::testing::paths()).unwrap(),
            fork_cell,
            &no_keys,
            CachedAuth::Unauthenticated,
        );
        let mut p1 = State::new(test_cell(5));
        p1.extents = base.extents.clone();
        for seq in 0..2048u64 {
            p1.lengths
                .insert(Arc::from(crate::testing::paths().segment(test_cell(5), seq, 1)), 4096);
        }
        p1.through = Some(10);
        let mut p2 = State::new(test_cell(6));
        p2.extents = base.extents.clone();
        for seq in 0..2048u64 {
            p2.lengths
                .insert(Arc::from(crate::testing::paths().segment(test_cell(6), seq, 1)), 4096);
        }
        p2.through = Some(11);
        let kept_p1 =
            decoded2.keep("cp/p1", p1, test_cell(5), &no_keys, CachedAuth::Unauthenticated);
        let kept_p2 =
            decoded2.keep("cp/p2", p2, test_cell(6), &no_keys, CachedAuth::Unauthenticated);
        assert!(kept_f.extents.ptr_eq(&kept_p1.extents));
        assert!(kept_f.extents.ptr_eq(&kept_p2.extents));
        assert!(!kept_p1.lengths.ptr_eq(&kept_p2.lengths));
        let held2 = (crate::heap::held() - before2) as u64;
        let summary2 = decoded2.held();
        assert!(
            summary2.entries >= 2 * 2048,
            "two independent 2048-entry length maps sharing extents must both be charged: {summary2:?}",
        );
        assert_eq!(summary2.bytes(), decoded2.kept_bytes());
        assert!(
            held2 <= summary2.bytes(),
            "shared-extents independent-lengths checkpoints held {held2} bytes, past counted {}",
            summary2.bytes(),
        );
        drop((kept_f, kept_p1, kept_p2, decoded2));
    }

    /// A segment's object holds the segment its key names: of its cell, of its number, by the
    /// writer of its epoch.
    #[test]
    fn segments_are_where_their_keys_say() {
        let footer =
            Footer { cell: test_cell(1), segment: 2, epoch: 1, contents: Contents::default() };
        assert_eq!(placed("here", footer.clone(), test_cell(1), 2, 1), Ok(footer.clone()));
        for (cell, segment, epoch) in [(1, 3, 1), (4, 2, 1), (1, 2, 2)] {
            let corrupt = Error::Corrupt("here holds segment 2 of 1/1 by epoch 1".into());
            let found = placed("here", footer.clone(), test_cell(cell), segment, epoch);
            assert_eq!(found, Err(corrupt));
        }
    }

    /// Commits `count` commits, tagged on from `tag`, each in a segment of its own, uploaded and
    /// acknowledged, its requests served by `bucket`.
    fn committed(bucket: &SimBucket, writer: &Writer<SimBucket>, tag: u64, count: u64) {
        for tag in tag..tag + count {
            let objects = SegmentBuilder::from(Commit { tag, ..Commit::default() })
                .close(&mut writer.chain())
                .frame_as(writer.keys().encrypting(), writer.framing());
            let segment = writer.add_segment(objects).unwrap();
            bucket.served(writer.upload(segment)).0.unwrap();
            bucket.served(writer.acknowledge()).0.unwrap();
        }
    }

    /// TASK-92.6, TASK-407: recovery reads its cell's head, then the footers of the segments it
    /// names by their objects' tails, all at once, every key known. Recovered on, it reads only
    /// the segments the head names since, finding what recovering anew finds.
    #[test]
    fn recoveries_read_the_segments_their_heads_name_at_once() {
        // The requests of a head of 38's (layout 39's walk: `writer::tests::epoch_states`).
        let bucket = SimBucket::new().with_ratchet(crate::testing::ratchet_at(5));
        let (writer, _) = bucket.served(async {
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap()
        });
        committed(&bucket, &writer, 1, 5);
        let tails = |segments: std::ops::Range<u64>| -> Vec<String> {
            segments
                .map(|segment| {
                    format!(
                        "get {} last {}",
                        layout::Paths::FLAT.segment(test_cell(1), segment, 1),
                        object::TAIL
                    )
                })
                .collect()
        };
        let head = vec![format!("get {}", layout::head(test_cell(1)))];
        let (recovered, rounds) = bucket.served_in_rounds(recover(&*bucket, test_cell(1), None));
        let recovered = recovered.unwrap();
        assert_eq!((recovered.end(), recovered.state.last_commit), (5, Some(5)));
        assert_eq!(rounds, [head.clone(), tails(0..5)]);
        let keys: Vec<_> =
            (0..5).map(|segment| layout::Paths::FLAT.segment(test_cell(1), segment, 1)).collect();
        assert_eq!(recovered.touched.iter().cloned().collect::<Vec<_>>(), keys);

        committed(&bucket, &writer, 6, 2);
        let now = bucket.served(head::get(&*bucket, test_cell(1))).0.unwrap();
        let (on, rounds) =
            bucket.served_in_rounds(recover_on(&*bucket, None, recovered, now, &Ring::keyless()));
        let on = on.unwrap();
        assert_eq!(rounds, [tails(5..7)]);
        let anew = bucket.served(recover(&*bucket, test_cell(1), None)).0.unwrap();
        assert_eq!((on.end(), on.state, on.touched), (anew.end(), anew.state, anew.touched));
    }

    /// TASK-92.6: a recovery recovered on once its head names a checkpoint as of where it would
    /// follow on from, or later, recovers anew, from it: the segments it covers may be gone.
    #[test]
    fn recoveries_recovered_on_past_a_newer_checkpoint_recover_anew() {
        // The requests of a head of 38's (layout 39's walk: `writer::tests::epoch_states`).
        let bucket = SimBucket::new().with_ratchet(crate::testing::ratchet_at(5));
        let (writer, _) = bucket.served(async {
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap()
        });
        committed(&bucket, &writer, 1, 2);
        let recovered = bucket.served(recover(&*bucket, test_cell(1), None)).0.unwrap();
        committed(&bucket, &writer, 3, 1);
        let segment = bucket.served(writer.checkpoint()).0.unwrap().unwrap();
        committed(&bucket, &writer, 4, 1);
        let now = bucket.served(head::get(&*bucket, test_cell(1))).0.unwrap();
        let (on, rounds) =
            bucket.served_in_rounds(recover_on(&*bucket, None, recovered, now, &Ring::keyless()));
        let on = on.unwrap();
        assert_eq!(
            (on.checkpoint(), on.end(), on.state.last_commit),
            (Some((segment, 1)), 4, Some(4))
        );
        let checkpoint =
            vec![format!("get {}", layout::Paths::FLAT.checkpoint(test_cell(1), segment, 1))];
        let tail = |segment| {
            format!(
                "get {} last {}",
                layout::Paths::FLAT.segment(test_cell(1), segment, 1),
                object::TAIL
            )
        };
        assert_eq!(rounds, [checkpoint, vec![tail(3)]]);
    }

    /// cladefs: a commit spanning segments (TASK-92.41): the runs each segment going on with it
    /// names are sealed, where they are, once the segment ending it is applied, and not before; its
    /// writer acknowledges none of its segments until then, and no head names them. A writer taking
    /// the cell with a commit begun, its segments landed, finds none of it: the head names whole
    /// commits alone, the next writer's state and recovery's agreeing.
    #[test]
    fn commits_spanning_segments_seal_once_ended() {
        futures::executor::block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let extent = |sequence| ExtentId::new(1, sequence);
            let tag = |epoch| layout::tag(writer.epoch(), epoch);
            let landed = async |writer: &Writer<ObjectBucket>, contents: Contents| {
                let footer = writer.chain().close(contents);
                let data = vec![7; 8192];
                let framed = Segment { data, footer: footer.clone() }
                    .encode(writer.keys().encrypting())
                    .into();
                let segment = writer
                    .add_segment(Objects {
                        footer,
                        segment: framed,
                        own: Vec::new(),
                        data_len: 8192,
                    })
                    .unwrap();
                writer.upload(segment).await.unwrap();
                (segment, writer.acknowledge().await.unwrap())
            };
            let continuing = |commit, sequence| Contents {
                continued: Some(Continued {
                    commit,
                    extents: vec![(extent(sequence), 4096, 4096)],
                }),
                ..Contents::default()
            };
            let (first, acked) = landed(&writer, continuing(tag(1), 1)).await;
            assert_eq!(acked, None, "a segment going on with a commit, acknowledged");
            let (second, acked) = landed(&writer, continuing(tag(1), 2)).await;
            assert_eq!(acked, None, "a segment going on with a commit, acknowledged");
            let begun = recover(&*bucket, test_cell(1), None).await.unwrap().state;
            assert_eq!((begun.extents.len(), begun.last_commit), (0, None), "{begun:?}");
            let ending = Contents {
                commits: vec![tag(1)],
                extents: vec![(extent(3), 0, 4096)],
                next_sequence: 4,
                ..Contents::default()
            };
            let (ends, acked) = landed(&writer, ending).await;
            assert_eq!(acked, Some(ends));
            let at = |segment, offset| Location {
                key: Arc::from(crate::testing::paths().segment(test_cell(1), segment, 1)),
                offset,
                len: 4096,
            };
            let sealed: Vec<_> = writer.state().extents.into_iter().collect();
            let expected = vec![
                (extent(1), at(first, 4096)),
                (extent(2), at(second, 4096)),
                (extent(3), at(ends, 0)),
            ];
            assert_eq!(sealed, expected);
            assert_eq!(writer.state().begun, None);
            let recovered = recover(&*bucket, test_cell(1), None).await.unwrap().state;
            assert_eq!(recovered.extents.into_iter().collect::<Vec<_>>(), expected);
            assert_eq!(recovered.last_commit, Some(tag(1)));

            // Begun, its writer gone: the next finds none of it.
            let (begun, _) = landed(&writer, continuing(tag(2), 4)).await;
            let next = Writer::open(bucket.clone(), test_cell(1), 11, 0).await.unwrap();
            assert_eq!(next.state().through, Some(ends), "the head's end, before it");
            assert_eq!(next.taken().chain.next_segment(), begun, "where its own go");
            assert_eq!(next.state().extents.into_iter().collect::<Vec<_>>(), expected);
            assert_eq!((next.state().begun, next.state().last_commit), (None, Some(tag(1))));
            let recovered = recover(&*bucket, test_cell(1), None).await.unwrap().state;
            assert_eq!(recovered, next.state());
        });
    }

    /// TASK-165.3: a cell's capacity is its state, set by its commits, recovered from its segments
    /// and its checkpoints wherever it is taken; a fork's child has its parent's at the fork, until
    /// it sets its own, and a version keeps it as it was, whatever the parent sets after.
    #[test]
    fn capacities_are_set_by_commits() {
        futures::executor::block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let parent = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            assert_eq!(parent.state().capacity, None);
            let resize = |tag, capacity: u64| {
                SegmentBuilder::from(Commit { tag, capacity: Some(capacity), ..Commit::default() })
            };
            let landed = async |writer: &Writer<ObjectBucket>, objects| {
                let segment = writer.add_segment(objects).unwrap();
                writer.upload(segment).await.unwrap();
                writer.acknowledge().await.unwrap();
                segment
            };
            let forked = resize(1, 1 << 20)
                .close(&mut parent.chain())
                .frame_as(parent.keys().encrypting(), parent.framing());
            let forked = Origin {
                parent: test_cell(1),
                at: landed(&parent, forked).await,
                epoch: parent.epoch(),
            };
            crate::testing::forked_at(&*bucket, test_cell(2), forked).await;
            let pointed = SegmentBuilder::default()
                .close(&mut parent.chain())
                .frame_as(parent.keys().encrypting(), parent.framing());
            let pointed = Origin {
                parent: test_cell(1),
                at: landed(&parent, pointed).await,
                epoch: parent.epoch(),
            };
            crate::testing::forked_at(&*bucket, test_cell(3), pointed).await;
            landed(
                &parent,
                resize(2, 2 << 20)
                    .close(&mut parent.chain())
                    .frame_as(parent.keys().encrypting(), parent.framing()),
            )
            .await;
            let capacity = async |cell, origin| {
                let recovered = recover(&*bucket, cell, origin).await.unwrap();
                (recovered.checkpoint().is_some(), recovered.state.capacity)
            };
            assert_eq!(parent.state().capacity, Some(2 << 20));
            assert_eq!(capacity(test_cell(1), None).await, (false, Some(2 << 20)));
            assert_eq!(capacity(test_cell(2), Some(forked)).await, (false, Some(1 << 20)));
            assert_eq!(capacity(test_cell(3), Some(pointed)).await, (false, Some(1 << 20)));
            parent.checkpoint().await.unwrap();
            assert_eq!(capacity(test_cell(1), None).await, (true, Some(2 << 20)));

            let child = Writer::open(bucket.clone(), test_cell(2), 11, 0).await.unwrap();
            assert_eq!(child.state().capacity, Some(1 << 20));
            landed(
                &child,
                resize(3, 4 << 20)
                    .close(&mut child.chain())
                    .frame_as(child.keys().encrypting(), child.framing()),
            )
            .await;
            child.checkpoint().await.unwrap();
            assert_eq!(capacity(test_cell(2), Some(forked)).await, (true, Some(4 << 20)));
            assert_eq!(capacity(test_cell(1), None).await, (true, Some(2 << 20)));
            assert_eq!(capacity(test_cell(3), Some(pointed)).await, (false, Some(1 << 20)));
        });
    }

    /// A fork's checkpoints hold its own state, from which it recovers; another cell's
    /// checkpoint in its place is corrupt.
    #[test]
    fn forks_checkpoint_their_own_states() {
        futures::executor::block_on(async {
            let memory = Arc::new(InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(memory.clone(), ""));
            lifecycle::create(&*bucket, test_cell(1), 0).await.unwrap();
            let parent = Writer::open(bucket.clone(), test_cell(1), 10, 0).await.unwrap();
            let extent = ExtentId::new(1, parent.chain().next_sequence());
            let extents = vec![(extent, b"one".to_vec())];
            let batch = SegmentBuilder::from(Commit { tag: 1, extents, ..Commit::default() });
            let at = parent
                .add_segment(
                    batch
                        .close(&mut parent.chain())
                        .frame_as(parent.keys().encrypting(), parent.framing()),
                )
                .unwrap();
            parent.upload(at).await.unwrap();
            parent.acknowledge().await.unwrap();
            let origin = Origin { parent: test_cell(1), at, epoch: parent.epoch() };
            crate::testing::forked_at(&*bucket, test_cell(2), origin).await;
            let origin = Some(origin);
            assert_eq!(
                crate::head::get(&*bucket, test_cell(2)).await.unwrap().unwrap().origin(),
                origin
            );

            // The fork's writer, a commit of its own, then its checkpoint: none before, of no
            // segment of its own.
            let child = Writer::open(bucket.clone(), test_cell(2), 11, 0).await.unwrap();
            assert_eq!(child.checkpoint().await, Ok(None));
            let commit = SegmentBuilder::from(Commit { tag: 2, ..Commit::default() });
            let segment = child
                .add_segment(
                    commit
                        .close(&mut child.chain())
                        .frame_as(child.keys().encrypting(), child.framing()),
                )
                .unwrap();
            child.upload(segment).await.unwrap();
            child.acknowledge().await.unwrap();
            assert_eq!(child.checkpoint().await, Ok(Some(segment)));
            let recovered = recover(&*bucket, test_cell(2), origin).await.unwrap();
            assert_eq!(recovered.checkpoint(), Some((segment, child.epoch())));
            assert_eq!(recovered.state.cell, test_cell(2));
            assert_eq!(recovered.state.extents.keys().collect::<Vec<_>>(), [&extent]);

            // The parent's checkpoint, at the key the fork's head names, as a bucket corrupting it.
            let parents = parent.checkpoint().await.unwrap().unwrap();
            let object = bucket::get(
                &*bucket,
                &crate::testing::paths().checkpoint(test_cell(1), parents, 1),
            )
            .await
            .unwrap()
            .unwrap();
            let key = child.paths().checkpoint(test_cell(2), segment, child.epoch());
            let overwrite = crate::bucket::PutMode::Overwrite;
            crate::bucket::Bucket::put(&*bucket, &key, object.bytes.into(), overwrite)
                .await
                .unwrap();
            // Read by another host, which decoded nothing of it before: a key names one object,
            // which a host's bucket keeps decoded (TASK-407).
            let corrupt = format!("{key} holds a checkpoint of 1/1");
            let other = ObjectBucket::new(memory, "");
            assert_eq!(
                recover(&other, test_cell(2), origin).await.unwrap_err(),
                Error::Corrupt(corrupt)
            );
        });
    }

    /// board 8543: a version recovered as a copy holds it, its cell's head gone (removed, or being
    /// removed, its checkpoints listed still) and a checkpoint older than the version's segment
    /// standing, is lost: never a walk from that checkpoint on with no head to name the segments,
    /// which panicked.
    #[test]
    fn versions_of_cells_whose_head_is_gone_are_lost() {
        futures::executor::block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let extent = || ExtentId::new(cell.id, writer.chain().next_sequence());
            let first = crate::testing::versioned_by(&writer, vec![(extent(), vec![1])], 1).await;
            assert_eq!(writer.checkpoint().await, Ok(Some(first)));
            let at = crate::testing::versioned_by(&writer, vec![(extent(), vec![2])], 2).await;
            assert!(at > first);
            let ring = writer.keys().clone();
            recover_version(&*bucket, cell, at, &ring).await.unwrap();
            bucket.delete(&layout::head(cell)).await.unwrap();
            let lost = recover_version(&*bucket, cell, at, &ring).await.map(|_| ());
            assert_eq!(lost, Err(Error::Lost(layout::head(cell))));
        });
    }

    /// Board 11554: `Decoded` bounds its strong idle cache by bytes and supports governor eviction,
    /// while still sharing any state held by an open caller through its weak `live` table and
    /// freeing oversized states immediately once their last caller drops.
    #[test]
    fn decoded_bounds_idle_states_by_bytes_and_evicts() {
        let make = |cell: u64, count: u64| {
            let mut state = State::new(test_cell(cell));
            for seq in 1..=count {
                state.extents.insert(
                    ExtentId::new(cell, seq),
                    Location { key: Arc::from(format!("seg/{cell}/{seq}")), offset: 0, len: 4096 },
                );
            }
            state
        };
        // Budget fits 4 extents (4 * ENTRY_BYTES), so two 3-extent states exceed it.
        let decoded = Decoded::with_max_bytes(4 * ENTRY_BYTES);
        let no_keys = extent_frame::NoKeys;
        let first =
            decoded.keep("cp/1", make(1, 3), test_cell(1), &no_keys, CachedAuth::Unauthenticated);
        assert_eq!(decoded.kept_bytes(), 3 * ENTRY_BYTES);
        let second =
            decoded.keep("cp/2", make(2, 3), test_cell(2), &no_keys, CachedAuth::Unauthenticated);
        // `cp/1` evicted from strong cache to stay within 4 * ENTRY_BYTES, but still shared while
        // `first` is held.
        assert_eq!(decoded.kept_bytes(), 3 * ENTRY_BYTES);
        assert!(Arc::ptr_eq(&decoded.get("cp/1", test_cell(1), &no_keys).unwrap(), &first));
        assert!(Arc::ptr_eq(&decoded.get("cp/2", test_cell(2), &no_keys).unwrap(), &second));
        drop(first);
        assert!(decoded.get("cp/1", test_cell(1), &no_keys).is_none());
        // Oversized state (6 extents > 4-extent budget) is shared while held, then gone on drop.
        // A small fork rebased onto it while it is live must not stay pinned in `states` either,
        // or its persistent map would retain the oversized base after both close.
        let huge = decoded.keep(
            "cp/huge",
            make(3, 6),
            test_cell(3),
            &no_keys,
            CachedAuth::Unauthenticated,
        );
        assert_eq!(decoded.kept_bytes(), 0);
        assert!(Arc::ptr_eq(&decoded.get("cp/huge", test_cell(3), &no_keys).unwrap(), &huge));
        let mut fork_state = make(3, 6);
        fork_state.extents.insert(
            ExtentId::new(30, 1),
            Location { key: "seg/30/1".into(), offset: 0, len: 4096 },
        );
        let fork = decoded.keep(
            "cp/huge-fork",
            fork_state,
            test_cell(3),
            &no_keys,
            CachedAuth::Unauthenticated,
        );
        assert_eq!(decoded.kept_bytes(), 0);
        assert!(Arc::ptr_eq(&decoded.get("cp/huge-fork", test_cell(3), &no_keys).unwrap(), &fork));
        drop(huge);
        drop(fork);
        assert!(decoded.get("cp/huge", test_cell(3), &no_keys).is_none());
        assert!(decoded.get("cp/huge-fork", test_cell(3), &no_keys).is_none());
        // Governor eviction drops remaining strong idle entries down to target.
        drop(second);
        let _warm = decoded.keep(
            "cp/warm",
            make(4, 2),
            test_cell(4),
            &no_keys,
            CachedAuth::Unauthenticated,
        );
        drop(_warm);
        assert_eq!(decoded.kept_bytes(), 2 * ENTRY_BYTES);
        assert_eq!(decoded.evict_to(0), 2 * ENTRY_BYTES);
        assert_eq!(decoded.kept_bytes(), 0);
        assert!(decoded.get("cp/warm", test_cell(4), &no_keys).is_none());
    }

    /// Reproducer: `Writer::acknowledge_with_checkpoint` writes `checkpoints/<through>.<epoch>`
    /// before `head::swap`. If promotion attempt 1 (epoch 1, e.g. multi-segment pre-copy) writes
    /// `checkpoints/1.1` and is fenced before `head::swap`, and promotion attempt 2 (epoch 2,
    /// quiesced retry) completes in fewer segments (`checkpoints/0.2`), then after the promoted
    /// cell writes live segment 1 (epoch 2) and cuts a version at segment 1, `newest_to` picks
    /// aborted `checkpoints/1.1` over live `checkpoints/0.2` because `(1, 1) > (0, 2)`, silently
    /// returning aborted epoch 1's state instead of live epoch 2's state.
    #[test]
    fn unacknowledged_earlier_epoch_checkpoint_does_not_corrupt_version_recovery() {
        use crate::cell::Kind;
        use crate::keys::testing as test_keys;
        use crate::layout::NewVersion;
        use crate::lifecycle::PromoteKeys;
        use extent_frame::spent::Spent;

        futures::executor::block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let cell = test_cell(7);
            let kms = test_keys::host_kms();
            let (kek_secret, kek) = crate::keys::new_cell_kek(&kms, cell).await.unwrap();
            let dek = crate::keys::wrap_dek(
                (&kek_secret, kek.generation),
                cell,
                1,
                &extent_frame::Secret::random(),
            );
            let pkeys =
                PromoteKeys { owner: 0xbeef, kek: Some(kek), deks: vec![dek], inherited: vec![] };
            lifecycle::promote_ephemeral(&*bucket, cell, Kind::RemovedFxfs, None, 1, &pkeys)
                .await
                .unwrap();

            // Attempt 1 (epoch 1): pre-copy stages segment 0 (continued) + cutover segment 1.
            let w1 = Writer::open_for_promotion(bucket.clone(), cell, 10).await.unwrap();
            assert_eq!(w1.epoch(), 1);
            let mut chain1 = w1.chain();
            let tag1 = chain1.tag(1);
            let ext_aborted = ExtentId::new(cell.id, 1 << crate::EPOCH_SHIFT);
            let seg0_ep1 = SegmentBuilder::continued(
                tag1,
                vec![(ext_aborted, b"aborted-ep1".to_vec())],
                &mut chain1,
            )
            .frame_as(w1.keys().encrypting(), w1.framing());
            let s0 = w1.add_segment(seg0_ep1).unwrap();
            let seg1_ep1 = SegmentBuilder::from(Commit {
                tag: tag1,
                root: Some(b"aborted-root-ep1".to_vec()),
                capacity: Some(1 << 20),
                next_sequence: (1 << crate::EPOCH_SHIFT) + 1,
                ..Commit::default()
            })
            .close(&mut chain1)
            .frame_as(w1.keys().encrypting(), w1.framing());
            let s1 = w1.add_segment(seg1_ep1).unwrap();
            assert_eq!((s0, s1), (0, 1));
            w1.upload(s0).await.unwrap();
            w1.upload(s1).await.unwrap();

            // Attempt 2 (epoch 2) takes the head before w1 swaps: w1 writes `checkpoints/1.1`
            // and is then fenced on `head::swap`.
            let w2 = Writer::open_for_promotion(bucket.clone(), cell, 20).await.unwrap();
            assert_eq!(w2.epoch(), 2);
            assert_eq!(
                w1.acknowledge_with_checkpoint(&Spent::default(), 100).await,
                Err(Error::Fenced)
            );
            assert!(
                bucket::head(&*bucket, &crate::testing::paths().checkpoint(cell, 1, 1))
                    .await
                    .unwrap()
                    .is_some(),
                "fenced attempt 1 left unacknowledged checkpoints/1.1 in the bucket"
            );

            // Attempt 2 (epoch 2) packs the cell into a single segment 0 and completes cutover.
            let mut chain2 = w2.chain();
            let ext_base = ExtentId::new(cell.id, 2 << crate::EPOCH_SHIFT);
            let seg0_ep2 = SegmentBuilder::from(Commit {
                tag: chain2.tag(1),
                extents: vec![(ext_base, b"live-base-ep2".to_vec())],
                root: Some(b"live-root-seg0-ep2".to_vec()),
                capacity: Some(1 << 20),
                next_sequence: (2 << crate::EPOCH_SHIFT) + 1,
                ..Commit::default()
            })
            .close(&mut chain2)
            .frame_as(w2.keys().encrypting(), w2.framing());
            let s0_ep2 = w2.add_segment(seg0_ep2).unwrap();
            assert_eq!(s0_ep2, 0);
            w2.upload(s0_ep2).await.unwrap();
            assert_eq!(
                w2.acknowledge_with_checkpoint(&Spent::default(), 100).await.unwrap(),
                Some(0)
            );

            // Promoted cell writes live segment 1 (epoch 2) and cuts version 1 at segment 1.
            let ext_live = ExtentId::new(cell.id, (2 << crate::EPOCH_SHIFT) + 1);
            let mut batch = SegmentBuilder::default();
            batch.commit(Commit {
                tag: chain2.tag(2),
                extents: vec![(ext_live, b"live-seg1-ep2".to_vec())],
                root: Some(b"live-root-seg1-ep2".to_vec()),
                next_sequence: (2 << crate::EPOCH_SHIFT) + 2,
                ..Commit::default()
            });
            let seg1_ep2 = batch
                .cut(NewVersion { id: 1, keep_last: None }, &mut chain2)
                .frame_as(w2.keys().encrypting(), w2.framing());
            let s1_ep2 = w2.add_segment(seg1_ep2).unwrap();
            assert_eq!(s1_ep2, 1);
            w2.upload(s1_ep2).await.unwrap();
            w2.acknowledge().await.unwrap();

            // Recovering version 1 at segment 1 MUST return live epoch 2's root and extents,
            // never aborted epoch 1's unacknowledged checkpoint at (segment=1, epoch=1).
            let recovered = recover_version(&*bucket, cell, 1, w2.keys()).await.unwrap();
            assert_eq!(
                recovered.state.root.as_deref(),
                Some(b"live-root-seg1-ep2".as_slice()),
                "recover_version must ignore unacknowledged checkpoints/1.1 from aborted epoch 1"
            );
            assert!(
                recovered.state.extents.contains_key(&ext_live),
                "recover_version must include live extent from segment 1 of epoch 2"
            );
            assert!(
                !recovered.state.extents.contains_key(&ext_aborted),
                "recover_version must not return extents from aborted epoch 1"
            );
        });
    }

    /// Reproducer: `recovery::checkpoint_at` obtains `keys = keys.ring(bucket, cell).await?` but
    /// builds `Checkpoints::new(bucket, 0)` without `.holding(&keys)`. `state_at` therefore reads
    /// segment footers and base checkpoints keyless (checking only unkeyed CRC32C, never MACs) and
    /// then `checkpoint_at` re-signs the unauthenticated state under the cell's real DEK —
    /// laundering tampered bucket metadata into a validly authenticated checkpoint.
    #[test]
    fn checkpoint_at_verifies_macs_before_resigning_checkpoint() {
        futures::executor::block_on(async {
            let memory = Arc::new(InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(memory.clone(), ""));
            let cell = test_cell(9);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let mut chain = writer.chain();
            let seg0 = SegmentBuilder::from(Commit {
                tag: chain.tag(1),
                root: Some(b"legit-root".to_vec()),
                ..Commit::default()
            })
            .close(&mut chain)
            .frame_as(writer.keys().encrypting(), writer.framing());
            let at = writer.add_segment(seg0).unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();

            // Tamper segment 0 in the bucket: valid CRC32C, but authenticated under a forged DEK.
            let fake_dek = extent_frame::Secret::random();
            let fake_key = extent_frame::KeyId { cell: cell.id, generation: 1 };
            let mut forged_chain =
                crate::layout::Chain::new(cell, writer.epoch(), 0, writer.chain().next_sequence());
            let forged_seg0 = SegmentBuilder::from(Commit {
                tag: forged_chain.tag(1),
                root: Some(b"forged-root".to_vec()),
                ..Commit::default()
            })
            .close(&mut forged_chain)
            .frame((&fake_dek, fake_key));
            let seg_key = writer.paths().segment(cell, at, writer.epoch());
            crate::bucket::Bucket::put(
                &*bucket,
                &seg_key,
                forged_seg0.segment.read().unwrap().into(),
                crate::bucket::PutMode::Overwrite,
            )
            .await
            .unwrap();

            // Sanity check: authenticated recovery on a fresh bucket rejects the tampered segment.
            let verifier = ObjectBucket::new(memory.clone(), "");
            assert!(
                recover_version(&verifier, cell, at, writer.keys()).await.is_err(),
                "authenticated recover_version must reject tampered segment MAC"
            );

            // `checkpoint_at` MUST reject the tampered segment rather than laundering it into a
            // newly signed checkpoint under the cell's real DEK.
            let res =
                checkpoint_at(&*bucket, cell, at, crate::keys::Parents::Held(writer.keys())).await;
            assert!(
                res.is_err(),
                "checkpoint_at must verify segment MACs before signing a checkpoint; \
                 instead it succeeded and laundered forged state into {}",
                writer.paths().checkpoint(cell, at, writer.epoch())
            );
        });
    }

    /// Reproducer: `Checkpoints::read_key` inserts checkpoints decoded keyless (e.g. by
    /// `mirror::copy` via `Checkpoints::new(bucket, 1)` -> `recover_at`) into the host-shared
    /// `ObjectBucket::decoded()` cache. Subsequent authenticated recoveries (`recover_from` /
    /// `recover_version` with `.holding(&ring)`) hit that cache entry and silently accept the
    /// tampered checkpoint without ever verifying its MAC.
    #[test]
    fn keyless_checkpoint_read_does_not_poison_decoded_cache_for_authenticated_recovery() {
        futures::executor::block_on(async {
            let memory = Arc::new(InMemory::new());
            let setup = Arc::new(ObjectBucket::new(memory.clone(), ""));
            let cell = test_cell(10);
            lifecycle::create(&*setup, cell, 0).await.unwrap();
            let writer = Writer::open(setup.clone(), cell, 10, 0).await.unwrap();
            let mut chain = writer.chain();
            let seg0 = SegmentBuilder::from(Commit {
                tag: chain.tag(1),
                root: Some(b"legit-root".to_vec()),
                ..Commit::default()
            })
            .close(&mut chain)
            .frame_as(writer.keys().encrypting(), writer.framing());
            let at = writer.add_segment(seg0).unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            assert_eq!(writer.checkpoint().await.unwrap(), Some(at));
            let head = crate::head::get(&*setup, cell).await.unwrap().unwrap();
            let cp_key = writer.paths().checkpoint(cell, at, writer.epoch());

            // Tamper the checkpoint in the bucket: valid CRC32C, wrong DEK (invalid MAC).
            let mut forged = State::new(cell);
            forged.through = Some(at);
            forged.root = Some(b"forged-checkpoint-root".to_vec());
            let fake_dek = extent_frame::Secret::random();
            let fake_key = extent_frame::KeyId { cell: cell.id, generation: 1 };
            let forged_bytes = crate::checkpoint::encode(&forged, (&fake_dek, fake_key));
            crate::bucket::Bucket::put(
                &*setup,
                &cp_key,
                forged_bytes.into(),
                crate::bucket::PutMode::Overwrite,
            )
            .await
            .unwrap();

            // Sanity check: on a clean host bucket, authenticated recovery rejects the tampered CP.
            let clean = ObjectBucket::new(memory.clone(), "");
            assert!(
                recover_from(&clean, cell, None, Some(head.clone()), writer.keys()).await.is_err(),
                "authenticated recover_from must reject tampered checkpoint MAC"
            );

            // On a host bucket where a keyless caller (like `mirror::copy` calling
            // `Checkpoints::new(bucket, 1)` -> `recover_at`) reads the tampered checkpoint first,
            // a subsequent authenticated `recover_from` MUST STILL reject the invalid MAC.
            let host = ObjectBucket::new(memory, "");
            let keyless = Checkpoints::new(&host, 1);
            let _ = recover_at(&keyless, cell, at).await.unwrap();

            let auth = recover_from(&host, cell, None, Some(head), writer.keys()).await;
            assert!(
                auth.is_err(),
                "authenticated recover_from must not accept an unauthenticated checkpoint cached \
                 by a keyless read (got root {:?})",
                auth.ok().and_then(|r| r.state.root)
            );
        });
    }

    /// Reproducer: `extent_frame::Opening::of` returns `Ok(Opening::Locked(key))` for
    /// `Encryption::Encrypted` when `keys.dek(key)` is `None` even though `keys.encrypted()` is
    /// true, and `recovery::segment_footer` calls `tail.open(&keys.of(cell.id))?` without checking
    /// `parts.opens()`. An untrusted bucket can replace a segment with a forged footer framed
    /// under an unheld `KeyId` and an attacker DEK, and authenticated `recover_from` silently
    /// accepts the forged root without verifying any MAC.
    #[test]
    fn recovery_must_reject_forged_segment_footer_with_unheld_encrypted_key_id() {
        futures::executor::block_on(async {
            let memory = Arc::new(InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(memory.clone(), ""));
            let cell = test_cell(11);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let mut chain = writer.chain();
            let seg0 = SegmentBuilder::from(Commit {
                tag: chain.tag(1),
                root: Some(b"legit-root".to_vec()),
                ..Commit::default()
            })
            .close(&mut chain)
            .frame_as(writer.keys().encrypting(), writer.framing());
            let at = writer.add_segment(seg0).unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            // The head as its writer acknowledged segment 0 (of layout 39, past its state's end).
            let head = writer.head().await;

            // Overwrite segment 0 with a forged segment framed under a random attacker DEK and
            // an unheld KeyId generation (999) not present in `writer.keys()`.
            let attacker_dek = extent_frame::Secret::random();
            let unheld_key = extent_frame::KeyId { cell: cell.id, generation: 999 };
            let mut forged_chain =
                crate::layout::Chain::new(cell, writer.epoch(), 0, writer.chain().next_sequence());
            let forged_seg0 = SegmentBuilder::from(Commit {
                tag: forged_chain.tag(1),
                root: Some(b"forged-segment-root".to_vec()),
                ..Commit::default()
            })
            .close(&mut forged_chain)
            .frame((&attacker_dek, unheld_key));
            let seg_key = writer.paths().segment(cell, at, writer.epoch());
            crate::bucket::Bucket::put(
                &*bucket,
                &seg_key,
                forged_seg0.segment.read().unwrap().into(),
                crate::bucket::PutMode::Overwrite,
            )
            .await
            .unwrap();

            let verifier = ObjectBucket::new(memory, "");
            let recovered = recover_from(&verifier, cell, None, Some(head), writer.keys()).await;
            assert!(
                recovered.is_err(),
                "authenticated recover_from must reject a forged segment footer with an unheld \
                 Encrypted KeyId; instead it recovered root {:?}",
                recovered.ok().and_then(|r| r.state.root)
            );
        });
    }

    /// Reproducer: keyless `cladefs-gc` recovery (`recover_keys` -> `attempt_keys`) decodes
    /// unauthenticated checkpoint tails without rejecting `cp_state.through == Some(u64::MAX)`,
    /// and then computes `from = through + 1` unchecked (likewise in `walk_keys` and `attempt`).
    /// On a cell whose head names `checkpoint: Some((u64::MAX, 1))` with a checkpoint claiming
    /// `through == Some(u64::MAX)`, `recover_keys` panics with integer overflow in debug builds
    /// (permanently DoS'ing GC sweeps) or wraps `from` to `0` in release builds (replaying
    /// segments from 0 on top of the checkpoint).
    #[test]
    fn recover_keys_must_not_overflow_on_checkpoint_through_u64_max() {
        futures::executor::block_on(async {
            let bucket = ObjectBucket::new(Arc::new(InMemory::new()), "");
            let cell = test_cell(19);
            let mut state = State::new(cell);
            state.through = Some(u64::MAX);
            let cp_bytes = crate::checkpoint::encode(&state, crate::testing::encrypting(cell));
            let cp_key = crate::testing::paths().checkpoint(cell, u64::MAX, 1);
            crate::bucket::Bucket::put(
                &bucket,
                &cp_key,
                cp_bytes.into(),
                crate::bucket::PutMode::Overwrite,
            )
            .await
            .unwrap();

            let mut head = Head::of(crate::record::Made::Root, 1);
            head.epoch = 1;
            head.checkpoint = Some((u64::MAX, 1));
            crate::bucket::Bucket::put(
                &bucket,
                &layout::head(cell),
                layout::encode_head(&head).into(),
                crate::bucket::PutMode::Overwrite,
            )
            .await
            .unwrap();

            let checkpoints = Checkpoints::new(&bucket, 1);
            let res = recover_keys(&checkpoints, cell, None, None).await;
            assert!(
                matches!(res, Err(Error::Corrupt(_))),
                "recover_keys must reject an untrusted checkpoint with through == Some(u64::MAX) \
                 as Corrupt instead of overflowing/wrapping `through + 1` (got {:?})",
                res.err()
            );
        });
    }

    /// Board 14525: a crafted or corrupt head naming its own cell as its origin must be rejected
    /// as `Corrupt` at `Head::decode` and must never recurse without bound in `recovery.rs`.
    #[test]
    fn self_origin_head_is_refused_without_recursion() {
        futures::executor::block_on(async {
            let bucket = ObjectBucket::new(Arc::new(InMemory::new()), "");
            let cell = test_cell(25);
            let self_origin = Origin { parent: cell, at: 0, epoch: 1 };
            for made in [
                crate::record::Made::Clone(self_origin),
                crate::record::Made::Forking { origin: self_origin, version: 1 },
            ] {
                let mut head = Head::of(made, 1);
                head.epoch = 1;
                let bytes = layout::encode_head(&head);
                let decoded = Head::decode(cell, &bytes);
                assert!(
                    matches!(decoded, Err(Error::Corrupt(_))),
                    "Head::decode must reject self-origin head {made:?} as Corrupt (got {decoded:?})"
                );

                crate::bucket::Bucket::put(
                    &bucket,
                    &layout::head(cell),
                    bytes.into(),
                    crate::bucket::PutMode::Overwrite,
                )
                .await
                .unwrap();

                let checkpoints = Checkpoints::new(&bucket, 1);
                let direct =
                    state_of_origin(&checkpoints, (self_origin, None), cell, &mut BTreeSet::new())
                        .await;
                assert!(
                    matches!(direct, Err(Attempt::Failed(Error::Corrupt(_)))),
                    "state_of_origin must reject self-origin without recursing"
                );
                let recovered = recover_keys(&checkpoints, cell, None, None).await;
                assert!(
                    matches!(recovered, Err(Error::Corrupt(_))),
                    "recover_keys must reject self-origin head as Corrupt (got {:?})",
                    recovered.err()
                );
            }
        });
    }

    /// Board 15702: `recover_version_with_head` reuses the already-fetched head and probes the
    /// exact checkpoint key directly (0 LISTs, 0 extra head GETs), and `checkpoint_at_with` reuses
    /// both `known_head` and `known_state` (and probes via `HEAD`, never `LIST`).
    #[test]
    fn recover_version_with_head_and_checkpoint_at_with_avoid_redundant_gets_and_lists() {
        futures::executor::block_on(async {
            let memory = Arc::new(InMemory::new());
            let setup = Arc::new(ObjectBucket::new(memory.clone(), ""));
            let cell = test_cell(23);
            lifecycle::create(&*setup, cell, 0).await.unwrap();
            let writer = Writer::open(setup.clone(), cell, 1, 0).await.unwrap();
            let mut chain = writer.chain();
            let seg0 = SegmentBuilder::from(Commit {
                tag: chain.tag(1),
                root: Some(b"v1-root".to_vec()),
                ..Commit::default()
            })
            .close(&mut chain)
            .frame_as(writer.keys().encrypting(), writer.framing());
            let at = writer.add_segment(seg0).unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            // The head as its writer acknowledged segment 0 (of layout 39, past its state's end).
            let head = writer.head().await;

            // 1) Before any checkpoint exists: `recover_version_with_head` falls back to walk and
            // reports `exact_checkpoint == false`.
            let cold_bucket = ObjectBucket::new(memory.clone(), "");
            let (recovered, exact_before) =
                recover_version_with_head(&cold_bucket, cell, Some(&head), at, writer.keys())
                    .await
                    .unwrap();
            assert!(!exact_before);
            assert_eq!(recovered.state.root.as_deref(), Some(b"v1-root".as_slice()));
            let state_arc = recovered.layer.unwrap();

            // 2) `checkpoint_at_with` with `known_head` + `known_state` writes the checkpoint
            // using 1 HEAD + 1 PUT (0 GETs, 0 LISTs).
            let cp_writer = ObjectBucket::new(memory.clone(), "");
            let before_cp = cp_writer.stats();
            checkpoint_at_with(
                &cp_writer,
                cell,
                at,
                crate::keys::Parents::Held(writer.keys()),
                Some(&head),
                Some(&state_arc),
            )
            .await
            .unwrap();
            let after_cp = cp_writer.stats();
            assert_eq!(
                after_cp.requests[crate::object_bucket::Request::List as usize]
                    - before_cp.requests[crate::object_bucket::Request::List as usize],
                0,
                "checkpoint_at_with must probe via HEAD, never LIST"
            );
            assert_eq!(
                after_cp.requests[crate::object_bucket::Request::Get as usize]
                    - before_cp.requests[crate::object_bucket::Request::Get as usize],
                0,
                "checkpoint_at_with with known_head + known_state must not re-GET head or segments"
            );

            // 3) Once the checkpoint exists: `recover_version_with_head` takes 1 GET, 0 LISTs,
            // and reports `exact_checkpoint == true`.
            let warm_cp = ObjectBucket::new(memory.clone(), "");
            let before_rec = warm_cp.stats();
            let (recovered2, exact_after) =
                recover_version_with_head(&warm_cp, cell, Some(&head), at, writer.keys())
                    .await
                    .unwrap();
            let after_rec = warm_cp.stats();
            assert!(exact_after);
            assert_eq!(recovered2.state.root.as_deref(), Some(b"v1-root".as_slice()));
            assert_eq!(
                after_rec.requests[crate::object_bucket::Request::List as usize]
                    - before_rec.requests[crate::object_bucket::Request::List as usize],
                0,
                "recover_version_with_head must hit direct checkpoint GET without LIST"
            );
            assert_eq!(
                after_rec.requests[crate::object_bucket::Request::Get as usize]
                    - before_rec.requests[crate::object_bucket::Request::Get as usize],
                1,
                "recover_version_with_head with Some(&head) must perform exactly 1 GET"
            );

            // 4) `checkpoint_at_with` when checkpoint already exists: 1 HEAD, 0 GETs, 0 LISTs, 0 PUTs.
            let check_only = ObjectBucket::new(memory.clone(), "");
            let before_chk = check_only.stats();
            checkpoint_at_with(
                &check_only,
                cell,
                at,
                crate::keys::Parents::Held(writer.keys()),
                Some(&head),
                Some(&state_arc),
            )
            .await
            .unwrap();
            let after_chk = check_only.stats();
            assert_eq!(
                after_chk.requests[crate::object_bucket::Request::List as usize]
                    - before_chk.requests[crate::object_bucket::Request::List as usize],
                0
            );
            assert_eq!(
                after_chk.requests[crate::object_bucket::Request::Get as usize]
                    - before_chk.requests[crate::object_bucket::Request::Get as usize],
                0
            );
            assert_eq!(
                after_chk.requests[crate::object_bucket::Request::Create as usize]
                    - before_chk.requests[crate::object_bucket::Request::Create as usize],
                0
            );
        });
    }

    /// Board 15782 (RewindVM Wave 8n `lifecycle_acl`, recording `21ba542c3242ff64`):
    /// when a version was cut at `(at, epoch = E1)` and a later writer (`epoch = E2 > E1`)
    /// wrote `checkpoints/{E2}.{at}` while `checkpoints/{E1}.{at}` does not exist,
    /// `recover_version_with_head` must return `exact_checkpoint == false` so cross-cell forks do
    /// not skip `checkpoint_at_with` and leave the child failing with `Error::Lost` on
    /// `checkpoints/{E1}.{at}`.
    #[test]
    fn recover_version_with_head_does_not_confirm_wrong_epoch_checkpoint() {
        futures::executor::block_on(async {
            let memory = Arc::new(InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(memory.clone(), ""));
            let parent = test_cell(24);
            let child = test_cell(25);
            let version_id = 77u64;

            lifecycle::create(&*bucket, parent, 0).await.unwrap();
            let writer1 = Writer::open(bucket.clone(), parent, 1, 0).await.unwrap();
            let mut chain = writer1.chain();
            let mut batch = SegmentBuilder::default();
            batch.commit(Commit {
                tag: chain.tag(1),
                root: Some(b"epoch1-version-root".to_vec()),
                ..Commit::default()
            });
            let seg0 = batch
                .cut(layout::NewVersion { id: version_id, keep_last: None }, &mut chain)
                .frame_as(writer1.keys().encrypting(), writer1.framing());
            let at = writer1.add_segment(seg0).unwrap();
            let v1_epoch = writer1.epoch();
            writer1.upload(at).await.unwrap();
            writer1.acknowledge().await.unwrap();
            drop(writer1);

            // A later writer takes over at epoch 2 and checkpoints segment `at` under epoch 2,
            // leaving `checkpoints/{v1_epoch}.{at}` absent.
            let writer2 = Writer::open(bucket.clone(), parent, 2, 0).await.unwrap();
            assert!(writer2.epoch() > v1_epoch);
            let ckpt_seg = writer2.checkpoint().await.unwrap();
            assert_eq!(ckpt_seg, Some(at));
            let wrong_epoch_key = writer2.paths().checkpoint(parent, at, writer2.epoch());
            let exact_epoch_key = crate::testing::paths().checkpoint(parent, at, v1_epoch);
            assert!(crate::bucket::head(&*bucket, &wrong_epoch_key).await.unwrap().is_some());
            assert!(crate::bucket::head(&*bucket, &exact_epoch_key).await.unwrap().is_none());

            let head = crate::head::get(&*bucket, parent).await.unwrap().unwrap();
            let (recovered, exact) =
                recover_version_with_head(&*bucket, parent, Some(&head), at, writer2.keys())
                    .await
                    .unwrap();
            assert!(
                !exact,
                "loading a checkpoint from epoch {} must not confirm exact_checkpoint for epoch {}",
                writer2.epoch(),
                v1_epoch
            );
            assert_eq!(recovered.state.root.as_deref(), Some(b"epoch1-version-root".as_slice()));

            // With `exact == false`, `Uploader::forked` passes `CheckpointHint::State`, which must
            // materialize `checkpoints/{v1_epoch}.{at}` so opening the cross-cell child succeeds.
            let origin = layout::Origin { parent, at, epoch: v1_epoch };
            let state_arc = recovered.layer.unwrap();
            lifecycle::fork_version_keyed_with(
                &*bucket,
                child,
                version_id,
                origin,
                (100, None),
                crate::keys::Parents::Held(writer2.keys()),
                lifecycle::CheckpointHint::State(&state_arc),
            )
            .await
            .unwrap();
            assert!(
                crate::bucket::head(&*bucket, &exact_epoch_key).await.unwrap().is_some(),
                "fork_version_keyed_with must create exact checkpoint {exact_epoch_key}"
            );

            let child_recovered =
                recover_under(&*bucket, child, Some(origin), writer2.keys()).await.unwrap();
            assert_eq!(
                child_recovered.state.root.as_deref(),
                Some(b"epoch1-version-root".as_slice())
            );
        });
    }

    /// Board 14553: `KeyReplay` interns segment keys once per segment (`u32` IDs instead of a
    /// heap-allocated `String` per extent), skips `State::lengths`/`State::spent`, and preserves
    /// exact live keys across seals, overwrites, frees, own objects, and continued commits.
    #[test]
    fn key_replay_interns_segment_keys_and_skips_unused_metadata() {
        let cell = test_cell(42);
        let foreign = test_cell(99);
        let mut state = State::of(cell, KeyReplay::new(cell, true));

        // Segment 0 seals 2,000 local extents plus 1 relocated foreign-cell extent in one segment.
        let mut seg0_extents: Vec<(ExtentId, u64, u64)> = (0..2_000u64)
            .map(|seq| (ExtentId { cell: cell.id, sequence: seq }, seq * 4096, 4096))
            .collect();
        seg0_extents.push((ExtentId { cell: foreign.id, sequence: 7 }, 2_000 * 4096, 4096));
        let footer0 = layout::Footer {
            cell,
            segment: 0,
            epoch: 1,
            contents: layout::Contents {
                extents: seg0_extents,
                next_sequence: 2_000,
                commits: vec![1],
                ..layout::Contents::default()
            },
        };
        state.apply(&footer0, 8 * 1024 * 1024 + 4096, crate::testing::paths());

        assert_eq!(
            state.extents.key_ids.len(),
            1,
            "all 2,001 extents share 1 interned segment key"
        );
        assert_eq!(state.extents.own_local.len(), 2_000);
        assert_eq!(state.extents.own_other.len(), 1);
        assert!(state.lengths.is_empty(), "KeyReplay skips unused State::lengths");
        assert_eq!(state.spent, Spent::default(), "KeyReplay skips unused State::spent");

        // Segment 1 frees all extents from segment 0 (local + foreign) and seals 500 new extents
        // + 1 own object.
        let mut frees: Vec<ExtentId> =
            (0..2_000u64).map(|seq| ExtentId { cell: cell.id, sequence: seq }).collect();
        frees.push(ExtentId { cell: foreign.id, sequence: 7 });
        let seg1_extents: Vec<(ExtentId, u64, u64)> = (2_000..2_500u64)
            .map(|seq| (ExtentId { cell: cell.id, sequence: seq }, (seq - 2_000) * 4096, 4096))
            .collect();
        let footer1 = layout::Footer {
            cell,
            segment: 1,
            epoch: 1,
            contents: layout::Contents {
                extents: seg1_extents,
                own: vec![(9_999, 4096)],
                frees,
                next_sequence: 10_000,
                commits: vec![2],
                ..layout::Contents::default()
            },
        };
        state.apply(&footer1, 2 * 1024 * 1024, crate::testing::paths());

        // seg0's key must be reclaimed immediately once all 2,001 of its extents are freed
        // (review 437 #2767).
        assert_eq!(
            state.extents.key_ids.len(),
            2,
            "seg0 key reclaimed on free; only seg1 and 1 live own object remain interned"
        );
        assert_eq!(state.extents.own_local.len(), 501);
        assert!(state.extents.own_other.is_empty());
        assert!(state.lengths.is_empty());
        assert_eq!(state.spent, Spent::default());

        // Repeatedly sealing and freeing own objects must reuse slots and keep key_ids bounded by
        // the live set (review 437 #2767).
        for round in 0..50u64 {
            let seq = 20_000 + round;
            let seal_footer = layout::Footer {
                cell,
                segment: 2 + round * 2,
                epoch: 1,
                contents: layout::Contents {
                    own: vec![(seq, 4096)],
                    next_sequence: seq + 1,
                    commits: vec![3 + round * 2],
                    ..layout::Contents::default()
                },
            };
            state.apply(&seal_footer, 4096, crate::testing::paths());
            let free_footer = layout::Footer {
                cell,
                segment: 3 + round * 2,
                epoch: 1,
                contents: layout::Contents {
                    frees: vec![ExtentId { cell: cell.id, sequence: seq }],
                    next_sequence: seq + 1,
                    commits: vec![4 + round * 2],
                    ..layout::Contents::default()
                },
            };
            state.apply(&free_footer, 4096, crate::testing::paths());
        }
        assert_eq!(
            state.extents.key_ids.len(),
            2,
            "freed own-object keys must be reclaimed rather than retained across rounds"
        );
        assert!(
            state.extents.keys.len() <= 4,
            "reclaimed key ID slots must be reused (slots={})",
            state.extents.keys.len()
        );

        let mut named = FxHashSet::default();
        let shadowed = state.extents.into_named_and_shadowed(&mut named);
        assert!(!shadowed.is_empty());
        assert!(shadowed.contains(&ExtentId { cell: foreign.id, sequence: 7 }));
        let expected_seg1 = crate::testing::paths().segment(cell, 1, 1);
        let expected_own =
            crate::testing::paths().extent(cell, 1, 1, ExtentId { cell: cell.id, sequence: 9_999 });
        assert_eq!(
            named.len(),
            2,
            "seg0 and churned own objects freed; only seg1 and live own remain"
        );
        assert!(named.contains(&expected_seg1));
        assert!(named.contains(&expected_own));
    }

    /// Board 14553: replaying a representative 500,000-extent cell across 125 segments stays far
    /// below the 128 MiB Workers isolate memory cap (interning reduces per-extent storage to
    /// `(u64, u32)` for local extents with zero per-extent heap `String` allocations).
    #[test]
    fn key_replay_400k_extents_stays_well_under_128_mib() {
        let cell = test_cell(43);
        let mut state = State::of(cell, KeyReplay::new(cell, false));
        for seg in 0..125u64 {
            let base = seg * 4_000;
            let extents: Vec<(ExtentId, u64, u64)> = (0..4_000u64)
                .map(|i| (ExtentId { cell: cell.id, sequence: base + i }, i * 4096, 4096))
                .collect();
            let footer = layout::Footer {
                cell,
                segment: seg,
                epoch: 1,
                contents: layout::Contents {
                    extents,
                    next_sequence: base + 4_000,
                    commits: vec![seg + 1],
                    ..layout::Contents::default()
                },
            };
            state.apply(&footer, 16 * 1024 * 1024, crate::testing::paths());
        }
        assert_eq!(state.extents.own_local.len(), 500_000);
        assert!(state.extents.own_other.is_empty());
        assert_eq!(state.extents.key_ids.len(), 125);
        let approx_own_bytes =
            state.extents.own_local.capacity() * (std::mem::size_of::<(u64, u32)>() + 1);
        assert!(
            approx_own_bytes < 24 * 1024 * 1024,
            "500k interned entries must stay well below 24 MiB (got {approx_own_bytes} bytes)"
        );
        let mut named = FxHashSet::default();
        let _ = state.extents.into_named_and_shadowed(&mut named);
        assert_eq!(named.len(), 125);
    }
}
