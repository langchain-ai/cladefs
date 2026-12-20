// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The collector (`cladefs-gc`): the only thing that deletes.
//!
//! cladefs: it collects a cell at a time (doc-7, Garbage collection; TASK-395): a pass over a cell
//! takes the cell's collector lease, lists the cell's prefix, and reads and deletes what is there
//! alone, beside passes over other cells, which it neither fences nor waits for. Everything it
//! decides by is under the cell's prefix: its cells' objects, its lease, and the references of
//! forks of its cells in other cells ([`layout::reference`]). What its cells inherited from other
//! cells it reads there, and never deletes: those cells keep it, by the references of the forks
//! that inherited it. A sweep over every cell is a pass over each: one after another
//! ([`Collector::collect`]), or many at once, by processes any number of them ([`crate::sweep`]);
//! the cells are found by delimiter listings, a page at a time, listing none of their objects
//! ([`crate::cell::listed`]).
//!
//! cladefs: a pass holds its cell by the cell's lease (`<C>gc/lease`, [`passed::CollectorLease`],
//! TASK-395.5) for as long as its collector's [`Holding`] says, renewing it as it goes and letting
//! it go as it ends: another pass, of this process or another, finds the cell held and leaves it,
//! as it leaves one whose last pass ended since its sweep began, without waiting ([`Error::Left`]).
//! A pass of a process gone holds its cell until its lease expires: the next sweep after that
//! takes it, fencing it. The lease's time only spreads the work: a pass that takes a cell another
//! still works on fences it as before, and the one fenced deletes nothing.
//!
//! A pass takes its cell's lease, lists every object of the cell, and only then reads what
//! cells need. An object written after the listing is no candidate, which is what makes reading
//! the cells' states after it safe: what a state names was either listed, and is seen as
//! needed, or not, and is left.
//!
//! The live cells are those whose records are not deleted, and the children of forks in live
//! cells' states, of the cell, which get their records only once their forks are acknowledged.
//! What they need is what recovering them reads, the objects holding the extents their states
//! name, and each one's segments past its end, which may
//! be uploaded and not yet in it. Segments go only once a checkpoint covers them, so that a reader
//! that finds one missing knows, from the checkpoints, whether it is the cell's end.
//!
//! cladefs: a fork of the cell to a child in another cell is kept by the origin: the
//! parent's whole state at the end of the segment it was forked at, the objects holding the
//! extents it names, and what recovering it reads
//! (TASK-395.4). It is kept while a reference names it, whatever the child frees of it since: the
//! collector is conservative, reclaiming late rather than reading other cells to find what their
//! cells still hold. An origin shared by many references, a version cloned many times, is
//! recovered once. The references are listed after the states, by their origins' prefixes
//! ([`referenced`]). Forks in the live
//! cells' states to other cells keep their origins too, as a fork's child may lack its
//! reference yet. A cell with no live cell and no reference is reclaimed whole, but its records
//! and its object; and its pass retires the references of its deleted children under their
//! parents' cells, computing them from the records' origins, never listing them: the one delete a
//! pass makes outside its cell. cladefs: its records and object go too, with its head and lease,
//! if every record of it is a deleted root's or clone's made, of an ID an allocator gave, which
//! no recorder makes again; and a clone's reference retires unmarked ([`Pass::removal`],
//! TASK-455).
//!
//! A fork of a version is its child's record alone (doc-20): its child names what the version
//! names, and a pass that read the version dropped lists the records after that, and so finds
//! every child whose fork can succeed ([`lifecycle::fork_version`]). A child still being made of a
//! version dropped the pass gives up on, first ([`abandon`]): nothing relies on it, and it may name
//! what is gone, which would stop this pass and every other.
//!
//! A state read names no fork deleted before it, a writer's checkpoint dropping those, and the
//! fork's record and its children's may have come after the pass listed the records. So it lists
//! them again after it read the states, and recovers what it finds, again while a state it read
//! may have dropped a fork: while it recovers a cell with a checkpoint of its own. A record made
//! after that names what the pass kept, or what it never listed: what a fork after a state read
//! inherited, that state holds, or a later object; and a fork before it that state names.
//!
//! cladefs: it compacts nothing, and holds no key (doc-27): writers relocate out of their cells'
//! sparse segments themselves, in commits of their own, and what a pass keeps and deletes it
//! decides by metadata alone, authenticated, not encrypted.
//!
//! A pass reads records and recovers cells many at once, and deletes objects in batches where the
//! backend deletes so (TASK-395.5); what forks inherited together, their parent's state where they
//! were forked, it reads once and takes once for them all; and a pass reads a record again only
//! once it changed ([`Collector`], TASK-92.7).
//!
//! cladefs: a pass records in its cell's lease, as it ends, what the next pass goes by
//! ([`crate::passed`], TASK-395.6, TASK-395.8): the digest of its listing of the cell, and what the
//! cell takes, by kind. A pass whose listing is the one recorded decides what the recorded pass
//! did, everything it decides by being under the cell's prefix: it recovers nothing, and deletes
//! nothing ([`Collector::collect_cell`]). An idle cell costs a pass its lease's read and one
//! listing, a look that writes nothing (TASK-455).
//!
//! cladefs: a cell holding the moves the collector made in formats before 28 is refused
//! ([`Error::Format`], [`Kind::Former`]): nothing of this format reads them.
//!
//! cladefs: a dry run deletes nothing (TASK-264): it ([`Collector::dry_run_cell`]) writes nothing
//! at all, the lease neither, and says what a pass would delete, and what references it would
//! retire. The mark-only passes that wrote what they would delete to the bucket, which every
//! reader of a cell watched, went pre-production (board 10545): a dry run's logs say as much,
//! touching neither the bucket nor its readers' path.

#[cfg(feature = "full")]
pub mod explain;

use crate::bucket::{self, Bucket, Meta};
use crate::gc_metrics::{CellSample, ObjectSample, Observer};
use crate::layout::Head;
use crate::layout::{self, CellData, CellId, Keeper, Kind, Origin, Role};
use crate::passed::{self, CollectorLease, LeaseTaking, Listed, Passed, Usage};
use crate::recovery::{self, Checkpoints};
use crate::{Error, Left, lifecycle, rules};
use futures::StreamExt as _;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// How many cells a pass recovers at once, and how many origins' states.
#[cfg(not(target_arch = "wasm32"))]
const RECOVERIES_AT_ONCE: usize = 16;
#[cfg(target_arch = "wasm32")]
const RECOVERIES_AT_ONCE: usize = 1;

/// cladefs: how a collector's passes hold their cells (TASK-395.5): the default holds none, its
/// passes taking their cells whatever another holds, but a pass holding it for a time, as the
/// tests' and the simulation's race, the later fencing the earlier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holding {
    /// How long a pass holds its cell, in milliseconds by the backend's clock, from when it takes
    /// the lease or last renews it, which it does between its steps; 0: not at all (its lease's
    /// `until` 0), a pass after it taking the cell at once. Long enough for the longest step of a
    /// pass over the largest cell: one that takes longer is taken from, fenced, and deletes
    /// nothing.
    pub lease: u64,
    /// When its sweep began, by the backend's clock, if it is a sweep's: a pass leaves its cell to
    /// another's that ended since ([`crate::Left::Swept`]), so that processes sweeping at once
    /// split the cells rather than go over each other's again.
    pub since: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The objects of the cell it deleted. Retirement marks in a mirror are the
    /// collector's own bookkeeping, excluded whether it keeps the copy or removes it.
    pub deleted: usize,
    /// cladefs: the references of the cell's deleted children it retired, under their parents'
    /// cells (TASK-395.4), once, whether there or not, as it can't tell without listing other
    /// cells; and those of its own it deleted, marked, written again since their retirements
    /// (TASK-395.13).
    pub retired: usize,
    /// cladefs: the bytes of what it deleted, as listed (TASK-395.5).
    pub deleted_bytes: u64,
    /// cladefs: the passes that skipped their cells, each unchanged since its last pass
    /// (TASK-395.6).
    pub skipped: usize,
    /// cladefs: the cells it removed whole, dead, their objects counted in `deleted` (TASK-455).
    pub removed: usize,
    /// cladefs: the cells it left as a take of them was mid-way, the record's epoch past the newest
    /// state's (doc-33, rule `states_trusted`), deleting nothing of them: a late state of the writer
    /// taken over may be newer than what its taker carries. Their listings recorded, a pass skips
    /// them until they change: the taker's first state lands, or another take.
    pub taking: usize,
}

impl std::ops::AddAssign for Report {
    fn add_assign(&mut self, other: Self) {
        self.deleted += other.deleted;
        self.retired += other.retired;
        self.deleted_bytes += other.deleted_bytes;
        self.skipped += other.skipped;
        self.removed += other.removed;
        self.taking += other.taking;
    }
}

/// cladefs: what a sweep's passes may delete together (board 8529): so many objects, and so many
/// bytes of them as listed, each bounded or not. A pass takes from it what it is about to delete,
/// all of it or none, before it deletes any of it ([`Collector::budget`]): the objects of its cell
/// and their bytes, its dead cell's head if it removes it, and the references it retires, of no
/// bytes; not its own lease, nor what moves rather than goes: the references a mirror it resumes
/// copies to another bucket before it retires them, and the copies elsewhere of those it retires
/// (`mirror::Here::retire`), counted once as the references they are. Once one take is refused, every take after it is, so that what a sweep
/// deletes stays within its bounds whatever its passes find doomed: a bug, a bucket listing short.
/// A pass refused deletes nothing, as one fenced deletes nothing, and records nothing new: late,
/// never wrong, the next sweep's pass decides anew.
#[derive(Debug)]
pub struct Budget {
    left: std::sync::Mutex<Spending>,
}

/// What a [`Budget`] has left, and the takes it refused.
#[derive(Debug)]
struct Spending {
    objects: Option<u64>,
    bytes: Option<u64>,
    refused: usize,
}

impl Budget {
    /// One of `objects` objects and `bytes` bytes at most, each unbounded if none.
    pub fn new(objects: Option<u64>, bytes: Option<u64>) -> Self {
        Self { left: std::sync::Mutex::new(Spending { objects, bytes, refused: 0 }) }
    }

    /// Takes `objects` objects of `bytes` bytes, if it has them left and refused no take before:
    /// whether it did. Nothing it always gives.
    fn take(&self, objects: u64, bytes: u64) -> bool {
        if objects == 0 && bytes == 0 {
            return true;
        }
        let mut left = self.left.lock().unwrap();
        let fits = |left: Option<u64>, wanted: u64| left.is_none_or(|left| wanted <= left);
        if left.refused == 0 && fits(left.objects, objects) && fits(left.bytes, bytes) {
            left.objects = left.objects.map(|left| left - objects);
            left.bytes = left.bytes.map(|left| left - bytes);
            return true;
        }
        left.refused += 1;
        false
    }

    /// The takes it refused: the passes that left what they would delete to a later sweep.
    pub fn refused(&self) -> usize {
        self.left.lock().unwrap().refused
    }
}

/// cladefs: what a dry run over a cell found ([`Collector::dry_run_cell`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DryRun {
    /// What a pass would delete, as listed, in the order of their keys.
    pub doomed: Vec<Meta>,
    /// The references, under other cells, a pass would retire, which may be gone already.
    pub retired: Vec<String>,
    /// Whether a pass took the cell's collector lease while it ran: what it read may be older than
    /// what that pass, deleting since, read, and what it found is no more than a guess.
    pub fenced: bool,
}

/// One pass of the collector over every cell, one after another, as `holder`, which must differ
/// from every other pass's: of a collector of its own, which remembers nothing of it
/// ([`Collector`]).
#[cfg(any(test, feature = "testing"))]
pub async fn collect(bucket: &impl Bucket, holder: u64) -> Result<Report, Error> {
    Collector::new().collect(bucket, holder).await
}

/// cladefs: [`collect`], of a bucket whose own bucket is `own` (TASK-633.8): its copies of other
/// buckets' cells passed over as such ([`Collector::collect_with_own`]).
#[cfg(any(test, feature = "testing"))]
pub async fn collect_with_own(
    bucket: &impl Bucket,
    own: &impl Bucket,
    holder: u64,
) -> Result<Report, Error> {
    Collector::new().collect_with_own(bucket, Some(own), holder).await
}

// The process's count, every simulated host's together, as a process's metrics are.
static FORKING_PASSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// cladefs: the passes of this process's collectors that, holding their cell's lease, read its head
/// as a fork's child being made, live (`Made::Forking`): what tells a simulation its passes met
/// cells being made (board 14567, the madsim world's
/// `one_cell_passes_needs_one_over_a_cell_being_made`).
pub fn forking_passes() -> u64 {
    FORKING_PASSES.load(std::sync::atomic::Ordering::Relaxed)
}

// The process's count, as [`FORKING_PASSES`] is.
static EXTENTS_BEFORE_SEGMENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// cladefs: the objects of extents stored on their own that this process's collectors listed,
/// holding their cells' leases, before the segment their keys say names them
/// ([`layout::Kind::Extent`]) was uploaded: its head may yet name them, of its epoch and past its
/// end ([`Ended::ahead`]), and their segment is not listed, which, with rule `collector_epochs`,
/// no pass deletes while it is so (hotbed reviews 874, 875: not a freed extent's, its segment
/// beside it, nor one a checkpoint kept past its segment, which the head names). What tells a
/// simulation its passes met extents racing their segments (board 16603, the madsim world's
/// `takeovers_racing_collection_needs_a_pass_over_an_extent_before_its_segment`).
pub fn extents_before_segments_passed() -> u64 {
    EXTENTS_BEFORE_SEGMENTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// cladefs: one pass of the collector over `cell`, as `holder`, which must differ from every other
/// pass's over the cell: of a collector of its own, which remembers nothing of it; tests', as
/// [`collect`] is.
#[cfg(any(test, feature = "testing"))]
pub async fn collect_cell(
    bucket: &impl Bucket,
    cell: CellId,
    holder: u64,
) -> Result<Report, Error> {
    Collector::new().collect_cell(bucket, cell, holder).await
}

pub struct Collector {
    /// cladefs: how its passes hold their cells (TASK-395.5).
    holding: Holding,
    /// cladefs: what its passes may delete, shared with the other passes of their sweep, if
    /// bounded (board 8529).
    budget: Option<Arc<Budget>>,
    /// cladefs: tenants known to be shredded (from `events`), whose live cells are ended and whose
    /// read evidence and orphaned ephemeral references are reclaimed.
    shredded: Arc<BTreeSet<u64>>,
    /// Optional streaming metrics observer notified once per completed cell pass (zero extra I/O).
    observer: Option<Arc<dyn Observer>>,
}

impl Default for Collector {
    fn default() -> Self {
        Self {
            holding: Holding::default(),
            budget: None,
            shredded: Arc::new(BTreeSet::new()),
            observer: None,
        }
    }
}

impl Collector {
    pub fn new() -> Self {
        Self::default()
    }

    /// cladefs: one whose passes hold their cells as `holding` says (TASK-395.5).
    pub fn holding(self, holding: Holding) -> Self {
        Self { holding, ..self }
    }

    /// cladefs: one whose passes take what they delete from `budget`, if given, and delete
    /// nothing past it (board 8529).
    pub fn budget(self, budget: Option<Arc<Budget>>) -> Self {
        Self { budget, ..self }
    }

    /// cladefs: one whose passes treat `shredded` tenants as shredded, ending their live cells and
    /// reclaiming their read evidence (board 2940) and orphaned ephemeral references.
    pub fn shredded(self, shredded: Arc<BTreeSet<u64>>) -> Self {
        Self { shredded, ..self }
    }

    /// Attaches an [`Observer`] notified once per completed cell pass with [`CellSample`] metadata
    /// gathered from the pass's existing listings and reads (zero extra bucket requests).
    pub fn observer(self, observer: Option<Arc<dyn Observer>>) -> Self {
        Self { observer, ..self }
    }

    /// cladefs: whether a pass may delete `objects` objects of `bytes` bytes, as its budget says,
    /// taking them from it if so (board 8529): always, without one.
    fn may_delete(&self, objects: usize, bytes: u64) -> bool {
        self.budget.as_ref().is_none_or(|budget| budget.take(objects as u64, bytes))
    }

    /// cladefs: a pass over every cell of `bucket`, one after another, as `holder`, which must
    /// differ from every other pass's over each ([`Collector::collect_cell`]): the cells found by
    /// delimiter listings, a page at a time ([`crate::cell::listed`]). A pass that fails stops none
    /// of the others; the first error is returned once all ran, what they did then unsaid. A cell
    /// another pass holds it leaves ([`Error::Left`]), as no failure.
    pub async fn collect<B: Bucket>(&mut self, bucket: &B, holder: u64) -> Result<Report, Error> {
        self.collect_with_own_counted(bucket, None::<&B>, holder).await.map(|(report, _)| report)
    }

    /// Like [`Collector::collect`], also returning how many cells returned [`Error::Left`]
    /// (board 16472) so test helpers like `collect_until_quiet` do not mistake a sweep that left
    /// a busy cell for a quiet bucket.
    pub async fn collect_with_left<B: Bucket>(
        &mut self,
        bucket: &B,
        holder: u64,
    ) -> Result<(Report, usize), Error> {
        self.collect_with_own_counted(bucket, None::<&B>, holder).await
    }

    /// cladefs: as [`Collector::collect`], `bucket` routed, `own` its own bucket, unrouted, if
    /// given (TASK-633.8): a cell listed here of another bucket, by its ID, is a copy of that
    /// cell's mirrored versions, passed over as such ([`Collector::collect_copy`]).
    pub async fn collect_with_own<B: Bucket, O: Bucket>(
        &mut self,
        bucket: &B,
        own: Option<&O>,
        holder: u64,
    ) -> Result<Report, Error> {
        self.collect_with_own_counted(bucket, own, holder).await.map(|(report, _)| report)
    }

    async fn collect_with_own_counted<B: Bucket, O: Bucket>(
        &mut self,
        bucket: &B,
        own: Option<&O>,
        holder: u64,
    ) -> Result<(Report, usize), Error> {
        #[cfg(feature = "full")]
        let number = match own {
            Some(own) => crate::identity::get(own).await?.map(|identity| identity.number),
            None => None,
        };
        #[cfg(not(feature = "full"))]
        let _ = own;
        if let Some(log) = crate::events::get_authoritative(bucket).await? {
            let mut merged = (*self.shredded).clone();
            merged.extend(log.shredded_set());
            self.shredded = Arc::new(merged);
        }
        let mut cells = std::pin::pin!(crate::cell::listed(bucket));
        let mut report = Report::default();
        let mut left = 0usize;
        let mut failed = None;
        while let Some(cell) = cells.next().await {
            // cladefs: the listing refused, the sweep stops, failed (board 5861).
            let cell = match cell {
                Ok(cell) => cell,
                Err(refused) => {
                    failed = failed.or(Some(refused.into()));
                    break;
                }
            };
            #[cfg(feature = "full")]
            if let (Some(own), Some(number)) = (own, number)
                && layout::routed_to(&cell.prefix()).is_some_and(|of| of != number)
            {
                match self.collect_copy(bucket, own, number, cell).await {
                    Ok(done) => report += done,
                    Err(error) => drop(failed.get_or_insert(error)),
                }
                continue;
            }
            match self.collect_cell(bucket, cell, holder).await {
                Ok(done) => report += done,
                Err(Error::Left(_)) => left += 1,
                Err(error) => drop(failed.get_or_insert(error)),
            }
        }
        failed.map_or(Ok((report, left)), Err)
    }

    /// cladefs: a pass over the copy of `cell`, a cell of another bucket, in this one, `own`, its
    /// own bucket, numbered `number` (doc-23, Mirrors; TASK-633.8): what mirrors of `cell`'s
    /// versions copied here, their pins and markers, and the references of children of this
    /// bucket that refer here. `bucket`, routed, reads `cell`'s head in its own bucket and the
    /// children's heads here.
    ///
    /// It reads `cell`'s head first, then lists the copy (`copyRelists`), so that a mirror or fork
    /// it races either shows in the listing or reads the head this read. A reference whose child
    /// has no head, one naming another origin, or one deleted and holding no references of its own
    /// (`copyChecksDead`, board 10446) is retired here; one of a deleted child that still holds
    /// its own children's references stands until those are gone (rule `references_held`). The
    /// copy is kept whole while `cell` lives (`copiesKeptWhileAlive`), a mirror is under way (a
    /// pin), or a child refers here: a live cell cuts versions after this read, whose mirrors take
    /// the objects they share with the copy as copied, and once the cell is deleted it cuts none.
    /// Else its mirrors' holds in `cell`'s bucket go first, then its markers (`markerGoesFirst`),
    /// so that no read is sent here for a version whose objects go, then its objects, then the
    /// marks of references retired here: the cell's prefix here left empty. No digest is recorded:
    /// what it keeps turns on `cell`'s head, in another bucket. A head not to be read deletes
    /// nothing.
    ///
    /// A pin unrefreshed for [`crate::mirror::PIN_STALE`], its mirror's host dead, keeps nothing:
    /// its mirror is begun again here, taking it over, and the copy kept this pass whatever that
    /// mirror came to.
    #[cfg(feature = "full")]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub async fn collect_copy(
        &self,
        bucket: &impl Bucket,
        own: &impl Bucket,
        number: u16,
        cell: CellId,
    ) -> Result<Report, Error> {
        let mut report = Report::default();
        let alive = crate::head::get(bucket, cell).await?.is_some_and(|head| !head.deleted());
        let listed = bucket::list(own, &cell.prefix()).await?;
        let refs_prefix = layout::references(cell);
        let (mut pinned, mut referring, mut ephemeral) = (false, Vec::new(), Vec::new());
        let mut stale_reader_pins: BTreeMap<String, Meta> = BTreeMap::new();
        // Stale pins grouped by version `at`, each carrying its key (v33 per-run or legacy
        // v31/v32) so the pass resumes the mirror once per version and then reaps the stale pins.
        let mut stale: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
        // The versions of the copy, by what is listed of them: whose mirrors' holds go with it.
        let mut ats = BTreeSet::new();
        let mut marks: BTreeSet<&str> = BTreeSet::new();
        let mut mark_metas: Vec<&Meta> = Vec::new();
        let mut markers: Vec<&Meta> = Vec::new();
        let mut copied: Vec<&Meta> = Vec::new();
        let mut standing = false;
        let mut unknown_ref = false;
        for meta in &listed {
            match layout::kind(&meta.key).role() {
                // cladefs: keys of formats before this one, refused as a pass over the cell does.
                Role::Former { cell, format } => return Err(Error::Format { cell, format }),
                Role::Mirror { at, .. } => {
                    ats.insert(at);
                    markers.push(meta);
                }
                Role::Retired { at, .. } => {
                    ats.insert(at);
                    marks.insert(meta.key.as_str());
                    mark_metas.push(meta);
                }
                Role::Keeper(keeper) => {
                    let (_, at) = keeper.origin();
                    ats.insert(at);
                    match keeper {
                        Keeper::MirrorPin { .. } if crate::mirror::stale(own, meta) => {
                            stale.entry(at).or_default().push(meta.key.as_str());
                        }
                        Keeper::MirrorPin { .. } => pinned = true,
                        Keeper::Fork { child, .. } => {
                            referring.push((at, child, meta.key.as_str()));
                        }
                        Keeper::Ephemeral { incarnation, child, .. } => {
                            ephemeral.push((at, incarnation, child, meta));
                        }
                        Keeper::ReaderPin { .. } => {
                            if !crate::reader_pin::stale(own, meta) {
                                standing = true;
                            } else {
                                stale_reader_pins.insert(meta.key.clone(), meta.clone());
                            }
                        }
                        Keeper::MirrorHold { .. } => standing = true,
                    }
                }
                Role::CellData(data) => match data {
                    CellData::Checkpoint { segment, .. } => {
                        ats.insert(segment);
                        copied.push(meta);
                    }
                    CellData::Segment { .. } | CellData::Extent { .. } => copied.push(meta),
                    CellData::State { .. } => {}
                },
                // cladefs: a fork's read evidence written here, routed nowhere else (TASK-702.2),
                // and the cell's head, which mirrors before board 16402's copied with a version
                // recovered from no checkpoint, and nothing reads here.
                Role::Evidence { .. } | Role::Head { .. } => copied.push(meta),
                Role::CollectorLease { .. } | Role::External => {}
                Role::Unknown => {
                    // Fail-safe: an unknown key under `<cell>/refs/<at>/` may be a newer keeper
                    // kind; retain both the copy and its retired marks.
                    if let Some(at) = layout::referenced_at_key(&refs_prefix, &meta.key) {
                        ats.insert(at);
                        standing = true;
                        unknown_ref = true;
                    }
                }
            }
        }
        let mut dead_ephemeral: Vec<(&str, String)> = Vec::new();
        let mut dead_ephemeral_metas: Vec<&Meta> = Vec::new();
        if !ephemeral.is_empty() {
            let mut check_incarnations = BTreeSet::new();
            for &(_, incarnation, child, _) in &ephemeral {
                if child.tenant == layout::DEFAULT_TENANT || !self.shredded.contains(&child.tenant)
                {
                    check_incarnations.insert(incarnation);
                }
            }
            let decommissioned = if !check_incarnations.is_empty() {
                decommissioned_incarnations(own, cell, &check_incarnations).await?
            } else {
                BTreeSet::new()
            };
            for &(at, incarnation, child, meta) in &ephemeral {
                let shredded =
                    child.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&child.tenant);
                if shredded || decommissioned.contains(&incarnation) {
                    let idx_key = layout::ephemeral_index(incarnation, cell, at, child);
                    dead_ephemeral.push((meta.key.as_str(), idx_key));
                    dead_ephemeral_metas.push(meta);
                } else {
                    standing = true;
                }
            }
        }
        let reapable_pins = if stale_reader_pins.is_empty() {
            BTreeSet::new()
        } else {
            confirm_stale_reader_pins(own, cell, &stale_reader_pins).await?
        };
        let reapable_pin_metas: Vec<&Meta> =
            listed.iter().filter(|meta| reapable_pins.contains(&meta.key)).collect();
        let reapable_pin_bytes: u64 = reapable_pin_metas.iter().map(|meta| meta.size).sum();
        let mut gone = Vec::new();
        for (at, child, key) in referring {
            let marked = layout::retired_of(key).is_some_and(|mark| marks.contains(mark.as_str()));
            let lives = !marked
                && match crate::head::get(bucket, child).await? {
                    Some(head) if head.origin().is_some_and(|o| (o.parent, o.at) == (cell, at)) => {
                        !head.deleted()
                            || (rules().references_held && has_references(bucket, child).await?)
                    }
                    _ => false,
                };
            match lives {
                true => standing = true,
                false => gone.push(key),
            }
        }
        // Board 18894 / passPrefixes: `listed` above is a flat key-by-key listing of `cell`'s
        // copy prefix in `own`, which can miss a handoff under `<cell>/refs/<at>/` across pages
        // (`mirror-pins/<run>` -> `<child>` in `mirror::refer_here`, or an ephemeral migration or
        // promotion). Before concluding the copy is unreferenced (`whole`), check `<cell>/refs/`
        // by delimiter; any remaining prefix (including `gone` not yet retired this pass) or
        // unrecognized entry keeps the copy until a later pass sees `<cell>/refs/` empty.
        if !(alive || pinned || !stale.is_empty() || standing) {
            let refs = crate::refs::list(own, cell).await?;
            if !refs.is_empty() {
                ats.extend(refs.ats);
                standing = true;
                if refs.unrecognized.is_some() {
                    unknown_ref = true;
                }
            }
        }
        // Nothing of it needed, it goes whole: all holds in A for this bucket of every version of
        // the copy (found via prefix LIST, covering both v33 per-run holds and legacy v31/v32
        // single-key holds, board 11699) go first, then its markers here, then what they named,
        // then the marks.
        let whole = !(alive || pinned || !stale.is_empty() || standing);
        // Prune retired marks even on a live copy whenever no mirror pin (fresh or stale) and no
        // unknown reference is present (board 17164, `pruneCopyMarks` in `Buckets.tla`): a late
        // reference landing afterwards is checked against its child's head under `copyChecksDead`.
        let prune_marks = !pinned && stale.is_empty() && !unknown_ref;
        let mut holds = Vec::new();
        if whole {
            for &at in &ats {
                if let Some(meta) =
                    bucket::head(bucket, &layout::legacy_hold(cell, at, number)).await?
                {
                    holds.push(meta.key);
                }
                for meta in bucket::list(bucket, &layout::holds(cell, at, number)).await? {
                    if matches!(
                        layout::kind(&meta.key),
                        Kind::Hold { parent, at: held_at, bucket: of }
                            if parent == cell && held_at == at && of == number
                    ) {
                        holds.push(meta.key);
                    }
                }
            }
        }
        let holds: Vec<&str> = holds.iter().map(String::as_str).collect();
        let written: Vec<String> = gone.iter().filter_map(|key| layout::retired_of(key)).collect();
        let marks: BTreeSet<&str> =
            marks.into_iter().chain(written.iter().map(String::as_str)).collect();
        // cladefs: all it deletes taken from its sweep's budget at once, or nothing deleted (board
        // 8529): the references gone, any pruned marks, and, if it goes whole, the rest. Not what
        // a mirror it resumes moves here, which copies each reference here before it retires it
        // there.
        let (objects, bytes) = match whole {
            true => (
                gone.len()
                    + dead_ephemeral.len()
                    + reapable_pins.len()
                    + holds.len()
                    + markers.len()
                    + copied.len()
                    + marks.len(),
                reapable_pin_bytes
                    + markers.iter().chain(&copied).map(|meta| meta.size).sum::<u64>(),
            ),
            false => (
                gone.len()
                    + dead_ephemeral.len()
                    + reapable_pins.len()
                    + if prune_marks { marks.len() } else { 0 },
                reapable_pin_bytes
                    + if prune_marks {
                        mark_metas.iter().map(|meta| meta.size).sum::<u64>()
                    } else {
                        0
                    },
            ),
        };
        if !self.may_delete(objects, bytes) {
            return Ok(report);
        }
        if !gone.is_empty() {
            lifecycle::retire(own, &gone).await?;
            report.retired += gone.len();
        }
        if !dead_ephemeral.is_empty() {
            let ref_keys: Vec<&str> = dead_ephemeral.iter().map(|(ref_key, _)| *ref_key).collect();
            let idx_keys: Vec<&str> =
                dead_ephemeral.iter().map(|(_, idx_key)| idx_key.as_str()).collect();
            bucket::delete_all(own, &ref_keys).await?;
            bucket::delete_all(own, &idx_keys).await?;
            report.retired += dead_ephemeral.len();
        }
        if !reapable_pins.is_empty() {
            let pin_keys: Vec<&str> = reapable_pins.iter().map(String::as_str).collect();
            bucket::delete_all(own, &pin_keys).await?;
            report.deleted += reapable_pins.len();
            report.deleted_bytes += reapable_pin_bytes;
        }
        for (&at, stale_pins) in &stale {
            let resumed = crate::mirror::mirror(bucket, own, number, cell, at).await?;
            log::info!("collector: {cell}'s mirror at {at:x}, its pin stale, again: {resumed:?}");
            // Reap stale per-run (and legacy) pins once resumed (board 11699): when the version
            // is marked, leave matching holds in A for GcUnhold; when unmarked, delete each stale
            // pin's matching hold in A first, then the stale pin in B so a crash between leaves
            // the pin for the next pass.
            let reap_holds = match resumed {
                crate::mirror::Mirrored::UnderWay => continue,
                crate::mirror::Mirrored::Done { retired, .. } => {
                    report.retired += retired;
                    false
                }
                crate::mirror::Mirrored::Unnamed => true,
                crate::mirror::Mirrored::GaveUp(_) => {
                    match bucket::get(own, &layout::mirror(cell, at)).await? {
                        Some(object) => !layout::Mirror::decode(&object.bytes)?.is_marked(),
                        None => true,
                    }
                }
            };
            if reap_holds {
                let stale_holds: Vec<String> =
                    stale_pins.iter().filter_map(|key| layout::hold_of_pin(key, number)).collect();
                let stale_holds: Vec<&str> = stale_holds.iter().map(String::as_str).collect();
                bucket::delete_all(bucket, &stale_holds).await?;
            }
            bucket::delete_all(own, stale_pins).await?;
        }
        if !whole {
            let mut deleted_metas = dead_ephemeral_metas;
            deleted_metas.extend(reapable_pin_metas);
            if prune_marks && !marks.is_empty() {
                bucket::delete_all(own, &marks.into_iter().collect::<Vec<_>>()).await?;
                // As for whole copies, charge and observe the marks but omit them from Report.
                deleted_metas.extend(mark_metas);
            }
            self.observe_copy(own, cell, &listed, false, &deleted_metas);
            return Ok(report);
        }
        bucket::delete_all(bucket, &holds).await?;
        for metas in [&markers, &copied] {
            let keys: Vec<&str> = metas.iter().map(|meta| meta.key.as_str()).collect();
            bucket::delete_all(own, &keys).await?;
        }
        bucket::delete_all(own, &marks.into_iter().collect::<Vec<_>>()).await?;
        // What it deleted of the copy, not the marks, its own, which a pass over a child here may
        // have written as this one ran.
        let mut deleted_metas = Vec::new();
        for metas in [markers, copied] {
            report.deleted += metas.len();
            report.deleted_bytes += metas.iter().map(|meta| meta.size).sum::<u64>();
            if self.observer.is_some() {
                deleted_metas.extend(metas);
            }
        }
        self.observe_copy(own, cell, &listed, true, &deleted_metas);
        Ok(report)
    }

    /// cladefs: returns `true` when `bucket` is a single-bucket handle (not routing across
    /// buckets) whose `identity` shows `cell` belongs to a different bucket (a mirrored copy,
    /// board 15134). Such copies belong to [`Collector::collect_copy`] and must never be collected
    /// by a single-bucket `collect_cell` or `dry_run_cell` pass.
    async fn is_foreign_in_single_bucket(
        bucket: &impl Bucket,
        cell: CellId,
    ) -> Result<bool, Error> {
        if bucket.mirrors().is_some() {
            return Ok(false);
        }
        let Some(of) = layout::routed_to(&cell.prefix()) else {
            return Ok(false);
        };
        let own = crate::identity::get(bucket).await?.map(|id| id.number);
        Ok(own.is_some_and(|number| number != of))
    }

    /// cladefs: one pass over `cell`, as `holder`, which must differ from every other pass's over
    /// the cell: [`Error::Left`] if it leaves the cell to another, as its lease says.
    ///
    /// It takes the cell's lease, reading what the last pass to end recorded there, and lists the
    /// cell. A listing of the digest recorded is decided as it was: the pass deletes nothing,
    /// recovering nothing (TASK-395.6). Otherwise it passes in full. It records what it found as
    /// it lets the lease go, in the one write ([`Collector::release`]).
    pub async fn collect_cell(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        holder: u64,
    ) -> Result<Report, Error> {
        if Self::is_foreign_in_single_bucket(bucket, cell).await? {
            return Ok(Report { skipped: 1, ..Report::default() });
        }
        if cell.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&cell.tenant) {
            lifecycle::delete_existing(bucket, cell, holder, u64::MAX).await?;
        }
        let found = passed::found(bucket, cell).await?;
        let looked = match &found {
            Some(object) => match self.look(bucket, cell, holder, object).await? {
                Looked::Unchanged(report) => return Ok(report),
                Looked::Changed(listed, epoch, ephemeral) => Some((listed, epoch, ephemeral)),
                Looked::Unrecorded => None,
            },
            None => None,
        };
        let Some(mut taken) = self.take(bucket, cell, holder, found).await? else {
            return Ok(Report::default());
        };
        // The look's listing is this pass's if its taking came next, no other between: as if it
        // listed once it took, the passes before it fenced alike, those deleting since their
        // checks doing so either way (TASK-455). Else it lists anew.
        let (listed, ephemeral) = match looked {
            Some((listed, epoch, ephemeral)) if taken.epoch == epoch + 1 => {
                (Some(listed), ephemeral)
            }
            _ => (first_listing(bucket, cell).await?, EphemeralCheck::Unchecked),
        };
        let recorded = taken.passed.take();
        let collected = self.collect_held(bucket, cell, &taken, recorded, listed, ephemeral).await;
        let ended = match &collected {
            Ok((_, passed)) => PassEnd::Through(passed.clone()),
            // The pass's failure, its caller's below: its lease says it ended.
            Err(_) => PassEnd::Failed,
        };
        self.release(bucket, cell, &taken, ended).await?;
        collected.map(|(report, _)| report)
    }

    /// cladefs: a look at `cell`, whose collector lease is `found`, for a pass of `holder`, before
    /// it takes the lease (TASK-455): the cell left to another pass, as the lease says
    /// ([`Error::Left`]); or, its listing of the digest the last pass in full recorded, the pass
    /// that skips it, which writes nothing and deletes nothing but the read evidence past each
    /// tenant's newest of each version, which nothing relies on ([`Collector::trim_evidence`], TASK-702.2): no
    /// other pass need be fenced, and it costs the lease's read and the listing. None: the pass
    /// goes on, taking the lease, with the look's listing and the lease's epoch it read.
    async fn look(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        holder: u64,
        found: &bucket::Object,
    ) -> Result<Looked, Error> {
        let lease = CollectorLease::decode(cell, &found.bytes)?;
        if let Some(left) = lease.leaves(holder, self.holding, bucket.now()) {
            return Err(Error::Left(left));
        }
        let epoch = lease.epoch;
        let Some(passed) = lease.passed.filter(|passed| passed.listing.is_some()) else {
            return Ok(Looked::Unrecorded);
        };
        let Some(listed) = first_listing(bucket, cell).await? else {
            return Ok(Looked::Unrecorded);
        };
        if !passed.holds_for(&listed) {
            return Ok(Looked::Changed(listed, epoch, EphemeralCheck::Unchecked));
        }
        if let Some(decommissioned) =
            self.check_retired_ephemeral(bucket, cell, &listed.objects).await?
        {
            return Ok(Looked::Changed(listed, epoch, EphemeralCheck::Retired(decommissioned)));
        }
        if has_stale_reader_pins(bucket, &listed.objects) {
            return Ok(Looked::Changed(listed, epoch, EphemeralCheck::Unchecked));
        }
        let skipped = Report { skipped: 1, ..Report::default() };
        Ok(Looked::Unchanged(
            self.trim_evidence(bucket, cell, Some(lease.format), &listed, skipped).await?,
        ))
    }

    /// cladefs: checks whether `objects` holds any ephemeral reference under `cell` that should
    /// now be retired because its child's tenant was shredded or its host's incarnation has a
    /// decommissioned tombstone in `cell`'s bucket (board 9968, hotbed question 544): both live
    /// outside `cell`'s prefix, so an unchanged cell listing digest must not skip retiring them.
    /// Returns `Some(decommissioned)` (the subset of non-shredded incarnations under `cell` that
    /// have tombstones, reused by `collect_held` without repeating bucket lookups; hotbed review
    /// 120 finding 455) when at least one ephemeral reference must be retired, or `None` if all
    /// ephemeral references under `cell` remain live.
    async fn check_retired_ephemeral(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        objects: &BTreeMap<String, Meta>,
    ) -> Result<Option<BTreeSet<u64>>, bucket::Refused> {
        let mut any_shredded = false;
        let mut check_incarnations = BTreeSet::new();
        for key in objects.keys() {
            if let Kind::Ephemeral { parent, incarnation, child, .. } = layout::kind(key)
                && parent == cell
            {
                if child.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&child.tenant) {
                    any_shredded = true;
                } else {
                    check_incarnations.insert(incarnation);
                }
            }
        }
        let decommissioned = decommissioned_incarnations(bucket, cell, &check_incarnations).await?;
        if any_shredded || !decommissioned.is_empty() { Ok(Some(decommissioned)) } else { Ok(None) }
    }

    /// cladefs: orphaned ephemeral references under `cell` whose child belongs to a tenant in
    /// `self.shredded` or whose host incarnation has a decommissioned tombstone in `cell`'s bucket
    /// (board 9968, hotbed question 544), paired with their ephemeral index keys. Reuses
    /// `prechecked` from `look()` when present (hotbed review 120 finding 455); otherwise makes
    /// zero requests when `objects` holds no ephemeral references, one HEAD for a single distinct
    /// incarnation, or one delimited listing of `ephemeral/<bucket>/` for multiple incarnations.
    async fn retired_ephemeral<'a>(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        objects: &'a BTreeMap<String, Meta>,
        prechecked: Option<&BTreeSet<u64>>,
    ) -> Result<Vec<(&'a str, String)>, bucket::Refused> {
        let mut ephemeral = Vec::new();
        let mut check_incarnations = BTreeSet::new();
        for key in objects.keys() {
            if let Kind::Ephemeral { parent, at, incarnation, child } = layout::kind(key)
                && parent == cell
            {
                let shredded =
                    child.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&child.tenant);
                if !shredded && prechecked.is_none() {
                    check_incarnations.insert(incarnation);
                }
                ephemeral.push((key.as_str(), at, incarnation, child, shredded));
            }
        }
        if ephemeral.is_empty() {
            return Ok(Vec::new());
        }
        let fetched;
        let decommissioned = match prechecked {
            Some(known) => known,
            None => {
                fetched = decommissioned_incarnations(bucket, cell, &check_incarnations).await?;
                &fetched
            }
        };
        Ok(ephemeral
            .into_iter()
            .filter(|(_, _, incarnation, _, shredded)| {
                *shredded || decommissioned.contains(incarnation)
            })
            .map(|(ref_key, at, incarnation, child, _)| {
                (ref_key, layout::ephemeral_index(incarnation, cell, at, child))
            })
            .collect())
    }

    /// cladefs: a pass over `cell`, which holds its lease as `taken` says, and what the last pass
    /// to end recorded, `recorded`: what it did, and what it records, if anything. Its listing the
    /// one that pass decided by, it decides as that one did, everything a pass decides by being
    /// under the cell's prefix (doc-7, Passes that skip; TASK-395.6), whatever process that pass
    /// was of: it recovers nothing, deletes nothing but read evidence nothing relies on
    /// ([`trim_evidence`]), and records nothing new. It retires no reference again: that pass's
    /// retirements were marked (TASK-395.14). An unchanged dead cell costs a pass its lease and its
    /// listing.
    async fn collect_held(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        taken: &LeaseTaking,
        recorded: Option<Passed>,
        listed: Option<Listed>,
        ephemeral: EphemeralCheck,
    ) -> Result<(Report, Option<Passed>), Error> {
        let prechecked = match ephemeral {
            EphemeralCheck::Retired(decommissioned) => Some(decommissioned),
            EphemeralCheck::Unchecked => {
                if let Some(listed) = &listed
                    && recorded.as_ref().is_some_and(|passed| passed.holds_for(listed))
                    && !has_stale_reader_pins(bucket, &listed.objects)
                {
                    match self.check_retired_ephemeral(bucket, cell, &listed.objects).await? {
                        None => {
                            let skipped = Report { skipped: 1, ..Report::default() };
                            let lease_format =
                                layout::format_for_storage(bucket.storage_for(cell).await?)?;
                            return Ok((
                                self.trim_evidence(
                                    bucket,
                                    cell,
                                    Some(lease_format),
                                    listed,
                                    skipped,
                                )
                                .await?,
                                None,
                            ));
                        }
                        Some(decommissioned) => Some(decommissioned),
                    }
                } else {
                    None
                }
            }
        };
        let mut lost_referred_at = None;
        let survey = survey(
            bucket,
            cell,
            taken.epoch,
            Writes::Some,
            listed,
            false,
            Some(&mut lost_referred_at),
        );
        let Some(pass) = (match survey.await {
            Ok(pass) => pass,
            Err(Error::Lost(lost)) => {
                if let Some(lost_at) = lost_referred_at
                    && let Some(report) = self
                        .retire_dead_keepers_on_lost(
                            bucket,
                            cell,
                            lost_at,
                            taken,
                            prechecked.as_ref(),
                        )
                        .await?
                {
                    return Ok((report, None));
                }
                return Err(Error::Lost(lost));
            }
            Err(error) => return Err(error),
        }) else {
            return Ok((Report::default(), None));
        };
        if pass.is_mirrored_copy() {
            return Ok((Report { skipped: 1, ..Report::default() }, None));
        }
        // A newer build's direct key under `<C>refs/`, or a lost origin only children holding
        // nothing refer to, stops deletes for this pass without falsely reporting data loss
        // (`Error::Lost`) or caching a `Passed` digest.
        if let Some(deferred) = pass.deferred() {
            match deferred {
                Deferred::Unrecognized(_) => {
                    log::warn!("cladefs: collector skipping {cell}: {deferred}");
                }
                Deferred::AwaitingChildren { .. } => {
                    log::info!("cladefs: collector skipping {cell}: {deferred}");
                }
            }
            return Ok((Report { skipped: 1, ..Report::default() }, None));
        }
        // cladefs: a take of the cell mid-way (doc-33): nothing deleted, its listing recorded, which
        // a pass decides by as this one did while it holds.
        if pass.taking() {
            let Recording { digest, usage, .. } = &pass.recording;
            let passed = Passed { listing: *digest, usage: usage.clone() };
            return Ok((Report { taking: 1, ..Report::default() }, Some(passed)));
        }
        let mut report = Report::default();
        if !self.renew(bucket, cell, taken).await? {
            return Ok((report, None));
        }
        let before = pass.extents_before_segments();
        EXTENTS_BEFORE_SEGMENTS.fetch_add(before, std::sync::atomic::Ordering::Relaxed);
        let doomed = pass.fates(bucket.now(), &self.shredded)?;
        let retired_ephemeral =
            self.retired_ephemeral(bucket, cell, &pass.objects, prechecked.as_ref()).await?;
        // A pass a later one took the lease from stops.
        if !self.holds(bucket, cell, taken).await? {
            return Ok((report, None));
        }
        let retired = pass.retired();
        let removal = pass.removal(&doomed);
        // cladefs: past its sweep's budget, it deletes nothing, as one fenced, and records nothing
        // new, so that the next pass decides anew (board 8529): what it would delete, the head of
        // its cell if it goes whole, and the references it would retire.
        let head = removal.as_ref().and_then(|removal| removal.head);
        let objects = doomed.len()
            + usize::from(head.is_some())
            + retired.len()
            + retired_ephemeral.len()
            + pass.recording.stale.len();
        let bytes = doomed.iter().copied().chain(head).map(|meta| meta.size).sum::<u64>();
        if !self.may_delete(objects, bytes) {
            return Ok((report, None));
        }
        // Many at once, in batches where the backend deletes so, in any order: none of it is what a
        // live cell needs, whatever else goes (TASK-395.5).
        let keys: Vec<&str> = doomed.iter().map(|meta| meta.key.as_str()).collect();
        bucket::delete_all(bucket, &keys).await?;
        report.deleted += doomed.len();
        report.deleted_bytes += doomed.iter().map(|meta| meta.size).sum::<u64>();
        // Retired for good, marked first, once: its cell, dead, changes no more, and its next
        // passes skip it (TASK-395.14); a clone's made unmarked, its one writer done with it
        // (TASK-455). The cell's own references listed marked, written again since their
        // retirements, deleted (TASK-395.13).
        let (marked, unmarked): (Vec<_>, Vec<_>) = retired.into_iter().partition(|r| r.1);
        let keys = |retired: &[(String, bool)]| -> Vec<String> {
            retired.iter().map(|(key, _)| key.clone()).collect()
        };
        let (marked, unmarked) = (keys(&marked), keys(&unmarked));
        lifecycle::retire(bucket, &marked.iter().map(String::as_str).collect::<Vec<_>>()).await?;
        bucket::delete_all(bucket, &unmarked.iter().map(String::as_str).collect::<Vec<_>>())
            .await?;
        // cladefs: and here, under cells of other buckets, where a mirror moved them, or forks
        // wrote them, those cells' versions mirrored here (TASK-633.8): the copy's pass keeps a
        // reference of a child deleted standing, until this one, its cell dead, retires it, counted
        // apart from its original there.
        if let Some(here) = bucket.mirrors() {
            let all: Vec<&str> = marked.iter().chain(&unmarked).map(String::as_str).collect();
            report.retired += here.retire(&all).await?;
        }
        let stale: Vec<&str> = pass.recording.stale.iter().map(String::as_str).collect();
        bucket::delete_all(bucket, &stale).await?;
        if !retired_ephemeral.is_empty() {
            let ref_keys: Vec<&str> =
                retired_ephemeral.iter().map(|(ref_key, _)| *ref_key).collect();
            let idx_keys: Vec<&str> =
                retired_ephemeral.iter().map(|(_, idx_key)| idx_key.as_str()).collect();
            bucket::delete_all(bucket, &ref_keys).await?;
            bucket::delete_all(bucket, &idx_keys).await?;
        }
        report.retired += marked.len() + unmarked.len() + stale.len() + retired_ephemeral.len();
        // cladefs: a dead cell nothing will need again goes whole, its retirements made: its head,
        // then its lease (TASK-455), the collector's own, which the report counts not, as it counts
        // not its taking. It records nothing: nothing is left to record it in.
        if let Some(removal) = removal {
            let lease_format = layout::format_for_storage(bucket.storage_for(cell).await?)?;
            report.removed += removal.remove(bucket).await?;
            report.deleted += usize::from(removal.head.is_some());
            report.deleted_bytes += removal.head.map_or(0, |meta| meta.size);
            self.observe_pass(
                bucket,
                cell,
                Some(lease_format),
                &pass,
                &doomed,
                &retired_ephemeral,
                Some(&removal),
            );
            return Ok((report, None));
        }
        let lease_format = layout::format_for_storage(bucket.storage_for(cell).await?)?;
        self.observe_pass(
            bucket,
            cell,
            Some(lease_format),
            &pass,
            &doomed,
            &retired_ephemeral,
            None,
        );
        // What the cell takes now: as listed, less what went.
        let mut usage = pass.recording.usage.clone();
        doomed.iter().for_each(|meta| usage.remove(&meta.key, meta.size));
        for &(ref_key, _) in &retired_ephemeral {
            if let Some(meta) = pass.objects.get(ref_key) {
                usage.remove(&meta.key, meta.size);
            }
        }
        let listing =
            if retired_ephemeral.is_empty() { pass.recorded_listing(&doomed) } else { None };
        Ok((report, Some(Passed { listing, usage })))
    }

    /// Read-only selection of proven-dead keepers under `<C>refs/<lost_at>/` (already-marked stale
    /// fork references, orphaned fork references whose child has no head or names a different
    /// origin under `clones_record_first`, decommissioned/shredded ephemeral references, and
    /// confirmed-stale reader pins), shared by [`Self::retire_dead_keepers_on_lost`] and
    /// [`Self::dry_run_cell`] (review 1468 finding 6302).
    async fn select_dead_keepers_at(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lost_at: u64,
        prechecked: Option<&BTreeSet<u64>>,
    ) -> Result<DeadKeepersAt, Error> {
        let listed = passed::list(bucket, cell).await?;
        let origin_prefix = layout::origin(cell, lost_at);
        let mut stale: Vec<String> =
            listed.stale.into_iter().filter(|key| key.starts_with(&origin_prefix)).collect();
        let objects_at: BTreeMap<String, Meta> =
            listed.objects.into_iter().filter(|(key, _)| key.starts_with(&origin_prefix)).collect();
        // Under `clones_record_first`, every live fork or promotion writes the child's head before
        // `<parent>/refs/<at>/<child>`. An unmarked fork reference whose child has no head at all
        // (or names a different origin) has no child pass to retire it (review 1468).
        if rules().clones_record_first {
            for key in listed.unmarked_forks {
                if !key.starts_with(&origin_prefix) {
                    continue;
                }
                if let Kind::Reference { parent, at, child } = layout::kind(&key)
                    && parent == cell
                    && at == lost_at
                {
                    // On a single-bucket handle (no cross-bucket router, e.g. the R2 worker),
                    // `head::get(bucket, child)` cannot see a child homed in another bucket
                    // (review 1470 finding 6306): fail closed and keep the reference.
                    if bucket.mirrors().is_none()
                        && (layout::routed_to(&child.prefix()) != layout::routed_to(&cell.prefix())
                            || Self::is_foreign_in_single_bucket(bucket, child).await?)
                    {
                        continue;
                    }
                    let head = crate::head::get(bucket, child).await?;
                    let names_origin = head.as_ref().is_some_and(|head| {
                        head.origin().is_some_and(|o| (o.parent, o.at) == (cell, lost_at))
                    });
                    if !names_origin {
                        stale.push(key);
                    }
                }
            }
        }
        let retired_ephemeral: Vec<(String, String)> = self
            .retired_ephemeral(bucket, cell, &objects_at, prechecked)
            .await?
            .into_iter()
            .map(|(ref_key, idx_key)| (ref_key.to_owned(), idx_key))
            .collect();
        let reapable_keys = confirm_stale_reader_pins(bucket, cell, &objects_at).await?;
        let reapable_pins: Vec<Meta> =
            reapable_keys.into_iter().filter_map(|key| objects_at.get(&key).cloned()).collect();
        Ok(DeadKeepersAt { stale, retired_ephemeral, reapable_pins })
    }

    /// When a pass fails survey with [`Error::Lost`] specifically on a referred origin `(cell,
    /// lost_at)` whose `<C>refs/<lost_at>/` prefix is still non-empty (board 18894), retires ONLY
    /// proven-dead keepers under `<C>refs/<lost_at>/` (already-marked stale fork references,
    /// decommissioned/shredded ephemeral references, and confirmed-stale reader pins) without
    /// deleting any data object or head. Returning `Ok(Some(report))` lets the next pass see an
    /// empty `<C>refs/<lost_at>/` prefix if no live keeper shared it, while returning `Ok(None)`
    /// preserves the `Error::Lost` failure immediately when no dead keeper exists at `lost_at` or
    /// when the deletion budget refuses progress.
    async fn retire_dead_keepers_on_lost(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lost_at: u64,
        taken: &LeaseTaking,
        prechecked: Option<&BTreeSet<u64>>,
    ) -> Result<Option<Report>, Error> {
        let dead = self.select_dead_keepers_at(bucket, cell, lost_at, prechecked).await?;
        let objects = dead.stale.len() + dead.retired_ephemeral.len() + dead.reapable_pins.len();
        if objects == 0 {
            return Ok(None);
        }
        if !self.holds(bucket, cell, taken).await? {
            return Ok(Some(Report::default()));
        }
        let pin_bytes: u64 = dead.reapable_pins.iter().map(|meta| meta.size).sum();
        if !self.may_delete(objects, pin_bytes) {
            return Ok(None);
        }
        let mut report = Report::default();
        if !dead.reapable_pins.is_empty() {
            let keys: Vec<&str> = dead.reapable_pins.iter().map(|m| m.key.as_str()).collect();
            bucket::delete_all(bucket, &keys).await?;
            report.deleted += dead.reapable_pins.len();
            report.deleted_bytes += pin_bytes;
        }
        if !dead.stale.is_empty() {
            let keys: Vec<&str> = dead.stale.iter().map(String::as_str).collect();
            bucket::delete_all(bucket, &keys).await?;
            report.retired += dead.stale.len();
        }
        if !dead.retired_ephemeral.is_empty() {
            let ref_keys: Vec<&str> =
                dead.retired_ephemeral.iter().map(|(ref_key, _)| ref_key.as_str()).collect();
            let idx_keys: Vec<&str> =
                dead.retired_ephemeral.iter().map(|(_, idx_key)| idx_key.as_str()).collect();
            bucket::delete_all(bucket, &ref_keys).await?;
            bucket::delete_all(bucket, &idx_keys).await?;
            report.retired += dead.retired_ephemeral.len();
        }
        Ok(Some(report))
    }

    /// cladefs: takes `cell`'s lease for a pass of `holder`, holding it as the collector's
    /// [`Holding`] says, at the epoch after the last pass's, fencing that pass, if the cell has
    /// anything a pass goes by ([`passable`]): asked only where it has no lease yet, as a pass of
    /// this format that took one asked it then, and the format of a cell's objects never changes
    /// (AGENTS.md: no migrations). A lease of another format, [`Error::Format`]. Unless another
    /// holds it, unexpired ([`crate::Left::Held`]), or one ended since the sweep began
    /// ([`crate::Left::Swept`]): then it leaves the cell to that pass, writing nothing.
    async fn take(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        holder: u64,
        found: Option<bucket::Object>,
    ) -> Result<Option<LeaseTaking>, Error> {
        if found.is_none() && !passable(bucket, cell).await? {
            return Ok(None);
        }
        passed::take(bucket, cell, found, holder, self.holding).await.map(Some)
    }

    /// cladefs: whether the pass that took `cell`'s lease as `taken` says holds it still, renewing
    /// it for as long again as a pass holds it, if it does: what a pass checks before it deletes.
    async fn holds(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        taken: &LeaseTaking,
    ) -> Result<bool, Error> {
        match self.holding.lease {
            0 => Ok(!fenced(bucket, cell, taken.epoch).await?),
            _ => self.renew(bucket, cell, taken).await,
        }
    }

    /// cladefs: renews `cell`'s lease for the pass that took it as `taken` says, for as long again
    /// as a pass holds it, if it holds it still: whether it does. A collector holding cells for no
    /// time writes nothing, and goes on: it checks before it deletes ([`Collector::holds`]).
    async fn renew(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        taken: &LeaseTaking,
    ) -> Result<bool, Error> {
        if self.holding.lease == 0 {
            return Ok(true);
        }
        let until = bucket.now().saturating_add(self.holding.lease);
        passed::change(bucket, cell, taken, |found| CollectorLease { until, ..found }).await
    }

    /// cladefs: lets `cell`'s lease go, which the pass that took it as `taken` says holds, if it
    /// does, as the pass `ended`: recording what it went through to, if anything, in the same
    /// write. Other passes take the cell at once after it, and a sweep that began before a pass
    /// went through leaves the cell to it. A collector holding cells for no time writes only what a
    /// pass records: its passes hold nothing.
    async fn release(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        taken: &LeaseTaking,
        ended: PassEnd,
    ) -> Result<(), Error> {
        let holds = self.holding.lease != 0;
        let (went_through, passed) = match ended {
            PassEnd::Through(passed) => (true, passed),
            PassEnd::Failed => (false, None),
        };
        if !holds && passed.is_none() {
            return Ok(());
        }
        let now = bucket.now();
        let release = |found: CollectorLease| {
            let ended = if holds && went_through { now } else { found.ended };
            let until = if holds { 0 } else { found.until };
            let passed = passed.clone().or(found.passed);
            CollectorLease { until, ended, passed, ..found }
        };
        passed::change(bucket, cell, taken, release).await.map(drop)
    }

    /// cladefs: what a pass over `cell` would delete, writing nothing (TASK-264): not taking the
    /// cell's collector lease, which would fence a pass that deletes, running meanwhile, out of its
    /// deletes; and what references it would retire ([`DryRun::retired`]). It goes by the lease's
    /// epoch as it starts, as a pass by the epoch it takes, to tell whether a pass that deletes ran
    /// meanwhile ([`DryRun::fenced`]). Where a pass would give up on a fork of a version deleted,
    /// writing its record, it takes the fork as given up on, as a pass mostly finds it. It goes
    /// over the cell in full, whatever the last pass recorded.
    pub async fn dry_run_cell(&self, bucket: &impl Bucket, cell: CellId) -> Result<DryRun, Error> {
        let mut lost_referred_at = None;
        let DrySurvey { epoch, pass, .. } =
            match self.dry_survey_tracking_lost(bucket, cell, Some(&mut lost_referred_at)).await {
                Ok(Some(found)) => found,
                Ok(None) => return Ok(DryRun::default()),
                Err(Error::Fenced) => return Ok(DryRun { fenced: true, ..DryRun::default() }),
                // cladefs: the record changing as it read it (doc-33): a pass would delete nothing.
                Err(Error::Left(Left::Reread)) => return Ok(DryRun::default()),
                Err(Error::Lost(lost)) => {
                    if let Some((epoch, lost_at)) = lost_referred_at {
                        let dead = self.select_dead_keepers_at(bucket, cell, lost_at, None).await?;
                        if !dead.is_empty() {
                            let mut retired = dead.stale;
                            retired.extend(
                                dead.retired_ephemeral.into_iter().map(|(ref_key, _)| ref_key),
                            );
                            return Ok(DryRun {
                                doomed: dead.reapable_pins,
                                retired,
                                fenced: fenced(bucket, cell, epoch).await?,
                            });
                        }
                    }
                    return Err(Error::Lost(lost));
                }
                Err(error) => return Err(error),
            };
        // cladefs: nor of a cell whose take is mid-way or that a pass leaves whole ([`Deferred`]).
        if pass.is_mirrored_copy() || pass.taking() || pass.deferred().is_some() {
            return Ok(DryRun::default());
        }
        // cladefs: a shredded tenant's cell the survey read as deleted, as a pass deletes it
        // first ([`Collector::collect_cell`]).
        let doomed_refs = pass.doomed(bucket.now(), &self.shredded)?;
        self.observe_pass(bucket, cell, None, &pass, &doomed_refs, &[], None);
        let doomed = doomed_refs.into_iter().cloned().collect();
        let mut retired: Vec<String> = pass.retired().into_iter().map(|(key, _)| key).collect();
        retired.extend(pass.recording.stale.iter().cloned());
        retired.extend(
            self.retired_ephemeral(bucket, cell, &pass.objects, None)
                .await?
                .into_iter()
                .map(|(ref_key, _)| ref_key.to_owned()),
        );
        Ok(DryRun { doomed, retired, fenced: fenced(bucket, cell, epoch).await? })
    }

    /// Keep the lease epoch and the full read-only survey for callers that need the reasons
    /// behind the pass. A skipped prefix, a race and an empty deletion set are distinct.
    #[cfg(feature = "full")]
    async fn dry_survey(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
    ) -> Result<Option<DrySurvey>, Error> {
        self.dry_survey_tracking_lost(bucket, cell, None).await
    }

    async fn dry_survey_tracking_lost(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lost_referred_out: Option<&mut Option<(u64, u64)>>,
    ) -> Result<Option<DrySurvey>, Error> {
        if Self::is_foreign_in_single_bucket(bucket, cell).await? {
            return Ok(None);
        }
        // Match `Collector::take`'s passability precondition (review 484 #3056, review 485 #3066):
        // a cell with neither a collector lease nor any cold object/subprefix (including
        // reference-only/hold-only prefixes that `passed::list` separates out) is skipped by
        // `collect_cell` and therefore also yields an empty dry run.
        let found_lease = passed::found(bucket, cell).await?;
        if found_lease.is_none() && !passable(bucket, cell).await? {
            return Ok(None);
        }
        let epoch = match &found_lease {
            Some(object) => CollectorLease::decode(cell, &object.bytes)?.epoch,
            None => 0,
        };
        let listed = first_listing(bucket, cell).await?;
        let shredded_cell =
            cell.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&cell.tenant);
        #[cfg(feature = "full")]
        let listing = listed.as_ref().map(|first| first.digest);
        let mut lost_referred_at = None;
        let surveyed = survey(
            bucket,
            cell,
            epoch,
            Writes::None,
            listed,
            shredded_cell,
            Some(&mut lost_referred_at),
        );
        let pass = match surveyed.await {
            Ok(Some(pass)) => pass,
            Ok(None) => return Err(Error::Fenced),
            Err(error) => {
                if let (Some(slot), Some(lost_at)) = (lost_referred_out, lost_referred_at) {
                    *slot = Some((epoch, lost_at));
                }
                return Err(error);
            }
        };
        Ok(Some(DrySurvey {
            epoch,
            #[cfg(feature = "full")]
            listing,
            pass,
        }))
    }
}

struct DeadKeepersAt {
    stale: Vec<String>,
    retired_ephemeral: Vec<(String, String)>,
    reapable_pins: Vec<Meta>,
}

impl DeadKeepersAt {
    fn is_empty(&self) -> bool {
        self.stale.is_empty() && self.retired_ephemeral.is_empty() && self.reapable_pins.is_empty()
    }
}

struct DrySurvey {
    epoch: u64,
    /// Compare the actual first listing even if a pass cannot cache its decision. For example,
    /// relisting a stale reader pin can also find an existing fork omitted from Listed::objects.
    #[cfg(feature = "full")]
    listing: Option<[u8; 32]>,
    pass: Pass,
}

/// cladefs: the subset of `incarnations` that have a decommissioned tombstone in `cell`'s bucket
/// (board 9968, hotbed review 120 finding 455): zero requests when empty, one HEAD for a single
/// incarnation, or one delimited listing of `ephemeral/<bucket>/` for multiple incarnations so a
/// cell forked by many hosts never pays serial per-host HEADs.
async fn decommissioned_incarnations(
    bucket: &impl Bucket,
    cell: CellId,
    incarnations: &BTreeSet<u64>,
) -> Result<BTreeSet<u64>, bucket::Refused> {
    let mut found = BTreeSet::new();
    match incarnations.len() {
        0 => {}
        1 => {
            let &incarnation = incarnations.iter().next().expect("len == 1");
            if lifecycle::decommissioned(bucket, incarnation, cell).await? {
                found.insert(incarnation);
            }
        }
        _ => {
            let number = layout::ephemeral_bucket(cell);
            let listed = bucket::list_delimited(bucket, &layout::ephemeral_hosts(number)).await?;
            for meta in &listed.objects {
                if let Some((of, incarnation)) = layout::decommissioned_of(&meta.key)
                    && of == number
                    && incarnations.contains(&incarnation)
                {
                    found.insert(incarnation);
                }
            }
        }
    }
    Ok(found)
}

/// cladefs: whether `Collector::look` already ran the out-of-cell ephemeral retirement check for
/// its listing (hotbed review 120 finding 455).
enum EphemeralCheck {
    /// `look()` did not run an ephemeral retirement check for this listing.
    Unchecked,
    /// `look()` found at least one ephemeral reference to retire and already resolved which of
    /// the cell's non-shredded incarnations are decommissioned.
    Retired(BTreeSet<u64>),
}

/// cladefs: what a look at a cell found, before its pass took the lease ([`Collector::look`]).
enum Looked {
    /// The cell as the last pass in full recorded it: the pass that skips it, writing nothing.
    Unchanged(Report),
    /// Changed: its listing, the lease's epoch the look read, and any prechecked decommissioned
    /// incarnations from `look()`.
    Changed(Listed, u64, EphemeralCheck),
    /// The last pass recorded no listing: nothing to look at.
    Unrecorded,
}

/// cladefs: how a pass over a cell ended, which its letting go of the cell's lease writes
/// ([`Collector::release`]).
enum PassEnd {
    /// It went through, deleting what it found to, recording this, if anything.
    Through(Option<Passed>),
    /// It failed: the next pass decides anew.
    Failed,
}

/// What a pass over `cell` of the cell's collector lease's `epoch` finds: every object of the
/// cell `listed` before it read anything else ([`first_listing`]), and what the live cells
/// and the origins referred to need of them; none if a later pass took the lease from it as
/// it found what a live cell needs lost (TASK-180). It writes what giving up on forks needs,
/// if `writes` says so.
async fn survey(
    bucket: &impl Bucket,
    cell: CellId,
    epoch: u64,
    writes: Writes,
    listed: Option<Listed>,
    shredded_cell: bool,
    mut lost_referred_at: Option<&mut Option<u64>>,
) -> Result<Option<Pass>, Error> {
    let early = listed.is_some();
    // Without the rule that they are listed after the states, with the candidates, and never
    // again, as a test shows it needed.
    let listed_first = match rules().references_relisted {
        true => None,
        false => Some(referenced(bucket, cell).await?),
    };
    // What the listing of the cell holds serves the first listing of the records, and of each
    // cell's checkpoints, that the pass makes (TASK-395.16).
    let objects = listed.as_ref().map(|listed| &listed.objects);
    let checkpoints = Checkpoints::new(bucket, 0).listed(objects);
    let (mut record, record_version) = match read_pass_record(bucket, cell, objects).await? {
        Some((head, version)) => (Some(head), Some(version)),
        None => (None, None),
    };
    if shredded_cell
        && let Some(head) = &mut record
        && !head.deleted()
    {
        head.epoch = Head::FINAL;
        head.token = u64::MAX;
        head.versions.clear();
        head.wal = None;
    }
    let mut live = Live::default();
    let mut reapable_reader_pins = BTreeSet::new();
    let mut saw_new_ref = false;
    let mut deferred = None;
    let read = read_pass(
        bucket,
        &checkpoints,
        cell,
        &mut record,
        record_version.as_ref(),
        &mut live,
        writes,
    );
    let read = match read.await {
        // cladefs: a take mid-way: no origin read, the cell left whole ([`Pass::taking`]).
        Ok(()) if live.mid_take && rules().states_trusted => Ok(BTreeSet::new()),
        Ok(()) => {
            let (raw_referenced, unrecognized) = match listed_first {
                Some(listed) => listed,
                None => referenced(bucket, cell).await?,
            };
            if unrecognized.is_some() {
                // Fail closed without falsely reporting data loss (`Error::Lost`): skip
                // deletes for this pass and re-check on every sweep (board 18894).
                deferred = unrecognized.map(Deferred::Unrecognized);
                Ok(BTreeSet::new())
            } else {
                let (referenced, reapable, new_ref) =
                    active_referenced(bucket, cell, objects, raw_referenced).await?;
                reapable_reader_pins = reapable;
                saw_new_ref = new_ref;
                if keep_flat_history(record.as_ref(), &referenced) {
                    Ok(referenced)
                } else {
                    keep_origins(
                        bucket,
                        (&checkpoints, record.as_ref()),
                        &mut live,
                        &referenced,
                        KeptBy::Referred,
                        lost_referred_at.as_deref_mut().map(|slot| (cell, slot)),
                    )
                    .await
                    .map(|()| referenced)
                }
            }
        }
        Err(error) => Err(error),
    };
    let referenced = match read {
        Ok(referenced) => referenced,
        // Fenced, it read what the pass that fenced it, deleting since, may have found no live
        // cell needs: a version deleted, read live before, and its fork being made, read after
        // (TASK-180). It stops, as it would before deleting.
        Err(Error::Lost(_)) if fenced(bucket, cell, epoch).await? => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    drop(checkpoints);
    let deferred = deferred.or_else(|| live.deferred.take());
    // What a pass listing the cell as it did decides as it did, unless it went by more than the
    // cell: a version of another cell's record, a version's cell's head read for a clone being
    // made, or a host decommissioned tombstone for an unpromoted ephemeral-promotion head
    // (board 15005, review 236 findings 1218-1219).
    let forking_elsewhere = record.as_ref().is_some_and(|record| {
        !record.deleted()
            && (forked_from(record).is_some_and(|from| from != cell)
                || record.promoting.is_some()
                || record.ephemeral_owner.is_some())
    });
    // If `referenced()` relisted an origin absent from `first_listing`, `listed.digest`
    // reflects the pre-reference state; recording it would let a later unmarked removal of
    // that reference match `Looked::Unchanged` and leak the kept objects (board 16736).
    let new_reference = saw_new_ref
        || !reapable_reader_pins.is_empty()
        || listed.as_ref().is_some_and(|listed| {
            referenced.iter().any(|origin| !listed.referenced_origins.contains(origin))
        });
    let settled =
        early && !live.unsettled && !forking_elsewhere && !new_reference && deferred.is_none();
    let listed = match listed {
        Some(listed) => listed,
        None => passed::list(bucket, cell).await?,
    };
    let Listed {
        objects,
        digest,
        usage,
        stale,
        references,
        unmarked_forks: _,
        referenced_origins: _,
    } = listed;
    let recording = Recording { digest: settled.then_some(digest), usage, stale, references };
    let found = (objects, record, live, referenced, recording, reapable_reader_pins, deferred);
    Ok(Some(Pass::new(cell, found)))
}

/// Reads the state of `cell`, its head `record`, live, into `live`, and those of its versions.
/// A pass fenced as it found what a live cell needs lost stops, where its caller sees it.
async fn read_pass(
    bucket: &impl Bucket,
    checkpoints: &Checkpoints<'_, impl Bucket>,
    cell: CellId,
    record: &mut Option<Head>,
    record_version: Option<&bucket::Version>,
    live: &mut Live,
    writes: Writes,
) -> Result<(), Error> {
    // A pass holding its cell's lease, as only one that writes does: no dry run (hotbed review
    // 777).
    if matches!(writes, Writes::Some)
        && record.as_ref().is_some_and(|head| {
            !head.deleted() && matches!(head.made, crate::record::Made::Forking { .. })
        })
    {
        FORKING_PASSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    if rules().collector_abandons {
        abandon(bucket, cell, record, record_version, writes).await?;
    }
    // cladefs: a take mid-way (doc-33, rule `states_trusted`): nothing of the cell read further
    // nor deleted ([`Pass::taking`]), its states trusted by none. Record transitions run
    // before: a staged promotion given up on is a terminal cell's. Without the rule, the pass
    // goes on by the newest state, keeping the cell's extents of their own alone, by rule
    // `trusted_cleanup`.
    if record.as_ref().is_some_and(Head::mid_take) {
        live.mid_take = true;
        if rules().states_trusted {
            return Ok(());
        }
    }
    failpoint!("collector::recovering_live");
    let origins = recover_live(bucket, checkpoints, cell, record.as_ref(), live, writes).await?;
    keep_origins(bucket, (checkpoints, record.as_ref()), live, &origins, KeptBy::Version, None)
        .await
}

/// `cell`'s taking record, if it has one, read trusted ([`trusted_record`]): skipping the GET
/// when the cell's early listing already showed no head object.
async fn read_pass_record(
    bucket: &impl Bucket,
    cell: CellId,
    listed: Option<&BTreeMap<String, Meta>>,
) -> Result<Option<(Head, bucket::Version)>, Error> {
    let key = layout::head(cell);
    if let Some(objects) = listed
        && !objects.contains_key(&key)
    {
        return Ok(None);
    }
    match bucket::get(bucket, &key).await? {
        None => Ok(None),
        Some(object) => {
            let version = object.meta.version.clone();
            Ok(Some((trusted_record(bucket, cell, object).await?, version)))
        }
    }
}

/// cladefs: whether a pass over `cell` has anything to go by, checked before it takes the cell's
/// lease, which would be the cell's one object otherwise: the format of the cell's taking record,
/// a GET, which a pass of another format refuses ([`Error::Format`]) before writing anything.
/// Holding no record, whether it holds anything (a reference, what a dead cell left).
async fn passable(bucket: &impl Bucket, cell: CellId) -> Result<bool, Error> {
    if let Some(object) = bucket::get(bucket, &layout::head(cell)).await? {
        drop(crate::layout::Record::decode(cell, &object.bytes)?);
        return Ok(true);
    }
    let listing = bucket::list_delimited(bucket, &cell.prefix()).await?;
    Ok(!listing.objects.is_empty() || !listing.prefixes.is_empty())
}

/// cladefs: every object of `cell`, listed before a pass reads anything else of it, its candidates
/// (rule `candidates_first`). Without the rule, as spec_models::bucket's NoCandidatesFirst shows it
/// needed, none: the pass lists the cell after the states, and no pass skips by a listing ([`Collector::collect_cell`]).
async fn first_listing(bucket: &impl Bucket, cell: CellId) -> Result<Option<Listed>, Error> {
    Ok(match rules().candidates_first {
        true => Some(passed::list(bucket, cell).await?),
        false => None,
    })
}

impl Collector {
    /// cladefs: `report`, of a pass over `cell` that skips it, its listing `listed`, with the read
    /// evidence it deletes counted: all but each tenant's newest of each version
    /// ([`crate::evidence::doomed`], TASK-702.2), which a cell's listing leaves out of its digest,
    /// so that forks' hosts writing it as they open the cell's versions leave it skipped. It needs
    /// no lease, nothing relying on evidence. Past its sweep's budget, it deletes none (board
    /// 8529): the next pass that skips the cell does.
    async fn trim_evidence(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lease_format: Option<u32>,
        listed: &Listed,
        report: Report,
    ) -> Result<Report, Error> {
        let evidence = layout::evidence_of_cell(cell);
        let under = bucket::under(&listed.objects, &evidence);
        let doomed = crate::evidence::doomed(cell, &under, None, &self.shredded, bucket.now());
        let deleted_bytes = doomed.iter().map(|meta| meta.size).sum::<u64>();
        if !self.may_delete(doomed.len(), deleted_bytes) {
            self.observe_skipped(bucket, cell, lease_format, listed, &[]);
            return Ok(report);
        }
        let keys: Vec<&str> = doomed.iter().map(|meta| meta.key.as_str()).collect();
        bucket::delete_all(bucket, &keys).await?;
        self.observe_skipped(bucket, cell, lease_format, listed, &doomed);
        Ok(Report {
            deleted: report.deleted + keys.len(),
            deleted_bytes: report.deleted_bytes + deleted_bytes,
            ..report
        })
    }

    fn observe_skipped(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lease_format: Option<u32>,
        listed: &Listed,
        trimmed: &[&Meta],
    ) {
        let Some(observer) = &self.observer else { return };
        let (kept, deleted) = split_samples(listed.objects.values(), trimmed, false);
        observer.observe(&CellSample {
            cell,
            foreign_copy: false,
            skipped: true,
            removed: false,
            now: bucket.now(),
            head_format: None,
            lease_format,
            live: None,
            versions: None,
            is_fork: None,
            replicated: None,
            references: listed.references as u64,
            kept: &kept,
            deleted: &deleted,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_pass(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        lease_format: Option<u32>,
        pass: &Pass,
        doomed: &[&Meta],
        retired_ephemeral: &[(&str, String)],
        removal: Option<&Removal<'_>>,
    ) {
        let Some(observer) = &self.observer else { return };
        let mut deleted_keys: BTreeSet<&str> = doomed.iter().map(|m| m.key.as_str()).collect();
        for &(ref_key, _) in retired_ephemeral {
            deleted_keys.insert(ref_key);
        }
        if let Some(rem) = removal {
            if let Some(head) = rem.head {
                deleted_keys.insert(head.key.as_str());
            }
            if let Some(lease) = rem.lease {
                deleted_keys.insert(lease.key.as_str());
            }
        }
        let kept: Vec<ObjectSample> = if removal.is_some() {
            Vec::new()
        } else {
            pass.objects
                .values()
                .filter(|m| !deleted_keys.contains(m.key.as_str()))
                .map(object_sample)
                .collect()
        };
        let mut deleted: Vec<ObjectSample> = doomed.iter().copied().map(object_sample).collect();
        for &(ref_key, _) in retired_ephemeral {
            if let Some(meta) = pass.objects.get(ref_key) {
                deleted.push(object_sample(meta));
            }
        }
        if let Some(rem) = removal
            && let Some(head) = rem.head
        {
            deleted.push(object_sample(head));
        }
        let head = pass.record.as_ref();
        observer.observe(&CellSample {
            cell,
            foreign_copy: false,
            skipped: false,
            removed: removal.is_some(),
            now: bucket.now(),
            head_format: head.map(|h| h.format),
            lease_format,
            live: head.map(|h| !h.deleted()),
            versions: head.map(|h| h.versions.len() as u64),
            is_fork: head.map(|h| h.origin().is_some()),
            replicated: head.map(|_| false),
            references: pass.recording.references as u64,
            kept: &kept,
            deleted: &deleted,
        });
    }

    #[cfg(feature = "full")]
    fn observe_copy(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        listed: &[Meta],
        removed: bool,
        deleted_metas: &[&Meta],
    ) {
        let Some(observer) = &self.observer else { return };
        let (kept, deleted) = split_samples(listed.iter(), deleted_metas, removed);
        observer.observe(&CellSample {
            cell,
            foreign_copy: true,
            skipped: false,
            removed,
            now: bucket.now(),
            head_format: None,
            lease_format: None,
            live: None,
            versions: None,
            is_fork: None,
            replicated: None,
            references: 0,
            kept: &kept,
            deleted: &deleted,
        });
    }
}

fn split_samples<'a>(
    all: impl IntoIterator<Item = &'a Meta>,
    deleted_metas: &[&Meta],
    removed: bool,
) -> (Vec<ObjectSample>, Vec<ObjectSample>) {
    let deleted_keys: BTreeSet<&str> = deleted_metas.iter().map(|m| m.key.as_str()).collect();
    let kept = if removed {
        Vec::new()
    } else {
        all.into_iter()
            .filter(|m| !deleted_keys.contains(m.key.as_str()))
            .map(object_sample)
            .collect()
    };
    let deleted = deleted_metas.iter().copied().map(object_sample).collect();
    (kept, deleted)
}

fn object_sample(meta: &Meta) -> ObjectSample {
    ObjectSample { kind: layout::kind(&meta.key).name(), size: meta.size, modified: meta.modified }
}

/// cladefs: whether a pass writes to the bucket what giving up on forks needs: a dry run writes
/// nothing (TASK-264).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writes {
    Some,
    None,
}

/// Whether a later pass over `cell` took the cell's collector lease from the pass that took it at
/// `epoch`.
async fn fenced(bucket: &impl Bucket, cell: CellId, epoch: u64) -> Result<bool, Error> {
    Ok(passed::epoch(bucket, cell).await? != epoch)
}

/// Gives up on `cell`, its head `record`, if it is:
/// - an unpromoted ephemeral-promotion head (`head.promoting == Some(incarnation)`) whose host
///   incarnation has a decommissioned tombstone (board 15005, review 236 findings 1217-1219): ended
///   via [`lifecycle::abandon_promotion`] (which leaves the head untouched if cutover already
/// Abandons:
/// - an ephemeral or unpromoted-promotion cell (`head.ephemeral_owner` or `head.promoting` with
///   `end == 0`) once `<child>head` alone shows every owning incarnation is decommissioned (for a
///   pending `transfer`, BOTH `owner_inc` and `target_inc` must be decommissioned; for `Abort`,
///   `owner_inc`; for `Accept`, `target_inc`), using a conditional CAS against the pre-check head
///   version so no concurrent migration or promotion can be clobbered; or
/// - a fork being made of a version that is gone, which it says is deleted then, or made, if that
///   came first ([`lifecycle::abandon`]); without `writes`, takes it as deleted, writing nothing
///   (TASK-476).
async fn abandon(
    bucket: &impl Bucket,
    cell: CellId,
    record: &mut Option<Head>,
    record_version: Option<&bucket::Version>,
    writes: Writes,
) -> Result<(), Error> {
    let Some(head) = record.as_ref().filter(|head| !head.deleted()) else { return Ok(()) };
    if let Some(owner_inc) = head.ephemeral_owner.or(head.promoting) {
        if head.end == 0 && owner_inc != 0 {
            let is_dead = async |inc: u64| -> Result<bool, Error> {
                if lifecycle::decommissioned(bucket, inc, cell).await? {
                    return Ok(true);
                }
                if let Some(origin) = head.origin()
                    && layout::ephemeral_bucket(origin.parent) != layout::ephemeral_bucket(cell)
                    && lifecycle::decommissioned(bucket, inc, origin.parent).await?
                {
                    return Ok(true);
                }
                Ok(false)
            };
            let dead = match head.transfer.as_ref() {
                None => is_dead(owner_inc).await?,
                Some(transfer) => match transfer.decision() {
                    None => {
                        is_dead(owner_inc).await? && is_dead(transfer.target_incarnation()).await?
                    }
                    Some(layout::Decision::Abort) => is_dead(owner_inc).await?,
                    Some(layout::Decision::Accept) => {
                        is_dead(transfer.target_incarnation()).await?
                    }
                },
            };
            if dead {
                let abandoned = match writes {
                    Writes::Some => {
                        let version = record_version.ok_or(Error::Left(Left::Reread))?;
                        match lifecycle::abandon_ephemeral_at(bucket, cell, head, version).await? {
                            Some(abandoned) => abandoned,
                            None => return Err(Error::Left(Left::Reread)),
                        }
                    }
                    Writes::None => lifecycle::ended_ephemeral_preview(head),
                };
                *record = Some(abandoned);
                return Ok(());
            }
        }
    }
    let (Some(origin), Some(id)) = (head.origin(), head.forking()) else { return Ok(()) };
    if !version_gone(bucket, origin, id).await? {
        return Ok(());
    }
    let abandoned = match writes {
        Writes::Some => lifecycle::abandon(bucket, cell).await?,
        Writes::None => Head { epoch: Head::FINAL, wal: None, ..head.clone() },
    };
    *record = Some(abandoned);
    Ok(())
}

/// cladefs: whether the version `id` of the cell `origin` names, at the segment it names, is gone:
/// that cell's head names it no more, dropped by its writer or ended by a deletion (TASK-476).
/// cladefs: read trusted (doc-33, rule `states_trusted`): a version is not gone while its cell is
/// mid-take, a late state of the writer taken over perhaps dropping one its taker carries.
async fn version_gone(bucket: &impl Bucket, origin: Origin, id: u64) -> Result<bool, Error> {
    let head = crate::states::trusted(bucket, origin.parent).await?;
    if head.as_ref().is_some_and(|head| !head.trusted()) {
        return Ok(false);
    }
    let named = head.as_ref().and_then(|head| head.version(id));
    Ok(named.is_none_or(|version| version.at != origin.at))
}

/// cladefs: the cell whose head a fork being made reads as it is made, `record`'s: its version's.
fn forked_from(record: &Head) -> Option<CellId> {
    record.forking()?;
    Some(record.origin()?.parent)
}

/// cladefs: `cell`'s head as a pass acts on it, its taking record read as `object` (doc-33,
/// Collector; the spec's `GcStart` and `GcRecover`): its newest state, then the record read again,
/// a live GET, the pass giving up on the cell if it changed ([`Left::Reread`], rule
/// `collector_reread`): a take landing between, then a late state of the writer taken over, would
/// read as the cell's. Its progress is the newest state's, to its end (rule
/// `collector_to_state_end`).
async fn trusted_record(
    bucket: &impl Bucket,
    cell: CellId,
    object: bucket::Object,
) -> Result<Head, Error> {
    let record = crate::layout::Record::decode(cell, &object.bytes)?;
    let read = crate::states::trusted_after(bucket, cell, (&object.meta.version, record));
    read.await?.ok_or(Error::Left(Left::Reread))
}

/// cladefs: whether `head` is a terminal cell's, as a pass treats it (doc-33, Collector): deleted
/// or shredded, its writers fenced and no epoch opening after, so that nothing of it is live
/// except what references' origins read.
fn terminal(head: &Head) -> bool {
    head.deleted() || head.shredded
}

/// cladefs: whether `child`'s cell holds any reference of its own under [`layout::references`]
/// (children, ephemeral cells, reader pins, mirror pins, holds, or any unknown entry): delimited
/// pages via [`crate::refs::has_any`], read after `child`'s head was read deleted
/// (`forksReferFirst`, `mirrorHolds`, `copyChecksDead`, board 10446, board 18894). Never
/// flat-lists `<child>/refs/<at>/` so a migrating or promoting grandchild across pages cannot
/// vanish between pages and let a mirror copy retire `child`'s parent reference prematurely.
#[cfg(feature = "full")]
async fn has_references(bucket: &impl Bucket, child: CellId) -> Result<bool, Error> {
    Ok(crate::refs::has_any(bucket, child).await?)
}

/// cladefs: the origins the references under `cell` name, by a delimiter listing: its origins,
/// none of their children (doc-7, The layout), paired with any unrecognized direct entry under
/// `<C>refs/` (e.g. a newer build's layout). What a listing shows is an origin's prefix, not a
/// reference, and a clone's reference and its version's own share it, `<C>refs/<at>/`, the clone's
/// written before the version's is retired; so the prefix holds a key all along, and a listing
/// reaching it at any time shows it (a listing of the references whole would not: the clone's
/// behind its cursor, the version's ahead, retired).
async fn referenced(
    bucket: &impl Bucket,
    cell: CellId,
) -> Result<(BTreeSet<(CellId, u64)>, Option<String>), Error> {
    let listed = crate::refs::list(bucket, cell).await?;
    let origins = listed.ats.into_iter().map(|at| (cell, at)).collect();
    Ok((origins, listed.unrecognized))
}

/// Maximum simulated hold injected under BUGGIFY to widen collector/reader-pin race windows
/// between `first_listing`, `active_referenced`, and `fates()` (board 16957).
#[cfg(feature = "full")]
const READER_PIN_HOLD: std::time::Duration = std::time::Duration::from_secs(2);

/// Returns whether `objects` holds any expired [`Kind::ReaderPin`] (board 16957).
#[deny(clippy::wildcard_enum_match_arm)]
fn has_stale_reader_pins(bucket: &impl Bucket, objects: &BTreeMap<String, Meta>) -> bool {
    objects.iter().any(|(key, meta)| match layout::kind(key).role() {
        Role::Keeper(Keeper::ReaderPin { .. }) => crate::reader_pin::stale(bucket, meta),
        Role::Keeper(
            Keeper::Fork { .. }
            | Keeper::Ephemeral { .. }
            | Keeper::MirrorHold { .. }
            | Keeper::MirrorPin { .. },
        )
        | Role::CellData(_)
        | Role::Head { .. }
        | Role::Evidence { .. }
        | Role::Retired { .. }
        | Role::Mirror { .. }
        | Role::CollectorLease { .. }
        | Role::Former { .. }
        | Role::External
        | Role::Unknown => false,
    })
}

/// Collects expired [`Kind::ReaderPin`] keys in `objects` belonging to `cell`, grouped by origin.
#[deny(clippy::wildcard_enum_match_arm)]
fn stale_reader_pins_by_at<'a>(
    bucket: &impl Bucket,
    cell: CellId,
    objects: &'a BTreeMap<String, Meta>,
) -> BTreeMap<u64, Vec<&'a str>> {
    let mut stale_by_at: BTreeMap<u64, Vec<&'a str>> = BTreeMap::new();
    for (key, meta) in objects {
        match layout::kind(key).role() {
            Role::Keeper(Keeper::ReaderPin { parent, at })
                if parent == cell && crate::reader_pin::stale(bucket, meta) =>
            {
                stale_by_at.entry(at).or_default().push(key.as_str());
            }
            Role::Keeper(
                Keeper::ReaderPin { .. }
                | Keeper::Fork { .. }
                | Keeper::Ephemeral { .. }
                | Keeper::MirrorHold { .. }
                | Keeper::MirrorPin { .. },
            )
            | Role::CellData(_)
            | Role::Head { .. }
            | Role::Evidence { .. }
            | Role::Retired { .. }
            | Role::Mirror { .. }
            | Role::CollectorLease { .. }
            | Role::Former { .. }
            | Role::External
            | Role::Unknown => {}
        }
    }
    stale_by_at
}

/// Re-lists only `<C>refs/<at>/reader-pins/` for every origin where `objects` saw an expired
/// [`Kind::ReaderPin`] and returns those keys that are still expired (never flat-listing
/// `<C>refs/<at>/`).
#[deny(clippy::wildcard_enum_match_arm)]
async fn confirm_stale_reader_pins(
    bucket: &impl Bucket,
    cell: CellId,
    objects: &BTreeMap<String, Meta>,
) -> Result<BTreeSet<String>, Error> {
    let stale_by_at = stale_reader_pins_by_at(bucket, cell, objects);
    let mut reapable = BTreeSet::new();
    for (at, listed_stale) in stale_by_at {
        let fresh = bucket::list(bucket, &layout::reader_pins(cell, at)).await?;
        let mut fresh_keys = BTreeSet::new();
        for meta in fresh {
            match layout::kind(&meta.key).role() {
                Role::Former { cell, format } => return Err(Error::Format { cell, format }),
                Role::Keeper(Keeper::ReaderPin { .. })
                    if crate::reader_pin::stale(bucket, &meta) =>
                {
                    if objects.contains_key(&meta.key) {
                        reapable.insert(meta.key.clone());
                    }
                }
                Role::Keeper(
                    Keeper::ReaderPin { .. }
                    | Keeper::Fork { .. }
                    | Keeper::Ephemeral { .. }
                    | Keeper::MirrorHold { .. }
                    | Keeper::MirrorPin { .. },
                )
                | Role::Unknown
                | Role::CellData(_)
                | Role::Head { .. }
                | Role::Evidence { .. }
                | Role::Retired { .. }
                | Role::Mirror { .. }
                | Role::CollectorLease { .. }
                | Role::External => {}
            }
            fresh_keys.insert(meta.key);
        }
        for key in listed_stale {
            if !fresh_keys.contains(key) {
                reapable.insert(key.to_owned());
            }
        }
    }
    Ok(reapable)
}

/// Identifies expired [`Kind::ReaderPin`]s eligible for reaping while keeping `raw_referenced`
/// intact across the reap pass (board 16957, board 18881, TLA+ `passPrefixes`):
///
/// Only for origins where `objects` (from `first_listing`) saw an expired `ReaderPin`, freshly
/// lists `<C>refs/<at>/reader-pins/` after `self.read()` so a pin that was refreshed is never
/// reaped. Never flat-lists `<C>refs/<at>/`: while a stale pin still sits under `<C>refs/<at>/`,
/// no flat listing can prove no migrating ephemeral cell or promoting fork shares `<at>/`. Instead,
/// this pass reaps the confirmed-stale pin(s) while retaining `(cell, at)` in `active`, and the
/// next pass's delimiter listing of `<C>refs/` reclaims the origin once `<at>/` is empty (matching
/// decommissioned ephemeral reference retirement). Returns:
/// - the origins kept active for this pass (`raw_referenced` unchanged);
/// - the stale `ReaderPin` keys from `objects` that remained stale and may be reaped in `fates()`;
/// - whether any fresh `reader-pins/` listing observed a key absent from `objects` (invalidating
///   `settled`).
#[deny(clippy::wildcard_enum_match_arm)]
async fn active_referenced(
    bucket: &impl Bucket,
    cell: CellId,
    objects: Option<&BTreeMap<String, Meta>>,
    raw_referenced: BTreeSet<(CellId, u64)>,
) -> Result<(BTreeSet<(CellId, u64)>, BTreeSet<String>, bool), Error> {
    let Some(objects) = objects else {
        return Ok((raw_referenced, BTreeSet::new(), false));
    };
    let mut stale_by_at = stale_reader_pins_by_at(bucket, cell, objects);
    if stale_by_at.is_empty() {
        return Ok((raw_referenced, BTreeSet::new(), false));
    }
    let mut active = BTreeSet::new();
    let mut reapable = BTreeSet::new();
    let mut saw_new = false;
    for (parent, at) in raw_referenced {
        if parent == cell
            && let Some(listed_stale) = stale_by_at.remove(&at)
        {
            // Widen the window between `first_listing` and the fresh `reader-pins/` relist so
            // mid-pass pin refreshes and new pins exercise `relistStalePins` under simulation.
            #[cfg(feature = "full")]
            {
                crate::buggify::maybe_yield("collector::before_relist_reader_pins").await;
                if crate::buggify!(0.3) {
                    crate::buggify::hold(READER_PIN_HOLD).await;
                }
            }
            // Only list the narrow `reader-pins/` subprefix (never `<C>refs/<at>/`) so we confirm
            // pin expiry without relying on a flat listing across migrating/promoting keepers.
            let fresh = bucket::list(bucket, &layout::reader_pins(cell, at)).await?;
            let mut fresh_keys = BTreeSet::new();
            for meta in fresh {
                if !objects.contains_key(&meta.key) {
                    saw_new = true;
                }
                match layout::kind(&meta.key).role() {
                    Role::Former { cell, format } => return Err(Error::Format { cell, format }),
                    Role::Keeper(Keeper::ReaderPin { .. })
                        if crate::reader_pin::stale(bucket, &meta) =>
                    {
                        if objects.contains_key(&meta.key) {
                            reapable.insert(meta.key.clone());
                        }
                    }
                    Role::Keeper(
                        Keeper::ReaderPin { .. }
                        | Keeper::Fork { .. }
                        | Keeper::Ephemeral { .. }
                        | Keeper::MirrorHold { .. }
                        | Keeper::MirrorPin { .. },
                    )
                    | Role::Unknown
                    | Role::CellData(_)
                    | Role::Head { .. }
                    | Role::Evidence { .. }
                    | Role::Retired { .. }
                    | Role::Mirror { .. }
                    | Role::CollectorLease { .. }
                    | Role::External => {}
                }
                fresh_keys.insert(meta.key);
            }
            for key in listed_stale {
                if !fresh_keys.contains(key) {
                    reapable.insert(key.to_owned());
                }
            }
            active.insert((parent, at));
        } else {
            active.insert((parent, at));
        }
    }
    #[cfg(feature = "full")]
    if !reapable.is_empty() {
        crate::buggify::probe("collector_reaping_reader_pins");
        // Widen the `GcRelistRefs -> GcApply` window so simulations test that readers obey their
        // local `PIN_LIVE` lease deadline instead of resurrecting a pin scheduled for deletion.
        crate::buggify::maybe_yield("collector::before_reap_reader_pins").await;
        if crate::buggify!(0.3) {
            crate::buggify::hold(READER_PIN_HOLD).await;
        }
    }
    // Any stale pin whose origin prefix disappeared since `first_listing` is already gone.
    for (_, keys) in stale_by_at {
        for key in keys {
            reapable.insert(key.to_owned());
        }
    }
    Ok((active, reapable, saw_new))
}

/// The one-off migration of already deleted flat heads retained their keys
/// but no segment runs (board 18971). A reference gives only the segment
/// number. Even one checkpoint at that number cannot prove the writer epoch,
/// and a reader pin need not have a checkpoint at all. Keep the cell's data
/// until its last reference goes. Ordinary deleted records still require a
/// successful recovery or proof that their keepers have retired.
fn keep_flat_history(record: Option<&Head>, referenced: &BTreeSet<(CellId, u64)>) -> bool {
    !referenced.is_empty()
        && record.is_some_and(|head| {
            head.deleted()
                && head.paths.from == Head::FINAL - 2
                && head.opened.is_none()
                && head.legacy.is_none()
                && head.state.is_none()
        })
}

/// cladefs: what keeps an origin a pass keeps ([`keep_origins`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeptBy {
    /// A version a live cell's head names: its state lost is what the head needs lost, which
    /// stops the pass.
    Version,
    /// A reference: its state lost stops the pass if any standing keeper under `<parent>/refs/<at>/`
    /// lives on it (a live fork child, a fresh reader pin, a non-decommissioned/non-shredded
    /// ephemeral reference, a mirror hold or pin, or an unknown future keeper); only if every
    /// standing keeper is positively proven retired/expired/dead is nothing lost.
    Referred,
}

/// cladefs: keeps in `live` the states of the origins `origins` it keeps none of yet, each
/// recovered once, however many forks name it, several at once: the objects holding the extents
/// each names, and what recovering it read (doc-7, A pass over a cell, step 5). Those of other
/// cells are read there. A cell's are recovered in one walk where they share a checkpoint, each
/// footer read once for them all (`recovery::keys_at`, TASK-476): a cell's versions are up to 256
/// states of one history. A walk finding one lost, each is recovered alone, to tell which.
///
/// cladefs: every origin a pass keeps is of its cell; of a record of 39, read by `view`, the head
/// the pass read trusted (doc-33), as the cell's own recovery is ([`recover_live`]).
async fn keep_origins(
    bucket: &impl Bucket,
    (checkpoints, view): (&Checkpoints<'_, impl Bucket>, Option<&Head>),
    live: &mut Live,
    origins: &BTreeSet<(CellId, u64)>,
    by: KeptBy,
    mut lost_referred: Option<(CellId, &mut Option<u64>)>,
) -> Result<(), Error> {
    let mut unkept: BTreeMap<CellId, BTreeSet<u64>> = BTreeMap::new();
    for &(parent, at) in origins.iter().filter(|&origin| live.origins.insert(*origin)) {
        unkept.entry(parent).or_default().insert(at);
    }
    let walks = futures::stream::iter(unkept)
        .map(|(parent, ats)| async move {
            let walked = recovery::keys_at(checkpoints, parent, &ats, view).await;
            (parent, ats, walked)
        })
        .buffer_unordered(RECOVERIES_AT_ONCE)
        .collect::<Vec<_>>()
        .await;
    for (parent, ats, walked) in walks {
        match walked {
            Ok((named, touched)) => {
                live.keep(named, touched);
                live.satisfied_origins.extend(ats.into_iter().map(|at| (parent, at)));
            }
            Err(Error::Lost(_)) if by == KeptBy::Referred => {
                for at in ats {
                    let record_lost = lost_referred
                        .as_mut()
                        .and_then(|(cell, slot)| (*cell == parent).then_some(&mut **slot));
                    keep_referred(bucket, (checkpoints, view), live, (parent, at), record_lost)
                        .await?;
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

enum Needer {
    Prefix(String),
    Unrecognized(String),
}

/// cladefs: keeps in `live` the state of the origin `(parent, at)` a reference names, recovered
/// alone: if it is lost, any remaining prefix or unrecognized entry under `<parent>/refs/` stops
/// the pass; only when [`needing`] positively proves `<parent>/refs/<at>/` absent via delimiter
/// listing is nothing lost (board 17158, board 18894).
async fn keep_referred(
    bucket: &impl Bucket,
    (checkpoints, view): (&Checkpoints<'_, impl Bucket>, Option<&Head>),
    live: &mut Live,
    (parent, at): (CellId, u64),
    lost_referred_at: Option<&mut Option<u64>>,
) -> Result<(), Error> {
    let ats = BTreeSet::from([at]);
    match recovery::keys_at(checkpoints, parent, &ats, view).await {
        Ok((named, touched)) => {
            live.keep(named, touched);
            live.satisfied_origins.insert((parent, at));
        }
        Err(Error::Lost(_)) => {
            let needer = match needing(bucket, (parent, at)).await? {
                None => {
                    // `<parent>/refs/<at>/` disappeared since `referenced()` ran: positively
                    // verified no keeper (stationary or migrating) holds this origin.
                    live.unsettled = true;
                    live.satisfied_origins.insert((parent, at));
                    return Ok(());
                }
                Some(Needer::Unrecognized(entry)) => {
                    // `<parent>/refs/<at>/` is absent, but `<parent>/refs/` holds an unrecognized
                    // direct entry: leave the cell untouched for this pass without falsely
                    // reporting `Error::Lost`.
                    live.unsettled = true;
                    live.deferred = Some(Deferred::Unrecognized(entry));
                    return Ok(());
                }
                Some(Needer::Prefix(desc)) => desc,
            };
            // Recovered again, after the keeper prefix was confirmed present: a fork checkpoints
            // the state at its version before writing its reference and record
            // (`lifecycle::record_fork`), so this finds it, listing anew. What the first found
            // lost may be another fork at the same segment number, a writer's that a takeover's
            // dropped, the takeover's writer forking the child there since, after the first read
            // the head (TASK-462): references name an origin by its segment number alone.
            match recovery::keys_at(checkpoints, parent, &ats, view).await {
                Ok((named, touched)) => {
                    live.keep(named, touched);
                    live.satisfied_origins.insert((parent, at));
                }
                Err(Error::Lost(lost)) => {
                    // Lost to no one, if all the prefix holds is references of children that
                    // hold nothing: theirs to retire, and the pass leaves the cell whole until
                    // they have, reporting no loss (board 19163).
                    if let Some(children) = awaiting_children(bucket, (parent, at)).await? {
                        live.unsettled = true;
                        live.deferred = Some(Deferred::AwaitingChildren { at, children });
                        return Ok(());
                    }
                    if let Some(slot) = lost_referred_at {
                        *slot = Some(at);
                    }
                    return Err(Error::Lost(format!("{lost}, which {needer} lives on")));
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

/// cladefs: whether `<parent>/refs/<at>/` still has any keeper prefix (or `<parent>/refs/` has an
/// unrecognized entry) when `(parent, at)`'s state is lost (board 17158, board 18894). Consults
/// the delimiter listing via [`crate::refs::list`] rather than flat-listing `<parent>/refs/<at>/`,
/// failing closed while `<at>/` is non-empty so a migrating or promoting keeper across pages can
/// never be missed.
async fn needing(
    bucket: &impl Bucket,
    (parent, at): (CellId, u64),
) -> Result<Option<Needer>, Error> {
    let listed = crate::refs::list(bucket, parent).await?;
    if listed.ats.contains(&at) {
        return Ok(Some(Needer::Prefix(format!(
            "reference prefix {}",
            layout::origin(parent, at)
        ))));
    }
    if let Some(unrecognized) = listed.unrecognized {
        return Ok(Some(Needer::Unrecognized(unrecognized)));
    }
    Ok(None)
}

/// cladefs: why a pass leaves its cell whole, deleting nothing and recording nothing, and reports
/// no loss: what it found, another pass or a newer build decides, and the next pass over the cell
/// decides anew.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Deferred {
    /// A direct entry under `<C>refs/` this build does not know (a newer build's layout).
    Unrecognized(String),
    /// The state of the origin at `at` is lost, and all that `<C>refs/<at>/` holds is the
    /// references of `children`, which hold nothing ([`awaiting_children`]): each retired by its
    /// own cell's pass, after which the cell's pass goes on.
    AwaitingChildren { at: u64, children: Vec<CellId> },
}

impl std::fmt::Display for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unrecognized(entry) => {
                write!(f, "unrecognized reference entry under refs/ ({entry})")
            }
            Self::AwaitingChildren { at, children } => {
                write!(f, "the lost origin at {at:x} is referred to by children holding nothing")?;
                children.iter().try_for_each(|child| write!(f, " {child}"))?;
                write!(f, ", whose own passes retire their references")
            }
        }
    }
}

/// cladefs: the children whose references are all that `<parent>/refs/<at>/` holds, if each holds
/// nothing, asked of an origin whose state is lost and whose prefix [`needing`] found standing
/// (board 19163). `None` if anything there may live on the origin, which is then lost to it.
///
/// A child holds nothing whose head names the origin and is either
/// - a fork still being made ([`Made::Forking`]): "until then it holds nothing, and nothing relies
///   on it"; its version dropped under it, the origin's state went before its reference was
///   written, and its own pass gives it up ([`lifecycle::abandon`]); or
/// - deleted, with no reference of its own standing (`references_held`): nothing reads through
///   it, and its own pass retires its reference ([`Pass::retired`]).
///
/// Anything else is left to [`Collector::retire_dead_keepers_on_lost`] or stays lost: a child
/// with no head or of another origin (no pass of its own retires its reference), a reference its
/// child's pass retired already, written again since by a slow host ([`Listed::stale`]: the
/// child's listing changes no more, so no pass of its own comes back for it), a child of another
/// bucket a single-bucket collector cannot read, a live clone, a deleted one others read through,
/// and every keeper that is not a fork's reference.
///
/// The prefix is read in one request ([`crate::refs::list_origin_whole`]), so that no keeper moving
/// under it falls between pages. Reading it decides only whether the pass reports the loss or
/// leaves the cell whole: no object goes either way, so a keeper written after the page was read
/// costs a pass, not data.
async fn awaiting_children(
    bucket: &impl Bucket,
    (parent, at): (CellId, u64),
) -> Result<Option<Vec<CellId>>, Error> {
    use crate::record::Made;
    let Some(listed) = crate::refs::list_origin_whole(bucket, parent, at).await? else {
        return Ok(None);
    };
    let mut children = Vec::with_capacity(listed.len());
    for meta in listed {
        let Kind::Reference { parent: of, at: named, child } = layout::kind(&meta.key) else {
            return Ok(None);
        };
        if (of, named) != (parent, at) {
            return Ok(None);
        }
        // Retired once by its child's pass, its mark standing (TASK-395.13): this cell's pass
        // deletes it, stale, and awaits no other (review 1519 finding 6428).
        let mark = layout::retired(parent, at, child);
        if bucket::head(bucket, &mark).await?.is_some() {
            return Ok(None);
        }
        // A child homed in another bucket, which a handle of one bucket alone cannot read
        // (review 1470 finding 6306): not proven to hold nothing.
        if bucket.mirrors().is_none()
            && (layout::routed_to(&child.prefix()) != layout::routed_to(&parent.prefix())
                || Collector::is_foreign_in_single_bucket(bucket, child).await?)
        {
            return Ok(None);
        }
        let Some(head) = crate::head::get(bucket, child).await? else { return Ok(None) };
        let holds_nothing = match head.made {
            Made::Forking { origin, .. } => (origin.parent, origin.at) == (parent, at),
            Made::Clone(origin) => {
                (origin.parent, origin.at) == (parent, at)
                    && head.deleted()
                    && !(rules().references_held && crate::refs::has_any(bucket, child).await?)
            }
            Made::Root | Made::Own => false,
        };
        if !holds_nothing {
            return Ok(None);
        }
        children.push(child);
    }
    Ok(Some(children))
}

/// Recovers `cell`, its head `record`, live, keys-only ([`recovery::recover_keys`]), folding it
/// into `live`. Returns the origins of its versions, whose states the pass keeps (rule
/// `versions_kept`, TASK-476). A fork of a version still being made, its version deleted, whose
/// recovery finds what it names lost, it gives up on, writing its record so if `writes` says so
/// (TASK-395.4): what the pass read of it before, the version live, may be older than what
/// recovering it read.
async fn recover_live(
    bucket: &impl Bucket,
    checkpoints: &Checkpoints<'_, impl Bucket>,
    cell: CellId,
    record: Option<&Head>,
    live: &mut Live,
    writes: Writes,
) -> Result<BTreeSet<(CellId, u64)>, Error> {
    let mut origins = BTreeSet::new();
    let Some(record) = record.filter(|record| !terminal(record)) else { return Ok(origins) };
    // Recovered from the head the pass read trusted, to its newest state's end (doc-33,
    // `collectorToStateEnd`).
    let recovered = match recovery::recover_keys(checkpoints, cell, record.origin(), record).await {
        Ok(recovered) => recovered,
        // cladefs: or, of a record of 39, what its view names gone and its head changed since: as
        // lost, if its record says nothing was ([`crate::Left::Reread`] else).
        Err(error @ (Error::Lost(_) | Error::Left(Left::Reread))) => {
            match lost_is_ok(bucket, cell, record, writes).await? {
                // Decided by what it read again, a version's record in another cell among it.
                true => {
                    live.unsettled = true;
                    return Ok(origins);
                }
                false => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    if rules().versions_kept
        && let Some(head) = &recovered.head
    {
        origins.extend(head.versions.iter().map(|version| (cell, version.at)));
    }
    live.add(cell, recovered);
    Ok(origins)
}

/// Whether recovering `cell` finding what it needs lost lost nothing, as its record, read again,
/// says: deleted since it was read, what it needed may be gone; cladefs: a fork of a version still
/// being made, its version deleted, given up on (TASK-395.4), unless it was made first, as
/// [`abandon`] would have (rule `collector_abandons`): writing its record so, if `writes` says
/// so. cladefs: a fork being made as the pass read it, `read`, made since: what the pass read is
/// stale, its version checkpointed at its origin before it was made (TASK-653); decided again by
/// the next pass, as one still being made is. It held nothing of its own when listed.
async fn lost_is_ok(
    bucket: &impl Bucket,
    cell: CellId,
    read: &Head,
    writes: Writes,
) -> Result<bool, Error> {
    let Some(record) = crate::head::get(bucket, cell).await? else { return Ok(true) };
    if record.deleted() {
        return Ok(true);
    }
    let made_since = |head: &Head| read.forking().is_some() && head.forking().is_none();
    if made_since(&record) {
        return Ok(true);
    }
    let Some(id) = record.forking().filter(|_| rules().collector_abandons) else {
        return Ok(false);
    };
    let Some(origin) = record.origin() else { return Ok(false) };
    let gone = version_gone(bucket, origin, id).await?;
    // cladefs: a restore of a version into another cell, being made, recovers through its version's
    // cell's checkpoint at the version, by its key, which the restore writes after its reference,
    // before it makes the restore (`lifecycle::fork_version`): none there yet, it holds nothing,
    // nothing relies on it, and its reference keeps what it would inherit in that cell. Lost
    // nothing; decided again by the next pass (TASK-476).
    if !gone {
        return Ok(true);
    }
    match writes {
        // cladefs: made since, its version checkpointed at its origin before (TASK-653): what this
        // pass read of it, a fork being made, is stale; decided again by the next pass, as one
        // still being made is. It held nothing of its own when listed.
        Writes::Some => {
            let head = lifecycle::abandon(bucket, cell).await?;
            Ok(head.deleted() || made_since(&head))
        }
        Writes::None => Ok(true),
    }
}

/// What a pass needs of the live cells' states, folded in as they are recovered.
#[derive(Default)]
struct Live {
    /// Where each recovery of each ended.
    cells: BTreeMap<CellId, Vec<Ended>>,
    /// What recovering them read.
    touched: BTreeSet<String>,
    /// The objects the extents they name are in: each once, however many of them name extents
    /// there (TASK-395.12: a pass over a cell forked at many versions, each a state of every extent
    /// of it, looks each extent's key up, cloning it once).
    named: rustc_hash::FxHashSet<String>,
    /// cladefs: the origins whose states it keeps, each once ([`Live::keep_origin`]).
    origins: BTreeSet<(CellId, u64)>,
    /// cladefs: the origins positively satisfied during survey (recovered into `touched`/`named`
    /// or positively proven to have zero live keepers by [`needing`], board 17158).
    satisfied_origins: BTreeSet<(CellId, u64)>,
    /// cladefs: whether what it found went by more than the cell holds, which may change with
    /// nothing of the cell's changing: a recovery that found what it needs lost, and then nothing
    /// lost; a origin found lost, its children's records read (TASK-395.6).
    unsettled: bool,
    /// cladefs: whether the cell's take is mid-way, which a pass goes over only without rule
    /// `states_trusted`: its extents of their own then stay, by rule `trusted_cleanup`.
    mid_take: bool,
    /// Why the pass leaves its cell whole, found during survey ([`Deferred`]): stops deletes for
    /// this pass without falsely reporting `Error::Lost`.
    deferred: Option<Deferred>,
}

/// What deciding what goes needs of a live cell's state, its extents but: its head, as its
/// recovery read it after the listing (TASK-407).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ended {
    /// The number of segments it names.
    pub(crate) end: u64,
    /// Its epoch: of the writer holding it, or none's.
    pub(crate) epoch: u64,
    /// Its newest checkpoint, by its number and its writer's epoch.
    pub(crate) checkpoint: Option<(u64, u64)>,
}

impl Ended {
    /// Builds [`Ended`] from a live cell's trusted head.
    #[cfg(feature = "full")]
    pub(crate) fn of(head: &Head) -> Self {
        let epoch = head.opened_epoch().unwrap_or(head.epoch);
        Self { end: head.end, epoch, checkpoint: head.checkpoint }
    }

    /// Whether the head may yet name `data`, which it names not (rule `collector_epochs`): of its
    /// epoch, or a later one, a segment or an extent of its own at or past its end, or a
    /// checkpoint newer than its own. An object of an earlier epoch, its writer's swaps all fail:
    /// no head ever names it.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn ahead_data(&self, data: CellData) -> bool {
        rules().collector_epochs
            && match data {
                CellData::Segment { segment, epoch, .. }
                | CellData::Extent { segment, epoch, .. } => {
                    epoch >= self.epoch && segment >= self.end
                }
                CellData::Checkpoint { segment, epoch, .. } => {
                    epoch >= self.epoch && self.checkpoint.is_none_or(|at| (segment, epoch) > at)
                }
                CellData::State { .. } => false,
            }
    }

    /// Whether the head may yet name the object of `kind`, which it names not (rule
    /// `collector_epochs`).
    #[deny(clippy::wildcard_enum_match_arm)]
    fn ahead(&self, kind: Kind) -> bool {
        match kind.role() {
            Role::CellData(data) => self.ahead_data(data),
            Role::Keeper(_)
            | Role::Head { .. }
            | Role::Evidence { .. }
            | Role::Retired { .. }
            | Role::Mirror { .. }
            | Role::CollectorLease { .. }
            | Role::Former { .. }
            | Role::External
            | Role::Unknown => false,
        }
    }
}

/// Inputs for deciding which [`CellData`] objects of a cell may be deleted (board 18874).
///
/// Shared by the collector pass ([`Pass::fates`]) and inline writer cleanup so both callers apply
/// the exact same retention predicate to segments, own extents, checkpoints, and per-epoch states.
pub(crate) struct CellDataKeep<'a> {
    pub(crate) cell: CellId,
    /// The cell's trusted head, if any.
    pub(crate) head: Option<&'a Head>,
    /// Live recoveries of `cell` whose heads may yet name objects past their end or checkpoint.
    pub(crate) ended: &'a [Ended],
    /// Whether the cell holds no live state and no standing references.
    pub(crate) dead: bool,
    /// Whether a take of the cell is mid-way (`Head::mid_take`).
    pub(crate) mid_take: bool,
    /// Objects read while recovering the live cell and every kept origin.
    pub(crate) touched: &'a BTreeSet<String>,
    /// Objects holding extents named by the live cell and every kept origin.
    pub(crate) named: &'a rustc_hash::FxHashSet<String>,
}

impl CellDataKeep<'_> {
    /// Whether any live recovery of `self.cell` may yet name `data` (`Ended::ahead_data`).
    fn ahead(&self, data: CellData) -> bool {
        self.ended.iter().any(|ended| ended.ahead_data(data))
    }

    /// cladefs: whether the state `n` of the cell's writer of `epoch` goes (doc-33, Collector; the
    /// spec's `stateAhead`). Of a live cell, the newest trusted state and any after it (an
    /// in-flight writer's), and every later epoch's (a taker's first, before its open), stay;
    /// older ones go (rule `collector_epochs`, as segments). Of a deleted cell, or one of no
    /// record, all go once it is dead; before, the one its references' origins read and any after
    /// it stay. A shredded cell's stay until it is deleted.
    fn state_goes(&self, epoch: u64, n: u64) -> bool {
        let newest = self.head.and_then(|record| record.state);
        match self.head {
            Some(record) if !record.deleted() && terminal(record) => false,
            Some(record) if !record.deleted() => {
                newest.is_some_and(|newest| !rules().collector_epochs || (epoch, n) < newest)
            }
            _ => self.dead || newest.is_some_and(|newest| (epoch, n) < newest),
        }
    }

    /// Whether `data` at `key` may be deleted under the shared collector/writer rules.
    /// Returns `false` for any object not belonging to `self.cell`.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn goes(&self, key: &str, data: CellData) -> bool {
        let cell = match data {
            CellData::Segment { cell, .. }
            | CellData::Extent { cell, .. }
            | CellData::Checkpoint { cell, .. }
            | CellData::State { cell, .. } => cell,
        };
        if cell != self.cell {
            return false;
        }
        match data {
            CellData::Checkpoint { .. } => !self.touched.contains(key) && !self.ahead(data),
            // Once a checkpoint covers it, if its extents are dead, or relocated by its cell's
            // writer (doc-27); but one its head may yet name ([`Self::ahead`]).
            CellData::Segment { .. } => {
                !self.named.contains(key) && !self.touched.contains(key) && !self.ahead(data)
            }
            // Once no segment will name it. cladefs: none of a cell whose take is mid-way (rule
            // `trusted_cleanup`): a superseded taker's state, the newest, names its own WAL,
            // not the one whose extents the live taker replays.
            CellData::Extent { .. } => {
                let trusted = !self.mid_take || !rules().trusted_cleanup;
                trusted && !self.named.contains(key) && !self.ahead(data)
            }
            // cladefs: a writer's per-epoch state (doc-33), as [`Self::state_goes`] says.
            CellData::State { epoch, n, .. } => self.state_goes(epoch, n),
        }
    }

    /// Returns the subset of `candidates` that are [`Role::CellData`] of `self.cell` and may be
    /// deleted. Non-[`CellData`] keys and keys belonging to any other cell are never returned.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(crate) fn doomed<'a>(
        &self,
        candidates: impl IntoIterator<Item = &'a str>,
    ) -> rustc_hash::FxHashSet<&'a str> {
        candidates
            .into_iter()
            .filter(|key| match layout::kind(key).role() {
                Role::CellData(data) => self.goes(key, data),
                Role::Keeper(_)
                | Role::Head { .. }
                | Role::Evidence { .. }
                | Role::Retired { .. }
                | Role::Mirror { .. }
                | Role::CollectorLease { .. }
                | Role::Former { .. }
                | Role::External
                | Role::Unknown => false,
            })
            .collect()
    }
}

impl Live {
    /// Folds in `recovered`, a live cell's: where its recovery ended, what it read, and the
    /// objects its extents are in.
    fn add(&mut self, cell: CellId, recovered: recovery::RecoveredKeys) {
        let ended = Ended {
            end: recovered.end(),
            epoch: recovered.epoch(),
            checkpoint: recovered.checkpoint(),
        };
        self.touched.extend(recovered.touched);
        self.named.extend(recovered.named);
        self.cells.entry(cell).or_default().push(ended);
    }

    /// cladefs: keeps an origin's state, for the forks of it to other cells, which `touched` was
    /// read to recover (TASK-395.4): the objects `named`, holding the extents it names, as a child
    /// with no checkpoint of its own names them where it read them; and what recovering it read,
    /// through which such a child recovers, unless the rule that it is kept is off, as a test
    /// shows it needed. What its forks freed of it since is no matter: the collector is
    /// conservative.
    fn keep(&mut self, named: rustc_hash::FxHashSet<String>, touched: BTreeSet<String>) {
        self.keep_read(touched);
        self.named.extend(named);
    }

    /// cladefs: keeps `touched`, what recovering origins' states read, unless the rule that it
    /// is kept is off, as a test shows it needed.
    fn keep_read(&mut self, touched: BTreeSet<String>) {
        if rules().origins_kept {
            self.touched.extend(touched);
        }
    }
}

/// What becomes of an object a pass listed ([`Pass::fates`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Stays,
    Goes,
}

impl Fate {
    fn of(goes: bool) -> Self {
        if goes { Self::Goes } else { Self::Stays }
    }
}

/// What a pass over a cell found: every object of the cell listed, and what the live cells and
/// the origins it keeps need of them.
struct Pass {
    cell: CellId,
    objects: BTreeMap<String, Meta>,
    /// cladefs: the cell's head, if it has one (doc-20: a cell is one vdisk, its head its one
    /// record).
    record: Option<Head>,
    /// Where each recovery of each live cell ended.
    cells: BTreeMap<CellId, Vec<Ended>>,
    /// What recovering the live cells and the origins read.
    touched: BTreeSet<String>,
    /// The objects holding the extents the live cells and the origins name.
    named: rustc_hash::FxHashSet<String>,
    /// cladefs: the origins the references under the cell name, as listed after the states.
    referenced: BTreeSet<(CellId, u64)>,
    /// cladefs: origins positively satisfied during survey (recovered or proven dead/retired;
    /// checked by [`Pass::fates`] before planning deletions, board 17158).
    satisfied_origins: BTreeSet<(CellId, u64)>,
    /// cladefs: what it records of its listing (TASK-395.6, TASK-395.8).
    recording: Recording,
    /// cladefs: whether its cell's take is mid-way ([`Live::mid_take`]).
    mid_take: bool,
    /// cladefs: expired [`Kind::ReaderPin`] keys from `objects` confirmed stale after `self.read()`
    /// and eligible for deletion in [`Pass::fates`] (board 16957).
    reapable_reader_pins: BTreeSet<String>,
    /// Why it leaves its cell whole, if it does, as its survey found ([`Deferred`]): untouched
    /// for this pass, with no `Passed` digest cached.
    deferred: Option<Deferred>,
}

/// cladefs: what a pass records of its listing of its cell, as it ends ([`Passed`]).
struct Recording {
    /// The listing's digest, if what the pass decides goes by the cell alone, and the listing came
    /// before what it read ([`Passed::listing`]).
    digest: Option<[u8; 32]>,
    /// What the cell took, as listed.
    usage: Usage,
    /// The cell's own references listed marked ([`Listed::stale`]).
    stale: Vec<String>,
    /// How many references it listed ([`Listed::references`]).
    references: usize,
}

impl Pass {
    /// The pass over `cell`, which listed `objects`, and found its head `record`, what the live cells and
    /// the origins need (`live`), the origins `referenced`, and what it records as it ends.
    fn new(
        cell: CellId,
        found: (
            BTreeMap<String, Meta>,
            Option<Head>,
            Live,
            BTreeSet<(CellId, u64)>,
            Recording,
            BTreeSet<String>,
            Option<Deferred>,
        ),
    ) -> Self {
        let (objects, record, live, referenced, recording, reapable_reader_pins, deferred) = found;
        let Live { cells, touched, named, satisfied_origins, mid_take, .. } = live;
        Self {
            cell,
            objects,
            record,
            cells,
            touched,
            named,
            referenced,
            satisfied_origins,
            recording,
            mid_take,
            reapable_reader_pins,
            deferred,
        }
    }

    /// Why it leaves its cell whole, if it does ([`Deferred`]).
    fn deferred(&self) -> Option<&Deferred> {
        self.deferred.as_ref()
    }

    /// cladefs: whether it leaves its cell whole, a take of it mid-way (doc-33, rule
    /// `states_trusted`): it read nothing of it past its record and newest state, and deletes
    /// nothing of it.
    fn taking(&self) -> bool {
        self.mid_take && rules().states_trusted
    }

    /// cladefs: whether the object of `kind`, which no live state names, a live cell's head may yet
    /// name, by what its key declares ([`Ended::ahead`], TASK-407): by any of the cell's
    /// recoveries, of several origins (TASK-173).
    #[deny(clippy::wildcard_enum_match_arm)]
    fn ahead(&self, kind: Kind) -> bool {
        let cell = match kind.role() {
            Role::CellData(
                CellData::Segment { cell, .. }
                | CellData::Extent { cell, .. }
                | CellData::Checkpoint { cell, .. },
            ) => cell,
            Role::CellData(CellData::State { .. })
            | Role::Keeper(_)
            | Role::Head { .. }
            | Role::Evidence { .. }
            | Role::Retired { .. }
            | Role::Mirror { .. }
            | Role::CollectorLease { .. }
            | Role::Former { .. }
            | Role::External
            | Role::Unknown => return false,
        };
        self.cells.get(&cell).into_iter().flatten().any(|ended| ended.ahead(kind))
    }

    /// cladefs: how many objects of extents stored on their own it listed before the segment
    /// their keys say names them was uploaded ([`extents_before_segments_passed`]).
    fn extents_before_segments(&self) -> u64 {
        let kinds = || self.objects.keys().map(|key| layout::kind(key));
        let segments: rustc_hash::FxHashSet<(CellId, u64, u64)> = kinds()
            .filter_map(|kind| match kind {
                Kind::Segment { cell, segment, epoch } => Some((cell, epoch, segment)),
                _ => None,
            })
            .collect();
        let before = kinds().filter(|&kind| match kind {
            Kind::Extent { cell, epoch, segment, .. } => {
                self.ahead(kind) && !segments.contains(&(cell, epoch, segment))
            }
            _ => false,
        });
        u64::try_from(before.count()).unwrap()
    }

    /// What goes: everything listed that the live cells and the origins kept do not need, in
    /// the order of its keys ([`Pass::fates`]).
    /// cladefs: the cell's removal too, if it goes whole ([`Pass::removal`], TASK-455).
    fn doomed(&self, now: u64, shredded: &BTreeSet<u64>) -> Result<Vec<&Meta>, Error> {
        let mut doomed = self.fates(now, shredded)?;
        if let Some(removal) = self.removal(&doomed) {
            doomed.extend(removal.head.iter().chain(&removal.lease).copied());
            doomed.sort_by(|a, b| a.key.cmp(&b.key));
        }
        Ok(doomed)
    }

    /// Returns `true` if this prefix has no local `Head` and holds mirror markers/pins (a
    /// foreign-bucket mirrored copy that only [`Collector::collect_copy`] may decide, board
    /// 15134).
    #[deny(clippy::wildcard_enum_match_arm)]
    fn is_mirrored_copy(&self) -> bool {
        self.record.is_none()
            && self.objects.keys().any(|key| match layout::kind(key).role() {
                Role::Mirror { .. } | Role::Keeper(Keeper::MirrorPin { .. }) => true,
                Role::Keeper(
                    Keeper::Fork { .. }
                    | Keeper::Ephemeral { .. }
                    | Keeper::ReaderPin { .. }
                    | Keeper::MirrorHold { .. },
                )
                | Role::CellData(_)
                | Role::Head { .. }
                | Role::Evidence { .. }
                | Role::Retired { .. }
                | Role::CollectorLease { .. }
                | Role::Former { .. }
                | Role::External
                | Role::Unknown => false,
            })
    }

    /// What goes, as [`Pass::doomed`] says, in the order of its keys. cladefs: a cell with no live
    /// cell and no reference, all of it but its records and its object, and the collector's own,
    /// goes. A cell holding moves, of formats before 28, is refused ([`Error::Format`]).
    #[deny(clippy::wildcard_enum_match_arm)]
    fn fates(&self, now: u64, shredded: &BTreeSet<u64>) -> Result<Vec<&Meta>, Error> {
        if self.is_mirrored_copy() || self.deferred.is_some() {
            return Ok(Vec::new());
        }
        if keep_flat_history(self.record.as_ref(), &self.referenced) {
            // Only independently verified expired pins may go. In particular,
            // leave every candidate epoch intact, even with ambiguous keys.
            return Ok(self
                .reapable_reader_pins
                .iter()
                .filter_map(|key| self.objects.get(key))
                .collect());
        }
        // Require positive evidence that every active referenced origin was either recovered into
        // `touched`/`named` or positively proven to have zero live keepers before marking any
        // candidate `Fate::Goes` (board 17158).
        if let Some(&(parent, at)) =
            self.referenced.iter().find(|origin| !self.satisfied_origins.contains(origin))
        {
            return Err(Error::Lost(format!(
                "origin ({parent}, {at:x}) has standing keeper(s) without positive satisfaction"
            )));
        }
        let goes = Fate::of;
        // cladefs: the read evidence that goes (TASK-702.2): of versions the head names no more,
        // all of a dead cell's, all of shredded tenants' (board 2940), and all but each tenant's
        // newest of each. Live cells also retain their own boot read-evidence (`CELL_BOOT_AT`).
        let mut named: BTreeSet<u64> = (self.record.as_ref().filter(|head| !head.deleted()))
            .map(|head| head.versions.iter().map(|version| version.at).collect())
            .unwrap_or_default();
        if self.record.as_ref().is_some_and(|head| !head.deleted()) {
            named.insert(crate::evidence::CELL_BOOT_AT);
        }
        let evidence = bucket::under(&self.objects, &layout::evidence_of_cell(self.cell));
        let evidence: BTreeSet<String> =
            (crate::evidence::doomed(self.cell, &evidence, Some(&named), shredded, now)
                .into_iter())
            .map(|meta| meta.key.clone())
            .collect();
        let data_keep = CellDataKeep {
            cell: self.cell,
            head: self.record.as_ref(),
            ended: self.cells.get(&self.cell).map_or(&[], Vec::as_slice),
            dead: self.dead(),
            mid_take: self.mid_take,
            touched: &self.touched,
            named: &self.named,
        };
        let doomed_data = data_keep.doomed(self.objects.keys().map(String::as_str));
        let mut doomed = Vec::new();
        for (key, meta) in &self.objects {
            let kind = layout::kind(key);
            let fate = match kind.role() {
                Role::CellData(_) => goes(doomed_data.contains(key.as_str())),
                // cladefs: the head slots of formats before 29, which nothing of this one reads.
                Role::Former { cell, format } => return Err(Error::Format { cell, format }),
                // Standing keepers: only a `ReaderPin` positively confirmed stale after
                // `self.read()` (`relistStalePins`) may be reaped here; every other keeper is
                // retired only by its dedicated retirement path.
                Role::Keeper(Keeper::ReaderPin { .. }) => {
                    goes(self.reapable_reader_pins.contains(key))
                }
                Role::Keeper(
                    Keeper::Fork { .. }
                    | Keeper::Ephemeral { .. }
                    | Keeper::MirrorHold { .. }
                    | Keeper::MirrorPin { .. },
                ) => Fate::Stays,
                // A head stays, a deleted cell's too, final, fencing its writers, which no swap of
                // theirs passes (TASK-174); but with a dead cell that goes whole
                // ([`Pass::removal`], TASK-455). The collector's own: its lease; retired marks,
                // mirror markers, external/global metadata, and unknown keys stay.
                Role::Head { .. }
                | Role::CollectorLease { .. }
                | Role::Retired { .. }
                | Role::Mirror { .. }
                | Role::External
                | Role::Unknown => Fate::Stays,
                Role::Evidence { .. } => goes(evidence.contains(key)),
            };
            if fate == Fate::Goes {
                doomed.push(meta);
            }
        }
        Ok(doomed)
    }

    /// cladefs: the references the pass retires, under other cells (doc-7, References; TASK-395.4):
    /// once its cell holds no live cell and no reference of its own, its own, its head deleted, of
    /// an origin in another cell, at the key its head's origin gives, never listed.
    /// Nothing anywhere then inherits from them: a fork of one of them in the cell would have a
    /// record there, and one in another cell a reference there. Without the rule that the cell's
    /// references hold them, as a test shows it needed, once each child is deleted. cladefs: each
    /// with whether it is marked first: but a clone's made, of an ID an allocator gave
    /// ([`Record::retires_unmarked`], TASK-455).
    fn retired(&self) -> Vec<(String, bool)> {
        if rules().references_held && !self.dead() {
            return Vec::new();
        }
        let Some(record) = self.record.as_ref().filter(|record| record.deleted()) else {
            return Vec::new();
        };
        let Some(origin) = record.origin().filter(|origin| origin.parent != self.cell) else {
            return Vec::new();
        };
        let marked = !record.retires_unmarked();
        vec![(layout::reference(origin.parent, origin.at, self.cell), marked)]
    }

    /// cladefs: whether its cell holds no live cell and no reference of its own.
    fn dead(&self) -> bool {
        self.record.as_ref().is_none_or(|record| record.deleted())
            && self.cells.is_empty()
            && self.referenced.is_empty()
            && self.deferred.is_none()
    }

    /// cladefs: whether every reference it listed is one it deletes, stale ([`Listed::stale`]).
    fn references_all_stale(&self) -> bool {
        self.recording.references == self.recording.stale.len()
    }

    /// cladefs: what removes the cell whole, if it goes (TASK-455): dead, its listed references
    /// all stale, and every object it listed that `doomed` leaves one of a cell
    /// nothing will need again: its head, [`Head::removable`] (a root's or a clone's made,
    /// deleted, of an ID an allocator gave), and its lease. A mark under it (of a reference
    /// retired, which a writer may write again), and anything else keep it. A cell of no head loses its lease alone, once
    /// nothing but its lease is left: one whose removal stopped before its end.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn removal<'a>(&'a self, doomed: &[&Meta]) -> Option<Removal<'a>> {
        if !self.dead() || !self.references_all_stale() {
            return None;
        }
        let doomed: BTreeSet<&str> = doomed.iter().map(|meta| meta.key.as_str()).collect();
        let mut removal = Removal::default();
        for (key, meta) in &self.objects {
            if doomed.contains(key.as_str()) {
                continue;
            }
            match layout::kind(key).role() {
                Role::Head { cell } => {
                    let own = |record: &&Head| cell == self.cell && record.removable();
                    self.record.as_ref().filter(own)?;
                    removal.head = Some(meta);
                }
                Role::CollectorLease { .. } => removal.lease = Some(meta),
                Role::Keeper(_)
                | Role::CellData(_)
                | Role::Evidence { .. }
                | Role::Retired { .. }
                | Role::Mirror { .. }
                | Role::Former { .. }
                | Role::External
                | Role::Unknown => return None,
            }
        }
        Some(removal)
    }

    /// cladefs: the listing's digest it records, if any ([`Passed::listing`]): of what its listing
    /// leaves once its deletes land, if its cell is dead, as a pass in full over that finds nothing
    /// more to do (TASK-455): so that a dead cell it does not remove is not passed over in full
    /// twice, the second for the first's deletes, retiring its references again. What it leaves
    /// must be what a dead cell keeps, its head, lease and marks of retired references. Else of its
    /// listing.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn recorded_listing(&self, doomed: &[&Meta]) -> Option<[u8; 32]> {
        let digest = self.recording.digest?;
        if !self.dead() || !self.references_all_stale() {
            return Some(digest);
        }
        let doomed: BTreeSet<&str> = doomed.iter().map(|meta| meta.key.as_str()).collect();
        let left: Vec<&Meta> =
            self.objects.values().filter(|meta| !doomed.contains(meta.key.as_str())).collect();
        let kept = left.iter().all(|meta| match layout::kind(&meta.key).role() {
            Role::Head { .. } | Role::CollectorLease { .. } | Role::Retired { .. } => true,
            Role::Keeper(_)
            | Role::CellData(_)
            | Role::Evidence { .. }
            | Role::Mirror { .. }
            | Role::Former { .. }
            | Role::External
            | Role::Unknown => false,
        });
        Some(if kept { passed::digest(self.cell, left) } else { digest })
    }
}

/// cladefs: what a pass removing its cell whole deletes ([`Pass::removal`], TASK-455).
#[derive(Default)]
struct Removal<'a> {
    head: Option<&'a Meta>,
    lease: Option<&'a Meta>,
}

impl Removal<'_> {
    /// Deletes it: the head, then the lease last, so that a pass stopping between finds the
    /// cell's lease and what is left, which it removes. Returns the cells it removed: 1, or 0 if it
    /// removed only the lease of a cell of no head. A pass that took the lease meanwhile finds it
    /// gone, fenced, and deletes nothing more: what is left, the next removes.
    async fn remove(&self, bucket: &impl Bucket) -> Result<usize, bucket::Refused> {
        for meta in self.head.iter().chain(&self.lease) {
            bucket::delete(bucket, &meta.key).await?;
        }
        Ok(usize::from(self.head.is_some()))
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::object_bucket::ObjectBucket;
    use crate::routed::{Resolve, RoutedBucket};
    use crate::sweep::{Mode, Outcome, Sweep};
    use formats::gates::{CURRENT_REMOVED_FXFS, Gates, OLDEST_WRITABLE_STORAGE};
    use object_store::memory::InMemory;
    use std::sync::Arc;

    struct ParentResolver(Arc<ObjectBucket>);

    impl Resolve<ObjectBucket> for ParentResolver {
        fn open<'a>(
            &'a self,
            _: &'a ObjectBucket,
            number: u16,
        ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, Error>> {
            assert_eq!(number, 1, "unexpected bucket number {number}");
            let parent = self.0.clone();
            Box::pin(async move {
                crate::gates::load_once_for_host(&*parent, parent.ratchet()).await?;
                Ok(parent)
            })
        }

        fn loads_gates(&self) -> bool {
            true
        }
    }

    #[test]
    fn collector_refuses_retiring_reference_in_parent_below_write_floor_marked_and_unmarked() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let floor = OLDEST_WRITABLE_STORAGE;
            let below = floor - 1;
            let parent = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let home = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));

            let (_, registry) = crate::identity::add(
                &*parent,
                &crate::identity::Details::default(),
                &*home,
                crate::identity::Details::default(),
            )
            .await
            .unwrap();
            crate::identity::spread(&registry, &*home).await.unwrap();

            // Create parent cell in bucket 1 with version 10 at segment 1.
            let parent_cell = layout::test_cell((1u64 << 48) | 1);
            let ext = extent_device::ExtentId::new(parent_cell.id, 1);
            let (writer, origin) =
                crate::testing::versioned(&parent, parent_cell, vec![(ext, vec![7u8; 4096])]).await;
            writer.checkpoint().await.unwrap();
            writer.state_now().await.unwrap();

            // 1. Unmarked retirement path: a completed clone (`Made::Clone`, `retires_unmarked() ==
            // true`) in bucket 2 referring to parent in bucket 1, then deleted.
            let routed_setup =
                RoutedBucket::new(home.clone(), Arc::new(ParentResolver(parent.clone())));
            let child_unmarked = layout::test_cell((2u64 << 48) | 2);
            crate::testing::fork_version(
                &routed_setup,
                child_unmarked,
                crate::testing::VERSION,
                origin,
                20,
            )
            .await
            .unwrap();
            lifecycle::delete(&routed_setup, child_unmarked, 21, 2).await.unwrap();

            // 2. Marked retirement path: an unfinished fork (`Made::Forking`, `retires_unmarked()
            // == false`) in bucket 2 with its reference in parent bucket 1, then deleted.
            let child_marked = layout::test_cell((2u64 << 48) | 3);
            let marked_ref = layout::reference(parent_cell, origin.at, child_marked);
            bucket::create(&*parent, &marked_ref, Vec::new()).await.unwrap();
            let forking = layout::Head::of(
                crate::record::Made::Forking { origin, version: crate::testing::VERSION },
                30,
            );
            crate::head::birth(&*home, child_marked, forking).await.unwrap();
            lifecycle::delete(&*home, child_marked, 31, 2).await.unwrap();

            // 3. Another dead deleted cell in bucket 2 with no foreign parent reference, to verify
            // a sweep reports the two blocked cells and still collects the rest.
            let child_other = layout::test_cell((2u64 << 48) | 4);
            lifecycle::create(&*home, child_other, 40).await.unwrap();
            lifecycle::delete(&*home, child_other, 41, 2).await.unwrap();

            // Now lower parent (bucket 1) to storage 7 and set home (bucket 2) to storage 8.
            let parent_meta = crate::metadata::Metadata::new(
                Gates { storage: below, removed_fxfs: CURRENT_REMOVED_FXFS },
                BTreeSet::from([below]),
            )
            .encode();
            parent
                .put(
                    layout::METADATA,
                    bytes::Bytes::from(parent_meta),
                    crate::bucket::PutMode::Overwrite,
                )
                .await
                .unwrap();
            let home_meta = crate::metadata::Metadata::new(
                Gates { storage: floor, removed_fxfs: CURRENT_REMOVED_FXFS },
                BTreeSet::from([floor]),
            )
            .encode();
            home.put(
                layout::METADATA,
                bytes::Bytes::from(home_meta),
                crate::bucket::PutMode::Overwrite,
            )
            .await
            .unwrap();
            crate::gates::load_for_writer(&*home, home.ratchet()).await.unwrap();

            // Fresh router so parent bucket 1's gates are loaded at storage 7.
            let routed =
                Arc::new(RoutedBucket::new(home.clone(), Arc::new(ParentResolver(parent.clone()))));
            let parent_before = parent.list("").await.unwrap();

            let err_unmarked = Collector::new()
                .collect_cell(&*routed, child_unmarked, 100)
                .await
                .expect_err("unmarked foreign retirement must refuse parent below write floor");
            assert_eq!(
                err_unmarked,
                Error::Gates(formats::GateError::BelowWriteFloor { gated: below, floor }),
                "unexpected error for unmarked retirement: {err_unmarked:?}"
            );
            assert_eq!(
                parent.list("").await.unwrap(),
                parent_before,
                "unmarked retirement must leave parent bucket unchanged"
            );

            let err_marked = Collector::new()
                .collect_cell(&*routed, child_marked, 101)
                .await
                .expect_err("marked foreign retirement must refuse parent below write floor");
            assert_eq!(
                err_marked,
                Error::Gates(formats::GateError::BelowWriteFloor { gated: below, floor }),
                "unexpected error for marked retirement: {err_marked:?}"
            );
            assert_eq!(
                parent.list("").await.unwrap(),
                parent_before,
                "marked retirement must leave parent bucket unchanged"
            );

            // A full sweep over bucket 2 reports both blocked children and still collects
            // `child_other`, leaving parent bucket 1 untouched.
            let sweep =
                Sweep { mode: Mode::Delete, at_once: 1, lease: 60_000, slowest: 4, spawned: false };
            let mut failed_cells = Vec::new();
            let mut collected_cells = Vec::new();
            let swept = sweep
                .run(&routed, |ran| match &ran.outcome {
                    Outcome::Failed(err) => failed_cells.push((ran.cell, err.to_string())),
                    Outcome::Collected(report) if report.removed > 0 => {
                        collected_cells.push(ran.cell)
                    }
                    _ => {}
                })
                .await;
            assert_eq!(
                swept.failed, 2,
                "expected both foreign-parent children to fail: {failed_cells:?}"
            );
            assert!(
                failed_cells
                    .iter()
                    .any(|(c, err)| *c == child_unmarked && err.contains("write floor")),
                "expected child_unmarked in failed_cells: {failed_cells:?}"
            );
            assert!(
                failed_cells
                    .iter()
                    .any(|(c, err)| *c == child_marked && err.contains("write floor")),
                "expected child_marked in failed_cells: {failed_cells:?}"
            );
            assert!(
                collected_cells.contains(&child_other),
                "sweep must still collect unrelated cell {child_other}: {collected_cells:?}"
            );
            assert_eq!(
                parent.list("").await.unwrap(),
                parent_before,
                "sweep must leave parent bucket unchanged"
            );
        });
    }
}
