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

use crate::bucket::{self, Bucket, Meta};
use crate::gc_metrics::{CellSample, ObjectSample, Observer};
use crate::layout::Head;
use crate::layout::{self, CellId, Kind, Origin};
use crate::passed::{self, CollectorLease, LeaseTaking, Listed, Passed, Usage};
use crate::record::Made;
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
    /// The objects of the cell it deleted.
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

/// cladefs: what a pass over a cell keeps as it reads it, and drops with it.
#[derive(Default)]
struct Remembered {
    /// The heads read, each with the version it was read at, by key.
    heads: BTreeMap<String, (String, Head)>,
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
        let (mut pinned, mut referring) = (false, Vec::new());
        // Stale pins grouped by version `at`, each carrying its key (v33 per-run or legacy
        // v31/v32) so the pass resumes the mirror once per version and then reaps the stale pins.
        let mut stale: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
        // The versions of the copy, by what is listed of them: whose mirrors' holds go with it.
        let mut ats = BTreeSet::new();
        let marks: BTreeSet<&str> = (listed.iter())
            .filter(|meta| matches!(layout::kind(&meta.key), Kind::Retired { .. }))
            .map(|meta| meta.key.as_str())
            .collect();
        for meta in &listed {
            match layout::kind(&meta.key) {
                Kind::Mirror { at, .. }
                | Kind::Pin { at, .. }
                | Kind::Reference { at, .. }
                | Kind::Retired { at, .. }
                | Kind::Checkpoint { segment: at, .. } => drop(ats.insert(at)),
                _ => {}
            }
            match layout::kind(&meta.key) {
                // cladefs: keys of formats before this one, refused as a pass over the cell does.
                Kind::Former { cell, format } => return Err(Error::Format { cell, format }),
                Kind::Pin { at, .. } if crate::mirror::stale(own, meta) => {
                    stale.entry(at).or_default().push(meta.key.as_str());
                }
                Kind::Pin { .. } => pinned = true,
                Kind::Reference { at, child, .. } => referring.push((at, child, meta.key.as_str())),
                _ => {}
            }
        }
        let mut standing = false;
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
        // Nothing of it needed, it goes whole: all holds in A for this bucket of every version of
        // the copy (found via prefix LIST, covering both v33 per-run holds and legacy v31/v32
        // single-key holds, board 11699) go first, then its markers here, then what they named,
        // then the marks.
        let whole = !(alive || pinned || !stale.is_empty() || standing);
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
        let of = |kind: fn(&Kind) -> bool| -> Vec<&Meta> {
            listed.iter().filter(|meta| kind(&layout::kind(&meta.key))).collect()
        };
        let markers = of(|kind| matches!(kind, Kind::Mirror { .. }));
        let copied = of(|kind| {
            matches!(
                kind,
                Kind::Segment { .. }
                    | Kind::Extent { .. }
                    | Kind::Checkpoint { .. }
                    // cladefs: a fork's read evidence written here, routed nowhere else
                    // (TASK-702.2).
                    | Kind::Evidence { .. }
                    // cladefs: the cell's head, which mirrors before board 16402's copied with a
                    // version recovered from no checkpoint, and nothing reads here.
                    | Kind::Head { .. }
            )
        });
        let written: Vec<String> = gone.iter().filter_map(|key| layout::retired_of(key)).collect();
        let marks: BTreeSet<&str> =
            marks.into_iter().chain(written.iter().map(String::as_str)).collect();
        // cladefs: all it deletes taken from its sweep's budget at once, or nothing deleted (board
        // 8529): the references gone, and, if it goes whole, the rest. Not what a mirror it
        // resumes moves here, which copies each reference here before it retires it there.
        let (objects, bytes) = match whole {
            true => (
                gone.len() + holds.len() + markers.len() + copied.len() + marks.len(),
                markers.iter().chain(&copied).map(|meta| meta.size).sum(),
            ),
            false => (gone.len(), 0),
        };
        if !self.may_delete(objects, bytes) {
            return Ok(report);
        }
        if !gone.is_empty() {
            lifecycle::retire(own, &gone).await?;
            report.retired += gone.len();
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
            self.observe_copy(own, cell, &listed, false, &[]);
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
                                layout::format_for_storage(bucket.storage_for(cell).await?);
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
        let mut remembered = Remembered::default();
        let survey = remembered.survey(bucket, cell, taken.epoch, Writes::Some, listed, false);
        let Some(pass) = survey.await? else {
            return Ok((Report::default(), None));
        };
        if pass.is_mirrored_copy() {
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
        let doomed = pass.fates(bucket, &self.shredded)?;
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
            let lease_format = layout::format_for_storage(bucket.storage_for(cell).await?);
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
        let lease_format = layout::format_for_storage(bucket.storage_for(cell).await?);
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
        if Self::is_foreign_in_single_bucket(bucket, cell).await? {
            return Ok(DryRun::default());
        }
        // Match `Collector::take`'s passability precondition (review 484 #3056, review 485 #3066):
        // a cell with neither a collector lease nor any cold object/subprefix (including
        // reference-only/hold-only prefixes that `passed::list` separates out) is skipped by
        // `collect_cell` and therefore also yields an empty dry run.
        let found_lease = passed::found(bucket, cell).await?;
        if found_lease.is_none() && !passable(bucket, cell).await? {
            return Ok(DryRun::default());
        }
        let epoch = match &found_lease {
            Some(object) => CollectorLease::decode(cell, &object.bytes)?.epoch,
            None => 0,
        };
        let listed = first_listing(bucket, cell).await?;
        let mut remembered = Remembered::default();
        let shredded_cell =
            cell.tenant != layout::DEFAULT_TENANT && self.shredded.contains(&cell.tenant);
        let surveyed = remembered.survey(bucket, cell, epoch, Writes::None, listed, shredded_cell);
        let pass = match surveyed.await {
            Ok(Some(pass)) => pass,
            Ok(None) => return Ok(DryRun { fenced: true, ..DryRun::default() }),
            // cladefs: the record changing as it read it (doc-33): a pass would delete nothing.
            Err(Error::Left(Left::Reread)) => return Ok(DryRun::default()),
            Err(error) => return Err(error),
        };
        // cladefs: nor of a cell whose take is mid-way.
        if pass.is_mirrored_copy() || pass.taking() {
            return Ok(DryRun::default());
        }
        // cladefs: a shredded tenant's cell the survey read as deleted, as a pass deletes it
        // first ([`Collector::collect_cell`]).
        let doomed_refs = pass.doomed(bucket, &self.shredded)?;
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

impl Remembered {
    /// What a pass over `cell` of the cell's collector lease's `epoch` finds: every object of the
    /// cell `listed` before it read anything else ([`first_listing`]), and what the live cells
    /// and the origins referred to need of them; none if a later pass took the lease from it as
    /// it found what a live cell needs lost (TASK-180). It writes what giving up on forks needs,
    /// if `writes` says so.
    async fn survey(
        &mut self,
        bucket: &impl Bucket,
        cell: CellId,
        epoch: u64,
        writes: Writes,
        listed: Option<Listed>,
        shredded_cell: bool,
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
        let mut record = self.record(bucket, cell, objects).await?;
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
        let read = self.read(bucket, &checkpoints, cell, &mut record, &mut live, writes);
        let read = match read.await {
            // cladefs: a take mid-way: no origin read, the cell left whole ([`Pass::taking`]).
            Ok(()) if live.mid_take && rules().states_trusted => Ok(BTreeSet::new()),
            Ok(()) => {
                let raw_referenced = match listed_first {
                    Some(listed) => listed,
                    None => referenced(bucket, cell).await?,
                };
                let (referenced, reapable, new_ref) =
                    active_referenced(bucket, cell, objects, raw_referenced).await?;
                reapable_reader_pins = reapable;
                saw_new_ref = new_ref;
                let by = KeptBy::Referred;
                let view = record.as_ref().filter(|record| record.of_states());
                keep_origins(bucket, (&checkpoints, view), &mut live, &referenced, by)
                    .await
                    .map(|()| referenced)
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
        // What a pass listing the cell as it did decides as it did, unless it went by more than the
        // cell: a version of another cell's record, a version's cell's head read for a clone being
        // made, or a host decommissioned tombstone for an unpromoted ephemeral-promotion head
        // (board 15005, review 236 findings 1218-1219).
        let forking_elsewhere = record.as_ref().is_some_and(|record| {
            !record.deleted()
                && (forked_from(record).is_some_and(|from| from != cell)
                    || record.promoting.is_some())
        });
        // If `referenced()` relisted an origin absent from `first_listing`, `listed.digest`
        // reflects the pre-reference state; recording it would let a later unmarked removal of
        // that reference match `Looked::Unchanged` and leak the kept objects (board 16736).
        let new_reference = saw_new_ref
            || listed.as_ref().is_some_and(|listed| {
                referenced.iter().any(|origin| !listed.referenced_origins.contains(origin))
            });
        let settled = early && !live.unsettled && !forking_elsewhere && !new_reference;
        let listed = match listed {
            Some(listed) => listed,
            None => passed::list(bucket, cell).await?,
        };
        let Listed { objects, digest, usage, stale, references, referenced_origins: _ } = listed;
        let recording = Recording { digest: settled.then_some(digest), usage, stale, references };
        let found = (objects, record, live, referenced, recording, reapable_reader_pins);
        Ok(Some(Pass::new(cell, found)))
    }

    /// Reads the state of `cell`, its head `record`, live, into `live`, and those of its versions.
    /// A pass fenced as it found what a live cell needs lost stops, where its caller sees it.
    async fn read(
        &mut self,
        bucket: &impl Bucket,
        checkpoints: &Checkpoints<'_, impl Bucket>,
        cell: CellId,
        record: &mut Option<Head>,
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
            abandon(bucket, cell, record, writes).await?;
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
        let origins =
            recover_live(bucket, checkpoints, cell, record.as_ref(), live, writes).await?;
        let view = record.as_ref().filter(|record| record.of_states());
        keep_origins(bucket, (checkpoints, view), live, &origins, KeptBy::Version).await
    }

    /// `cell`'s record, if it has one, read: as the pass's listing of the whole cell, `listed`,
    /// has it, if it has one, taken before it read anything (TASK-395.16), a read less where it
    /// lists the version read before; or read now.
    async fn record(
        &mut self,
        bucket: &impl Bucket,
        cell: CellId,
        listed: Option<&BTreeMap<String, Meta>>,
    ) -> Result<Option<Head>, Error> {
        // cladefs: its head, as listed, read unless it is the version read before.
        let read = match listed {
            Some(objects) => {
                let key = layout::head(cell);
                match objects.get(&key) {
                    None => None,
                    Some(meta) => {
                        let known = self.heads.get(&key);
                        let read = read_record(bucket, known, cell, meta).await?;
                        match read {
                            Some((Some(version), head)) => {
                                self.heads.insert(key, (version, head.clone()));
                                Some(head)
                            }
                            Some((None, head)) => {
                                self.heads.remove(&key);
                                Some(head)
                            }
                            None => None,
                        }
                    }
                }
            }
            None => match bucket::get(bucket, &layout::head(cell)).await? {
                None => None,
                Some(object) if crate::states::format_of(&object.bytes) >= Some(39) => {
                    Some(trusted_record(bucket, cell, object).await?)
                }
                Some(object) => Some(Head::decode(cell, &object.bytes)?),
            },
        };
        Ok(read)
    }
}

/// cladefs: whether a pass over `cell` has anything to go by, checked before it takes the cell's
/// lease, which would be the cell's one object otherwise: the format of the cell's object, a GET,
/// which a pass of another format refuses ([`Error::Format`]) before writing anything. A cell with
/// none, its cells made without one, its first record's format; and, holding no record, whether
/// it holds anything (a reference, what a dead cell left).
async fn passable(bucket: &impl Bucket, cell: CellId) -> Result<bool, Error> {
    // cladefs: its head, which a cell has from its making on, until its removal: a GET.
    if let Some(object) = bucket::get(bucket, &layout::head(cell)).await? {
        // cladefs: a taking record of 39 (doc-33), or a head of an older format.
        match crate::states::format_of(&object.bytes) >= Some(39) {
            true => drop(crate::layout::Record::decode(cell, &object.bytes)?),
            false => drop(Head::decode(cell, &object.bytes)?),
        }
        return Ok(true);
    }
    let listing = bucket::list_delimited(bucket, &cell.prefix()).await?;
    Ok(!listing.objects.is_empty() || !listing.prefixes.is_empty())
}

/// cladefs: every object of `cell`, listed before a pass reads anything else of it, its candidates
/// (rule `candidates_first`). Without the rule, as specs/bucket's NoCandidatesFirst shows it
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
            replicated: head.map(|h| h.replication.is_some()),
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
///   cleared `promoting` or another host took over after migration); or
/// - a fork being made of a version that is gone, which it says is deleted then, or made, if that
///   came first ([`lifecycle::abandon`]); without `writes`, takes it as deleted, writing nothing
///   (TASK-476).
async fn abandon(
    bucket: &impl Bucket,
    cell: CellId,
    record: &mut Option<Head>,
    writes: Writes,
) -> Result<(), Error> {
    let Some(head) = record.as_ref().filter(|head| !head.deleted()) else { return Ok(()) };
    if let Some(incarnation) = head.promoting {
        // Defense-in-depth alongside `Head::decode`: never abandon a non-empty head (board 15048,
        // review 241 finding 1258), and skip decommission lookup for standalone `incarnation == 0`
        // (review 241 finding 1247).
        if head.end != 0 || incarnation == 0 {
            return Ok(());
        }
        let mut gone = lifecycle::decommissioned(bucket, incarnation, cell).await?;
        if !gone
            && let Some(origin) = head.origin()
            && layout::ephemeral_bucket(origin.parent) != layout::ephemeral_bucket(cell)
        {
            gone = lifecycle::decommissioned(bucket, incarnation, origin.parent).await?;
        }
        if !gone {
            return Ok(());
        }
        // For a forked ephemeral cell, verify no OTHER non-decommissioned host incarnation still
        // holds a live ephemeral reference for `cell` under `origin.parent` before abandoning the
        // staged head (protects a live migrated fork even against delayed create-only Head PUTs
        // from a crashed pre-migration host; board 15163, review 246 findings 1318-1319).
        if let Some(origin) = head.origin() {
            let prefix = layout::origin(origin.parent, origin.at);
            for meta in bucket::list(bucket, &prefix).await? {
                if let Kind::Ephemeral { parent, at, incarnation: live_inc, child } =
                    layout::kind(&meta.key)
                    && (parent, at, child) == (origin.parent, origin.at, cell)
                    && live_inc != incarnation
                    && !lifecycle::decommissioned(bucket, live_inc, origin.parent).await?
                {
                    return Ok(());
                }
            }
        }
        let abandoned = match writes {
            Writes::Some => lifecycle::abandon_promotion(bucket, cell, incarnation).await?.0,
            Writes::None => {
                let made = match head.made {
                    crate::record::Made::Clone(origin) => {
                        crate::record::Made::Forking { origin, version: 0 }
                    }
                    other => other,
                };
                Head { epoch: Head::FINAL, promoting: None, made, wal: None, ..head.clone() }
            }
        };
        *record = Some(abandoned);
        return Ok(());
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

/// The record of `cell` at the key of `meta`, which a listing gave, if there is one, and the
/// version read: as `known` has it, if it read it at the version listed; or read now, unless it is
/// of another format ([`Error::Format`]), which stops the pass: what that cell needs, it can't
/// read. cladefs: a record of 39 is read trusted ([`trusted_record`]), and never kept: its states
/// change with no write of it.
async fn read_record(
    bucket: &impl Bucket,
    known: Option<&(String, Head)>,
    cell: CellId,
    meta: &Meta,
) -> Result<Option<(Option<String>, Head)>, Error> {
    if let Some(listed) = &meta.version.e_tag
        && let Some((version, record)) = known
        && version == listed
    {
        return Ok(Some((Some(version.clone()), record.clone())));
    }
    let Some(object) = bucket::get(bucket, &meta.key).await? else { return Ok(None) };
    if crate::states::format_of(&object.bytes).is_some_and(|format| format >= 39) {
        return Ok(Some((None, trusted_record(bucket, cell, object).await?)));
    }
    Ok(Some((object.meta.version.e_tag, Head::decode(cell, &object.bytes)?)))
}

/// cladefs: `cell`'s head as a pass acts on it, its record of 39 read as `object` (doc-33,
/// Collector; the spec's `GcStart` and `GcRecover`): its newest state, then the record read again,
/// a live GET, never one of [`Remembered`]'s, the pass giving up on the cell if it changed
/// ([`Left::Reread`], rule `collector_reread`): a take landing between, then a late state of the
/// writer taken over, would read as the cell's. Its progress the newest state's, to its end (rule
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

/// cladefs: whether `head` is a terminal cell's, as a pass treats it (doc-33, Collector): deleted;
/// or, of a record of 39, shredded, its writers fenced and no epoch opening after, so that nothing
/// of it is live but what references' origins read. A shredded head of 38 is recovered as live,
/// as before.
fn terminal(head: &Head) -> bool {
    head.deleted() || (head.of_states() && head.shredded)
}

/// cladefs: whether `child`'s cell holds any reference of its own under [`layout::references`]
/// (children, ephemeral cells, mirror pins or holds): delimited pages, read after `child`'s head
/// was read deleted (`forksReferFirst`, `mirrorHolds`, `copyChecksDead`, board 10446), stopping at
/// the first non-empty page and following `next` across any empty page a cloud store returns
/// (hotbed review 94). None: `child` is dead, and its reference in a mirror's copy is retired here
/// even if its own pass already ran and this copy's marks were deleted before a late write of the
/// reference landed.
#[cfg(feature = "full")]
async fn has_references(bucket: &impl Bucket, child: CellId) -> Result<bool, bucket::Refused> {
    let prefix = layout::references(child);
    let mut after = None;
    loop {
        let page = bucket::Page { after: after.as_deref(), ..bucket::Page::FIRST };
        let listing = bucket::list_delimited_page(bucket, &prefix, page).await?;
        if !listing.prefixes.is_empty() || !listing.objects.is_empty() {
            return Ok(true);
        }
        let Some(next) = listing.next else { return Ok(false) };
        after = Some(next);
    }
}

/// cladefs: the origins the references under `cell` name, by a delimiter listing: its origins,
/// none of their children (doc-7, The layout). What a listing shows is an origin's prefix, not a
/// reference, and a clone's reference and its version's own share it, `<C>refs/<at>/`, the clone's
/// written before the version's is retired; so the prefix holds a key all along, and a listing
/// reaching it at any time shows it (a listing of the references whole would not: the clone's
/// behind its cursor, the version's ahead, retired).
async fn referenced(bucket: &impl Bucket, cell: CellId) -> Result<BTreeSet<(CellId, u64)>, Error> {
    let listed = bucket::list_delimited(bucket, &layout::references(cell)).await?.prefixes;
    let ats = listed.iter().filter_map(|at| layout::referenced_at(cell, at));
    Ok(ats.map(|at| (cell, at)).collect())
}

/// Maximum simulated hold injected under BUGGIFY to widen collector/reader-pin race windows
/// between `first_listing`, `active_referenced`, and `fates()` (board 16957).
#[cfg(feature = "full")]
const READER_PIN_HOLD: std::time::Duration = std::time::Duration::from_secs(2);

/// Returns whether `objects` holds any expired [`Kind::ReaderPin`] (board 16957).
fn has_stale_reader_pins(bucket: &impl Bucket, objects: &BTreeMap<String, Meta>) -> bool {
    objects.iter().any(|(key, meta)| {
        matches!(layout::kind(key), Kind::ReaderPin { .. })
            && crate::reader_pin::stale(bucket, meta)
    })
}

/// Filters `raw_referenced` against expired [`Kind::ReaderPin`]s (board 16957):
///
/// Only for origins where `objects` (from `first_listing`) saw an expired `ReaderPin`, freshly
/// lists `<C>refs/<at>/` after `self.read()` so a pin that was refreshed or a new pin/reference
/// written after `first_listing` is never dropped or deleted. Returns:
/// - the origins that are actively held (by any non-`ReaderPin` or any non-stale `ReaderPin`);
/// - the stale `ReaderPin` keys from `objects` that remained stale and may be reaped in `fates()`;
/// - whether any fresh listing observed a key absent from `objects` (invalidating `settled`).
async fn active_referenced(
    bucket: &impl Bucket,
    cell: CellId,
    objects: Option<&BTreeMap<String, Meta>>,
    raw_referenced: BTreeSet<(CellId, u64)>,
) -> Result<(BTreeSet<(CellId, u64)>, BTreeSet<String>, bool), Error> {
    let Some(objects) = objects else {
        return Ok((raw_referenced, BTreeSet::new(), false));
    };
    let mut stale_by_at: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
    for (key, meta) in objects {
        if let Kind::ReaderPin { parent, at } = layout::kind(key)
            && parent == cell
            && crate::reader_pin::stale(bucket, meta)
        {
            stale_by_at.entry(at).or_default().push(key.as_str());
        }
    }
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
            // Widen the window between `first_listing` and the fresh `refs/<at>/` relist so
            // mid-pass pin refreshes and new pins exercise `relistStalePins` under simulation.
            #[cfg(feature = "full")]
            {
                crate::buggify::maybe_yield("collector::before_relist_reader_pins").await;
                if crate::buggify!(0.3) {
                    crate::buggify::hold(READER_PIN_HOLD).await;
                }
            }
            let fresh = bucket::list(bucket, &layout::origin(cell, at)).await?;
            let mut origin_active = false;
            let mut fresh_keys = BTreeSet::new();
            for meta in fresh {
                if !objects.contains_key(&meta.key) {
                    saw_new = true;
                }
                match layout::kind(&meta.key) {
                    Kind::ReaderPin { .. } if crate::reader_pin::stale(bucket, &meta) => {
                        if objects.contains_key(&meta.key) {
                            reapable.insert(meta.key.clone());
                        }
                    }
                    _ => origin_active = true,
                }
                fresh_keys.insert(meta.key);
            }
            for key in listed_stale {
                if !fresh_keys.contains(key) {
                    reapable.insert(key.to_owned());
                }
            }
            if origin_active {
                active.insert((parent, at));
            }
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

/// cladefs: what keeps an origin a pass keeps ([`keep_origins`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeptBy {
    /// A version a live cell's head names: its state lost is what the head needs lost, which
    /// stops the pass.
    Version,
    /// A reference: its state lost stops the pass if a child named under it lives, its record, read
    /// then, naming the origin as its origin; else nothing was lost, the children deleted,
    /// being made of a version deleted, claims, or having no record.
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
            Ok((named, touched)) => live.keep(named, touched),
            Err(Error::Lost(_)) if by == KeptBy::Referred => {
                for at in ats {
                    keep_referred(bucket, (checkpoints, view), live, (parent, at)).await?;
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// cladefs: keeps in `live` the state of the origin `(parent, at)` a reference names, recovered
/// alone: if it is lost, a child named under it living on it stops the pass; with none, nothing
/// was lost, the children deleted, being made of a version deleted, claims, or having no record.
async fn keep_referred(
    bucket: &impl Bucket,
    (checkpoints, view): (&Checkpoints<'_, impl Bucket>, Option<&Head>),
    live: &mut Live,
    (parent, at): (CellId, u64),
) -> Result<(), Error> {
    let ats = BTreeSet::from([at]);
    match recovery::keys_at(checkpoints, parent, &ats, view).await {
        Ok((named, touched)) => live.keep(named, touched),
        Err(Error::Lost(_)) => {
            let Some(child) = needing(bucket, (parent, at)).await? else {
                // Decided by its children's records, in other cells.
                live.unsettled = true;
                return Ok(());
            };
            // Recovered again, after the child's record was read: its fork checkpointed the
            // state at its version before it wrote its reference and the record
            // (`lifecycle::record_fork`), so this finds it, listing anew. What the first found
            // lost may be another fork at the same segment number, a writer's that a
            // takeover's dropped, the takeover's writer forking the child there since, after
            // the first read the head (TASK-462): references name an origin by its segment
            // number alone.
            match recovery::keys_at(checkpoints, parent, &ats, view).await {
                Ok((named, touched)) => live.keep(named, touched),
                Err(Error::Lost(lost)) => {
                    return Err(Error::Lost(format!("{lost}, which {child} lives on")));
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

/// cladefs: a child the references of the origin `(parent, at)` name that lives on it: its record
/// not deleted, a fork's, naming `(parent, at)` as its origin. Its references listed, and their
/// children's records read, in their cells: asked only of an origin whose state is lost.
async fn needing(
    bucket: &impl Bucket,
    (parent, at): (CellId, u64),
) -> Result<Option<CellId>, Error> {
    let listed = bucket::list(bucket, &layout::origin(parent, at)).await?;
    for meta in listed {
        let Kind::Reference { child, .. } = layout::kind(&meta.key) else { continue };
        let Some(record) = crate::head::get(bucket, child).await? else { continue };
        let lives =
            matches!(record.made, Made::Clone(from) if (from.parent, from.at) == (parent, at));
        if lives && !record.deleted() {
            return Ok(Some(child));
        }
    }
    Ok(None)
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
    // Recovered from its head, read after the listing: what its writer may name ([`behind`]), and
    // what it may yet name ([`Ended::ahead`]). cladefs: of a record of 39, from the head the pass
    // read trusted, to its newest state's end (doc-33, `collectorToStateEnd`).
    let view = record.of_states().then_some(record);
    let recovered = match recovery::recover_keys(checkpoints, cell, record.origin(), view).await {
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
    /// cladefs: whether what it found went by more than the cell holds, which may change with
    /// nothing of the cell's changing: a recovery that found what it needs lost, and then nothing
    /// lost; a origin found lost, its children's records read (TASK-395.6).
    unsettled: bool,
    /// cladefs: whether the cell's take is mid-way, which a pass goes over only without rule
    /// `states_trusted` ([`Remembered::read`]): its extents of their own then stay, by rule
    /// `trusted_cleanup`.
    mid_take: bool,
}

/// What deciding what goes needs of a live cell's state, its extents but: its head, as its
/// recovery read it after the listing (TASK-407).
struct Ended {
    /// The number of segments it names.
    end: u64,
    /// Its epoch: of the writer holding it, or none's.
    epoch: u64,
    /// Its newest checkpoint, by its number and its writer's epoch.
    checkpoint: Option<(u64, u64)>,
}

impl Ended {
    /// Whether the head may yet name the object of `kind`, which it names not (rule
    /// `collector_epochs`): of its epoch, or a later one, a segment or an extent of its own at or
    /// past its end, or a checkpoint newer than its own. An object of an earlier epoch, its
    /// writer's swaps all fail: no head ever names it.
    fn ahead(&self, kind: Kind) -> bool {
        rules().collector_epochs
            && match kind {
                Kind::Segment { segment, epoch, .. } | Kind::Extent { segment, epoch, .. } => {
                    epoch >= self.epoch && segment >= self.end
                }
                Kind::Checkpoint { segment, epoch, .. } => {
                    epoch >= self.epoch && self.checkpoint.is_none_or(|at| (segment, epoch) > at)
                }
                _ => false,
            }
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
    /// cladefs: what it records of its listing (TASK-395.6, TASK-395.8).
    recording: Recording,
    /// cladefs: whether its cell's take is mid-way ([`Live::mid_take`]).
    mid_take: bool,
    /// cladefs: expired [`Kind::ReaderPin`] keys from `objects` confirmed stale after `self.read()`
    /// and eligible for deletion in [`Pass::fates`] (board 16957).
    reapable_reader_pins: BTreeSet<String>,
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
        ),
    ) -> Self {
        let (objects, record, live, referenced, recording, reapable_reader_pins) = found;
        let Live { cells, touched, named, mid_take, .. } = live;
        Self {
            cell,
            objects,
            record,
            cells,
            touched,
            named,
            referenced,
            recording,
            mid_take,
            reapable_reader_pins,
        }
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
    fn ahead(&self, kind: Kind) -> bool {
        let cell = match kind {
            Kind::Segment { cell, .. }
            | Kind::Extent { cell, .. }
            | Kind::Checkpoint { cell, .. } => cell,
            _ => return false,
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
    fn doomed(&self, bucket: &impl Bucket, shredded: &BTreeSet<u64>) -> Result<Vec<&Meta>, Error> {
        let mut doomed = self.fates(bucket, shredded)?;
        if let Some(removal) = self.removal(&doomed) {
            doomed.extend(removal.head.iter().chain(&removal.lease).copied());
            doomed.sort_by(|a, b| a.key.cmp(&b.key));
        }
        Ok(doomed)
    }

    /// Returns `true` if this prefix has no local `Head` and holds mirror markers/pins (a
    /// foreign-bucket mirrored copy that only [`Collector::collect_copy`] may decide, board
    /// 15134).
    fn is_mirrored_copy(&self) -> bool {
        self.record.is_none()
            && self
                .objects
                .keys()
                .any(|key| matches!(layout::kind(key), Kind::Mirror { .. } | Kind::Pin { .. }))
    }

    /// What goes, as [`Pass::doomed`] says, in the order of its keys. cladefs: a cell with no live
    /// cell and no reference, all of it but its records and its object, and the collector's own,
    /// goes. A cell holding moves, of formats before 28, is refused ([`Error::Format`]).
    fn fates(&self, bucket: &impl Bucket, shredded: &BTreeSet<u64>) -> Result<Vec<&Meta>, Error> {
        if self.is_mirrored_copy() {
            return Ok(Vec::new());
        }
        let now = bucket.now();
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
        let mut doomed = Vec::new();
        for (key, meta) in &self.objects {
            let named = self.named.contains(key);
            let kind = layout::kind(key);
            let fate = match kind {
                Kind::Checkpoint { .. } => goes(!self.touched.contains(key) && !self.ahead(kind)),
                // Once a checkpoint covers it, if its extents are dead, or relocated by its cell's
                // writer (doc-27); but one its head may yet name ([`Pass::ahead`]).
                Kind::Segment { .. } => {
                    goes(!named && !self.touched.contains(key) && !self.ahead(kind))
                }
                // Once no segment will name it. cladefs: none of a cell whose take is mid-way (rule
                // `trusted_cleanup`): a superseded taker's state, the newest, names its own WAL,
                // not the one whose extents the live taker replays.
                Kind::Extent { .. } => {
                    let trusted = !self.mid_take || !rules().trusted_cleanup;
                    goes(trusted && !named && !self.ahead(kind))
                }
                // cladefs: a writer's per-epoch state (doc-33), as [`Pass::state_goes`] says.
                Kind::State { epoch, n, .. } => goes(self.state_goes(epoch, n)),
                // cladefs: the head slots of formats before 29, which nothing of this one reads.
                Kind::Former { cell, format } => return Err(Error::Format { cell, format }),
                // A head stays, a deleted cell's too, final, fencing its writers, which no swap of
                // theirs passes (TASK-174); but with a dead cell that goes whole
                // ([`Pass::removal`], TASK-455). The collector's own: its lease; and references, which the passes of their children's cells retire (TASK-395.4), and
                // their marks, kept for good (TASK-395.13). cladefs: a block of object IDs taken
                // for good (TASK-364), and the bucket's identity (TASK-633.9); a tenant's KEK
                // object, no cell's, which no pass lists, for good too (TASK-411.27).
                Kind::Head { .. }
                | Kind::CollectorLease { .. }
                | Kind::Reference { .. }
                | Kind::Retired { .. }
                // cladefs: a mirror's pin and marker, under another bucket's cell's prefix, which a
                // pass over that cell's copy decides ([`Collector::collect_copy`], TASK-633.8); and
                // its hold, under the cell's here, which that pass deletes.
                | Kind::Pin { .. }
                | Kind::Hold { .. }
                // cladefs: an ephemeral cell's reference, and its index entry: its host's to delete
                // (doc-25, TASK-698.3), or retired by `Collector::retired_ephemeral` when its
                // child's tenant is shredded or its host's incarnation is decommissioned (board
                // 9968, hotbed question 544); and a host's tombstone, kept for good (board 8519).
                | Kind::Ephemeral { .. }
                | Kind::EphemeralIndex { .. }
                | Kind::Decommissioned { .. }
                | Kind::Mirror { .. }
                | Kind::ObjectIds { .. }
                | Kind::Identity
                | Kind::Buckets
                | Kind::Kek { .. }
                | Kind::Wal { .. }
                | Kind::SharedWal { .. }
                // cladefs: a zonal made record (doc-33): in a zonal bucket, its maker's or its
                // taker's to delete once the cell's cold record names its WAL.
                | Kind::Made { .. }
                | Kind::Unknown => Fate::Stays,
                Kind::Evidence { .. } => goes(evidence.contains(key)),
                Kind::ReaderPin { .. } => goes(self.reapable_reader_pins.contains(key)),
            };
            if fate == Fate::Goes {
                doomed.push(meta);
            }
        }
        Ok(doomed)
    }

    /// cladefs: whether the state `n` of the cell's writer of `epoch`, listed, goes (doc-33,
    /// Collector; the spec's `stateAhead`). Of a live cell, the newest the pass read and any after
    /// it (an in-flight writer's), and every later epoch's (a taker's first, before its open),
    /// stay; older ones go, the pass trusting what it read (rule `collector_epochs`, as segments).
    /// Of a deleted cell, or one of no record, all go once it is dead, its fast WALs gathered
    /// first ([`Pass::left_wals`]); before, the one its references' origins read and any after
    /// it stay. A shredded cell's stay until it is deleted, whose pass gathers its WALs by them.
    fn state_goes(&self, epoch: u64, n: u64) -> bool {
        let newest = self.record.as_ref().and_then(|record| record.state);
        match self.record.as_ref() {
            Some(record) if !record.deleted() && terminal(record) => false,
            Some(record) if !record.deleted() => {
                newest.is_some_and(|newest| !rules().collector_epochs || (epoch, n) < newest)
            }
            _ => self.dead() || newest.is_some_and(|newest| (epoch, n) < newest),
        }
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
            match layout::kind(key) {
                Kind::Head { cell } => {
                    let own = |record: &&Head| cell == self.cell && record.removable();
                    self.record.as_ref().filter(own)?;
                    removal.head = Some(meta);
                }
                Kind::CollectorLease { .. } => removal.lease = Some(meta),
                _ => return None,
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
    fn recorded_listing(&self, doomed: &[&Meta]) -> Option<[u8; 32]> {
        let digest = self.recording.digest?;
        if !self.dead() || !self.references_all_stale() {
            return Some(digest);
        }
        let doomed: BTreeSet<&str> = doomed.iter().map(|meta| meta.key.as_str()).collect();
        let left: Vec<&Meta> =
            self.objects.values().filter(|meta| !doomed.contains(meta.key.as_str())).collect();
        let kept = left.iter().all(|meta| {
            matches!(
                layout::kind(&meta.key),
                Kind::Head { .. } | Kind::CollectorLease { .. } | Kind::Retired { .. }
            )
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
    use crate::batch::{Commit, SegmentBuilder};
    use crate::bucket::{ByteRange, Created, Error as BucketError, Object, PutMode, Version};
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::layout::test_cell;
    use crate::object_bucket::ObjectBucket;
    use crate::testing::{Direct, SimBucket};
    use crate::writer::Writer;
    use extent_device::ExtentId;
    use futures::FutureExt as _;
    use futures::executor::block_on;
    use object_store::memory::InMemory;
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn memory_bucket() -> Arc<ObjectBucket> {
        Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""))
    }

    /// `commit` in a segment of its own, uploaded and acknowledged. cladefs: of layout 39 (doc-33),
    /// named by no state until its writer writes one (a checkpoint, a version, or
    /// [`Writer::state_now`]): a pass keeps all past its newest state's end.
    async fn commit<B: Bucket>(writer: &Writer<B>, commit: Commit) {
        let objects = SegmentBuilder::from(commit)
            .close(&mut writer.chain())
            .frame_as(writer.keys().encrypting(), writer.framing());
        let segment = writer.add_segment(objects).unwrap();
        writer.upload(segment).await.unwrap();
        writer.acknowledge().await.unwrap();
    }

    /// cladefs: whether `bucket`'s cells are of layout 39 (doc-33): its ratchet past storage 6, as
    /// `CLADEFS_TEST_STORAGE` may leave it not ([`crate::object_bucket::default_ratchet`]).
    fn of_states(bucket: &impl Bucket) -> bool {
        bucket.ratchet().storage() >= layout::STORAGE_EPOCH_STATES
    }

    /// The keys of every object of the bucket but the collector's leases.
    async fn keys(bucket: &impl Bucket) -> Vec<String> {
        (bucket::list(bucket, "").await.unwrap().into_iter())
            .map(|meta| meta.key)
            .filter(|key| !matches!(layout::kind(key), Kind::CollectorLease { .. }))
            .collect()
    }

    /// A bucket that runs `then` once, at the request its hook names, counted from when `then` was
    /// set.
    struct Hooked {
        bucket: Arc<Direct>,
        hook: Hook,
        then: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        /// How many gets of [`Hook::Getting`]'s key it answered with `then` set.
        asked: Mutex<usize>,
        /// The key whose put, once sent, is the last request it answers: its client dies then,
        /// every request after it never answered.
        dies_after: Mutex<Option<String>>,
        dead: AtomicBool,
    }

    /// Where [`Hooked`] runs what it runs.
    enum Hook {
        /// Before a delimited listing of this prefix of this number, from 1.
        ListingDelimited(String, usize),
    }

    impl Hooked {
        fn new(bucket: Arc<Direct>, hook: Hook) -> Self {
            Self {
                bucket,
                hook,
                then: Mutex::default(),
                asked: Mutex::default(),
                dies_after: Mutex::default(),
                dead: AtomicBool::new(false),
            }
        }

        /// `request`, answered unless its client died ([`Hooked::dies_after`]).
        fn answered<T>(
            &self,
            request: impl Future<Output = T> + Send,
        ) -> impl Future<Output = T> + Send {
            let dead = self.dead.load(Ordering::SeqCst);
            async move {
                if dead {
                    futures::future::pending::<()>().await;
                }
                request.await
            }
        }

        /// What it runs, if `now` and it has yet to.
        fn then(&self, now: bool) -> Option<Box<dyn FnOnce() + Send>> {
            now.then(|| self.then.lock().unwrap().take()).flatten()
        }

        /// What it runs, if this request, one of those it counts, is the `nth` with `then` set.
        fn nth(&self, counted: bool, nth: usize) -> Option<Box<dyn FnOnce() + Send>> {
            if !counted || self.then.lock().unwrap().is_none() {
                return None;
            }
            let mut asked = self.asked.lock().unwrap();
            *asked += 1;
            let now = *asked == nth;
            drop(asked);
            self.then(now)
        }
    }

    impl Bucket for Hooked {
        fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
            self.answered(self.bucket.get(key))
        }

        fn get_range(
            &self,
            key: &str,
            range: ByteRange,
        ) -> impl Future<Output = Result<Vec<u8>, BucketError>> + Send {
            self.answered(self.bucket.get_range(key, range))
        }

        fn head(&self, key: &str) -> impl Future<Output = Result<Meta, BucketError>> + Send {
            self.answered(self.bucket.head(key))
        }

        fn list(
            &self,
            prefix: &str,
        ) -> impl Future<Output = Result<Vec<Meta>, BucketError>> + Send {
            self.answered(self.bucket.list(prefix))
        }

        fn list_delimited(
            &self,
            prefix: &str,
            page: crate::bucket::Page<'_>,
        ) -> impl Future<Output = Result<crate::bucket::Listing, crate::bucket::Error>> + Send
        {
            let Hook::ListingDelimited(at, nth) = &self.hook;
            if let Some(then) = self.nth(at == prefix, *nth) {
                then();
            }
            self.answered(self.bucket.list_delimited(prefix, page))
        }

        fn put(
            &self,
            key: &str,
            bytes: bytes::Bytes,
            mode: PutMode,
        ) -> impl Future<Output = Result<Version, BucketError>> + Send {
            let put = self.answered(self.bucket.put(key, bytes, mode));
            if self.dies_after.lock().unwrap().as_deref() == Some(key) {
                self.dead.store(true, Ordering::SeqCst);
            }
            put
        }

        fn delete(&self, key: &str) -> impl Future<Output = Result<(), BucketError>> + Send {
            self.answered(self.bucket.delete(key))
        }

        fn now(&self) -> u64 {
            self.bucket.now()
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.bucket.ratchet()
        }
    }

    /// A shredded cell's versions can never be forked into new cells, even on a host never told
    /// of the shred (TASK-545, board 2486, board 2704): `fork_version_keyed` and `finish_fork`
    /// refuse a head `shredded`, but `lifecycle::fork_ephemeral` checks only that the version is
    /// named (and shared, across tenants), and the shred keeps the versions in the head
    /// (`keys::shred`: `keks` emptied, `shredded` set). A host holding the version's keys still (it
    /// has the version open, its events poller not yet caught up, ~20 s) forks an ephemeral cell
    /// of it, which takes the shredded cell's DEKs, rewrapped under its own KEK, for good: the
    /// host's later `forget(Scope::Cell)` revokes only the shredded cell's own rings.
    #[test]
    fn ephemeral_forks_of_a_shredded_cells_versions_are_refused() {
        block_on(async {
            let objects: Arc<InMemory> = Arc::new(InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(objects.clone(), ""));
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let extent = ExtentId::new(1, writer.chain().next_sequence());
            commit(
                &writer,
                Commit { tag: 1, extents: vec![(extent, b"held".to_vec())], ..Commit::default() },
            )
            .await;
            let cut = layout::NewVersion { id: 0xa, keep_last: None };
            let cutting = SegmentBuilder::from(Commit { tag: 2, ..Commit::default() });
            let at = writer
                .add_segment(
                    cutting
                        .cut(cut, &mut writer.chain())
                        .frame_as(writer.keys().encrypting(), writer.framing()),
                )
                .unwrap();
            writer.upload(at).await.unwrap();
            writer.acknowledge().await.unwrap();
            let origin = Origin { parent: cell, at, epoch: writer.epoch() };
            let keys = crate::keys::Parents::Held(writer.keys());
            let first =
                lifecycle::fork_ephemeral(&*bucket, test_cell(9), 0xa, origin, (0x2a, keys));
            first.await.unwrap();
            crate::keys::shred(&*bucket, cell).await.unwrap();
            // A host that holds the version's keys still, not yet told of the shred.
            let keys = crate::keys::Parents::Held(writer.keys());
            let forked =
                lifecycle::fork_ephemeral(&*bucket, test_cell(8), 0xa, origin, (0x2a, keys));
            assert_eq!(forked.await, Err(crate::keys::shredded(cell)));
            // And the ephemeral reference written before checking the head was undone.
            let ref_key = layout::ephemeral_reference(cell, at, 0x2a, test_cell(8));
            assert!(
                bucket::get(&*bucket, &ref_key).await.unwrap().is_none(),
                "ephemeral reference for refused shredded fork must be undone"
            );
        });
    }

    /// TASK-395.4's review: a pass over a cell holding nothing takes no lease there, which would be
    /// its one object; one over a cell of another format's head refuses before taking it.
    #[test]
    fn passes_take_no_lease_of_cells_empty_or_of_other_formats() {
        let bucket = Direct(SimBucket::new());
        let (empty, older) =
            (layout::CellId { tenant: 1, id: 7 }, layout::CellId { tenant: 1, id: 8 });
        assert_eq!(block_on(collect_cell(&bucket, empty, 1)), Ok(Report::default()));
        let cell = older;
        let mut format8 = 8u32.to_le_bytes().to_vec();
        format8.extend_from_slice(b"what format 8 held");
        block_on(bucket::create(&bucket, &layout::head(cell), format8)).unwrap();
        let refused = block_on(collect_cell(&bucket, older, 1));
        assert_eq!(refused, Err(Error::Format { cell, format: 8 }));
        let leases: Vec<String> = (bucket.0.keys().into_iter())
            .filter(|key| matches!(layout::kind(key), Kind::CollectorLease { .. }))
            .collect();
        assert_eq!(leases, Vec::<String>::new());
    }

    /// doc-27: a cell holding the head slots of format 28, which nothing of this format
    /// reads, is refused, and nothing of it deleted.
    #[test]
    fn cells_holding_head_slots_of_format_28_are_refused() {
        let bucket = memory_bucket();
        let cell = test_cell(1);
        block_on(async {
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let extent = ExtentId::new(1, writer.chain().next_sequence());
            let extents = vec![(extent, b"held".to_vec())];
            commit(&writer, Commit { tag: 1, extents, ..Commit::default() }).await;
            let slot = format!("{}head/0000000000003", cell.prefix());
            assert_eq!(layout::kind(&slot), Kind::Former { cell, format: 28 });
            let created = bucket::create(&*bucket, &slot, b"format 28's head slot".to_vec());
            assert!(matches!(created.await.unwrap(), Created::Created(_)));
        });
        let before = block_on(keys(&*bucket));
        assert_eq!(block_on(collect(&*bucket, 1)), Err(Error::Format { cell, format: 28 }));
        assert_eq!(block_on(keys(&*bucket)), before);
    }

    /// Collector reaps a shredded tenant's live cells, read evidence (board 2940), and orphaned
    /// ephemeral references once `TenantShredded` is published to `events`, while preserving
    /// cross-tenant forks, `tenants/<T>/kek` tombstones, and `events` itself.
    #[test]
    fn collector_reaps_shredded_tenant_while_preserving_cross_tenant_forks() {
        let bucket = memory_bucket();
        block_on(async {
            // Tenant 5 creates a shared base cell with one version, and an unshared cell.
            let shared = CellId { tenant: 5, id: (1 << 48) | 1 };
            let unshared = CellId { tenant: 5, id: (1 << 48) | 2 };
            // Tenant 6 creates a base cell (whose read evidence & ephemeral ref tenant 5 holds)
            // and a cross-tenant fork of tenant 5's shared version.
            let other_base = CellId { tenant: 6, id: (1 << 48) | 3 };
            let cross_fork = CellId { tenant: 6, id: (1 << 48) | 4 };

            for cell in [shared, unshared, other_base] {
                lifecycle::create(&*bucket, cell, 1).await.unwrap();
            }

            let w_shared = Writer::open(bucket.clone(), shared, 10, 1).await.unwrap();
            let batch = SegmentBuilder::from(Commit {
                tag: 1,
                extents: vec![(ExtentId::new(shared.id, 1), b"shared-data".to_vec())],
                ..Commit::default()
            });
            let cut = layout::NewVersion { id: 0xaa, keep_last: None };
            let at = w_shared
                .add_segment(
                    batch
                        .cut(cut, &mut w_shared.chain())
                        .frame_as(w_shared.keys().encrypting(), w_shared.framing()),
                )
                .unwrap();
            w_shared.upload(at).await.unwrap();
            w_shared.acknowledge().await.unwrap();
            w_shared.share_version(0xaa, true).await.unwrap();
            let shared_origin = Origin { parent: shared, at, epoch: w_shared.epoch() };

            // Cross-tenant fork into tenant 6 from tenant 5's shared version.
            let kms = crate::keys::testing::host_kms();
            lifecycle::fork_version(
                &*bucket,
                cross_fork,
                0xaa,
                shared_origin,
                cross_fork.id,
                crate::keys::Parents::Kms(&kms, None),
            )
            .await
            .unwrap();

            // Unshared cell owned by tenant 5 with data.
            let w_unshared = Writer::open(bucket.clone(), unshared, 11, 1).await.unwrap();
            commit(
                &w_unshared,
                Commit {
                    tag: 1,
                    extents: vec![(ExtentId::new(unshared.id, 1), b"victim-data".to_vec())],
                    ..Commit::default()
                },
            )
            .await;

            // Other tenant's base cell with read evidence written by tenant 5 and an ephemeral
            // reference owned by tenant 5.
            let w_other = Writer::open(bucket.clone(), other_base, 12, 1).await.unwrap();
            let other_at = {
                let batch = SegmentBuilder::from(Commit {
                    tag: 1,
                    extents: vec![(ExtentId::new(other_base.id, 1), b"other-data".to_vec())],
                    ..Commit::default()
                });
                let cut = layout::NewVersion { id: 0xbb, keep_last: None };
                let seg = w_other
                    .add_segment(
                        batch
                            .cut(cut, &mut w_other.chain())
                            .frame_as(w_other.keys().encrypting(), w_other.framing()),
                    )
                    .unwrap();
                w_other.upload(seg).await.unwrap();
                w_other.acknowledge().await.unwrap();
                seg
            };
            let other_origin = Origin { parent: other_base, at: other_at, epoch: w_other.epoch() };
            let ev_key = crate::evidence::write(
                &*bucket,
                crate::evidence::Of { origin: other_origin, tenant: 5 },
                &[crate::evidence::Unit {
                    extent: ExtentId::new(other_base.id, 1),
                    mib: 0,
                    first: 0,
                }],
                w_other.keys().encrypting(),
            )
            .await
            .unwrap();
            let eph_child = CellId { tenant: 5, id: (1 << 48) | 99 };
            lifecycle::refer_ephemeral(&*bucket, other_origin, 0x77, eph_child).await.unwrap();

            // Shred tenant 5: tombstone KEK and publish TenantShredded to events.
            crate::bucket_kms::destroy(&*bucket, 5).await.unwrap();
            crate::events::publish(&*bucket, crate::events::Publish::TenantShredded(5))
                .await
                .unwrap();

            // Run collector: should end tenant 5's cells, remove unshared cell whole, delete
            // tenant 5's evidence under other_base, retire tenant 5's ephemeral ref, keep
            // cross_fork readable, and preserve both `tenants/<5>/kek` and `events`.
            let mut collector = Collector::new();
            let report = collector.collect(&*bucket, 1).await.unwrap();
            assert!(report.deleted > 0, "{report:?}");
            assert!(report.removed >= 1, "unshared cell removed: {report:?}");
            assert!(report.retired >= 1, "ephemeral ref retired: {report:?}");

            let all_keys = keys(&*bucket).await;
            assert!(all_keys.contains(&layout::kek(5)), "tombstone must remain");
            assert!(all_keys.contains(&layout::EVENTS.to_owned()), "events must remain");
            assert!(!all_keys.contains(&ev_key), "shredded tenant evidence deleted");
            assert!(
                !all_keys.iter().any(|k| k.starts_with(&unshared.prefix())),
                "unshared cell completely removed"
            );
            assert!(
                !all_keys
                    .contains(&layout::ephemeral_reference(other_base, other_at, 0x77, eph_child)),
                "shredded tenant ephemeral ref deleted"
            );

            // Tenant 5's shared cell head is ended, yet tenant 6's cross-tenant fork still
            // recovers and reads its inherited extent cleanly!
            let shared_head = crate::head::get(&*bucket, shared).await.unwrap().unwrap();
            assert!(shared_head.deleted());
            let state = crate::recovery::recover(&*bucket, cross_fork, Some(shared_origin))
                .await
                .unwrap()
                .state;
            assert!(state.extents.contains_key(&ExtentId::new(shared.id, 1)));
        });
    }

    /// cladefs: a pass over a cell whose head names the cell itself as its origin, with no
    /// checkpoint of its own, refuses it as corrupt, deleting nothing (board 14525): no writer
    /// makes such a head, and recovering what it inherits would recurse without end.
    #[test]
    fn passes_refuse_heads_naming_their_own_cell_as_origin() {
        block_on(async {
            let direct = Direct(SimBucket::new());
            let cell = test_cell(1);
            let origin = Origin { parent: cell, at: 0, epoch: 0 };
            crate::testing::make_head(&direct, cell, Head::of(Made::Clone(origin), 0)).await;
            let stray = crate::testing::paths().segment(cell, 999, 999);
            let bytes = layout::with_footer(b"", &(), crate::testing::encrypting(cell));
            direct.put(&stray, bytes.into(), PutMode::Overwrite).await.unwrap();

            let refused = Collector::new().collect_cell(&direct, cell, 1).await;
            let said = match of_states(&direct) {
                true => format!("{cell}'s record: names the cell itself as its origin"),
                false => format!("{cell}'s head names the cell itself as its origin"),
            };
            assert_eq!(refused, Err(Error::Corrupt(said)));
            assert!(keys(&direct).await.contains(&stray), "a refused pass deleted");
        });
    }

    /// cladefs: a pass reading a checkpoint's parts, as a segment since frees an extent it names,
    /// checks each block's CRC and refuses corrupt data rather than trusting the footer's keys.
    #[test]
    fn passes_refuse_corrupt_checkpoint_blocks() {
        block_on(async {
            let direct = Arc::new(Direct(SimBucket::new()));
            let cell = test_cell(1);
            lifecycle::create(&*direct, cell, 0).await.unwrap();
            let writer = Writer::open(direct.clone(), cell, 10, 0).await.unwrap();
            let e1 = ExtentId::new(1, 1);
            let e2 = ExtentId::new(1, 2);
            commit(
                &writer,
                Commit {
                    tag: 1,
                    extents: vec![(e1, b"one".to_vec()), (e2, b"two".to_vec())],
                    ..Commit::default()
                },
            )
            .await;
            let cp_seg = writer.checkpoint().await.unwrap().unwrap();
            commit(&writer, Commit { tag: 2, frees: vec![e1], ..Commit::default() }).await;
            writer.state_now().await.unwrap();

            // Corrupt the first byte of the checkpoint's part 0 so its CRC fails.
            let cp_key = writer.paths().checkpoint(cell, cp_seg, writer.epoch());
            let mut bytes = bucket::get(&*direct, &cp_key).await.unwrap().unwrap().bytes;
            bytes[0] ^= 0xff;
            direct.put(&cp_key, bytes.into(), PutMode::Overwrite).await.unwrap();

            let err = Collector::new().collect_cell(&*direct, cell, 1).await.unwrap_err();
            assert!(matches!(err, Error::Corrupt(_)), "expected Corrupt, got {err:?}");
        });
    }

    /// Board 16957: expiring `ReaderPin`s keep a read-only open's snapshot segment (and a deleted
    /// cell's head/state) alive across GC sweeps while refreshed, protect against races where a
    /// stale pin is refreshed mid-pass, break the unchanged-listing skip digest once expired past
    /// `PIN_STALE`, and release objects cleanly once reaped or explicitly deleted on close.
    #[test]
    fn reader_pins_keep_snapshot_alive_until_released_or_expired() {
        use crate::layout::Keys as _;
        use crate::reader_pin::{PIN_STALE, ReaderPin};
        block_on(async {
            let bucket = Arc::new(Direct(SimBucket::new()));
            let cell = test_cell(1);
            lifecycle::create(&*bucket, cell, 0).await.unwrap();
            let writer = Writer::open(bucket.clone(), cell, 10, 0).await.unwrap();
            let extent = ExtentId::new(cell.id, 1);
            commit(
                &writer,
                Commit { tag: 1, extents: vec![(extent, b"snap".to_vec())], ..Commit::default() },
            )
            .await;
            let at = writer.state().through.expect("first segment acknowledged");
            let seg0_key = writer.paths().segment(cell, at, writer.epoch());

            // Acquire a reader pin at `at`, then overwrite and checkpoint so `seg0_key` would be
            // garbage without the pin.
            let mut pin = ReaderPin::acquire(&*bucket, cell, at).await.unwrap();
            let pin_key = pin.key().to_owned();
            commit(
                &writer,
                Commit { tag: 2, extents: vec![(extent, b"newer".to_vec())], ..Commit::default() },
            )
            .await;
            writer.checkpoint().await.unwrap();

            // Fresh pin keeps `seg0_key` and the pin itself alive across GC passes.
            let mut collector = Collector::new();
            let pass1 = collector.collect(&*bucket, 1).await.unwrap();
            assert_eq!(pass1.deleted, 0, "fresh reader pin must keep seg0 alive");
            assert!(bucket::get(&*bucket, &seg0_key).await.unwrap().is_some());
            assert!(bucket::get(&*bucket, &pin_key).await.unwrap().is_some());

            // Refresh before PIN_STALE, then advance past the original expiry: still fresh, AND
            // refreshing the pin must not defeat the `Looked::Unchanged` skip (review 1004 #5603).
            bucket.0.advance(PIN_STALE / 2);
            assert!(pin.refresh(&*bucket).await.unwrap(), "refresh before expiry must succeed");
            bucket.0.advance(PIN_STALE * 3 / 4);
            let pass2 = collector.collect(&*bucket, 2).await.unwrap();
            assert_eq!(pass2.deleted, 0, "refreshed reader pin must still keep seg0 alive");
            assert_eq!(pass2.skipped, 1, "live reader pin refresh must keep unchanged skip");
            assert!(bucket::get(&*bucket, &seg0_key).await.unwrap().is_some());

            // Race check: pin appears stale at `first_listing`, then refreshes right before
            // `referenced()` / `active_referenced` re-lists `refs/<at>/`. The collector must keep
            // both the pin and `seg0_key` alive.
            bucket.0.advance(PIN_STALE + 1);
            let hooked =
                Hooked::new(bucket.clone(), Hook::ListingDelimited(layout::references(cell), 1));
            let refresh_bucket = bucket.clone();
            let mut race_pin = pin.clone();
            let refreshed = Arc::new(std::sync::Mutex::new(None));
            let refreshed_out = refreshed.clone();
            *hooked.then.lock().unwrap() = Some(Box::new(move || {
                let ok = race_pin
                    .refresh(&*refresh_bucket)
                    .now_or_never()
                    .expect("direct refresh completes immediately")
                    .unwrap();
                *refreshed_out.lock().unwrap() = Some((ok, race_pin));
            }));
            let pass_race = collector.collect(&hooked, 3).await.unwrap();
            let (ok, updated_pin) = refreshed.lock().unwrap().take().expect("hook fired");
            assert!(ok, "mid-pass refresh must succeed");
            pin = updated_pin;
            assert_eq!(pass_race.deleted, 0, "mid-pass refreshed pin must not be reaped");
            assert!(bucket::get(&*bucket, &seg0_key).await.unwrap().is_some());
            assert!(bucket::get(&*bucket, &pin_key).await.unwrap().is_some());

            // Record a clean unchanged pass while fresh, then advance clock past PIN_STALE with NO
            // bucket mutations. `has_stale_reader_pins` must prevent `Looked::Unchanged` from
            // skipping the cell, reaping the expired pin and collecting `seg0_key`.
            let _ = collector.collect(&*bucket, 4).await.unwrap();
            bucket.0.advance(PIN_STALE + 1);
            let pass_expire = collector.collect(&*bucket, 5).await.unwrap();
            assert_eq!(pass_expire.skipped, 0, "stale reader pin must break unchanged skip");
            assert!(pass_expire.deleted >= 2, "must delete expired pin and seg0");
            assert!(bucket::get(&*bucket, &pin_key).await.unwrap().is_none(), "stale pin reaped");
            assert!(
                bucket::get(&*bucket, &seg0_key).await.unwrap().is_none(),
                "seg0 collected after pin expiry"
            );
            assert!(
                !pin.refresh(&*bucket).await.unwrap(),
                "refresh after reap must return Ok(false)"
            );

            // Pin on a deleted cell keeps its objects alive until released, then GC removes whole.
            let latest = writer.state().through.expect("latest segment");
            let deleted_pin = ReaderPin::acquire(&*bucket, cell, latest).await.unwrap();
            let deleted_pin_key = deleted_pin.key().to_owned();
            drop(writer);
            lifecycle::delete(&*bucket, cell, 11, 0).await.unwrap();
            let _ = collector.collect(&*bucket, 6).await.unwrap();
            assert!(
                bucket::get(&*bucket, &layout::head(cell)).await.unwrap().is_some(),
                "fresh reader pin must keep deleted cell head alive"
            );
            assert!(
                bucket::get(&*bucket, &deleted_pin_key).await.unwrap().is_some(),
                "fresh reader pin on deleted cell must stay"
            );

            // Releasing the pin on close lets the next GC pass remove the deleted cell completely.
            deleted_pin.release(&*bucket).await.unwrap();
            let pass_gone = collector.collect(&*bucket, 7).await.unwrap();
            assert!(pass_gone.deleted > 0);
            let remaining: Vec<_> = bucket
                .list(&cell.prefix())
                .await
                .unwrap()
                .into_iter()
                .filter(|m| !matches!(layout::kind(&m.key), Kind::CollectorLease { .. }))
                .map(|m| m.key)
                .collect();
            assert!(
                remaining.is_empty()
                    || remaining.iter().all(|k| matches!(layout::kind(k), Kind::Head { .. })),
                "deleted cell data must be collected after reader pin release; left: {remaining:?}"
            );
        });
    }
}
