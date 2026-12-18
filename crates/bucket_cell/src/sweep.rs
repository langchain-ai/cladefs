// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a sweep of the collector over every cell of a bucket, as `cladefs-gc` runs it
//! (TASK-395.5): a pass over each cell, so many at once, beside the sweeps of any number of other
//! processes.
//!
//! The cells come from delimiter listings a page at a time ([`crate::cell::listed`]), each page
//! listed as the passes before it end: a sweep holds no more than a page of tenants, a page of
//! cells, and the passes in flight, [`Sweep::at_once`] of them, each over a cell of its own, which
//! holds what it read of its cell alone ([`Collector`] keeps nothing from one pass to the next).
//! Its memory is bounded by how many passes it runs at once times what a pass over the largest
//! cell takes, whatever the bucket holds.
//!
//! Each pass holds its cell by the cell's lease for [`Sweep::lease`], renewing it as it goes and
//! letting it go as it ends ([`Holding`]). A pass that finds its cell held by another, of this
//! process or another, leaves it, counted, and goes on to the next cell, waiting for nothing; so
//! does one whose cell another pass went over since the sweep began. So processes sweeping one
//! bucket at once split its cells between them, each cell passed over once, by one of them; and a
//! process gone leaves its cells to the next sweep after their leases expire, which takes them,
//! fencing its passes, should they still run.
//!
//! What each pass did, and the requests of each kind it made, it says as the pass ends
//! ([`Ran`]); what they did together, with the requests listing the cells made and the slowest
//! passes, once it ends ([`Swept`]).
//!
//! cladefs: a sweep may be bounded besides ([`Limits`], board 8529): in what its passes delete
//! together, objects and bytes ([`Budget`]), a pass past it deleting nothing and the sweep starting
//! no more; in the requests it makes a second, its passes' and its listing's together, each waiting
//! its turn; and in the passes in a row the bucket refuses, after which it starts no more. And it
//! may be asked to stop ([`Stop`], board 8513): it starts no more passes, and those running end,
//! letting their cells go. A sweep that stopped early says why ([`Swept::stopped`]), as one whose
//! listing of the cells the bucket refused does, or whose bucket's own identity it could not read
//! (board 8509).

use crate::bucket::{Bucket, ByteRange, Error as BucketError, Listing, Meta, Object, Page};
use crate::bucket::{PutMode, Refused, Version};
use crate::collector::{Budget, Collector, Holding, Report};
use crate::gc_metrics::Observer;
use crate::layout::CellId;
use crate::object_bucket::Request;
use crate::{Error, Left};
use futures::{FutureExt as _, StreamExt as _};
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// What a sweep's passes do with what no live cell needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Delete it ([`Collector::collect_cell`]): what every sweep does, since the mark-only passes
    /// went (board 10545). A dry run is no sweep's, writing nothing ([`Collector::dry_run_cell`]).
    Delete,
}

/// A sweep over every cell of a bucket. See the module docs.
#[derive(Clone)]
pub struct Sweep {
    pub mode: Mode,
    /// How many passes it runs at once, each over a cell of its own: at least 1.
    pub at_once: usize,
    /// How long each pass holds its cell, in milliseconds by the backend's clock, from its taking
    /// of the cell's lease or its last renewal of it ([`Holding::lease`]): how long a process gone
    /// holds its cells.
    pub lease: u64,
    /// How many of the slowest passes it says ([`Swept::slowest`]).
    pub slowest: usize,
    /// Whether each pass is a task of its own, spawned on the Tokio runtime the sweep runs in,
    /// which it must, so that passes' work runs on the runtime's threads at once (TASK-395.15);
    /// or all of them the sweep's own task's, one at a time between their requests (tests, a
    /// runtime of one thread).
    pub spawned: bool,
}

/// cladefs: what bounds a sweep besides its passes at once (boards 8529, 8513): nothing, by
/// default.
#[derive(Clone, Default)]
pub struct Limits {
    /// The most objects its passes delete together, and the most bytes of them, as listed
    /// ([`Budget`]): once a pass would go past either, it deletes nothing, nor does any pass after
    /// it, and the sweep starts no more ([`Stopped::Capped`]).
    pub deleted_objects: Option<u64>,
    pub deleted_bytes: Option<u64>,
    /// The most requests a second its passes and its listing of the cells make together, each
    /// waiting its turn: finite, and more than 0. A listing of many pages takes the turns of its
    /// pages after the first from the requests after it.
    pub requests_per_second: Option<f64>,
    /// After so many passes in a row the bucket refused ([`Error::Refused`]), it starts no more
    /// ([`Stopped::Refusing`]): at least 1. A bucket out of reach fails no pass: each request of
    /// it waits and goes again ([`Bucket::pause`]), and the pass with it.
    pub refused_in_a_row: Option<usize>,
    /// What asks it to start no more passes ([`Stopped::Asked`]).
    pub stop: Option<Arc<Stop>>,
    /// cladefs: tenants known to be shredded (populated by `cladefs-gc` from the root bucket's
    /// `events` object).
    pub shredded: Option<Arc<BTreeSet<u64>>>,
    /// Optional streaming GC metrics observer notified once per completed cell pass.
    pub observer: Option<Arc<dyn Observer>>,
}

impl std::fmt::Debug for Limits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limits")
            .field("deleted_objects", &self.deleted_objects)
            .field("deleted_bytes", &self.deleted_bytes)
            .field("requests_per_second", &self.requests_per_second)
            .field("refused_in_a_row", &self.refused_in_a_row)
            .field("stop", &self.stop)
            .field("shredded", &self.shredded)
            .field("observer", &self.observer.as_ref().map(|_| ".."))
            .finish()
    }
}

/// cladefs: what asks a process's sweeps to stop (board 8513), as SIGTERM and SIGINT have
/// `cladefs-gc`'s: a sweep asked starts no more passes, and those running end, letting their cells
/// go ([`Stopped::Asked`]).
#[derive(Debug, Default)]
pub struct Stop {
    asked: AtomicBool,
    told: tokio::sync::Notify,
}

impl Stop {
    /// Asks it, waking whoever waits.
    pub fn ask(&self) {
        self.asked.store(true, Ordering::SeqCst);
        self.told.notify_waiters();
    }

    /// Whether it was asked.
    pub fn asked(&self) -> bool {
        self.asked.load(Ordering::SeqCst)
    }

    /// Waits until it is asked.
    pub async fn wait(&self) {
        // Made before the check, it is told of an asking after it, however late it is polled.
        let told = self.told.notified();
        if self.asked() {
            return;
        }
        told.await;
    }
}

/// cladefs: why a sweep stopped before it went over every cell (boards 8509, 8529, 8513).
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum Stopped {
    /// The bucket refused its listing of the cells (board 5861).
    #[error("the bucket refuses the listing of its cells: {0}")]
    Unlisted(Refused),
    /// It could not read its bucket's own identity, and so tell its cells from copies of other
    /// buckets' (TASK-633.8): it went over none.
    #[error("the bucket's own identity, unread: {0}")]
    Unidentified(Error),
    /// So many passes in a row the bucket refused ([`Limits::refused_in_a_row`]).
    #[error("{0} passes in a row the bucket refused")]
    Refusing(usize),
    /// A pass would have deleted past its bounds ([`Limits::deleted_objects`],
    /// [`Limits::deleted_bytes`]), and deleted nothing.
    #[error("a pass would have deleted past the sweep's bounds")]
    Capped,
    /// It was asked to ([`Stop`]).
    #[error("asked to stop")]
    Asked,
}

impl Stopped {
    /// What a stop of each reason is called, as `cladefs-gc --metrics` labels it, in order.
    pub const NAMES: [&str; 5] = ["unlisted", "unidentified", "refusing", "capped", "asked"];

    /// What it is called, one of [`Stopped::NAMES`].
    pub fn name(&self) -> &'static str {
        let index = match self {
            Self::Unlisted(_) => 0,
            Self::Unidentified(_) => 1,
            Self::Refusing(_) => 2,
            Self::Capped => 3,
            Self::Asked => 4,
        };
        Self::NAMES[index]
    }
}

/// cladefs: what spaces a sweep's requests (board 8529): one each `every` at most, whichever pass
/// makes it, each waiting for its turn.
#[derive(Debug)]
struct Pacer {
    every: Duration,
    /// The next request's turn: none before the first.
    next: std::sync::Mutex<Option<tokio::time::Instant>>,
}

impl Pacer {
    /// One of `per_second` requests a second, if given.
    fn of(per_second: Option<f64>) -> Option<Arc<Self>> {
        let per_second = per_second?;
        assert!(per_second.is_finite() && per_second > 0.0, "{per_second} requests a second");
        let every = Duration::from_secs_f64(per_second.recip());
        Some(Arc::new(Self { every, next: std::sync::Mutex::new(None) }))
    }

    /// Waits for a request's turn, and takes it.
    async fn turn(&self) {
        let at = self.take(1);
        tokio::time::sleep_until(at).await;
    }

    /// Takes the turns of `requests` requests, waiting for none: the first's turn.
    fn take(&self, requests: u32) -> tokio::time::Instant {
        let mut next = self.next.lock().unwrap();
        let now = tokio::time::Instant::now();
        let at = next.map_or(now, |next| next.max(now));
        *next = Some(at + self.every.saturating_mul(requests));
        at
    }
}

/// cladefs: what a sweep goes by of its [`Limits`], its own: what its passes may still delete, and
/// the turns of its requests.
struct Bounds<'a> {
    limits: &'a Limits,
    budget: Option<Arc<Budget>>,
    pacer: Option<Arc<Pacer>>,
}

impl<'a> Bounds<'a> {
    fn of(limits: &'a Limits) -> Self {
        let bounded = limits.deleted_objects.is_some() || limits.deleted_bytes.is_some();
        let budget =
            bounded.then(|| Arc::new(Budget::new(limits.deleted_objects, limits.deleted_bytes)));
        Self { limits, budget, pacer: Pacer::of(limits.requests_per_second) }
    }

    /// Why the sweep is to start no more passes, `refused` passes in a row the bucket refused, if
    /// it is.
    fn halted(&self, refused: usize) -> Option<Stopped> {
        if self.limits.stop.as_ref().is_some_and(|stop| stop.asked()) {
            return Some(Stopped::Asked);
        }
        if self.capped() > 0 {
            return Some(Stopped::Capped);
        }
        let most = self.limits.refused_in_a_row.filter(|&most| refused >= most)?;
        Some(Stopped::Refusing(most))
    }

    /// The passes its budget refused.
    fn capped(&self) -> usize {
        self.budget.as_ref().map_or(0, |budget| budget.refused())
    }
}

/// The requests made, of each kind, as a [`crate::object_bucket::ObjectBucket`] counts them: a
/// batch of deletes one request, a page of a listing one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Requests(pub [u64; Request::ALL.len()]);

impl Requests {
    /// Those of `request`'s kind.
    pub fn of(&self, request: Request) -> u64 {
        self.0[request as usize]
    }

    /// Those of every kind.
    pub fn total(&self) -> u64 {
        self.0.iter().sum()
    }
}

impl std::ops::AddAssign for Requests {
    fn add_assign(&mut self, other: Self) {
        for (count, more) in self.0.iter_mut().zip(other.0) {
            *count += more;
        }
    }
}

/// What a pass came to.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// It went through, deleting: what it did.
    Collected(Report),
    /// It left its cell to another pass, writing nothing.
    Left(Left),
    /// It failed: nothing it could not read it deleted, and the next sweep tries again.
    Failed(Error),
}

/// A pass over a cell, as a sweep ran it, once it ended.
#[derive(Clone, Debug)]
pub struct Ran {
    pub cell: CellId,
    pub outcome: Outcome,
    /// The requests it made.
    pub requests: Requests,
    /// How long it took.
    pub took: Duration,
}

/// What a sweep did: its passes', together.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Swept {
    /// The cells it ran a pass over, those that failed among them.
    pub visited: usize,
    /// cladefs: those of them its passes went over in full, neither skipping them, unchanged since
    /// their last passes, nor failing (board 8509): counted as they end, never derived.
    pub passed: usize,
    /// The cells it left to passes holding them.
    pub held: usize,
    /// The cells it left to passes that went over them since it began.
    pub swept: usize,
    /// cladefs: the cells it left to the next sweep, their records changing as their passes read
    /// them (doc-33, [`Left::Reread`]): their passes deleted nothing.
    pub reread: usize,
    /// The passes that failed.
    pub failed: usize,
    /// cladefs: the passes that left what they would delete to a later sweep, past its bounds
    /// ([`Budget`], board 8529).
    pub capped: usize,
    /// cladefs: why it stopped before it went over every cell, if it did (boards 8509, 8529,
    /// 8513).
    pub stopped: Option<Stopped>,
    /// What the passes that went through did.
    pub report: Report,
    /// The requests its passes made, and those listing the cells.
    pub requests: Requests,
    /// Its slowest passes, of those it ran, slowest first: [`Sweep::slowest`] of them at most.
    pub slowest: Vec<(CellId, Duration)>,
    /// How long it took.
    pub took: Duration,
}

impl Swept {
    /// cladefs: whether it did all it was to: went over every cell, no pass failing, none left past
    /// its bounds (board 8509).
    pub fn complete(&self) -> bool {
        self.failed == 0 && self.capped == 0 && self.stopped.is_none()
    }

    /// Counts `passed` in, keeping the `slowest` slowest passes.
    fn add(&mut self, passed: Ran, slowest: usize) {
        self.requests += passed.requests;
        let ran = match passed.outcome {
            Outcome::Collected(report) => {
                self.passed += usize::from(report.skipped == 0);
                self.report += report;
                true
            }
            Outcome::Left(Left::Held) => {
                self.held += 1;
                false
            }
            Outcome::Left(Left::Swept) => {
                self.swept += 1;
                false
            }
            Outcome::Left(Left::Reread) => {
                self.reread += 1;
                false
            }
            Outcome::Failed(_) => {
                self.failed += 1;
                true
            }
        };
        if !ran {
            return;
        }
        self.visited += 1;
        let at = self.slowest.partition_point(|&(_, took)| took >= passed.took);
        if at < slowest {
            self.slowest.insert(at, (passed.cell, passed.took));
            self.slowest.truncate(slowest);
        }
    }
}

impl Sweep {
    /// Sweeps every cell of `bucket`, [`Sweep::at_once`] passes at once, each as a holder of its
    /// own, telling `observe` of each pass as it ends: what they did together, with the requests
    /// listing the cells made.
    pub async fn run<B: Bucket>(&self, bucket: &Arc<B>, observe: impl FnMut(&Ran)) -> Swept {
        self.run_with_own(bucket, None::<&Arc<B>>, observe).await
    }

    /// cladefs: the sweep [`Sweep::run_with_own`] runs, or [`Sweep::run_cell`] runs of `named`,
    /// bounded as `limits` say (boards 8529, 8513).
    pub async fn run_limited<B: Bucket, O: Bucket>(
        &self,
        bucket: &Arc<B>,
        own: Option<&Arc<O>>,
        named: Option<CellId>,
        limits: &Limits,
        observe: impl FnMut(&Ran),
    ) -> Swept {
        let bounds = Bounds::of(limits);
        let shredded = limits.shredded.clone().unwrap_or_default();
        // cladefs: resolve the bucket's own identity for both unnamed sweeps and `--cell` so a
        // named pass over a mirrored foreign cell collects its local copy via `collect_copy`
        // rather than routing to its home bucket (board 5532).
        let copies = match own {
            None => None,
            Some(own) => match crate::identity::get(&**own).await {
                Ok(Some(identity)) => Some((own.clone(), identity.number)),
                Ok(None) => None,
                // cladefs: a sweep that did nothing, failed, saying why; never one of no cells
                // (board 8509).
                Err(error) => {
                    log::error!("cladefs-gc: the bucket's own identity, unread: {error}");
                    return Swept {
                        stopped: Some(Stopped::Unidentified(error)),
                        ..Swept::default()
                    };
                }
            },
        };
        if let Some(cell) = named {
            let cells = futures::stream::iter([Ok(cell)]);
            return self.over(bucket, copies, shredded, cells, &bounds, observe).await;
        }
        let listing = Counted::new(bucket.clone(), bounds.pacer.clone());
        let cells = crate::cell::listed(&listing);
        let mut swept = self.over(bucket, copies, shredded, cells, &bounds, observe).await;
        swept.requests += listing.requests();
        swept
    }

    /// cladefs: as [`Sweep::run`], `bucket` routed, `own` its own bucket, unrouted, if given
    /// (TASK-633.8): a cell listed here of another bucket, by its ID, is a copy of that cell's
    /// mirrored versions, which a pass over the copy decides ([`Collector::collect_copy`]), not a
    /// pass over the cell, which is its own bucket's. None: every cell listed is passed over as
    /// this bucket's (a bucket that routes nothing, whose cells are all its own).
    pub async fn run_with_own<B: Bucket, O: Bucket>(
        &self,
        bucket: &Arc<B>,
        own: Option<&Arc<O>>,
        observe: impl FnMut(&Ran),
    ) -> Swept {
        self.run_limited(bucket, own, None, &Limits::default(), observe).await
    }

    /// A pass over `cell` of `bucket`, as a sweep of that cell alone runs it: what it did.
    pub async fn run_cell<B: Bucket>(
        &self,
        bucket: &Arc<B>,
        cell: CellId,
        observe: impl FnMut(&Ran),
    ) -> Swept {
        self.run_limited(bucket, None::<&Arc<B>>, Some(cell), &Limits::default(), observe).await
    }

    /// Passes over `cells` of `bucket`, [`Sweep::at_once`] at once, telling `observe` of each,
    /// bounded as `bounds` say.
    async fn over<B: Bucket, O: Bucket>(
        &self,
        bucket: &Arc<B>,
        copies: Option<(Arc<O>, u16)>,
        shredded: Arc<BTreeSet<u64>>,
        cells: impl futures::Stream<Item = Result<CellId, Refused>>,
        bounds: &Bounds<'_>,
        mut observe: impl FnMut(&Ran),
    ) -> Swept {
        assert!(self.at_once >= 1, "a sweep of no passes at once");
        let started = Instant::now();
        // What another pass did after this, it leaves be: by the backend's clock, as every pass
        // ends by it (board 8471).
        let since = bucket.now();
        let mut swept = Swept::default();
        // cladefs: the listing refused, the sweep ends there, failed, saying why (board 5861).
        let refused = std::sync::Mutex::new(None);
        // cladefs: halted, as its bounds say, it starts no more passes, saying why (boards 8529,
        // 8513); and the passes in a row the bucket refused, which may halt it.
        let halted = std::sync::Mutex::new(None);
        let refused_in_a_row = AtomicUsize::new(0);
        let cells = cells
            .take_while(|cell| {
                if let Err(error) = cell {
                    *refused.lock().unwrap() = Some(error.clone());
                }
                std::future::ready(cell.is_ok())
            })
            // Refused, kept above: the listing's last item.
            .filter_map(|cell| std::future::ready(cell.ok()))
            // Asked as each pass would start, after the outcomes of those before it are counted.
            .take_while(|_| {
                let halt = bounds.halted(refused_in_a_row.load(Ordering::Relaxed));
                let go = halt.is_none();
                if let Some(halt) = halt {
                    halted.lock().unwrap().get_or_insert(halt);
                }
                std::future::ready(go)
            });
        // The cells taken only as `buffer_unordered` has room for another pass: a page of them
        // listed as the passes before it end.
        let passes = cells.map(|cell| {
            let (sweep, bucket) = (self.clone(), bucket.clone());
            let copies = copies.clone();
            let shredded = shredded.clone();
            let observer = bounds.limits.observer.clone();
            let (budget, pacer) = (bounds.budget.clone(), bounds.pacer.clone());
            let pass = async move {
                let bounded = (budget, pacer, observer);
                sweep.pass(&bucket, copies, shredded, cell, since, bounded).await
            };
            match self.spawned {
                false => pass.boxed(),
                true => {
                    let task = tokio::spawn(pass);
                    async move {
                        match task.await {
                            Ok(ran) => ran,
                            #[cfg(not(madsim))]
                            Err(failed) => std::panic::resume_unwind(failed.into_panic()),
                            #[cfg(madsim)]
                            Err(failed) => panic!("a pass: {failed}"),
                        }
                    }
                    .boxed()
                }
            }
        });
        let mut passes = std::pin::pin!(passes.buffer_unordered(self.at_once));
        while let Some(passed) = passes.next().await {
            match passed.outcome {
                Outcome::Failed(Error::Refused(_)) => {
                    refused_in_a_row.fetch_add(1, Ordering::Relaxed)
                }
                _ => refused_in_a_row.swap(0, Ordering::Relaxed),
            };
            observe(&passed);
            swept.add(passed, self.slowest);
        }
        let refused = refused.lock().unwrap().take();
        if let Some(refused) = &refused {
            log::error!("cladefs-gc: listing the cells: the bucket refuses {refused}");
        }
        // cladefs: its own outcome, never a pass's: no count of passes goes past those it ran
        // (board 8509). A pass its budget refused stops it, however late.
        swept.capped = bounds.capped();
        let capped = (swept.capped > 0).then_some(Stopped::Capped);
        let halted = halted.lock().unwrap().take();
        swept.stopped = halted.or(refused.map(Stopped::Unlisted)).or(capped);
        swept.took = started.elapsed();
        swept
    }

    /// A pass over `cell`, of a sweep that began at `since`, as a holder of its own, deleting no
    /// more than its `budget` gives, and making its requests in their turns, as its `pacer` gives
    /// them, if given (board 8529).
    async fn pass<B: Bucket, O: Bucket>(
        &self,
        bucket: &Arc<B>,
        copies: Option<(Arc<O>, u16)>,
        shredded: Arc<BTreeSet<u64>>,
        cell: CellId,
        since: u64,
        (budget, pacer, observer): (
            Option<Arc<Budget>>,
            Option<Arc<Pacer>>,
            Option<Arc<dyn Observer>>,
        ),
    ) -> Ran {
        let counted = Counted::new(bucket.clone(), pacer.clone());
        // cladefs: a cell of another bucket here is a copy of its versions (TASK-633.8).
        if let Some((own, number)) = copies
            && crate::layout::routed_to(&cell.prefix()).is_some_and(|of| of != number)
        {
            let started = Instant::now();
            let collector = Collector::new().budget(budget).shredded(shredded).observer(observer);
            // Its requests of its own bucket, counted and paced as those of this one.
            let own = Counted::new(own, pacer);
            let outcome = match self.mode {
                Mode::Delete => match collector.collect_copy(&counted, &own, number, cell).await {
                    Ok(report) => Outcome::Collected(report),
                    Err(error) => Outcome::failed(error),
                },
            };
            let mut requests = counted.requests();
            requests += own.requests();
            return Ran { cell, outcome, requests, took: started.elapsed() };
        }
        let holding = Holding { lease: self.lease, since: Some(since) };
        let collector =
            Collector::new().holding(holding).budget(budget).shredded(shredded).observer(observer);
        let holder = bucket.random_u64();
        let started = Instant::now();
        let outcome = match self.mode {
            Mode::Delete => match collector.collect_cell(&counted, cell, holder).await {
                Ok(report) => Outcome::Collected(report),
                Err(error) => Outcome::failed(error),
            },
        };
        Ran { cell, outcome, requests: counted.requests(), took: started.elapsed() }
    }
}

impl Outcome {
    /// What a pass that gave `error` came to.
    fn failed(error: Error) -> Self {
        match error {
            Error::Left(left) => Self::Left(left),
            error => Self::Failed(error),
        }
    }
}

/// A bucket that counts the requests made of it, by kind, as a
/// [`crate::object_bucket::ObjectBucket`] counts its own: each pass's, apart from the others' it
/// runs beside. cladefs: each in its turn, as its sweep's pacer gives them, if it has one (board
/// 8529).
struct Counted<B> {
    bucket: Arc<B>,
    counts: [AtomicU64; Request::ALL.len()],
    pacer: Option<Arc<Pacer>>,
}

impl<B: Bucket> Counted<B> {
    fn new(bucket: Arc<B>, pacer: Option<Arc<Pacer>>) -> Self {
        Self { bucket, counts: Default::default(), pacer }
    }

    fn count(&self, request: Request) {
        self.counts[request as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn requests(&self) -> Requests {
        Requests(self.counts.each_ref().map(|count| count.load(Ordering::Relaxed)))
    }

    /// Waits for a request's turn, if paced.
    async fn turn(&self) {
        if let Some(pacer) = &self.pacer {
            pacer.turn().await;
        }
    }
}

impl<B: Bucket> Bucket for Counted<B> {
    fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
        self.count(Request::Get);
        async move {
            self.turn().await;
            self.bucket.get(key).await
        }
    }

    fn get_range(
        &self,
        key: &str,
        range: ByteRange,
    ) -> impl Future<Output = Result<Vec<u8>, BucketError>> + Send {
        self.count(Request::GetRange);
        async move {
            self.turn().await;
            self.bucket.get_range(key, range).await
        }
    }

    fn head(&self, key: &str) -> impl Future<Output = Result<Meta, BucketError>> + Send {
        self.count(Request::Head);
        async move {
            self.turn().await;
            self.bucket.head(key).await
        }
    }

    /// A request a page of [`crate::bucket::LIST_PAGE`] objects, as S3 and GCS serve it, whatever
    /// the bucket under it does (TASK-455): paced so, its pages after the first taking the turns
    /// of the requests after it.
    async fn list(&self, prefix: &str) -> Result<Vec<Meta>, BucketError> {
        self.turn().await;
        let listed = self.bucket.list(prefix).await;
        let objects = listed.as_ref().map_or(0, Vec::len);
        let pages = crate::bucket::list_pages(objects);
        self.counts[Request::List as usize].fetch_add(pages, Ordering::Relaxed);
        if let Some(pacer) = &self.pacer {
            pacer.take(pages.saturating_sub(1).min(u32::MAX.into()) as u32);
        }
        listed
    }

    fn list_delimited(
        &self,
        prefix: &str,
        page: Page<'_>,
    ) -> impl Future<Output = Result<Listing, BucketError>> + Send {
        self.count(Request::ListDelimited);
        async move {
            self.turn().await;
            self.bucket.list_delimited(prefix, page).await
        }
    }

    fn put(
        &self,
        key: &str,
        bytes: bytes::Bytes,
        mode: PutMode,
    ) -> impl Future<Output = Result<Version, BucketError>> + Send {
        self.count(match mode {
            PutMode::Create => Request::Create,
            PutMode::Update(_) => Request::Update,
            PutMode::Overwrite => Request::Overwrite,
        });
        async move {
            self.turn().await;
            self.bucket.put(key, bytes, mode).await
        }
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), BucketError>> + Send {
        self.count(Request::Delete);
        async move {
            self.turn().await;
            self.bucket.delete(key).await
        }
    }

    /// One request, as a backend with batch deletes makes it, whatever the bucket under it does.
    fn delete_batch(&self, keys: &[&str]) -> impl Future<Output = Result<(), BucketError>> + Send {
        self.count(Request::DeleteBatch);
        async move {
            self.turn().await;
            self.bucket.delete_batch(keys).await
        }
    }

    fn rewritable(&self, key: &str) -> impl Future<Output = ()> + Send {
        self.bucket.rewritable(key)
    }

    fn rewrites_spaced(&self) -> bool {
        self.bucket.rewrites_spaced()
    }

    fn now(&self) -> u64 {
        self.bucket.now()
    }

    fn random_u64(&self) -> u64 {
        self.bucket.random_u64()
    }

    fn pause(&self, failures: u32) -> impl Future<Output = ()> + Send {
        self.bucket.pause(failures)
    }

    fn decoded(&self) -> Option<&crate::recovery::Decoded> {
        self.bucket.decoded()
    }

    fn stopping(&self) -> impl Future<Output = ()> + Send {
        self.bucket.stopping()
    }

    fn ratchet(&self) -> &formats::Ratchet {
        self.bucket.ratchet()
    }

    async fn storage_for(&self, cell: crate::layout::CellId) -> Result<u32, crate::Error> {
        self.bucket.storage_for(cell).await
    }

    async fn storage_for_once(&self, cell: crate::layout::CellId) -> Result<u32, crate::Error> {
        self.bucket.storage_for_once(cell).await
    }

    fn mirrors(&self) -> Option<&dyn crate::mirror::Here> {
        self.bucket.mirrors()
    }

    fn ephemeral_buckets(
        &self,
    ) -> Option<
        crate::bucket::BucketFuture<'_, Result<std::collections::BTreeSet<u16>, crate::Error>>,
    > {
        self.bucket.ephemeral_buckets()
    }

    fn events_object(
        &self,
    ) -> Option<crate::bucket::BucketFuture<'_, Result<Option<Object>, crate::Error>>> {
        self.bucket.events_object()
    }
}
