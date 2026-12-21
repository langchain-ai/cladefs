// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what a host does with the read evidence of the versions its cells are forks of
//! (TASK-702.2, TASK-702.3; `bucket_cell::evidence`, which says what evidence is).
//!
//! A cell opened for a guest, a fork of a version, has its version's evidence of its tenant's
//! ([`Evidence::opened`]). Its prediction, which the host reads once an interval ([`EVERY`]) for
//! all the forks of the version it opens, not for each, once it holds any recording, is fetched
//! into the host's cache as soon as it is read, as read-ahead: behind the guests' reads, from the
//! peers that own its parts first, many at once; and read from there into memory, as the guest's
//! page-ins would read it ([`prefetch`]): the host's cache is on disk, which the guest would
//! otherwise wait on a part at a time (board 6225); of a host-mounted image, whose device reads
//! around the extent cache, into the host's cache alone, as its opening says (board 16958). Its guest's boot is what the guest reads of the version in
//! its first [`RECORDED_FOR`]: every `READ`, `MAP` and fault of the version's extents the daemon
//! serves it ([`Evidence::read`]), as TASK-702.1 found a warm host's guest faults on none of what
//! its `MAP`s install; and, of an image this process mounts (a FUSE disk file's), every read of its
//! device (`cladefs_fs::OpenCellDevice`), its tree's nodes among them (board 16943). So every fork
//! of a version, ephemeral or not, a VM's or a container's, predicts from the boots of the forks of
//! the version before it, never from its own cell's, which no later fork is. Of the first fork the
//! host opens of the version in an interval, the boot is written as a recording as it grows, every
//! [`WRITTEN_EVERY`]: a container's host may be gone seconds after it served. Every boot is
//! measured against the prediction (`stats`) as it grows, every [`WRITTEN_EVERY`] too, and at the
//! window's end, or as the cell closes or drops, if that comes first, which a close waits for,
//! measured and written once more: by a task of its own on the host's bucket runtime, never in the
//! guest's way.
//!
//! A persistent disk cell's own boot, of its image's logical chunks, as its extents change under
//! them, is [`DiskEvidence`]'s, which records and predicts it the same way.

use crate::ExtentId;
use crate::bucket::HostFetcher;
use crate::open_cell::Arenas;
use crate::stats::{self, Counter};
use bucket_cell::evidence::{MOST_UNITS, Of, Prediction, Recording, UNIT, Unit};
use bucket_cell::keys::Ring;
use bucket_cell::layout::CellId;
use bucket_cell::object_bucket::ObjectBucket;
use futures::future::{BoxFuture, Shared};
use futures::{FutureExt as _, StreamExt as _};
use local_cell::upload::Forked;
use local_cell::{LocalCell, Place};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long after a cell opens what is read of it is its boot: what a VM's boot reads, as
/// TASK-702.1 measured it, and a host-mounted image's mount and its application's start, which
/// read for longer on a cold host (board 16943: Chrome on XFS, 7.5–15.5 s over R2).
pub const RECORDED_FOR: Duration = Duration::from_secs(15);

/// How often a boot written as a recording writes what it read so far, within its window: so that
/// a host gone a few seconds after the cell opened, a container destroyed once it served, leaves
/// what its boot read until then (board 16943).
pub const WRITTEN_EVERY: Duration = Duration::from_secs(1);

/// The most units of a persistent disk cell's own boot ([`DiskEvidence`]): 256 MiB of 64 KiB
/// logical chunks.
const DISK_MOST_UNITS: usize = 4096;

/// Maximum bytes of predicted disk-cell extents prefetched per cold open.
const DISK_PREFETCH_MAX_BYTES: u64 = 64 << 20;

/// Concurrency for disk-cell boot prefetch flights.
const DISK_PREFETCH_AT_ONCE: usize = 64;

/// How often a host records a fork of a version of a tenant's, and reads the tenant's evidence of
/// it again: at most once each an interval.
pub const EVERY: Duration = Duration::from_secs(600);

/// How many of a prediction's parts a fork fetches ahead at once, under the host's budget, which
/// bounds them all: TASK-702.1 modelled 16.5 s of a boot's waiting left at 32 at once, 7.4 s at
/// 64, none at 128.
const PREFETCHED_AT_ONCE: usize = 128;

/// A prediction, read once for the forks a host opens of a version in an interval: none if it
/// could not be read, which the next fork the host opens of the version reads again, as it does
/// one of no recordings.
pub type Predicted = Shared<BoxFuture<'static, Option<Arc<Prediction>>>>;

/// What the host keeps of a version's evidence of a tenant's.
#[derive(Default)]
struct Kept {
    /// When a fork here last began a recording of it.
    recorded: Option<Instant>,
    /// Its prediction, and when it was read.
    predicted: Option<(Instant, Predicted)>,
}

/// Per-host read-evidence predictions and recordings cache, owned by [`crate::Host`].
pub struct HostEvidence(Mutex<HashMap<Of, Kept>>);

impl HostEvidence {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    /// `of`'s prediction as the host keeps it: read again by `predict` if it keeps none of the
    /// interval, or one that failed or found no recordings, as a host that boots a version first
    /// does, whose first boot's recording lands seconds later (board 5337); shared while it is
    /// read, and once read of recordings. And, if `record`, whether a boot opened now is written as
    /// a recording of it: if no boot here began one in the interval, which this one then begins.
    /// What it keeps of other evidence an interval old it forgets.
    fn kept(&self, of: Of, predict: impl FnOnce() -> Predicted, record: bool) -> (Predicted, bool) {
        let now = Instant::now();
        let fresh = |at: &Instant| now.saturating_duration_since(*at) < EVERY;
        let mut host = self.0.lock().unwrap();
        host.retain(|kept, Kept { recorded, predicted }| {
            *kept == of
                || recorded.as_ref().is_some_and(fresh)
                || predicted.as_ref().is_some_and(|(at, _)| fresh(at))
        });
        let kept = host.entry(of).or_default();
        let of_recordings = |read: &Option<Arc<Prediction>>| {
            read.as_ref().is_some_and(|prediction| prediction.recordings > 0)
        };
        let reusable = |predicted: &Predicted| predicted.peek().is_none_or(of_recordings);
        let predicted = match &kept.predicted {
            Some((at, predicted)) if fresh(at) && reusable(predicted) => predicted.clone(),
            _ => {
                let predicted = predict();
                kept.predicted = Some((now, predicted.clone()));
                predicted
            }
        };
        let recorded = record
            && match kept.recorded {
                Some(at) if fresh(&at) => false,
                _ => {
                    kept.recorded = Some(now);
                    true
                }
            };
        (predicted, recorded)
    }
}

/// Forgets what `host` keeps of every version's evidence, as a host restarted has: for tests
/// of what is read and recorded once an interval.
#[cfg(any(test, feature = "testing"))]
pub fn forget_on(host: &crate::Host) {
    host.evidence.0.lock().unwrap().clear();
}

/// [`forget_on`] on the process's default host outside `madsim`.
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub fn forget() {
    forget_on(crate::Host::process());
}

/// How many versions' evidence of a tenant's `host` keeps: for tests of which cells read it.
#[cfg(any(test, feature = "testing"))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn kept_on(host: &crate::Host) -> usize {
    host.evidence.0.lock().unwrap().len()
}

/// [`kept_on`] on the process's default host outside `madsim`.
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn kept() -> usize {
    kept_on(crate::Host::process())
}

/// What a cell opened for a guest reads its extents through: what its prefetch reads them into
/// memory with, as its guest's reads would.
pub struct Reading {
    pub local: Arc<LocalCell<local_cell::HostDir>>,
    /// The arenas of physical memory its extents' pages are of.
    pub arenas: Arenas,
    /// What reads its extents' data from the bucket, and fetches it ahead.
    pub fetcher: Arc<HostFetcher>,
}

/// What a cell opened for a guest, a fork of a version, has of its version's evidence: a VM's,
/// whose daemon serves its guest's reads, and a host-mounted image's, whose device reads it
/// (`cladefs_fs::OpenCellDevice`, a FUSE disk file's), alike (board 16943).
pub struct Evidence {
    #[cfg(test)]
    predicted: Predicted,
    #[cfg(test)]
    recorded: bool,
    /// The version its cell is a fork of, and its keys: for tests of its recordings.
    #[cfg(any(test, feature = "testing"))]
    forked: Forked,
    boot: Arc<Boot>,
    /// What ends the boot, measures it and writes it.
    ending: Ending,
    /// What fetches the prediction ahead of the guest, done, and what stops it as the cell goes.
    prefetching: (Shared<BoxFuture<'static, ()>>, futures::future::AbortHandle),
}

impl Evidence {
    /// The evidence of the cell of `own`, `forked`'s fork, its cell kept in `bucket`, read as
    /// `reading` says, opened now: its version's prediction, read now if the host read none of
    /// recordings in the interval, and read ahead, as far as `how` says; and its guest's boot,
    /// recorded if no fork here began a recording of the version in the interval.
    pub fn opened_on(
        host_ctx: &Arc<crate::Host>,
        forked: Forked,
        own: CellId,
        bucket: Arc<ObjectBucket>,
        reading: Reading,
        how: Ahead,
    ) -> Self {
        #[cfg(any(test, feature = "testing"))]
        let kept = forked.clone();
        let Forked { origin, ring } = forked;
        let of = Of { origin, tenant: own.tenant };
        let runtime = reading.fetcher.runtime().clone();
        let predict = || predict(&runtime, bucket.clone(), of, ring.clone());
        let (predicted, recorded) = host_ctx.evidence.kept(of, predict, true);
        let (prefetch, stop_prefetching) =
            futures::future::abortable(prefetch(predicted.clone(), reading, how));
        let prefetched = runtime.spawn(prefetch).map(drop).boxed().shared();
        let boot = Arc::new(Boot::new(of, own.id, MOST_UNITS));
        let writing = recorded.then(|| Writing::new(bucket, ring, of));
        let ending = Ending::spawn(&runtime, boot.clone(), predicted.clone(), writing);
        Self {
            #[cfg(test)]
            predicted,
            #[cfg(test)]
            recorded,
            #[cfg(any(test, feature = "testing"))]
            forked: kept,
            boot,
            ending,
            prefetching: (prefetched, stop_prefetching),
        }
    }

    /// The prediction of what the fork will read of its version.
    #[cfg(test)]
    pub fn predicted(&self) -> Predicted {
        self.predicted.clone()
    }

    /// Whether its boot is written as a recording of its version's.
    #[cfg(test)]
    pub fn recorded(&self) -> bool {
        self.recorded
    }

    /// The version its cell is a fork of, and its keys, an ephemeral cell's too, which has no
    /// uploader to say them: for the daemon's tests of its recordings.
    #[cfg(any(test, feature = "testing"))]
    pub fn forked(&self) -> &Forked {
        &self.forked
    }

    /// Its prefetch, done: all it predicted read ahead, or stopped: for the daemon's tests.
    #[cfg(any(test, feature = "testing"))]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn prefetched(&self) -> Shared<BoxFuture<'static, ()>> {
        self.prefetching.0.clone()
    }

    /// Whether it takes what the guest reads now into its boot: within its window.
    pub fn records(&self) -> bool {
        self.boot.within(Instant::now())
    }

    /// Takes the guest's read of `len` bytes at `offset` in `extent`, begun at `began`, into its
    /// boot: of the version's extents alone, within the window.
    pub fn read(&self, extent: ExtentId, offset: u64, len: u64, began: Instant) {
        self.boot.read(extent, offset, len, began);
    }

    /// Ends its boot, if it is not over yet, and waits for it to be measured and written: as its
    /// cell closes. Dropped, it has it ended behind it, waiting for nothing.
    pub async fn close(self) {
        self.ending.close().await;
    }
}

impl Drop for Evidence {
    fn drop(&mut self) {
        self.prefetching.1.abort();
    }
}

/// `of`'s prediction, read on `runtime` from `bucket`, at once, under `ring`: shared by the forks
/// of its version the host opens in the interval.
fn predict(
    runtime: &tokio::runtime::Handle,
    bucket: Arc<ObjectBucket>,
    of: Of,
    ring: Arc<Ring>,
) -> Predicted {
    let reading = runtime.spawn(async move {
        let read = bucket_cell::evidence::read(&*bucket, of, &ring.of(of.cell().id)).await;
        read.map(|read| Arc::new(Prediction::of(&read.recordings)))
    });
    // Unread, or its task stopped: no prediction, which only reads ahead; reads go on without it.
    reading.map(|read| read.ok().flatten()).boxed().shared()
}

/// Begins fetching what `of`'s prediction predicts into the host's part cache, as `reading`, a
/// cell at `of`'s version, reads its extents, before any fork of it opens: as `cladefsctl
/// fork-version` makes one, its child opened seconds later for its guest, whose own prefetch then
/// finds the prediction read, kept by `host_ctx` for the interval ([`EVERY`]), and its parts
/// fetched or under way, which it joins (board 16958: the transfer behind fork-version and the
/// mount, not after them). `ring`, the version's cell's keys, reads the evidence. Recorded by none:
/// the child's opening may still begin the interval's recording. Bounded by the prediction and the
/// host's fetch budget, as a fork's own; its cell let go of as it ends.
pub fn prefetch_fork_on(
    host_ctx: &Arc<crate::Host>,
    of: Of,
    bucket: Arc<ObjectBucket>,
    ring: Arc<Ring>,
    reading: Reading,
) {
    let runtime = reading.fetcher.runtime().clone();
    let predict = || predict(&runtime, bucket, of, ring);
    let (predicted, _) = host_ctx.evidence.kept(of, predict, false);
    // Its own task, which nothing waits for: what it fetches the child's prefetch joins or finds.
    drop(runtime.spawn(prefetch(predicted, reading, Ahead::Fetched)));
}

/// A named parent warms only the part cache. It has no guest arena.
/// Keep the reference until all outstanding fetches have returned.
pub(crate) fn prefetch_named(
    host: &crate::Host,
    source: Arc<crate::read_only::VersionReader>,
    tenant: u64,
    ring: Arc<Ring>,
    fetcher: Arc<HostFetcher>,
) {
    let runtime = fetcher.runtime().clone();
    let of = Of { origin: source.origin(), tenant };
    let predict = || predict(&runtime, source.source().bucket().clone(), of, ring.clone());
    let (predicted, _) = host.evidence.kept(of, predict, false);
    drop(runtime.spawn(async move {
        let Some(prediction) = predicted.await else { return };
        futures::stream::iter(prediction.units.iter().copied())
            .for_each_concurrent(PREFETCHED_AT_ONCE, |unit| {
                let (source, fetcher, ring) = (&source, &fetcher, &ring);
                async move {
                    if ring.is_revoked() {
                        return;
                    }
                    let Some(location) = source.source().state().extents.get(&unit.extent) else {
                        return;
                    };
                    let Some(offset) = unit.byte_offset() else { return };
                    match fetcher.fetch_ahead(unit.extent, location, offset, UNIT).await {
                        Ok(n) => stats::add(Counter::Prefetches, n),
                        Err(err) => log::debug!("cladefs: prefetching {:?}: {err}", unit.extent),
                    }
                }
            })
            .await;
    }));
}

/// What `host_ctx` keeps of `of`'s prediction, if anything: for tests of what reads it, and when.
#[cfg(any(test, feature = "testing"))]
pub fn predicted_on(host_ctx: &crate::Host, of: Of) -> Option<Predicted> {
    let host = host_ctx.evidence.0.lock().unwrap();
    host.get(&of).and_then(|kept| kept.predicted.as_ref()).map(|(_, predicted)| predicted.clone())
}

/// How far what a fork's prediction predicts is read ahead of its guest ([`ahead`]), as what reads
/// the cell says as it opens it (`crate::open_cell::Opening::reading_around_cache`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ahead {
    /// Fetched into the host's part cache, and read from there into memory, the extent cache, as
    /// the guest's page-ins would: a VM's guest, which reads through the extent cache.
    PagedIn,
    /// Fetched into the host's part cache alone: of a device this process mounts a filesystem on,
    /// which reads around the extent cache, from the part cache, its kernel caching what it reads
    /// (`OpenCell::read_uncached`, board 8260); what the extent cache held of it none of its reads
    /// would read (board 16958: 440 MiB of a container's boot read into memory for nothing).
    Fetched,
}

/// Reads what `predicted` predicts the guest of a fork of its version reads ahead of it, once it
/// is read, as `reading` says, as far as `how` says, in its order, [`PREFETCHED_AT_ONCE`] units at
/// once: of the extents the fork's cell holds whose data is in the bucket, the parts fetched into
/// the host's cache behind the guests' reads, and read from there into memory ([`ahead`]). Nothing
/// without a host's cache, which would have it read into memory at the guest's priority. Bounded by
/// the prediction, which is what the tenant's newest boots read of the version in their windows,
/// and by the host's fetch budget, under which it goes behind the reads waiting.
async fn prefetch(predicted: Predicted, reading: Reading, how: Ahead) {
    let Some(prediction) = predicted.await else { return };
    if !reading.fetcher.keeps_parts() {
        return;
    }
    let units = futures::stream::iter(prediction.units.iter().copied());
    let read = units.map(|unit| ahead(&reading, unit, how)).buffer_unordered(PREFETCHED_AT_ONCE);
    let [fetched, paged_in] = (read.fold([0, 0], |[all, ins], [fetched, paged_in]| {
        std::future::ready([all + fetched, ins + paged_in])
    }))
    .await;
    let predicted = prediction.units.len();
    log::debug!(
        "cladefs: of {predicted} units predicted, {fetched} parts fetched, {paged_in} read in"
    );
}

/// Reads `unit` ahead of the guest as `reading` says, if the fork's cell holds its extent sealed,
/// its data in the bucket: its parts fetched into the host's cache, joining their fetches if under
/// way, and, if `how` says, read into memory from there, as a page-in of the guest's would. How
/// many parts it fetched itself, and read in.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
async fn ahead(reading: &Reading, unit: Unit, how: Ahead) -> [u64; 2] {
    let Reading { local, arenas, fetcher } = reading;
    let Ok(Some(Place::Bucket(location))) = local.place(unit.extent) else { return [0, 0] };
    let Ok(Some((len, false))) = local.extent(unit.extent) else { return [0, 0] };
    let Some(offset) = unit.byte_offset() else {
        log::debug!(
            "cladefs: skipping overflowing read evidence unit {:?} mib {}",
            unit.extent,
            unit.mib
        );
        return [0, 0];
    };
    let fetched = match fetcher.fetch_ahead(unit.extent, &location, offset, UNIT).await {
        Ok(fetched) => fetched,
        Err(err) => {
            log::debug!("cladefs: fetching {:?} at {offset} ahead: {err}", unit.extent);
            return [0, 0];
        }
    };
    stats::add(Counter::Prefetches, fetched);
    if let Ahead::Fetched = how {
        return [fetched, 0];
    }
    // Recheck after `fetch_ahead().await`: the guest may have freed this inherited extent while
    // parts were fetching, so avoid re-inserting a retired `CachedExtent` with a holder that no
    // longer holds it (board 19043).
    if !matches!(local.extent(unit.extent), Ok(Some((_, false)))) {
        return [fetched, 0];
    }
    let paged_in = match arenas.cached(local, fetcher.clone(), unit.extent, len).await {
        Ok(cached) => cached.read_ahead(offset, UNIT).await,
        Err(errno) => {
            log::debug!("cladefs: reading {:?} at {offset} ahead: {errno:?}", unit.extent);
            0
        }
    };
    stats::add(Counter::PrefetchPageIns, paged_in);
    [fetched, paged_in]
}

/// Where a boot is written as a recording of its evidence's, and what of it was written.
struct Writing {
    bucket: Arc<ObjectBucket>,
    ring: Arc<Ring>,
    recording: Recording,
    /// How many units it wrote last.
    written: usize,
}

impl Writing {
    fn new(bucket: Arc<ObjectBucket>, ring: Arc<Ring>, of: Of) -> Self {
        let recording = Recording::new(&*bucket, of);
        Self { bucket, ring, recording, written: 0 }
    }

    /// Writes `units`, all its boot read so far, unless it wrote as many already (the first read
    /// of a unit it wrote may only move earlier): under the evidence's cell's newest DEK the cell
    /// holds. Whether it writes again: not once a write failed, as a recording is never retried.
    async fn write(&mut self, of: Of, units: &[Unit]) -> bool {
        if units.len() <= self.written {
            return true;
        }
        let cell = of.cell();
        let Some(encrypting) = self.ring.encrypting_as(cell.id) else {
            log::warn!("cladefs: writing the read evidence of {cell}: its cell holds no key of it");
            return false;
        };
        match self.recording.write(&*self.bucket, units, encrypting).await {
            Ok(()) => {
                let key = self.recording.key();
                log::debug!("cladefs: read evidence written at {key}: {} units", units.len());
                self.written = units.len();
                true
            }
            Err(err) => {
                log::warn!("cladefs: writing the read evidence of {cell}: {err}");
                false
            }
        }
    }
}

/// What ends a boot at its window's end, or once told to, measures it and writes it, if it is
/// written: as it grows, every [`WRITTEN_EVERY`], and once more as it ends. By a task of its own on
/// the host's bucket runtime, never in the reader's way.
struct Ending {
    /// What tells it to end the boot now, by going.
    stop: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Ending {
    /// Ends `boot` on `runtime`: measured against `predicted`, the prediction it has then, if
    /// any; and written as `writing` says, if given.
    fn spawn(
        runtime: &tokio::runtime::Handle,
        boot: Arc<Boot>,
        predicted: Predicted,
        writing: Option<Writing>,
    ) -> Self {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = runtime.spawn(boot.run(stopped, predicted, writing));
        Self { stop: Mutex::new(Some(stop)), task: Mutex::new(Some(task)) }
    }

    /// Has its boot ended now, if it is not over, waiting for nothing.
    fn finish(&self) {
        drop(self.stop.lock().unwrap().take());
    }

    /// Ends its boot, if it is not over, and waits for it to be measured and written.
    async fn close(&self) {
        self.finish();
        let task = self.task.lock().unwrap().take();
        if let Some(task) = task
            && let Err(err) = task.await
        {
            log::warn!("cladefs: ending a boot: {err}");
        }
    }
}

/// What was read of a cell in its first [`RECORDED_FOR`], of what its evidence is of, in units:
/// of a fork, its version's extents' MiBs ([`Boot::read`]); of a persistent disk cell, its image's
/// 64 KiB chunks ([`Boot::read_logical`]), as its own extents change under them.
struct Boot {
    of: Of,
    /// The fork's own cell, whose extents are none of its version's.
    own: u64,
    /// The most units it takes.
    most: usize,
    opened: Instant,
    /// Each unit read, and when first, in milliseconds after the opening.
    units: Mutex<HashMap<(ExtentId, u64), u32>>,
    /// Whether it is over, and takes no more reads.
    ended: AtomicBool,
}

impl Boot {
    fn new(of: Of, own: u64, most: usize) -> Self {
        let (opened, units, ended) = (Instant::now(), Mutex::default(), AtomicBool::new(false));
        Self { of, own, most, opened, units, ended }
    }

    /// Whether it takes what was read at `at`: within its window, and not over.
    fn within(&self, at: Instant) -> bool {
        !self.ended.load(Ordering::Relaxed)
            && at.saturating_duration_since(self.opened) <= RECORDED_FOR
    }

    /// Takes a read of `len` bytes at `offset` in `extent`, begun at `began`: each unit of the
    /// version's it covers, first read then, if not before, within the window.
    fn read(&self, extent: ExtentId, offset: u64, len: u64, began: Instant) {
        if extent.cell == self.own || len == 0 {
            return;
        }
        let first = offset / UNIT;
        let last = offset.saturating_add(len - 1) / UNIT;
        self.take_range(
            first,
            last,
            |mib| (extent, mib),
            |&(e, mib)| e == extent && (first..=last).contains(&mib),
            began,
        );
    }

    /// Takes a read of `len` bytes at `offset` of a disk cell's image, begun at `began`: each
    /// 64 KiB chunk it covers ([`bucket_cell::evidence::DISK_CHUNK`]), as the unit of extent
    /// `(0, chunk)`, MiB 0, which no cell's extent is.
    fn read_logical(&self, offset: u64, len: u64, began: Instant) {
        if len == 0 {
            return;
        }
        let chunk = bucket_cell::evidence::DISK_CHUNK;
        let first = offset / chunk;
        let last = offset.saturating_add(len - 1) / chunk;
        self.take_range(
            first,
            last,
            |sequence| (ExtentId { cell: 0, sequence }, 0),
            |&(e, mib)| e.cell == 0 && mib == 0 && (first..=last).contains(&e.sequence),
            began,
        );
    }

    /// Takes the contiguous range `first..=last` of units in `O(self.most)` worst-case time even
    /// for huge `len` values (e.g. `u64::MAX`), without spinning once `self.most` units are filled.
    fn take_range(
        &self,
        first: u64,
        last: u64,
        make: impl Fn(u64) -> (ExtentId, u64),
        contains: impl Fn(&(ExtentId, u64)) -> bool,
        began: Instant,
    ) {
        if !self.within(began) {
            return;
        }
        let at = began.saturating_duration_since(self.opened).as_millis();
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        let mut taken = self.units.lock().unwrap();
        let span = last.saturating_sub(first);
        if span <= self.most as u64 {
            for idx in first..=last {
                let unit = make(idx);
                let room = taken.len() < self.most;
                match taken.get_mut(&unit) {
                    Some(ts) => *ts = (*ts).min(at),
                    None if room => drop(taken.insert(unit, at)),
                    None => {}
                }
            }
            return;
        }
        // Range wider than `self.most`: update any already-recorded units in O(self.most), then
        // insert only until the cap `self.most` is reached.
        for (unit, ts) in taken.iter_mut() {
            if contains(unit) {
                *ts = (*ts).min(at);
            }
        }
        if taken.len() >= self.most {
            return;
        }
        for idx in first..=last {
            if taken.len() >= self.most {
                break;
            }
            taken.entry(make(idx)).or_insert(at);
        }
    }

    /// The units it took, in the order they were first read.
    fn units(&self) -> Vec<Unit> {
        let taken = self.units.lock().unwrap();
        let mut units: Vec<Unit> =
            taken.iter().map(|(&(extent, mib), &first)| Unit { extent, mib, first }).collect();
        drop(taken);
        units.sort_by_key(|unit| (unit.first, unit.extent, unit.mib));
        units
    }

    /// Ends it at the window's end, or once `stopped` goes, by its ending task alone: measured
    /// against `predicted`, once read, and written as `writing` says, if given, every
    /// [`WRITTEN_EVERY`] it took more; then measured against the prediction its cell has then, if
    /// any, and written once more.
    async fn run(
        self: Arc<Self>,
        mut stopped: tokio::sync::oneshot::Receiver<()>,
        predicted: Predicted,
        mut writing: Option<Writing>,
    ) {
        let ends = tokio::time::Instant::now() + RECORDED_FOR;
        let mut counted = Counted::default();
        loop {
            let now = tokio::time::Instant::now();
            let next = (now + WRITTEN_EVERY).min(ends);
            // Told to end, by its sender's going. A timeout, not `timeout_at`, which madsim lacks.
            let waited = tokio::time::timeout(next.saturating_duration_since(now), &mut stopped);
            if waited.await.is_ok() || next >= ends {
                break;
            }
            let units = self.units();
            counted.grown(predicted.peek(), &units);
            if let Some(written) = writing.as_mut()
                && !written.write(self.of, &units).await
            {
                writing = None;
            }
        }
        self.ended.store(true, Ordering::Relaxed);
        let units = self.units();
        self.units.lock().unwrap().clear();
        counted.end(predicted.peek().cloned().flatten().as_deref(), &units);
        if let Some(mut writing) = writing {
            writing.write(self.of, &units).await;
        }
    }
}

/// What of a boot's measure the host's counters hold so far ([`measured`]): counted as the boot
/// grows, every [`WRITTEN_EVERY`], once its prediction is read, as a container's host may be gone
/// before its window ends (board 16958), its prediction's units among it (board 16968); what was
/// predicted and not read only as it ends, when it is known.
#[derive(Default)]
struct Counted {
    /// Whether its prediction's units are counted.
    predicted: bool,
    hits: u64,
    unpredicted: u64,
}

impl Counted {
    /// Counts what of `read`, the boot's units so far, `predicted` predicted and did not, if its
    /// prediction is read: of no recordings, or unread, none was predicted.
    fn grown(&mut self, predicted: Option<&Option<Arc<Prediction>>>, read: &[Unit]) {
        if let Some(predicted) = predicted {
            self.predicts(predicted.as_deref());
            let [hits, _, unpredicted] = measured(predicted.as_deref(), read);
            self.add(hits, unpredicted);
        }
    }

    /// Counts the rest of the measure of the boot that read `read`, against `predicted`, the
    /// prediction it has as it ends, if any.
    fn end(&mut self, predicted: Option<&Prediction>, read: &[Unit]) {
        self.predicts(predicted);
        let [hits, unread, unpredicted] = measured(predicted, read);
        self.add(hits, unpredicted);
        stats::add(Counter::PredictedUnread, unread);
    }

    /// Counts the units of `predicted`, its prediction once read, if not counted yet.
    fn predicts(&mut self, predicted: Option<&Prediction>) {
        if let Some(prediction) = predicted
            && !std::mem::replace(&mut self.predicted, true)
        {
            stats::add(Counter::PredictedUnits, prediction.units.len() as u64);
        }
    }

    /// Counts up to `hits` and `unpredicted`, which only grow as a boot reads more of its units.
    fn add(&mut self, hits: u64, unpredicted: u64) {
        stats::add(Counter::PredictedRead, hits.saturating_sub(self.hits));
        stats::add(Counter::ReadUnpredicted, unpredicted.saturating_sub(self.unpredicted));
        self.hits = self.hits.max(hits);
        self.unpredicted = self.unpredicted.max(unpredicted);
    }
}

/// How well `predicted`, if a prediction was read, predicted `read`, a boot's units: how many of
/// them were predicted and read, predicted and unread, and read unpredicted (TASK-702.3).
fn measured(predicted: Option<&Prediction>, read: &[Unit]) -> [u64; 3] {
    let predicted: HashSet<(ExtentId, u64)> = (predicted.iter())
        .flat_map(|predicted| &predicted.units)
        .map(|unit| (unit.extent, unit.mib))
        .collect();
    let hits = read.iter().filter(|unit| predicted.contains(&(unit.extent, unit.mib))).count();
    [hits, predicted.len() - hits, read.len() - hits].map(|count| count as u64)
}

/// Starts (or reuses a fresh in-flight/completed) prediction read for a live disk cell's own boot
/// read-evidence (`Of::for_cell(cell)`), caching it in `host_ctx.evidence` for [`EVERY`] so
/// `take_disk_cell_open` can start the bucket `LIST` + `GET` before `fuse::open_disk` runs.
pub fn start_cell_prediction(
    host_ctx: &Arc<crate::Host>,
    cell: CellId,
    bucket: Arc<ObjectBucket>,
    ring: Arc<Ring>,
    runtime: &tokio::runtime::Handle,
) -> Predicted {
    let of = Of::for_cell(cell);
    host_ctx.evidence.kept(of, || predict(runtime, bucket, of, ring), false).0
}

/// Boot read-evidence recorder and prediction handle for a persistent `Kind::Disk` cell (whose
/// backing `ExtentId`s rotate on copy-on-write overwrites while logical `BlockDevice` offsets stay
/// stable across cold wakes). A fork of a version reads and records its version's evidence besides
/// ([`Evidence`]), which every later fork of the version predicts from.
pub struct DiskEvidence {
    predicted: Predicted,
    boot: Arc<Boot>,
    ending: Ending,
}

impl DiskEvidence {
    /// Starts or reuses the cell's boot prediction and, if `may_write` and no recording ran on
    /// this host within [`EVERY`], records logical reads over the first [`RECORDED_FOR`] (or
    /// until [`Self::finish`] / drop) and writes them as one encrypted recording under
    /// `Of::for_cell(cell)`, as it grows.
    pub fn opened_on(
        host_ctx: &Arc<crate::Host>,
        cell: CellId,
        bucket: Arc<ObjectBucket>,
        ring: Arc<Ring>,
        runtime: &tokio::runtime::Handle,
        may_write: bool,
    ) -> Self {
        let of = Of::for_cell(cell);
        let predict = || predict(runtime, bucket.clone(), of, ring.clone());
        let (predicted, recorded) = host_ctx.evidence.kept(of, predict, may_write);
        let boot = Arc::new(Boot::new(of, cell.id, DISK_MOST_UNITS));
        let writing = recorded.then(|| Writing::new(bucket, ring, of));
        let ending = Ending::spawn(runtime, boot.clone(), predicted.clone(), writing);
        Self { predicted, boot, ending }
    }

    /// Future resolving to the cell's boot prediction (logical 64 KiB chunk units in boot order).
    pub fn predicted(&self) -> Predicted {
        self.predicted.clone()
    }

    /// Records a logical disk read of `len` bytes at `offset` if still inside the boot window.
    /// Zero-allocation single atomic check once the boot window ends.
    pub fn record_read(&self, offset: u64, len: u64) {
        self.boot.read_logical(offset, len, Instant::now());
    }

    /// Signals the recording window to end early (non-blocking) so the background task persists
    /// any captured boot reads before the daemon shuts down.
    pub fn finish(&self) {
        self.ending.finish();
    }

    /// Ends the recording window and awaits persistence of the recording.
    pub async fn close(&self) {
        self.ending.close().await;
    }
}

/// Prefetches resolved disk-cell `(ExtentId, byte_offset, byte_len)` runs in boot order into the
/// local disk `PartCache` (at `Priority::Ahead`) and, as far as `how` says, into `ExtentCache` RAM
/// (`read_ahead`): not for a device whose reads go around the extent cache ([`Ahead::Fetched`],
/// board 16978). Bounded by [`DISK_PREFETCH_MAX_BYTES`], stopping immediately once
/// `should_continue()` returns false.
pub async fn prefetch_extents(
    reading: Reading,
    extents: Vec<(ExtentId, u64, u64)>,
    how: Ahead,
    should_continue: impl Fn() -> bool + Send + Sync + 'static,
) {
    if !reading.fetcher.keeps_parts() || extents.is_empty() || !should_continue() {
        return;
    }
    let part_size = extent_frame::PART;
    let mut seen_parts: HashSet<(ExtentId, u64)> = HashSet::new();
    let mut budget = DISK_PREFETCH_MAX_BYTES;
    let mut work: Vec<(ExtentId, bucket_cell::layout::Location, u64, u64, u64)> = Vec::new();
    for (extent, offset, len) in extents {
        if len == 0 || budget == 0 {
            break;
        }
        let Ok(Some(Place::Bucket(location))) = reading.local.place(extent) else { continue };
        let Ok(Some((ext_len, false))) = reading.local.extent(extent) else { continue };
        let clamped_end = offset.saturating_add(len).min(ext_len);
        if offset >= clamped_end {
            continue;
        }
        let first_part = offset / part_size;
        let last_part = (clamped_end - 1) / part_size;
        for part in first_part..=last_part {
            if !seen_parts.insert((extent, part)) {
                continue;
            }
            let part_off = part.saturating_mul(part_size);
            let part_len = part_size.min(ext_len.saturating_sub(part_off));
            if part_len == 0 {
                continue;
            }
            if part_len > budget {
                budget = 0;
                break;
            }
            budget -= part_len;
            work.push((extent, location.clone(), ext_len, part_off, part_len));
        }
    }
    if work.is_empty() {
        return;
    }
    let reading = Arc::new(reading);
    let should_continue = Arc::new(should_continue);
    let mut stream = futures::stream::iter(work)
        .map(|(extent, location, ext_len, part_off, part_len)| {
            let reading = Arc::clone(&reading);
            let should_continue = Arc::clone(&should_continue);
            async move {
                if !should_continue() {
                    return [0u64, 0u64];
                }
                let fetched = match reading
                    .fetcher
                    .fetch_ahead(extent, &location, part_off, part_len)
                    .await
                {
                    Ok(n) => n,
                    Err(err) => {
                        log::debug!("cladefs: disk prefetch {extent:?} at {part_off}: {err}");
                        return [0, 0];
                    }
                };
                stats::add(Counter::Prefetches, fetched);
                if !should_continue() || how == Ahead::Fetched {
                    return [fetched, 0];
                }
                if !matches!(reading.local.extent(extent), Ok(Some((_, false)))) {
                    return [fetched, 0];
                }
                let paged_in = match reading
                    .arenas
                    .cached(&reading.local, reading.fetcher.clone(), extent, ext_len)
                    .await
                {
                    Ok(cached) => cached.read_ahead(part_off, part_len).await,
                    Err(errno) => {
                        log::debug!(
                            "cladefs: disk prefetch read_ahead {extent:?} at {part_off}: {errno:?}"
                        );
                        0
                    }
                };
                stats::add(Counter::PrefetchPageIns, paged_in);
                [fetched, paged_in]
            }
        })
        .buffer_unordered(DISK_PREFETCH_AT_ONCE);
    let (mut total_fetched, mut total_paged_in) = (0u64, 0u64);
    while let Some([f, p]) = stream.next().await {
        total_fetched += f;
        total_paged_in += p;
        if !should_continue() {
            break;
        }
    }
    log::debug!(
        "cladefs: disk boot prefetch done: {total_fetched} parts fetched, {total_paged_in} paged in"
    );
}

/// Pure-Rust boot-recording and prediction-measurement helpers exposed for integration fuzz tests.
#[doc(hidden)]
pub mod fuzz_hooks {
    use super::*;

    pub fn exercise_boot_and_measure(
        own: u64,
        most: usize,
        reads: &[(ExtentId, u64, u64)],
        logical_reads: &[(u64, u64)],
        recordings: &[Vec<Unit>],
    ) -> [u64; 3] {
        let of = Of {
            origin: bucket_cell::layout::Origin {
                parent: CellId { tenant: 0, id: 1 },
                at: 1,
                epoch: 0,
            },
            tenant: 0,
        };
        let boot = Boot::new(of, own, most.min(MOST_UNITS));
        let now = Instant::now();
        for &(extent, off, len) in reads {
            boot.read(extent, off, len, now);
        }
        for &(off, len) in logical_reads {
            boot.read_logical(off, len, now);
        }
        let units = boot.units();
        let prediction = Prediction::of(recordings);
        measured(Some(&prediction), &units)
    }
}
