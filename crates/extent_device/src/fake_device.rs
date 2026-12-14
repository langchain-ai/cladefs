// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-memory extent-store [`FakeDevice`] for tests (backlog doc-4): holds extents by ID, each as
//! long as its furthest write, written once (until the next barrier seals them) and only by their
//! cell, frees them, and simulates a crash by undoing everything since the last barrier (writes
//! and frees). It can record such crashes at random barriers (`Crashes`), and count the round
//! trips its reads would take to a store answering from afar (`RoundTrips`). Unless told to be
//! calm (`FakeDevice::calm`), it is as awkward as a store (`Awkward`): its numbers start large
//! and its floor jumps, and its requests take turns of the executor to answer, in no order but
//! what barriers keep.

use crate::Mutex;
use crate::buffer::{BufferFuture, BufferRef, MutableBufferRef, TransferBudget};
use crate::{Device, DeviceHolder, ExtentId, NoExtent, OpenExtents, OtherCell, SealedExtent};
use crate::{WriteFlags, WriteOptions};
use anyhow::{Error, ensure};
use async_trait::async_trait;
use futures::future::BoxFuture;
use rand::rngs::StdRng;
use rand::{RngExt as _, SeedableRng as _};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;

pub enum Op {
    Read,
    Write,
    Flush,
    Free,
    /// cladefs: the barrier after a write with `POST_BARRIER`, which a flush would otherwise be.
    PostBarrier,
}

/// The cell of a fake device's extents, unless it is given another.
pub const DEFAULT_CELL: u64 = 1;

#[derive(Debug, Default, Clone)]
struct Inner {
    /// The extents, by ID, each as long as its furthest write.
    extents: HashMap<ExtentId, Vec<u8>>,
    /// The bytes the extents hold.
    stored: u64,
    /// One more than the highest sequence number written in the device's cell.
    next_sequence: u64,
    /// The extents written since the last barrier, which are open: the others are sealed.
    open: HashSet<ExtentId>,
    /// cladefs: those that were open as the seal in flight began (`Awkward::seal`): the seal's own
    /// write may yet write them, and no one may take them for open.
    sealing: HashSet<ExtentId>,
    /// The root.
    root: Vec<u8>,
    /// What happened since the last barrier, which a simulated crash may undo.
    since_barrier: Vec<Change>,
}

#[derive(Debug, Clone)]
enum Change {
    /// A block written at `offset` in `extent`.
    Write { extent: ExtentId, offset: usize },
    /// `extent` freed, with what it held.
    Free { extent: ExtentId, data: Vec<u8> },
}

impl Inner {
    fn barrier(&mut self) {
        self.open.clear();
        self.sealing.clear();
        self.since_barrier.clear();
    }

    fn free(&mut self, extent: ExtentId) {
        if let Some(data) = self.extents.remove(&extent) {
            self.open.remove(&extent);
            self.sealing.remove(&extent);
            self.stored -= data.len() as u64;
            self.since_barrier.push(Change::Free { extent, data });
        }
    }

    /// Undoes each write of a block and each free since the last barrier, or not, at random: a
    /// block undone holds garbage, and an extent whose free is undone holds what it did. Returns
    /// what it undid.
    fn discard_random(&mut self, rng: &mut impl rand::Rng, block_size: usize) -> Vec<String> {
        let mut discarded = Vec::new();
        for change in std::mem::take(&mut self.since_barrier) {
            if rng.random::<bool>() {
                discarded.extend(self.undo(change, block_size));
            }
        }
        discarded
    }

    /// cladefs: undoes every write and free since the last barrier (board 7537): what a crash loses
    /// on an atomic-commit device (`local_cell`), where uncommitted writes never survive a crash.
    fn discard_all(&mut self, block_size: usize) -> Vec<String> {
        let mut discarded = Vec::new();
        for change in std::mem::take(&mut self.since_barrier) {
            discarded.extend(self.undo(change, block_size));
        }
        discarded
    }

    /// Undoes `change`, saying so if there was anything to undo.
    fn undo(&mut self, change: Change, block_size: usize) -> Option<String> {
        match change {
            Change::Write { extent, offset } => {
                let data = self.extents.get_mut(&extent)?;
                data[offset..offset + block_size].fill(0xaf);
                Some(format!("write of {extent:?} at {offset}"))
            }
            Change::Free { extent, data } => {
                if self.extents.contains_key(&extent) {
                    return None;
                }
                self.stored += data.len() as u64;
                self.extents.insert(extent, data);
                Some(format!("free of {extent:?}"))
            }
        }
    }

    /// cladefs: the changes since the last barrier that a crash loses together or not at all: a free,
    /// or the writes to an extent: of those, by their indices in `since_barrier`.
    fn lost_together(&self) -> Vec<Vec<usize>> {
        let mut together = Vec::new();
        let mut written = HashMap::new();
        for (index, change) in self.since_barrier.iter().enumerate() {
            match change {
                Change::Write { extent, .. } => {
                    let group = *written.entry(*extent).or_insert_with(|| {
                        together.push(Vec::new());
                        together.len() - 1
                    });
                    together[group].push(index);
                }
                Change::Free { .. } => together.push(vec![index]),
            }
        }
        together
    }

    /// cladefs: undoes the changes at `lost` since the last barrier.
    fn undo_lost(&mut self, lost: &[usize], block_size: usize) {
        let changes = std::mem::take(&mut self.since_barrier);
        let mut lost = lost.iter().copied().peekable();
        for (index, change) in changes.into_iter().enumerate() {
            if lost.next_if_eq(&index).is_some() {
                self.undo(change, block_size);
            }
        }
    }
}

/// Crashes of a device, recorded at random barriers once marked (`Crashes::mark`): each is what the
/// device would hold had it crashed just before the barrier, which is any of what happened since
/// the barrier before (`FakeDevice::discard_random_since_last_flush`). Or every crash, up to a bound
/// (`Crashes::every`), as ALICE and CrashMonkey have it.
pub struct Crashes(Mutex<CrashesInner>);

struct CrashesInner {
    rng: StdRng,
    /// What's recorded at a barrier.
    recording: Recording,
    /// The mark that crashes recorded from now on carry, if any are recorded.
    mark: Option<u64>,
    /// cladefs: whether the next barrier is recorded both ways (`Crashes::last`).
    last: bool,
    recorded: Vec<Crash>,
    /// cladefs: what `recording` got to.
    counts: CrashCounts,
}

enum Recording {
    /// A crash at one barrier in `one_in`, on average.
    Random { one_in: u32 },
    /// Every crash at each barrier: every subset, where a barrier has at most `most` things to lose
    /// (`Inner::lost_together`), and otherwise losing nothing, all, each alone, or all but each.
    Every { most: usize },
}

/// cladefs: what `Crashes::every` went through, which its bound is honest about.
#[derive(Clone, Copy, Debug, Default)]
pub struct CrashCounts {
    /// The barrier with anything to lose.
    pub barriers: u64,
    /// The crashes recorded.
    pub crashes: u64,
    /// The barriers with more to lose than every subset of it was tried for.
    pub beyond_the_bound: u64,
}

struct Crash {
    mark: u64,
    /// What the device held. Those of a barrier share it.
    inner: Arc<Inner>,
    /// The changes since the last barrier, by index, that this crash loses, if `inner` still holds
    /// them.
    lost: Vec<usize>,
    capacity: u64,
    block_size: u32,
    cell: u64,
    /// cladefs: the seed of the device that recovers, if it is awkward, and the floor before.
    awkward: Option<(u64, u64)>,
    /// cladefs: whether the recovered device keeps atomic-commit semantics (board 7537).
    atomic_commits: bool,
    /// cladefs: shared PRE_BARRIER counter across original and recovered devices (board 7537).
    pre_barriers: Arc<AtomicU64>,
    /// cladefs: active storage format ratchet version at the moment of the crash (review 452
    /// #2890).
    storage_version: u32,
}

impl Crash {
    /// The device that recovered from this crash, what it held sealed.
    fn recovered(self) -> (u64, FakeDevice) {
        let mut inner = Arc::unwrap_or_clone(self.inner);
        inner.undo_lost(&self.lost, self.block_size as usize);
        inner.barrier();
        let mut device =
            FakeDevice::with_inner(inner, self.capacity, self.block_size).with_cell(self.cell);
        device.atomic_commits = self.atomic_commits;
        device.pre_barriers = self.pre_barriers;
        device.set_storage_version(self.storage_version);
        let device = match self.awkward {
            Some((seed, floor)) => device.recovered_awkward(seed, floor),
            None => device,
        };
        (self.mark, device)
    }
}

/// Every way to lose some of `together`: all of them, if there are at most `most`.
fn ways_to_lose(together: &[Vec<usize>], most: usize) -> Vec<Vec<usize>> {
    let chosen = |chosen: &mut dyn FnMut(usize) -> bool| {
        let groups = together.iter().enumerate().filter(|(index, _)| chosen(*index));
        let mut lost: Vec<usize> = groups.flat_map(|(_, group)| group).copied().collect();
        lost.sort_unstable();
        lost
    };
    let count = together.len();
    if count <= most {
        return (0..1u64 << count)
            .map(|mask| chosen(&mut |index| mask >> index & 1 == 1))
            .collect();
    }
    let alone = (0..count).map(|one| chosen(&mut |index| index == one));
    let but = (0..count).map(|one| chosen(&mut |index| index != one));
    let ends = [chosen(&mut |_| false), chosen(&mut |_| true)];
    ends.into_iter().chain(alone).chain(but).collect()
}

impl Crashes {
    fn with(seed: u64, recording: Recording) -> Arc<Self> {
        Arc::new(Self(Mutex::new(CrashesInner {
            rng: StdRng::seed_from_u64(seed),
            recording,
            mark: None,
            last: false,
            recorded: Vec::new(),
            counts: CrashCounts::default(),
        })))
    }

    /// Crashes recorded at one barrier in `one_in`, chosen, as is what each crash undoes, by an RNG
    /// seeded with `seed`.
    pub fn new(seed: u64, one_in: u32) -> Arc<Self> {
        Self::with(seed, Recording::Random { one_in })
    }

    /// cladefs: every crash at every barrier: every subset of what a crash may lose there, where that
    /// is at most `most` things, a free or an extent's writes each; and otherwise losing nothing,
    /// all, each alone, or all but each, which the counts say of how many barriers (`counts`). What
    /// recovers from each follows `seed`, if it is awkward.
    pub fn every(seed: u64, most: usize) -> Arc<Self> {
        Self::with(seed, Recording::Every { most })
    }

    /// Crashes recorded from now on carry `mark`, which tells a test what had happened before them:
    /// a crash carries the latest mark set before the barrier it was recorded at.
    pub fn mark(&self, mark: u64) {
        self.0.lock().mark = Some(mark);
    }

    /// Crashes stop being recorded, until the next mark.
    pub fn stop(&self) {
        self.0.lock().mark = None;
    }

    /// cladefs: the next barrier records a crash whatever else it would, and one that loses nothing:
    /// for a test that wants what a device holds, at last, as a crash leaves it, and as it stands.
    pub fn last(&self) {
        self.0.lock().last = true;
    }

    /// cladefs: what was gone through so far.
    pub fn counts(&self) -> CrashCounts {
        self.0.lock().counts
    }

    /// The crashes recorded, in order, as devices that recovered from them, with their marks: which
    /// may record crashes of their own (`FakeDevice::record_crashes`). Each is made as it is asked
    /// for, as a sequence may have thousands.
    pub fn take(&self) -> impl Iterator<Item = (u64, FakeDevice)> + use<> {
        std::mem::take(&mut self.0.lock().recorded).into_iter().map(Crash::recovered)
    }

    /// At random, or always, records `device` crashing before a barrier, as it holds `inner`.
    fn record(&self, device: &FakeDevice, inner: &Inner) {
        let mut guard = self.0.lock();
        let crashes = &mut *guard;
        let Some(mark) = crashes.mark else { return };
        let last = std::mem::take(&mut crashes.last);
        if last {
            crashes.record_crash(device, mark, Arc::new(inner.clone()), Vec::new());
        }
        match crashes.recording {
            Recording::Random { one_in } => {
                if !last && !crashes.rng.random_ratio(1, one_in) {
                    return;
                }
                let mut crashed = inner.clone();
                if device.atomic_commits {
                    if crashes.rng.random::<bool>() {
                        crashed.discard_all(device.allocator.block_size());
                    }
                } else {
                    crashed.discard_random(&mut crashes.rng, device.allocator.block_size());
                }
                crashes.record_crash(device, mark, Arc::new(crashed), Vec::new());
            }
            Recording::Every { most } => {
                let together = if device.atomic_commits {
                    if inner.since_barrier.is_empty() {
                        Vec::new()
                    } else {
                        vec![(0..inner.since_barrier.len()).collect()]
                    }
                } else {
                    inner.lost_together()
                };
                if together.is_empty() {
                    return;
                }
                crashes.counts.barriers += 1;
                crashes.counts.beyond_the_bound += (together.len() > most) as u64;
                let shared = Arc::new(inner.clone());
                for lost in ways_to_lose(&together, most) {
                    crashes.record_crash(device, mark, shared.clone(), lost);
                }
            }
        }
    }
}

impl CrashesInner {
    fn record_crash(
        &mut self,
        device: &FakeDevice,
        mark: u64,
        inner: Arc<Inner>,
        lost: Vec<usize>,
    ) {
        let awkward = (device.awkward.as_ref())
            .map(|_| (self.rng.random(), device.sequence_floor.load(Ordering::Relaxed)));
        self.counts.crashes += 1;
        self.recorded.push(Crash {
            mark,
            inner,
            lost,
            capacity: device.capacity,
            block_size: device.block_size(),
            cell: device.cell,
            awkward,
            atomic_commits: device.atomic_commits,
            pre_barriers: device.pre_barriers.clone(),
            storage_version: device.storage_version.load(Ordering::Acquire),
        });
    }
}

/// Waits for a turn of the executor, whatever else it has to do.
async fn turn() {
    let mut turned = false;
    std::future::poll_fn(|cx| {
        if std::mem::replace(&mut turned, true) {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// cladefs: the most turns of the executor an awkward device's request takes to answer.
const MOST_TURNS: u32 = 16;

/// cladefs: a device as awkward as a store (backlog doc-4), which memory, answering at once and from
/// sequence number 0, is not: a search from 0 was tiny on it, and took a guest's allocator 2 GiB.
/// All of it follows a seed.
///
/// - A cell's numbers start large: what the cell wrote before this device, as a fork has, up to
///   its `next_sequence`, and half of cells, kept in a bucket, have a floor past that, which
///   jumps as another writer takes them over: at a crash, or a remount, of those a lease moved.
/// - Reads, writes, frees and barriers take turns of the executor to answer, at random, so that
///   those in flight together finish in any order. As a guest's driver holds them (`Seal` in
///   guest/rust/cladefs-linux/src/device.rs), a barrier waits for writes in flight and keeps others
///   out until it answers, and no one is told an extent is open from when it starts: the store
///   would have those fall on either side of it, a write's requests on both.
struct Awkward {
    rng: Mutex<StdRng>,
    /// Held by the seal in flight.
    sealing: futures::lock::Mutex<()>,
    /// Whether a seal keeps writes out.
    sealed: AtomicBool,
    /// The writes that seal nothing in flight.
    writes: AtomicUsize,
}

impl Awkward {
    fn new(seed: u64) -> Self {
        Self {
            rng: Mutex::new(StdRng::seed_from_u64(seed)),
            sealing: futures::lock::Mutex::new(()),
            sealed: AtomicBool::new(false),
            writes: AtomicUsize::new(0),
        }
    }

    /// Where `inner`'s cell, which has written nothing here, starts, and its `floor`.
    fn start(&self, inner: &mut Inner, floor: &AtomicU64) {
        let mut rng = self.rng.lock();
        inner.next_sequence = rng.random_range(1 << 20..1 << 40);
        let first_epoch = rng.random_range(1..1 << 16);
        floor.store(if rng.random() { first_epoch << EPOCH_SHIFT } else { 0 }, Ordering::Relaxed);
    }

    /// Moves a floor on, if a lease moved: a new writer's range starts past every number of the
    /// last's. A cell that has none, kept on the host alone, has no writer but the host's.
    fn take_over(&self, floor: &AtomicU64) {
        let mut rng = self.rng.lock();
        if floor.load(Ordering::Relaxed) != 0 && rng.random() {
            let epochs: u64 = rng.random_range(1..4);
            floor.fetch_add(epochs << EPOCH_SHIFT, Ordering::Relaxed);
        }
    }

    /// Takes the turns a request takes to answer: often none.
    async fn answer(&self) {
        let turns = {
            let mut rng = self.rng.lock();
            if rng.random() { rng.random_range(1..=MOST_TURNS) } else { 0 }
        };
        for _ in 0..turns {
            turn().await;
        }
    }

    /// A seal's way in: waits for another seal to end and for writes in flight, and keeps new ones
    /// out until what this returns is dropped.
    async fn seal(&self) -> Passage<'_> {
        let one = self.sealing.lock().await;
        self.sealed.store(true, Ordering::SeqCst);
        let passage = Passage { awkward: self, sealing: Some(one) };
        while self.writes.load(Ordering::SeqCst) > 0 {
            turn().await;
        }
        passage
    }

    /// A write's way in: waits for a seal to end, and holds others off until what this returns is
    /// dropped.
    async fn write(&self) -> Passage<'_> {
        loop {
            self.writes.fetch_add(1, Ordering::SeqCst);
            let passage = Passage { awkward: self, sealing: None };
            if !self.sealed.load(Ordering::SeqCst) {
                return passage;
            }
            drop(passage);
            turn().await;
        }
    }
}

/// A write, or a seal, in flight on an awkward device (`Awkward::write`, `Awkward::seal`).
struct Passage<'a> {
    awkward: &'a Awkward,
    /// The hold of a seal.
    sealing: Option<futures::lock::MutexGuard<'a, ()>>,
}

impl Drop for Passage<'_> {
    fn drop(&mut self) {
        match self.sealing {
            Some(_) => self.awkward.sealed.store(false, Ordering::SeqCst),
            None => drop(self.awkward.writes.fetch_sub(1, Ordering::SeqCst)),
        }
    }
}

/// cladefs: a store's writers' ranges are this far apart (`EPOCH_SHIFT` in crates/bucket_cell).
const EPOCH_SHIFT: u32 = 40;

/// cladefs: the seed of the next device that isn't given one: CLADEFS_DEVICE_SEED, or 0, then the next
/// for each device a process makes, so that a test run alone, as nextest runs each, sees the same
/// device, and a run with another seed other devices.
fn next_seed() -> u64 {
    // Process-wide test seed counter (fake_device is outside the madsim daemon simulation).
    static FIRST: OnceLock<u64> = OnceLock::new();
    // Process-wide test device counter (fake_device is outside the madsim daemon simulation).
    static DEVICES: AtomicU64 = AtomicU64::new(0);
    let first = FIRST.get_or_init(|| {
        std::env::var("CLADEFS_DEVICE_SEED").map_or(0, |seed| seed.parse().expect("a seed"))
    });
    first.wrapping_add(DEVICES.fetch_add(1, Ordering::Relaxed))
}

/// cladefs: the round trips a device's reads and writes take (`FakeDevice::with_round_trips`), were
/// each a request to a store that answers a while after, as an extent store over a VM's queue
/// does. What a caller waits for, reading or writing, is a round trip each, whatever their size.
#[derive(Debug, Default)]
pub struct RoundTrips {
    pub reads: Requests,
    pub writes: Requests,
}

/// cladefs: requests of one kind, and their round trips (`RoundTrips`): those in flight together
/// share one, and one issued once none is in flight takes one more.
#[derive(Debug, Default)]
pub struct Requests(Mutex<RequestsInner>);

#[derive(Debug, Default)]
struct RequestsInner {
    count: u64,
    trips: u64,
    in_flight: usize,
}

impl Requests {
    /// The requests so far.
    pub fn count(&self) -> u64 {
        self.0.lock().count
    }

    /// The round trips the requests so far took.
    pub fn trips(&self) -> u64 {
        self.0.lock().trips
    }

    /// Issues a request, in flight until what this returns is dropped, which this returns once its
    /// caller polls it again: the requests a caller issues together, as `join_all` does, are all in
    /// flight before the first is answered, and those it awaits one after another never are.
    async fn issue(&self) -> InFlight<'_> {
        {
            let mut inner = self.0.lock();
            if inner.in_flight == 0 {
                inner.trips += 1;
            }
            inner.in_flight += 1;
            inner.count += 1;
        }
        let in_flight = InFlight(self);
        turn().await;
        in_flight
    }
}

/// A request in flight (`Requests::issue`).
struct InFlight<'a>(&'a Requests);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.0.lock().in_flight -= 1;
    }
}

/// A Device backed by memory.
pub struct FakeDevice {
    allocator: TransferBudget,
    inner: Mutex<Inner>,
    /// The most bytes the extents may hold.
    capacity: u64,
    cell: u64,
    closed: AtomicBool,
    operation_closure: Box<dyn Fn(Op) -> Result<(), Error> + Send + Sync>,
    /// cladefs: what each write waits for first, if anything (`FakeDevice::set_write_hook`).
    write_hook: Option<WriteHook>,
    read_only: AtomicBool,
    crashes: Option<Arc<Crashes>>,
    /// cladefs: what `Device::sequence_floor` says, which its test may change.
    sequence_floor: Arc<AtomicU64>,
    /// cladefs: what each free waits for, if anything (`FakeDevice::with_frees_held_by`).
    frees_held_by: Option<Arc<futures::lock::Mutex<()>>>,
    /// cladefs: what counts the reads' round trips, if anything (`FakeDevice::with_round_trips`).
    round_trips: Option<Arc<RoundTrips>>,
    /// cladefs: how it is as awkward as a store, unless it is calm (`FakeDevice::calm`).
    awkward: Option<Awkward>,
    /// cladefs: what the filesystem may take for open, as a guest's device has it, which `Inner`'s
    /// `open`, what this device would refuse, isn't: a write opens nothing here.
    known_open: OpenExtents,
    /// cladefs: whether commits on this device are atomic across all prior writes (board 7537):
    /// coupled with `Device::atomic_commits()` and all-or-nothing crash discard so the contract
    /// and the crash model can never drift apart.
    atomic_commits: bool,
    /// cladefs: number of `WriteFlags::PRE_BARRIER` writes issued to this device (board 7537).
    pre_barriers: Arc<AtomicU64>,
    /// cladefs: its host's grants, if it holds one before it writes (`FakeDevice::with_grants`).
    grants: Option<Arc<Grants>>,
    /// cladefs: simulated host storage format ratchet version (`Device::storage_version`),
    /// defaulting to `u32::MAX` (latest supported by build) so tests exercise current formats
    /// unless pinned to an older storage version via `with_storage_version` / `set_storage_version`.
    storage_version: Arc<AtomicU32>,
    /// cladefs: whether `Device::supports_exact_orphan_scan` / `live_extents_since` are enabled
    /// (review 541 #3504).
    exact_orphan_scan: bool,
}

/// cladefs: a fake host's grants (doc-4's `F_GRANT`, board 14982): the most it grants, which its
/// test changes, as a host disk fills and empties; and what it granted last. A write past what it
/// granted is refused ([`crate::NoRoom`]), as a full host refuses one.
#[derive(Debug, Default)]
pub struct Grants {
    pub room: AtomicU64,
    pub granted: AtomicU64,
}

/// The most bytes of buffers alive at once.
const TRANSFER_BUDGET: usize = 64 * 1024 * 1024;

/// cladefs: what a write to an extent waits for first (`FakeDevice::set_write_hook`).
type WriteHook = Box<dyn Fn(ExtentId) -> BoxFuture<'static, ()> + Send + Sync>;

impl FakeDevice {
    /// A device holding at most `block_count` blocks of `block_size` bytes, as awkward as a store,
    /// as CLADEFS_DEVICE_SEED says (`FakeDevice::awkward`).
    pub fn new(block_count: u64, block_size: u32) -> Self {
        Self::with_inner(Inner::default(), block_count * block_size as u64, block_size)
            .awkward(next_seed())
    }

    fn with_inner(inner: Inner, capacity: u64, block_size: u32) -> Self {
        let allocator = TransferBudget::new(block_size as usize, TRANSFER_BUDGET);
        Self {
            allocator,
            inner: Mutex::new(inner),
            capacity,
            cell: DEFAULT_CELL,
            closed: AtomicBool::new(false),
            operation_closure: Box::new(|_: Op| Ok(())),
            write_hook: None,
            read_only: AtomicBool::new(false),
            crashes: None,
            sequence_floor: Arc::default(),
            frees_held_by: None,
            round_trips: None,
            awkward: None,
            known_open: OpenExtents::default(),
            atomic_commits: false,
            pre_barriers: Arc::default(),
            grants: None,
            storage_version: Arc::new(AtomicU32::new(u32::MAX)),
            exact_orphan_scan: false,
        }
    }

    /// cladefs: enables `Device::supports_exact_orphan_scan` / `live_extents_since` on this fake
    /// device (review 541 #3504).
    pub fn with_exact_orphan_scan(mut self) -> Self {
        self.exact_orphan_scan = true;
        self
    }

    /// cladefs: pins the simulated storage format ratchet version returned by
    /// `Device::storage_version`.
    pub fn with_storage_version(self, version: u32) -> Self {
        self.storage_version.store(version, Ordering::Release);
        self
    }

    /// cladefs: returns a shared handle to update the simulated storage format ratchet version
    /// dynamically (e.g. to simulate a live ratchet upgrade from `N` to `N + 1`).
    pub fn storage_version_handle(&self) -> Arc<AtomicU32> {
        self.storage_version.clone()
    }

    /// cladefs: updates the simulated storage format ratchet version.
    pub fn set_storage_version(&self, version: u32) {
        self.storage_version.store(version, Ordering::Release);
    }

    /// cladefs: holds a grant of `grants`' host before it writes (board 14982).
    pub fn with_grants(mut self, grants: Arc<Grants>) -> Self {
        self.grants = Some(grants);
        self
    }

    /// cladefs: enables atomic-commit mode (board 7537): `Device::atomic_commits()` returns
    /// `true`, and crash recording discards either all changes since the last barrier or none
    /// (matching `local_cell`'s commit-prefix semantics).
    pub fn with_atomic_commits(mut self) -> Self {
        self.atomic_commits = true;
        self
    }

    /// cladefs: shared counter of `WriteFlags::PRE_BARRIER` writes issued to this device.
    pub fn pre_barrier_counter(&self) -> Arc<AtomicU64> {
        self.pre_barriers.clone()
    }

    /// cladefs: makes the device, new, as awkward as a store (`Awkward`), as `seed` says.
    pub fn awkward(mut self, seed: u64) -> Self {
        let awkward = Awkward::new(seed);
        awkward.start(self.inner.get_mut(), &self.sequence_floor);
        self.awkward = Some(awkward);
        self
    }

    /// cladefs: makes the device, new, answer at once, in order, with numbers from 0 and no floor: a
    /// test's counts and a benchmark's times depend on it.
    pub fn calm(mut self) -> Self {
        self.awkward = None;
        self.inner.get_mut().next_sequence = 0;
        self.sequence_floor.store(0, Ordering::Relaxed);
        self
    }

    /// cladefs: makes the device, what a crash left of an awkward one, awkward as `seed` says: its
    /// floor was `floor`, until someone else took over.
    fn recovered_awkward(mut self, seed: u64, floor: u64) -> Self {
        let awkward = Awkward::new(seed);
        self.sequence_floor.store(floor, Ordering::Relaxed);
        awkward.take_over(&self.sequence_floor);
        self.awkward = Some(awkward);
        self
    }

    /// Makes `cell` the cell of the device's extents.
    pub fn with_cell(mut self, cell: u64) -> Self {
        self.cell = cell;
        self
    }

    /// cladefs: makes `floor` the device's sequence floor (`Device::sequence_floor`), as it is when
    /// the test sets it.
    pub fn with_sequence_floor(mut self, floor: Arc<AtomicU64>) -> Self {
        self.sequence_floor = floor;
        self
    }

    /// cladefs: makes each free wait for `held`'s lock, after the op callback is told of it, before
    /// it frees anything: a test holding the lock holds the frees in flight, as an extent store's
    /// are over their round trips, until it lets go.
    pub fn with_frees_held_by(mut self, held: Arc<futures::lock::Mutex<()>>) -> Self {
        self.frees_held_by = Some(held);
        self
    }

    /// cladefs: counts the round trips of the device's reads and writes in `trips`.
    pub fn with_round_trips(mut self, trips: Arc<RoundTrips>) -> Self {
        self.round_trips = Some(trips);
        self
    }

    /// Records crashes at random barriers in `crashes`.
    pub fn record_crashes(mut self, crashes: Arc<Crashes>) -> Self {
        self.crashes = Some(crashes);
        self
    }

    /// cladefs: makes each write to an extent wait first for what `hook` returns for it, which may
    /// make requests of the device, flushes among them: what came between the write's allocation
    /// and its arrival, as another's writes and syncs do on a guest.
    pub fn set_write_hook(
        &mut self,
        hook: impl Fn(ExtentId) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    ) {
        self.write_hook = Some(Box::new(hook));
    }

    /// Sets a callback that will run at the beginning of read, write, flush and free which will
    /// forward any errors, and proceed on Ok().
    pub fn set_op_callback(
        &mut self,
        cb: impl Fn(Op) -> Result<(), Error> + Send + Sync + 'static,
    ) {
        self.operation_closure = Box::new(cb);
    }

    /// cladefs: a calm device of `cell` holding what this one does, sealed.
    fn copy_of_cell(&self, cell: u64) -> Self {
        let mut inner = self.inner.lock().clone();
        inner.open.clear();
        inner.sealing.clear();
        if cell != self.cell {
            // The fork's cell has written nothing.
            inner.next_sequence = 0;
        }
        let mut copy = Self::with_inner(inner, self.capacity, self.block_size()).with_cell(cell);
        copy.atomic_commits = self.atomic_commits;
        copy.pre_barriers = self.pre_barriers.clone();
        copy.storage_version =
            Arc::new(AtomicU32::new(self.storage_version.load(Ordering::Acquire)));
        copy
    }

    /// cladefs: a copy of the device, as if it crashed losing nothing and recovered, awkward as
    /// `seed` says, if it is: one image, many times, as `corrupt` leaves each.
    pub fn recovered(&self, seed: u64) -> Self {
        let copy = self.copy_of_cell(self.cell);
        copy.inner.lock().barrier();
        match self.awkward {
            Some(_) => copy.recovered_awkward(seed, self.sequence_floor.load(Ordering::Relaxed)),
            None => copy,
        }
    }

    /// cladefs: what `extent` holds, if it exists, as `corrupt` finds it.
    pub fn held(&self, extent: ExtentId) -> Option<Vec<u8>> {
        self.inner.lock().extents.get(&extent).cloned()
    }

    /// cladefs: changes what the device holds, its extents and its root, as no request may: as a host
    /// failure or a bad upload does.
    pub fn corrupt(&self, corrupt: impl FnOnce(&mut HashMap<ExtentId, Vec<u8>>, &mut Vec<u8>)) {
        let mut inner = self.inner.lock();
        let inner = &mut *inner;
        corrupt(&mut inner.extents, &mut inner.root);
        inner.stored = inner.extents.values().map(|data| data.len() as u64).sum();
    }

    /// cladefs: snapshots this device's extents (sorted by ID) and root for golden corpus images
    /// (doc-28, board 10050).
    pub fn extents_snapshot(&self) -> (Vec<(ExtentId, Vec<u8>)>, Vec<u8>) {
        let inner = self.inner.lock();
        let mut extents: Vec<_> =
            inner.extents.iter().map(|(&id, data)| (id, data.clone())).collect();
        extents.sort_by_key(|(id, _)| *id);
        (extents, inner.root.clone())
    }

    /// cladefs: builds a calm device of `cell` holding the exact `extents` and `root` captured by
    /// [`FakeDevice::extents_snapshot`] (doc-28, board 10050).
    pub fn from_extents(
        cell: u64,
        capacity: u64,
        block_size: u32,
        extents: Vec<(ExtentId, Vec<u8>)>,
        root: Vec<u8>,
    ) -> Self {
        let stored = extents.iter().map(|(_, data)| data.len() as u64).sum();
        let next_sequence = extents
            .iter()
            .filter(|(id, _)| id.cell == cell)
            .map(|(id, _)| id.sequence.saturating_add(1))
            .max()
            .unwrap_or(0);
        let inner = Inner {
            extents: extents.into_iter().collect(),
            stored,
            next_sequence,
            root,
            ..Default::default()
        };
        Self::with_inner(inner, capacity, block_size).with_cell(cell)
    }

    /// What a free checks before it frees anything.
    fn free_begins(&self) -> Result<(), Error> {
        ensure!(!self.closed.load(Ordering::Relaxed));
        ensure!(!self.read_only.load(Ordering::Relaxed));
        (self.operation_closure)(Op::Free)
    }

    /// cladefs: takes the turns an awkward device's read or free takes to answer.
    async fn answer(&self) {
        if let Some(awkward) = &self.awkward {
            awkward.answer().await;
        }
    }

    /// cladefs: waits for the place of a write, or of a request that `seals`, among seals, on an
    /// awkward device, then the turns it takes to answer.
    async fn passage(&self, seals: bool) -> Option<Passage<'_>> {
        let awkward = self.awkward.as_ref()?;
        let passage = if seals {
            let passage = awkward.seal().await;
            let mut inner = self.inner.lock();
            let open = std::mem::take(&mut inner.open);
            inner.sealing.extend(open);
            self.known_open.seal();
            passage
        } else {
            awkward.write().await
        };
        awkward.answer().await;
        Some(passage)
    }

    /// A barrier: what happened before it survives a crash, and the extents written are sealed.
    fn barrier(&self, inner: &mut Inner) {
        if let Some(crashes) = &self.crashes {
            crashes.record(self, inner);
        }
        self.known_open.seal();
        inner.barrier();
    }

    fn check_alignment(&self, offset: u64, len: usize) -> Result<(), Error> {
        let block_size = self.allocator.block_size() as u64;
        ensure!(
            offset % block_size == 0 && len as u64 % block_size == 0,
            "unaligned I/O: {len} bytes at {offset}"
        );
        Ok(())
    }

    /// Refuses a root longer than an extent device's, as the extent daemon does (TASK-551).
    fn check_root(root: &[u8]) -> Result<(), Error> {
        ensure!(root.len() <= crate::MAX_ROOT, "a root of {} bytes", root.len());
        Ok(())
    }
}

#[cfg_attr(not(target_family = "wasm"), async_trait)]
#[cfg_attr(target_family = "wasm", async_trait(?Send))]
impl Device for FakeDevice {
    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
        assert!(!self.closed.load(Ordering::Relaxed));
        self.allocator.allocate_buffer(size)
    }

    fn block_size(&self) -> u32 {
        self.allocator.block_size() as u32
    }

    fn block_count(&self) -> u64 {
        self.capacity / self.block_size() as u64
    }

    /// Blocks within the extent never written, and past its end, read as zeros.
    async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        mut buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        ensure!(!self.closed.load(Ordering::Relaxed));
        (self.operation_closure)(Op::Read)?;
        self.check_alignment(offset, buffer.len())?;
        let _in_flight = match &self.round_trips {
            Some(trips) => Some(trips.reads.issue().await),
            None => None,
        };
        self.answer().await;
        {
            let inner = self.inner.lock();
            if let Some(data) = inner.extents.get(&extent) {
                let offset = offset as usize;
                let held = data.len().saturating_sub(offset).min(buffer.len());
                let (mut held_part, mut rest) = buffer.reborrow().split_at_mut(held);
                if held > 0 {
                    held_part.copy_from_slice(&data[offset..offset + held]);
                }
                rest.fill(0);
                return Ok(());
            }
        }
        Err(NoExtent(extent).into())
    }

    async fn write_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'_>,
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error> {
        if let Some(hook) = &self.write_hook {
            hook(extent).await;
        }
        ensure!(!self.closed.load(Ordering::Relaxed));
        ensure!(!self.read_only.load(Ordering::Relaxed));
        self.check_alignment(offset, buffer.len())?;
        if let Some(root) = write_opts.root {
            Self::check_root(root)?;
        }
        let _in_flight = match &self.round_trips {
            Some(trips) => Some(trips.writes.issue().await),
            None => None,
        };
        let seals = write_opts.flags.intersects(WriteFlags::PRE_BARRIER | WriteFlags::POST_BARRIER);
        let _passage = self.passage(seals).await;
        let mut inner = self.inner.lock();

        if write_opts.flags.contains(WriteFlags::PRE_BARRIER) {
            self.pre_barriers.fetch_add(1, Ordering::Relaxed);
            self.barrier(&mut inner);
        }

        (self.operation_closure)(Op::Write)?;
        // As doc-4 has it, only the device's cell writes, and an extent sealed by a barrier can't
        // be written.
        if extent.cell != self.cell {
            return Err(OtherCell(extent).into());
        }
        if inner.extents.contains_key(&extent)
            && !inner.open.contains(&extent)
            && !inner.sealing.contains(&extent)
        {
            return Err(SealedExtent(extent).into());
        }
        let offset = offset as usize;
        let end = offset + buffer.len();
        let held = inner.extents.get(&extent).map_or(0, |data| data.len());
        let grows = end.saturating_sub(held) as u64;
        ensure!(
            inner.stored + grows <= self.capacity,
            "the device is full: {} of {} bytes held, writing {} more",
            inner.stored,
            self.capacity,
            grows
        );
        // cladefs: past its grant, refused, as a full host refuses it (board 14982).
        if let Some(grants) = &self.grants {
            let granted = grants.granted.load(Ordering::Acquire);
            if inner.stored + grows > granted {
                return Err(anyhow::Error::new(crate::NoRoom(inner.stored + grows))
                    .context(format!("past its grant of {granted} bytes")));
            }
        }
        inner.stored += grows;
        inner.next_sequence = inner.next_sequence.max(extent.sequence + 1);
        inner.open.insert(extent);
        let data = inner.extents.entry(extent).or_default();
        if data.len() < end {
            data.resize(end, 0);
        }
        buffer.copy_to_slice(&mut data[offset..end]);
        let block_size = self.allocator.block_size();
        for offset in (offset..end).step_by(block_size) {
            inner.since_barrier.push(Change::Write { extent, offset });
        }
        if write_opts.flags.contains(WriteFlags::POST_BARRIER) {
            // As a flush after the write, or a commit of the root; failing, as a full store's
            // commit, it seals nothing.
            (self.operation_closure)(Op::PostBarrier)?;
            self.barrier(&mut inner);
            if let Some(root) = write_opts.root {
                inner.root = root.to_vec();
            }
        }
        Ok(())
    }

    fn cell(&self) -> u64 {
        self.cell
    }

    async fn next_sequence(&self) -> Result<u64, Error> {
        ensure!(!self.closed.load(Ordering::Relaxed));
        Ok(self.inner.lock().next_sequence)
    }

    async fn sequence_floor(&self) -> Result<u64, Error> {
        ensure!(!self.closed.load(Ordering::Relaxed));
        Ok(self.sequence_floor.load(Ordering::Relaxed))
    }

    fn supports_exact_orphan_scan(&self) -> bool {
        self.exact_orphan_scan
    }

    async fn live_extents_since(&self, since: u64) -> Result<Option<Vec<ExtentId>>, Error> {
        ensure!(!self.closed.load(Ordering::Relaxed));
        if !self.exact_orphan_scan {
            return Ok(None);
        }
        let cell = self.cell;
        let inner = self.inner.lock();
        Ok(Some(
            inner
                .extents
                .keys()
                .copied()
                .filter(|e| e.cell == cell && e.sequence >= since)
                .collect(),
        ))
    }

    async fn free(&self, extent: ExtentId) -> Result<(), Error> {
        self.free_extents(&[extent]).await.pop().expect("a result")
    }

    /// cladefs: as one request, as a guest's `FREE_MANY`, which waits and answers once.
    async fn free_extents(&self, extents: &[ExtentId]) -> Vec<Result<(), Error>> {
        let mut results = Vec::with_capacity(extents.len());
        for _ in extents {
            results.push(self.free_begins());
        }
        if let Some(held) = &self.frees_held_by {
            drop(held.lock().await);
        }
        self.answer().await;
        let mut inner = self.inner.lock();
        for (extent, result) in extents.iter().zip(&results) {
            if result.is_ok() {
                inner.free(*extent);
            }
        }
        results
    }

    fn is_open(&self, extent: ExtentId) -> bool {
        self.known_open.contains(extent)
    }

    fn opened(&self, extent: ExtentId) {
        self.known_open.minted(extent);
    }

    async fn root(&self) -> Result<Vec<u8>, Error> {
        ensure!(!self.closed.load(Ordering::Relaxed));
        (self.operation_closure)(Op::Read)?;
        Ok(self.inner.lock().root.clone())
    }

    async fn commit_root(&self, root: &[u8]) -> Result<(), Error> {
        ensure!(!self.closed.load(Ordering::Relaxed));
        ensure!(!self.read_only.load(Ordering::Relaxed));
        Self::check_root(root)?;
        (self.operation_closure)(Op::Flush)?;
        let _passage = self.passage(true).await;
        let mut inner = self.inner.lock();
        self.barrier(&mut inner);
        inner.root = root.to_vec();
        Ok(())
    }

    async fn close(&self) -> Result<(), Error> {
        self.closed.store(true, Ordering::Relaxed);
        Ok(())
    }

    async fn flush(&self) -> Result<(), Error> {
        let _passage = self.passage(true).await;
        // cladefs: first: a flush that fails seals nothing, as a commit that fails doesn't.
        (self.operation_closure)(Op::Flush)?;
        self.barrier(&mut self.inner.lock());
        Ok(())
    }

    fn reopen(&self, read_only: bool) {
        // Whatever was written before is sealed.
        self.inner.lock().open.clear();
        self.known_open.seal();
        if let Some(awkward) = &self.awkward {
            awkward.take_over(&self.sequence_floor);
        }
        self.closed.store(false, Ordering::Relaxed);
        self.read_only.store(read_only, Ordering::Relaxed);
    }

    fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Relaxed)
    }

    fn grants(&self) -> bool {
        self.grants.is_some()
    }

    async fn grant(&self, ceiling: u64) -> Result<(), Error> {
        let Some(grants) = &self.grants else { return Ok(()) };
        let current = grants.granted.load(Ordering::Acquire);
        if ceiling > current && ceiling > grants.room.load(Ordering::Acquire) {
            return Err(crate::NoRoom(ceiling).into());
        }
        grants.granted.store(ceiling, Ordering::Release);
        Ok(())
    }

    fn atomic_commits(&self) -> bool {
        self.atomic_commits
    }

    fn storage_version(&self) -> Option<u32> {
        Some(self.storage_version.load(Ordering::Acquire))
    }

    fn extents(&self) -> Vec<ExtentId> {
        let mut extents: Vec<_> = self.inner.lock().extents.keys().copied().collect();
        extents.sort();
        extents
    }

    fn extent_len(&self, extent: ExtentId) -> Option<u64> {
        self.inner.lock().extents.get(&extent).map(|data| data.len() as u64)
    }

    fn snapshot(&self) -> Result<DeviceHolder, Error> {
        self.fork(self.cell)
    }

    /// The snapshot is of a device that crashed, and recovered with what it held sealed.
    fn fork(&self, cell: u64) -> Result<DeviceHolder, Error> {
        let fork = self.copy_of_cell(cell);
        let fork = match &self.awkward {
            Some(awkward) => {
                let seed = awkward.rng.lock().random();
                if cell == self.cell {
                    fork.recovered_awkward(seed, self.sequence_floor.load(Ordering::Relaxed))
                } else {
                    fork.awkward(seed)
                }
            }
            None => fork,
        };
        Ok(DeviceHolder::new(fork))
    }

    /// Undoes each write of a block and each free since the last barrier, or not, at random (or
    /// all of them when `atomic_commits` is enabled, board 7537): a block undone holds garbage,
    /// and an extent whose free is undone holds what it did.
    fn discard_random_since_last_flush(&self) -> Result<(), Error> {
        let mut inner = self.inner.lock();
        if self.atomic_commits {
            inner.discard_all(self.allocator.block_size());
        } else {
            // The standalone fake-device crash harness runs outside the simulation.
            inner.discard_random(&mut rand::rng(), self.allocator.block_size());
        }
        Ok(())
    }
}
