// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Forks with something going wrong at each of their steps (TASK-44.10), on the host, in seconds,
//! with no VM: a step failing ([`crate::faults`]), the host dying there, another cell taking the
//! child's ID there, or a write of the bucket's going wrong ([`Mishap`]); then, whatever came of
//! the fork, what [`World::settle`] checks: no data lost, no other cell harmed, nothing leaked
//! for good, and a later fork succeeding, or the same one failing cleanly.
//!
//! A fork is the bucket's alone (TASK-165.7): its child's open cell is made only once the bucket
//! has the child's record, so that nothing here names a child the bucket may not have. What a fork
//! whose host died, or whose cleanup failed, leaves in the bucket stands, as the bucket's protocol
//! has it (doc-14): an orphan, a live cell no open cell holds, which an operator finds among the
//! live cells and deletes ([`World::settle`], `cladefs-gc --cells`).
//!
//! A host dying is its disk, copied there and then, restarted, and its bucket cut off, so that what
//! it had going runs to its end unseen ([`Gated::sever`]): every write of a dead host's kept,
//! synced or not, as its file system may keep them.
//!
//! The extents are a guest's: minted from its open cell's next sequence number or its writer's
//! floor, which jumps at each writer, on from 1 << 40, its cells random; never counted from
//! nothing, as the extents of `bucket`'s other tests are, which no open cell's are.

use super::tests::{Gated, Mishap, idle, kept_in, naming, pattern, reopened, restart, uploaded};
use crate::faults::{BEHIND_STEPS, CLEANUP_STEPS, FORK_STEPS, plan};
use crate::{Errno, ExtentId, OpenCell, VolatileSlice, VolatileSliceMut};
use bucket_cell::layout::{self, Kind};
use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
use bucket_cell::{EPOCH_SHIFT, lifecycle};
use fail::FailGuard;
use futures::executor::block_on;
use object_store::memory::InMemory;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// The fencing token of the placement of this host, and of the others.
const TOKEN: u64 = 1;

pub(super) const BLOCK: usize = OpenCell::BLOCK_SIZE as usize;

/// What goes wrong in a fork.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The step of this name fails, at its next pass.
    Fails(&'static str),
    /// The step of this name fails, at the pass after this many, as a seed says.
    FailsAfter(&'static str, usize),
    /// The host dies at the step of this name.
    Dies(&'static str),
    /// Another cell takes the child's ID at the step of this name, if none has it yet.
    Taken(&'static str),
    /// This goes wrong with the write numbered so, counting from the fork's first.
    Write(usize, Mishap),
}

/// What the host's control plane does with what a dead host left at a fork's path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Leftover {
    /// Deletes it, as of a fork that failed.
    Deleted,
    /// Opens it, as of a fork made, if it opens; and deletes it if not.
    Opened,
}

/// The writes of a bucket's that go wrong one after another.
pub(super) const MISHAPS: [Mishap; 5] = [
    Mishap::Refused,
    Mishap::Unanswered,
    Mishap::Dies,
    Mishap::DiesAnswered,
    Mishap::DiesLandingLate,
];

/// The open cells of a host, and another's, in a bucket: a parent, in `host`, reaching the bucket
/// through `gated`, holding extents two writers minted, one stored on its own; and another
/// tenant's.
struct World {
    temp: tempfile::TempDir,
    /// Where the parent's host's disk is: once it died, its copy, restarted.
    host: PathBuf,
    bucket: Arc<RoutedBucket>,
    gated: Arc<Gated>,
    parent: Option<OpenCell>,
    cell: crate::CellId,
    /// The child of the fork.
    child: crate::CellId,
    /// The parent's extents, with their data.
    held: Vec<(ExtentId, Vec<u8>)>,
    other: OpenCell,
    other_held: Vec<(ExtentId, Vec<u8>)>,
    /// Whether the host died.
    dead: Arc<AtomicBool>,
    /// Whether another cell took the child's ID.
    taken: Arc<AtomicBool>,
}

/// `open_cell`'s next extents' IDs, `count` of them, as its guest mints them: never below its
/// writer's floor, whatever it minted before.
fn mint(open_cell: &OpenCell, count: u64) -> Vec<ExtentId> {
    let info = open_cell.info().unwrap();
    let first = info.next_sequence.max(info.sequence_floor);
    assert!(first >= 1 << EPOCH_SHIFT, "a guest mints from its writer's floor: {info:?}");
    let cell = open_cell.cell().id;
    (first..first + count).map(|sequence| ExtentId { cell, sequence }).collect()
}

async fn write(open_cell: &OpenCell, extent: ExtentId, data: &[u8]) {
    open_cell.write(extent, 0, &[VolatileSlice::from(data)]).await.unwrap();
}

pub(super) async fn read(open_cell: &OpenCell, extent: ExtentId, len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    open_cell.read(extent, 0, &mut [VolatileSliceMut::from(&mut data[..])]).await.unwrap();
    data
}

/// Options of an open cell of this host's or another's.
pub(super) fn options() -> local_cell::upload::Options {
    local_cell::upload::Options { token: TOKEN, ..idle() }
}

/// Mints `extents` of `open_cell`'s, of those lengths, with data from `seed`, and commits them, the
/// root `root`: returns them.
pub(super) async fn commit(
    open_cell: &OpenCell,
    seed: u8,
    lens: &[usize],
    root: &[u8],
) -> Vec<(ExtentId, Vec<u8>)> {
    let minted = mint(open_cell, lens.len() as u64);
    let extents: Vec<_> = (minted.into_iter().zip(lens))
        .enumerate()
        .map(|(at, (extent, &len))| (extent, pattern(seed + at as u8, len)))
        .collect();
    for (extent, data) in &extents {
        write(open_cell, *extent, data).await;
    }
    open_cell.commit(Some(root)).await.unwrap();
    extents
}

/// Makes this process a host: deleting an open cell takes its placement's token.
pub(super) fn host() {
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe { std::env::set_var("CLADEFSD_TOKEN", TOKEN.to_string()) };
}

impl World {
    /// A new world, the parent's second writer's commits uploaded: the sequence floor jumped.
    async fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let host = temp.path().join("host");
        std::fs::create_dir(&host).unwrap();
        let memory: Arc<dyn object_store::ObjectStore> = Arc::new(InMemory::new());
        let bucket = Arc::new(ObjectBucket::new(memory.clone(), "").unrouted());
        let gated = Arc::new(Gated::over(memory));
        let reached = Arc::new(ObjectBucket::new(gated.clone(), "").unrouted());

        let other =
            kept_in(temp.path().join("other"), (1 << 30, None), &bucket, options()).await.unwrap();
        let other_held = commit(&other, 9, &[BLOCK], b"other").await;

        let path = host.join("parent");
        let parent = kept_in(&path, (1 << 30, None), &reached, options()).await.unwrap();
        let cell = parent.cell();
        let mut held = commit(&parent, 1, &[BLOCK], b"first").await;
        parent.wait_uploaded().await.unwrap();
        let floor = parent.info().unwrap().sequence_floor;
        drop(parent);
        let parent = reopened(&path, options()).await.unwrap();
        assert!(parent.info().unwrap().sequence_floor > floor, "a writer's floor jumps");
        held.extend(commit(&parent, 2, &[2 * BLOCK, 4 << 20], b"root").await);
        parent.wait_uploaded().await.unwrap();
        Self {
            temp,
            host,
            bucket,
            gated,
            parent: Some(parent),
            cell,
            child: crate::host_cell::new_alone(),
            held,
            other,
            other_held,
            dead: Default::default(),
            taken: Default::default(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.host.join(name)
    }

    /// What the host's dying does: its disk, as it is, copied and restarted, then it cut off from
    /// the bucket.
    fn death(&self) -> Arc<dyn Fn() + Send + Sync> {
        let (gated, dead) = (self.gated.clone(), self.dead.clone());
        let (from, to) = (self.host.clone(), self.temp.path().join("restarted"));
        Arc::new(move || {
            if !dead.swap(true, Ordering::SeqCst) {
                restart(&from, &to);
                gated.sever();
            }
        })
    }

    /// Sets `fault` to happen, until what it returns goes.
    fn arm(&self, fault: Fault) -> Option<FailGuard> {
        let guard = match fault {
            Fault::Fails(step) => FailGuard::new(step, "1*return"),
            Fault::FailsAfter(step, passes) => {
                FailGuard::new(step, &format!("{passes}*off->1*return"))
            }
            Fault::Dies(step) => {
                let die = self.death();
                FailGuard::with_callback(step, move || die())
            }
            Fault::Taken(step) => {
                let (bucket, child, taken) = (self.bucket.clone(), self.child, self.taken.clone());
                FailGuard::with_callback(step, move || {
                    if !taken.load(Ordering::SeqCst)
                        && block_on(lifecycle::create(&*bucket, child, 0)) == Ok(true)
                    {
                        taken.store(true, Ordering::SeqCst);
                        let taking =
                            bucket_cell::testing::take(&*bucket, child, rand::random(), TOKEN);
                        assert_eq!(block_on(taking).map(|held| held.head.epoch), Ok(1));
                    }
                })
            }
            Fault::Write(write, mishap) => {
                self.gated.arm(write, mishap, self.death());
                return None;
            }
        };
        Some(guard.unwrap())
    }

    /// Forks the parent to `child`, its cell directory at `child` in the host's disk, with `faults`
    /// happening; and lets go of the parent, whatever its uploader has left to do.
    async fn fork(&mut self, faults: &[Fault]) -> Result<(), crate::Error> {
        let guards: Vec<_> = faults.iter().filter_map(|fault| self.arm(*fault)).collect();
        let forked = self.parent.as_ref().unwrap().fork_to(self.path("child"), self.child);
        let forked = forked.await;
        self.parent = None;
        drop(guards);
        if self.dead.load(Ordering::SeqCst) {
            self.host = self.temp.path().join("restarted");
        }
        forked
    }

    /// Sweeps of the collector over every cell, deleting what is free at once, until two in a row
    /// delete nothing: a dead cell's pass retires the references its parent's cell keeps the fork
    /// version for, which that cell's next pass reclaims (TASK-395.4).
    fn collect(&self, case: &str) {
        let collected = bucket_cell::testing::collect_until_quiet(&*self.bucket);
        block_on(collected).unwrap_or_else(|err| panic!("{case}: the collector: {err}"));
    }

    /// Opens the cell directory at `path`, and takes its cell.
    async fn open(&self, path: &Path) -> Result<OpenCell, String> {
        naming(path, &self.bucket);
        reopened(path, options()).await.map_err(|err| err.to_string())
    }

    /// Whether `open_cell`, a fork of the parent, reads what the parent held at the fork, whose
    /// root was `root`, and goes on committing, its writer's floor its own.
    async fn check_fork(&self, open_cell: &OpenCell, root: &[u8], case: &str) {
        assert_eq!(open_cell.root(), Ok(root.to_vec()), "{case}");
        for (extent, data) in &self.held {
            assert!(
                read(open_cell, *extent, data.len()).await == *data,
                "{case}: {extent:?} of a fork"
            );
        }
        let own = commit(open_cell, 5, &[BLOCK], b"child").await;
        assert_eq!(open_cell.wait_uploaded().await, Ok(()), "{case}");
        assert!(read(open_cell, own[0].0, BLOCK).await == own[0].1, "{case}");
    }

    /// Deletes the fork at `path`, as the control API does.
    async fn delete(&self, path: &Path, case: &str) {
        let unmade = local_cell::upload::blocking(|| {
            local_cell::unmade_marked_host_on(crate::Host::process().local(), path)
        })
        .unwrap_or_else(|err| panic!("{case}: checking unmade state: {err}"));
        let has_identity_or_unmade = path.join(local_cell::DESCRIPTION).exists()
            || path.join("store.deleted").exists()
            || unmade;
        let deleted = OpenCell::delete(path, Some(&self.bucket)).await;
        if has_identity_or_unmade {
            assert_eq!(deleted.map_err(|err| err.to_string()), Ok(()), "{case}: deleting it");
        } else {
            // Board 15630 / board 15760 / review 449 #2872: a simulated crash after
            // `create_cell_dir` and before `UNMADE` or `store` were written leaves an empty
            // unmarked directory; `OpenCell::delete` removes it locally and MUST report `ENOENT`
            // (`LocalRemovedMissingMetadata`), never `Ok(())`.
            assert_eq!(
                deleted.as_ref().err().and_then(|err| err.errno()),
                Some(Errno::ENOENT),
                "{case}: deleting empty pre-store directory must report ENOENT: {deleted:?}"
            );
        }
        assert!(!path.exists(), "{case}: it is there still");
    }

    /// The child's record, if it has one.
    fn record(&self, child: crate::CellId) -> Option<bucket_cell::layout::Head> {
        block_on(bucket_cell::head::get(&*self.bucket, child)).unwrap()
    }

    /// The cells live in the bucket.
    fn live(&self) -> Vec<crate::CellId> {
        block_on(bucket_cell::testing::live(&*self.bucket)).unwrap().into_keys().collect()
    }

    /// The cells live in the bucket that no open cell holds, of those `named`: what a fork whose
    /// host died, or whose cleanup failed, leaves standing, which an operator finds so, and
    /// deletes, whichever placement took it last, as `cladefs-gc --cells` and `--delete-cell`
    /// do. Only the fork's child may be one, and only if the fork failed.
    fn delete_orphans(&self, named: &[crate::CellId], failed: bool, case: &str) {
        let orphans: Vec<_> =
            self.live().into_iter().filter(|live| !named.contains(live)).collect();
        if orphans.is_empty() {
            return;
        }
        assert!(failed, "{case}: a fork made left orphans: {orphans:x?}");
        assert_eq!(orphans, [self.child], "{case}: orphans");
        let deleted =
            block_on(lifecycle::delete(&*self.bucket, self.child, rand::random(), u64::MAX));
        assert_eq!(deleted, Ok(()), "{case}: deleting the orphan");
    }

    /// What must hold whatever came of the fork, `forked`, `case` saying what went wrong. The
    /// collector's passes go first, then between each step, as nothing keeps them away.
    async fn settle(self, forked: Result<(), crate::Error>, leftover: Leftover, case: &str) {
        let path = self.path("child");
        let mut children = Vec::new();
        // Those to check, once the parent's next writer took its cell.
        let mut unchecked: Vec<(PathBuf, &[u8])> = Vec::new();
        self.collect(case);

        // What the host left at the fork's path goes, or is the fork, as its caller was told, or
        // finds: an open cell of the child's, or a directory its making left unmade.
        let (dead, made) = (self.dead.load(Ordering::SeqCst), forked.is_ok());
        let made = made && !dead;
        // A fork that failed on a host alive left nothing here (TASK-609).
        assert!(
            made || dead || !path.exists(),
            "{case}: a failed fork left its child's cell directory"
        );
        if path.exists() {
            if made {
                children.push(path.clone());
                unchecked.push((path.clone(), b"root"));
            } else if leftover == Leftover::Opened {
                match self.open(&path).await {
                    Ok(open_cell) => {
                        assert!(!self.taken.load(Ordering::SeqCst), "{case}: it took another's");
                        self.check_fork(&open_cell, b"root", case).await;
                        children.push(path.clone());
                    }
                    Err(_) => self.delete(&path, case).await,
                }
            } else {
                self.delete(&path, case).await;
            }
        } else {
            assert!(!made, "{case}: a fork made left no cell directory");
        }
        self.collect(case);

        // The parent's next writer takes its cell, and it holds what it held.
        let parent_path = self.path("parent");
        let parent =
            self.open(&parent_path).await.unwrap_or_else(|err| panic!("{case}: the parent: {err}"));
        self.gated.land_late();
        assert_eq!(parent.root(), Ok(b"root".to_vec()), "{case}");
        for (extent, data) in &self.held {
            assert!(
                read(&parent, *extent, data.len()).await == *data,
                "{case}: the parent's {extent:?}"
            );
        }
        let later = commit(&parent, 7, &[BLOCK], b"later").await;
        assert_eq!(parent.wait_uploaded().await, Ok(()), "{case}");
        let (mut extents, root) = uploaded(&self.bucket, self.cell);
        extents.sort();
        let mut all: Vec<_> = (self.held.iter().chain(&later))
            .map(|(extent, data)| (extent.sequence, data.clone()))
            .collect();
        all.sort();
        assert!(extents == all, "{case}: the parent's cell holds other extents");
        assert_eq!(root, Some(b"later".to_vec()), "{case}");
        self.collect(case);

        // What the fork left standing in the bucket, no open cell holding it, an operator deletes.
        let taken = self.taken.load(Ordering::SeqCst);
        let mut named = vec![self.cell, self.other.cell()];
        named.extend(children.iter().map(|_| self.child));
        if taken {
            named.push(self.child);
        }
        self.delete_orphans(&named, !made, case);
        self.collect(case);

        // A fork to the same child, and to the same place, makes it if nothing has its ID, or fails
        // cleanly; one to a new child forks.
        let spent = self.record(self.child).is_some() || !children.is_empty();
        let again = parent.fork_to(&path, self.child).await.map_err(|err| err.errno());
        let expected = if spent { Err(Some(Errno::EEXIST)) } else { Ok(()) };
        assert_eq!(again, expected, "{case}: again");
        if !spent {
            children.push(path.clone());
            unchecked.push((path.clone(), b"later"));
        }
        let retried = crate::host_cell::new_alone();
        assert_eq!(
            parent.fork_to(self.path("retried"), retried).await.map_err(|err| err.to_string()),
            Ok(()),
            "{case}: a fork to a new child"
        );
        children.push(self.path("retried"));
        unchecked.push((self.path("retried"), b"later"));
        for (child, root) in unchecked {
            let opened =
                self.open(&child).await.unwrap_or_else(|err| panic!("{case}: a fork: {err}"));
            self.check_fork(&opened, root, case).await;
        }

        // No cell lives that no open cell holds, none another's was harmed, and it goes on.
        let mut live = self.live();
        live.sort();
        let mut named = vec![self.cell, self.other.cell()];
        for child in &children {
            named.push(OpenCell::open(child).await.unwrap().cell());
        }
        if taken {
            named.push(self.child);
        }
        named.sort();
        assert_eq!(live, named, "{case}: cells no open cell holds, or lost");
        for (extent, data) in &self.other_held {
            assert!(
                read(&self.other, *extent, data.len()).await == *data,
                "{case}: another's extent"
            );
        }
        commit(&self.other, 8, &[BLOCK], b"other, later").await;
        assert_eq!(self.other.wait_uploaded().await, Ok(()), "{case}: another's cell");
        if taken {
            let writer =
                bucket_cell::Writer::open(self.bucket.clone(), self.child, rand::random(), TOKEN);
            assert_eq!(block_on(writer).map(drop), Ok(()), "{case}: the cell that took the ID");
        }

        // Everything but the other's deleted, nothing is left of it, in the bucket or here.
        for child in &children {
            self.delete(child, case).await;
        }
        drop(parent);
        self.delete(&parent_path, case).await;
        self.collect(case);
        let keys = block_on(bucket_cell::Bucket::list(&*self.bucket, "")).unwrap();
        let kept = |cell| cell == self.other.cell() || taken && cell == self.child;
        let leaked: Vec<_> = (keys.into_iter().map(|meta| meta.key))
            .filter(|key| match layout::kind(key) {
                Kind::Segment { cell, .. }
                | Kind::Checkpoint { cell, .. }
                | Kind::Extent { cell, .. }
                | Kind::Wal { cell, .. }
                | Kind::Made { cell }
                // cladefs: a writer's per-epoch states (doc-33) go with their cell.
                | Kind::State { cell, .. } => !kept(cell),
                // cladefs: no reference stays: the cell that took the fork's child's ID holds
                // none, the fork's writers having taken back the one they wrote (TASK-395.10).
                Kind::Reference { .. } => true,
                // cladefs: nor a mirror's pin, hold or marker, in a test of one bucket
                // (TASK-633.8); nor an ephemeral cell's reference, index entry or host's
                // tombstone, none forked here (doc-25).
                Kind::Pin { .. } | Kind::ReaderPin { .. } | Kind::Hold { .. } | Kind::Mirror { .. } => true,
                Kind::Ephemeral { .. }
                | Kind::EphemeralIndex { .. }
                | Kind::Decommissioned { .. }
                | Kind::SharedWal { .. } => true,
                // cladefs: nor read evidence, which goes with its version (TASK-702.2).
                Kind::Evidence { parent, .. } => !kept(parent),
                // A deleted cell's head stays, final, fencing its writers (TASK-407), but with its
                // dead cell, removed whole, if its ID is an allocator's (TASK-455): gone, it is not
                // listed.
                Kind::Head { cell } => {
                    !kept(cell) && !self.record(cell).is_some_and(|record| record.deleted())
                }
                // References' marks stay, retired or taken back (TASK-395.13), and a tenant's KEK
                // object, for good (TASK-411.27).
                Kind::CollectorLease { .. }
                | Kind::Retired { .. }
                | Kind::ObjectIds { .. }
                | Kind::Identity
                | Kind::Buckets
                | Kind::Kek { .. } => false,
                Kind::Former { .. } => true,
                Kind::Unknown => key != bucket_cell::layout::EVENTS,
            })
            .collect();
        assert_eq!(leaked, Vec::<String>::new(), "{case}: left in the bucket");
        // But the file buckets beside the open cells their descriptions name, which outlive them,
        // and which they keep nothing in here, attached to the world's bucket instead.
        let left = std::fs::read_dir(&self.host).unwrap();
        let left = left.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let left: Vec<_> = left.filter(|name| !name.ends_with(".bucket")).collect();
        assert_eq!(left, Vec::<String>::new(), "{case}: left on the host's disk");
    }
}

/// Runs `faults` in a world of their own, checking what must hold ([`World::settle`]), and gives
/// the fork's result.
async fn run(faults: &[Fault], leftover: Leftover) -> Result<(), Option<Errno>> {
    let mut world = World::new().await;
    let forked = world.fork(faults).await;
    let errno = forked.as_ref().map(drop).map_err(crate::Error::errno);
    world.settle(forked, leftover, &format!("{faults:?}, {leftover:?}")).await;
    errno
}

/// Runs `cases`, going on past those that fail, then fails with them all: or gives what each fork
/// gave.
async fn all(
    cases: impl IntoIterator<Item = (Vec<Fault>, Leftover)>,
) -> Vec<Result<(), Option<Errno>>> {
    let (mut failed, mut forked) = (Vec::new(), Vec::new());
    for (faults, leftover) in cases {
        let running = std::panic::AssertUnwindSafe(run(&faults, leftover));
        match futures::FutureExt::catch_unwind(running).await {
            Ok(result) => forked.push(result),
            Err(panic) => {
                let said = panic.downcast_ref::<String>().cloned().unwrap_or_default();
                failed.push(format!("{faults:?}, {leftover:?}: {said}"));
            }
        }
    }
    assert!(failed.is_empty(), "{} failed:\n{}", failed.len(), failed.join("\n"));
    forked
}

/// A fork with nothing going wrong forks, and what must hold holds.
#[tokio::test(flavor = "multi_thread")]
async fn forks_with_nothing_going_wrong() {
    host();
    assert_eq!(run(&[], Leftover::Deleted).await, Ok(()));
}

/// A fork's steps come in the order [`FORK_STEPS`] says, each passed; and a failed one's cleanup's
/// in the order [`CLEANUP_STEPS`] says.
#[tokio::test(flavor = "multi_thread")]
async fn forks_take_their_steps_in_order() {
    use std::sync::Mutex;
    host();
    // Each step, in the order passed, once.
    let traced = async |faults: &[Fault]| {
        let steps = Arc::new(Mutex::new(Vec::new()));
        let guards: Vec<_> = (FORK_STEPS.into_iter().chain(CLEANUP_STEPS))
            .filter(|step| !faults.contains(&Fault::Fails(step)))
            .map(|step| {
                let steps = steps.clone();
                FailGuard::with_callback(step, move || {
                    let mut steps = steps.lock().unwrap();
                    if !steps.contains(&step) {
                        steps.push(step);
                    }
                })
                .unwrap()
            })
            .collect();
        let mut world = World::new().await;
        steps.lock().unwrap().clear();
        let _ = world.fork(faults).await;
        drop(guards);
        Arc::try_unwrap(steps).unwrap().into_inner().unwrap()
    };
    assert_eq!(traced(&[]).await, FORK_STEPS);
    let cleanup = traced(&[Fault::Fails("upload::forked")]).await;
    let cleaned: Vec<_> = cleanup.into_iter().filter(|step| !FORK_STEPS.contains(step)).collect();
    assert_eq!(cleaned, ["lifecycle::head_ended"]);
}

/// A step of a fork that fails fails the fork, and what must hold holds: but its version's drop,
/// past its child made, which the fork's caller is told of (TASK-609).
#[tokio::test(flavor = "multi_thread")]
async fn forks_failing_at_each_step() {
    host();
    let forked = all(FORK_STEPS.map(|step| (vec![Fault::Fails(step)], Leftover::Deleted))).await;
    let made = (FORK_STEPS.iter().zip(forked)).filter(|(_, forked)| forked.is_ok());
    let made: Vec<_> = made.map(|(step, _)| *step).collect();
    assert_eq!(made, ["upload::drop_versions"], "forks made though these steps failed");
}

/// What a host dying at a step of a fork leaves, deleted or opened, breaks nothing.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_dying_at_each_step_of_a_fork() {
    host();
    all(FORK_STEPS.into_iter().flat_map(|step| {
        [Leftover::Deleted, Leftover::Opened].map(|leftover| (vec![Fault::Dies(step)], leftover))
    }))
    .await;
}

/// An upload's local record of the bucket's acknowledgement, behind a fork's path ([`BEHIND_STEPS`],
/// board 16616): failing there, the fork is made or fails as the uploader's stop comes after or
/// before it; a host dying there leaves what breaks nothing, deleted or opened. What must hold holds
/// either way.
#[tokio::test(flavor = "multi_thread")]
async fn forks_whatever_befalls_an_uploads_local_record() {
    host();
    all(BEHIND_STEPS.into_iter().flat_map(|step| {
        let dies = [Leftover::Deleted, Leftover::Opened]
            .map(|leftover| (vec![Fault::Dies(step)], leftover));
        std::iter::once((vec![Fault::Fails(step)], Leftover::Deleted)).chain(dies)
    }))
    .await;
}

/// Another cell taking the child's ID, as a guest may name one that was free, whichever step of
/// the fork it comes at, keeps it, and the parent goes on.
#[tokio::test(flavor = "multi_thread")]
async fn cells_taking_the_childs_id_at_each_step() {
    host();
    all(FORK_STEPS.map(|step| (vec![Fault::Taken(step)], Leftover::Deleted))).await;
}

/// So does it whose host dies later in the fork, whatever is done with what it left.
#[tokio::test(flavor = "multi_thread")]
async fn cells_taking_the_id_of_a_fork_whose_host_dies() {
    host();
    let taken = "fork::uploaded";
    let after = FORK_STEPS.iter().position(|step| *step == taken).unwrap();
    all(FORK_STEPS[after + 1..].iter().flat_map(|&step| {
        [Leftover::Deleted, Leftover::Opened]
            .map(|leftover| (vec![Fault::Taken(taken), Fault::Dies(step)], leftover))
    }))
    .await;
}

/// How many writes the fork that `faults` go wrong in makes.
async fn writes(faults: &[Fault]) -> usize {
    let mut world = World::new().await;
    world.gated.arm(usize::MAX, Mishap::Refused, Arc::new(|| {}));
    let _ = world.fork(faults).await;
    world.gated.writes()
}

/// A write of a fork's going wrong, its answer lost or the host dying as it goes, a dead host's
/// PUT landing late, breaks nothing.
#[tokio::test(flavor = "multi_thread")]
async fn each_write_of_a_fork_going_wrong() {
    host();
    let count = writes(&[]).await;
    assert!(count >= 3, "a fork's segment, its child's record, its checkpoint: {count}");
    all((0..count).flat_map(|write| {
        MISHAPS.map(|mishap| (vec![Fault::Write(write, mishap)], Leftover::Deleted))
    }))
    .await;
}

/// TASK-150.1: a pass of the collector, which nothing keeps away from any step of a fork, just
/// before each of the fork's writes takes nothing a cell holds, or is about to.
#[tokio::test(flavor = "multi_thread")]
async fn each_write_of_a_fork_meeting_the_collector() {
    host();
    all((0..writes(&[]).await)
        .map(|write| (vec![Fault::Write(write, Mishap::Collected)], Leftover::Deleted)))
    .await;
}

/// Where a fork may fail for what its cleanup finds: nothing of it in object storage, its version
/// named and no child's record yet, its child's record being made, and made; and its child's
/// open cell made.
const FAILING_FOR_CLEANUPS: [&str; 5] =
    ["version::committed", "fork::uploaded", "version::referred", "fork::recorded", "fork::made"];

/// A failed fork's cleanup failing, or its host dying, at each step, or a write of it going wrong,
/// leaves nothing here, and in the bucket what stands, as an orphan, which an operator deletes.
#[tokio::test(flavor = "multi_thread")]
async fn cleanups_of_failed_forks_going_wrong_at_each_step() {
    host();
    all(FAILING_FOR_CLEANUPS.into_iter().flat_map(|first| {
        CLEANUP_STEPS.into_iter().flat_map(move |step| {
            let first = Fault::Fails(first);
            [
                (vec![first, Fault::Fails(step)], Leftover::Deleted),
                (vec![first, Fault::Dies(step)], Leftover::Deleted),
            ]
        })
    }))
    .await;
}

/// So does a write of the cleanup's going wrong.
#[tokio::test(flavor = "multi_thread")]
async fn each_write_of_a_failed_forks_cleanup_going_wrong() {
    host();
    let mut cases = Vec::new();
    for first in FAILING_FOR_CLEANUPS {
        let first = Fault::Fails(first);
        for write in 0..writes(&[first]).await {
            let mishaps =
                MISHAPS.map(|mishap| (vec![first, Fault::Write(write, mishap)], Leftover::Deleted));
            cases.extend(mishaps);
        }
    }
    all(cases).await;
}

/// TASK-79.78: a fork whose host was lost with its disk once its child's record was made, before
/// anything else came of it, is an orphan: a live cell no host holds. The collector keeps what it
/// inherited, though its parent freed it, as it cannot
/// tell it from a cell held idle; an operator finds it among the live cells, as `cladefs-gc
/// --cells` does, and deletes it, whichever placement took it last, as `--delete-cell` does;
/// and once the version it was forked from is dropped too, the next pass frees what only they held.
#[tokio::test(flavor = "multi_thread")]
async fn forks_orphaned_by_a_lost_host_keep_what_they_inherited_until_deleted() {
    host();
    let mut world = World::new().await;
    let large = world.held.last().unwrap().0;
    let _ = world.fork(&[Fault::Dies("fork::recorded")]).await;
    assert!(world.dead.load(Ordering::SeqCst), "the host lives");

    let moved = world.temp.path().join("moved");
    let parent =
        kept_in(&moved, (1 << 30, Some(world.cell)), &world.bucket, options()).await.unwrap();
    let reopen = moved.clone();
    assert!(world.record(world.child).is_some_and(|record| !record.deleted()), "no orphan");
    let state = block_on(bucket_cell::recover(&*world.bucket, world.cell, None));
    let key = state.unwrap().state.extents[&large].key.clone();
    assert!(matches!(layout::kind(&key), Kind::Extent { .. }), "{key}");
    for (extent, _) in &world.held {
        parent.free(*extent).unwrap();
    }
    parent.commit(None).await.unwrap();
    assert_eq!(parent.wait_uploaded().await, Ok(()));
    drop(parent);
    let stored = || {
        let listed = block_on(bucket_cell::Bucket::list(&*world.bucket, "")).unwrap();
        listed.iter().any(|meta| meta.key.as_str() == &*key)
    };
    world.collect("orphaned");
    assert!(stored(), "what the fork inherited went while it is live");

    let held = [world.cell, world.other.cell()];
    let orphans: Vec<_> = world.live().into_iter().filter(|live| !held.contains(live)).collect();
    assert_eq!(orphans, [world.child]);
    assert_eq!(block_on(lifecycle::delete(&*world.bucket, world.child, 9, u64::MAX)), Ok(()));
    // The version the fork was made from, its host dead before dropping it, keeps the origin
    // until it is dropped.
    world.collect("deleted");
    assert!(stored(), "the origin went while the fork's version names it");
    let parent = world.open(&reopen).await.unwrap();
    let versions = parent.versions().await.into_iter().map(|version| version.id).collect();
    parent.drop_versions(&versions).await.unwrap();
    crate::test_checkpoints::checkpointed(&parent, &world.bucket).await;
    drop(parent);
    world.collect("dropped");
    assert!(!stored(), "what the fork inherited stayed once it was deleted");
}

/// What a seed sets ([`plan`]), on top of the host dying at a step if it is odd.
fn seeded(seed: u64) -> (Vec<Fault>, Leftover) {
    let planned = plan(seed).into_iter().map(|(step, actions)| {
        let passes = actions.split('*').next().unwrap().parse().unwrap();
        Fault::FailsAfter(step, passes)
    });
    let dies = FORK_STEPS[seed as usize / 2 % FORK_STEPS.len()];
    let leftover = if seed % 4 == 1 { Leftover::Opened } else { Leftover::Deleted };
    (planned.chain((seed % 2 == 1).then_some(Fault::Dies(dies))).collect(), leftover)
}

/// Faults a seed picks, several to a fork, its cleanup and the daemon's steps among them: a failure
/// says the seed; CLADEFS_FAULT_SEED says which to run alone.
#[tokio::test(flavor = "multi_thread")]
async fn faults_a_seed_picks() {
    host();
    let seeds = match std::env::var("CLADEFS_FAULT_SEED") {
        Ok(seed) => {
            let seed = seed.parse().unwrap();
            seed..seed + 1
        }
        Err(_) => 0..64,
    };
    all(seeds.map(seeded)).await;
}

/// Board 5546 AC #2 / TASK-639 (board 2708): when `OpenCell::fork` fails at `fork::uploaded`
/// (after committing a scratch version and before `fork_through_on`), the undo path drops that
/// scratch version so the parent cell's head does not leak it.
#[tokio::test(flavor = "multi_thread")]
async fn failed_fork_at_upload_drops_its_scratch_version() {
    host();
    let mut world = World::new().await;
    let parent_cell = world.parent.as_ref().unwrap().cell();
    let forked = world.fork(&[Fault::Fails("fork::uploaded")]).await;
    assert!(forked.is_err(), "expected fork::uploaded fault to fail fork");
    let head = bucket_cell::head::get(&*world.bucket, parent_cell).await.unwrap().unwrap();
    assert!(
        head.versions.is_empty(),
        "failed fork at fork::uploaded leaked scratch version(s): {:?}",
        head.versions
    );
    world
        .settle(forked, Leftover::Deleted, "failed_fork_at_upload_drops_its_scratch_version")
        .await;
}
