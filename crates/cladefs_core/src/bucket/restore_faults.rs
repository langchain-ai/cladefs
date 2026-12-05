// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Restores of one version on several hosts with something going wrong at each of their steps
//! (TASK-158), as [`super::fork_faults`] has it for a fork: a step of a fork of an open cell at a
//! version failing, on each host; its host dying there; or, there, other hosts restoring the
//! version and a pass of the collector running, or the version being dropped; or a write of it
//! going wrong. Then, whatever came of it, what [`Hosts::settle`] checks: no fork told it was made
//! lost anything, though only the version keeps what it holds, its cell having freed all of it
//! since; no restore wrote a segment of the cell's; every other host restores it still; and nothing
//! is left once everything is deleted.

use super::fork_faults::{self, Leftover, MISHAPS, commit, host, options};
use super::tests::{Gated, Mishap, kept_in, naming, reopened, restart};
use crate::faults::RESTORE_STEPS;
use crate::{CellRole, Errno, ExtentId, OpenCell};
use bucket_cell::layout::{self, Kind};
use bucket_cell::lifecycle;
use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
use fail::FailGuard;
use futures::executor::block_on;
use object_store::memory::InMemory;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// How many hosts hold an open cell at the version, none of them its cell's writer.
const HOSTS: usize = 3;

/// What goes wrong in a restore on one of the hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The step of this name fails.
    Fails(&'static str),
    /// The host dies at the step of this name.
    Dies(&'static str),
    /// At the step of this name, every other host restores the version, and a pass of the collector
    /// runs, deleting what is free at once.
    Raced(&'static str),
    /// At the step of this name, the version is dropped, and a pass of the collector runs.
    Deleted(&'static str),
    /// So, and then the host dies: what it leaves, in the middle of its fork, nothing keeps.
    DeletedAndDies(&'static str),
    /// This goes wrong with the write numbered so, counting from the restore's first.
    Write(usize, Mishap),
}

/// A bucket, and the hosts of one version in it: its cell has freed what it held since.
struct Hosts {
    temp: tempfile::TempDir,
    bucket: Arc<RoutedBucket>,
    gated: Vec<Arc<Gated>>,
    /// Each host's disk: a dead host's, its copy, restarted.
    disks: Vec<PathBuf>,
    /// Each host's copy of the version, open, but for one that died.
    copies: Vec<Option<Arc<OpenCell>>>,
    /// The open cell whose cell's version it is, and the version.
    source: Option<Arc<OpenCell>>,
    version: u64,
    /// The segments of its cell's in the bucket as the hosts were made, which no restore adds to.
    segments: Vec<String>,
    /// What the version holds, and its root.
    held: Vec<(ExtentId, Vec<u8>)>,
    /// The forks made, by their cells, with their open cells' paths.
    children: Arc<Mutex<Vec<(crate::CellId, PathBuf)>>>,
    /// Whether a host died.
    dead: Arc<AtomicBool>,
    /// Whether the version was dropped.
    deleted: Arc<AtomicBool>,
}

/// Where a host's copy of the version is on its disk.
fn copy_at(disk: &Path) -> PathBuf {
    disk.join("copy")
}

/// The keys of the segments of `cell` in `bucket`.
fn segments_of(bucket: &Arc<RoutedBucket>, of: crate::CellId) -> Vec<String> {
    let keys = block_on(bucket_cell::Bucket::list(&**bucket, "")).unwrap();
    let segments = keys.into_iter().map(|meta| meta.key);
    segments
        .filter(|key| matches!(layout::kind(key), Kind::Segment { cell, .. } if cell == of))
        .collect()
}

/// The bytes the version's extents hold, as `bucket` has them for the fork `child`: read under the
/// keys its record keeps, its cell's KEK unwrapped by the host's KMS, if it has one
/// (TASK-411.4).
fn in_bucket(
    bucket: &Arc<RoutedBucket>,
    child: crate::CellId,
) -> Result<Vec<(ExtentId, Vec<u8>)>, String> {
    block_on(async {
        let record =
            bucket_cell::head::get(&**bucket, child).await.map_err(|err| err.to_string())?;
        let record = record.ok_or("no record")?;
        let origin = record.origin();
        let kms = crate::bucket::kms().map_err(|err| err.to_string())?;
        let keys = bucket_cell::keys::writing(&**bucket, &kms, child, &record).await;
        let keys = keys.map_err(|err| err.to_string())?;
        let recovering = bucket_cell::recovery::recover_under(&**bucket, child, origin, &keys);
        let state = recovering.await.map_err(|err| err.to_string())?.state;
        let memory = bucket_cell::fetch::Memory::new();
        let _held = memory.keys().hold(keys);
        let budget = bucket_cell::fetch::Budget::new(bucket_cell::fetch::Limits::UNBOUNDED);
        let fetcher = bucket_cell::fetch::Fetcher::new(bucket.clone(), budget, memory, None);
        let mut read = Vec::new();
        for (extent, location) in &state.extents {
            let demand = bucket_cell::fetch::Priority::Demand;
            let bytes = fetcher.read(*extent, location, 0, location.len, demand).await;
            read.push((*extent, bytes.map_err(|err| err.to_string())?));
        }
        Ok(read)
    })
}

/// Deletes `cell` as an operator does, as `holder`, of no placement.
async fn operator_delete(
    bucket: &Arc<RoutedBucket>,
    cell: crate::CellId,
    holder: u64,
) -> Result<(), bucket_cell::Error> {
    lifecycle::delete(&**bucket, cell, holder, u64::MAX).await
}

impl Hosts {
    async fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let memory: Arc<dyn object_store::ObjectStore> = Arc::new(InMemory::new());
        let bucket = Arc::new(ObjectBucket::new(memory.clone(), "").unrouted());
        let gated: Vec<_> = (0..HOSTS).map(|_| Arc::new(Gated::over(memory.clone()))).collect();
        let reached = |host: usize| Arc::new(ObjectBucket::new(gated[host].clone(), "").unrouted());
        let disks: Vec<_> =
            (0..HOSTS).map(|host| temp.path().join(format!("host{host}"))).collect();
        for disk in &disks {
            std::fs::create_dir(disk).unwrap();
        }
        // The version's cell is written on no host restoring it: no host's death takes its writer.
        let source = kept_in(temp.path().join("source"), (1 << 30, None), &bucket, options()).await;
        let source = source.unwrap();
        let lens = [fork_faults::BLOCK, 4 << 20];
        let held = commit(&source, 1, &lens, b"root").await;
        let version = source.make_version(None).await.unwrap();
        for (extent, _) in &held {
            source.free(*extent).unwrap();
        }
        source.commit(Some(b"later")).await.unwrap();
        // Another fork, gone: a checkpoint past the version's, so that only the version keeps
        // that, and what it names is all gone once nothing keeps it: its state too, not just its
        // data.
        let later = disks[0].join("later");
        source.fork_to(&later, crate::host_cell::new_alone()).await.unwrap();
        OpenCell::delete(&later, Some(&bucket)).await.unwrap();

        source.wait_uploaded().await.unwrap();
        let mut copies = Vec::new();
        for (host, disk) in disks.iter().enumerate() {
            let path = copy_at(disk);
            {
                let url = super::tests::url_of(&reached(host));
                let description = local_cell::Description {
                    block_size: OpenCell::BLOCK_SIZE,
                    capacity: 1 << 30,
                    cell: source.cell(),
                };
                let kind = bucket_cell::cell::Kind::Disk;
                host_fs::may_block(|| {
                    OpenCell::create_at_version(&path, (&url, kind), description, version)
                })
                .unwrap();
            }
            let copy = reopened(&path, options()).await.unwrap();
            assert_eq!(copy.access().role, CellRole::Version, "host {host} holds no copy");
            copies.push(Some(Arc::new(copy)));
        }
        let segments = segments_of(&bucket, source.cell());
        Self {
            temp,
            bucket,
            gated,
            disks,
            copies,
            source: Some(Arc::new(source)),
            version,
            segments,
            held,
            children: Default::default(),
            dead: Default::default(),
            deleted: Default::default(),
        }
    }

    /// Sweeps of the collector over every cell, deleting what is free at once, until two in a row
    /// delete nothing: a dead cell's pass retires the references the version's cell keeps its
    /// state for, which that cell's next pass reclaims (TASK-395.4).
    fn collect(bucket: &Arc<RoutedBucket>, case: &str) {
        let collected = bucket_cell::testing::collect_until_quiet(&**bucket);
        block_on(collected).unwrap_or_else(|err| panic!("{case}: the collector: {err}"));
    }

    /// Asserts no restore wrote a segment of the version's cell: those there were there as the
    /// hosts were made, the collector having reclaimed some since.
    fn check_unwritten(&self, case: &str) {
        let cell = self.source.as_ref().unwrap().cell();
        let written: Vec<_> = (segments_of(&self.bucket, cell).into_iter())
            .filter(|segment| !self.segments.contains(segment))
            .collect();
        assert_eq!(written, Vec::<String>::new(), "{case}: the cell was written");
    }

    /// Asserts the fork `child` holds what the version held, in the bucket, and, its open cell at
    /// `path`, opened, reads it and goes on.
    async fn check_fork(&self, child: crate::CellId, path: &Path, case: &str) {
        let mut read = in_bucket(&self.bucket, child).unwrap_or_else(|err| panic!("{case}: {err}"));
        read.sort();
        let mut held = self.held.clone();
        held.sort();
        assert!(read == held, "{case}: fork {child} holds other extents");
        naming(path, &self.bucket);
        let open_cell = reopened(path, options()).await.unwrap();
        assert_eq!(open_cell.root(), Ok(b"root".to_vec()), "{case}");
        let own = commit(&open_cell, 5, &[fork_faults::BLOCK], b"child").await;
        assert_eq!(open_cell.wait_uploaded().await, Ok(()), "{case}");
        assert!(
            fork_faults::read(&open_cell, own[0].0, fork_faults::BLOCK).await == own[0].1,
            "{case}"
        );
    }

    /// Restores the version on `host`, to a new child at `name` on its disk, and gives what that
    /// gave: the child noted, if made.
    async fn restore(&mut self, host: usize, name: &str) -> Result<(), Option<Errno>> {
        let path = self.disks[host].join(name);
        let child = crate::host_cell::new_alone();
        let copy = self.copies[host].as_ref().expect("a host's copy");
        let forked = copy.fork_to(&path, child).await.map_err(|err| err.errno());
        if forked.is_ok() {
            self.children.lock().unwrap().push((child, path));
        }
        forked
    }

    /// Arms `fault`, for a restore on `host` of the child whose open cell will be at `name`.
    fn arm(&self, host: usize, fault: Fault) -> Option<FailGuard> {
        let once = Arc::new(AtomicBool::new(false));
        // What the faults do off the host's thread, on threads of their own, awaited on the
        // test's runtime: a failpoint's callback is no task's.
        let runtime = tokio::runtime::Handle::current();
        let guard = match fault {
            Fault::Fails(step) => FailGuard::new(step, "1*return"),
            Fault::Dies(step) => {
                let die = self.death(host);
                FailGuard::with_callback(step, move || die())
            }
            Fault::Raced(step) => {
                let others: Vec<_> = (0..HOSTS).filter(|&other| other != host).collect();
                let copies: Vec<_> = (others.iter())
                    .map(|&other| (self.copies[other].clone().unwrap(), self.disks[other].clone()))
                    .collect();
                let (bucket, children) = (self.bucket.clone(), self.children.clone());
                FailGuard::with_callback(step, move || {
                    if once.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    // Off this host's thread, which may be on a runtime of its own.
                    let (copies, bucket, children) =
                        (copies.clone(), bucket.clone(), children.clone());
                    let runtime = runtime.clone();
                    let raced = std::thread::spawn(move || {
                        runtime.block_on(async {
                            for (copy, disk) in copies {
                                let child = crate::host_cell::new_alone();
                                let path = disk.join("raced");
                                copy.fork_to(&path, child).await.unwrap();
                                children.lock().unwrap().push((child, path));
                            }
                        });
                        Self::collect(&bucket, "raced");
                    });
                    raced.join().unwrap();
                })
            }
            Fault::Deleted(step) | Fault::DeletedAndDies(step) => {
                let (bucket, version) = (self.bucket.clone(), self.version);
                let source = self.source.clone().unwrap();
                let deleted = self.deleted.clone();
                let die = matches!(fault, Fault::DeletedAndDies(_)).then(|| self.death(host));
                FailGuard::with_callback(step, move || {
                    if once.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let (bucket, source) = (bucket.clone(), source.clone());
                    deleted.store(true, Ordering::SeqCst);
                    let runtime = runtime.clone();
                    let deleting = std::thread::spawn(move || {
                        runtime.block_on(source.drop_versions(&[version].into())).unwrap();
                        Self::collect(&bucket, "the version dropped");
                    });
                    deleting.join().unwrap();
                    if let Some(die) = &die {
                        die();
                    }
                })
            }
            Fault::Write(write, mishap) => {
                let bucket = self.bucket.clone();
                let act: Arc<dyn Fn() + Send + Sync> = match mishap {
                    Mishap::Collected => Arc::new(move || Self::collect(&bucket, "a write")),
                    _ => self.death(host),
                };
                self.gated[host].arm(write, mishap, act);
                return None;
            }
        };
        Some(guard.unwrap())
    }

    /// What `host`'s dying does: its disk, as it is, copied and restarted, then it cut off.
    fn death(&self, host: usize) -> Arc<dyn Fn() + Send + Sync> {
        let (gated, dead) = (self.gated[host].clone(), self.dead.clone());
        let (from, to) = (self.disks[host].clone(), self.restarted());
        Arc::new(move || {
            if !dead.swap(true, Ordering::SeqCst) {
                restart(&from, &to);
                gated.sever();
            }
        })
    }

    /// Where a dead host restarts.
    fn restarted(&self) -> PathBuf {
        self.temp.path().join("restarted")
    }

    /// Runs a restore on `host`, with `fault` going wrong: and what must hold, `leftover` being
    /// what is done with what a dead host left.
    async fn run(
        mut self,
        host: usize,
        fault: Option<Fault>,
        leftover: Leftover,
    ) -> Result<(), Option<Errno>> {
        let case = format!("host {host}, {fault:?}, {leftover:?}");
        let guard = fault.and_then(|fault| self.arm(host, fault));
        let handle = self.disks[host].join("child");
        let child = crate::host_cell::new_alone();
        let forked = self.copies[host].as_ref().unwrap().fork_to(&handle, child).await;
        let forked = forked.map_err(|err| err.errno());
        drop(guard);
        let dead = self.dead.load(Ordering::SeqCst);
        if dead {
            self.copies[host] = None;
            self.disks[host] = self.restarted();
            let path = copy_at(&self.disks[host]);
            naming(&path, &self.bucket);
            match reopened(&path, options()).await {
                Ok(copy) => self.copies[host] = Some(Arc::new(copy)),
                Err(err) => {
                    assert!(
                        self.deleted.load(Ordering::SeqCst),
                        "{case}: the cell directory at the version: {err}"
                    );
                }
            }
        }
        self.settle(host, child, forked, leftover, &case).await;
        forked
    }

    /// What must hold, whatever the restore of `child` on `host` gave.
    async fn settle(
        mut self,
        host: usize,
        child: crate::CellId,
        forked: Result<(), Option<Errno>>,
        leftover: Leftover,
        case: &str,
    ) {
        Self::collect(&self.bucket, case);
        let handle = self.disks[host].join("child");
        let told = forked.is_ok() && !self.dead.load(Ordering::SeqCst);
        let opened = async || {
            naming(&handle, &self.bucket);
            reopened(&handle, options()).await.map(drop).map_err(|err| err.to_string())
        };
        if told || handle.exists() && leftover == Leftover::Opened && opened().await.is_ok() {
            self.children.lock().unwrap().push((child, handle.clone()));
        } else if handle.exists() {
            let unmade = local_cell::upload::blocking(|| {
                local_cell::unmade_marked_host_on(crate::Host::process().local(), &handle)
            })
            .unwrap_or_else(|err| panic!("{case}: checking unmade state: {err}"));
            let has_identity_or_unmade = handle.join(local_cell::DESCRIPTION).exists()
                || handle.join("store.deleted").exists()
                || unmade;
            let deleted = OpenCell::delete(&handle, Some(&self.bucket)).await;
            if has_identity_or_unmade {
                assert_eq!(deleted.map_err(|err| err.to_string()), Ok(()), "{case}: deleting it");
            } else {
                // Board 15630 / board 15760 / board 15940: a crash after `create_cell_dir_inode`
                // and before `UNMADE` or `store` were written leaves an empty unmarked directory;
                // `OpenCell::delete` removes it locally and reports `ENOENT`
                // (`LocalRemovedMissingMetadata`).
                assert_eq!(
                    deleted.as_ref().err().and_then(|err| err.errno()),
                    Some(Errno::ENOENT),
                    "{case}: deleting empty pre-store directory must report ENOENT: {deleted:?}"
                );
            }
            assert!(!handle.exists(), "{case}: it is there still");
        }
        // What the dead host had going, after what was done with what it left.
        self.gated[host].land_late();
        Self::collect(&self.bucket, case);
        self.check_unwritten(case);
        // What a restore whose host died left standing in the bucket, no open cell holding it, an
        // operator finds among the live cells, and deletes (TASK-165.7).
        let mut named = vec![self.source.as_ref().unwrap().cell()];
        named.extend(self.children.lock().unwrap().iter().map(|(child, _)| *child));
        let live = block_on(bucket_cell::testing::live(&*self.bucket)).unwrap();
        let orphans: Vec<_> = live.into_keys().filter(|live| !named.contains(live)).collect();
        if !orphans.is_empty() {
            assert!(!told, "{case}: a restore made left orphans: {orphans:x?}");
            assert_eq!(orphans, [child], "{case}: orphans");
            let deleted = operator_delete(&self.bucket, child, rand::random()).await;
            assert_eq!(deleted, Ok(()), "{case}: deleting the orphan");
            Self::collect(&self.bucket, case);
        }

        // Every host restores it still: none's copy went stale. None, once it is dropped, of
        // which what the fork leaves goes with it.
        let deleted = self.deleted.load(Ordering::SeqCst);
        for other in 0..HOSTS {
            if self.copies[other].is_some() {
                let restored = self.restore(other, "again").await;
                let expected = if deleted { Err(Some(Errno::ENOENT)) } else { Ok(()) };
                assert_eq!(restored, expected, "{case}: host {other} restores it");
                assert_eq!(self.disks[other].join("again").exists(), !deleted, "{case}");
            }
        }
        // Whatever passes came, each holds what it was told.
        Self::collect(&self.bucket, case);
        let children = self.children.lock().unwrap().clone();
        for (child, path) in &children {
            self.check_fork(*child, path, case).await;
        }

        // The version goes: what its forks hold stays, for as long as they live.
        self.copies.clear();
        if !deleted {
            let source = self.source.as_ref().unwrap();
            let dropped =
                source.drop_versions(&[self.version].into()).await.map_err(|err| err.errno());
            assert_eq!(dropped, Ok(()), "{case}");
        }
        Self::collect(&self.bucket, case);
        for (child, _) in &children {
            let read = in_bucket(&self.bucket, *child).map(|read| read.len());
            assert_eq!(read, Ok(self.held.len() + 1), "{case}: {child}");
        }

        // Everything deleted, nothing is left of it.
        for (_, path) in &children {
            let deleted = OpenCell::delete(path, Some(&self.bucket)).await;
            assert_eq!(deleted.map_err(|err| err.to_string()), Ok(()), "{case}: deleting a fork");
        }
        let source = self.source.take().unwrap();
        let cell = source.cell();
        drop(source);
        for disk in &self.disks {
            let copy = copy_at(disk);
            if copy.exists() {
                OpenCell::delete(&copy, None).await.unwrap();
            }
        }
        let gone = operator_delete(&self.bucket, cell, rand::random()).await;
        assert_eq!(gone, Ok(()), "{case}");
        Self::collect(&self.bucket, case);
        let keys = block_on(bucket_cell::Bucket::list(&*self.bucket, "")).unwrap();
        let leaked: Vec<_> = (keys.into_iter().map(|meta| meta.key))
            .filter(|key| match layout::kind(key) {
                // TASK-395.10: every reference retired, whether its child got a record or not.
                Kind::Reference { .. }
                | Kind::Segment { .. }
                | Kind::Checkpoint { .. }
                | Kind::Extent { .. }
                | Kind::Former { .. } => true,
                // A head is left over if its cell lives (TASK-407, TASK-515).
                Kind::Head { cell } => {
                    let head = block_on(bucket_cell::head::get(&*self.bucket, cell)).unwrap();
                    !head.is_some_and(|head| head.deleted())
                }
                // cladefs: a block of object IDs taken stays for good (TASK-364), as does the
                // bucket's identity (TASK-633.9), a reference's mark, retired or taken back
                // (TASK-395.13), and a tenant's KEK object (TASK-411.27).
                Kind::CollectorLease { .. }
                | Kind::ObjectIds { .. }
                | Kind::Identity
                | Kind::Buckets
                | Kind::Kek { .. }
                | Kind::Retired { .. } => false,
                Kind::Unknown => key != bucket_cell::layout::EVENTS,
                _ => true,
            })
            .collect();
        assert_eq!(leaked, Vec::<String>::new(), "{case}: left in the bucket");
    }
}

/// Runs `cases`, each in hosts of its own, going on past those that fail, then fails with them all:
/// or gives what each restore gave.
async fn all(
    cases: impl IntoIterator<Item = (usize, Option<Fault>, Leftover)>,
) -> Vec<Result<(), Option<Errno>>> {
    let (mut failed, mut restored) = (Vec::new(), Vec::new());
    for (host, fault, leftover) in cases {
        let running = async { Hosts::new().await.run(host, fault, leftover).await };
        match futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(running)).await {
            Ok(result) => restored.push(result),
            Err(panic) => {
                let said = panic.downcast_ref::<String>().cloned().unwrap_or_default();
                failed.push(format!("host {host}, {fault:?}, {leftover:?}: {said}"));
            }
        }
    }
    assert!(failed.is_empty(), "{} failed:\n{}", failed.len(), failed.join("\n"));
    restored
}

/// Each host in turn, with `fault`, whatever is done with what it leaves.
fn on_each_host(fault: Fault) -> impl Iterator<Item = (usize, Option<Fault>, Leftover)> {
    (0..HOSTS).flat_map(move |host| {
        [Leftover::Deleted, Leftover::Opened].map(|leftover| (host, Some(fault), leftover))
    })
}

/// A restore on each host with nothing going wrong restores, and what must hold holds.
#[tokio::test(flavor = "multi_thread")]
async fn restores_with_nothing_going_wrong() {
    host();
    let restored = all((0..HOSTS).map(|host| (host, None, Leftover::Deleted))).await;
    assert_eq!(restored, vec![Ok(()); HOSTS]);
}

/// A restore's steps come in the order [`RESTORE_STEPS`] says, each passed, and none of a fork's
/// on a cell with a writer: no upload, no segment, no acknowledgement.
#[tokio::test(flavor = "multi_thread")]
async fn restores_take_their_steps_in_order() {
    use crate::faults::FORK_STEPS;
    use std::sync::Mutex;
    host();
    let hosts = Hosts::new().await;
    let steps = Arc::new(Mutex::new(Vec::new()));
    let guards: Vec<_> = (FORK_STEPS.into_iter().chain(RESTORE_STEPS))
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
    let copy = hosts.copies[1].as_ref().unwrap();
    copy.fork_to(hosts.disks[1].join("child"), crate::host_cell::new_alone()).await.unwrap();
    drop(guards);
    assert_eq!(*steps.lock().unwrap(), RESTORE_STEPS);
}

/// A step of a restore failing on any host fails it, and what must hold holds.
#[tokio::test(flavor = "multi_thread")]
async fn restores_failing_at_each_step_on_each_host() {
    host();
    let cases = RESTORE_STEPS.into_iter().flat_map(|step| on_each_host(Fault::Fails(step)));
    let cases: Vec<_> = cases.collect();
    let restored = all(cases.clone()).await;
    let made = cases.iter().zip(&restored).filter(|(_, result)| result.is_ok());
    assert_eq!(made.count(), 0, "restores made though a step of them failed");
}

/// What a host dying at a step of a restore leaves, deleted or opened, breaks nothing, on any host.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_dying_at_each_step_of_a_restore() {
    host();
    all(RESTORE_STEPS.into_iter().flat_map(|step| on_each_host(Fault::Dies(step)))).await;
}

/// At each step of a restore, every other host restoring the version and a pass of the collector
/// take nothing from it, and it restores.
#[tokio::test(flavor = "multi_thread")]
async fn restores_racing_others_and_the_collector_at_each_step() {
    host();
    let restored =
        all(RESTORE_STEPS.into_iter().flat_map(|step| on_each_host(Fault::Raced(step)))).await;
    assert!(restored.iter().all(Result::is_ok), "{restored:?}");
}

/// The version dropped, and a pass of the collector, at each step of a restore: it fails with
/// `ENOENT`, leaving nothing, if it hadn't been made; and if it had, it holds all it held.
#[tokio::test(flavor = "multi_thread")]
async fn versions_dropped_at_each_step_of_a_restore() {
    host();
    let restored =
        all(RESTORE_STEPS.into_iter().flat_map(|step| on_each_host(Fault::Deleted(step)))).await;
    let unexpected =
        restored.iter().filter(|result| !matches!(result, Ok(()) | Err(Some(Errno::ENOENT))));
    assert_eq!(unexpected.collect::<Vec<_>>(), Vec::<&Result<(), Option<Errno>>>::new());
    assert!(restored.iter().any(Result::is_ok), "no restore outlived the version's dropping");
    assert!(restored.iter().any(Result::is_err), "no restore failed for it");
}

/// A version dropped, and what it named collected, with a fork of it being made whose host dies
/// there, on any host: its record, being made, names what is gone, which must stop no pass of the
/// collector, and what it left goes, or fails to open, whatever is done with it.
#[tokio::test(flavor = "multi_thread")]
async fn versions_dropped_as_hosts_die_in_the_middle_of_a_restore() {
    host();
    let steps = ["version::record", "version::recorded", "version::referred", "version::checked"];
    all(steps.into_iter().flat_map(|step| on_each_host(Fault::DeletedAndDies(step)))).await;
}

/// A restore's writes: its child's record, and the record saying it is made.
const WRITES: usize = 2;

/// A write of a restore going wrong, its answer lost or the host dying as it goes, a dead host's
/// PUT landing late, or a pass of the collector just before it, breaks nothing, on any host.
#[tokio::test(flavor = "multi_thread")]
async fn each_write_of_a_restore_going_wrong() {
    host();
    let mishaps: Vec<_> = MISHAPS.into_iter().chain([Mishap::Collected]).collect();
    all((0..WRITES).flat_map(|write| {
        let mishaps = mishaps.clone();
        mishaps.into_iter().flat_map(move |mishap| on_each_host(Fault::Write(write, mishap)))
    }))
    .await;
}

/// TASK-411.4: the host's KMS holding the default tenant's KEK, which every open cell, copy and
/// restore here is of: their cells encrypted, each restore's child keeping the keys it inherits
/// rewrapped under its own cell's KEK. Returns what keeps the KMS's directory.
fn encrypted() -> tempfile::TempDir {
    let keys = tempfile::tempdir().unwrap();
    let kms = extent_keys::kms::LocalKms::open(keys.path().join("kms")).unwrap();
    kms.create(crate::host_cell::DEFAULT_TENANT).unwrap();
    crate::bucket::set_kms(Arc::new(kms)).unwrap();
    keys
}

/// TASK-411.4: `restores_with_nothing_going_wrong`, encrypted: every restore's child keeps the
/// keys it inherits, and reads, as what must hold checks.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_restores_with_nothing_going_wrong() {
    host();
    let _kms = encrypted();
    let restored = all((0..HOSTS).map(|host| (host, None, Leftover::Deleted))).await;
    assert_eq!(restored, vec![Ok(()); HOSTS]);
    let hosts = Hosts::new().await;
    let copy = hosts.copies[1].as_ref().unwrap();
    let child = crate::host_cell::new_alone();
    copy.fork_to(hosts.disks[1].join("child"), child).await.unwrap();
    let record = block_on(bucket_cell::head::get(&*hosts.bucket, child)).unwrap().unwrap();
    let source = hosts.source.as_ref().unwrap().cell();
    let inherited: Vec<_> = record.inherited.iter().map(|had| had.cell).collect();
    assert_eq!((record.deks.len(), inherited), (1, vec![source]));
}

/// TASK-411.4: `restores_failing_at_each_step_on_each_host`, encrypted.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_restores_failing_at_each_step_on_each_host() {
    host();
    let _kms = encrypted();
    let cases = RESTORE_STEPS.into_iter().flat_map(|step| on_each_host(Fault::Fails(step)));
    let cases: Vec<_> = cases.collect();
    let restored = all(cases.clone()).await;
    let made = cases.iter().zip(&restored).filter(|(_, result)| result.is_ok());
    assert_eq!(made.count(), 0, "restores made though a step of them failed");
}

/// TASK-411.4: `hosts_dying_at_each_step_of_a_restore`, encrypted: what a host dying in the
/// middle of an encrypted restore leaves, its child's keys given or not, breaks nothing.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_hosts_dying_at_each_step_of_a_restore() {
    host();
    let _kms = encrypted();
    all(RESTORE_STEPS.into_iter().flat_map(|step| on_each_host(Fault::Dies(step)))).await;
}
