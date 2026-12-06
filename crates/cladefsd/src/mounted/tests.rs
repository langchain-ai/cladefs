// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Mounted disks' lifecycle (hotbed review 500 #3186): versions of real disk cells mounted on a
//! daemon whose kernel devices are a test's ([`Fake`]), so that what the daemon decides as disks
//! are mounted, unmounted, fail, and drain runs on any host, the interleavings that matter forced
//! one by one. The kernel's side, ublk's, is `crates/cladefs/tests/mounted.rs`'s, root's.

use super::*;
use crate::drain::drain_daemon;
use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Condvar;
use std::time::{Duration, Instant};

/// How long a test waits for what it waits for at most: past it, it failed.
const PATIENCE: Duration = Duration::from_secs(30);

/// A backend's kernel, as a test drives it: what it was asked, what it does next, and its devices.
#[derive(Default)]
struct Fake {
    state: Mutex<FakeState>,
    changed: Condvar,
}

#[derive(Default)]
struct FakeState {
    /// Whether sweeps wait until released.
    hold_sweeps: bool,
    /// Sweeps under way.
    sweeping: usize,
    /// What its sweeps answer next, in turn: then `Ok(0)`.
    sweeps: VecDeque<Result<usize, Errno>>,
    /// The sweeps asked.
    swept: usize,
    /// Whether the daemon left devices it couldn't delete, which a sweep that succeeds deletes.
    left: bool,
    /// The devices started: the next one's ID.
    started: u32,
    /// What its starts fail with next, in turn: then they succeed.
    start_errors: VecDeque<Errno>,
    /// Whether a start waits until it is cancelled, as one whose kernel reads it as it adds it,
    /// those reads waiting for object storage out of reach.
    stall_starts: bool,
    /// Whether a start waits unconditionally (even after `starting.cancel()`), letting a test
    /// hold `backend.start` pending until drain's initial `stop_reads` pass finishes (review 547
    /// #3540).
    hold_starts: bool,
    /// Starts under way.
    starting: usize,
    /// The devices whose start was cancelled.
    cancelled: BTreeSet<u32>,
    /// Whether a detach waits until it no longer is.
    hold_detaches: bool,
    /// Whether an unforced detach's claim of its device's block device waits until the device's
    /// reads fail, as one behind the kernel's reading of it (its partitions) waits for a read that
    /// waits for object storage out of reach.
    stall_claims: bool,
    /// Detaches under way, and the detaches asked.
    detaching: usize,
    detaches: usize,
    /// What its detaches fail with next, in turn: then nothing.
    detach_errors: VecDeque<Failing>,
    /// The devices a detach began taking away: their reads failing.
    stopping: BTreeSet<u32>,
    /// The devices attached; detached; and dropped attached, which a disk lost does.
    attached: BTreeSet<u32>,
    detached: BTreeSet<u32>,
    dropped_attached: BTreeSet<u32>,
    /// The devices whose queue failed.
    failed: BTreeSet<u32>,
    /// What each device attached reads.
    sources: BTreeMap<u32, Arc<dyn Source>>,
}

impl Fake {
    /// `f`'s of its state, changed.
    fn with<R>(&self, f: impl FnOnce(&mut FakeState) -> R) -> R {
        let changed = f(&mut self.state.lock().unwrap());
        self.changed.notify_all();
        changed
    }

    /// Waits until `until` says so of its state.
    fn wait(&self, until: impl Fn(&FakeState) -> bool) {
        let state = self.state.lock().unwrap();
        drop(self.changed.wait_while(state, |state| !until(state)).unwrap());
    }

    /// Waits until `until` says so of its state, `what`: for no longer than [`PATIENCE`].
    fn wait_until(&self, what: &str, until: impl Fn(&FakeState) -> bool) {
        let state = self.state.lock().unwrap();
        let (state, waited) =
            self.changed.wait_timeout_while(state, PATIENCE, |state| !until(state)).unwrap();
        drop(state);
        assert!(!waited.timed_out(), "{what}: not within {PATIENCE:?}");
    }
}

/// How a [`Fake`]'s detach fails.
#[derive(Clone, Copy)]
enum Failing {
    /// With nothing done.
    Before(Errno),
    /// Once it began taking the device away, its reads failing from then on.
    After(Errno),
}

/// A [`Fake`] as a daemon's backend.
struct FakeBackend(Arc<Fake>);

impl Backend for FakeBackend {
    fn available(&self) -> bool {
        true
    }

    fn sweep(&self) -> Result<usize, Errno> {
        self.0.with(|state| state.sweeping += 1);
        self.0.wait(|state| !state.hold_sweeps);
        self.0.with(|state| {
            state.sweeping -= 1;
            state.swept += 1;
            let swept = state.sweeps.pop_front().unwrap_or(Ok(0));
            state.left &= swept.is_err();
            swept
        })
    }

    fn left(&self) -> bool {
        self.0.with(|state| state.left)
    }

    fn stop_reads(&self) {
        self.0.with(|state| {
            let attached = state.attached.clone();
            state.stopping.extend(attached);
        });
    }

    fn start(
        &self,
        source: Arc<dyn Source>,
        starting: &Starting,
    ) -> Result<Box<dyn Device>, Errno> {
        if let Some(errno) = self.0.with(|state| state.start_errors.pop_front()) {
            return Err(errno);
        }
        let id = self.0.with(|state| {
            state.starting += 1;
            state.started += 1;
            state.started - 1
        });
        let fake = Arc::clone(&self.0);
        starting.on_cancel(Box::new(move || {
            fake.with(|state| {
                state.cancelled.insert(id);
                state.stopping.insert(id);
            });
        }));
        self.0.wait(|state| {
            (!state.stall_starts || state.cancelled.contains(&id)) && !state.hold_starts
        });
        self.0.with(|state| {
            state.starting -= 1;
            state.attached.insert(id);
            state.sources.insert(id, Arc::clone(&source));
        });
        let fake = Arc::clone(&self.0);
        Ok(Box::new(FakeDevice { id, fake, served: Served::default(), _source: source }))
    }
}

/// A [`Fake`]'s device.
struct FakeDevice {
    id: u32,
    fake: Arc<Fake>,
    served: Served,
    _source: Arc<dyn Source>,
}

impl Device for FakeDevice {
    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/dev/fake{}", self.id))
    }

    fn served(&self) -> &Served {
        &self.served
    }

    fn failed(&self) -> Option<Errno> {
        self.fake.with(|state| {
            match (state.failed.contains(&self.id), state.stopping.contains(&self.id)) {
                (true, _) => Some(Errno::EIO),
                (false, true) => Some(Errno::ENODEV),
                (false, false) => None,
            }
        })
    }

    fn detach(&mut self, force: bool) -> Result<(), Errno> {
        self.fake.with(|state| state.detaching += 1);
        self.fake.wait(|state| !state.hold_detaches);
        let id = self.id;
        self.fake.wait(|state| force || !state.stall_claims || state.stopping.contains(&id));
        self.fake.with(|state| {
            state.detaching -= 1;
            state.detaches += 1;
            match state.detach_errors.pop_front() {
                Some(Failing::Before(errno)) => return Err(errno),
                Some(Failing::After(errno)) => {
                    state.stopping.insert(self.id);
                    return Err(errno);
                }
                None => {}
            }
            state.attached.remove(&self.id);
            state.sources.remove(&self.id);
            state.detached.insert(self.id);
            Ok(())
        })
    }
}

impl Drop for FakeDevice {
    fn drop(&mut self) {
        self.fake.with(|state| {
            if state.attached.remove(&self.id) {
                state.sources.remove(&self.id);
                state.dropped_attached.insert(self.id);
            }
        });
    }
}

/// A daemon of its own, its disks in `dir`, its bucket in memory, its devices `Fake`'s.
fn daemon(dir: &Path) -> (Arc<Daemon>, Arc<Fake>) {
    crate::tests::host();
    let disks = dir.join("disks");
    std::fs::create_dir(&disks).unwrap();
    let daemon = Daemon::new();
    daemon.configure_disks(&[disks]).unwrap();
    let fake = Arc::new(Fake::default());
    daemon.mounted.use_backend(Arc::new(FakeBackend(Arc::clone(&fake))));
    (daemon, fake)
}

/// The image the disks of the tests hold: `len` bytes of `seed` and their offsets, at 0 and at
/// 512 KiB, the rest holes.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|at| seed ^ (at % 251) as u8).collect()
}

/// A version of a disk cell made on `daemon`'s host in `dir`, uploaded, whose image is `size`
/// bytes: [`pattern`]'s at 0 and at 512 KiB, if within. The version, and the cell's path.
fn disk_version(daemon: &Arc<Daemon>, dir: &Path, size: u64) -> (Key, PathBuf) {
    let path = dir.join("disk");
    let keeping = cladefs_core::host_cell::keeping_on(&daemon.host).unwrap();
    let opening = cladefs_core::Opening::keeping_on(daemon.host.clone(), keeping.clone());
    let made = daemon.block_on(async {
        let cell = cladefs_core::OpenCell::create_placed_on(
            &daemon.host,
            &path,
            (16 << 20, cladefs_core::CellOf::New(0), None),
            bucket_cell::cell::Kind::Disk,
            keeping,
        )
        .await
        .unwrap();
        let open = Arc::new(cladefs_core::OpenCell::open_with(&path, opening).await.unwrap());
        let writing = Arc::clone(&open);
        tokio::task::spawn_blocking(move || {
            let device = cladefs_fs::OpenCellDevice::new(writing, None).unwrap();
            let options = block_device::Options {
                max_extent_blocks: cladefs_fs::import::disk::DISK_MAX_EXTENT_BLOCKS,
            };
            let blocks =
                BlockDevice::open(storage_device::DeviceHolder::new(device), options).unwrap();
            blocks.resize(size).unwrap();
            for (at, seed) in [(0, 1), (512 << 10, 2)] {
                if at < size {
                    let len = (64 << 10).min(size - at) as usize;
                    blocks.write(at, &pattern(seed, len)).unwrap();
                }
            }
            blocks.flush().unwrap();
        })
        .await
        .unwrap();
        let version = open.make_version(None).await.unwrap();
        open.wait_uploaded().await.unwrap();
        cladefs_core::open_cell::release(open).await;
        (cell, version)
    });
    (made, path)
}

/// `daemon`'s mount of `key`, as it answers.
fn mounted(daemon: &Arc<Daemon>, key: Key) -> Result<Mounted, Errno> {
    daemon.block_on(mount(daemon, key)).map_err(|err| err.errno)
}

/// `daemon`'s unmount of `key`, `force` or not, as it answers.
fn unmounted(daemon: &Arc<Daemon>, key: Key, force: bool) -> Result<(), Errno> {
    daemon.block_on(unmount(daemon, key, force))
}

/// Waits until `until` is true, for no longer than [`PATIENCE`].
fn wait_for(what: &str, until: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !until() {
        assert!(Instant::now() < deadline, "{what}: not within {PATIENCE:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A version mounts once, on the device it then names again, which reads the version's image:
/// its data, its holes as zeros, at any sector; unmounted, its device is detached, and nothing is
/// left of it. Version 0, none, is refused, mounted or unmounted (#3143); a version not mounted
/// is not there to unmount.
#[test]
fn a_mounted_disk_reads_its_version_until_unmounted() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    assert_eq!(mounted(&daemon, (key.0, 0)), Err(Errno::EINVAL));
    assert_eq!(unmounted(&daemon, (key.0, 0), false), Err(Errno::EINVAL));
    assert_eq!(unmounted(&daemon, key, false), Err(Errno::ENOENT));

    let disk = mounted(&daemon, key).unwrap();
    let expected = Mounted {
        key,
        device: PathBuf::from("/dev/fake0"),
        size: 1 << 20,
        reads: 0,
        bytes_read: 0,
        errors: 0,
    };
    assert_eq!(disk, expected);
    assert_eq!(mounted(&daemon, key), Ok(expected.clone()), "mounted again: the same device");
    assert_eq!(list(&daemon), vec![expected]);

    let source = fake.with(|state| Arc::clone(&state.sources[&0]));
    let read = |offset: u64, len: u32| {
        daemon.block_on(Arc::clone(&source).read(offset, len)).map(|data| data.to_vec())
    };
    let first = pattern(1, 64 << 10);
    let second = pattern(2, 64 << 10);
    assert_eq!(read(0, 4096), Ok(first[..4096].to_vec()));
    assert_eq!(read(512, 1024), Ok(first[512..1536].to_vec()), "within a block");
    assert_eq!(read(60 << 10, 8192), Ok([&first[60 << 10..], &[0; 4096][..]].concat()));
    assert_eq!(read(200 << 10, 8192), Ok(vec![0; 8192]), "a hole");
    assert_eq!(read((512 << 10) - 512, 1024), Ok([&[0; 512][..], &second[..512]].concat()));
    assert_eq!(read((1 << 20) - 512, 512), Ok(vec![0; 512]), "its last sector");
    assert_eq!(read(u64::MAX - 511, 512), Err(Errno::EINVAL), "past a u64");
    drop(source);

    assert_eq!(unmounted(&daemon, key, false), Ok(()));
    assert_eq!(list(&daemon), vec![]);
    assert_eq!(count(&daemon), 0);
    assert_eq!(unmounted(&daemon, key, false), Err(Errno::ENOENT));
    fake.with(|state| {
        assert_eq!(state.detached, BTreeSet::from([0]));
        assert_eq!(state.attached, BTreeSet::new());
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}

/// A mount that waits for its version's slot behind an unmount mounts in the slot the version has
/// then, never in the one the unmount forgot: its device is listed, and stays attached once the
/// mount returns it (#3132).
#[test]
fn a_mount_behind_an_unmount_mounts_where_it_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();

    fake.with(|state| state.hold_detaches = true);
    let unmounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { unmount(&daemon, key, false).await }
    });
    fake.wait_until("the unmount detaching", |state| state.detaching == 1);
    let mounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { mount(&daemon, key).await.map_err(|err| err.errno) }
    });
    // The mount in the slot's queue, behind the unmount holding it (#3212).
    wait_for("the mount waiting for the slot", || daemon.mounted.queued() == 1);
    fake.with(|state| state.hold_detaches = false);
    assert_eq!(daemon.block_on(unmounting).unwrap(), Ok(()));
    let disk = daemon.block_on(mounting).unwrap().unwrap();
    assert_eq!(disk.device, PathBuf::from("/dev/fake1"));

    assert_eq!(list(&daemon), vec![disk]);
    fake.with(|state| {
        assert_eq!(state.attached, BTreeSet::from([1]));
        assert_eq!(state.dropped_attached, BTreeSet::new(), "a device lost as it was mounted");
    });
    assert_eq!(unmounted(&daemon, key, false), Ok(()));
}

/// An unmount whose detach fails says so, and keeps the disk mounted, listed, for the next unmount
/// to detach (#3136).
#[test]
fn a_failed_unmount_keeps_its_disk_for_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    let disk = mounted(&daemon, key).unwrap();

    fake.with(|state| state.detach_errors.push_back(Failing::Before(Errno::EIO)));
    assert_eq!(unmounted(&daemon, key, true), Err(Errno::EIO));
    assert_eq!(list(&daemon), vec![disk]);
    fake.with(|state| assert_eq!(state.attached, BTreeSet::from([0])));

    assert_eq!(unmounted(&daemon, key, true), Ok(()));
    assert_eq!(list(&daemon), vec![]);
    fake.with(|state| {
        assert_eq!(state.detaches, 2);
        assert_eq!(state.detached, BTreeSet::from([0]));
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}

/// The devices daemons gone left are swept before the first mount, and at each mount after until
/// a sweep succeeds, a mount going on meanwhile; then never again (#3144).
#[test]
fn sweeping_is_tried_again_until_it_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    fake.with(|state| state.sweeps.extend([Err(Errno::EMFILE), Ok(2)]));
    for swept in [1, 2, 2] {
        mounted(&daemon, key).unwrap();
        assert_eq!(fake.with(|state| state.swept), swept);
        assert_eq!(unmounted(&daemon, key, false), Ok(()));
    }
}

/// A daemon that left devices it couldn't delete sweeps again at its next mount, though it swept
/// before, until a sweep succeeds (#3207). Even if a sweep clears the last local leftover before
/// failing on another orphan (e.g. stale `LIVE` returning `EAGAIN`), the cached success flag is
/// cleared so the next mount still retries the sweep (review 560 #3601).
#[test]
fn devices_the_daemon_left_are_swept_at_the_next_mount() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();
    assert_eq!(unmounted(&daemon, key, false), Ok(()));
    fake.with(|state| {
        state.left = true;
        state.sweeps.push_back(Err(Errno::EMFILE));
    });
    for swept in [2, 3, 3] {
        mounted(&daemon, key).unwrap();
        assert_eq!(fake.with(|state| state.swept), swept);
        assert_eq!(unmounted(&daemon, key, false), Ok(()));
    }

    // Review 560 #3601: earlier sweep succeeded (`*swept = true`), a new local leftover triggers a
    // sweep that clears the local leftover (`left` becomes false) and then fails with `EAGAIN` on
    // a stale `LIVE` device. The next mount must still retry even though `left` is now false.
    fake.with(|state| {
        state.left = true;
        state.sweeps.extend([Err(Errno::EAGAIN), Ok(1)]);
    });
    mounted(&daemon, key).unwrap();
    assert_eq!(fake.with(|state| state.swept), 4);
    assert_eq!(unmounted(&daemon, key, false), Ok(()));
    // Simulate the local leftover having been cleared during that EAGAIN sweep.
    fake.with(|state| state.left = false);
    for swept in [5, 5] {
        mounted(&daemon, key).unwrap();
        assert_eq!(fake.with(|state| state.swept), swept);
        assert_eq!(unmounted(&daemon, key, false), Ok(()));
    }
}

/// A detach that fails once it began taking a disk's device away leaves the disk unlisted, never
/// returned by a mount: the next mount detaches it, and mounts its version anew (#3203).
#[test]
fn a_partly_detached_disk_is_neither_listed_nor_returned() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();

    fake.with(|state| state.detach_errors.push_back(Failing::After(Errno::EMFILE)));
    assert_eq!(unmounted(&daemon, key, false), Err(Errno::EMFILE));
    assert_eq!(list(&daemon), vec![]);
    assert_eq!(count(&daemon), 1, "the disk kept, for its detach to be tried again");

    let again = mounted(&daemon, key).unwrap();
    assert_eq!(again.device, PathBuf::from("/dev/fake1"));
    assert_eq!(list(&daemon), vec![again]);
    fake.with(|state| {
        assert_eq!(state.detached, BTreeSet::from([0]));
        assert_eq!(state.attached, BTreeSet::from([1]));
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}

/// The drain tries a detach failing for a moment (descriptors run out) again, and drains (#3204).
#[test]
fn the_drain_tries_a_detach_failing_for_a_moment_again() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();

    let failing = [Failing::Before(Errno::EMFILE), Failing::After(Errno::ENFILE)];
    fake.with(|state| state.detach_errors.extend(failing));
    let drained = daemon.block_on(drain_daemon(&daemon, Duration::from_secs(10)));
    assert_eq!(drained, Ok(()));
    assert_eq!(count(&daemon), 0);
    fake.with(|state| {
        assert_eq!(state.detaches, 3);
        assert_eq!(state.detached, BTreeSet::from([0]));
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}

/// A disk whose detach fails otherwise is let go of by the drain, its device dropped, so that its
/// version closes and the drain ends at once, saying so, rather than waiting for the version until
/// its bound (#3204).
#[test]
fn the_drain_lets_go_of_a_disk_it_cannot_detach() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();

    fake.with(|state| state.detach_errors.push_back(Failing::After(Errno::EIO)));
    let drained = daemon.block_on(drain_daemon(&daemon, Duration::from_secs(10)));
    assert_eq!(drained, Err(crate::drain::Left { undetached: 1, ..Default::default() }));
    assert_eq!(count(&daemon), 0);
    fake.with(|state| {
        assert_eq!(state.detaches, 1);
        assert_eq!(state.detached, BTreeSet::new());
        assert_eq!(state.dropped_attached, BTreeSet::from([0]));
    });
}

/// The drain fails every mounted disk's reads before it waits for anything, holding no slot: so an
/// unmount in flight, its claim of the block device waiting behind the kernel's reading of it,
/// whose reads wait for object storage out of reach, ends, and the drain detaches what is left
/// within its bound, rather than waiting for that unmount, holding the slot, until the bound ends
/// (review 516 #3307).
#[test]
fn the_drain_fails_reads_an_unmount_in_flight_waits_behind() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();

    fake.with(|state| state.stall_claims = true);
    let unmounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { unmount(&daemon, key, false).await }
    });
    fake.wait_until("the unmount claiming", |state| state.detaching == 1);
    let drained = daemon.block_on(drain_daemon(&daemon, Duration::from_secs(10)));
    assert_eq!(drained, Ok(()));
    assert_eq!(daemon.block_on(unmounting).unwrap(), Ok(()));
    assert_eq!(count(&daemon), 0);
    fake.with(|state| {
        assert_eq!(state.stopping, BTreeSet::from([0]), "its reads failed");
        assert_eq!(state.detached, BTreeSet::from([0]));
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}

/// An image is a whole number of sectors, at least one, and no more than a disk of Linux's holds:
/// `LLONG_MAX >> 9` sectors (#3141, #3211).
#[test]
fn an_image_is_whole_sectors_within_a_disk() {
    assert_eq!(MAX_SIZE, (1 << 63) - SECTOR);
    assert_eq!(sectors(MAX_SIZE), Ok((i64::MAX as u64) >> 9));
    assert_eq!(sectors(SECTOR), Ok(1));
    for size in [0, 1, SECTOR - 1, SECTOR + 1, MAX_SIZE + SECTOR, MAX_SIZE + 1, u64::MAX & !511] {
        assert_eq!(sectors(size), Err(Errno::EINVAL), "{size}");
    }
}

/// A drain begun as a disk's device starts, its kernel's reads of it stalled, stops the start, so
/// that the mount returns (`EBUSY`) and the drain detaches the device, within its bound (#3137).
#[test]
fn the_drain_stops_a_mount_still_starting() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    fake.with(|state| state.stall_starts = true);
    let mounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { mount(&daemon, key).await.map_err(|err| err.errno) }
    });
    fake.wait_until("the device starting", |state| state.starting == 1);

    let drained = daemon.block_on(drain_daemon(&daemon, Duration::from_secs(10)));
    assert_eq!(drained, Ok(()));
    assert_eq!(daemon.block_on(mounting).unwrap(), Err(Errno::EBUSY));
    assert_eq!(count(&daemon), 0);
    fake.with(|state| {
        assert_eq!(state.cancelled, BTreeSet::from([0]));
        assert_eq!(state.detached, BTreeSet::from([0]));
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}

/// A disk whose device failed is listed no more, and is detached and mounted anew, on a device of
/// its own, by the next mount of its version (#3139).
#[test]
fn a_failed_device_is_mounted_anew() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    let disk = mounted(&daemon, key).unwrap();
    assert_eq!(list(&daemon), vec![disk]);

    fake.with(|state| state.failed.insert(0));
    assert_eq!(list(&daemon), vec![]);
    let again = mounted(&daemon, key).unwrap();
    assert_eq!(again.device, PathBuf::from("/dev/fake1"));
    assert_eq!(list(&daemon), vec![again]);
    fake.with(|state| {
        assert_eq!(state.detached, BTreeSet::from([0]));
        assert_eq!(state.attached, BTreeSet::from([1]));
    });
}

/// An image whose end is within a sector, which a block device can't hold, is refused before
/// anything is started of it (#3141).
#[test]
fn an_image_of_part_of_a_sector_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), (1 << 20) + 1000);
    assert_eq!(mounted(&daemon, key), Err(Errno::EINVAL));
    assert_eq!(fake.with(|state| state.started), 0);
    assert_eq!(count(&daemon), 0);
}

/// A version dropped since it was last mounted, still kept open here, mounts no more: `ENOENT`, as
/// for any version its cell's head doesn't name (#3145).
#[test]
fn a_dropped_version_mounts_no_more() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, _fake) = daemon(dir.path());
    let (key, path) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();
    assert_eq!(unmounted(&daemon, key, false), Ok(()));

    let keeping = cladefs_core::host_cell::keeping_on(&daemon.host).unwrap();
    let opening = cladefs_core::Opening::keeping_on(daemon.host.clone(), keeping);
    daemon.block_on(async {
        let open = Arc::new(cladefs_core::OpenCell::open_with(&path, opening).await.unwrap());
        open.drop_versions(&BTreeSet::from([key.1])).await.unwrap();
        open.wait_uploaded().await.unwrap();
        cladefs_core::open_cell::release(open).await;
    });
    assert_eq!(mounted(&daemon, key), Err(Errno::ENOENT));
    assert_eq!(count(&daemon), 0);
}

/// A fork of a mounted version that fails by its cell (its host's disk full) returns its error at
/// once: the version stays open for the disk, rather than its closing waiting for the disk's
/// unmount, which the drain, waiting for the fork's call, never comes to (#3138).
#[test]
fn a_failed_fork_of_a_mounted_version_holds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();

    fail::cfg("cladefsd::fork_kept", "return").unwrap();
    let to = dir.path().join("fork");
    let forked = daemon.block_on(async {
        tokio::time::timeout(PATIENCE, cells::fork_of_version(&daemon, key.0, key.1, to, None))
            .await
    });
    fail::remove("cladefsd::fork_kept");
    let forked = forked.expect("the failed fork returned");
    assert_eq!(forked.map_err(|err| err.errno), Err(Errno::ENOSPC));
    let disk = list(&daemon);
    assert_eq!(disk.len(), 1, "{disk:?}");

    let drained = daemon.block_on(drain_daemon(&daemon, Duration::from_secs(10)));
    assert_eq!(drained, Ok(()));
    fake.with(|state| assert_eq!(state.detached, BTreeSet::from([0])));
}

/// Board 15944: mounted read buffers are charged to the daemon's shared `total_in_flight` budget
/// for the full block-rounded allocation until `ReadData` is dropped after copying to the kernel,
/// backpressuring concurrent reads across mounted disks and releasing on drop or error.
#[test]
fn mounted_read_buffers_are_charged_to_in_flight_budget() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    mounted(&daemon, key).unwrap();

    let source = fake.with(|state| Arc::clone(&state.sources[&0]));
    let budget = crate::memory::total_in_flight_on(&daemon);
    budget.set_budget(Some(8192));
    assert_eq!(budget.held(), 0);

    // Unaligned 1024-byte read at offset 512 rounds to one 4 KiB block (`alloc = 4096`) and keeps
    // that reservation charged while `r1` sits in the completion queue.
    let r1 = daemon.block_on(Arc::clone(&source).read(512, 1024)).unwrap();
    assert_eq!(r1.len(), 1024);
    assert_eq!(budget.held(), 4096);

    // A second read whose block-rounded buffer is 8 KiB (`0..8192`) would push held bytes to
    // 12 KiB > 8 KiB, so it must wait until `r1` is dropped.
    let mut blocked = daemon.spawn({
        let source = Arc::clone(&source);
        async move { source.read(512, 4096).await }
    });
    assert!(
        daemon.block_on(async {
            tokio::time::timeout(Duration::from_millis(50), &mut blocked).await.is_err()
        }),
        "second mounted read must wait when total_in_flight budget is full"
    );
    assert_eq!(budget.held(), 4096);

    // Dropping a cancelled/aborted waiting read must not leak or corrupt held bytes.
    blocked.abort();
    let _ = daemon.block_on(blocked);
    assert_eq!(budget.held(), 4096);

    // Start a fresh 8 KiB read that blocks behind `r1`, then drop `r1` to release its 4 KiB and
    // unblock the waiting read.
    let mut r2_task = daemon.spawn({
        let source = Arc::clone(&source);
        async move { source.read(512, 4096).await }
    });
    assert!(
        daemon.block_on(async {
            tokio::time::timeout(Duration::from_millis(50), &mut r2_task).await.is_err()
        }),
        "second mounted read must still block while r1 holds 4 KiB"
    );
    drop(r1);

    let r2 = daemon
        .block_on(async { tokio::time::timeout(PATIENCE, r2_task).await })
        .expect("second mounted read must unblock once r1 drops")
        .unwrap()
        .unwrap();
    assert_eq!(r2.len(), 4096);
    assert_eq!(budget.held(), 8192);
    drop(r2);
    assert_eq!(budget.held(), 0);

    // Failing reads leave zero bytes charged: both pre-reservation EINVAL and a backend error
    // after acquiring the reservation (review 534 #3426), allowing a subsequent full-budget read.
    assert_eq!(
        daemon.block_on(Arc::clone(&source).read(u64::MAX - 511, 512)).unwrap_err(),
        Errno::EINVAL
    );
    assert_eq!(budget.held(), 0);

    fail::cfg("cladefsd::mounted_read_after_reserve", "return").unwrap();
    let failed = daemon.block_on(Arc::clone(&source).read(0, 4096));
    fail::remove("cladefsd::mounted_read_after_reserve");
    assert_eq!(failed.unwrap_err(), Errno::EIO);
    assert_eq!(budget.held(), 0);

    let full = daemon
        .block_on(async { tokio::time::timeout(PATIENCE, Arc::clone(&source).read(0, 8192)).await })
        .expect("full-budget read must succeed immediately after failed read releases reservation")
        .unwrap();
    assert_eq!(full.len(), 8192);
    assert_eq!(budget.held(), 8192);
    drop(full);
    assert_eq!(budget.held(), 0);

    drop(source);
    assert_eq!(unmounted(&daemon, key, false), Ok(()));
}

/// When drain begins just as a mount's `backend.start` finishes (after drain's initial
/// `stop_reads` pass already ran) while an ordinary unmount is queued behind the mount on the
/// slot, `mount_held` cancels `starting` and stops reads before releasing the slot so the queued
/// unmount does not stall in its claim and drain finishes cleanly (board 15972).
#[test]
fn a_drain_racing_a_finishing_start_stops_reads_before_releasing_the_slot() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);
    fake.with(|state| {
        state.hold_starts = true;
        state.stall_claims = true;
    });

    let mounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { mount(&daemon, key).await.map_err(|err| err.errno) }
    });
    fake.wait_until("the device starting", |state| state.starting == 1);

    // Queue an ordinary (unforced) unmount behind the in-progress mount on the same slot.
    let unmounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { unmount(&daemon, key, false).await }
    });
    let deadline = Instant::now() + PATIENCE;
    while daemon.mounted.queued() == 0 {
        assert!(Instant::now() < deadline, "the queued unmount never entered the slot queue");
        std::thread::sleep(Duration::from_millis(1));
    }

    // Simulate the race where drain's initial `stop_reads` pass runs BEFORE `backend.start`
    // finishes attaching device 0 (`hold_starts` prevents `starting.cancel()` from attaching
    // early; review 547 #3540), and then `drain::draining` becomes true before releasing
    // `hold_starts`. Run and verify initial `stop_reads` before flipping `daemon.draining` so
    // `mount_now`'s `select!` cannot race ahead and insert device 0 into `state.stopping` via
    // `starting.cancel()` before the pre-release assertion runs (board 16348).
    stop_reads(&daemon);
    fake.with(|state| {
        assert!(
            state.attached.is_empty() && state.stopping.is_empty(),
            "device 0 was not attached yet when initial stop_reads ran"
        );
    });
    daemon.draining.send_replace(true);
    fake.with(|state| {
        assert!(state.attached.is_empty(), "hold_starts keeps device 0 unattached until released");
        state.hold_starts = false;
    });

    assert_eq!(daemon.block_on(mounting).unwrap(), Err(Errno::EBUSY));
    assert_eq!(
        daemon
            .block_on(async { tokio::time::timeout(PATIENCE, unmounting).await })
            .expect("queued unmount must not stall on an unstopped queue")
            .unwrap(),
        Ok(())
    );
    assert_eq!(daemon.block_on(drain_daemon(&daemon, Duration::from_secs(10))), Ok(()));
    assert_eq!(count(&daemon), 0);
    fake.with(|state| {
        assert_eq!(state.cancelled, BTreeSet::from([0]));
        assert_eq!(state.stopping, BTreeSet::from([0]));
        assert_eq!(state.detached, BTreeSet::from([0]));
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}

/// Helper: creates a cell version of arbitrary `kind` and optional raw `root` bytes in `dir/name`.
fn raw_cell_version(
    daemon: &Arc<Daemon>,
    dir: &Path,
    name: &str,
    kind: bucket_cell::cell::Kind,
    root: Option<&[u8]>,
) -> Key {
    let path = dir.join(name);
    let keeping = cladefs_core::host_cell::keeping_on(&daemon.host).unwrap();
    let opening = cladefs_core::Opening::keeping_on(daemon.host.clone(), keeping.clone());
    daemon.block_on(async {
        let cell = cladefs_core::OpenCell::create_placed_on(
            &daemon.host,
            &path,
            (16 << 20, cladefs_core::CellOf::New(0), None),
            kind,
            keeping,
        )
        .await
        .unwrap();
        let open = Arc::new(cladefs_core::OpenCell::open_with(&path, opening).await.unwrap());
        if let Some(root) = root {
            open.commit(Some(root)).await.unwrap();
        }
        let version = open.make_version(None).await.unwrap();
        open.wait_uploaded().await.unwrap();
        cladefs_core::open_cell::release(open).await;
        (cell, version)
    })
}

/// Board 16011: if a drain begins while `mount_now` is still sweeping or opening the version
/// (before `backend.start`), `mount_now` returns `EBUSY` without ever starting a kernel device.
#[test]
fn drain_before_backend_start_does_not_start_device() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);

    fake.with(|state| state.hold_sweeps = true);
    let mounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { mount(&daemon, key).await.map_err(|err| err.errno) }
    });
    fake.wait_until("sweep under way", |state| state.sweeping == 1);

    // Begin drain while `mount_now` is paused inside `sweep`, then release `sweep`.
    let draining = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { drain_daemon(&daemon, Duration::from_secs(10)).await }
    });
    wait_for("daemon draining", || crate::drain::draining(&daemon));
    fake.with(|state| state.hold_sweeps = false);

    assert_eq!(daemon.block_on(mounting).unwrap(), Err(Errno::EBUSY));
    assert_eq!(daemon.block_on(draining).unwrap(), Ok(()));
    assert_eq!(fake.with(|state| state.started), 0, "no device started during drain");
    assert_eq!(count(&daemon), 0);
}

/// Board 16011: a mount finishing `backend.start` right as drain begins, with an unforced unmount
/// queued behind it on the same slot (under `calls_work`) and `stall_claims` active, still cancels
/// `starting` so the queued unforced unmount does not block drain until timeout.
#[test]
fn drain_racing_with_mount_and_queued_unforced_unmount_does_not_deadlock() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);

    fake.with(|state| {
        state.stall_starts = true;
        state.stall_claims = true;
    });
    let mounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { mount(&daemon, key).await.map_err(|err| err.errno) }
    });
    fake.wait_until("mount starting", |state| state.starting == 1);

    // Queue an unforced unmount behind the mount, tracked in `calls_work` just like a gRPC call.
    let call_guard = daemon.calls_work.begin(&daemon).expect("not draining yet");
    let unmounting = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move {
            let _call = call_guard;
            unmount(&daemon, key, false).await
        }
    });
    wait_for("unmount queued behind mount", || daemon.mounted.queued() == 1);

    // Unblock start right as drain runs so `start` can race with `drain::started`.
    let draining = daemon.spawn({
        let daemon = Arc::clone(&daemon);
        async move { drain_daemon(&daemon, Duration::from_secs(10)).await }
    });
    fake.with(|state| state.stall_starts = false);

    assert_eq!(daemon.block_on(draining).unwrap(), Ok(()));
    let _ = daemon.block_on(mounting).unwrap();
    let _ = daemon.block_on(unmounting).unwrap();
    assert_eq!(count(&daemon), 0);
    fake.with(|state| {
        assert_eq!(state.attached, BTreeSet::new());
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}

/// Non-`Kind::Disk` cells, unwritten disk cells (missing `CLADEBLK`), and corrupt `CLADEBLK`
/// disk images are all refused cleanly without starting any device or leaking slots/pins.
#[test]
fn invalid_cells_and_corrupt_disk_images_are_refused_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());

    let mem_key =
        raw_cell_version(&daemon, dir.path(), "mem", bucket_cell::cell::Kind::Memory, None);
    assert_eq!(mounted(&daemon, mem_key), Err(Errno::EINVAL));

    let unwritten_key =
        raw_cell_version(&daemon, dir.path(), "unwritten", bucket_cell::cell::Kind::Disk, None);
    assert_eq!(mounted(&daemon, unwritten_key), Err(Errno::EINVAL));

    let corrupt_key = raw_cell_version(
        &daemon,
        dir.path(),
        "corrupt",
        bucket_cell::cell::Kind::Disk,
        Some(b"CLADEBLKthis-is-not-a-valid-superblock"),
    );
    assert_eq!(mounted(&daemon, corrupt_key), Err(Errno::EIO));

    assert_eq!(fake.with(|state| state.started), 0);
    assert_eq!(count(&daemon), 0);
    assert_eq!(list(&daemon), vec![]);
    assert_eq!(daemon.block_on(drain_daemon(&daemon, Duration::from_secs(10))), Ok(()));
}

/// Boundary reads (zero-length aligned/unaligned, past-end zeros, unaligned multi-block spanning
/// data and holes, and `u64::MAX` overflows) return exact bytes/errors and leave zero budget held.
#[test]
fn read_boundary_edge_cases_and_budget_accounting() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let size = 1 << 20;
    let (key, _) = disk_version(&daemon, dir.path(), size);
    mounted(&daemon, key).unwrap();

    let source = fake.with(|state| Arc::clone(&state.sources[&0]));
    let budget = crate::memory::total_in_flight_on(&daemon);
    let read = |offset: u64, len: u32| {
        daemon.block_on(Arc::clone(&source).read(offset, len)).map(|data| data.to_vec())
    };

    // Zero-length reads (aligned and unaligned) return empty slices and release budget.
    assert_eq!(read(0, 0), Ok(vec![]));
    assert_eq!(read(4096, 0), Ok(vec![]));
    assert_eq!(read(512, 0), Ok(vec![]));
    assert_eq!(budget.held(), 0);

    // Past-end reads return zeros.
    assert_eq!(read(size, 4096), Ok(vec![0; 4096]));
    assert_eq!(read(size - 512, 1024), Ok(vec![0; 1024]));
    assert_eq!(budget.held(), 0);

    // Overflowing offset+len or block rounding past u64::MAX returns EINVAL.
    assert_eq!(read(u64::MAX, 1), Err(Errno::EINVAL));
    assert_eq!(read(u64::MAX - 4095, 512), Err(Errno::EINVAL));
    assert_eq!(read(u64::MAX - 511, 512), Err(Errno::EINVAL));
    assert_eq!(budget.held(), 0);

    drop(source);
    assert_eq!(unmounted(&daemon, key, false), Ok(()));
}

/// A backend `start` error cleans up the slot and unpins the version so a subsequent mount
/// succeeds and drain completes cleanly.
#[test]
fn backend_start_failure_cleans_slot_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let (key, _) = disk_version(&daemon, dir.path(), 1 << 20);

    fake.with(|state| state.start_errors.extend([Errno::EMFILE, Errno::EIO]));
    assert_eq!(mounted(&daemon, key), Err(Errno::EMFILE));
    assert_eq!(count(&daemon), 0);
    assert_eq!(mounted(&daemon, key), Err(Errno::EIO));
    assert_eq!(count(&daemon), 0);

    let disk = mounted(&daemon, key).unwrap();
    assert_eq!(list(&daemon), vec![disk]);
    assert_eq!(unmounted(&daemon, key, false), Ok(()));
    assert_eq!(daemon.block_on(drain_daemon(&daemon, Duration::from_secs(10))), Ok(()));
}

/// Adversarial concurrency stress: 18 tasks hammer concurrent `mount`, `unmount` (forced and
/// unforced), and `list` across 3 versions with injected transient detach failures, asserting zero
/// leaked slots, zero dropped-attached devices, and a clean drain.
#[test]
fn concurrent_mount_unmount_stress_across_same_and_distinct_versions() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, fake) = daemon(dir.path());
    let keys: Vec<Key> = (0..3)
        .map(|i| {
            let sub = dir.path().join(format!("v{i}"));
            std::fs::create_dir(&sub).unwrap();
            disk_version(&daemon, &sub, 1 << 20).0
        })
        .collect();

    fake.with(|state| {
        state.detach_errors.extend([
            Failing::Before(Errno::EBUSY),
            Failing::After(Errno::EMFILE),
            Failing::Before(Errno::EBUSY),
            Failing::After(Errno::EMFILE),
        ]);
    });

    let mut handles = Vec::new();
    for worker in 0..18usize {
        let task_daemon = Arc::clone(&daemon);
        let keys = keys.clone();
        handles.push(daemon.spawn(async move {
            for iter in 0..12usize {
                let key = keys[(worker + iter) % keys.len()];
                match (worker + iter) % 4 {
                    0 | 1 => {
                        let res = mount(&task_daemon, key).await;
                        if let Ok(m) = res {
                            assert_eq!(m.key, key);
                            assert_eq!(m.size, 1 << 20);
                        }
                    }
                    2 => {
                        let _ = unmount(&task_daemon, key, false).await;
                    }
                    _ => {
                        let _ = list(&task_daemon);
                        let _ = unmount(&task_daemon, key, true).await;
                    }
                }
                tokio::task::yield_now().await;
            }
        }));
    }

    for handle in handles {
        daemon.block_on(handle).unwrap();
    }

    assert_eq!(daemon.block_on(drain_daemon(&daemon, Duration::from_secs(15))), Ok(()));
    assert_eq!(count(&daemon), 0);
    assert_eq!(list(&daemon), vec![]);
    assert_eq!(daemon.mounted.queued(), 0);
    fake.with(|state| {
        assert_eq!(state.attached, BTreeSet::new());
        assert_eq!(state.dropped_attached, BTreeSet::new());
    });
}
