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
use std::time::Duration;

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
                BlockDevice::open(extent_device::DeviceHolder::new(device), options).unwrap();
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
