// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: mounted disks (board 15893): versions of `Kind::Disk` cells the daemon serves on its
//! host as read-only kernel block devices (`/dev/ublkbN`, `crate::ublk`), as the control API's
//! MountDisk asks, for the host to mount the filesystem on each read-only where it wants: a build
//! worker's EROFS images of toolchains and sysroots, say, mounted in moments and read as they are
//! first read. It replaces the daemon's FUSE mount of cells, retired with Fxfs.
//!
//! - **Reads** are the version's: the daemon keeps it open as it does for its forks
//!   ([`cells::pin_version`]), one cell for both, and reads its disk image's runs
//!   ([`BlockDevice::runs_async_pinned`]) from the cell's own reads, never the extent cache
//!   (`OpenCell::read_uncached`, `dead-ends/host-device-reads-through-extent-cache.md`): the
//!   filesystem mounted on it caches what it reads in the host's pages, as a VM's guest does in
//!   its own. What isn't on the host comes from its part cache, its peers and the bucket, as a
//!   fork's reads do, under the daemon's governors. A request's runs are read at once, and the
//!   device's requests (`ublk::DEPTH`) too, holding no thread.
//! - **Devices** are the kernel's, behind [`Backend`]: Linux's ublk (`crate::ublk`), or none
//!   (outside Linux, and in the simulation: `ENOTSUP`), or a test's, so that what this module
//!   decides runs in tests on any host (hotbed review 500 #3186).
//! - **Lifecycle.** One device a version, mounted once ([`mount`] again returns it), until
//!   [`unmount`], which refuses while something claims its block device (a filesystem mounted on
//!   it) but forced, or the daemon's drain ([`unmount_all`]). A mount or unmount runs to its end on
//!   the daemon's runtime, whoever waits for it, so that no caller gone leaves a device half made:
//!   the drain waits for those under way, each holding its slot ([`State`]), and stops a device
//!   still starting ([`Starting`]). A detach that fails keeps its disk, for the next unmount or the
//!   drain to try again; a device that serves no more (its queue failed, or a detach began taking
//!   it away) is no longer listed, and is detached and mounted anew by the next mount of its
//!   version. The drain tries a detach failing for a moment again, and lets go of a disk whose
//!   detach fails otherwise ([`unmount_all`]), so that its version closes. Nothing is kept across
//!   restarts: a daemon killed leaves its devices stopped, which the next one deletes before its
//!   first mount ([`Backend::sweep`]), and at each mount after until that succeeds; what this
//!   daemon couldn't delete itself, its sweeps delete ([`Backend::left`]).

use crate::{Daemon, cells};
use block_device::BlockDevice;
use cladefs_core::{CellId, Errno};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// A version, by its cell and its number: what names a mounted disk.
pub(crate) type Key = (CellId, u64);

/// The bytes of a sector, which a block device's size is counted in: a mounted disk's image is a
/// whole number of them.
pub(crate) const SECTOR: u64 = 512;

/// The most bytes a mounted disk's image holds: the last whole sector within Linux's largest disk,
/// whose bytes a `loff_t` counts (`LLONG_MAX >> 9` sectors, hotbed review 507 #3211).
pub(crate) const MAX_SIZE: u64 = (i64::MAX as u64) & !(SECTOR - 1);

/// The sectors of an image of `size` bytes: `EINVAL` unless it is a whole number of them (an image
/// ending within one would lose its end, its size said all the same, hotbed review 500 #3141), at
/// least one, and no more than a disk of Linux's holds ([`MAX_SIZE`]).
pub(crate) fn sectors(size: u64) -> Result<u64, Errno> {
    match size {
        0 => Err(Errno::EINVAL),
        size if size > MAX_SIZE || !size.is_multiple_of(SECTOR) => Err(Errno::EINVAL),
        size => Ok(size / SECTOR),
    }
}

/// A mounted disk, as [`mount`] and [`list`] say it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mounted {
    pub key: Key,
    /// Its block device: `/dev/ublkbN`.
    pub device: PathBuf,
    /// Its bytes.
    pub size: u64,
    /// Read requests it served, their bytes, and requests failed.
    pub reads: u64,
    pub bytes_read: u64,
    pub errors: u64,
}

/// Bytes read from a mounted disk [`Source`], carrying an optional daemon in-flight memory
/// reservation (`crate::memory::InFlight`) until the buffer is copied to the kernel and dropped
/// (board 15944). Only ublk reads a mounted disk (Linux, outside madsim).
#[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
pub(crate) struct ReadData {
    // Field drop order matters: free `bytes` before `_reservation` releases the in-flight budget
    // so waking readers observe the buffer already freed.
    bytes: Vec<u8>,
    _reservation: Option<InFlightGuard>,
}

impl ReadData {
    /// Constructs a `ReadData` carrying a real `InFlightGuard` reservation for tests.
    #[cfg(test)]
    pub(crate) async fn reserved(budget: Arc<crate::memory::InFlight>, bytes: Vec<u8>) -> Self {
        let len = bytes.len() as u64;
        let reservation = InFlightGuard::take(budget, len).await;
        Self { bytes, _reservation: Some(reservation) }
    }
}

impl std::ops::Deref for ReadData {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::fmt::Debug for ReadData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadData").field("len", &self.bytes.len()).finish_non_exhaustive()
    }
}

/// RAII reservation against the daemon's shared `InFlight` byte budget (board 15944). Released
/// automatically on read completion, error, or cancellation.
#[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
struct InFlightGuard {
    budget: Arc<crate::memory::InFlight>,
    bytes: u64,
}

#[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
impl InFlightGuard {
    async fn take(budget: Arc<crate::memory::InFlight>, bytes: u64) -> Self {
        if bytes > 0 {
            budget.take(bytes).await;
        }
        Self { budget, bytes }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.budget.sub(self.bytes);
    }
}

/// What a mounted disk's device reads: a version's disk image, of [`Source::size`] bytes, a whole
/// number of sectors ([`SECTOR`]).
pub(crate) trait Source: Send + Sync + 'static {
    /// Its bytes.
    #[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
    fn size(&self) -> u64;
    /// The `len` bytes at `offset`, within its size, read: exactly `len` of them.
    #[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
    fn read(
        self: Arc<Self>,
        offset: u64,
        len: u32,
    ) -> Pin<Box<dyn Future<Output = Result<ReadData, Errno>> + Send>>;
}

/// What a device served since it was started.
#[derive(Default)]
pub(crate) struct Served {
    /// Read requests answered with their data.
    pub reads: AtomicU64,
    /// Their bytes.
    pub bytes: AtomicU64,
    /// Requests failed: reads, and requests other than reads.
    pub errors: AtomicU64,
}

/// The host kernel's side of mounted disks: what serves a [`Source`] as a block device.
pub(crate) trait Backend: Send + Sync + 'static {
    /// Whether the host serves any: `ENOTSUP` for every mount if not.
    fn available(&self) -> bool;
    /// Deletes the devices daemons gone left, and those this one couldn't delete as it gave them
    /// up ([`Backend::left`]): how many. `Err` if any it found couldn't be, or couldn't be looked
    /// at, which the next mount tries again. Blocks: called on a blocking thread.
    fn sweep(&self) -> Result<usize, Errno>;
    /// Whether this daemon gave up devices it couldn't delete (a start whose undoing failed, a
    /// disk let go of undetached), which its process alive hides from what [`Backend::sweep`]
    /// finds of daemons gone: the next mount sweeps again, whether or not it swept before (hotbed
    /// review 507 #3207).
    fn left(&self) -> bool;
    /// Fails the reads of every device it started, from now on, as a detach does first: what the
    /// daemon's drain does before anything else, holding nothing a mount or unmount holds, so that
    /// an unmount waiting for what they wait for (its claim of the block device, behind the
    /// kernel's reading of it) ends, and the drain with it (hotbed review 516 #3307).
    fn stop_reads(&self);
    /// Starts a device of `source`, once its block device is there. Blocks meanwhile, the kernel
    /// reading the device as it adds it (its partitions): called on a blocking thread. Its reads
    /// fail from when `starting` is cancelled ([`Starting::on_cancel`]), so that it returns then,
    /// whatever they waited for.
    fn start(&self, source: Arc<dyn Source>, starting: &Starting)
    -> Result<Box<dyn Device>, Errno>;
}

/// A device a [`Backend`] started, until detached ([`Device::detach`]).
pub(crate) trait Device: Send + 'static {
    /// Its block device's path.
    fn path(&self) -> PathBuf;
    /// What it served.
    fn served(&self) -> &Served;
    /// Why it serves no more, if it doesn't, its block device's I/O failing: its queue failed, or
    /// a detach began taking it away, whether or not it got to the end (hotbed review 507 #3203).
    fn failed(&self) -> Option<Errno>;
    /// Detaches it: its block device goes, and it reads its source no more. Refused, `EBUSY`,
    /// while something claims its block device (a filesystem mounted on it), unless `force`, which
    /// fails the I/O of whatever has it from then on; what merely has it open is not asked (its
    /// I/O fails from then on too). Never waits for what has it open. `Err` with what it did kept,
    /// to try again from there. Blocks: called on a blocking thread.
    fn detach(&mut self, force: bool) -> Result<(), Errno>;
}

/// No host kernel's devices, outside Linux and in the simulation.
#[cfg(not(all(target_os = "linux", not(madsim))))]
struct Unavailable;

#[cfg(not(all(target_os = "linux", not(madsim))))]
impl Backend for Unavailable {
    fn available(&self) -> bool {
        false
    }

    fn sweep(&self) -> Result<usize, Errno> {
        Ok(0)
    }

    fn left(&self) -> bool {
        false
    }

    fn stop_reads(&self) {}

    fn start(&self, _: Arc<dyn Source>, _: &Starting) -> Result<Box<dyn Device>, Errno> {
        Err(Errno::ENOTSUP)
    }
}

/// The host's backend: Linux's ublk.
#[cfg(all(target_os = "linux", not(madsim)))]
fn host_backend() -> Arc<dyn Backend> {
    Arc::new(crate::ublk::Ublk::default())
}

/// The host's backend: none, outside Linux and in the simulation.
#[cfg(not(all(target_os = "linux", not(madsim))))]
fn host_backend() -> Arc<dyn Backend> {
    Arc::new(Unavailable)
}

/// A device starting ([`Backend::start`]), which the daemon's drain stops: what the backend says
/// how to stop it with ([`Starting::on_cancel`]), and whether it was (hotbed review 500 #3137).
#[derive(Default)]
pub(crate) struct Starting(Mutex<Stopping>);

#[derive(Default)]
struct Stopping {
    cancelled: bool,
    stop: Option<Box<dyn Fn() + Send>>,
}

impl Starting {
    /// Has `stop` called when the start is cancelled: at once, if it was.
    #[cfg_attr(
        not(any(test, all(target_os = "linux", not(madsim)))),
        allow(dead_code, reason = "no device starts outside Linux, nor in the simulation")
    )]
    pub(crate) fn on_cancel(&self, stop: Box<dyn Fn() + Send>) {
        let mut stopping = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if stopping.cancelled {
            stop();
        }
        stopping.stop = Some(stop);
    }

    /// Cancels the start: its device's reads fail from now on.
    fn cancel(&self) {
        let mut stopping = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        stopping.cancelled = true;
        if let Some(stop) = &stopping.stop {
            stop();
        }
    }
}

/// A daemon's mounted disks: each version's slot, held as it is mounted or unmounted, and what is
/// mounted in it; the backend serving them; and whether what daemons gone left was deleted.
pub(crate) struct State {
    slots: Mutex<BTreeMap<Key, Slot>>,
    /// The host's ([`host_backend`]), or a test's.
    backend: Mutex<Arc<dyn Backend>>,
    /// Whether the devices daemons killed left were deleted ([`Backend::sweep`]): tried again at
    /// each mount until they are, so that a moment of trouble leaves none for good (hotbed review
    /// 500 #3144).
    swept: tokio::sync::Mutex<bool>,
    /// Mounts and unmounts waiting in a slot's queue for another to let go of it ([`State::hold`]).
    queued: AtomicUsize,
}

/// A version's slot: its disk, mounted, while it is.
type Slot = Arc<tokio::sync::Mutex<Option<Disk>>>;

/// A slot held ([`State::hold`]).
type Held = tokio::sync::OwnedMutexGuard<Option<Disk>>;

/// A disk mounted: its device, its bytes, and what it reads, the version pinned, let go of once
/// the disk is detached and its device too lets it go.
struct Disk {
    device: Box<dyn Device>,
    size: u64,
    image: Arc<VersionImage>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
            backend: Mutex::new(host_backend()),
            swept: tokio::sync::Mutex::new(false),
            queued: AtomicUsize::new(0),
        }
    }
}

impl State {
    /// `key`'s slot, held: made if `make` and it has none, else `None` if it has none. A slot
    /// forgotten as it was waited for is the key's no more: the key's is waited for again, so that
    /// nothing is mounted in a slot no one finds (hotbed review 500 #3132).
    async fn hold(&self, key: Key, make: bool) -> Option<(Slot, Held)> {
        loop {
            let slot = {
                let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
                match make {
                    true => Arc::clone(slots.entry(key).or_default()),
                    false => Arc::clone(slots.get(&key)?),
                }
            };
            let held = self.lock(&slot).await;
            if self.is_slot(key, &slot) {
                return Some((slot, held));
            }
        }
    }

    /// `slot`, held once its holder lets go of it: counted among [`State::queued`] while it waits
    /// in its queue.
    async fn lock(&self, slot: &Slot) -> Held {
        let mut locking = std::pin::pin!(Arc::clone(slot).lock_owned());
        if let std::task::Poll::Ready(held) = futures::poll!(locking.as_mut()) {
            return held;
        }
        // Polled once and pending: in the slot's queue.
        self.queued.fetch_add(1, Ordering::SeqCst);
        let held = locking.await;
        self.queued.fetch_sub(1, Ordering::SeqCst);
        held
    }

    /// Whether `slot` is `key`'s.
    fn is_slot(&self, key: Key, slot: &Slot) -> bool {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.get(&key).is_some_and(|kept| Arc::ptr_eq(kept, slot))
    }

    /// Forgets `key`'s slot, `slot`, held, unless something is mounted in it: those waiting for it
    /// find it forgotten once they hold it ([`State::hold`]).
    fn forget(&self, key: Key, slot: &Slot, held: &Option<Disk>) {
        if held.is_some() {
            return;
        }
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if slots.get(&key).is_some_and(|kept| Arc::ptr_eq(kept, slot)) {
            slots.remove(&key);
        }
    }

    /// The slots, with their keys.
    fn all(&self) -> Vec<(Key, Slot)> {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.iter().map(|(key, slot)| (*key, Arc::clone(slot))).collect()
    }

    fn backend(&self) -> Arc<dyn Backend> {
        Arc::clone(&self.backend.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Serves mounted disks with `backend`, a test's, from now on.
    #[cfg(all(test, not(madsim)))]
    fn use_backend(&self, backend: Arc<dyn Backend>) {
        *self.backend.lock().unwrap_or_else(PoisonError::into_inner) = backend;
    }
}

impl Disk {
    /// What it is, mounted at `key`.
    fn mounted(&self, key: Key) -> Mounted {
        use std::sync::atomic::Ordering::Relaxed;
        let served = self.device.served();
        Mounted {
            key,
            device: self.device.path(),
            size: self.size,
            reads: served.reads.load(Relaxed),
            bytes_read: served.bytes.load(Relaxed),
            errors: served.errors.load(Relaxed),
        }
    }
}

/// Whether `key` names a version: version 0 is none, `EINVAL`.
fn named(key: Key) -> Result<(), Errno> {
    match key.1 {
        0 => Err(Errno::EINVAL),
        _ => Ok(()),
    }
}

/// Mounts the version `key` on `daemon`, as the module says: its block device once it is there,
/// or the one it was mounted on already.
pub(crate) async fn mount(daemon: &Arc<Daemon>, key: Key) -> Result<Mounted, cells::CellError> {
    named(key)?;
    let work = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let mounting = daemon.spawn(async move {
        let _cleanup = cleanup;
        let (slot, mut disk) = work.mounted.hold(key, true).await.expect("a slot made");
        let mounted = mount_held(&work, key, &mut disk).await;
        work.mounted.forget(key, &slot, &disk);
        mounted
    });
    // Convert task failure into an error for the caller below.
    mounting.await.unwrap_or_else(|err| {
        log::error!("cladefsd: mounting a disk: {err}");
        Err(Errno::EIO.into())
    })
}

/// Mounts the version `key` on `daemon` in `disk`, its slot, held.
async fn mount_held(
    daemon: &Arc<Daemon>,
    key: Key,
    disk: &mut Option<Disk>,
) -> Result<Mounted, cells::CellError> {
    // A disk whose device failed serves nothing: detached, and mounted anew (hotbed review 500
    // #3139); so does one a detach began taking away, never returned (hotbed review 507 #3203).
    if let Some(errno) = disk.as_ref().and_then(|disk| disk.device.failed()) {
        log::warn!(
            "cladefsd: version {:x} of {}'s mounted disk failed ({errno}): mounting it anew",
            key.1,
            key.0
        );
        detach(disk, true).await?;
    }
    if let Some((mounted, existing)) =
        disk.as_ref().map(|d| (d.mounted(key), d.image.version.clone()))
    {
        let current = cells::pin_version(daemon, key).await?;
        if !Arc::ptr_eq(&existing, &current) {
            return Err(Errno::ESTALE.into());
        }
        return Ok(mounted);
    }
    // Its drain detaches what is mounted, and mounts nothing more.
    if crate::drain::draining(daemon) {
        return Err(Errno::EBUSY.into());
    }
    let mounted = disk.insert(mount_now(daemon, key).await?).mounted(key);
    // A drain begun as it started stopped it (`Starting`), and detaches it with the rest.
    // Stop reads again before releasing the slot so an unmount queued behind this mount cannot
    // enter its exclusive open with an unstopped queue if drain began mid-finish (board 15972).
    match crate::drain::draining(daemon) {
        true => {
            stop_reads(daemon);
            Err(Errno::EBUSY.into())
        }
        false => Ok(mounted),
    }
}

/// Unmounts the version `key`'s disk on `daemon`: `EBUSY` while something claims its block device,
/// unless `force`; `ENOENT` if it isn't mounted; and what else its detach failed with, its disk
/// kept, mounted still, for an unmount to try again (hotbed review 500 #3136).
pub(crate) async fn unmount(daemon: &Arc<Daemon>, key: Key, force: bool) -> Result<(), Errno> {
    named(key)?;
    let work = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let unmounting = daemon.spawn(async move {
        let _cleanup = cleanup;
        let (slot, mut disk) = work.mounted.hold(key, false).await.ok_or(Errno::ENOENT)?;
        let unmounted = detach(&mut disk, force).await;
        work.mounted.forget(key, &slot, &disk);
        unmounted
    });
    // Convert task failure into an error for the caller below.
    unmounting.await.unwrap_or_else(|err| {
        log::error!("cladefsd: unmounting a disk: {err}");
        Err(Errno::EIO)
    })
}

/// Detaches the disk of `held`, its slot ([`Device::detach`]): let go of once it is; kept, and
/// why returned, if it isn't. `ENOENT` if nothing is mounted there.
async fn detach(held: &mut Option<Disk>, force: bool) -> Result<(), Errno> {
    let Some(mut disk) = held.take() else { return Err(Errno::ENOENT) };
    let path = disk.device.path();
    let detached = cells::blocking(move || {
        let detached = disk.device.detach(force);
        Ok((disk, detached))
    })
    .await;
    match detached {
        Ok((_, Ok(()))) => {
            log::info!("cladefsd: {} unmounted", path.display());
            Ok(())
        }
        Ok((disk, Err(errno))) => {
            log::warn!("cladefsd: unmounting {}: {errno}", path.display());
            *held = Some(disk);
            Err(errno)
        }
        // Its work lost with the runtime: the disk went with it, its device detached, forced, as
        // it dropped.
        Err(errno) => Err(errno),
    }
}

/// The disks mounted on `daemon`, in order: not those being mounted or unmounted now, nor those
/// whose device failed, which serve nothing (hotbed review 500 #3139).
pub(crate) fn list(daemon: &Daemon) -> Vec<Mounted> {
    let all = daemon.mounted.all().into_iter();
    all.filter_map(|(key, slot)| {
        // A busy slot is skipped by this nonblocking inspection.
        let disk = slot.try_lock().ok()?;
        let disk = disk.as_ref().filter(|disk| disk.device.failed().is_none())?;
        Some(disk.mounted(key))
    })
    .collect()
}

/// Unmounts every disk mounted on `daemon`, forced, as it drains: once those being mounted are.
/// A detach failing as the host gets over ([`passing`]) is tried again, until it detaches or the
/// drain's bound ends it; one failing otherwise has its disk let go of ([`abandon`]), so that its
/// version, which the drain closes next, is let go of too, rather than waited for until the bound
/// (hotbed review 507 #3204). How many disks were let go of undetached.
pub(crate) async fn unmount_all(daemon: &Arc<Daemon>) -> usize {
    let mut abandoned = 0;
    for (key, _) in daemon.mounted.all() {
        let mut pause = RETRY_FIRST;
        loop {
            match unmount(daemon, key, true).await {
                Ok(()) | Err(Errno::ENOENT) => break,
                Err(errno) if passing(errno) => {
                    log::warn!(
                        "cladefsd: draining: unmounting version {:x} of {}: {errno}: trying again \
                         in {pause:?}",
                        key.1,
                        key.0
                    );
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(RETRY_MOST);
                }
                Err(errno) => {
                    log::error!(
                        "cladefsd: draining: unmounting version {:x} of {}: {errno}: letting it go \
                         undetached",
                        key.1,
                        key.0
                    );
                    abandoned += usize::from(abandon(daemon, key).await);
                    break;
                }
            }
        }
    }
    abandoned
}

/// How long the drain waits before trying a detach that failed as the host gets over again, at
/// first; doubled each time after, up to [`RETRY_MOST`].
const RETRY_FIRST: std::time::Duration = std::time::Duration::from_millis(10);
const RETRY_MOST: std::time::Duration = std::time::Duration::from_secs(1);

/// Whether a detach failed with `errno` as the host gets over, its descriptors or memory run out
/// for a moment, or interrupted: what trying again may get past.
fn passing(errno: Errno) -> bool {
    [Errno::EAGAIN, Errno::EINTR, Errno::EMFILE, Errno::ENFILE, Errno::ENOMEM, Errno::ENOBUFS]
        .contains(&errno)
}

/// Lets go of the disk mounted at `key` on `daemon`, undetached: its device dropped, which lets go
/// of what it reads, the version with it, and leaves its kernel's device to the backend's sweeps
/// ([`Backend::left`]). Whether there was one.
async fn abandon(daemon: &Arc<Daemon>, key: Key) -> bool {
    let work = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let abandoning = daemon.spawn(async move {
        let _cleanup = cleanup;
        let Some((slot, mut held)) = work.mounted.hold(key, false).await else { return false };
        let disk = held.take();
        let had = disk.is_some();
        // A device's dropping blocks, as it tries to detach it once more.
        let dropping = cells::blocking(move || {
            drop(disk);
            Ok(())
        });
        if let Err(errno) = dropping.await {
            log::error!("cladefsd: letting a mounted disk go: {errno}");
        }
        work.mounted.forget(key, &slot, &held);
        had
    });
    // Convert task failure into an error for the caller below.
    abandoning.await.unwrap_or_else(|err| {
        log::error!("cladefsd: letting a mounted disk go: {err}");
        false
    })
}

/// Fails the reads of every disk mounted on `daemon` from now on ([`Backend::stop_reads`]), as its
/// drain begins: before it waits for the calls in flight, an unmount among them.
pub(crate) fn stop_reads(daemon: &Daemon) {
    daemon.mounted.backend().stop_reads();
}

/// How many disks are mounted on `daemon`, or being mounted or unmounted.
pub(crate) fn count(daemon: &Daemon) -> usize {
    daemon.mounted.all().len()
}

/// A version's disk image, read through its kept cell: what a mounted disk's device reads.
#[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
struct VersionImage {
    /// Its block device, over the version's cell, read-only: dropped before the version.
    blocks: Arc<BlockDevice>,
    version: Arc<cladefs_core::read_only::VersionReader>,
    size: u64,
    /// Shared daemon in-flight memory budget charged for each read's block-rounded buffer until
    /// copied to the kernel and dropped (board 15944).
    in_flight: Arc<crate::memory::InFlight>,
}

impl Source for VersionImage {
    fn size(&self) -> u64 {
        self.size
    }

    fn read(
        self: Arc<Self>,
        offset: u64,
        len: u32,
    ) -> Pin<Box<dyn Future<Output = Result<ReadData, Errno>> + Send>> {
        Box::pin(async move { self.read_at(offset, len).await })
    }
}

#[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
impl VersionImage {
    /// The `len` bytes at `offset`: the whole blocks around them read, each run of them from its
    /// extent, all at once, holes and what is past the image's end as zeros.
    async fn read_at(&self, offset: u64, len: u32) -> Result<ReadData, Errno> {
        use block_device::Contents;
        let block = self.blocks.block_size();
        let end = offset.checked_add(u64::from(len)).ok_or(Errno::EINVAL)?;
        let first = offset / block * block;
        let last = end.div_ceil(block).checked_mul(block).ok_or(Errno::EINVAL)?;
        let alloc = last - first;
        let alloc_usize = usize::try_from(alloc).map_err(|_| Errno::EINVAL)?;
        // Reserve the full block-rounded buffer against the daemon's shared in-flight memory
        // budget before allocating it, carrying the guard through ublk's completion queue until
        // the response is copied and dropped (board 15944).
        let reservation = InFlightGuard::take(Arc::clone(&self.in_flight), alloc).await;
        fail::fail_point!("cladefsd::mounted_read_after_reserve", |_| Err(Errno::EIO));
        let (runs, _, _lease) =
            self.blocks.runs_async_pinned(first, alloc).await.map_err(|err| {
                log::warn!("cladefsd: a mounted disk's runs at {first}: {err:#}");
                Errno::EIO
            })?;
        let mut data = vec![0u8; alloc_usize];
        let cell = &self.version;
        let (mut rest, mut at) = (&mut data[..], first);
        let mut reads = Vec::new();
        for (range, contents) in runs {
            let (Some(gap), Some(bytes)) =
                (range.start.checked_sub(at), range.end.checked_sub(range.start))
            else {
                log::error!("cladefsd: a mounted disk's runs out of order at {}", range.start);
                return Err(Errno::EIO);
            };
            let (gap, bytes) = (gap as usize, bytes as usize);
            if gap.saturating_add(bytes) > rest.len() {
                log::error!("cladefsd: a mounted disk's run past {last}: {range:?}");
                return Err(Errno::EIO);
            }
            // A gap between runs holds zeros, as a hole does.
            let (_, after) = std::mem::take(&mut rest).split_at_mut(gap);
            let (run, after) = after.split_at_mut(bytes);
            (rest, at) = (after, range.end);
            if let Some(Contents::Extent { extent, offset }) = contents {
                reads.push(cell.read_uncached(extent, offset, run));
            }
        }
        futures::future::try_join_all(reads).await.map_err(|errno| {
            log::warn!("cladefsd: a mounted disk's read of {len} bytes at {offset}: {errno}");
            match errno {
                // An extent its image names, not there: the image is broken.
                Errno::ENOENT => Errno::EIO,
                errno => errno,
            }
        })?;
        let skip = (offset - first) as usize;
        data.drain(..skip);
        data.truncate(len as usize);
        Ok(ReadData { bytes: data, _reservation: Some(reservation) })
    }
}

/// Deletes the devices daemons gone left ([`Backend::sweep`]) through `backend`, unless that was
/// done on `daemon`: before its first mount, and at each mount after until it is (hotbed review
/// 500 #3144); and again whenever this daemon left any ([`Backend::left`]). A mount goes on
/// whether it was or not: a device left takes nothing from it.
async fn sweep(daemon: &Daemon, backend: &Arc<dyn Backend>) {
    let mut swept = daemon.mounted.swept.lock().await;
    if *swept && !backend.left() {
        return;
    }
    let sweeping = Arc::clone(backend);
    match cells::blocking(move || sweeping.sweep()).await {
        Ok(0) => *swept = true,
        Ok(deleted) => {
            log::warn!("cladefsd: deleted {deleted} mounted disks' devices left by daemons gone");
            *swept = true;
        }
        Err(errno) => {
            // Clear any earlier cached success so a subsequent mount retries even if this sweep
            // cleared the last local leftover before hitting a transient error such as a stale
            // LIVE orphan (`EAGAIN`; review 560 #3601).
            *swept = false;
            log::warn!(
                "cladefsd: deleting mounted disks' devices left by daemons gone: {errno}: tried \
                 again at the next mount"
            );
        }
    }
}

/// Mounts the version `key` on `daemon` now, its slot held.
async fn mount_now(daemon: &Arc<Daemon>, key: Key) -> Result<Disk, cells::CellError> {
    let backend = daemon.mounted.backend();
    if !backend.available() {
        log::warn!("cladefsd: mounting a disk: the host serves no block devices (no ublk)");
        return Err(Errno::ENOTSUP.into());
    }
    sweep(daemon, &backend).await;
    let version = cells::pin_version(daemon, key).await?;
    let open_cell = version.clone();
    if open_cell.kind() != local_cell::Kind::Disk {
        log::warn!("cladefsd: mounting version {:x} of {}: not a disk cell", key.1, key.0);
        return Err(Errno::EINVAL.into());
    }
    let blocks = cells::blocking(move || {
        let root = open_cell.root()?;
        if !root.starts_with(b"CLADEBLK") {
            log::warn!("cladefsd: mounting {}: its disk image was never written", open_cell.cell());
            return Err(Errno::EINVAL);
        }
        let device =
            cladefs_fs::VersionDevice::new(Arc::clone(&open_cell), false).map_err(|err| {
                log::error!(
                    "cladefsd: opening disk cell {} as a device: {err:#}",
                    open_cell.cell()
                );
                Errno::EIO
            })?;
        let options = block_device::Options {
            max_extent_blocks: cladefs_fs::import::disk::DISK_MAX_EXTENT_BLOCKS,
        };
        let blocks = BlockDevice::open_read_only(extent_device::DeviceHolder::new(device), options)
            .map_err(|err| {
                log::error!("cladefsd: opening {}'s disk image: {err:#}", open_cell.cell());
                Errno::EIO
            })?;
        let size = blocks.size().map_err(|err| {
            log::error!("cladefsd: {}'s disk image's size: {err:#}", open_cell.cell());
            Errno::EIO
        })?;
        Ok((blocks, size))
    })
    .await;
    let (blocks, size) = blocks?;
    // Refused before anything is started of it: a block device holds whole sectors, as many as
    // Linux's disks may.
    if let Err(errno) = sectors(size) {
        log::warn!(
            "cladefsd: mounting version {:x} of {}: its image's {size} bytes are no whole number \
             of {SECTOR}-byte sectors, or past a disk's {MAX_SIZE}",
            key.1,
            key.0
        );
        return Err(errno.into());
    }
    let image = Arc::new(VersionImage {
        blocks,
        version,
        size,
        in_flight: Arc::clone(crate::memory::total_in_flight_on(daemon)),
    });
    // Avoid starting a new kernel device if a drain began while sweeping or opening the version
    // (board 16011).
    if crate::drain::draining(daemon) {
        return Err(Errno::EBUSY.into());
    }
    let starting = Arc::new(Starting::default());
    let start = cells::blocking({
        let (image, starting) = (Arc::clone(&image), Arc::clone(&starting));
        move || backend.start(image, &starting)
    });
    tokio::pin!(start);
    // A drain begun meanwhile stops it: its reads fail, so that the kernel's reading of it as it
    // adds it ends, whatever they waited for (object storage out of reach), and the drain, which
    // waits for this mount, goes on (hotbed review 500 #3137). If `start` wins `select!` right as
    // a drain begins, still cancel `starting` so no device enters its slot unstopped (board 16011).
    let device = tokio::select! {
        biased;
        () = crate::drain::started(daemon) => {
            starting.cancel();
            start.await
        }
        started = &mut start => started,
    }?;
    // If drain started concurrently with `start` completing, cancel `starting` before returning
    // the device so its queue stops reads before `mount_held` releases the slot (board 15972).
    if crate::drain::draining(daemon) {
        starting.cancel();
    }
    log::info!(
        "cladefsd: version {:x} of {} mounted on {} ({size} bytes)",
        key.1,
        key.0,
        device.path().display()
    );
    Ok(Disk { device, size, image })
}
