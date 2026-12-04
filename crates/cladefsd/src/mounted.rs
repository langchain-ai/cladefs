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
//! - **Lifecycle.** One device a version, mounted once ([`mount`] again returns it), until
//!   [`unmount`], which refuses while its block device is open but forced, or the daemon's drain
//!   ([`unmount_all`]). A mount or unmount runs to its end on the daemon's runtime, whoever waits
//!   for it, so that no caller gone leaves a device half made: the drain waits for those under
//!   way, each holding its slot ([`State`]). Nothing is kept across restarts: a daemon killed
//!   leaves its devices stopped, which the next one deletes before its first mount
//!   (`ublk::sweep`).

#[cfg(all(target_os = "linux", not(madsim)))]
use crate::ublk;
use crate::{Daemon, cells};
#[cfg(all(target_os = "linux", not(madsim)))]
use block_device::BlockDevice;
use cladefs_core::{CellId, Errno};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// A version, by its cell and its number: what names a mounted disk.
pub(crate) type Key = (CellId, u64);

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

/// A daemon's mounted disks: each version's slot, held as it is mounted or unmounted, and what is
/// mounted in it.
#[derive(Default)]
pub(crate) struct State {
    slots: std::sync::Mutex<BTreeMap<Key, Slot>>,
    /// Whether the devices daemons killed left were deleted (`ublk::sweep`), once.
    #[cfg(all(target_os = "linux", not(madsim)))]
    swept: tokio::sync::OnceCell<()>,
}

/// A version's slot: its disk, mounted, while it is.
type Slot = Arc<tokio::sync::Mutex<Option<Disk>>>;

/// A disk mounted: its device and what it reads.
#[cfg_attr(
    not(all(target_os = "linux", not(madsim))),
    allow(dead_code, reason = "no disk is mounted outside Linux, nor in the simulation")
)]
struct Disk {
    #[cfg(all(target_os = "linux", not(madsim)))]
    device: ublk::Device,
    size: u64,
}

impl State {
    /// `key`'s slot, made if it has none.
    fn slot(&self, key: Key) -> Slot {
        let mut slots = self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(slots.entry(key).or_default())
    }

    /// `key`'s slot, if it has one.
    fn existing(&self, key: Key) -> Option<Slot> {
        let slots = self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.get(&key).cloned()
    }

    /// Forgets `key`'s slot, `slot`, unless something was mounted in it since, or it was replaced.
    fn forget(&self, key: Key, slot: &Slot, emptied: &Option<Disk>) {
        if emptied.is_some() {
            return;
        }
        let mut slots = self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if slots.get(&key).is_some_and(|kept| Arc::ptr_eq(kept, slot)) {
            slots.remove(&key);
        }
    }

    /// The slots, with their keys.
    fn all(&self) -> Vec<(Key, Slot)> {
        let slots = self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.iter().map(|(key, slot)| (*key, Arc::clone(slot))).collect()
    }
}

impl Disk {
    /// What it is, mounted at `key`.
    fn mounted(&self, key: Key) -> Mounted {
        #[cfg(all(target_os = "linux", not(madsim)))]
        {
            use std::sync::atomic::Ordering::Relaxed;
            let served = self.device.served();
            Mounted {
                key,
                device: ublk::block_path(self.device.id()),
                size: self.size,
                reads: served.reads.load(Relaxed),
                bytes_read: served.bytes.load(Relaxed),
                errors: served.errors.load(Relaxed),
            }
        }
        #[cfg(not(all(target_os = "linux", not(madsim))))]
        {
            let _ = key;
            unreachable!("no disk is mounted outside Linux: {}", self.size)
        }
    }
}

/// Mounts the version `key` on `daemon`, as the module says: its block device once it is there,
/// or the one it was mounted on already.
pub(crate) async fn mount(daemon: &Arc<Daemon>, key: Key) -> Result<Mounted, cells::CellError> {
    let work = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let mounting = daemon.spawn(async move {
        let _cleanup = cleanup;
        let slot = work.mounted.slot(key);
        let mut disk = slot.lock().await;
        let mounted = match disk.as_ref().map(|mounted| mounted.mounted(key)) {
            Some(mounted) => Ok(mounted),
            // Its drain detaches what is mounted, and mounts nothing more.
            None if crate::drain::draining(&work) => Err(Errno::EBUSY.into()),
            None => mount_now(&work, key).await.map(|mounted| disk.insert(mounted).mounted(key)),
        };
        work.mounted.forget(key, &slot, &disk);
        mounted
    });
    mounting.await.unwrap_or_else(|err| {
        log::error!("cladefsd: mounting a disk: {err}");
        Err(Errno::EIO.into())
    })
}

/// Unmounts the version `key`'s disk on `daemon`: `EBUSY` while its block device is open, unless
/// `force`; `ENOENT` if it isn't mounted.
pub(crate) async fn unmount(daemon: &Arc<Daemon>, key: Key, force: bool) -> Result<(), Errno> {
    let work = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let unmounting = daemon.spawn(async move {
        let _cleanup = cleanup;
        let slot = work.mounted.existing(key).ok_or(Errno::ENOENT)?;
        let mut disk = slot.lock().await;
        let unmounted = match disk.take() {
            None => Err(Errno::ENOENT),
            Some(mounted) => match unmount_now(mounted, force).await {
                Ok(()) => Ok(()),
                Err((errno, kept)) => {
                    *disk = kept;
                    Err(errno)
                }
            },
        };
        work.mounted.forget(key, &slot, &disk);
        unmounted
    });
    unmounting.await.unwrap_or_else(|err| {
        log::error!("cladefsd: unmounting a disk: {err}");
        Err(Errno::EIO)
    })
}

/// The disks mounted on `daemon`, in order: not those being mounted or unmounted now.
pub(crate) fn list(daemon: &Daemon) -> Vec<Mounted> {
    let all = daemon.mounted.all().into_iter();
    all.filter_map(|(key, slot)| slot.try_lock().ok()?.as_ref().map(|disk| disk.mounted(key)))
        .collect()
}

/// Unmounts every disk mounted on `daemon`, forced, as it drains: once those being mounted are.
pub(crate) async fn unmount_all(daemon: &Arc<Daemon>) {
    for (key, _) in daemon.mounted.all() {
        match unmount(daemon, key, true).await {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(errno) => log::error!(
                "cladefsd: draining: unmounting version {:x} of {}: {errno}",
                key.1,
                key.0
            ),
        }
    }
}

/// How many disks are mounted on `daemon`, or being mounted or unmounted.
pub(crate) fn count(daemon: &Daemon) -> usize {
    daemon.mounted.all().len()
}

/// A version's disk image, read through its kept cell: what a mounted disk's device reads.
#[cfg(all(target_os = "linux", not(madsim)))]
struct VersionImage {
    /// Its block device, over the version's cell, read-only: dropped before the version.
    blocks: Arc<BlockDevice>,
    version: cells::PinnedVersion,
    size: u64,
}

#[cfg(all(target_os = "linux", not(madsim)))]
impl ublk::Source for VersionImage {
    fn size(&self) -> u64 {
        self.size
    }

    fn read(
        self: Arc<Self>,
        offset: u64,
        len: u32,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<u8>, Errno>> + Send>> {
        Box::pin(async move { self.read_at(offset, len).await })
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
impl VersionImage {
    /// The `len` bytes at `offset`: the whole blocks around them read, each run of them from its
    /// extent, all at once, holes and what is past the image's end as zeros.
    async fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>, Errno> {
        use block_device::Contents;
        let block = self.blocks.block_size();
        let end = offset.checked_add(u64::from(len)).ok_or(Errno::EINVAL)?;
        let (first, last) = (offset / block * block, end.div_ceil(block) * block);
        let (runs, _, _lease) =
            self.blocks.runs_async_pinned(first, last - first).await.map_err(|err| {
                log::warn!("cladefsd: a mounted disk's runs at {first}: {err:#}");
                Errno::EIO
            })?;
        let mut data = vec![0u8; usize::try_from(last - first).map_err(|_| Errno::EINVAL)?];
        let cell = self.version.open_cell();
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
        Ok(data)
    }
}

/// Mounts the version `key` on `daemon` now, its slot held.
#[cfg(all(target_os = "linux", not(madsim)))]
async fn mount_now(daemon: &Arc<Daemon>, key: Key) -> Result<Disk, cells::CellError> {
    if !ublk::available() {
        log::warn!("cladefsd: mounting a disk: {} not there: the host has no ublk", ublk::CONTROL);
        return Err(Errno::ENOTSUP.into());
    }
    let swept = daemon.mounted.swept.get_or_init(|| async {
        match cells::blocking(ublk::sweep).await {
            Ok(0) => {}
            Ok(swept) => log::warn!("cladefsd: deleted {swept} ublk devices left by daemons gone"),
            // The mount says what is wrong, if anything is.
            Err(errno) => log::warn!("cladefsd: deleting ublk devices left: {errno}"),
        }
    });
    swept.await;
    let version = cells::pin_version(daemon, key).await?;
    let open_cell = Arc::clone(version.open_cell());
    if open_cell.kind() != Some(local_cell::Kind::Disk) {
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
            cladefs_fs::OpenCellDevice::new(Arc::clone(&open_cell), None).map_err(|err| {
                log::error!(
                    "cladefsd: opening disk cell {} as a device: {err:#}",
                    open_cell.cell()
                );
                Errno::EIO
            })?;
        let options = block_device::Options {
            max_extent_blocks: cladefs_fs::import::disk::DISK_MAX_EXTENT_BLOCKS,
        };
        let blocks =
            BlockDevice::open_read_only(storage_device::DeviceHolder::new(device), options)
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
    let image: Arc<dyn ublk::Source> = Arc::new(VersionImage { blocks, version, size });
    let runtime = tokio::runtime::Handle::current();
    let device = cells::blocking(move || ublk::Device::start(image, runtime)).await?;
    log::info!(
        "cladefsd: version {:x} of {} mounted on {} ({size} bytes)",
        key.1,
        key.0,
        ublk::block_path(device.id()).display()
    );
    Ok(Disk { device, size })
}

/// Unmounts `disk` now, its slot held: or, refused, why, and the disk back.
#[cfg(all(target_os = "linux", not(madsim)))]
async fn unmount_now(disk: Disk, force: bool) -> Result<(), (Errno, Option<Disk>)> {
    let Disk { device, size } = disk;
    let (device, busy) = cells::blocking(move || {
        let busy = device.busy();
        Ok((device, busy))
    })
    .await
    .map_err(|errno| (errno, None))?;
    match busy {
        Ok(true) if !force => return Err((Errno::EBUSY, Some(Disk { device, size }))),
        // Refused, the disk stays as it was.
        Err(errno) if !force => return Err((errno, Some(Disk { device, size }))),
        _ => {}
    }
    let id = device.id();
    let stopped = cells::blocking(move || {
        device.stop();
        Ok::<_, Errno>(())
    })
    .await;
    log::info!("cladefsd: ublk device {id} unmounted");
    stopped.map_err(|errno| (errno, None))
}

/// Outside Linux, and in the simulation, no disk is mounted: there is no ublk.
#[cfg(not(all(target_os = "linux", not(madsim))))]
async fn mount_now(_: &Arc<Daemon>, _: Key) -> Result<Disk, cells::CellError> {
    Err(Errno::ENOTSUP.into())
}

/// Outside Linux, and in the simulation, no disk is mounted to unmount.
#[cfg(not(all(target_os = "linux", not(madsim))))]
async fn unmount_now(disk: Disk, _: bool) -> Result<(), (Errno, Option<Disk>)> {
    Err((Errno::ENOENT, Some(disk)))
}
