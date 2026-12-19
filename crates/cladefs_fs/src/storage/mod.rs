// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The storage a filesystem lives on: an image, or memory.
//!
//! An image is a cell directory, its cell kept in the bucket its description names, an image's own
//! file bucket where it was made on no host of cladefs's system (`host_cell::create`), opened as an
//! [`OpenCell`] and mounted through it ([`OpenCellDevice`]): the extent daemon's own path, the
//! cell's page cache and the extent cache, which guests' filesystems take too (board 8260). An
//! image's own bucket's collector runs in the process, after commits ([`collect`]); a host's
//! bucket's is the host's.

pub use cladefs_core::collect;
mod device;

use cladefs_core::error::{Error, Result};
use cladefs_core::host_cell::{self, Opened};
use cladefs_core::open_cell::{OpenCell, Opening, release};
pub use device::{OpenCellDevice, VersionDevice};
use extent_device::DeviceHolder;
use extent_device::fake_device::FakeDevice;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

/// The storage a filesystem lives on.
///
/// A filesystem takes its storage when it mounts it, and gives it back when it is closed, ready
/// to be mounted or checked again.
pub struct Storage {
    device: DeviceHolder,
    kind: Kind,
}

#[derive(Clone)]
pub enum Kind {
    /// An image: its directory, and its open cell, which forking the image forks. The open cell is
    /// its device's, which holds it: whoever closes the storage closes the open cell, however many
    /// copies of this name it, as a mounted image's does. Its files bypass the host's page cache,
    /// or the image opens not at all (TASK-433.6).
    Image {
        dir: PathBuf,
        cell: Weak<OpenCell>,
        /// The collector its device's commits start passes of, for tests to look at.
        #[cfg(test)]
        collecting: Option<Arc<collect::Collecting>>,
    },
    Memory,
}

impl fmt::Debug for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image { dir, .. } => f.debug_struct("Image").field("dir", dir).finish(),
            Self::Memory => write!(f, "Memory"),
        }
    }
}

impl Storage {
    /// The size of the blocks storage is read and written in. Storage sizes are multiples of it.
    pub const BLOCK_SIZE: u32 = host_cell::BLOCK_SIZE;

    /// Read a standalone disk from a pinned snapshot when all commits are in its
    /// bucket. Ephemeral disks, local WALs and older buckets need the directory.
    pub async fn read_disk_on(
        host: &Arc<cladefs_core::Host>,
        path: &Path,
    ) -> Result<DeviceHolder, Error> {
        let keeping = Self::keeping_on(host)?;
        let dir = path.to_owned();
        let owner = host.clone();
        let snapshot = on_bucket_runtime_on(host, async move {
            if host_fs::blocking_async(|| host_cell::is_ephemeral(&dir)).await? {
                return Ok(None);
            }
            let cache = keeping.cache.clone();
            let Some((meta, bucket)) =
                host_cell::inspect_with_bucket_on(&owner, &dir, keeping).await?
            else {
                return Ok(None);
            };
            if meta.kind.is_some_and(|kind| kind != bucket_cell::cell::Kind::Disk) {
                return Err(cladefs_core::Errno::EINVAL.into());
            }
            if !meta.durability.is_some_and(|s| s.current_in_bucket(meta.committed))
                || !cladefs_core::ReadOnlyCell::supported(&bucket, meta.cell).await?
            {
                return Ok(None);
            }
            let reader = cladefs_core::ReadOnlyCell::open(
                owner,
                bucket,
                meta.cell,
                bucket_cell::cell::Kind::Disk,
                None,
                cache,
            )
            .await?;
            Ok(Some(VersionDevice::snapshot(reader).map_err(Error::new)?))
        })
        .await?;
        match snapshot {
            Some(device) => Ok(DeviceHolder::new(device)),
            None => {
                let storage = Self::open_on(host, path).await?;
                let cell = storage
                    .open_cell_weak()
                    .and_then(|weak| weak.upgrade())
                    .ok_or(cladefs_core::Errno::EIO)?;
                let kind = cell.kind();
                drop(cell);
                if kind.is_some_and(|kind| kind != bucket_cell::cell::Kind::Disk) {
                    storage.close().await;
                    return Err(cladefs_core::Errno::EINVAL.into());
                }
                Ok(storage.into_device())
            }
        }
    }

    /// The image at `path` opened on `host`.
    pub async fn open_on(
        host: &Arc<cladefs_core::Host>,
        path: impl AsRef<Path>,
    ) -> Result<Self, Error> {
        let keeping = Self::keeping_on(host)?;
        Self::open_on_keeping(host, path, keeping).await
    }

    /// The image at `path` opened on `host` with explicit `keeping` options (e.g. a daemon's
    /// shared `CLADEFSD_PART_CACHE` and fetch budget, board 11363). Handles ephemeral cells as
    /// [`Opening::open`] does: opened with no uploader, reading inherited extents through `keeping`'s
    /// cache and fetch budgets.
    pub async fn open_on_keeping(
        host: &Arc<cladefs_core::Host>,
        path: impl AsRef<Path>,
        keeping: local_cell::upload::Options,
    ) -> Result<Self, Error> {
        let dir = path.as_ref().to_owned();
        let task_host = host.clone();
        on_bucket_runtime_on(host, async move {
            let context = || format!("opening {}", dir.display());
            if host_fs::blocking_async(|| host_cell::is_ephemeral(&dir)).await? {
                let opening = Opening::keeping_on(
                    task_host.clone(),
                    keeping,
                    cladefs_core::ArenaChoice::BypassCache,
                )
                .for_host();
                let cell =
                    Arc::new(opening.open(&dir).await.map_err(|err| err.context(context()))?);
                return Self::wrap_cell(dir, cell, None).await;
            }
            let opened = host_cell::open_on(&task_host, &dir, keeping.clone()).await;
            let opened = opened.map_err(|err| Error::from(err).context(context()))?;
            Self::opened_on(&task_host, dir, opened, keeping).await
        })
        .await
    }

    /// The image at `path`: a cell directory, a fork's or not, its cell kept in the bucket its
    /// description names ([`host_cell::open`]).
    ///
    /// Its cell's files bypass the host's page cache where the host filesystem allows, as the
    /// cell's page cache, and the in-process kernel's, cache their pages already (one memory
    /// budget, TASK-433). Its uploader takes its cell's head as a copy never placed takes it where
    /// this process is no host's daemon ([`host_cell::keeping`]). It fails for an image made by
    /// older code, which kept its cell in no bucket, and which nothing converts.
    #[cfg(not(madsim))]
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_on(cladefs_core::Host::process(), path).await
    }

    /// Creates a new SQLite cell at `path` of `size` bytes on the default host.
    #[cfg(not(madsim))]
    pub async fn create_sqlite(path: impl AsRef<Path>, size: u64) -> Result<Self, Error> {
        let host = cladefs_core::Host::process();
        let keeping = Self::keeping_on(host)?;
        Self::make_on(
            host,
            path.as_ref(),
            (size, 0),
            bucket_cell::cell::Kind::Sqlite,
            true,
            keeping,
        )
        .await
    }

    /// Creates a new Disk cell at `path` of `size` bytes on the default host.
    #[cfg(not(madsim))]
    pub async fn create_disk(path: impl AsRef<Path>, size: u64) -> Result<Self, Error> {
        let host = cladefs_core::Host::process();
        let keeping = Self::keeping_on(host)?;
        Self::make_on(host, path.as_ref(), (size, 0), bucket_cell::cell::Kind::Disk, true, keeping)
            .await
    }

    /// cladefs: a new unmade cell of `kind` at `path` on `host` of `size` bytes, a new cell of
    /// `tenant`'s, kept as `keeping` says (board 11222).
    pub async fn create_unmade_kind_keeping_on(
        host: &Arc<cladefs_core::Host>,
        path: impl AsRef<Path>,
        (size, tenant): (u64, u64),
        kind: bucket_cell::cell::Kind,
        keeping: local_cell::upload::Options,
    ) -> Result<Self, Error> {
        Self::make_on(host, path.as_ref(), (size, tenant), kind, false, keeping).await
    }

    /// cladefs: a new unmade standalone (parentless) host-local ephemeral cell of `kind` at `path`
    /// on `host` of `size` bytes, for `tenant`, writing nothing to the bucket.
    pub async fn create_unmade_ephemeral_kind_keeping_on(
        host: &Arc<cladefs_core::Host>,
        path: impl AsRef<Path>,
        (size, tenant): (u64, u64),
        kind: bucket_cell::cell::Kind,
        keeping: local_cell::upload::Options,
    ) -> Result<Self, Error> {
        if size < Self::BLOCK_SIZE as u64 {
            return Err(Error::msg("the image is smaller than a block"));
        }
        let path = path.as_ref().to_owned();
        let task_host = host.clone();
        on_bucket_runtime_on(host, async move {
            let (local, bucket, keys) = host_cell::create_ephemeral_unmade_on(
                &task_host, &path, size, tenant, kind, &keeping,
            )
            .await?;
            let opening = Opening::keeping_on(
                task_host.clone(),
                keeping,
                cladefs_core::ArenaChoice::BypassCache,
            )
            .for_host();
            let cell = Arc::new(
                OpenCell::from_ephemeral_parts(&path, local, bucket, keys, opening).await?,
            );
            Self::wrap_cell(path, cell, None).await
        })
        .await
    }

    /// How an image `host` makes keeps its cell.
    fn keeping_on(host: &cladefs_core::Host) -> Result<local_cell::upload::Options, Error> {
        host_cell::keeping_on(host).map_err(Error::new)
    }

    /// cladefs: the image at `path` on `host` is whole.
    pub fn made_on(host: &cladefs_core::Host, path: impl AsRef<Path>) -> Result<(), Error> {
        local_cell::made_host_on(host.local(), path.as_ref()).map_err(Error::new)
    }

    /// cladefs: the image at `path`, made by [`Storage::create_unmade`] and closed since, is whole.
    #[cfg(not(madsim))]
    pub fn made(path: impl AsRef<Path>) -> Result<(), Error> {
        Self::made_on(cladefs_core::Host::process(), path)
    }

    /// cladefs: whether `path` is unmade on `host`: a `stat` that fails, its error, neither.
    pub fn is_unmade_on(host: &cladefs_core::Host, path: impl AsRef<Path>) -> Result<bool, Error> {
        host_cell::unmade_on(host, path.as_ref()).map_err(Error::new)
    }

    /// cladefs: whether `path` is what a making of an image, or of a cell, left unmade, its maker
    /// dying part way: no cell, which deleting finishes (TASK-196).
    #[cfg(not(madsim))]
    pub fn is_unmade(path: impl AsRef<Path>) -> Result<bool, Error> {
        Self::is_unmade_on(cladefs_core::Host::process(), path)
    }

    /// A new image at `path` on `host`, a new cell of `tenant`'s of `kind`, whole if `whole`.
    pub(super) async fn make_on(
        host: &Arc<cladefs_core::Host>,
        path: &Path,
        (size, tenant): (u64, u64),
        kind: bucket_cell::cell::Kind,
        whole: bool,
        keeping: local_cell::upload::Options,
    ) -> Result<Self, Error> {
        if size < Self::BLOCK_SIZE as u64 {
            return Err(Error::msg("the image is smaller than a block"));
        }
        let path = path.to_owned();
        let task_host = host.clone();
        on_bucket_runtime_on(host, async move {
            let of = host_cell::CellOf::New(tenant);
            let opened = host_cell::create_unmade_on(
                &task_host,
                &path,
                size,
                of,
                kind,
                None,
                keeping.clone(),
            );
            let opened = opened.await?;
            if whole {
                host_fs::blocking_async(|| opened.made()).await.map_err(Error::new)?;
            }
            Self::opened_on(&task_host, path, opened, keeping).await
        })
        .await
    }

    /// The storage of the image `opened` at `dir` on `host`.
    async fn opened_on(
        host: &Arc<cladefs_core::Host>,
        dir: PathBuf,
        opened: Opened,
        keeping: local_cell::upload::Options,
    ) -> Result<Self, Error> {
        let collecting = host_cell::keeps_own_bucket(&opened.local).then(|| {
            let url = opened.local.bucket().unwrap_or_default().to_owned();
            collect::of_on(host, &url, &opened.bucket)
        });
        let opening =
            Opening::keeping_on(host.clone(), keeping, cladefs_core::ArenaChoice::BypassCache)
                .for_host();
        let cell = Arc::new(OpenCell::new(&dir, opened, opening).await?);
        Self::wrap_cell(dir, cell, collecting).await
    }

    /// Wraps an already-opened [`OpenCell`] at `dir` as a [`Storage`] device.
    async fn wrap_cell(
        dir: PathBuf,
        cell: Arc<OpenCell>,
        collecting: Option<Arc<collect::Collecting>>,
    ) -> Result<Self, Error> {
        let kind = Kind::Image {
            dir,
            cell: Arc::downgrade(&cell),
            #[cfg(test)]
            collecting: collecting.clone(),
        };
        let device = match OpenCellDevice::new(cell.clone(), collecting) {
            Ok(device) => device,
            Err(err) => {
                release(cell).await;
                return Err(Error::new(err));
            }
        };
        Ok(Self { device: DeviceHolder::new(device), kind })
    }

    /// `size` bytes of memory, which hold a filesystem until they are dropped, such as for a
    /// scratch volume or a test.
    ///
    /// # Panics
    ///
    /// If `size` is not a positive multiple of [`Storage::BLOCK_SIZE`].
    pub fn memory(size: u64) -> Self {
        let block_size = Self::BLOCK_SIZE as u64;
        assert!(size > 0 && size.is_multiple_of(block_size), "{size} is not a multiple of blocks");
        let device = FakeDevice::new(size / block_size, Self::BLOCK_SIZE).calm();
        Self { device: DeviceHolder::new(device), kind: Kind::Memory }
    }

    /// Storage in memory on `device`, for tests.
    #[cfg(any(test, feature = "testing"))]
    pub fn from_device(device: DeviceHolder) -> Self {
        Self { device, kind: Kind::Memory }
    }

    /// Whether the storage's I/O bypasses the host's page cache: an image's does, or it opens not
    /// at all (TASK-433.6); memory has none to bypass.
    pub fn bypasses_page_cache(&self) -> bool {
        matches!(self.kind, Kind::Image { .. })
    }

    /// cladefs: the cell this storage serves, if it is an image cell (TASK-562, board 2520).
    pub fn cell(&self) -> Option<cladefs_core::CellId> {
        match &self.kind {
            Kind::Image { cell, .. } => cell.upgrade().map(|cell| cell.cell()),
            Kind::Memory => None,
        }
    }

    /// cladefs: a weak reference to this storage's open cell, if it is an image cell, for
    /// background flushers that must not keep the cell alive past unmount.
    pub fn open_cell_weak(&self) -> Option<Weak<OpenCell>> {
        match &self.kind {
            Kind::Image { cell, .. } => Some(Weak::clone(cell)),
            Kind::Memory => None,
        }
    }

    /// Deletes the image at `path` on `host`.
    pub async fn delete_on(
        host: &Arc<cladefs_core::Host>,
        path: impl AsRef<Path>,
    ) -> Result<(), Error> {
        let path = path.as_ref().to_owned();
        let task_host = host.clone();
        on_bucket_runtime_on(host, async move {
            // As a copy never placed deletes its cell where this process is no host's daemon.
            // Also check `store.deleted` if `store` was already tombstoned by an interrupted drop
            // so a bucket-backed image still resolves its recorded bucket URL (hotbed review 404
            // #2471).
            let mut bucket =
                host_cell::bucket_at_loaded_on(&task_host, &path).await.map_err(Error::new)?;
            if bucket.is_none()
                && let Some((_, _, _, Some(url))) =
                    host_fs::blocking_async(|| local_cell::host_deleted_bucket_cell(&path))
                        .await
                        .map_err(Error::new)?
            {
                bucket =
                    Some(host_cell::bucket_loaded_on(&task_host, &url).await.map_err(Error::new)?);
            }
            // Preserve bucket-delete intent (`DeleteTarget::Bucket`) separately from bucket
            // resolution so an unmarked directory whose `store.deleted` was already unlinked
            // returns `ENOENT` instead of falsely reporting `Ok(())` while a bucket branch stays
            // live (hotbed review 405 #2477).
            match host_cell::delete_on_target(
                &task_host,
                &path,
                host_cell::DeleteTarget::Bucket(bucket.as_deref()),
                host_cell::token,
            )
            .await?
            {
                host_cell::DeleteOutcome::Deleted => Ok(()),
                host_cell::DeleteOutcome::LocalRemovedMissingMetadata => {
                    Err(cladefs_core::Errno::ENOENT.into())
                }
            }
        })
        .await
    }

    /// Deletes the image at `path`, which nothing in this process has open, a fork or not: its
    /// cell in its bucket, whose collector reclaims what no other cell inherited from it, and
    /// its directory. Its forks live on: their cells are the bucket's, which an image's own
    /// keeps beside its directory, not in it (TASK-165.7). Fails with `ENOENT` if there is none
    /// at `path`.
    #[cfg(not(madsim))]
    pub async fn delete(path: impl AsRef<Path>) -> Result<(), Error> {
        Self::delete_on(cladefs_core::Host::process(), path).await
    }

    /// cladefs: lets go of the storage, which nothing mounts: an image's open cell closed
    /// ([`OpenCell::close`]), its uploader's uploads done and stopped, holding no thread
    /// meanwhile, where dropping it waits on the dropping thread (board 5614).
    pub async fn close(self) {
        let Self { device, kind } = self;
        let cell = match kind {
            Kind::Image { cell, .. } => cell.upgrade(),
            Kind::Memory => None,
        };
        drop(device);
        if let Some(cell) = cell {
            release(cell).await;
        }
    }

    /// cladefs: an image's open cell, for tests of what it holds.
    #[cfg(test)]
    pub fn open_cell(&self) -> Arc<OpenCell> {
        let Kind::Image { cell, .. } = &self.kind else { panic!("memory") };
        cell.upgrade().expect("its device holds it")
    }

    /// cladefs: an image's own bucket's collector in this process, which its device's commits
    /// start passes of, if it keeps its cell in one.
    #[cfg(test)]
    pub fn collecting(&self) -> Option<Arc<collect::Collecting>> {
        let Kind::Image { collecting, .. } = &self.kind else { panic!("memory") };
        collecting.clone()
    }

    /// The most bytes the storage holds.
    pub fn size(&self) -> u64 {
        self.device.block_count() * self.device.block_size() as u64
    }

    /// cladefs: the storage's device, for what keeps itself on a device, as a
    /// SQLite or block-device cell does (crates/sqlite_cladefs, TASK-296). Its user closes it: an
    /// image's close waits for its commits to be uploaded.
    pub fn into_device(self) -> DeviceHolder {
        self.device
    }

    pub fn into_parts(self) -> (DeviceHolder, Kind) {
        (self.device, self.kind)
    }

    /// The storage of `device`, which a filesystem closed.
    pub fn closed(device: DeviceHolder, kind: Kind) -> Self {
        match kind {
            // Closing an image only flushes it.
            Kind::Image { .. } => {}
            // Closing memory makes it refuse I/O until it is reopened.
            Kind::Memory => device.reopen(false),
        }
        Self { device, kind }
    }
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage").field("kind", &self.kind).field("size", &self.size()).finish()
    }
}

/// cladefs: `work`, a task of `host`'s bucket runtime.
async fn on_bucket_runtime_on<T: Send + 'static>(
    host: &cladefs_core::Host,
    work: impl Future<Output = Result<T, Error>> + Send + 'static,
) -> Result<T, Error> {
    let runtime = local_cell::upload::bucket_runtime_on(host.local()).map_err(Error::new)?;
    #[cfg(test)]
    let work = {
        let pace = collect::quickened();
        collect::with_quickened(pace, work)
    };
    // cladefs: `unconstrained` prevents coop-budget livelock when polled from `block_on` inside
    // a tokio task (board 6525).
    cladefs_core::bucket::unconstrained(runtime.spawn(work)).await.map_err(Error::new)?
}
