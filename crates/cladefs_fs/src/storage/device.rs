// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: an open cell as an Fxfs device (`extent_device::Device`), the device of an image this
//! process mounts: an import's, the daemon's FUSE mount of cells', a host
//! tool's, a SQLite image's. Its reads, writes, frees and commits are the open cell's, as a guest's
//! requests of the extent daemon are (`cladefsd::device::DaemonDevice` is this over a
//! connection to the daemon): through the cell's page cache (`local_cell::pages`), under the one
//! memory budget, and nothing of its own beside it (board 8260).
//!
//! - Its reads are the cell's own, not the extent cache's (`OpenCell::read_uncached`): the
//!   filesystem mounted on it caches what it reads in its kernel's pages, which the extent cache
//!   would hold again, as windows' guests need it to and it does not; read through the extent
//!   cache, reading an image's large file back took 2.4 times as long. Unpacked 1 MiB parts are
//!   retained in the unified `bucket_cell::fetch::PartMemory` LRU, which the daemon's governor
//!   scales to half the remaining room while FUSE cells are attached so multi-file reads don't
//!   thrash zstd decompression (board 12313).
//!
//! - Flushing commits the cell ordered (or waits for the fast WAL on a fast-WAL cell), within its
//!   uploader's lag; closing commits it uploaded, as a closed image's cell is whole in its bucket.
//! - Its commits run on the bucket runtime, off Fxfs's executor threads, as their disk work's
//!   `block_in_place` hands that runtime's other tasks on (board 5614).
//! - A commit starts a pass of the collector of the image's own bucket, if it is due (`collect`).
//! - The open cell's errnos are told back as the errors Fxfs looks for: a read of an extent the cell
//!   holds not (`ENOENT`) as [`NoExtent`], a write of one it may not write (`EPERM`) as
//!   [`SealedExtent`], which Fxfs writes again unpacked.

use super::collect::Collecting;
use anyhow::{Context as _, Error, ensure};
use async_trait::async_trait;
use cladefs_core::open_cell::UploadLag;
use cladefs_core::read_only::{ReadOnlyCell, VersionReader};
use cladefs_core::{Commit, Errno, OpenCell, VolatileSlice, VolatileSliceMut};
use extent_device::buffer::{BufferFuture, BufferRef, MutableBufferRef, TransferBudget};
use extent_device::{
    BeforeCommit, Device, ExtentId, NoExtent, SealedExtent, WriteFlags, WriteOptions,
};
use std::sync::Arc;

/// The most bytes of transfer buffers alive at once.
const TRANSFER_BUDGET: usize = 32 << 20;

/// An open cell, as a device. See the module docs.
pub struct OpenCellDevice {
    lag: UploadLag,
    cell: Arc<OpenCell>,
    /// The collector of the image's own bucket in this process, if it keeps its cell in one.
    collecting: Option<Arc<Collecting>>,
    allocator: TransferBudget,
    block_count: u64,
    /// Whether reads go through the daemon's extent cache (`OpenCell::read`) rather than bypassing
    /// it (`OpenCell::read_uncached`). False for host-mounted Fxfs (board 8260); true for DAX
    /// `BlockDevice` cells so radix-tree nodes, owner trailers, and sparse-compaction chunks do
    /// not re-decompress framed/base zstd parts on every 4 KiB read.
    cached: bool,
    /// cladefs: what holds its cell, if given ([`OpenCellDevice::holding`]): dropped after `cell`,
    /// as fields drop in order, so that it lets the cell go last, closing it.
    #[allow(dead_code, reason = "held for its drop")]
    holder: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

impl OpenCellDevice {
    /// `cell` as a device, whose commits start passes of `collecting`, if given.
    pub fn new(cell: Arc<OpenCell>, collecting: Option<Arc<Collecting>>) -> Result<Self, Error> {
        Self::new_with_cache(cell, collecting, false)
    }

    /// `cell` as a device whose reads go through the extent cache (`OpenCell::read`), for
    /// `BlockDevice` DAX disks that read radix-tree nodes, owner trailers, and sparse chunks
    /// directly without a host kernel page cache above them.
    pub fn new_cached(
        cell: Arc<OpenCell>,
        collecting: Option<Arc<Collecting>>,
    ) -> Result<Self, Error> {
        Self::new_with_cache(cell, collecting, true)
    }

    /// ServeMemory checks lag at the guest request boundary. Its admitted writes must
    /// finish even if they cross the bound while holding the image lock.
    pub fn for_guest_disk(cell: Arc<OpenCell>) -> Result<Self, Error> {
        Ok(Self { lag: UploadLag::OnGuestAdmission, ..Self::new_cached(cell, None)? })
    }

    fn new_with_cache(
        cell: Arc<OpenCell>,
        collecting: Option<Arc<Collecting>>,
        cached: bool,
    ) -> Result<Self, Error> {
        let block_size = OpenCell::BLOCK_SIZE;
        let capacity = cell.info().map_err(Error::new).context("the cell's capacity")?.capacity;
        let allocator = TransferBudget::new(block_size as usize, TRANSFER_BUDGET);
        let block_count = capacity / block_size as u64;
        Ok(Self {
            cell,
            collecting,
            allocator,
            block_count,
            cached,
            holder: None,
            lag: UploadLag::OnCommit,
        })
    }

    /// cladefs: `cell` as a device, which `holder` holds open and closes once let go: kept as long
    /// as the device, and let go after it lets `cell` go (cladefsd's embedded cells, board 13909).
    pub fn holding(
        cell: Arc<OpenCell>,
        holder: Arc<dyn std::any::Any + Send + Sync>,
    ) -> Result<Self, Error> {
        Ok(Self { holder: Some(holder), ..Self::new(cell, None)? })
    }

    /// cladefs: [`OpenCellDevice::holding`] with extent-cached reads ([`OpenCellDevice::new_cached`]),
    /// for in-process DAX `BlockDevice` cells.
    pub fn holding_cached(
        cell: Arc<OpenCell>,
        holder: Arc<dyn std::any::Any + Send + Sync>,
    ) -> Result<Self, Error> {
        Ok(Self { holder: Some(holder), ..Self::new_cached(cell, None)? })
    }

    /// Commits the cell as `commit` says, `root` its root if given, on the bucket runtime; then
    /// starts a pass of the image's own bucket's collector, if one is due.
    async fn commit(
        &self,
        root: Option<&[u8]>,
        capacity: Option<u64>,
        commit: Commit,
    ) -> Result<(), Error> {
        let (cell, root) = (self.cell.clone(), root.map(<[u8]>::to_vec));
        let lag = self.lag;
        let committing = async move {
            match (commit, capacity) {
                (Commit::Ordered, _) if lag == UploadLag::OnGuestAdmission => {
                    cell.commit_admitted_disk(root.as_deref(), capacity).await
                }
                (Commit::Uploaded, None) => cell.commit(root.as_deref()).await,
                (Commit::Ordered, None) => cell.commit_ordered(root.as_deref()).await,
                (_, Some(cap)) => cell.commit_ordered_with_capacity(root.as_deref(), cap).await,
            }
        };
        let runtime = local_cell::upload::bucket_runtime_on(self.cell.host.local())?;
        // Dedicated OS threads (`CommitWorker` for DAX `BlockDevice` cells, where `self.cached` is
        // true and we are outside any tokio or Fxfs executor) run directly on `runtime.block_on` to
        // avoid a per-flush cross-thread `tokio::spawn` handoff. Fxfs/tokio callers keep spawning
        // onto the bucket runtime off Fxfs's executor (board 5614, board 6525).
        #[cfg(not(madsim))]
        if self.cached && tokio::runtime::Handle::try_current().is_err() {
            runtime.block_on(committing)?;
        } else {
            cladefs_core::bucket::unconstrained(runtime.spawn(committing)).await??;
        }
        #[cfg(madsim)]
        cladefs_core::bucket::unconstrained(runtime.spawn(committing)).await??;
        if let Some(collecting) = &self.collecting {
            collecting.after_commit();
        }
        Ok(())
    }
}

#[async_trait]
impl Device for OpenCellDevice {
    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
        self.allocator.allocate_buffer(size)
    }

    fn block_size(&self) -> u32 {
        OpenCell::BLOCK_SIZE
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    /// Blocks within the extent never written, and past its end, read as zeros. cladefs: a read of
    /// its image's, its tree's or its data's, which its cell's boot takes, if within it: of a fork
    /// of a version, what its version's read evidence records, as of a VM's guest (board 16943).
    async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        mut buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        let began = self.cell.records_reads().then(std::time::Instant::now);
        let bytes = buffer.as_mut_slice();
        let len = bytes.len() as u64;
        let res = if self.cached {
            self.cell.read(extent, offset, &mut [VolatileSliceMut::from(bytes)]).await
        } else {
            self.cell.read_uncached(extent, offset, bytes).await
        };
        match res {
            Ok(()) => {
                if let Some(began) = began {
                    self.cell.guest_read(extent, offset, len, began);
                }
                Ok(())
            }
            Err(Errno::ENOENT) => Err(NoExtent(extent).into()),
            Err(errno) => Err(Error::new(errno).context(format!("reading {extent:?} at {offset}"))),
        }
    }

    async fn read_no_fill(
        &self,
        extent: ExtentId,
        offset: u64,
        mut buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        let bytes = buffer.as_mut_slice();
        let res = if self.cached {
            self.cell.read_no_fill(extent, offset, bytes).await
        } else {
            self.cell.read_uncached(extent, offset, bytes).await
        };
        match res {
            Ok(()) => Ok(()),
            Err(Errno::ENOENT) => Err(NoExtent(extent).into()),
            Err(errno) => Err(Error::new(errno).context(format!("reading {extent:?} at {offset}"))),
        }
    }

    async fn write_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'_>,
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error> {
        self.write_slices_with_opts(extent, offset, &[buffer.as_slice()], write_opts).await
    }

    async fn write_slices_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        slices: &[&[u8]],
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error> {
        self.write_slices_with_post_durable(extent, offset, slices, write_opts, None).await
    }

    async fn write_slices_with_post_durable(
        &self,
        extent: ExtentId,
        offset: u64,
        slices: &[&[u8]],
        write_opts: WriteOptions<'_>,
        mut on_durable: Option<extent_device::DurableCallback<'_>>,
    ) -> Result<(), Error> {
        let flags = write_opts.flags;
        ensure!(
            (flags - (WriteFlags::PRE_BARRIER | WriteFlags::POST_BARRIER)).is_empty(),
            "write flags {flags:?}"
        );
        if self.cached && flags == WriteFlags::POST_BARRIER && offset == 0 {
            let fut = self.cell.write_and_commit_ordered_with_cb(
                extent,
                slices,
                write_opts.root,
                write_opts.capacity,
                on_durable.take(),
                self.lag,
            );
            #[cfg(not(madsim))]
            let res = if tokio::runtime::Handle::try_current().is_ok() {
                fut.await
            } else {
                let runtime = local_cell::upload::bucket_runtime_on(self.cell.host.local())?;
                runtime.block_on(fut)
            };
            #[cfg(madsim)]
            let res = fut.await;
            match res {
                Ok(()) => {
                    if let Some(collecting) = &self.collecting {
                        collecting.after_commit();
                    }
                    return Ok(());
                }
                Err((local_cell::WriteCommitPhase::Write, Errno::EPERM)) => {
                    return Err(Error::new(SealedExtent(extent))
                        .context(Errno::EPERM)
                        .context(BeforeCommit))
                    .with_context(|| format!("writing {extent:?} at {offset}"));
                }
                Err((local_cell::WriteCommitPhase::Write, errno)) => {
                    return Err(Error::new(errno).context(BeforeCommit))
                        .with_context(|| format!("writing {extent:?} at {offset}"));
                }
                Err((local_cell::WriteCommitPhase::Commit, errno)) => {
                    return Err(Error::new(errno));
                }
            }
        }
        if flags.contains(WriteFlags::PRE_BARRIER) {
            self.commit(None, None, Commit::Ordered)
                .await
                .map_err(|err| err.context(BeforeCommit))?;
        }
        let res = match slices {
            [a] => self.cell.write(extent, offset, &[VolatileSlice::from(*a)]).await,
            [a, b] => {
                self.cell
                    .write(extent, offset, &[VolatileSlice::from(*a), VolatileSlice::from(*b)])
                    .await
            }
            many => {
                let v_slices: Vec<VolatileSlice<'_>> =
                    many.iter().map(|s| VolatileSlice::from(*s)).collect();
                self.cell.write(extent, offset, &v_slices).await
            }
        };
        let written = match res {
            Ok(()) => Ok(()),
            Err(Errno::EPERM) => {
                Err(Error::new(SealedExtent(extent)).context(Errno::EPERM).context(BeforeCommit))
            }
            Err(errno) => Err(Error::new(errno).context(BeforeCommit)),
        };
        written.with_context(|| format!("writing {extent:?} at {offset}"))?;
        if flags.contains(WriteFlags::POST_BARRIER) {
            self.commit(write_opts.root, write_opts.capacity, Commit::Ordered).await?;
        }
        if let Some(cb) = on_durable {
            cb();
        }
        Ok(())
    }

    fn cell(&self) -> u64 {
        self.cell.cell().id
    }

    async fn next_sequence(&self) -> Result<u64, Error> {
        Ok(self.cell.info().map_err(Error::new)?.next_sequence)
    }

    async fn sequence_floor(&self) -> Result<u64, Error> {
        Ok(self.cell.info().map_err(Error::new)?.sequence_floor)
    }

    fn supports_exact_orphan_scan(&self) -> bool {
        true
    }

    async fn live_extents_since(&self, since: u64) -> Result<Option<Vec<ExtentId>>, Error> {
        Ok(Some(self.cell.live_extents_since(since).map_err(Error::new)?))
    }

    async fn free(&self, extent: ExtentId) -> Result<(), Error> {
        self.cell.free(extent).map_err(Error::new)
    }

    async fn root(&self) -> Result<Vec<u8>, Error> {
        self.cell.root().map_err(Error::new)
    }

    async fn commit_root(&self, root: &[u8]) -> Result<(), Error> {
        self.commit(Some(root), None, Commit::Ordered).await.context("committing the image's root")
    }

    async fn commit_root_with_capacity(&self, root: &[u8], capacity: u64) -> Result<(), Error> {
        self.commit(Some(root), Some(capacity), Commit::Ordered)
            .await
            .context("committing the image's root and capacity")
    }

    /// Commits, uploaded: a closed image's cell is whole in its bucket.
    async fn close(&self) -> Result<(), Error> {
        self.commit(None, None, Commit::Uploaded).await.context("uploading the image's commits")
    }

    async fn flush(&self) -> Result<(), Error> {
        self.commit(None, None, Commit::Ordered).await.context("flushing the image")
    }

    fn atomic_commits(&self) -> bool {
        // Each ordered commit seals prior writes together. The cell's WAL recovers a prefix of
        // whole commits, including the data, journal and root committed by a POST_BARRIER.
        true
    }

    fn storage_version(&self) -> Option<u32> {
        Some(self.cell.storage_version())
    }

    fn is_read_only(&self) -> bool {
        self.cell.access().may_write().is_err()
    }
}

enum Reader {
    Version(Arc<VersionReader>),
    Snapshot(Box<ReadOnlyCell>),
    Shared(Arc<ReadOnlyCell>),
}

impl std::ops::Deref for Reader {
    type Target = ReadOnlyCell;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Version(reader) => reader,
            Self::Snapshot(reader) => reader,
            Self::Shared(reader) => reader,
        }
    }
}

/// A block image can outlive the request opening it. Keep the protected
/// reader until the last device and asynchronous block request are gone.
pub struct VersionDevice {
    reader: Reader,
    allocator: TransferBudget,
    blocks: u64,
    cached: bool,
}

impl VersionDevice {
    pub fn new(reader: Arc<VersionReader>, cached: bool) -> Result<Self, Error> {
        Self::with_reader(Reader::Version(reader), cached)
    }

    pub fn from_read_only(reader: Arc<ReadOnlyCell>, cached: bool) -> Result<Self, Error> {
        Self::with_reader(Reader::Shared(reader), cached)
    }

    pub(super) fn snapshot(reader: ReadOnlyCell) -> Result<Self, Error> {
        Self::with_reader(Reader::Snapshot(Box::new(reader)), false)
    }

    fn with_reader(reader: Reader, cached: bool) -> Result<Self, Error> {
        let unit = OpenCell::BLOCK_SIZE;
        let blocks = reader.info()?.capacity / u64::from(unit);
        Ok(Self {
            reader,
            allocator: TransferBudget::new(unit as usize, TRANSFER_BUDGET),
            blocks,
            cached,
        })
    }
}

#[async_trait]
impl Device for VersionDevice {
    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_> {
        self.allocator.allocate_buffer(size)
    }
    fn block_size(&self) -> u32 {
        OpenCell::BLOCK_SIZE
    }
    fn block_count(&self) -> u64 {
        self.blocks
    }
    fn cell(&self) -> u64 {
        self.reader.cell().id
    }
    fn is_read_only(&self) -> bool {
        true
    }
    async fn next_sequence(&self) -> Result<u64, Error> {
        Ok(self.reader.info()?.next_sequence)
    }
    async fn root(&self) -> Result<Vec<u8>, Error> {
        Ok(self.reader.root()?)
    }
    async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        mut buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        let bytes = buffer.as_mut_slice();
        let result = if self.cached {
            self.reader.read(extent, offset, &mut [VolatileSliceMut::from(bytes)]).await
        } else {
            self.reader.read_uncached(extent, offset, bytes).await
        };
        match result {
            Err(Errno::ENOENT) => Err(NoExtent(extent).into()),
            other => other.map_err(Error::new),
        }
    }
    async fn write_with_opts(
        &self,
        _: ExtentId,
        _: u64,
        _: BufferRef<'_>,
        _: WriteOptions<'_>,
    ) -> Result<(), Error> {
        Err(Errno::EROFS.into())
    }
    async fn free(&self, _: ExtentId) -> Result<(), Error> {
        Err(Errno::EROFS.into())
    }
    async fn commit_root(&self, _: &[u8]) -> Result<(), Error> {
        Err(Errno::EROFS.into())
    }
    async fn close(&self) -> Result<(), Error> {
        Ok(())
    }
    async fn flush(&self) -> Result<(), Error> {
        Ok(())
    }
}
