// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Fuchsia's `src/storage/lib/storage_device/src/lib.rs`, without the block device and pinned
// buffers, which need FIDL protocols and BTIs, and without `FileBackedDevice`, which upstream uses
// for host tools and tests: it blocks its callers' threads, and trims by overwriting. Images are
// cladefs's own device (crates/cladefs/src/storage/image.rs). A device is an extent store (backlog
// doc-4): data lives in extents the filesystem names, which it frees whole (`Device::free`), in
// place of trimming ranges of a block device; extent IDs are the device's cell and a sequence
// number (`Device::cell`, `Device::next_sequence`). The root, the device's one mutable record,
// names where the filesystem starts (`Device::root`, `Device::commit_root`).

//! `storage_device` provides a higher-level portable API ([`Device`]) for interacting with block
//! devices.  This library also provides the [`buffer::Buffer`] type, a block-aligned transfer
//! buffer of the heap's, which a device's [`buffer::TransferBudget`] bounds.
//!
//! The two main implementations are
//!   - [`block_device::BlockDevice`], which is backed by a [`block_client::Device`] and used on
//!     Fuchsia devices, and
//!   - [`file_backed_device::FileBackedDevice`], which is backed by a regular file and is portable.

use crate::buffer::{BufferFuture, BufferRef, MutableBufferRef};
use anyhow::{Error, bail};
use async_trait::async_trait;
use bitflags::bitflags;
use futures::channel::oneshot::{Sender, channel};
use std::future::Future;
use std::mem::ManuallyDrop;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

pub mod buffer;
mod extent;

/// Non-poisoning mutex wrapper around `std::sync::Mutex`.
#[derive(Debug, Default)]
pub(crate) struct Mutex<T>(std::sync::Mutex<T>);

impl<T> Mutex<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn get_mut(&mut self) -> &mut T {
        self.0.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn into_inner(self) -> T {
        self.0.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub use extent::{ExtentId, ExtentRange, NoExtent, NoRoom, OpenExtents, OtherCell, SealedExtent};
#[cfg(any(test, feature = "fake-device"))]
pub mod fake_device;

/// cladefs: the most bytes a device's root holds ([`Device::commit_root`]): an extent device's,
/// doc-4's `max_root`, which the extent daemon refuses roots past (`EINVAL`) and Firecracker's
/// extent device carries no more of (TASK-149.17). A filesystem on extents keeps its root within it
/// (TASK-551).
pub const MAX_ROOT: usize = 4096;

/// cladefs: the most bytes one extent holds by default (doc-4's `max_extent`, matching
/// `OpenCell::MAX_EXTENT` and `virtio_extent::MAX_EXTENT`, board 10535).
pub const MAX_EXTENT: u64 = 64 << 20;

bitflags! {
    /// Options that may be used for writes.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct WriteFlags: u32 {
        const FORCE_ACCESS = 1;
        const PRE_BARRIER = 2;
        /// cladefs: a barrier follows the write, as a flush once it completes would: one request,
        /// where a device's requests are round trips to its host (doc-4).
        const POST_BARRIER = 4;
    }
}

/// How a write goes to the device ([`Device::write_with_opts`]). cladefs: Fuchsia's
/// `block_protocol` crate's, without its inline encryption, which cladefs leaves to its extents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteOptions<'a> {
    pub flags: WriteFlags,
    /// cladefs: with `POST_BARRIER`, the root its barrier sets, as a commit of the root does
    /// ([`Device::commit_root`]): in the write's one request, where a device's requests are round
    /// trips to its host (doc-4).
    pub root: Option<&'a [u8]>,
    /// cladefs: with `POST_BARRIER`, an explicit new cell capacity to commit atomically alongside
    /// `root` in the same extent-store commit (board 15661, hotbed review 429 #2689).
    pub capacity: Option<u64>,
}

/// cladefs: target-conditional `Send` bound for [`Device`] implementations and their futures:
/// `Send` everywhere native multi-threaded executors run, relaxed on single-threaded `wasm32`
/// where JS `Promise` futures (`JsFuture`) are `!Send` (board 15939).
#[cfg(not(target_family = "wasm"))]
pub trait DeviceSend: Send {}
#[cfg(not(target_family = "wasm"))]
impl<T: Send> DeviceSend for T {}
#[cfg(target_family = "wasm")]
pub trait DeviceSend {}
#[cfg(target_family = "wasm")]
impl<T> DeviceSend for T {}

/// cladefs: target-conditional `Sync` bound for [`Device`] implementations (board 15939).
#[cfg(not(target_family = "wasm"))]
pub trait DeviceSync: Sync {}
#[cfg(not(target_family = "wasm"))]
impl<T: Sync> DeviceSync for T {}
#[cfg(target_family = "wasm")]
pub trait DeviceSync {}
#[cfg(target_family = "wasm")]
impl<T> DeviceSync for T {}

/// cladefs: target-conditional boxed future for [`Device::write`] (board 15939).
#[cfg(not(target_family = "wasm"))]
pub type DeviceFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_family = "wasm")]
pub type DeviceFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

#[cfg_attr(not(target_family = "wasm"), async_trait)]
#[cfg_attr(target_family = "wasm", async_trait(?Send))]
/// Device is an abstract representation of an underlying block device.
pub trait Device: DeviceSend + DeviceSync {
    /// Allocates a transfer buffer of at least `size` bytes for doing I/O with the device.
    /// The actual size of the buffer will be rounded up to a block-aligned size.
    /// Blocks until enough capacity is available in the buffer.
    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_>;

    /// Returns the block size of the device. Buffers are aligned to block-aligned chunks.
    fn block_size(&self) -> u32;

    /// Returns the number of blocks of the device.
    fn block_count(&self) -> u64;

    /// Returns the size in bytes of the device.
    fn size(&self) -> u64 {
        self.block_size() as u64 * self.block_count()
    }

    /// cladefs: the most bytes one extent on this device holds (doc-4's `max_extent`, board
    /// 10535). Defaults to [`MAX_EXTENT`]; extent-store devices whose config reports a smaller
    /// limit override this.
    fn max_extent(&self) -> u64 {
        MAX_EXTENT
    }

    /// Fills `buffer` with blocks read from `offset` in `extent`. Reading an extent the device
    /// doesn't hold fails with `NoExtent`.
    async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error>;

    /// Like [`Device::read`], but avoids populating any intermediate shared extent cache on a miss
    /// (board 15816). Defaults to [`Device::read`].
    async fn read_no_fill(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: MutableBufferRef<'_>,
    ) -> Result<(), Error> {
        self.read(extent, offset, buffer).await
    }

    /// Writes the contents of `buffer` to `extent` at `offset`. An extent is written once: from
    /// its first write until the next barrier (a flush, a write with `PRE_BARRIER`, or one with
    /// `POST_BARRIER`, which seals the extent it writes too), after which writing it fails with
    /// `SealedExtent`. cladefs: a `POST_BARRIER` write's barrier sets the root to its options'
    /// `root`, if given, as `commit_root` would.
    fn write<'a>(
        &'a self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'a>,
    ) -> DeviceFuture<'a, Result<(), Error>> {
        self.write_with_opts(extent, offset, buffer, WriteOptions::default())
    }

    /// Writes the contents of `buffer` to `extent` at `offset`.
    async fn write_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'_>,
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error>;

    /// cladefs: writes the concatenation of `slices` to `extent` at `offset`, avoiding an
    /// intermediate [`Device::allocate_buffer`] copy on devices that gather slices directly
    /// (board 15417). Total length must be a multiple of [`Device::block_size`]. Defaults to
    /// copying into an allocated transfer buffer and calling [`Device::write_with_opts`]; callers
    /// must not hold live transfer buffers allocated from `self` across this call (reviews 299,
    /// 302).
    async fn write_slices_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        slices: &[&[u8]],
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error> {
        let len: usize = slices.iter().map(|s| s.len()).sum();
        let mut buffer = self.allocate_buffer(len).await;
        let dst = buffer.as_mut_slice();
        let mut at = 0;
        for slice in slices {
            dst[at..at + slice.len()].copy_from_slice(slice);
            at += slice.len();
        }
        self.write_with_opts(extent, offset, buffer.as_ref(), write_opts).await
    }

    /// The cell whose extents the filesystem on the device mints: the first half of their IDs.
    fn cell(&self) -> u64;

    /// One more than the highest sequence number of any extent of the device's cell that the
    /// device holds or has held, freed or not: where minting resumes after a crash, which may
    /// leave extents written whose references the filesystem lost.
    async fn next_sequence(&self) -> Result<u64, Error>;

    /// cladefs: the lowest sequence number the filesystem may mint from: the device's cell may hold
    /// extents another writer minted below it that the device doesn't hold (backlog doc-7,
    /// The head). Minting starts past it, and past `next_sequence`, which alone bounds the extents
    /// the device holds.
    async fn sequence_floor(&self) -> Result<u64, Error> {
        Ok(0)
    }

    /// Whether [`Device::live_extents_since`] is implemented to enumerate all live own extents
    /// directly without a bounded sequence-range scan (review 541 #3504).
    fn supports_exact_orphan_scan(&self) -> bool {
        false
    }

    /// Enumerates all live extents belonging to `self.cell()` with sequence number `>= since`
    /// when supported, returning `Ok(None)` to fall back to bounded sequence-range probing
    /// (review 541 #3504).
    async fn live_extents_since(&self, _since: u64) -> Result<Option<Vec<ExtentId>>, Error> {
        Ok(None)
    }

    /// Frees `extent`, which nothing refers to any more. Freeing an extent the device does not hold
    /// does nothing.
    async fn free(&self, extent: ExtentId) -> Result<(), Error>;

    /// cladefs: frees `extents`, as `free` frees each: in as few requests as the device takes, and
    /// returns each's result, in order. By default, one `free` each, at once.
    async fn free_extents(&self, extents: &[ExtentId]) -> Vec<Result<(), Error>> {
        futures::future::join_all(extents.iter().map(|extent| self.free(*extent))).await
    }

    /// Whether `extent` is known to be open: minted since the last barrier, which seals it, so that
    /// it can be written again until the next (backlog doc-4, [`OpenExtents`]). One a barrier came
    /// after, which a write then reached, the device takes, and seals at the next, is not: it never
    /// is again. A device that doesn't know says it isn't.
    fn is_open(&self, _extent: ExtentId) -> bool {
        false
    }

    /// Records that `extent`, which the filesystem just minted and which nothing has written yet, is
    /// open: it is to be written before the next barrier, which seals it. A device that doesn't
    /// know whether extents are open ignores it.
    fn opened(&self, _extent: ExtentId) {}

    /// Returns the root: where the filesystem on the device starts. It is empty until set.
    async fn root(&self) -> Result<Vec<u8>, Error>;

    /// Flushes the device, and then sets the root to `root`, durably: a barrier, after which the
    /// root and everything written before it survive a crash. cladefs: a guest's extent-store device
    /// orders it only, as its other barriers, and makes it durable with the next durable commit,
    /// as doc-2 asks only of sync and unmount: a crash keeps the root and what came before it, or
    /// neither (doc-4, Ordering).
    async fn commit_root(&self, root: &[u8]) -> Result<(), Error>;

    /// cladefs: like [`Device::commit_root`], atomically committing a new cell `capacity` alongside
    /// `root` in the same extent-store commit (board 15661, hotbed review 429 #2689). Devices that
    /// do not manage cell capacity fall back to [`Device::commit_root`].
    async fn commit_root_with_capacity(&self, root: &[u8], _capacity: u64) -> Result<(), Error> {
        self.commit_root(root).await
    }

    /// Closes the block device. It is an error to continue using the device after this, but close
    /// itself is idempotent.
    async fn close(&self) -> Result<(), Error>;

    /// Flush the device.
    async fn flush(&self) -> Result<(), Error>;

    /// Reopens the device, making it usable again. (Only implemented for testing devices.)
    fn reopen(&self, _read_only: bool) {
        unreachable!();
    }
    /// Returns whether the device is read-only.
    fn is_read_only(&self) -> bool;

    /// cladefs: whether commits on this device are atomic across all writes completed before the
    /// barrier — no uncommitted write can survive a crash without every earlier uncommitted write
    /// (`local_cell`, doc-4, board 7537). When true, Fxfs with `barriers_enabled` does not need a
    /// `PRE_BARRIER` before journal writes to prevent data/journal reordering; `POST_BARRIER`
    /// alone orders and seals both data and journal atomically in one commit. Defaults to `false`
    /// (safe for devices whose crash model can reorder writes between barriers).
    fn atomic_commits(&self) -> bool {
        false
    }

    /// cladefs: host storage format ratchet version governing this device's cell/bucket (doc-28),
    /// or `None` when the device does not expose a bucket ratchet (callers fall back conservatively
    /// to the oldest storage profile so unratcheted buckets stay rollback-safe).
    fn storage_version(&self) -> Option<u32> {
        None
    }

    /// cladefs: whether the filesystem holds a grant of its host's before it writes (doc-4's
    /// `F_GRANT`, board 14982): the most bytes it may hold, which its allocator budgets against
    /// and raises with [`Device::grant`]; the host refuses none of its writes within it for room.
    /// Defaults to `false`: a device whose capacity is all the room it has.
    fn grants(&self) -> bool {
        false
    }

    /// cladefs: asks the host for a grant of `ceiling` bytes, whole (doc-4's `RESERVE`): [`NoRoom`]
    /// if it has no room for it, the grant as it was. A device that grants nothing grants all.
    async fn grant(&self, _ceiling: u64) -> Result<(), Error> {
        Ok(())
    }

    /// cladefs: the IDs of the extents the device holds, in order. (Only implemented for testing
    /// devices.)
    fn extents(&self) -> Vec<ExtentId> {
        unreachable!();
    }

    /// cladefs: how far `extent` is written, the end of its furthest write, if the device holds it.
    /// (Only implemented for testing devices.)
    fn extent_len(&self, _extent: ExtentId) -> Option<u64> {
        unreachable!();
    }

    /// Returns a snapshot of the device.
    fn snapshot(&self) -> Result<DeviceHolder, Error> {
        bail!("Not supported");
    }

    /// Returns a snapshot of the device as a fork of it whose cell is `cell`, which holds the
    /// device's extents and writes its own (backlog doc-4).
    fn fork(&self, _cell: u64) -> Result<DeviceHolder, Error> {
        bail!("Not supported");
    }

    /// Discards random blocks since the last flush.
    fn discard_random_since_last_flush(&self) -> Result<(), Error> {
        bail!("Not supported");
    }

    /// Poisons a device to panic on drop. Used to find hanging references.
    fn poison(&self) -> Result<(), Error> {
        bail!("Not supported");
    }
}

// Arc<dyn Device> can easily be cloned and supports concurrent access, but sometimes exclusive
// access is required, in which case APIs should accept DeviceHolder.  It doesn't guarantee there
// aren't some users that hold an Arc<dyn Device> somewhere, but it does mean that something that
// accepts a DeviceHolder won't be sharing the device with something else that accepts a
// DeviceHolder.  For example, FxFilesystem accepts a DeviceHolder which means that you cannot
// create two FxFilesystem instances that are both sharing the same device.
pub struct DeviceHolder {
    device: ManuallyDrop<Arc<dyn Device>>,
    on_drop: OnceLock<Sender<DeviceHolder>>,
}

impl DeviceHolder {
    pub fn new(device: impl Device + 'static) -> Self {
        DeviceHolder { device: ManuallyDrop::new(Arc::new(device)), on_drop: OnceLock::new() }
    }

    // Ensures there are no dangling references to the device. Useful for tests to ensure orderly
    // shutdown.
    pub fn ensure_unique(&self) {
        assert_eq!(Arc::strong_count(&self.device), 1);
    }

    pub fn take_when_dropped(&self) -> impl Future<Output = DeviceHolder> + use<> {
        let (sender, receiver) = channel::<DeviceHolder>();
        self.on_drop
            .set(sender)
            .unwrap_or_else(|_| panic!("take_when_dropped should only be called once"));
        async { receiver.await.unwrap() }
    }
}

impl Drop for DeviceHolder {
    fn drop(&mut self) {
        if let Some(sender) = self.on_drop.take() {
            // SAFETY: `device` is not used again.
            let device = ManuallyDrop::new(unsafe { ManuallyDrop::take(&mut self.device) });
            // We don't care if this fails to send.
            let _ = sender.send(DeviceHolder { device, on_drop: OnceLock::new() });
        } else {
            // SAFETY: `device` is not used again.
            unsafe { ManuallyDrop::drop(&mut self.device) }
        }
    }
}

impl Deref for DeviceHolder {
    type Target = Arc<dyn Device>;

    fn deref(&self) -> &Self::Target {
        &self.device
    }
}

#[cfg(test)]
mod tests {
    use super::DeviceHolder;
    use crate::fake_device::FakeDevice;

    #[test]
    fn test_take_when_dropped() {
        futures::executor::block_on(async {
            let holder = DeviceHolder::new(FakeDevice::new(1, 512));
            let fut = holder.take_when_dropped();
            std::mem::drop(holder);
            fut.await.ensure_unique();
        });
    }
}
