// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Extent-store [`Device`] abstraction (adapted from Fuchsia's `storage_device`), block-aligned
//! transfer buffers ([`buffer::Buffer`], bounded by [`buffer::TransferBudget`]), extent
//! identifiers and error types ([`ExtentId`], [`ExtentRange`], [`OpenExtents`]), and (under
//! `fake-device`) the in-memory [`fake_device::FakeDevice`] test harness.
//!
//! A device is an extent store (doc-4): data lives in extents named by cell and sequence number
//! (`Device::cell`, `Device::next_sequence`), written while open until a barrier seals them and
//! freed whole (`Device::free`), with one mutable root record (`Device::root`,
//! `Device::commit_root`).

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

/// The most bytes a device's root holds ([`Device::commit_root`]): doc-4's `max_root`, which the
/// extent daemon refuses roots past (`EINVAL`) and Firecracker's extent device carries no more of
/// (TASK-149.17).
pub const MAX_ROOT: usize = 4096;

/// The most bytes one extent holds by default (doc-4's `max_extent`, matching
/// `OpenCell::MAX_EXTENT` and `virtio_extent::MAX_EXTENT`, board 10535).
pub const MAX_EXTENT: u64 = 64 << 20;

bitflags! {
    /// Ordering barrier flags for [`Device::write_with_opts`].
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct WriteFlags: u32 {
        /// A barrier precedes the write, sealing previously written extents.
        const PRE_BARRIER = 2;
        /// A barrier follows the write, as a flush once it completes would: one request, where a
        /// device's requests are round trips to its host (doc-4).
        const POST_BARRIER = 4;
    }
}

/// Options for [`Device::write_with_opts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteOptions<'a> {
    pub flags: WriteFlags,
    /// With `POST_BARRIER`, the root its barrier sets, as [`Device::commit_root`] does, in the
    /// write's single request (doc-4).
    pub root: Option<&'a [u8]>,
    /// With `POST_BARRIER`, an explicit new cell capacity to commit atomically alongside `root`
    /// in the same extent-store commit (board 15661, hotbed review 429 #2689).
    pub capacity: Option<u64>,
}

/// Target-conditional `Send` bound for [`Device`] implementations and their futures: `Send`
/// everywhere native multi-threaded executors run, relaxed on single-threaded `wasm32` where JS
/// `Promise` futures (`JsFuture`) are `!Send` (board 15939).
#[cfg(not(target_family = "wasm"))]
pub trait DeviceSend: Send {}
#[cfg(not(target_family = "wasm"))]
impl<T: Send> DeviceSend for T {}
#[cfg(target_family = "wasm")]
pub trait DeviceSend {}
#[cfg(target_family = "wasm")]
impl<T> DeviceSend for T {}

/// Target-conditional `Sync` bound for [`Device`] implementations (board 15939).
#[cfg(not(target_family = "wasm"))]
pub trait DeviceSync: Sync {}
#[cfg(not(target_family = "wasm"))]
impl<T: Sync> DeviceSync for T {}
#[cfg(target_family = "wasm")]
pub trait DeviceSync {}
#[cfg(target_family = "wasm")]
impl<T> DeviceSync for T {}

/// Target-conditional boxed future for [`Device::write`] (board 15939).
#[cfg(not(target_family = "wasm"))]
pub type DeviceFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_family = "wasm")]
pub type DeviceFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Target-conditional post-durable callback for [`Device::write_slices_with_post_durable`].
#[cfg(not(target_family = "wasm"))]
pub type DurableCallback<'a> = &'a mut (dyn FnMut() + Send);
#[cfg(target_family = "wasm")]
pub type DurableCallback<'a> = &'a mut dyn FnMut();

#[cfg_attr(not(target_family = "wasm"), async_trait)]
#[cfg_attr(target_family = "wasm", async_trait(?Send))]
/// Abstract extent-store device.
pub trait Device: DeviceSend + DeviceSync {
    /// Allocates a transfer buffer of at least `size` bytes for I/O with the device. The actual
    /// allocation rounds up to a block-aligned size and waits if the transfer budget is full.
    fn allocate_buffer(&self, size: usize) -> BufferFuture<'_>;

    /// Returns the block size of the device in bytes.
    fn block_size(&self) -> u32;

    /// Returns the number of blocks of the device.
    fn block_count(&self) -> u64;

    /// Returns the size in bytes of the device.
    fn size(&self) -> u64 {
        self.block_size() as u64 * self.block_count()
    }

    /// The most bytes one extent on this device holds (doc-4's `max_extent`, board 10535).
    /// Defaults to [`MAX_EXTENT`]; extent-store devices whose config reports a smaller limit
    /// override this.
    fn max_extent(&self) -> u64 {
        MAX_EXTENT
    }

    /// Fills `buffer` with blocks read from `offset` in `extent`. Reading an extent the device
    /// doesn't hold fails with [`NoExtent`].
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

    /// Writes `buffer` to `extent` at `offset`. An extent is written once: from its first write
    /// until the next barrier (a flush, `PRE_BARRIER`, or `POST_BARRIER`, which seals the extent
    /// it writes too), after which writing it fails with [`SealedExtent`].
    fn write<'a>(
        &'a self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'a>,
    ) -> DeviceFuture<'a, Result<(), Error>> {
        self.write_with_opts(extent, offset, buffer, WriteOptions::default())
    }

    /// Writes `buffer` to `extent` at `offset` with explicit [`WriteOptions`].
    async fn write_with_opts(
        &self,
        extent: ExtentId,
        offset: u64,
        buffer: BufferRef<'_>,
        write_opts: WriteOptions<'_>,
    ) -> Result<(), Error>;

    /// Writes the concatenation of `slices` to `extent` at `offset`, avoiding an intermediate
    /// [`Device::allocate_buffer`] copy on devices that gather slices directly (board 15417).
    /// Total length must be a multiple of [`Device::block_size`]. Defaults to copying into an
    /// allocated transfer buffer and calling [`Device::write_with_opts`]; callers must not hold
    /// live transfer buffers allocated from `self` across this call (reviews 299, 302).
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

    /// Like [`Device::write_slices_with_opts`], invoking `on_durable` as soon as the device's
    /// configured commit barrier is satisfied (e.g. WAL-durable on `Fsync::Wal`, or ordered and
    /// within upload lag on `Fsync::Ordered`), before local writeback/apply completes when
    /// supported. Defaults to running `on_durable` after [`Device::write_slices_with_opts`]
    /// (review 1031 #5660).
    async fn write_slices_with_post_durable(
        &self,
        extent: ExtentId,
        offset: u64,
        slices: &[&[u8]],
        write_opts: WriteOptions<'_>,
        on_durable: Option<DurableCallback<'_>>,
    ) -> Result<(), Error> {
        self.write_slices_with_opts(extent, offset, slices, write_opts).await?;
        if let Some(cb) = on_durable {
            cb();
        }
        Ok(())
    }

    /// The cell whose extents the device mints: the first half of their IDs.
    fn cell(&self) -> u64;

    /// One more than the highest sequence number of any extent of the device's cell that the
    /// device holds or has held, freed or not: where minting resumes after a crash.
    async fn next_sequence(&self) -> Result<u64, Error>;

    /// The lowest sequence number the writer may mint from: the device's cell may hold extents
    /// another writer minted below it that the device doesn't hold (doc-7, The head).
    async fn sequence_floor(&self) -> Result<u64, Error> {
        Ok(0)
    }

    /// Whether [`Device::live_extents_since`] enumerates all live own extents directly without a
    /// bounded sequence-range scan (review 541 #3504).
    fn supports_exact_orphan_scan(&self) -> bool {
        false
    }

    /// Enumerates all live extents belonging to `self.cell()` with sequence number `>= since`
    /// when supported, returning `Ok(None)` to fall back to bounded sequence-range probing
    /// (review 541 #3504).
    async fn live_extents_since(&self, _since: u64) -> Result<Option<Vec<ExtentId>>, Error> {
        Ok(None)
    }

    /// Frees `extent`, which nothing refers to any more. Freeing an extent the device does not
    /// hold does nothing.
    async fn free(&self, extent: ExtentId) -> Result<(), Error>;

    /// Frees `extents`, in as few requests as the device takes, returning each's result in order.
    async fn free_extents(&self, extents: &[ExtentId]) -> Vec<Result<(), Error>> {
        futures::future::join_all(extents.iter().map(|extent| self.free(*extent))).await
    }

    /// Whether `extent` is known to be open: minted since the last barrier, which seals it
    /// (doc-4, [`OpenExtents`]). A device that doesn't know says it isn't.
    fn is_open(&self, _extent: ExtentId) -> bool {
        false
    }

    /// Records that `extent`, just minted and not yet written, is open until the next barrier.
    fn opened(&self, _extent: ExtentId) {}

    /// Returns the root: where the data structure on the device starts. Empty until set.
    async fn root(&self) -> Result<Vec<u8>, Error>;

    /// Flushes the device and sets the root to `root` across a barrier (doc-4, Ordering).
    async fn commit_root(&self, root: &[u8]) -> Result<(), Error>;

    /// Like [`Device::commit_root`], atomically committing a new cell `capacity` alongside `root`
    /// in the same extent-store commit (board 15661, hotbed review 429 #2689). Devices that do
    /// not manage cell capacity fall back to [`Device::commit_root`].
    async fn commit_root_with_capacity(&self, root: &[u8], _capacity: u64) -> Result<(), Error> {
        self.commit_root(root).await
    }

    /// Closes the device. Close is idempotent; subsequent I/O fails.
    async fn close(&self) -> Result<(), Error>;

    /// Flushes the device across a barrier, sealing open extents.
    async fn flush(&self) -> Result<(), Error>;

    /// Reopens the device, making it usable again (implemented by test devices and in-memory
    /// staging devices).
    fn reopen(&self, _read_only: bool) {
        unreachable!();
    }

    /// Returns whether the device is read-only.
    fn is_read_only(&self) -> bool;

    /// Whether commits on this device are atomic across all writes completed before the barrier
    /// (`local_cell`, doc-4, board 7537).
    fn atomic_commits(&self) -> bool {
        false
    }

    /// Host storage format ratchet version governing this device's cell/bucket (doc-28), or `None`
    /// when the device does not expose a bucket ratchet.
    fn storage_version(&self) -> Option<u32> {
        None
    }

    /// Whether the writer holds a host grant before writing (doc-4's `F_GRANT`, board 14982).
    fn grants(&self) -> bool {
        false
    }

    /// Asks the host for a grant of `ceiling` bytes (doc-4's `RESERVE`), returning [`NoRoom`] if
    /// the host lacks room.
    async fn grant(&self, _ceiling: u64) -> Result<(), Error> {
        Ok(())
    }

    /// The IDs of the extents the device holds, in order (test devices only).
    fn extents(&self) -> Vec<ExtentId> {
        unreachable!();
    }

    /// How far `extent` is written, if held (test devices only).
    fn extent_len(&self, _extent: ExtentId) -> Option<u64> {
        unreachable!();
    }

    /// Returns a point-in-time snapshot of the device (test devices only).
    fn snapshot(&self) -> Result<DeviceHolder, Error> {
        bail!("Not supported");
    }

    /// Returns a snapshot forked under a new `cell` ID (test devices only).
    fn fork(&self, _cell: u64) -> Result<DeviceHolder, Error> {
        bail!("Not supported");
    }

    /// Simulates a crash discarding random uncommitted changes since the last flush (test devices
    /// only).
    fn discard_random_since_last_flush(&self) -> Result<(), Error> {
        bail!("Not supported");
    }
}

/// Exclusive handle to a [`Device`].
///
/// While `Arc<dyn Device>` can be cloned for internal sharing, APIs that own a device take
/// `DeviceHolder` so two owners cannot share the same underlying device concurrently.
pub struct DeviceHolder {
    device: ManuallyDrop<Arc<dyn Device>>,
    on_drop: OnceLock<Sender<DeviceHolder>>,
}

impl DeviceHolder {
    pub fn new(device: impl Device + 'static) -> Self {
        DeviceHolder { device: ManuallyDrop::new(Arc::new(device)), on_drop: OnceLock::new() }
    }

    /// Returns a future that yields the underlying [`DeviceHolder`] when this handle is dropped.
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
            // SAFETY: `device` is moved out once during drop and never touched again.
            let device = ManuallyDrop::new(unsafe { ManuallyDrop::take(&mut self.device) });
            // Drop the transferred holder if the receiver already went away.
            let _ = sender.send(DeviceHolder { device, on_drop: OnceLock::new() });
        } else {
            // SAFETY: `device` is dropped once here and never touched again.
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
            let recovered = fut.await;
            assert_eq!(std::sync::Arc::strong_count(&recovered), 1);
        });
    }
}
