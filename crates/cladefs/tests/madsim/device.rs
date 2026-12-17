// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::sync::Arc;

/// Minimal `extent_device::Device` adapter over MadSim's in-memory `cladefsd::guest::Guest`,
/// enabling real `block_device::BlockDevice` workloads directly inside deterministic MadSim runs
/// with zero VMs or mocks (board 17309).
pub(super) struct MadsimGuestDevice {
    pub(super) guest: Arc<cladefs::cladefsd::guest::Guest>,
    cell_id: u64,
    block_size: u32,
    block_count: u64,
    allocator: extent_device::buffer::TransferBudget,
    raw_written: Arc<std::sync::atomic::AtomicU64>,
    read_only: bool,
}

impl MadsimGuestDevice {
    pub(super) fn new(
        guest: impl Into<Arc<cladefs::cladefsd::guest::Guest>>,
        cell_id: u64,
        disk_bytes: u64,
        raw_written: Arc<std::sync::atomic::AtomicU64>,
        read_only: bool,
    ) -> Self {
        let block_size = 4096u32;
        Self {
            guest: guest.into(),
            cell_id,
            block_size,
            block_count: disk_bytes / u64::from(block_size),
            allocator: extent_device::buffer::TransferBudget::new(block_size as usize, 4 << 20),
            raw_written,
            read_only,
        }
    }
}

#[async_trait::async_trait]
impl extent_device::Device for MadsimGuestDevice {
    fn allocate_buffer(&self, size: usize) -> extent_device::buffer::BufferFuture<'_> {
        self.allocator.allocate_buffer(size)
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    async fn read(
        &self,
        extent: extent_device::ExtentId,
        offset: u64,
        mut buffer: extent_device::buffer::MutableBufferRef<'_>,
    ) -> Result<(), anyhow::Error> {
        let len = buffer.len() as u64;
        let bytes = self.guest.read(extent, offset, len).await.map_err(|e| match e {
            cladefs::Errno::ENOENT => anyhow::Error::new(extent_device::NoExtent(extent)),
            other => anyhow::anyhow!("guest read {extent:?} at {offset}: {other:?}"),
        })?;
        buffer.as_mut_slice().copy_from_slice(&bytes);
        Ok(())
    }

    async fn write_with_opts(
        &self,
        extent: extent_device::ExtentId,
        offset: u64,
        buffer: extent_device::buffer::BufferRef<'_>,
        write_opts: extent_device::WriteOptions<'_>,
    ) -> Result<(), anyhow::Error> {
        let data = buffer.as_slice();
        self.raw_written.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let barriers = cladefs::WriteBarriers {
            before: write_opts.flags.contains(extent_device::WriteFlags::PRE_BARRIER),
            after: write_opts
                .flags
                .contains(extent_device::WriteFlags::POST_BARRIER)
                .then_some(cladefs::Commit::Ordered),
            root: write_opts.root,
        };
        self.guest
            .write_barriers(extent, offset, data, barriers)
            .await
            .map_err(|e| anyhow::anyhow!("guest write {extent:?} at {offset}: {e:?}"))
    }

    fn cell(&self) -> u64 {
        self.cell_id
    }

    async fn next_sequence(&self) -> Result<u64, anyhow::Error> {
        self.guest.next_sequence().await.map_err(|e| anyhow::anyhow!("guest next_sequence: {e:?}"))
    }

    async fn sequence_floor(&self) -> Result<u64, anyhow::Error> {
        self.guest
            .sequence_floor()
            .await
            .map_err(|e| anyhow::anyhow!("guest sequence_floor: {e:?}"))
    }

    async fn free(&self, extent: extent_device::ExtentId) -> Result<(), anyhow::Error> {
        self.guest.free(extent).await.map_err(|e| anyhow::anyhow!("guest free {extent:?}: {e:?}"))
    }

    async fn root(&self) -> Result<Vec<u8>, anyhow::Error> {
        self.guest.root().await.map_err(|e| anyhow::anyhow!("guest root: {e:?}"))
    }

    async fn commit_root(&self, root: &[u8]) -> Result<(), anyhow::Error> {
        self.guest
            .commit_root(cladefs::Commit::Ordered, root)
            .await
            .map_err(|e| anyhow::anyhow!("guest commit_root: {e:?}"))
    }

    async fn close(&self) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn flush(&self) -> Result<(), anyhow::Error> {
        self.guest
            .commit(cladefs::Commit::Ordered)
            .await
            .map_err(|e| anyhow::anyhow!("guest flush: {e:?}"))
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}
