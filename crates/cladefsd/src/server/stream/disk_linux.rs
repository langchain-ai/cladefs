// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux memory backend disk operations.

use super::*;

impl Connection {
    /// cladefs board 14870: serves its guest's window as its cell's block device, through its VM's
    /// memory backend, before the guest runs ([`crate::memory_backend::Window::disk`]). Returns
    /// the attached disk size without mutating connection stream state so `serve_guest_stream`
    /// publishes atomically (board 15314).
    pub(super) async fn attach_disk_on(&self, device: &str) -> Result<u64, Errno> {
        let (window, _) = self.window_for(device)?;
        if let Some(owner) = self.disk_version.get() {
            return window.attach_version(device, owner.clone()).await;
        }
        let open_cell = self.serving()?.clone();
        window.disk_with_mode(device, open_cell, self.is_read_only()).await.inspect_err(|errno| {
            log::error!("cladefsd: extent device {device}'s window as its cell's disk: {errno:?}");
        })
    }

    /// Grows an attached DAX disk (`F_DISK`) online up to its DAX window length: validates bounds,
    /// grows the cell's capacity, resizes and flushes the underlying `BlockDevice` while exposing
    /// the newly grown window tail, updates `stream_disk_size`, and notifies the guest via a
    /// configuration-change interrupt. Online shrinking is refused (`ENOTSUP`).
    pub(in crate::server) async fn resize_disk_locked(
        &self,
        open_cell: &Arc<OpenCell>,
        capacity: u64,
        _resizing: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let ps = cladefs_core::pages::page_size();
        if capacity == 0 || !capacity.is_multiple_of(ps) {
            return Err(Errno::EINVAL);
        }
        let (window, window_len) = self.window()?;
        if capacity > window_len {
            return Err(Errno::EINVAL);
        }
        let current = self.stream_disk_size.load(Ordering::Acquire);
        if capacity < current {
            return Err(Errno::ENOTSUP);
        }
        let (current_cap, held) = crate::cells::capacity(open_cell)?;
        let target_cap = cladefs_core::memory::disk_cell_capacity(capacity).max(current_cap);
        if target_cap < held {
            return Err(Errno::ENOSPC);
        }
        // Resize and flush the `BlockDevice` (and remap the VM window) BEFORE persisting
        // `open_cell`'s new capacity: `resize_disk_inner` stages in-memory quota headroom up to
        // `target_cap` (including CoW/B-tree headroom above `capacity`, board 15833) so full disks
        // never hit `ENOSPC` during CoW metadata growth and atomically commits both the new
        // `BlockDevice` root and new cell capacity together (board 15661, hotbed review 428
        // #2674/#2676).
        if capacity > current {
            let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
            window.resize_disk_and_capacity(device, open_cell.clone(), capacity).await?;
            self.stream_disk_size.store(capacity, Ordering::Release);
        }
        if open_cell.info()?.capacity < target_cap {
            open_cell.set_capacity(target_cap).await?;
        } else {
            open_cell.flush().await?;
        }
        if capacity > self.notified_disk_size.load(Ordering::Acquire) {
            self.tell_capacity(capacity, false)?;
            self.notified_disk_size.store(capacity, Ordering::Release);
        }
        Ok(())
    }

    /// Commits its guest's disk, `open_cell`'s ([`crate::memory_backend::Window::commit`]).
    pub(in crate::server) async fn disk_commit(
        &self,
        open_cell: Arc<OpenCell>,
    ) -> Result<(), Errno> {
        let (window, _) = self.window()?;
        let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
        window.commit(device, open_cell).await
    }

    /// Verifies that every live private page in this connection's attached `F_DISK` DAX window
    /// matches its committed `BlockDevice` state byte-for-byte.
    pub(crate) async fn verify_disk_dax(
        &self,
        allow_mismatch: bool,
    ) -> Result<crate::memory_backend::DaxVerifyReport, Errno> {
        let open_cell = self.cell().ok_or(Errno::EBADF)?.clone();
        let res = if self.is_disk() {
            let (window, _) = self.window()?;
            let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
            window.verify_disk_dax(device, open_cell.clone(), allow_mismatch).await
        } else {
            Err(Errno::EINVAL)
        };
        cladefs_core::open_cell::release(open_cell).await;
        res
    }

    /// Commits its guest's disk with guest-reported dirty byte runs
    /// ([`crate::memory_backend::Window::commit_dirty`] / `commit_dirty_sync`).
    pub(super) async fn disk_commit_dirty(
        &self,
        open_cell: Arc<OpenCell>,
        runs: Vec<std::ops::Range<u64>>,
        sync: bool,
    ) -> Result<(), Errno> {
        let (window, _) = self.window()?;
        let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
        if sync {
            window.commit_dirty_sync(device, open_cell, runs).await
        } else {
            window.commit_dirty(device, open_cell, runs).await
        }
    }

    /// Detaches an attached pmem-window disk from its VM's memory backend during connection
    /// teardown so no `OpenCell` reference lingers on `release_cell` or close.
    pub(in crate::server) async fn detach_disk(&self) {
        if let Some(device) = self.stream_window.get() {
            self.detach_disk_on(device).await;
        }
    }

    pub(super) async fn detach_disk_on(&self, device: &str) {
        let Ok((window, _)) = self.window_for(device) else {
            return;
        };
        let detached = if let Some(owner) = self.disk_version.get() {
            window.detach_version(device, owner.clone()).await
        } else if let Some(open_cell) = self.cell() {
            window.detach_disk(device, open_cell.clone()).await
        } else {
            return;
        };
        if let Err(errno) = detached
            && errno != Errno::EIO
            && errno != Errno::ENOENT
        {
            log::warn!("cladefsd: detaching disk {device} on teardown: {errno:?}");
        }
    }

    /// Discards its guest's disk's `len` bytes at `at`
    /// ([`crate::memory_backend::Window::discard`]).
    pub(super) async fn disk_discard(&self, at: u64, len: u64) -> Result<(), Errno> {
        let open_cell = self.serving()?.clone();
        let (window, _) = self.window()?;
        let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
        window.discard(device, open_cell, at, len).await
    }
}

impl Connection {
    pub(super) fn prefault_pmem(&self, at: u64, len: u64) {
        let (Ok(open_cell), Ok((window, _)), Some(device)) =
            (self.serving(), self.window(), self.stream_window.get())
        else {
            return;
        };
        window.prefault(device, open_cell.clone(), at, len);
    }
}
