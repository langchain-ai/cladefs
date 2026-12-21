// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! macOS DAX disk operations.

use super::*;

impl Connection {
    /// macOS's VMs have no memory backend, so no pmem-window disk.
    pub(super) async fn attach_disk_on(&self, _device: &str) -> Result<u64, Errno> {
        Err(Errno::ENOSYS)
    }

    pub(super) async fn detach_disk_on(&self, _device: &str) {}

    /// Attaches a DAX-window disk (`F_DAX` + `F_DISK`, macOS HVF) if the window already exists,
    /// returning `(logical_size, attached_now)`. When the window has not yet been created,
    /// validates any persisted image against `dax_window_size` and returns
    /// `(dax_disk_initial_capacity, false)` so `serve_guest_stream` authoritatively sends the
    /// initial `CAPACITY` notice only once stream publication succeeds (board 15963, review 536
    /// #3437/#3438, review 554 #3574).
    pub(super) async fn attach_dax_disk_if_windowed(
        &self,
        dax_window_size: u64,
        resizing: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<(u64, bool), Errno> {
        let window_size = self.window.with(Mutex::lock).as_ref().map(|w| w.size());
        let open_cell = self.serving()?.clone();
        if let Some(window_size) = window_size {
            let size = self.attach_dax_disk_locked(&open_cell, window_size, resizing).await?;
            return Ok((size, true));
        }
        let unit = cladefs_core::dax::map_unit();
        dax_disk_initial_capacity(&open_cell, dax_window_size, unit).map(|size| (size, false))
    }

    /// Opens and attaches `open_cell`'s `BlockDevice` as the backing image of a `F_DAX` + `F_DISK`
    /// DAX window of `window_len` bytes on macOS HVF (caller holds `disk_resizing`), returning
    /// its logical byte size without publishing size atomics or `CAPACITY` notices yet so callers
    /// can roll back cleanly if window or stream publication fails (review 554 #3574).
    pub(in crate::server) async fn attach_dax_disk_locked(
        &self,
        open_cell: &Arc<OpenCell>,
        window_len: u64,
        _resizing: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<u64, Errno> {
        let mut guard = self.dax_disk.lock().await;
        if let Some(disk) = guard.as_ref() {
            return Ok(disk.size);
        }
        let unit = cladefs_core::dax::map_unit();
        let how = crate::disk_image::Opening {
            read_only: self.is_read_only(),
            window: window_len,
            unit,
            max_cached_nodes: None,
        };
        let block_memory = Arc::clone(&self.tenant.daemon().memory.block_buffers);
        let opened = cladefs_fs::OpenCellDevice::new_cached(open_cell.clone(), None)
            .and_then(|device| crate::disk_image::open(open_cell, device, how, block_memory));
        let (blocks, size) = match opened {
            Ok((blocks, size)) if how.fits(size) => (blocks, size),
            Ok((_, size)) => {
                log::warn!(
                    "cladefsd: a DAX disk's image of {size} bytes, not whole {unit}-byte units \
                     within its window's {window_len}"
                );
                return Err(Errno::EINVAL);
            }
            Err(err) => {
                return Err(crate::disk_image::errno_of(
                    &err,
                    format_args!("cell {:?}", open_cell.cell()),
                ));
            }
        };
        *guard = Some(DaxDisk {
            blocks,
            window_len,
            size,
            mapped_chunks: std::collections::BTreeMap::new(),
            pending_discards: Vec::new(),
            failed: false,
        });
        Ok(size)
    }

    /// Publishes the attached DAX disk's logical size atomics and queues its initial `CAPACITY`
    /// notice once both `dax_disk` and `Connection::window` are installed (review 554 #3574).
    pub(in crate::server) fn publish_dax_disk_size(&self, size: u64) {
        self.stream_disk_size.store(size, Ordering::Release);
        self.notified_disk_size.store(size, Ordering::Release);
        if let Err(err) = self.tell_capacity(size, false) {
            log::warn!("cladefsd: sending initial DAX disk capacity {size} after attach: {err}");
        }
    }

    /// Ensures the 2 MiB chunk containing `offset` of an attached `F_DAX` + `F_DISK` disk is
    /// mapped into `open_cell`'s `DaxWindow` before resolving a guest read/write fault there.
    pub(in crate::server) async fn ensure_dax_disk_chunk(&self, offset: u64) -> Result<(), Errno> {
        const CHUNK: u64 = 2 << 20;
        let open_cell = self.serving()?.clone();
        let mut guard = self.dax_disk.lock().await;
        let Some(disk) = guard.as_mut() else {
            return Err(Errno::ENOENT);
        };
        if disk.failed {
            return Err(Errno::EIO);
        }
        if offset >= disk.size {
            return Err(Errno::ENOENT);
        }
        let chunk = offset / CHUNK;
        let chunk_start = chunk * CHUNK;
        let chunk_end = (chunk_start + CHUNK).min(disk.size);
        let mapped_end = disk.mapped_chunks.get(&chunk).copied().unwrap_or(chunk_start);
        if mapped_end >= chunk_end {
            return Ok(());
        }
        let runs = disk.blocks.runs(mapped_end, chunk_end - mapped_end).map_err(|err| {
            log::error!("cladefsd: listing DAX disk runs at {mapped_end:#x}: {err:#}");
            Errno::EIO
        })?;
        let mut mappings = Vec::new();
        for (raw_run, raw_contents) in runs {
            for (run, contents) in
                dax_disk_overlay_discards(raw_run, raw_contents, &disk.pending_discards)
            {
                let len = run.end - run.start;
                if len == 0 {
                    continue;
                }
                let mapped = match contents {
                    None | Some(block_device::Contents::Zeros) => {
                        cladefs_core::MappingContents::Zeros
                    }
                    Some(block_device::Contents::Extent { extent, offset: at }) => {
                        cladefs_core::MappingContents::Extent {
                            extent: ExtentId::new(extent.cell, extent.sequence),
                            offset: at,
                        }
                    }
                };
                mappings.push(WindowMapping { window_offset: run.start, len, contents: mapped });
            }
        }
        if !mappings.is_empty() {
            // Keep existing private (`Unit::Private` / `Unit::CleanPrivate`) pages intact when
            // populating or refreshing chunk mappings after `BlockDevice` compaction frees an
            // extent (hotbed review 270 finding 1489).
            open_cell.map_many_keeping_private(&mappings).await?;
        }
        disk.mapped_chunks.insert(chunk, chunk_end);
        Ok(())
    }

    pub(super) async fn pull_and_apply_dirty_disk(&self, disk: &mut DaxDisk) -> Result<(), Errno> {
        let reply = self.request_disk_dirty().await;
        let unit = cladefs_core::dax::map_unit();
        apply_disk_dirty_outcome(&disk.blocks, &mut disk.failed, disk.size, unit, reply)
    }

    pub(super) async fn flush_dax_disk(
        &self,
        disk: &mut DaxDisk,
        open_cell: &OpenCell,
    ) -> Result<(), Errno> {
        self.flush_dax_disk_with_capacity(disk, open_cell, None, None).await
    }

    pub(super) async fn refresh_dax_disk_ranges(
        &self,
        disk: &DaxDisk,
        open_cell: &OpenCell,
        ranges: &[std::ops::Range<u64>],
    ) -> Result<(), Errno> {
        let mut mappings = Vec::new();
        for range in ranges {
            let len = range.end.saturating_sub(range.start);
            if len == 0 {
                continue;
            }
            let runs = disk.blocks.runs(range.start, len).map_err(|err| {
                log::error!(
                    "cladefsd: listing live DAX disk runs at {:#x}..{:#x}: {err:#}",
                    range.start,
                    range.end
                );
                Errno::EIO
            })?;
            for (run, contents) in runs {
                let run_len = run.end - run.start;
                if run_len == 0 {
                    continue;
                }
                let mapped = match contents {
                    None | Some(block_device::Contents::Zeros) => {
                        cladefs_core::MappingContents::Zeros
                    }
                    Some(block_device::Contents::Extent { extent, offset: at }) => {
                        cladefs_core::MappingContents::Extent {
                            extent: ExtentId::new(extent.cell, extent.sequence),
                            offset: at,
                        }
                    }
                };
                mappings.push(WindowMapping {
                    window_offset: run.start,
                    len: run_len,
                    contents: mapped,
                });
            }
        }
        if !mappings.is_empty() {
            open_cell.map_many_keeping_private(&mappings).await?;
            self.peer.acks.made_taking().await;
        }
        Ok(())
    }

    pub(super) async fn flush_dax_disk_with_capacity(
        &self,
        disk: &mut DaxDisk,
        open_cell: &OpenCell,
        committed_size: Option<u64>,
        capacity: Option<u64>,
    ) -> Result<(), Errno> {
        let freed_before = open_cell.window_freed_seq();
        // Board 16110: hold a `PinnedRuns` lease across `flush()` so `BlockDevice` does not call
        // `OpenCell::free` on compacted or checkpointed extents while `DaxWindow` still maps them.
        // Calling `OpenCell::free` on a mapped extent invokes `Dax::map_zeros_over_extent`, which
        // eagerly maps `zeros_phys` into `HvfSecondStage` over live unmodified (`Unit::Named`)
        // blocks — causing silent all-zero guest reads (XFS `EUCLEAN`) with no subsequent fault to
        // trigger `ensure_dax_disk_chunk`, as well as a concurrent-vCPU zero-page race window.
        let pin = disk.blocks.pin_runs();
        let flushed = match capacity {
            Some(cap) => disk.blocks.flush_with_capacity(cap),
            None => disk.blocks.flush(),
        };
        if let Err(err) = flushed {
            drop(pin);
            log::error!("cladefsd: flushing DAX disk: {err:#}");
            disk.failed = true;
            return Err(Errno::EIO);
        }
        disk.pending_discards.clear();
        // Record the committed disk size immediately after `flush_with_capacity` succeeds so a
        // subsequent remap error cannot leave `disk.size` behind the durably committed root and
        // allow a later resize to shrink it (hotbed review 596 #3791).
        if let Some(size) = committed_size {
            disk.size = size;
            self.stream_disk_size.store(size, Ordering::Release);
        }
        let dying = disk.blocks.ready_dying_extents();
        if !dying.is_empty() {
            let ranges = open_cell.mapped_ranges_of_extents(&dying)?;
            if !ranges.is_empty() {
                self.refresh_dax_disk_ranges(disk, open_cell, &ranges).await?;
            }
            drop(pin);
            let cancel = std::sync::atomic::AtomicBool::new(false);
            disk.blocks.reclaim_deferred_dying(&cancel);
            // Defense in depth: every mapping of `dying` was remapped before `reclaim_deferred_dying`
            // ran, so `OpenCell::free` must never hit a live window mapping. If this invariant is
            // ever violated, mark the disk failed and revoke the entire DAX window with
            // `Private::End` (hotbed review 596 #3793, review 597 #3799) so resident translations
            // — including any corrupt privatized zero pages — cannot keep serving the guest, then
            // fail hard with `EIO`.
            if open_cell.window_freed_seq() != freed_before {
                log::error!(
                    "cladefsd: DAX disk reclaim unexpectedly freed a mapped extent; marking disk \
                     failed and revoking DAX window mappings"
                );
                disk.failed = true;
                if let Err(err) = open_cell.unmap(0, disk.window_len) {
                    log::error!(
                        "cladefsd: revoking DAX window after invariant violation failed: {err}"
                    );
                } else {
                    self.peer.acks.made_taking().await;
                }
                return Err(Errno::EIO);
            }
        }
        Ok(())
    }

    pub(in crate::server) async fn resize_disk_locked(
        &self,
        open_cell: &Arc<OpenCell>,
        capacity: u64,
        _resizing: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let unit = cladefs_core::dax::map_unit();
        if capacity == 0 || !capacity.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let mut guard = self.dax_disk.lock().await;
        let Some(disk) = guard.as_mut() else {
            return Err(Errno::EINVAL);
        };
        if disk.failed {
            return Err(Errno::EIO);
        }
        if capacity > disk.window_len {
            return Err(Errno::EINVAL);
        }
        if capacity < disk.size {
            return Err(Errno::ENOTSUP);
        }
        let (current_cap, held) = crate::cells::capacity(open_cell)?;
        let target_cap = cladefs_core::memory::disk_cell_capacity(capacity).max(current_cap);
        if target_cap < held {
            return Err(Errno::ENOSPC);
        }
        if capacity > disk.size {
            // Stage purely in-memory quota headroom up to `target_cap` (including CoW/B-tree
            // headroom above `capacity`, board 15833) so dirty guest writes and CoW metadata
            // writes during growth never hit `ENOSPC` under the old quota, while `flush_dax_disk`
            // atomically commits both the new `BlockDevice` root and new cell capacity together
            // with zero premature durable quota bump (board 15661, hotbed review 428
            // #2674/#2675/#2676).
            let growth = open_cell.stage_capacity_growth(target_cap)?;
            let res: Result<(), Errno> = async {
                // Pull and apply dirty guest pages coherently before flushing the resize so
                // uncommitted `disk_discard`s are never flushed ahead of dirty rewrites (board
                // 15269, hotbed review 270 finding 1494).
                self.pull_and_apply_dirty_disk(disk).await?;
                if let Err(err) = disk.blocks.resize(capacity) {
                    log::error!("cladefsd: resizing DAX disk to {capacity} bytes: {err:#}");
                    // Abandon this failed batch. Preserve the original request error.
                    let _ = disk.blocks.abort_staged();
                    disk.failed = true;
                    return Err(Errno::EIO);
                }
                self.flush_dax_disk_with_capacity(
                    disk,
                    open_cell,
                    Some(capacity),
                    growth.as_ref().map(|_| target_cap),
                )
                .await?;
                Ok(())
            }
            .await;
            drop(growth);
            res?;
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

    pub(in crate::server) async fn disk_commit(
        &self,
        open_cell: Arc<OpenCell>,
    ) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let mut guard = self.dax_disk.lock().await;
        let Some(disk) = guard.as_mut() else {
            // Snapshot/quiesce before the guest activated the DAX window: nothing dirty.
            return Ok(());
        };
        if disk.failed {
            return Err(Errno::EIO);
        }
        self.pull_and_apply_dirty_disk(disk).await?;
        self.flush_dax_disk(disk, &open_cell).await?;
        Ok(())
    }

    pub(super) async fn disk_commit_dirty(
        &self,
        open_cell: Arc<OpenCell>,
        _runs: Vec<std::ops::Range<u64>>,
        _sync: bool,
    ) -> Result<(), Errno> {
        self.disk_commit(open_cell).await
    }

    pub(super) async fn disk_discard(&self, at: u64, len: u64) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let open_cell = self.serving()?.clone();
        let unit = cladefs_core::dax::map_unit();
        let mut guard = self.dax_disk.lock().await;
        let Some(disk) = guard.as_mut() else {
            return Err(Errno::EINVAL);
        };
        if disk.failed {
            return Err(Errno::EIO);
        }
        let Some(end) = at.checked_add(len).filter(|&end| end <= disk.size) else {
            return Err(Errno::EINVAL);
        };
        if len == 0 || !at.is_multiple_of(unit) || !len.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        if let Err(err) = disk.blocks.discard(at, len) {
            log::error!("cladefsd: discarding {len} bytes of DAX disk at {at:#x}: {err:#}");
            return Err(Errno::EIO);
        }
        dax_disk_add_range(&mut disk.pending_discards, at..end);
        // For already-populated chunk ranges `[chunk_start..mapped_end)`, publish `Zeros`
        // (`Private::End`) into `DaxWindow` so live sibling blocks in the same 16 KiB Apple
        // Silicon host page stay mapped while any `Unit::Private` / `Unit::CleanPrivate` within
        // `lo..hi` is dropped.
        //
        // For unpopulated chunk remainders `[mapped_end..chunk_end)`, do NOT publish a sub-page
        // `Zeros` mapping — on 16 KiB host pages a lone 4 KiB `Origin::Zeros` slice would select
        // `HostPagePlan::DirectZeros` and silently zero-out live sibling blocks (hotbed review 596
        // #3790). Instead call `open_cell.unmap(rem_lo, rem_len)` (`Private::End`), which is a
        // no-op on truly cold pages yet revokes any private unit created in the old-EOF 16 KiB host
        // page after growth (hotbed review 597 #3797) or any prefix installed by a failed
        // `ensure_dax_disk_chunk` batch (hotbed review 597 #3798). The discard stays in
        // `disk.pending_discards` and is applied on first fault.
        const CHUNK: u64 = 2 << 20;
        let first_chunk = at / CHUNK;
        let last_chunk = (end - 1) / CHUNK;
        let mut mappings = Vec::new();
        let mut unmaps = Vec::new();
        for chunk in first_chunk..=last_chunk {
            let chunk_start = chunk * CHUNK;
            let chunk_end = (chunk_start + CHUNK).min(disk.size);
            let mapped_end = disk.mapped_chunks.get(&chunk).copied().unwrap_or(chunk_start);
            let lo = at.max(chunk_start);
            let hi = end.min(mapped_end);
            if lo < hi {
                mappings.push(WindowMapping {
                    window_offset: lo,
                    len: hi - lo,
                    contents: cladefs_core::MappingContents::Zeros,
                });
            }
            let rem_lo = at.max(mapped_end);
            let rem_hi = end.min(chunk_end);
            if rem_lo < rem_hi {
                unmaps.push(rem_lo..rem_hi);
            }
        }
        if !mappings.is_empty() {
            open_cell.map_many(&mappings).await?;
        }
        for rem in unmaps {
            open_cell.unmap(rem.start, rem.end - rem.start)?;
        }
        self.peer.acks.made_taking().await;
        Ok(())
    }

    pub(in crate::server) async fn detach_disk(&self) {
        self.dax_disk.lock().await.take();
    }
}

impl Connection {
    pub(super) fn prefault_pmem(&self, _: u64, _: u64) {}
}
