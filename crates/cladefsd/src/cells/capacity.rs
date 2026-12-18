// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Checking and changing a cell’s capacity.

use super::*;

/// `open_cell`'s capacity, and the bytes it holds.
pub(crate) fn capacity(open_cell: &OpenCell) -> Result<(u64, u64), Errno> {
    let info = open_cell.info()?;
    Ok((info.capacity, info.capacity - info.available))
}

/// Sets `held`'s capacity to `capacity` bytes (disk-aware via [`set_open_capacity`]).
pub(super) async fn set_capacity(held: &Arc<HeldCell>, capacity: u64) -> Result<(), Errno> {
    set_open_capacity(&held.open_cell, capacity).await
}

/// Reads the persisted `BlockDevice` size of an open `Kind::Disk` cell read-only, returning `0`
/// if its root is empty (uninitialized image) or holds a non-`CLADEBLK` raw extent-store root.
pub(super) async fn read_disk_image_size(open_cell: &Arc<OpenCell>) -> Result<u64, Errno> {
    let root = open_cell.root().map_err(|err| {
        log::error!("cladefsd: reading disk cell {}'s root: {err}", open_cell.cell());
        err
    })?;
    if !root.starts_with(b"CLADEBLK") {
        return Ok(0);
    }
    let cell = Arc::clone(open_cell);
    blocking(move || {
        let device = cladefs_fs::OpenCellDevice::new(cell.clone(), None).map_err(|err| {
            log::error!("cladefsd: opening disk cell {} for resize: {err:#}", cell.cell());
            Errno::EIO
        })?;
        let blocks = block_device::BlockDevice::open_read_only(
            extent_device::DeviceHolder::new(device),
            block_device::Options { max_extent_blocks: 512 },
        )
        .map_err(|err| {
            log::error!(
                "cladefsd: opening disk cell {}'s image read-only for resize: {err:#}",
                cell.cell()
            );
            Errno::EIO
        })?;
        blocks.size().map_err(|err| {
            log::error!("cladefsd: reading disk cell {}'s size: {err:#}", cell.cell());
            Errno::EIO
        })
    })
    .await
}

/// Ensures an opened/restored cell honors a nonzero requested `capacity` relative to its source
/// version's `source_capacity` (board 14805, review 417 #2589/#2590, review 421 #2618):
/// - refuses shrinks (`capacity < source_capacity` or `capacity < cell_cap`) with `EINVAL`,
/// - preserves a `Kind::Disk` `BlockDevice` image's existing size on same-capacity restores
///   (`capacity == source_capacity`, so a disk initialized to a smaller window never outgrows its
///   saved window), and
/// - grows both cell capacity and any initialized `CLADEBLK` `BlockDevice` image when `capacity`
///   exceeds `source_capacity`.
pub(crate) async fn ensure_capacity(
    open_cell: &Arc<OpenCell>,
    capacity: u64,
    source_capacity: u64,
) -> Result<(), Errno> {
    fail::fail_point!("cladefsd::sizing_fork_err", |_| Err(Errno::ENOSPC));
    let cell_cap = open_cell.info()?.capacity;
    if open_cell.kind() == Some(Kind::Disk) {
        let disk_size = read_disk_image_size(open_cell).await?;
        if disk_size > 0 {
            if capacity < disk_size {
                return Err(Errno::EINVAL);
            }
            // Same-capacity restore (`capacity == source_capacity`, legacy callers preserving a
            // smaller window-sized image) or exact logical-size restore (`capacity == disk_size`):
            // preserve the persisted `BlockDevice` size while ensuring CoW headroom on cell quota
            // (board 15833, review 473 #2979).
            if capacity == disk_size || capacity == source_capacity {
                let target_cap = cladefs_core::memory::disk_cell_capacity(disk_size).max(cell_cap);
                if cell_cap < target_cap {
                    open_cell.set_capacity(target_cap).await?;
                }
                return Ok(());
            }
            let align = cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
            if !capacity.is_multiple_of(align) {
                return Err(Errno::EINVAL);
            }
            return set_open_capacity(open_cell, capacity).await;
        }
    }
    if capacity < source_capacity || capacity < cell_cap {
        return Err(Errno::EINVAL);
    }
    let explicit_grow = capacity > source_capacity;
    if open_cell.kind() == Some(Kind::Disk) {
        if !explicit_grow {
            if cell_cap == capacity {
                return Ok(());
            }
            return open_cell.set_capacity(capacity).await;
        }
        let align = cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
        if !capacity.is_multiple_of(align) {
            return Err(Errno::EINVAL);
        }
        if cell_cap == capacity {
            return Ok(());
        }
        return set_open_capacity(open_cell, capacity).await;
    }
    if capacity > cell_cap {
        open_cell.set_capacity(capacity).await?;
    }
    Ok(())
}

/// Read-only analogue of [`ensure_capacity`]: rejects shrinking (`EINVAL`) and any requested
/// growth past the persisted logical disk size (or quota for uninitialized/non-disk cells) with
/// `EROFS` without mutating cell metadata or `BlockDevice` headers (review 593 #3776, review 601
/// #3806).
pub(super) async fn check_capacity_readonly(
    open_cell: &Arc<OpenCell>,
    capacity: u64,
    source_capacity: u64,
) -> Result<(), Errno> {
    let cell_cap = open_cell.info()?.capacity;
    if open_cell.kind() == Some(Kind::Disk) {
        let disk_size = read_disk_image_size(open_cell).await?;
        if disk_size > 0 {
            if capacity < disk_size {
                return Err(Errno::EINVAL);
            }
            if capacity == disk_size || capacity == source_capacity {
                return Ok(());
            }
            return Err(Errno::EROFS);
        }
    }
    if capacity < source_capacity || capacity < cell_cap {
        return Err(Errno::EINVAL);
    }
    if capacity > source_capacity || capacity > cell_cap {
        return Err(Errno::EROFS);
    }
    Ok(())
}

/// Sets `open_cell`'s capacity to `capacity` bytes. For a `Kind::Disk` cell whose `BlockDevice`
/// image is already initialized (`size > 0`), also grows and flushes the `BlockDevice` root so the
/// next VM (or fork/version) sees the grown disk size.
pub(crate) async fn set_open_capacity(
    open_cell: &Arc<OpenCell>,
    capacity: u64,
) -> Result<(), Errno> {
    if open_cell.kind() == Some(Kind::Disk) {
        let align = cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
        if capacity == 0 || !capacity.is_multiple_of(align) {
            return Err(Errno::EINVAL);
        }
        // Inspect existing `BlockDevice` size read-only first so resizing an uninitialized
        // (`root.is_empty()`) `Kind::Disk` cell never commits a `CLADEBLK` root and rejected
        // shrinks (`ENOTSUP`) / public-cell grows (`EPERM`) never trigger recovery, orphan frees,
        // or flushes (board 15626).
        let current = read_disk_image_size(open_cell).await?;
        if current > capacity {
            return Err(Errno::ENOTSUP);
        }
        if open_cell.is_public() && current > 0 && current < capacity {
            return Err(Errno::EPERM);
        }
        if current > 0 {
            let cell_cap = open_cell.info()?.capacity;
            let target_cap = cladefs_core::memory::disk_cell_capacity(capacity).max(cell_cap);
            if current < capacity {
                // Open the writable `BlockDevice` (running any pending recovery) BEFORE committing
                // `OpenCell`'s new capacity, so a recovery failure never leaves `OpenCell` capacity
                // ahead of the `BlockDevice` image size (hotbed review 404 #2463).
                let cell = Arc::clone(open_cell);
                let blocks = blocking(move || {
                    let device =
                        cladefs_fs::OpenCellDevice::new(cell.clone(), None).map_err(|err| {
                            log::error!(
                                "cladefsd: opening disk cell {} for resize: {err:#}",
                                cell.cell()
                            );
                            Errno::EIO
                        })?;
                    block_device::BlockDevice::open(
                        extent_device::DeviceHolder::new(device),
                        block_device::Options { max_extent_blocks: 512 },
                    )
                    .map_err(|err| {
                        log::error!(
                            "cladefsd: opening disk cell {}'s image for resize: {err:#}",
                            cell.cell()
                        );
                        Errno::EIO
                    })
                })
                .await?;
                // Stage purely in-memory quota headroom up to `target_cap` (including CoW/B-tree
                // headroom above `capacity`, board 15833) and move the guard into the blocking
                // worker so caller cancellation cannot drop it before `blocks.flush_with_capacity`
                // finishes, while the `BlockDevice` root commit atomically persists both the new
                // disk size and new cell capacity together (board 15661, hotbed review 428 #2676,
                // review 429 #2689/#2690).
                let growth = open_cell.stage_capacity_growth(target_cap)?;
                let cell = Arc::clone(open_cell);
                blocking(move || {
                    let _growth = growth;
                    blocks
                        .resize(capacity)
                        .and_then(|()| blocks.flush_with_capacity(target_cap))
                        .map_err(|err| {
                            log::error!(
                                "cladefsd: resizing closed disk cell {} from {current} to \
                                 {capacity}: {err:#}",
                                cell.cell()
                            );
                            Errno::EIO
                        })
                })
                .await?;
                if open_cell.info()?.capacity < target_cap {
                    open_cell.set_capacity(target_cap).await?;
                } else {
                    open_cell.flush().await?;
                }
            } else if cell_cap < target_cap {
                open_cell.set_capacity(target_cap).await?;
            }
        } else {
            open_cell.set_capacity(capacity).await?;
        }
        return Ok(());
    }
    open_cell.set_capacity(capacity).await
}

/// Sets the capacity of the cell at `path` on `daemon` to `capacity` bytes.
pub(crate) async fn resize(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    new_capacity: u64,
) -> Result<(), Errno> {
    let key = cell_dir_key(&path);
    daemon
        .table
        .resize_cell(
            &key,
            new_capacity,
            |writer, cap| async move { writer.resize(cap).await },
            |mut hold| {
                let key = key.clone();
                async move {
                    let open_cell = match daemon.table.instance(&key) {
                        Some(open_cell) => open_cell,
                        None => {
                            if let Some(held) = hold.take() {
                                hold = Some(close_kept_for_caller(daemon, held).await?);
                            }
                            if !exists(&key).await? {
                                return Err(Errno::ENOENT);
                            }
                            Arc::new(open_here(daemon, &key).await?)
                        }
                    };
                    let here = Here::of(daemon, open_cell, hold);
                    // For initialized `Kind::Disk` cells, compare resize requests against the
                    // persisted `BlockDevice` size rather than the CoW-padded `OpenCell` quota
                    // (board 15833).
                    let logical_cap = if here.held().open_cell.kind() == Some(Kind::Disk) {
                        match read_disk_image_size(&here.held().open_cell).await {
                            Ok(size) if size > 0 => Some(size),
                            Ok(_) => None,
                            Err(errno) => {
                                here.close().await;
                                return Err(errno);
                            }
                        }
                    } else {
                        None
                    };
                    Ok((here, logical_cap))
                }
            },
            |(here, logical_cap)| {
                let (cell_cap, used) = capacity(&here.held().open_cell)?;
                Ok((logical_cap.unwrap_or(cell_cap), used))
            },
            async |(here, _), cap| set_capacity(here.held(), cap).await,
            // Closed before those waiting to open it may (it once let them wait out CLOSING_WAIT:
            // found by the cell table's Shuttle tests, TASK-44.6).
            |(here, _)| here.close(),
        )
        .await
}

/// Verifies that every live private page in the attached `F_DISK` DAX window of the open cell at
/// `path` matches its committed `BlockDevice` state byte-for-byte.
#[cfg(all(target_os = "linux", not(madsim)))]
pub(crate) async fn verify_disk_dax(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    allow_mismatch: bool,
) -> Result<crate::memory_backend::DaxVerifyReport, Errno> {
    let key = cell_dir_key(&path);
    let writer = daemon.table.writer(&key).ok_or(Errno::ENOENT)?;
    if writer.going() {
        return Err(Errno::ENOENT);
    }
    let connection = writer.connection().ok_or(Errno::EINVAL)?;
    connection.verify_disk_dax(allow_mismatch).await
}
