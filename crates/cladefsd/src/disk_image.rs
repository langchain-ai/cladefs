// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a disk cell's image (`Kind::Disk`, its `CLADEBLK` root) opened as a [`BlockDevice`],
//! as each of the daemon's writers of disk images opens it: a VM's `F_DISK` on Linux (the memory
//! backend), its DAX window's disk on macOS, and a FUSE disk file (`crate::fuse`).
//!
//! - **A new disk** (no image yet, its root empty) is made of zeros, as many bytes as its cell's
//!   capacity, at most `window`, in whole `unit`s, committed with the cell's quota raised to carry
//!   its copy-on-write headroom (`disk_cell_capacity`, board 15833), atomically with its first
//!   root.
//! - **An image made before that headroom** has it added as it opens to write, before anything
//!   writes it, so that a write never fills the cell before it fills the disk (board 15833): unless
//!   the image doesn't fit `window` and `unit`, which its caller refuses, so that a refused opening
//!   commits nothing (review 473 #2981); and unless the cell refuses a change of capacity
//!   (`EROFS`, `EACCES`, `EPERM`: a public base, say), which leaves it as it is.
//! - **Extents** hold 512 blocks at most (2 MiB and their owners, below `local_cell`'s 4 MiB own
//!   extents), so that bulk writes stay in segments; one at least an eighth live is kept whole, as
//!   disks overwrite random blocks in mixed extents (board 15418).
//!
//! I/O to the cell blocks the calling thread ([`BlockDevice`]'s rule): a caller on the daemon's
//! runtime opens it on a blocking thread.

use block_device::BlockDevice;
use cladefs_core::{Errno, OpenCell};
use std::sync::Arc;

/// The most blocks an extent of a disk image holds: see the module docs.
pub(crate) const MAX_EXTENT_BLOCKS: u32 = 512;

/// Open an initialized version without any writable cell or quota changes.
pub(crate) fn open_version(
    reader: Arc<cladefs_core::read_only::VersionReader>,
    max_cached_nodes: Option<usize>,
) -> anyhow::Result<(Arc<BlockDevice>, u64)> {
    if reader.kind() != bucket_cell::cell::Kind::Disk || !reader.root()?.starts_with(b"CLADEBLK") {
        return Err(Errno::EINVAL.into());
    }
    let device = cladefs_fs::VersionDevice::new(reader, true)?;
    let blocks = BlockDevice::open_read_only(
        extent_device::DeviceHolder::new(device),
        block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS },
    )?;
    if let Some(nodes) = max_cached_nodes {
        blocks.set_max_cached_nodes(nodes);
    }
    let size = blocks.size()?;
    if size == 0 {
        return Err(Errno::EINVAL.into());
    }
    Ok((blocks, size))
}

/// How a disk image opens ([`open`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Opening {
    /// Whether it is read, never written: a new disk is refused (`EROFS`), and nothing commits.
    pub read_only: bool,
    /// The most bytes it may hold: a window's, or `u64::MAX` for none.
    pub window: u64,
    /// What its size is a whole number of: a page, a DAX window's mapping unit.
    pub unit: u64,
    /// The most nodes of its tree it keeps in memory, if fewer than [`BlockDevice`]'s default.
    pub max_cached_nodes: Option<usize>,
}

impl Opening {
    /// Whether an image of `size` bytes fits: within its window, in whole units.
    pub(crate) fn fits(&self, size: u64) -> bool {
        size > 0 && size <= self.window && size.is_multiple_of(self.unit)
    }
}

/// Opens `open_cell`'s disk image over `device`, a device of `open_cell`, as the module says: it
/// and its bytes. `EINVAL` if the cell is of another kind; an [`Errno`] the error carries, if any,
/// is what the caller fails with, else `EIO`. Blocks: see the module docs.
pub(crate) fn open(
    open_cell: &Arc<OpenCell>,
    device: cladefs_fs::OpenCellDevice,
    how: Opening,
    memory: Arc<block_device::MemoryTracker>,
) -> anyhow::Result<(Arc<BlockDevice>, u64)> {
    if let Some(kind) = open_cell.kind()
        && kind != bucket_cell::cell::Kind::Disk
    {
        log::warn!(
            "cladefsd: refusing to open cell {} of kind {} as a disk",
            open_cell.cell(),
            kind.name()
        );
        return Err(anyhow::Error::new(Errno::EINVAL));
    }
    let cell_cap = open_cell.info()?.capacity;
    let initial_len = (cell_cap.min(how.window) / how.unit) * how.unit;
    let device = extent_device::DeviceHolder::new(device);
    let options = block_device::Options { max_extent_blocks: MAX_EXTENT_BLOCKS };
    let blocks = match how.read_only {
        true => BlockDevice::open_read_only(device, options)?,
        false => {
            let blocks = BlockDevice::open(device, options)?;
            blocks.set_sparse_denom(8);
            blocks
        }
    };
    blocks.attach_memory_tracker(memory);
    if let Some(nodes) = how.max_cached_nodes {
        blocks.set_max_cached_nodes(nodes);
    }
    let size = blocks.size()?;
    if size == 0 {
        if how.read_only {
            return Err(anyhow::Error::new(Errno::EROFS));
        }
        anyhow::ensure!(
            initial_len > 0,
            "disk cell capacity {cell_cap} / window {} smaller than its unit {}",
            how.window,
            how.unit
        );
        let target_cap = cladefs_core::memory::disk_cell_capacity(initial_len).max(cell_cap);
        let _growth = open_cell.stage_capacity_growth(target_cap)?;
        blocks.resize(initial_len)?;
        blocks.flush_with_capacity(target_cap)?;
    } else if !how.read_only && how.fits(size) {
        let target_cap = cladefs_core::memory::disk_cell_capacity(size);
        if cell_cap < target_cap && !open_cell.is_public() {
            match open_cell.stage_capacity_growth(target_cap) {
                Ok(growth) => {
                    let _growth = growth;
                    blocks.flush_with_capacity(target_cap)?;
                }
                Err(Errno::EROFS | Errno::EACCES | Errno::EPERM) => {}
                Err(errno) => return Err(anyhow::Error::new(errno)),
            }
        }
    }
    let size = blocks.size()?;
    Ok((blocks, size))
}

/// The errno an [`open`] that failed with `err` fails its caller with: the one it carries, or
/// `EIO`, logged, opening `what`.
pub(crate) fn errno_of(err: &anyhow::Error, what: std::fmt::Arguments<'_>) -> Errno {
    if let Some(errno) = err.downcast_ref::<Errno>() {
        return *errno;
    }
    log::error!("cladefsd: opening {what}'s image as a disk: {err:#}");
    Errno::EIO
}
