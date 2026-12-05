// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: a block device kept straight on an extent device, with no filesystem between: a
//! [`BlockDevice`] on a `storage_device::Device`, the interface Fxfs keeps itself on. It is what
//! a SQLite cell holds, its database (sqlite_cladefs, TASK-296), and a memory cell, a VM's memory
//! (TASK-456). Not a filesystem: one array of bytes, no names, no files; a cell needing those is
//! an Fxfs cell.
//!
//! The contents are blocks in write-once extents, which a tree in the same extents names
//! (`pages`), read as it is used (TASK-440); a flush is one commit of the extent device, the root
//! naming the tree (`block_device`). So a crash leaves the contents as of one of their flushes,
//! and what the extent device keeps of its commits, forks and views of them, it keeps of the
//! contents too.
//!
//! A block device may map its contents into a window of memory ([`BlockDevice::open_mapped`],
//! `window`): reads copy from it, and fetches read pages there in place.

// Every unsafe block says why it is sound, other threads included (TASK-444.4).
#![deny(clippy::undocumented_unsafe_blocks)]

mod block_device;
mod format;
mod pages;
#[cfg(feature = "testing")]
pub mod testing;
mod window;

pub use block_device::{BlockDevice, Failed, FlushStats, Options, PinnedRuns};
pub use window::{Contents, Extents, Run, Window};

/// Decodes the persisted logical size (in bytes) from a committed `BlockDevice` root buffer,
/// returning `Ok(None)` when `bytes` is empty (uninitialized image) or does not hold a `CLADEBLK`
/// root (board 15947).
pub fn root_image_size(bytes: &[u8]) -> Result<Option<u64>, anyhow::Error> {
    format::Root::image_size(bytes)
}

/// Monotonic elapsed-nanoseconds timer safe on both native targets and wasm
/// (where `std::time::Instant::now` panics; board 15939).
#[cfg(not(target_family = "wasm"))]
pub(crate) struct Timer(std::time::Instant);

#[cfg(not(target_family = "wasm"))]
impl Timer {
    pub(crate) fn start() -> Self {
        Self(std::time::Instant::now())
    }

    pub(crate) fn elapsed_ns(&self) -> u64 {
        self.0.elapsed().as_nanos() as u64
    }
}

#[cfg(target_family = "wasm")]
pub(crate) struct Timer;

#[cfg(target_family = "wasm")]
impl Timer {
    pub(crate) fn start() -> Self {
        Self
    }

    pub(crate) fn elapsed_ns(&self) -> u64 {
        0
    }
}
