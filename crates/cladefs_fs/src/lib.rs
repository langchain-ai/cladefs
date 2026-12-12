// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-side disk/memory image importer and `OpenCellDevice` storage adapter for cladefs.

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: cladefs_core::heap::Bounded = cladefs_core::heap::Bounded;

pub mod import;
#[cfg(test)]
mod sparse_shrink_tests;
pub mod storage;

pub use storage::{OpenCellDevice, Storage, VersionDevice};
