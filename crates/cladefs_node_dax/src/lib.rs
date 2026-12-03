// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Rust N-API bridge connecting `cladefs` `BlockDevice` cells directly to the patched Node/V8
//! `node_wasm_dax_*` C ABI for zero-copy shared-arena DAX inside `unkernel`.
//!
//! Architecture:
//! - [`daemon`]: Process-global embedded [`libcladefs::Daemon`] and `BlockDevice` cell lifecycle
//!   (create, open, import, make_version, fork), with a clean [`daemon::DiskBackend`] seam so
//!   connecting to an external `cladefsd` over `cladefs_wire::CellClient` can be added smoothly.
//! - [`dax`]: External `memory64` `mmap(PROT_NONE)` reservation, zero-copy shared-arena demand
//!   paging (`MAP_PRIVATE | MAP_FIXED` from `arena_fd`), O(dirty) commit coalescing, discard/unmap,
//!   online resize, and clean private-page reclamation.
//! - [`dax_ffi`]: Exact `#[repr(C)]` FFI bindings for `node_wasm_dax.h`.
//! - [`napi`] and [`addon`]: Minimal zero-macro raw N-API v8 bindings and JS exports.

#![cfg(not(madsim))]
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(not(test))]
mod addon;
pub mod daemon;
pub mod dax;
pub mod dax_ffi;
#[cfg(not(test))]
mod napi;
