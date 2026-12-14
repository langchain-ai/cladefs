// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust headless `unkernel.wasm` host over in-process patched V8 (`v8_wasm`, board 16258).
//!
//! Runs Linux 7.3 (`unkernel.wasm`) in-process on a dedicated V8 isolate thread with:
//! - Zero Node.js, zero `.mjs` glue, zero JS parsing (`v8::Script::Compile` never called)
//! - Zero-copy `memory64` `kwdax` block devices (`/dev/kwdaxN`)
//! - `kwemu` JIT tier backed by V8's in-instance `WasmJitPool`
//! - `kwvsock` (`AF_VSOCK`) streams with Linux `eventfd` poll descriptors
//! - `kwtty` guest command execution (`exec`) and guest loopback TCP connect (`connect_guest_tcp`)

pub mod block;
pub mod cpio;
pub mod dax;
pub mod jit;
pub mod kernel;
pub mod shm;
pub mod tty;
pub mod vsock;
pub mod wasi;
pub mod wasm_cache;

pub use block::BlockDisk;
pub use cpio::{CpioBuilder, concat_initrd};
pub use dax::{
    DAX_DEFAULT_BASE, DAX_MAX_LINEAR_BYTES, DAX_PAGE_SIZE, DAX_SECTION_SIZE, DAX_SUBSECTION_SIZE,
    DaxDevice, DaxMemoryLayout, MemoryDaxDisk,
};
pub use kernel::{ExitKind, ExitResult, UnkernelVm, VmConfig};
pub use shm::{ShmBacking, ShmSlotLease, ShmSlotPool};
pub use tty::ExecOutput;
pub use vsock::VsockStream;
pub use wasi::ConsoleSink;
