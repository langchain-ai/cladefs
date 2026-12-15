// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust headless `unkernel` host over hardened AOT `wasm2c` (`W2cProcessVm` and opt-in
//! `W2cLibVm`), with zero Node.js and zero V8.
//!
//! - [`W2cProcessVm`]: spawns a standalone OS-sandboxed GPL-2.0 `wasm2c` helper subprocess
//!   (`unkernel-fs-hardened` for block-FD ext4/XFS mounts, or `cladefs-unkernel-dax` for
//!   zero-copy `kwdax` exports over `cladefsd`'s tenant VM socket).
//! - [`W2cLibVm`] (`feature = "w2c_lib"`): C FFI binding to `libunkernel_w2c.a` /
//!   `libunkernel_dax_w2c.a` used inside standalone GPL-2.0 helper binaries.
//! - [`dax`]: zero-copy `memory64` `kwdax` abstractions and dirty-page tracking.
//! - [`sandbox`] (Linux): the seccomp allowlist `cladefs-unkernel-dax` confines its guest with.
//! - [`vsock`]: host-side `AF_VSOCK` stream multiplexer (`VsockHost`, `VsockStream`).

pub mod block;
pub mod cpio;
pub mod dax;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub mod sandbox;
pub mod shm;
pub mod vsock;
pub mod w2c;
pub mod w2c_lib;
pub mod wasi;

pub use block::BlockDisk;
pub use cpio::{CpioBuilder, concat_initrd};
pub use dax::{
    DAX_DEFAULT_BASE, DAX_MAX_LINEAR_BYTES, DAX_PAGE_SIZE, DAX_SECTION_SIZE, DAX_SUBSECTION_SIZE,
    DaxDevice, DaxFaultCb, DaxHost, DaxMemory, DaxMemoryLayout, DaxOptions, MemoryDaxDisk,
    MemorySpan,
};
pub use shm::{ShmBacking, ShmSlotLease, ShmSlotPool};
pub use vsock::VsockStream;
pub use w2c::{
    SandboxMode, W2cDaxBacking, W2cDaxProcessConfig, W2cDiskSpec, W2cProcessConfig, W2cProcessVm,
    is_native_executable_magic, is_native_w2c_binary, is_process_already_sandboxed,
};
pub use w2c_lib::{W2cLibConfig, W2cLibVm};
pub use wasi::ConsoleSink;

/// Reason a guest VM exited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitKind {
    Halt,
    Reboot,
    Panic,
    Trap,
    Fatal,
    Stopped,
}

/// Terminal exit status of a guest VM.
#[derive(Clone, Debug)]
pub struct ExitResult {
    pub code: u32,
    pub kind: ExitKind,
    pub reason: String,
}
