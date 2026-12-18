// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! machined: the multi-VM server (board 13467). One process runs many machines — Firecracker
//! microVMs on Linux (KVM), or Linux guests on libmachine (`crates/libmachine`, doc-30) on arm64
//! macOS (Hypervisor.framework) — and serves a gRPC API to make, start, pause, snapshot, restore,
//! and delete them, and stream their consoles (`proto/machined/v1/machined.proto`; the README says
//! how to run it).
//!
//! - [`start`] serves it, as [`Config`] says, on a Unix socket, TCP with mutual TLS, or both
//!   (`listen`); its binary (`main.rs`) is a thin one over it.
//! - Every request is checked once, where it enters (`checks`), then done on the machines
//!   (`machines`), each of which runs through machined's one seam over its hypervisor (`vmm`): a
//!   Firecracker child process on Linux (placed in its own cgroup v2 leaf for `cladefsd`'s TMO+zram
//!   governor), or a `machined-vm` helper process on macOS (board 13460).
//! - A machine's guest's vsock is reached through a Unix socket speaking Firecracker's protocol
//!   (natively served by Firecracker on Linux, or `vsock` on macOS); its console is kept and
//!   streamed with offsets (`console`).
//! - [`client`] connects a Rust client to a machined's Unix socket.
//!
//! Machines' roots are cells of the extent daemon machined embeds (libcladefs, board 13471), whose
//! Cladefsd service machined serves on its endpoint.
#![cfg(all(
    not(madsim),
    any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))
))]
// The service's `start_machine` future nests the shared launch sequence's async steps
// (`vmm::firecracker`'s `launch`, `fail`, `finish`) past the default depth of 128 that its layout
// is computed to, as cladefsd's and libcladefs's do (board 17561).
#![recursion_limit = "256"]

/// The API's messages and service, generated from its .proto.
pub mod proto {
    tonic::include_proto!("machined.v1");
}

mod checks;
mod cladefs;
pub mod client;
mod config;
mod console;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod errors;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[doc(hidden)]
pub mod helper;
mod listen;
mod machines;
mod service;
mod vmm;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod vsock;

pub use config::{CladefsConfig, CladefsMode, Config, Tcp};
pub use listen::{Server, start};
