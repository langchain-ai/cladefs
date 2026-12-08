// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-guest gVisor LISAFS server (`cladefs-lisafsd`, board 16864).
//!
//! Runs inside an `unkernel` guest Linux VM on a mounted XFS cell (`/mnt/cell`), speaking
//! gVisor's LISAFS wire protocol over `AF_VSOCK` (or Unix/TCP sockets for testing) to a
//! per-sandbox host `cladefs-gofer` process.

#[cfg(target_os = "linux")]
pub mod server;
pub mod wire;

/// Default `AF_VSOCK` port on which `cladefs-lisafsd` listens inside the `unkernel` guest.
pub const DEFAULT_VSOCK_PORT: u32 = 5641;
