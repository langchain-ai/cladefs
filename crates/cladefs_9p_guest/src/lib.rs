// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-guest 9P2000.L server (`cladefs-9pd`, board 16073).
//!
//! Runs inside an `unkernel` guest (static `aarch64-unknown-linux-musl`) with a `Kind::Disk` cell
//! mounted at `--root /mnt/cell`, listening on `AF_VSOCK` (default port [`DEFAULT_VSOCK_PORT`],
//! avoiding port 564 which `unkernel`'s `kw9p` uses for host-to-guest mounts) or on a Unix/TCP
//! socket for testing.

pub mod wire;

#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod server;

/// Default `AF_VSOCK` port on which `cladefs-9pd` listens inside the `unkernel` guest.
/// Distinct from port 564 (`kw9p` host-to-guest 9P).
pub const DEFAULT_VSOCK_PORT: u32 = 5640;

/// Default `AF_VSOCK` control port used to request clean unmount + shutdown in `--init-xfs` mode.
pub const DEFAULT_SHUTDOWN_VSOCK_PORT: u32 = 5641;
