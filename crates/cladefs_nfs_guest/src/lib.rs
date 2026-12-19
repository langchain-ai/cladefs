// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-guest Linux `knfsd` NFSv4 controller (`cladefs-nfsd`, board 16074).
//!
//! Runs inside an `unkernel` guest with `CONFIG_NFSD` + `CONFIG_NFSD_V4`, configures the kernel
//! NFSv4 server (v4.0 for macOS `mount_nfs`, v4.1/v4.2 for Linux `mount -t nfs4`) on loopback
//! TCP `127.0.0.1:2049`, answers `sunrpc` cache upcalls strictly confined to `--root /mnt/cell`
//! exported as the NFSv4 root (`fsid=0`), and shuts `knfsd` down cleanly on `SIGTERM` so the
//! XFS cell unmounts without `EBUSY`.

#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod knfsd;
pub mod sunrpc;

/// Default loopback TCP port `knfsd` listens on inside the `unkernel` guest (bridged by
/// `vm.connect(2049)`).
pub const DEFAULT_NFS_PORT: u16 = 2049;

/// Default `AF_VSOCK` port on which `cladefs-nfsd` bridges NFSv4 connections to `127.0.0.1:2049`.
pub const DEFAULT_VSOCK_PORT: u32 = 2049;

/// Default `AF_VSOCK` control port used to request clean `knfsd` stop + unmount in `--init-xfs`
/// mode.
pub const DEFAULT_SHUTDOWN_VSOCK_PORT: u32 = 2050;

/// Default number of kernel `nfsd` worker threads inside the `unkernel` guest.
pub const DEFAULT_NFS_THREADS: u16 = 4;

/// Maximum allowed number of kernel `nfsd` threads.
pub const MAX_NFS_THREADS: u16 = 64;
