// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! machined's one seam over its machines' VMs: a running (or suspended) machine ([`Vm`]), its
//! vsock socket, and its live-migration commands (`pause`, `resume`, `snapshot`, `release_cells`,
//! `reopen_cells`, `restore`). Nothing else of machined touches a VM.
//!
//! - On Linux: [`firecracker`] spawns Firecracker directly (`--api-sock`, `--enable-pci`), places
//!   each VM in a per-VM cgroup v2 leaf for `cladefsd`'s TMO+zram governor, configures `F_DISK`
//!   XFS-DAX (`cladefs` + backend-served `pmem` + `Mappings` memory backend), optional
//!   `virtio-balloon` (`free_page_reporting: true`), and optional TAP + userspace egress-policy
//!   networking (`machine_net`).
//! - On arm64 macOS: [`hvf`] spawns `machined-vm` (board 13460) running `libmachine` on
//!   Hypervisor.framework.

use std::path::PathBuf;

use crate::proto;
use tonic::{Code, Status};

#[cfg(target_os = "linux")]
pub(crate) mod cgroup;
#[cfg(target_os = "linux")]
pub(crate) mod cpu_template;
#[cfg(target_os = "linux")]
mod fc_http;
#[cfg(target_os = "linux")]
mod firecracker;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod hvf;
#[cfg(target_os = "linux")]
pub(crate) mod jail;
#[cfg(target_os = "linux")]
pub(crate) mod kvm_mmu;
#[cfg(target_os = "linux")]
mod net_linux;
#[cfg(target_os = "linux")]
mod vsock_bridge;

/// Maps a `libcladefs::Errno` to the corresponding gRPC [`Status`] without conflating distinct
/// failure causes (e.g. host memory pressure `ENOMEM` vs disk I/O `EIO`).
pub(crate) fn errno_status(what: &str, err: libcladefs::Errno) -> Status {
    let code = match err {
        libcladefs::Errno::ENOMEM | libcladefs::Errno::ENOSPC => Code::ResourceExhausted,
        libcladefs::Errno::EINVAL => Code::InvalidArgument,
        libcladefs::Errno::ENOENT => Code::NotFound,
        libcladefs::Errno::EPERM | libcladefs::Errno::EACCES => Code::PermissionDenied,
        libcladefs::Errno::EBUSY | libcladefs::Errno::EEXIST => Code::FailedPrecondition,
        libcladefs::Errno::ENOTSUP => Code::Unimplemented,
        _ => Code::Internal,
    };
    Status::new(code, format!("{what}: {err:?}"))
}

/// The root is writable. Each extra disk retains its individual access mode.
fn cell_grants(
    root: libcladefs::CellId,
    extras: impl ExactSizeIterator<Item = Result<(libcladefs::CellId, bool), Status>>,
) -> Result<Vec<libcladefs::VmCellGrant>, Status> {
    let mut grants = Vec::with_capacity(1 + extras.len());
    grants.push(libcladefs::VmCellGrant { version: 0, cell: root, read_only: false });
    for disk in extras {
        let (cell, read_only) = disk?;
        grants.push(libcladefs::VmCellGrant { version: 0, cell, read_only });
    }
    Ok(grants)
}

/// How a machine ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    /// [`Vm::stop`] stopped it.
    Stopped,
    Poweroff,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    Reset,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    Shutdown,
    /// Running it failed (the hypervisor's error, an unhandled exit, or the process died): why.
    Failed(String),
}

/// Snapshot command arguments passed to [`Vm::snapshot`].
#[derive(Debug, Clone)]
pub(crate) struct SnapshotCmd {
    pub(crate) snapshot_path: String,
    pub(crate) memory_path: String,
    pub(crate) for_migration: bool,
}

/// Snapshot result returned by [`Vm::snapshot`].
#[derive(Debug, Clone, Default)]
pub(crate) struct SnapshotReply {
    pub(crate) memory_tenant: u64,
    pub(crate) memory_cell: u64,
    pub(crate) memory_version: u64,
    pub(crate) memory_ephemeral: bool,
    pub(crate) cpu_fingerprint: String,
}

/// Snapshot restore parameters passed to [`Vm::restore`].
#[derive(Debug, Clone)]
pub(crate) struct RestoreSpec {
    pub(crate) snapshot_path: String,
    pub(crate) memory_path: String,
    pub(crate) memory_backend_socket: String,
    pub(crate) root: Option<proto::Cell>,
    pub(crate) extra_disks: Vec<proto::ExtraDisk>,
    pub(crate) network: Option<proto::Network>,
    pub(crate) vsock_listen_ports: Vec<u32>,
    pub(crate) resume: bool,
}

/// Host runtime context needed to start or restore a VM.
#[derive(Clone)]
pub(crate) struct StartContext {
    #[cfg(target_os = "linux")]
    pub(crate) name: String,
    pub(crate) helper: PathBuf,
    pub(crate) images: PathBuf,
    #[cfg(target_os = "linux")]
    pub(crate) state: PathBuf,
    pub(crate) vsock_socket: PathBuf,
    #[cfg(target_os = "linux")]
    pub(crate) cladefs: crate::cladefs::CladefsBackend,
    #[cfg(not(target_os = "linux"))]
    pub(crate) cladefs: Option<crate::cladefs::CladefsBackend>,
    #[cfg(target_os = "linux")]
    pub(crate) cgroup_base: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    pub(crate) allow_ungoverned_cgroup: bool,
    #[cfg(target_os = "linux")]
    pub(crate) uid_pool: std::sync::Arc<jail::UidPool>,
    /// Keeps shutdown waiting for deferred allocation and deletion work.
    #[cfg(target_os = "linux")]
    pub(crate) memory_work: tokio::sync::watch::Receiver<()>,
    /// Signalled (`true`) when `DeleteMachine { force: true }` aborts an in-flight `STARTING`
    /// helper before it finishes booting (review 550 #3563).
    pub(crate) cancel: tokio::sync::watch::Receiver<bool>,
}

#[cfg(target_os = "linux")]
pub(crate) use firecracker::{Vm, default_helper};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use hvf::{Vm, default_helper};
