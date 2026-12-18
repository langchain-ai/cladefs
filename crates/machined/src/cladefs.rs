// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Uniform handle over `machined`'s extent daemon: either an in-process embedded daemon
//! (`libcladefs::Daemon`) or an external daemon reached over its control gRPC Unix socket
//! (`libcladefs::ExternalDaemon`, `--cladefs-socket`).

use std::path::Path;

use libcladefs::{Errno, VmCellGrant};

/// How `machined`'s VMM backends talk to the extent daemon.
#[derive(Clone)]
pub(crate) enum CladefsBackend {
    Embedded(libcladefs::Daemon),
    External(libcladefs::ExternalDaemon),
}

/// Active per-VM cell-scoped Unix socket guard, backed by either an embedded or external daemon.
pub(crate) enum VmSocketHandle {
    Embedded(libcladefs::VmSocketGuard),
    External(Box<libcladefs::ExternalVmSocketGuard>),
}

impl VmSocketHandle {
    /// Stops the per-VM socket listener and ensures its socket path is unlinked before returning.
    pub(crate) async fn close(self) -> std::io::Result<()> {
        match self {
            Self::Embedded(guard) => {
                // Blocking `unlink` runs off Tokio worker threads; `VmSocketGuard::drop` cannot panic.
                tokio::task::spawn_blocking(move || drop(guard))
                    .await
                    .map_err(std::io::Error::other)
            }
            Self::External(guard) => (*guard).close().await,
        }
    }
}

/// Active `ServeMemory` handle on Linux (in-process joinable thread for embedded mode, or
/// external daemon session for `--cladefs-socket` mode).
#[cfg(target_os = "linux")]
pub(crate) enum ServedMemoryHandle {
    Embedded(libcladefs::ServedMemory),
    External,
}

impl CladefsBackend {
    /// Serves VM processes connecting to `socket` scoped exclusively to `cells` (same tenant,
    /// enforcing per-cell `read_only` with `EROFS`), mode `0600`, optionally owned by `(uid, gid)`
    /// and restricted to `peer_pid`.
    pub(crate) async fn serve_vm_cells(
        &self,
        cells: Vec<VmCellGrant>,
        socket: &Path,
        uid: Option<u32>,
        gid: Option<u32>,
        peer_pid: Option<u32>,
    ) -> Result<VmSocketHandle, Errno> {
        match self {
            Self::Embedded(daemon) => daemon
                .serve_vm_cells(cells, socket, uid, gid, peer_pid)
                .await
                .map(VmSocketHandle::Embedded),
            Self::External(daemon) => daemon
                .serve_vm_cells(cells, socket, uid, gid, peer_pid)
                .await
                .map(|guard| VmSocketHandle::External(Box::new(guard))),
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn cell_capacity(
        &self,
        cell: libcladefs::CellId,
        disk: &str,
    ) -> Result<u64, tonic::Status> {
        match self {
            Self::Embedded(daemon) => daemon.cell_capacity(cell).await.map_err(|err| {
                crate::vmm::errno_status(&format!("inspecting {disk} cell {cell} (embedded)"), err)
            }),
            Self::External(daemon) => daemon
                .inspect_capacity(cell)
                .await
                .map_err(|err| inspection_status(disk, cell, err)),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn create_ephemeral_memory_cell(
        &self,
        tenant: u64,
        capacity: u64,
    ) -> Result<libcladefs::CellId, Errno> {
        match self {
            Self::Embedded(daemon) => daemon.create_ephemeral_memory_cell(tenant, capacity).await,
            Self::External(daemon) => daemon.create_ephemeral_memory_cell(tenant, capacity).await,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn serve_memory(
        &self,
        cell: libcladefs::CellId,
        socket: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<ServedMemoryHandle, Errno> {
        match self {
            Self::Embedded(daemon) => {
                daemon.serve_memory(cell, socket, uid, gid).await.map(ServedMemoryHandle::Embedded)
            }
            Self::External(daemon) => {
                daemon.serve_memory(cell, socket, uid, gid).await?;
                Ok(ServedMemoryHandle::External)
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn delete_cell(&self, cell: libcladefs::CellId) -> Result<(), Errno> {
        match self {
            Self::Embedded(daemon) => daemon.delete_cell(cell).await,
            Self::External(daemon) => daemon.delete_cell(cell).await,
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn inspection_status(
    disk: &str,
    cell: libcladefs::CellId,
    err: libcladefs::ControlError,
) -> tonic::Status {
    let what = format!("inspecting {disk} cell {cell} (external StatCell {:?})", err.code);
    match err.errno {
        Some(errno) => crate::vmm::errno_status(&what, errno),
        None => tonic::Status::new(err.code, format!("{what}: no daemon errno")),
    }
}

#[test]
fn inspection_distinguishes_daemon_io_from_rpc_failures() {
    use tonic::{Code, Status};
    let cell = libcladefs::CellId { tenant: 0, id: 42 };
    for code in
        [Code::Internal, Code::Unknown, Code::DataLoss, Code::Unavailable, Code::DeadlineExceeded]
    {
        let mut rpc = Status::with_details(code, "/private/host/path", b"secret".as_slice().into());
        rpc.metadata_mut().insert("private", "secret".parse().unwrap());
        let status = inspection_status("root", cell, rpc.into());
        assert_eq!(status.code(), code);
        assert_eq!(
            status.message(),
            format!("inspecting root cell {cell} (external StatCell {code:?}): no daemon errno")
        );
        assert!(status.details().is_empty());
        assert!(status.metadata().is_empty());
    }
    let mut rpc = Status::internal("/private/host/path");
    rpc.metadata_mut().insert("cladefs-errno", Errno::EIO.raw().into());
    let status = inspection_status("extra disk", cell, rpc.into());
    assert_eq!(status.code(), Code::Internal);
    assert_eq!(
        status.message(),
        format!("inspecting extra disk cell {cell} (external StatCell Internal): Errno(EIO)")
    );
}
