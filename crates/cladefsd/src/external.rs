// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Client for an already-running external `cladefsd` control gRPC socket (such as `CladeFS.app`'s
//! `~/.cladefs/cladefsd.sock`). Used by `machined --cladefs-socket` to share one canonical extent
//! daemon, part cache, memory budget, and fencing token across clients on the host.

#![cfg(not(madsim))]

use std::path::{Path, PathBuf};
use std::time::Duration;

use cladefs_core::{CellId, Errno, Error};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_health::pb::{HealthCheckRequest, HealthCheckResponse};

use crate::VmCellGrant;
use crate::control;
use crate::control::proto::{
    CellKind, CreateCellRequest, DeleteCellRequest, ServeMemoryRequest, ServeVmCellsRequest,
    ServeVmCellsResponse, StatCellRequest, VmCellGrant as ProtoVmCellGrant,
};

/// Maximum time [`ExternalVmSocketGuard::close`] waits for the external `cladefsd` to confirm
/// listener teardown and socket unlink after half-closing the `ServeVmCells` stream before
/// falling back to local unlink of the socket path.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Connect deadline sent to `Cladefsd.ServeMemory` in external-daemon mode (matches Hotbed's
/// `memoryBackendConnectDeadline`), bounding how long a failed Firecracker startup can hold an
/// auto-created ephemeral memory cell before `ServeMemory` times out and releases it.
const EXTERNAL_SERVE_MEMORY_CONNECT_DEADLINE_MS: u64 = 15_000;

/// A connected client to an external `cladefsd`'s control gRPC Unix socket.
#[derive(Clone)]
pub struct ExternalDaemon {
    channel: tonic::transport::Channel,
}

/// Live `grpc.health.v1.Health/Watch` stream monitoring the external `cladefsd`.
pub struct ExternalHealthWatch {
    stream: tonic::Streaming<HealthCheckResponse>,
}

/// Guard for a per-VM cell-scoped Unix socket hosted by an external `cladefsd` via
/// `Cladefsd.ServeVmCells`. Calling [`Self::close`] half-closes the request stream and waits for
/// the external daemon to confirm listener teardown and socket unlink before returning. Dropping
/// the guard without calling [`Self::close`] still cancels the stream so `cladefsd` cleans up.
pub struct ExternalVmSocketGuard {
    socket: PathBuf,
    req_tx: Option<mpsc::Sender<ServeVmCellsRequest>>,
    resp_stream: tonic::Streaming<ServeVmCellsResponse>,
}

impl ExternalVmSocketGuard {
    /// Synchronously requests teardown of the per-VM socket and waits until the external `cladefsd`
    /// closes the response stream (confirming the listener stopped and socket was unlinked).
    ///
    /// If the stream errors or [`CLOSE_TIMEOUT`] elapses before confirmation, unlinks the socket
    /// pathname locally so no future process reusing `peer_pid` can connect to it, returning `Err`
    /// only if the socket path still could not be removed.
    pub async fn close(mut self) -> std::io::Result<()> {
        drop(self.req_tx.take());
        let confirmed = tokio::time::timeout(CLOSE_TIMEOUT, async {
            loop {
                match self.resp_stream.message().await {
                    Ok(None) => return Ok(()),
                    Ok(Some(_)) => continue,
                    Err(status) => return Err(status),
                }
            }
        })
        .await;
        match confirmed {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(status)) => {
                log::warn!(
                    "cladefsd: ServeVmCells close for {} ended with status {} ({}); ensuring \
                     socket path is unlinked locally",
                    self.socket.display(),
                    status.code(),
                    status.message(),
                );
            }
            // Timeout is logged below and local teardown continues.
            Err(_) => {
                log::warn!(
                    "cladefsd: ServeVmCells close for {} timed out after {CLOSE_TIMEOUT:?}; \
                     unlinking socket path locally before PID reap",
                    self.socket.display(),
                );
            }
        }
        let socket = self.socket;
        // cladefs: outside the simulation (`#[cfg(not(madsim))]`): ensure the per-VM socket path
        // is gone from the filesystem before the caller reaps `peer_pid` so a recycled PID cannot
        // connect even if the external daemon stalled or died mid-teardown.
        tokio::task::spawn_blocking(move || match std::fs::remove_file(&socket) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        })
        .await
        .map_err(std::io::Error::other)?
    }
}

impl ExternalHealthWatch {
    /// Waits until the external `cladefsd` stops reporting `SERVING` (e.g. transitions to
    /// `NOT_SERVING` as it begins draining) or the watch stream closes/errors, returning a
    /// human-readable reason.
    pub async fn wait_lost(mut self) -> String {
        loop {
            match self.stream.message().await {
                Ok(Some(resp)) if resp.status == ServingStatus::Serving as i32 => continue,
                Ok(Some(resp)) => {
                    let status = ServingStatus::try_from(resp.status)
                        .map_or_else(|_| format!("unknown({})", resp.status), |s| format!("{s:?}"));
                    return format!("external cladefsd health changed to {status}");
                }
                Ok(None) => return "external cladefsd closed health watch stream".to_owned(),
                Err(status) => {
                    return format!(
                        "external cladefsd health watch failed: {} ({})",
                        status.code(),
                        status.message()
                    );
                }
            }
        }
    }
}

impl ExternalDaemon {
    /// Connects to the external `cladefsd` control Unix socket at `socket`, opens a
    /// `grpc.health.v1.Health/Watch` stream, and waits up to `timeout` for the initial `SERVING`
    /// status. Fails if the socket is unreachable, times out, or reports any status other than
    /// `SERVING`.
    pub async fn connect(
        socket: impl AsRef<Path>,
        timeout: Duration,
    ) -> Result<(Self, ExternalHealthWatch), Error> {
        let socket = socket.as_ref();
        let deadline = tokio::time::Instant::now() + timeout;
        let channel = tokio::time::timeout_at(deadline, control::channel(socket))
            .await
            .map_err(|_| {
                Error::new(anyhow::anyhow!(
                    "timed out connecting to external cladefsd socket {} after {:?}",
                    socket.display(),
                    timeout
                ))
            })?
            .map_err(|err| {
                Error::new(anyhow::anyhow!(
                    "connecting to external cladefsd socket {}: {err}",
                    socket.display()
                ))
            })?;
        let mut health = HealthClient::new(channel.clone());
        let mut stream = tokio::time::timeout_at(
            deadline,
            health.watch(HealthCheckRequest { service: String::new() }),
        )
        .await
        .map_err(|_| {
            Error::new(anyhow::anyhow!(
                "timed out starting Health/Watch on external cladefsd socket {}",
                socket.display()
            ))
        })?
        .map_err(|status| {
            Error::new(anyhow::anyhow!(
                "Health/Watch on external cladefsd socket {}: {} ({})",
                socket.display(),
                status.code(),
                status.message()
            ))
        })?
        .into_inner();
        let first = tokio::time::timeout_at(deadline, stream.message())
            .await
            .map_err(|_| {
                Error::new(anyhow::anyhow!(
                    "timed out waiting for SERVING status on external cladefsd socket {}",
                    socket.display()
                ))
            })?
            .map_err(|status| {
                Error::new(anyhow::anyhow!(
                    "Health/Watch on external cladefsd socket {}: {} ({})",
                    socket.display(),
                    status.code(),
                    status.message()
                ))
            })?;
        match first {
            Some(resp) if resp.status == ServingStatus::Serving as i32 => {
                Ok((Self { channel }, ExternalHealthWatch { stream }))
            }
            Some(resp) => {
                let status = ServingStatus::try_from(resp.status)
                    .map_or_else(|_| format!("unknown({})", resp.status), |s| format!("{s:?}"));
                Err(Error::new(anyhow::anyhow!(
                    "external cladefsd at {} is not SERVING (status: {status})",
                    socket.display()
                )))
            }
            None => Err(Error::new(anyhow::anyhow!(
                "external cladefsd at {} closed Health/Watch stream before reporting SERVING",
                socket.display()
            ))),
        }
    }

    /// Asks the external `cladefsd` to bind and serve a per-VM cell-scoped Unix socket at `socket`
    /// via `Cladefsd.ServeVmCells`, returning once the socket is bound and listening.
    pub async fn serve_vm_cells(
        &self,
        cells: Vec<VmCellGrant>,
        socket: impl AsRef<Path>,
        uid: Option<u32>,
        gid: Option<u32>,
        peer_pid: Option<u32>,
    ) -> Result<ExternalVmSocketGuard, Errno> {
        let socket_path = socket.as_ref().to_path_buf();
        let socket = socket_path.to_str().ok_or(Errno::EINVAL)?.to_owned();
        let proto_cells = cells
            .into_iter()
            .map(|g| ProtoVmCellGrant {
                tenant: g.cell.tenant,
                cell: if g.version == 0 { g.cell.id } else { 0 },
                read_only: g.read_only,
                version: g.version,
                version_cell: if g.version == 0 { 0 } else { g.cell.id },
            })
            .collect();
        let (req_tx, req_rx) = mpsc::channel(1);
        // Fresh channel with capacity 1 and live receiver cannot fail to accept one item.
        if req_tx
            .send(ServeVmCellsRequest { cells: proto_cells, socket, uid, gid, peer_pid })
            .await
            .is_err()
        {
            return Err(Errno::EIO);
        }
        let mut client = control::client(self.channel.clone());
        let mut resp_stream = client
            .serve_vm_cells(ReceiverStream::new(req_rx))
            .await
            .map_err(status_errno)?
            .into_inner();
        match resp_stream.message().await.map_err(status_errno)? {
            Some(_) => {
                Ok(ExternalVmSocketGuard { socket: socket_path, req_tx: Some(req_tx), resp_stream })
            }
            None => Err(Errno::ECONNABORTED),
        }
    }

    /// Returns the logical capacity (in bytes) of the existing managed cell `cell`.
    pub async fn cell_capacity(&self, cell: CellId) -> Result<u64, Errno> {
        self.inspect_capacity(cell).await.map_err(|err| err.into_errno())
    }

    /// Like [Self::cell_capacity], retaining the RPC code and whether the daemon supplied errno.
    pub async fn inspect_capacity(&self, cell: CellId) -> Result<u64, ControlError> {
        let mut client = control::client(self.channel.clone());
        let resp = client
            .stat_cell(StatCellRequest { tenant: cell.tenant, cell: cell.id })
            .await?
            .into_inner();
        Ok(if resp.logical_capacity > 0 { resp.logical_capacity } else { resp.capacity })
    }

    /// Creates a host-local standalone ephemeral `Kind::Memory` cell of `capacity` bytes under
    /// `tenant` on the external `cladefsd`.
    pub async fn create_ephemeral_memory_cell(
        &self,
        tenant: u64,
        capacity: u64,
    ) -> Result<CellId, Errno> {
        let mut client = control::client(self.channel.clone());
        let resp = client
            .create_cell(CreateCellRequest {
                capacity,
                token: None,
                tenant,
                cell: 0,
                kind: CellKind::Memory as i32,
                fsync: 0,
                upload_interval_ms: None,
                ephemeral: true,
                force_drop_wal: false,
            })
            .await
            .map_err(status_errno)?
            .into_inner();
        Ok(CellId { tenant: resp.tenant, id: resp.cell })
    }

    /// Serves an existing managed `Kind::Memory` cell over Firecracker's `Mappings` Unix socket
    /// at `socket`, owned by `(uid, gid)`.
    pub async fn serve_memory(
        &self,
        cell: CellId,
        socket: impl AsRef<Path>,
        uid: u32,
        gid: u32,
    ) -> Result<(), Errno> {
        let socket = socket.as_ref().to_str().ok_or(Errno::EINVAL)?.to_owned();
        let mut client = control::client(self.channel.clone());
        client
            .serve_memory(ServeMemoryRequest {
                tenant: cell.tenant,
                cell: cell.id,
                socket,
                persist_deadline_ms: 0,
                uid: Some(uid),
                gid: Some(gid),
                connect_deadline_ms: EXTERNAL_SERVE_MEMORY_CONNECT_DEADLINE_MS,
                diff_files: Vec::new(),
            })
            .await
            .map_err(status_errno)?;
        Ok(())
    }

    /// Deletes the managed cell `cell` on the external `cladefsd`.
    pub async fn delete_cell(&self, cell: CellId) -> Result<(), Errno> {
        let mut client = control::client(self.channel.clone());
        client
            .delete_cell(DeleteCellRequest { tenant: cell.tenant, cell: cell.id })
            .await
            .map_err(status_errno)?;
        Ok(())
    }
}

/// Only the control RPC classification may cross into machine startup diagnostics.
/// The status message, details and other metadata may contain host-private information.
#[derive(Debug)]
pub struct ControlError {
    /// Original gRPC code.
    pub code: Code,
    /// Present only when the daemon supplied a numeric errno.
    pub errno: Option<Errno>,
}

impl From<tonic::Status> for ControlError {
    fn from(status: tonic::Status) -> Self {
        Self { code: status.code(), errno: control::errno(&status) }
    }
}

fn status_errno(status: tonic::Status) -> Errno {
    ControlError::from(status).into_errno()
}

impl ControlError {
    fn into_errno(self) -> Errno {
        self.errno.unwrap_or(match self.code {
            Code::InvalidArgument => Errno::EINVAL,
            Code::NotFound => Errno::ENOENT,
            Code::AlreadyExists => Errno::EEXIST,
            Code::PermissionDenied => Errno::EPERM,
            Code::ResourceExhausted => Errno::ENOSPC,
            Code::FailedPrecondition => Errno::EBUSY,
            Code::Unimplemented => Errno::ENOTSUP,
            Code::Unavailable | Code::Cancelled => Errno::ECONNABORTED,
            Code::DeadlineExceeded => Errno::ETIMEDOUT,
            _ => Errno::EIO,
        })
    }
}
