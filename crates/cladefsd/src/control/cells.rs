// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cell lifecycle, staging, import, fork, memory serving, version management, and VM cell serving
//! RPCs for the control API.

use super::disks_stats::disk_pool_of;
use super::proto::*;
use super::status::{
    bounded, bucket_status, cell_id, cell_status, errno, input_path, parse_cell_kind,
    parse_fsync_level, parse_import_filesystem, reply, resolve_fork_ephemeral, saying,
    stat_response, status,
};
use super::{Control, ServeVmCellsStream};
use crate::Daemon;
use crate::cells;
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
use crate::memory;
use crate::storage;
use bucket_cell::Bucket as _;
use bucket_cell::cell::Kind;
use cladefs_core::Errno;
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use tonic::{Request, Response, Status};

/// Maximum number of cell grants accepted in a single `ServeVmCells` request (bounds untrusted
/// input; machined attaches at most 1 root + 8 extra disks).
#[cfg(not(madsim))]
const MAX_VM_CELL_GRANTS: usize = 64;

/// cladefs: refuses to make a cell while the host's memory is full (`super::governor::full_on`,
/// board 5662): RESOURCE_EXHAUSTED (ENOMEM), so that the VM manager places its VM on another host,
/// rather than this host's VMs lose to it the pages their windows use. A cell made already opens.
fn room_for_a_cell(daemon: &Daemon) -> Result<(), Status> {
    match crate::governor::full_on(daemon) {
        true => Err(saying(
            Errno::ENOMEM,
            "the host's memory is full: the daemon makes no cell more".to_owned(),
        )),
        false => Ok(()),
    }
}

/// cladefs: checks the requested `fsync` level (doc-12, board 16717), resolving the storage format
/// gate against the target routed member bucket when taking an existing cell (`target = Some(id)`,
/// review 916 #5358).
async fn check_fsync_level(
    daemon: &Daemon,
    fsync: i32,
    target: Option<bucket_cell::layout::CellId>,
) -> Result<bucket_cell::layout::Fsync, Status> {
    let parsed = parse_fsync_level(fsync)?;
    if parsed == bucket_cell::layout::Fsync::Wal {
        if !daemon.has_wal() {
            return Err(saying(
                Errno::ENOTSUP,
                "FSYNC_LEVEL_WAL requires a durable managed disk".to_owned(),
            ));
        }
        check_wal_storage_gate(daemon, target, "FSYNC_LEVEL_WAL").await?;
    }
    Ok(parsed)
}

/// Fails fast with `FAILED_PRECONDITION` (`ENOTSUP`) when the target bucket's storage format gate
/// is below `STORAGE_WAL` (7), pointing the operator at `cladefsctl ratchet <URL>` (board 16717,
/// review 916 #5358).
async fn check_wal_storage_gate(
    daemon: &Daemon,
    target: Option<bucket_cell::layout::CellId>,
    what: &str,
) -> Result<(), Status> {
    let gated = match (target, daemon.bucket.get()) {
        (Some(cell), Some(bucket)) => match bucket.storage_for_once(cell).await {
            Ok(storage) => storage,
            // Defer transient bucket errors to `Shared::start`, which retries and enforces
            // `bucket.storage_for(cell)` before any `head::take` CAS.
            Err(_) => return Ok(()),
        },
        _ => daemon.host.bucket_host().ratchet().storage(),
    };
    let needed = bucket_cell::layout::STORAGE_WAL;
    if gated < needed {
        let url = cladefs_core::host_cell::host_bucket_url_on(&daemon.host)
            .filter(|u| !u.contains('@') && !u.contains('?'))
            .unwrap_or_else(|| "URL".to_owned());
        let message = format!(
            "bucket storage format gate is {gated}, POSIX WAL (FSYNC_LEVEL_WAL) requires storage \
             version {needed}; run `cladefsctl ratchet {url}` to raise it"
        );
        log::warn!("cladefsd: {what}: {message}");
        return Err(saying(Errno::ENOTSUP, message));
    }
    Ok(())
}

/// cladefs: how a VM's memory is served (`ServeMemory`): at `socket`, given to `owner`'s uid and
/// gid; its VM process connecting within `connect_deadline`, its persists taking
/// `persist_deadline` at most, or the memory backend's defaults of each.
#[cfg_attr(
    not(all(any(target_os = "linux", target_os = "macos"), not(madsim))),
    allow(dead_code, reason = "no VM's memory is served there")
)]
struct MemoryServed {
    socket: PathBuf,
    owner: (Option<u32>, Option<u32>),
    connect_deadline: Option<std::time::Duration>,
    persist_deadline: Option<std::time::Duration>,
    diff_files: Vec<PathBuf>,
    source: Option<(String, Vec<u8>)>,
}

/// Handle to an active `ServeMemory` listener/session started by [`Daemon::serve_memory_cell`].
/// Allows an embedder (such as `machined`) to cancel an unconnected listener via an owned atomic
/// signal (never connecting to or unlinking by pathname) and wait for the serving thread to drop
/// its open cell reference before deleting an ephemeral cell.
pub struct ServedMemory {
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    cancel: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    handle: Option<std::thread::JoinHandle<Result<(), crate::memory_backend::Error>>>,
}

impl Drop for ServedMemory {
    fn drop(&mut self) {
        // The caller may have disappeared while the daemon task was opening
        // the cell. Its unclaimed result must still interrupt accept. The
        // listener owns unlink and the embedded cell tracks its own close.
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        if self.handle.is_some() {
            self.cancel.store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

impl ServedMemory {
    /// Signals any still-pending `accept` on the original listener to cancel (leaving socket
    /// unlinking exclusively to the listener thread that created it), then joins the serving
    /// thread so the open cell reference is guaranteed dropped before deleting the cell.
    pub fn abort_and_join(&mut self) {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        {
            self.cancel.store(true, std::sync::atomic::Ordering::Release);
            if let Some(handle) = self.handle.take() {
                // Joining for teardown. A panicked worker has already stopped.
                let _ = handle.join();
            }
        }
    }

    /// Waits for the `ServeMemory` serving thread to finish (once the connected VM process has
    /// exited) so its open cell reference is guaranteed dropped before deleting the cell.
    pub fn join(&mut self) {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        if let Some(handle) = self.handle.take() {
            // Joining for teardown. A panicked worker has already stopped.
            let _ = handle.join();
        }
    }

    /// Waits for the `ServeMemory` serving thread to finish and returns its outcome so integration
    /// tests can assert clean shutdown with no backend errors or unexpected connection teardowns.
    #[cfg(all(
        any(test, feature = "testing"),
        any(target_os = "linux", target_os = "macos"),
        not(madsim)
    ))]
    pub fn join_result(&mut self) -> Result<(), String> {
        match self.handle.take() {
            Some(handle) => handle
                .join()
                .map_err(|_| "ServeMemory thread panicked".to_owned())?
                .map_err(|err| err.to_string()),
            None => Ok(()),
        }
    }
}

/// cladefs: serves the memory cell at `cell_dir`, `tenant`'s, as the memory of the VM process that
/// connects as `served` says (`ServeMemory`, board 14698): held as its writer, then listened for.
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
async fn serve_memory_handle(
    daemon: &Arc<Daemon>,
    tenant: u64,
    cell_dir: &Path,
    served: MemoryServed,
) -> Result<ServedMemory, Errno> {
    let mut limits = crate::memory_backend::Limits::default();
    if let Some(&configured) = daemon.disk_private_bytes.get() {
        limits.disk_private_bytes = configured;
        limits.disk_private_reclaim_on_pressure = configured > 0;
    }
    limits.connect = served.connect_deadline.unwrap_or(limits.connect);
    limits.persist = served.persist_deadline.unwrap_or(limits.persist);
    serve_memory_handle_with_limits(daemon, tenant, cell_dir, served, limits).await
}

#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
async fn serve_memory_handle_with_limits(
    daemon: &Arc<Daemon>,
    tenant: u64,
    cell_dir: &Path,
    served: MemoryServed,
    limits: crate::memory_backend::Limits,
) -> Result<ServedMemory, Errno> {
    let MemoryServed { socket, owner: (uid, gid), diff_files, .. } = served;
    let owner = match tenant {
        cladefs_core::host_cell::DEFAULT_TENANT => crate::server::default_tenant_on(daemon)?,
        _ => memory::tenant_on(daemon, tenant).ok_or(Errno::EPERM)?,
    };
    let arena = owner.memory_arena().clone();
    let embedded = crate::embedded::embed_at(daemon, cell_dir, arena).await?;
    if embedded.open_cell().kind() != Some(local_cell::Kind::Memory) {
        log::warn!(
            "cladefsd: ServeMemory refused non-Memory cell {} (kind {:?})",
            cell_dir.display(),
            embedded.open_cell().kind()
        );
        return Err(Errno::EINVAL);
    }
    let diffs = if diff_files.is_empty() {
        None
    } else {
        let target = embedded.clone();
        cells::blocking(move || crate::memory_backend::open_diff_files(&target, &diff_files))
            .await?
    };
    // Its owner and group alone connect, as to a tenant's socket.
    let listener = crate::bind_given(&socket, 0o660, uid, gid).map_err(|err| {
        log::warn!("cladefsd: listening for a VM's memory at {}: {err}", socket.display());
        err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
    })?;
    // It serves until the VM process goes, and says how that went.
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let listening = crate::memory_backend::Listening { listener, socket };
    let handle = crate::memory_backend::serve_from(
        listening,
        owner,
        embedded,
        limits,
        diffs,
        Some(Arc::clone(&cancel)),
        served.source,
    );
    Ok(ServedMemory { cancel, handle: Some(handle) })
}

#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
async fn serve_memory(
    daemon: &Arc<Daemon>,
    tenant: u64,
    cell_dir: &Path,
    served: MemoryServed,
) -> Result<ServeMemoryResponse, Errno> {
    // A successful RPC hands ownership to the remote VM. It connects
    // *after* this reply, so explicitly detach from the local drop guard.
    let mut listener = serve_memory_handle(daemon, tenant, cell_dir, served).await?;
    drop(listener.handle.take());
    Ok(ServeMemoryResponse {})
}

/// cladefs: no VM's memory is served outside Linux and macOS, nor in the simulation.
#[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
async fn serve_memory_handle(
    _: &Arc<Daemon>,
    _: u64,
    _: &std::path::Path,
    _: MemoryServed,
) -> Result<ServedMemory, Errno> {
    Err(Errno::ENOTSUP)
}

/// cladefs: no VM's memory is served outside Linux and macOS, nor in the simulation.
#[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
async fn serve_memory(
    _: &Arc<Daemon>,
    _: u64,
    _: &std::path::Path,
    _: MemoryServed,
) -> Result<ServeMemoryResponse, Errno> {
    Err(Errno::ENOTSUP)
}

/// Best-effort cleanup of a failed staging directory under `daemon`, carrying any pending owned
/// bucket retirement through to retry instead of erasing the sole local record (review 444 #2816).
async fn cleanup_staging(daemon: &Arc<Daemon>, staging: PathBuf) {
    cells::remove_upload_interval(daemon, &staging);
    cells::cleanup_staged_cell(daemon, &staging).await;
}

/// Picks a managed disk of `daemon`'s and allocates a fresh staging path inside
/// `<disk>/cells/<TENANT>`.
async fn stage_for(
    daemon: &Daemon,
    tenant: u64,
) -> Result<(Arc<crate::disks::ManagedDisk>, PathBuf), Status> {
    stage_for_cell(daemon, tenant, bucket_cell::layout::Fsync::Ordered).await
}

fn pick_for_fsync(
    daemon: &Daemon,
    fsync: bucket_cell::layout::Fsync,
) -> Result<Arc<crate::disks::ManagedDisk>, Status> {
    disk_pool_of(daemon)?
        .pick_matching(|disk| {
            fsync != bucket_cell::layout::Fsync::Wal || daemon.disk_wal(&disk.id).is_some()
        })
        .map_err(status)
}

/// Like [`stage_for`], choosing a managed disk for staging a new cell directory.
async fn stage_for_cell(
    daemon: &Daemon,
    tenant: u64,
    fsync: bucket_cell::layout::Fsync,
) -> Result<(Arc<crate::disks::ManagedDisk>, PathBuf), Status> {
    let disk = pick_for_fsync(daemon, fsync)?;
    let disk_for_stage = Arc::clone(&disk);
    let staging =
        cells::blocking(move || crate::disks::DiskPool::staging_path(&disk_for_stage, tenant))
            .await
            .map_err(status)?;
    Ok((disk, staging))
}

/// Atomically moves `staging` into `<disk>/cells/<TENANT>/<CELL>`, registering `made` in the
/// pool and migrating any per-cell upload interval and version source entries. Hands ownership of
/// `staging` to a daemon-owned detached task before acquiring the destination cell hold so caller
/// cancellation while awaiting the hold cleans up `staging`, and wraps publication, marker
/// finalization, and metadata relocation in `finish_to_end` so cancellation cannot release the
/// hold mid-publication (board 15967, review 515 #3300, review 524 #3371-#3373, review 528 #3400).
async fn commit_staged(
    daemon: &Arc<Daemon>,
    disk: Arc<crate::disks::ManagedDisk>,
    made: cladefs_core::CellId,
    staging: PathBuf,
) -> Result<PathBuf, Status> {
    let daemon_owned = Arc::clone(daemon);
    let work = async move {
        let pool = match disk_pool_of(&daemon_owned) {
            Ok(pool) => Arc::clone(pool),
            Err(err) => {
                cladefs_core::caller::finish_to_end(cleanup_staging(&daemon_owned, staging)).await;
                return Err(err);
            }
        };
        let expected_final_path = crate::disks::DiskPool::cell_path(&disk, made);
        let held = match cells::hold(&daemon_owned, &expected_final_path).await {
            Ok(held) => held,
            Err(errno) => {
                cladefs_core::caller::finish_to_end(cleanup_staging(&daemon_owned, staging)).await;
                return Err(status(errno));
            }
        };
        cladefs_core::caller::finish_to_end(async move {
            let _held = held;
            let staging_for_commit = staging.clone();
            match cells::blocking(move || Ok(pool.commit_staged(&disk, made, &staging_for_commit)))
                .await
                .map_err(status)?
            {
                Ok(final_path) => {
                    // Clear any `UNMADE` ownership marker carried through staging publication now
                    // that `final_path` is durably published (review 446 #2820).
                    let local = Arc::clone(daemon_owned.host.local());
                    let made_path = final_path.clone();
                    let finalized = cells::blocking(move || {
                        local_cell::made_host_on(&local, &made_path).map_err(|err| {
                            log::warn!(
                                "cladefsd: finalizing published cell at {}: {err:#}",
                                made_path.display()
                            );
                            Errno::EIO
                        })
                    })
                    .await;
                    // Relocate upload interval and version source unconditionally once
                    // `pool.commit_staged` has published `final_path`, even if `made_host_on`'s dir
                    // sync fails (review 524 #3372).
                    cells::move_upload_interval(&daemon_owned, &staging, &final_path);
                    cladefs_core::host_cell::move_version_source_on(
                        &daemon_owned.host,
                        made,
                        &staging,
                        &final_path,
                    );
                    finalized.map_err(status)?;
                    Ok(final_path)
                }
                Err(crate::disks::CommitStagedError::PublishedSyncFailed { final_path, errno }) => {
                    // The atomic rename already published `final_path` before parent-dir `sync_dir`
                    // failed: migrate the upload interval override and any recorded version source
                    // path directly without probing disk again (review 342 #2049, review 344 #2057,
                    // board 15967).
                    cells::move_upload_interval(&daemon_owned, &staging, &final_path);
                    cladefs_core::host_cell::move_version_source_on(
                        &daemon_owned.host,
                        made,
                        &staging,
                        &final_path,
                    );
                    Err(status(errno))
                }
                Err(crate::disks::CommitStagedError::NotPublished(errno)) => {
                    cleanup_staging(&daemon_owned, staging).await;
                    Err(status(errno))
                }
            }
        })
        .await
    };
    #[cfg(not(madsim))]
    let detached = cladefs_core::caller::detached_on(daemon.runtime().handle(), work);
    #[cfg(madsim)]
    let detached = cladefs_core::caller::detached(work);
    detached.await.unwrap_or_else(|unfinished| Err(Status::unavailable(unfinished.to_string())))
}

/// Imports an OCI image layout, tar archive, or host directory into a new managed `F_DISK`
/// `block_device::BlockDevice` cell formatted as ext4 or XFS.
async fn import_disk(
    daemon: &Arc<Daemon>,
    tenant: u64,
    capacity: u64,
    image: PathBuf,
    reference: Option<String>,
    options: cladefs_fs::import::DiskImportOptions,
) -> Result<(cladefs_core::CellId, Option<u64>), Status> {
    if options.ephemeral && options.make_version {
        return Err(status(Errno::EINVAL));
    }
    room_for_a_cell(daemon)?;
    let (disk, staging) = stage_for(daemon, tenant).await?;
    let (made, version) = match cells::import_disk(
        daemon,
        staging.clone(),
        capacity,
        image,
        reference,
        tenant,
        options,
    )
    .await
    {
        Ok(imported) => imported,
        Err(err) => {
            cleanup_staging(daemon, staging).await;
            return Err(cell_status(err));
        }
    };
    let _final_path = commit_staged(daemon, disk, made, staging).await?;
    Ok((made, version))
}

impl Daemon {
    /// Imports an OCI image layout, tar archive, host directory, or raw disk image into a new
    /// managed `F_DISK` `block_device::BlockDevice` cell formatted as `options.fs`.
    pub async fn import_disk(
        self: &Arc<Self>,
        tenant: u64,
        capacity: u64,
        image: PathBuf,
        reference: Option<String>,
        options: cladefs_fs::import::DiskImportOptions,
    ) -> anyhow::Result<(cladefs_core::CellId, Option<u64>)> {
        let daemon = Arc::clone(self);
        let work =
            async move { import_disk(&daemon, tenant, capacity, image, reference, options).await };
        #[cfg(not(madsim))]
        let detached = cladefs_core::caller::detached_on(self.runtime().handle(), work);
        #[cfg(madsim)]
        let detached = cladefs_core::caller::detached(work);
        detached
            .await
            .map_err(|unfinished| anyhow::anyhow!("importing a disk image: {unfinished}"))?
            .map_err(|status| anyhow::anyhow!("importing a disk image: {}", status.message()))
    }

    /// Returns the logical capacity (in bytes) of the existing managed cell `cell`: for
    /// initialized `Kind::Disk` cells, the persisted `BlockDevice` size rather than the CoW-padded
    /// `OpenCell` quota (`disk_cell_capacity`, board 15947).
    pub async fn cell_capacity(self: &Arc<Self>, cell: cladefs_core::CellId) -> Result<u64, Errno> {
        if cell.id == 0 {
            return Err(Errno::EINVAL);
        }
        let pool = self.disk_pool().ok_or(Errno::ENOTSUP)?;
        let cell_dir = cells::managed_cell_dir(pool, cell).await?;
        cells::logical_capacity(self, cell_dir).await
    }

    /// Creates a host-local standalone ephemeral `Kind::Memory` cell of `capacity` bytes under
    /// `tenant` on the daemon's managed disk pool (zero bucket uploads), preserving the exact
    /// underlying [`Errno`] on failure. Runs in a daemon-owned detached task so dropping the
    /// caller future at any await point cannot leak the staging directory (review 528 #3400).
    pub async fn create_ephemeral_memory_cell(
        self: &Arc<Self>,
        tenant: u64,
        capacity: u64,
    ) -> Result<cladefs_core::CellId, Errno> {
        let daemon = Arc::clone(self);
        let work = async move {
            room_for_a_cell(&daemon).map_err(|s| errno(&s).unwrap_or(Errno::ENOMEM))?;
            let (disk, staging) =
                stage_for(&daemon, tenant).await.map_err(|s| errno(&s).unwrap_or(Errno::EIO))?;
            let made = match cells::create(
                &daemon,
                staging.clone(),
                capacity,
                cladefs_core::CellId { tenant, id: 0 },
                (None, Kind::Memory, None, true),
            )
            .await
            {
                Ok(made) => made,
                Err(err) => {
                    cladefs_core::caller::finish_to_end(cleanup_staging(&daemon, staging)).await;
                    return Err(err.errno);
                }
            };
            commit_staged(&daemon, disk, made, staging)
                .await
                .map_err(|s| errno(&s).unwrap_or(Errno::EIO))?;
            Ok(made)
        };
        #[cfg(not(madsim))]
        let detached = cladefs_core::caller::detached_on(self.runtime().handle(), work);
        #[cfg(madsim)]
        let detached = cladefs_core::caller::detached(work);
        detached.await.map_err(|_| Errno::EIO)?
    }

    /// Serves an existing managed `Kind::Memory` cell over Firecracker's `Mappings` Unix socket
    /// at `socket`, accessible to `(uid, gid)`, returning a [`ServedMemory`] handle that lets the
    /// caller cancel an unconnected listener or wait for its open cell reference to drop before
    /// deleting an ephemeral cell.
    pub async fn serve_memory_cell(
        self: &Arc<Self>,
        cell: cladefs_core::CellId,
        socket: PathBuf,
        uid: u32,
        gid: u32,
    ) -> Result<ServedMemory, Errno> {
        if cell.id == 0 {
            return Err(Errno::EINVAL);
        }
        let pool = self.disk_pool().ok_or(Errno::ENOTSUP)?;
        let cell_dir = cells::managed_cell_dir(pool, cell).await?;
        let served = MemoryServed {
            socket,
            owner: (Some(uid), Some(gid)),
            connect_deadline: None,
            persist_deadline: None,
            diff_files: Vec::new(),
            source: None,
        };
        serve_memory_handle(self, cell.tenant, &cell_dir, served).await
    }

    /// Like [`Daemon::serve_memory_cell`], with explicit [`crate::memory_backend::Limits`] so
    /// integration tests can exercise specific `F_DISK` private-page reclaim budgets without
    /// mutating process-wide environment variables.
    #[cfg(all(
        any(test, feature = "testing"),
        any(target_os = "linux", target_os = "macos"),
        not(madsim)
    ))]
    pub async fn serve_memory_cell_with_limits(
        self: &Arc<Self>,
        cell: cladefs_core::CellId,
        socket: PathBuf,
        uid: u32,
        gid: u32,
        limits: crate::memory_backend::Limits,
    ) -> Result<ServedMemory, Errno> {
        if cell.id == 0 {
            return Err(Errno::EINVAL);
        }
        let pool = self.disk_pool().ok_or(Errno::ENOTSUP)?;
        let cell_dir = cells::managed_cell_dir(pool, cell).await?;
        let served = MemoryServed {
            socket,
            owner: (Some(uid), Some(gid)),
            connect_deadline: None,
            persist_deadline: None,
            diff_files: Vec::new(),
            source: None,
        };
        serve_memory_handle_with_limits(self, cell.tenant, &cell_dir, served, limits).await
    }

    /// Deletes the managed cell `cell` from this host (and its bucket if persistent).
    pub async fn delete_managed_cell(
        self: &Arc<Self>,
        cell: cladefs_core::CellId,
    ) -> Result<(), Errno> {
        if cell.id == 0 {
            return Err(Errno::EINVAL);
        }
        let pool = self.disk_pool().ok_or(Errno::ENOTSUP)?;
        let cell_dir = cells::managed_cell_dir(pool, cell).await?;
        self.remove_resolved_cell(cell, cell_dir, false).await.map_err(|err| err.errno)
    }

    async fn remove_resolved_cell(
        self: &Arc<Self>,
        id: cladefs_core::CellId,
        cell_dir: PathBuf,
        drop_only: bool,
    ) -> Result<(), cells::CellError> {
        let result = if drop_only {
            cells::drop_here_result(self, cell_dir).await
        } else {
            cells::delete_result(self, cell_dir).await
        };
        if result.local_removed
            && let Some(pool) = self.disk_pool()
        {
            pool.forget_cell(id);
        }
        match result.outcome {
            Ok(cladefs_core::host_cell::DeleteOutcome::Deleted) => Ok(()),
            Ok(cladefs_core::host_cell::DeleteOutcome::LocalRemovedMissingMetadata) => {
                Err(cells::CellError::from(Errno::ENOENT))
            }
            Err(err) => Err(err),
        }
    }
}

impl Control {
    pub(super) async fn listen_for_memory(
        &self,
        request: ServeMemoryRequest,
        source: Option<(String, Vec<u8>)>,
    ) -> Result<Response<ServeMemoryResponse>, Status> {
        let ServeMemoryRequest {
            tenant,
            cell,
            socket,
            persist_deadline_ms,
            uid,
            gid,
            connect_deadline_ms,
            diff_files,
        } = request;
        let socket = input_path(socket)?;
        let diff_files: Vec<PathBuf> =
            diff_files.into_iter().map(input_path).collect::<Result<_, _>>()?;
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let millis = |ms: u64| Some(ms).filter(|&ms| ms > 0).map(std::time::Duration::from_millis);
        let served = MemoryServed {
            socket,
            owner: (uid, gid),
            connect_deadline: millis(connect_deadline_ms),
            persist_deadline: millis(persist_deadline_ms),
            diff_files,
            source,
        };
        reply(serve_memory(&self.daemon, tenant, &cell_dir, served).await)
    }

    async fn remove_cell<R>(
        &self,
        tenant: u64,
        cell: u64,
        drop_only: bool,
        response: R,
    ) -> Result<Response<R>, Status> {
        let (id, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let done =
            self.daemon.remove_resolved_cell(id, cell_dir, drop_only).await.map(|()| response);
        reply(done)
    }

    pub(super) async fn create_cell_rpc(
        &self,
        request: Request<CreateCellRequest>,
    ) -> Result<Response<CreateCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::create_cell").await;
        let CreateCellRequest {
            capacity,
            token,
            tenant,
            cell,
            kind,
            fsync,
            upload_interval_ms,
            ephemeral,
            force_drop_wal,
        } = request.into_inner();
        if ephemeral
            && (cell != 0
                || token.is_some()
                || fsync != FsyncLevel::Ordered as i32
                || upload_interval_ms.is_some()
                || force_drop_wal)
        {
            return Err(status(Errno::EINVAL));
        }
        if force_drop_wal && cell == 0 {
            return Err(status(Errno::EINVAL));
        }
        let upload_interval =
            cells::parse_upload_interval_ms(upload_interval_ms).map_err(status)?;
        room_for_a_cell(&self.daemon)?;
        let wal_target = (cell != 0).then_some(bucket_cell::layout::CellId { tenant, id: cell });
        let fsync = check_fsync_level(&self.daemon, fsync, wal_target).await?;
        let kind = parse_cell_kind(kind, cell != 0)?;
        let pool = Arc::clone(self.disk_pool()?);
        if cell != 0 {
            let target_id = cladefs_core::CellId { tenant, id: cell };
            // Yield any background POSIX WAL startup drainer currently staging or opening
            // `target_id` so foreground `CreateCell` takes/opens it immediately without `EEXIST`
            // or waiting for cold uploads (board 17273).
            self.daemon.yield_wal_drainer(target_id).await;
            let _reserved = pool.reserve_cell(target_id).map_err(status)?;
            let existing = cells::find_managed_cell(&pool, target_id).await.map_err(status)?;
            if let Some(existing) = existing {
                // Serialize unmade classification and cleanup with concurrent `DropCell` /
                // `DeleteCell` on `existing`, and only remove explicitly marked unmade creations
                // (never `store.deleted` or an empty unmarked directory left by a failed final
                // `rmdir`, review 339 #2022/#2023). If a VM or another operation already holds
                // `existing` (`EBUSY`), treat it as a live duplicate and return `EEXIST`
                // (`open_cells_are_their_vms`, review 341 #2027).
                let _held = match cells::hold_cell_alone(&self.daemon, &existing).await {
                    Ok(held) => held,
                    Err(Errno::EBUSY) => return Err(status(Errno::EEXIST)),
                    Err(errno) => return Err(status(errno)),
                };
                let host = Arc::clone(&self.daemon.host);
                let existing_unmade = existing.clone();
                cells::blocking(move || {
                    cells::removed_if_unmade_marked_on(&host, &existing_unmade)
                })
                .await
                .map_err(status)?;
                if cells::entry_exists(&existing).await.map_err(status)? {
                    return Err(status(Errno::EEXIST));
                }
                pool.forget_cell(target_id);
            }
            // Stage explicit-ID creation before publishing the canonical `<TENANT>/<CELL>`
            // directory so a crash mid-creation never leaves an unmarked partial directory that
            // blocks retries with `EEXIST` (review 341 #2028). For `Kind::Disk`, atomically
            // publish the `UNMADE`-marked directory to `final_path` before opening so the taken
            // `OpenCell` stays parked in `daemon.table` (`Kept`) for zero-RTT `FUSE_LOOKUP` and
            // `FUSE_OPEN` adoption (board 16873).
            // A take without an explicit level inherits a WAL head. Only a mixed
            // pool needs this extra read to distinguish placement candidates.
            // The real take still checks the current head before its CAS.
            let placement = if fsync == bucket_cell::layout::Fsync::Ordered
                && self.daemon.has_wal()
                && pool.disks().iter().any(|disk| self.daemon.disk_wal(&disk.id).is_none())
            {
                let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?;
                cladefs_core::caller::until_gone(bucket_cell::head::get(
                    &*bucket,
                    bucket_cell::layout::CellId { tenant, id: cell },
                ))
                .await
                .ok_or_else(|| Status::cancelled("placement cancelled"))?
                .map_err(|err| bucket_status("reading the cell's placement requirements", err))?
                .and_then(|head| head.level)
                .unwrap_or(fsync)
            } else {
                fsync
            };
            let (disk, staging) = stage_for_cell(&self.daemon, tenant, placement).await?;
            #[cfg(not(madsim))]
            if kind == Kind::Disk {
                let final_path = crate::disks::DiskPool::cell_path(&disk, target_id);
                let hold = cells::hold(&self.daemon, &final_path).await.map_err(status)?;
                let (arena, shared_arena) =
                    crate::embedded::arena_pair_of(&self.daemon, tenant).map_err(status)?;
                let made = match cells::take_disk_cell_open(
                    &self.daemon,
                    &hold,
                    &staging,
                    &final_path,
                    capacity,
                    target_id,
                    (token, upload_interval),
                    fsync,
                    force_drop_wal,
                    arena,
                    shared_arena,
                )
                .await
                {
                    Ok(made) => made,
                    Err(err) => {
                        cleanup_staging(&self.daemon, staging).await;
                        return Err(cell_status(err));
                    }
                };
                pool.register_cell(made, final_path);
                drop(hold);
                return Ok(Response::new(CreateCellResponse {
                    tenant: made.tenant,
                    cell: made.id,
                }));
            }
            let made = match cells::create_with_wal(
                &self.daemon,
                staging.clone(),
                capacity,
                target_id,
                (token, kind, upload_interval, false),
                fsync,
                force_drop_wal,
            )
            .await
            {
                Ok(made) => made,
                Err(err) => {
                    cleanup_staging(&self.daemon, staging).await;
                    return Err(cell_status(err));
                }
            };
            commit_staged(&self.daemon, disk, made, staging).await?;
            return Ok(Response::new(CreateCellResponse { tenant: made.tenant, cell: made.id }));
        }
        if !ephemeral {
            // cladefs: a new cell, its ID its bucket's allocator's, made in its canonical
            // directory on the host, its head created behind (board 16305, doc-33 "Cells made off
            // the bucket path"): the call waits for no bucket at the Ordered level.
            let disk = pick_for_fsync(&self.daemon, fsync)?;
            let (path, minted) =
                cells::new_managed_cell(&self.daemon, &disk, tenant).await.map_err(status)?;
            let asked = (token, kind, upload_interval);
            let made = cells::create_minted_with_fsync(
                &self.daemon,
                path.clone(),
                capacity,
                minted,
                asked,
                fsync,
            )
            .await;
            let made = made.map_err(cell_status)?;
            pool.register_cell(made, path);
            return Ok(Response::new(CreateCellResponse { tenant: made.tenant, cell: made.id }));
        }
        let (disk, staging) = stage_for_cell(&self.daemon, tenant, fsync).await?;
        let made = match cells::create_with_wal(
            &self.daemon,
            staging.clone(),
            capacity,
            cladefs_core::CellId { tenant, id: 0 },
            (token, kind, upload_interval, ephemeral),
            fsync,
            false,
        )
        .await
        {
            Ok(made) => made,
            Err(err) => {
                cleanup_staging(&self.daemon, staging).await;
                return Err(cell_status(err));
            }
        };
        commit_staged(&self.daemon, disk, made, staging).await?;
        Ok(Response::new(CreateCellResponse { tenant: made.tenant, cell: made.id }))
    }

    pub(super) async fn import_image_rpc(
        &self,
        request: Request<ImportImageRequest>,
    ) -> Result<Response<ImportImageResponse>, Status> {
        let ImportImageRequest {
            capacity,
            image,
            reference,
            tenant,
            filesystem,
            make_version,
            ephemeral,
        } = request.into_inner();
        let image = input_path(image)?;
        let reference = Some(reference).filter(|reference| !reference.is_empty());
        let disk_fs = parse_import_filesystem(filesystem)?;
        let options =
            cladefs_fs::import::DiskImportOptions { fs: disk_fs, make_version, ephemeral };
        let (made, version) =
            import_disk(&self.daemon, tenant, capacity, image, reference, options).await?;
        Ok(Response::new(ImportImageResponse {
            tenant: made.tenant,
            cell: made.id,
            version: version.unwrap_or(0),
        }))
    }

    pub(super) async fn import_memory_rpc(
        &self,
        request: Request<ImportMemoryRequest>,
    ) -> Result<Response<ImportMemoryResponse>, Status> {
        let ImportMemoryRequest { file, tenant, make_version, ephemeral } = request.into_inner();
        let file = input_path(file)?;
        if ephemeral && make_version {
            return Err(status(Errno::EINVAL));
        }
        room_for_a_cell(&self.daemon)?;
        let (disk, staging) = stage_for(&self.daemon, tenant).await?;
        let (made, version) = match cells::import_memory(
            &self.daemon,
            staging.clone(),
            file,
            tenant,
            make_version,
            ephemeral,
        )
        .await
        {
            Ok(imported) => imported,
            Err(err) => {
                cleanup_staging(&self.daemon, staging).await;
                return Err(cell_status(err));
            }
        };
        let _final_path = commit_staged(&self.daemon, disk, made, staging).await?;
        Ok(Response::new(ImportMemoryResponse {
            tenant: made.tenant,
            cell: made.id,
            version: version.unwrap_or(0),
        }))
    }

    pub(super) async fn fork_cell_rpc(
        &self,
        request: Request<ForkCellRequest>,
    ) -> Result<Response<ForkCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::fork_cell").await;
        #[allow(deprecated)]
        let ForkCellRequest {
            version,
            tenant: of_tenant,
            cell,
            ephemeral,
            target_tenant,
            persistent,
            warm,
            token,
            capacity,
            fsync,
        } = request.into_inner();
        let of = cell_id(of_tenant, cell)?;
        let fsync = check_fsync_level(&self.daemon, fsync, None).await?;
        let is_ephemeral = resolve_fork_ephemeral(ephemeral, persistent)?;
        if is_ephemeral && fsync == bucket_cell::layout::Fsync::Wal {
            return Err(status(Errno::EINVAL));
        }
        room_for_a_cell(&self.daemon)?;
        if version == 0 && is_ephemeral {
            return Err(status(Errno::EINVAL));
        }
        // cladefs: no placement but its host's holds an ephemeral cell (board 16305).
        if is_ephemeral && token.is_some() {
            return Err(saying(
                Errno::ENOTSUP,
                "an ephemeral cell takes no placement token: its host's alone holds it".to_owned(),
            ));
        }
        // cladefs: sized in the same call: a persistent fork of a version's alone (board 16305).
        let capacity = capacity.unwrap_or(0);
        if capacity != 0 && (is_ephemeral || version == 0) {
            return Err(saying(
                Errno::EINVAL,
                "a capacity is given a persistent fork of a version alone".to_owned(),
            ));
        }
        let explicit_tenant = target_tenant.filter(|&t| t != 0);
        let dest_tenant = explicit_tenant.unwrap_or(of.tenant);
        let pool = Arc::clone(self.disk_pool()?);
        if version != 0 && is_ephemeral {
            let disk = pick_for_fsync(&self.daemon, fsync)?;
            let disk_dir = Arc::clone(&disk);
            let tenant_dir = cells::blocking(move || {
                crate::disks::DiskPool::ensure_tenant_dir(&disk_dir, dest_tenant)
            })
            .await
            .map_err(status)?;
            let (forked, final_path) = match cells::fork_ephemeral_of_version_in(
                &self.daemon,
                of,
                version,
                tenant_dir,
                explicit_tenant,
            )
            .await
            {
                Ok(forked) => forked,
                Err(err) => return Err(self.status_for_cell(of, err).await),
            };
            pool.register_cell(forked, final_path);
            if warm == Some(true) {
                // Speculative warming only. Demand reads report their own failures.
                let _ = cells::warm_version(&self.daemon, of, version, explicit_tenant).await;
            }
            return Ok(Response::new(ForkCellResponse { tenant: forked.tenant, cell: forked.id }));
        }
        if version != 0 {
            let disk = pick_for_fsync(&self.daemon, fsync)?;
            let of_version = (of, version, explicit_tenant);
            let into = (&disk, dest_tenant);
            let asked = (token, capacity);
            let forking =
                cells::fork_version_with_fsync(&self.daemon, of_version, into, asked, fsync);
            // Boxed (board 16216): it holds a cell's opening.
            let forked = Box::pin(forking).await;
            let (forked, path) = match forked {
                Ok(forked) => forked,
                Err(err) => return Err(self.status_for_cell(of, err).await),
            };
            pool.register_cell(forked, path);
            if warm == Some(true) {
                // Speculative warming only. Demand reads report their own failures.
                let _ = cells::warm_version(&self.daemon, of, version, explicit_tenant).await;
            }
            return Ok(Response::new(ForkCellResponse { tenant: forked.tenant, cell: forked.id }));
        }
        let disk = pick_for_fsync(&self.daemon, fsync)?;
        let (_, from_path) = self.resolve_cell(of.tenant, of.id).await?;
        let forking = cells::fork_live_with_fsync(
            &self.daemon,
            from_path,
            (&disk, dest_tenant),
            token,
            fsync,
        );
        // Boxed (board 16216): it holds a cell's opening.
        let forked = Box::pin(forking).await;
        let (forked, path) = match forked {
            Ok(forked) => forked,
            Err(err) => return Err(self.status_for_cell(of, err).await),
        };
        pool.register_cell(forked, path);
        Ok(Response::new(ForkCellResponse { tenant: forked.tenant, cell: forked.id }))
    }

    pub(super) async fn warm_version_rpc(
        &self,
        request: Request<WarmVersionRequest>,
    ) -> Result<Response<WarmVersionResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::warm_version").await;
        let WarmVersionRequest { tenant: of_tenant, cell, version, target_tenant } =
            request.into_inner();
        let of = cell_id(of_tenant, cell)?;
        if version == 0 {
            return Err(status(Errno::EINVAL));
        }
        let explicit_tenant = target_tenant.filter(|&t| t != 0);
        let scheduled = match cells::warm_version(&self.daemon, of, version, explicit_tenant).await
        {
            Ok(scheduled) => scheduled,
            Err(err) => return Err(self.status_for_cell(of, err).await),
        };
        Ok(Response::new(WarmVersionResponse { scheduled }))
    }

    pub(super) async fn serve_memory_rpc(
        &self,
        request: Request<ServeMemoryRequest>,
    ) -> Result<Response<ServeMemoryResponse>, Status> {
        self.listen_for_memory(request.into_inner(), None).await
    }

    pub(super) async fn delete_cell_rpc(
        &self,
        request: Request<DeleteCellRequest>,
    ) -> Result<Response<DeleteCellResponse>, Status> {
        let DeleteCellRequest { tenant, cell } = request.into_inner();
        self.remove_cell(tenant, cell, false, DeleteCellResponse {}).await
    }

    pub(super) async fn drop_cell_rpc(
        &self,
        request: Request<DropCellRequest>,
    ) -> Result<Response<DropCellResponse>, Status> {
        let DropCellRequest { tenant, cell } = request.into_inner();
        self.remove_cell(tenant, cell, true, DropCellResponse {}).await
    }

    pub(super) async fn resize_cell_rpc(
        &self,
        request: Request<ResizeCellRequest>,
    ) -> Result<Response<ResizeCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::resize_cell").await;
        let ResizeCellRequest { capacity, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::resize(&self.daemon, cell_dir, capacity).await.map(|()| ResizeCellResponse {}))
    }

    pub(super) async fn place_cell_rpc(
        &self,
        request: Request<PlaceCellRequest>,
    ) -> Result<Response<PlaceCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::place_cell").await;
        let PlaceCellRequest { token, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::place(&self.daemon, cell_dir, token).await.map(|()| PlaceCellResponse {}))
    }

    pub(super) async fn make_public_rpc(
        &self,
        request: Request<MakePublicRequest>,
    ) -> Result<Response<MakePublicResponse>, Status> {
        let MakePublicRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::make_public(&self.daemon, cell_dir).await.map(|()| MakePublicResponse {}))
    }

    pub(super) async fn make_version_rpc(
        &self,
        request: Request<MakeVersionRequest>,
    ) -> Result<Response<MakeVersionResponse>, Status> {
        let MakeVersionRequest { keep_last, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let keep_last = Some(keep_last).filter(|&keep| keep > 0);
        let made = cells::make_version(&self.daemon, cell_dir, keep_last).await;
        reply(made.map(|version| MakeVersionResponse { version }))
    }

    pub(super) async fn list_versions_rpc(
        &self,
        request: Request<ListVersionsRequest>,
    ) -> Result<Response<ListVersionsResponse>, Status> {
        let ListVersionsRequest { tenant, cell } = request.into_inner();
        let id = cell_id(tenant, cell)?;
        let found = cells::find_managed_cell(self.disk_pool()?, id).await.map_err(status)?;
        let versions = match found {
            Some(cell_dir) => cells::versions(&self.daemon, cell_dir).await.map_err(status)?,
            None => cells::bucket_versions(&self.daemon, id).await.map_err(cell_status)?,
        };
        let listed = ListVersionsResponse {
            versions: (versions.into_iter())
                .map(|cladefs_core::VersionInfo { id, uploaded, shared }| Version {
                    id,
                    uploaded,
                    shared,
                })
                .collect(),
        };
        bounded("ListVersions", listed, "drop versions (DropVersions)")
    }

    pub(super) async fn drop_versions_rpc(
        &self,
        request: Request<DropVersionsRequest>,
    ) -> Result<Response<DropVersionsResponse>, Status> {
        let DropVersionsRequest { versions, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let dropped =
            cells::drop_versions(&self.daemon, cell_dir, versions.into_iter().collect()).await;
        reply(dropped.map(|()| DropVersionsResponse {}))
    }

    pub(super) async fn share_version_rpc(
        &self,
        request: Request<ShareVersionRequest>,
    ) -> Result<Response<ShareVersionResponse>, Status> {
        let ShareVersionRequest { version, shared, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let shared = cells::share_version(&self.daemon, cell_dir, version, shared).await;
        reply(shared.map(|()| ShareVersionResponse {}))
    }

    pub(super) async fn sync_cell_rpc(
        &self,
        request: Request<SyncCellRequest>,
    ) -> Result<Response<SyncCellResponse>, Status> {
        let SyncCellRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::sync(&self.daemon, cell_dir).await.map(|()| SyncCellResponse {}))
    }

    pub(super) async fn stat_cell_rpc(
        &self,
        request: Request<StatCellRequest>,
    ) -> Result<Response<StatCellResponse>, Status> {
        let StatCellRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::stat(&self.daemon, cell_dir).await.map(stat_response))
    }

    pub(super) async fn get_cell_disk_usage_rpc(
        &self,
        request: Request<GetCellDiskUsageRequest>,
    ) -> Result<Response<GetCellDiskUsageResponse>, Status> {
        let GetCellDiskUsageRequest { tenant, cell } = request.into_inner();
        let (id, path) = self.resolve_cell(tenant, cell).await?;
        let daemon = Arc::clone(&self.daemon);
        reply(
            cells::blocking(move || {
                let host = daemon.host.local();
                let failed = |err: std::io::Error| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        Errno::ENOENT
                    } else {
                        cells::stat_failed(&path, err)
                    }
                };
                // sync host_fs: cells::blocking runs this check and the synchronous
                // footprint lookup together off the async worker.
                if !host_fs::symlink_metadata(&path).map_err(failed)?.file_type().is_dir()
                    || local_cell::deleting_host(&path).map_err(failed)?
                    || local_cell::unmade_host_on(host, &path).map_err(failed)?
                {
                    return Err(Errno::ENOENT);
                }
                let actual = local_cell::host_cell(&path).map_err(|err| {
                    log::warn!("cladefsd: reading cell {id} for disk usage: {err:#}");
                    Errno::EIO
                })?;
                if actual != id {
                    return Err(Errno::EIO);
                }
                let charged_bytes = local_cell::footprint::charged_on(host, &path, |key| {
                    daemon
                        .table
                        .try_hold(key)
                        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::WouldBlock))
                })
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        Errno::EBUSY
                    } else {
                        failed(err)
                    }
                })?;
                Ok(GetCellDiskUsageResponse { charged_bytes })
            })
            .await,
        )
    }

    pub(super) async fn list_cells_rpc(
        &self,
        _request: Request<ListCellsRequest>,
    ) -> Result<Response<ListCellsResponse>, Status> {
        let pool = self.daemon.disk_pool();
        let cells = cells::list(&self.daemon).map_err(status)?.into_iter().map(|(path, state)| {
            let disk_id = pool.and_then(|pool| pool.disk_id_for_path(&path)).unwrap_or_default();
            ListedCell {
                tenant: state.cell.tenant,
                cell: state.cell.id,
                disk_id,
                stat: Some(stat_response(state)),
            }
        });
        let listed = ListCellsResponse { stores: cells.collect() };
        bounded("ListCells", listed, "StatCell each cell instead")
    }

    #[cfg(not(madsim))]
    pub(super) async fn serve_vm_cells_rpc(
        &self,
        request: Request<tonic::Streaming<ServeVmCellsRequest>>,
    ) -> Result<Response<ServeVmCellsStream>, Status> {
        use std::path::Component;
        let mut inbound = request.into_inner();
        let Some(first) = inbound.message().await? else {
            return Err(status(Errno::EINVAL));
        };
        let ServeVmCellsRequest { cells, socket, uid, gid, peer_pid } = first;
        if cells.is_empty() || cells.len() > MAX_VM_CELL_GRANTS {
            return Err(status(Errno::EINVAL));
        }
        if peer_pid == Some(0) {
            return Err(status(Errno::EINVAL));
        }
        let socket_path = input_path(socket)?;
        if !socket_path.is_absolute()
            || socket_path.file_name().is_none()
            || socket_path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(status(Errno::EINVAL));
        }
        let mut grants = Vec::with_capacity(cells.len());
        for g in cells {
            // A version grant has no live cell ID. A daemon predating version
            // grants must reject it even when it ignores unknown protobuf fields.
            let id = match (g.cell, g.version_cell, g.version) {
                (live, 0, 0) => live,
                (0, source, version) if version != 0 => source,
                _ => return Err(status(Errno::EINVAL)),
            };
            grants.push(crate::VmCellGrant {
                cell: cladefs_core::CellId { tenant: g.tenant, id },
                read_only: g.read_only,
                version: g.version,
            });
        }
        let guard = self
            .daemon
            .serve_vm_socket_for_cells(grants, socket_path, uid, gid, peer_pid)
            .await
            .map_err(status)?;
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        // Channel has capacity 2 and `rx` is still alive, so sending the ready marker cannot fail.
        let _ = tx.send(Ok(ServeVmCellsResponse {})).await;
        let daemon = Arc::clone(&self.daemon);
        // Track cleanup BEFORE spawning so `drain_daemon`'s `cleanup_work.done()` cannot race
        // ahead of the keeper task waking up to stop the listener and unlink the socket.
        let cleanup = self.daemon.cleanup_work.track();
        self.daemon.runtime().spawn(async move {
            let _cleanup = cleanup;
            let mut draining = daemon.draining.subscribe();
            let extra_msg = tokio::select! {
                biased;
                _ = draining.wait_for(|d| *d) => false,
                msg = inbound.message() => matches!(msg, Ok(Some(_))),
                _ = tx.closed() => false,
            };
            // cladefs: outside the simulation (`#[cfg(not(madsim))]`): stop the real host Unix
            // socket listener and unlink the socket path off Tokio workers before response EOF.
            let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
            if extra_msg {
                // Best-effort protocol error if the caller is still listening on the response stream.
                let _ = tx.send(Err(status(Errno::EINVAL))).await;
            }
            drop(tx);
        });
        Ok(Response::new(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx))))
    }

    #[cfg(madsim)]
    pub(super) async fn serve_vm_cells_rpc(
        &self,
        _request: Request<tonic::Streaming<ServeVmCellsRequest>>,
    ) -> Result<Response<ServeVmCellsStream>, Status> {
        Err(status(Errno::ENOTSUP))
    }

    #[cfg(all(target_os = "linux", not(madsim)))]
    pub(super) async fn verify_disk_dax_rpc(
        &self,
        request: Request<VerifyDiskDaxRequest>,
    ) -> Result<Response<VerifyDiskDaxResponse>, Status> {
        let VerifyDiskDaxRequest { tenant, cell, allow_mismatch } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let report =
            cells::verify_disk_dax(&self.daemon, cell_dir, allow_mismatch).await.map_err(status)?;
        let samples = report
            .samples
            .into_iter()
            .map(|s| DaxMismatchSample {
                disk_offset: s.disk_offset,
                page_offset: s.page_offset,
                differing_bytes: s.differing_bytes,
                live_sample: s.live_sample,
                committed_sample: s.committed_sample,
            })
            .collect();
        Ok(Response::new(VerifyDiskDaxResponse {
            disk_size: report.disk_size,
            scanned_private_pages: report.scanned_private_pages,
            mismatched_pages: report.mismatched_pages,
            mismatched_bytes: report.mismatched_bytes,
            samples,
        }))
    }

    #[cfg(not(all(target_os = "linux", not(madsim))))]
    pub(super) async fn verify_disk_dax_rpc(
        &self,
        _request: Request<VerifyDiskDaxRequest>,
    ) -> Result<Response<VerifyDiskDaxResponse>, Status> {
        Err(status(Errno::ENOTSUP))
    }
}
