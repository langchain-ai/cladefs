// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's control API (TASK-43.3): gRPC over a Unix socket, for the host's VM manager, which
//! launches the VMMs. Its calls and their errors are `proto/cladefs/cladefsd/v1/cladefsd.proto`'s.
//!
//! The cell operations it serves are futures ([`super::cells`], TASK-43.6): their waits, for
//! uploads, guests' answers, and cells to be let go, hold no thread, and their cells' I/O runs on
//! the runtime's blocking threads, so that many calls waiting, syncs while object storage is slow,
//! keep no other call waiting.

mod cells;
mod disks_stats;
mod exports;
mod migration;
mod status;
mod tenants_kms;
mod transport;

use crate::Daemon;
use crate::cells as daemon_cells;
use crate::grants::Grants;
use cladefs_core::Errno;
use proto::cladefsd_server::Cladefsd;
use proto::*;
use std::path::PathBuf;
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub use cells::ServedMemory;
pub use status::{ERRNO, errno, failed};
pub(crate) use status::{saying, status};
pub(super) use transport::Drained;
#[cfg(not(madsim))]
pub(super) use transport::Refusal;
#[cfg(not(madsim))]
pub(crate) use transport::routes;
#[cfg(madsim)]
pub(super) use transport::serve_control_on;
pub use transport::{channel, client, connect};
#[cfg(not(madsim))]
pub use transport::{serve_control, unix_channel};
#[cfg(not(madsim))]
pub(super) use transport::{serve_control_async, serve_control_on};

/// The API's messages and services, generated from its .proto.
#[allow(missing_docs)]
pub mod proto {
    pub use cladefs_proto::cladefsd_v1::*;
}

/// How many threads the calls' cells' I/O runs on at most: what waits holds none of them, so that
/// many calls waiting, for uploads or guests, leave them to the others' I/O.
pub const BLOCKING_THREADS: usize = 32;

/// cladefs: the most bytes an answer of the API is, encoded, as its .proto says (board 8581): the
/// daemon refuses to send a larger one ([`status::bounded`]), and its clients, this module's and
/// the Go one's, take one of this size, where gRPC's default, 4 MiB, failed `GetStats` at some
/// hundreds of VMs at the most (each VM process some 2 KiB of it, 40 KiB with a guest saying near
/// the most it may, as `GetStats` says). 64 MiB is some 30,000 VMs at what a guest says today,
/// 1,600 at the most each may say; past it, `GetStats` leaves out what its caller chooses. The
/// client holds an answer whole, once.
pub const MAX_MESSAGE_BYTES: usize = 64 << 20;

/// The API's calls, served from `daemon`'s cells, its managed disk pool, and its grants.
pub(super) struct Control {
    pub(super) daemon: Arc<Daemon>,
    pub(super) grants: Arc<Grants>,
}

impl Control {
    #[cfg(all(target_os = "linux", not(madsim)))]
    pub(super) async fn memory_key(&self, tenant: u64, cell: u64) -> Result<PathBuf, Status> {
        let (_, path) = self.resolve_cell(tenant, cell).await?;
        daemon_cells::blocking(move || Ok(daemon_cells::cell_dir_key(&path))).await.map_err(status)
    }

    /// Formats `errno` as a gRPC `Status`, preserving the missing bucket number when `ENOENT` came
    /// from an unrecorded routed bucket (board 14543).
    pub(super) async fn status_for_cell(
        &self,
        cell: cladefs_core::CellId,
        err: impl Into<daemon_cells::CellError>,
    ) -> Status {
        let err = err.into();
        if err.errno == Errno::ENOENT
            && let Some(bucket) = self.daemon.bucket.get()
            && let Err(bucket_cell::Error::NoBucket(number)) = bucket.check_bucket_for(cell).await
        {
            return saying(Errno::ENOENT, format!("cell {cell}: no bucket {number} is recorded"));
        }
        status::cell_status(err)
    }

    /// Returns the daemon's managed [`super::disks::DiskPool`], or `ENOTSUP` if unconfigured.
    pub(super) fn disk_pool(&self) -> Result<&Arc<crate::disks::DiskPool>, Status> {
        disks_stats::disk_pool_of(&self.daemon)
    }

    /// Resolves `(tenant, cell)` to its canonical local cell directory across the managed disk
    /// pool, returning `ENOENT` if no disk on this host holds it.
    pub(super) async fn resolve_cell(
        &self,
        tenant: u64,
        cell: u64,
    ) -> Result<(cladefs_core::CellId, PathBuf), Status> {
        let id = status::cell_id(tenant, cell)?;
        crate::migration::handover::finish_pending_install(&self.daemon, id)
            .await
            .map_err(status)?;
        let path = daemon_cells::managed_cell_dir(self.disk_pool()?, id).await.map_err(status)?;
        Ok((id, path))
    }

    /// Resolves `(tenant, cell)` for migration hand-over / abort.
    pub(super) async fn resolve_migrating_cell(
        &self,
        tenant: u64,
        cell: u64,
    ) -> Result<(cladefs_core::CellId, PathBuf), Status> {
        let id = status::cell_id(tenant, cell)?;
        if let Some(path) = crate::migration::outgoing_path(&self.daemon, id) {
            return Ok((id, path));
        }
        self.resolve_cell(tenant, cell).await
    }
}

/// Server-side response stream for `Cladefsd.ServeVmCells`.
pub(super) type ServeVmCellsStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = Result<ServeVmCellsResponse, Status>> + Send>>;

#[tonic::async_trait]
impl Cladefsd for Control {
    type ServeVmCellsStream = ServeVmCellsStream;

    async fn create_cell(
        &self,
        request: Request<CreateCellRequest>,
    ) -> Result<Response<CreateCellResponse>, Status> {
        self.create_cell_rpc(request).await
    }

    async fn import_image(
        &self,
        request: Request<ImportImageRequest>,
    ) -> Result<Response<ImportImageResponse>, Status> {
        self.import_image_rpc(request).await
    }

    async fn import_memory(
        &self,
        request: Request<ImportMemoryRequest>,
    ) -> Result<Response<ImportMemoryResponse>, Status> {
        self.import_memory_rpc(request).await
    }

    async fn fork_cell(
        &self,
        request: Request<ForkCellRequest>,
    ) -> Result<Response<ForkCellResponse>, Status> {
        self.fork_cell_rpc(request).await
    }

    async fn warm_version(
        &self,
        request: Request<WarmVersionRequest>,
    ) -> Result<Response<WarmVersionResponse>, Status> {
        self.warm_version_rpc(request).await
    }

    async fn migrate_ephemeral_cell(
        &self,
        request: Request<MigrateEphemeralCellRequest>,
    ) -> Result<Response<MigrateEphemeralCellResponse>, Status> {
        self.migrate_ephemeral_cell_rpc(request).await
    }

    async fn hand_over_ephemeral_cell(
        &self,
        request: Request<HandOverEphemeralCellRequest>,
    ) -> Result<Response<HandOverEphemeralCellResponse>, Status> {
        self.hand_over_ephemeral_cell_rpc(request).await
    }

    async fn abort_ephemeral_migration(
        &self,
        request: Request<AbortEphemeralMigrationRequest>,
    ) -> Result<Response<AbortEphemeralMigrationResponse>, Status> {
        self.abort_ephemeral_migration_rpc(request).await
    }

    async fn wait_ephemeral_hand_over(
        &self,
        request: Request<WaitEphemeralHandOverRequest>,
    ) -> Result<Response<WaitEphemeralHandOverResponse>, Status> {
        self.wait_ephemeral_hand_over_rpc(request).await
    }

    async fn prepare_ephemeral_promotion(
        &self,
        request: Request<PrepareEphemeralPromotionRequest>,
    ) -> Result<Response<PrepareEphemeralPromotionResponse>, Status> {
        self.prepare_ephemeral_promotion_rpc(request).await
    }

    async fn promote_ephemeral_cell(
        &self,
        request: Request<PromoteEphemeralCellRequest>,
    ) -> Result<Response<PromoteEphemeralCellResponse>, Status> {
        self.promote_ephemeral_cell_rpc(request).await
    }

    async fn abort_ephemeral_promotion(
        &self,
        request: Request<AbortEphemeralPromotionRequest>,
    ) -> Result<Response<AbortEphemeralPromotionResponse>, Status> {
        self.abort_ephemeral_promotion_rpc(request).await
    }

    async fn serve9p(
        &self,
        request: Request<Serve9pRequest>,
    ) -> Result<Response<Serve9pResponse>, Status> {
        self.serve9p_rpc(request).await
    }

    async fn stop9p(
        &self,
        request: Request<Stop9pRequest>,
    ) -> Result<Response<Stop9pResponse>, Status> {
        self.stop9p_rpc(request).await
    }

    async fn list9p_exports(
        &self,
        request: Request<List9pExportsRequest>,
    ) -> Result<Response<List9pExportsResponse>, Status> {
        self.list9p_exports_rpc(request).await
    }

    async fn serve_nfs(
        &self,
        request: Request<ServeNfsRequest>,
    ) -> Result<Response<ServeNfsResponse>, Status> {
        self.serve_nfs_rpc(request).await
    }

    async fn stop_nfs(
        &self,
        request: Request<StopNfsRequest>,
    ) -> Result<Response<StopNfsResponse>, Status> {
        self.stop_nfs_rpc(request).await
    }

    async fn list_nfs_exports(
        &self,
        request: Request<ListNfsExportsRequest>,
    ) -> Result<Response<ListNfsExportsResponse>, Status> {
        self.list_nfs_exports_rpc(request).await
    }

    async fn decommission_host(
        &self,
        request: Request<DecommissionHostRequest>,
    ) -> Result<Response<DecommissionHostResponse>, Status> {
        self.decommission_host_rpc(request).await
    }

    async fn list_ephemeral_hosts(
        &self,
        request: Request<ListEphemeralHostsRequest>,
    ) -> Result<Response<ListEphemeralHostsResponse>, Status> {
        self.list_ephemeral_hosts_rpc(request).await
    }

    async fn serve_memory(
        &self,
        request: Request<ServeMemoryRequest>,
    ) -> Result<Response<ServeMemoryResponse>, Status> {
        self.serve_memory_rpc(request).await
    }

    async fn start_memory_post_copy(
        &self,
        request: Request<StartMemoryPostCopyRequest>,
    ) -> Result<Response<StartMemoryPostCopyResponse>, Status> {
        self.start_memory_post_copy_rpc(request).await
    }

    async fn serve_post_copy_memory(
        &self,
        request: Request<ServePostCopyMemoryRequest>,
    ) -> Result<Response<ServeMemoryResponse>, Status> {
        self.serve_post_copy_memory_rpc(request).await
    }

    async fn allow_cell_pre_copy(
        &self,
        request: Request<AllowCellPreCopyRequest>,
    ) -> Result<Response<AllowCellPreCopyResponse>, Status> {
        self.allow_cell_pre_copy_rpc(request).await
    }

    async fn cancel_cell_pre_copy(
        &self,
        request: Request<CancelCellPreCopyRequest>,
    ) -> Result<Response<CancelCellPreCopyResponse>, Status> {
        self.cancel_cell_pre_copy_rpc(request).await
    }

    async fn pre_copy_cell_handover(
        &self,
        request: Request<PreCopyCellHandoverRequest>,
    ) -> Result<Response<PreCopyCellHandoverResponse>, Status> {
        self.pre_copy_cell_handover_rpc(request).await
    }

    async fn quiesce_cell_handover(
        &self,
        request: Request<QuiesceCellHandoverRequest>,
    ) -> Result<Response<QuiesceCellHandoverResponse>, Status> {
        self.quiesce_cell_handover_rpc(request).await
    }

    async fn start_cell_handover(
        &self,
        request: Request<StartCellHandoverRequest>,
    ) -> Result<Response<StartCellHandoverResponse>, Status> {
        self.start_cell_handover_rpc(request).await
    }

    async fn receive_cell_handover(
        &self,
        request: Request<ReceiveCellHandoverRequest>,
    ) -> Result<Response<ReceiveCellHandoverResponse>, Status> {
        self.receive_cell_handover_rpc(request).await
    }

    async fn abort_cell_handover(
        &self,
        request: Request<AbortCellHandoverRequest>,
    ) -> Result<Response<AbortCellHandoverResponse>, Status> {
        self.abort_cell_handover_rpc(request).await
    }

    async fn finish_vm_migration(
        &self,
        request: Request<FinishVmMigrationRequest>,
    ) -> Result<Response<FinishVmMigrationResponse>, Status> {
        self.finish_vm_migration_rpc(request).await
    }

    async fn finish_host_migration(
        &self,
        request: Request<FinishHostMigrationRequest>,
    ) -> Result<Response<FinishHostMigrationResponse>, Status> {
        self.finish_host_migration_rpc(request).await
    }

    async fn wait_memory_post_copy(
        &self,
        request: Request<WaitMemoryPostCopyRequest>,
    ) -> Result<Response<WaitMemoryPostCopyResponse>, Status> {
        self.wait_memory_post_copy_rpc(request).await
    }

    async fn end_memory_post_copy(
        &self,
        request: Request<EndMemoryPostCopyRequest>,
    ) -> Result<Response<EndMemoryPostCopyResponse>, Status> {
        self.end_memory_post_copy_rpc(request).await
    }

    async fn delete_cell(
        &self,
        request: Request<DeleteCellRequest>,
    ) -> Result<Response<DeleteCellResponse>, Status> {
        self.delete_cell_rpc(request).await
    }

    async fn drop_cell(
        &self,
        request: Request<DropCellRequest>,
    ) -> Result<Response<DropCellResponse>, Status> {
        self.drop_cell_rpc(request).await
    }

    async fn resize_cell(
        &self,
        request: Request<ResizeCellRequest>,
    ) -> Result<Response<ResizeCellResponse>, Status> {
        self.resize_cell_rpc(request).await
    }

    async fn place_cell(
        &self,
        request: Request<PlaceCellRequest>,
    ) -> Result<Response<PlaceCellResponse>, Status> {
        self.place_cell_rpc(request).await
    }

    async fn make_public(
        &self,
        request: Request<MakePublicRequest>,
    ) -> Result<Response<MakePublicResponse>, Status> {
        self.make_public_rpc(request).await
    }

    async fn make_version(
        &self,
        request: Request<MakeVersionRequest>,
    ) -> Result<Response<MakeVersionResponse>, Status> {
        self.make_version_rpc(request).await
    }

    async fn list_versions(
        &self,
        request: Request<ListVersionsRequest>,
    ) -> Result<Response<ListVersionsResponse>, Status> {
        self.list_versions_rpc(request).await
    }

    async fn drop_versions(
        &self,
        request: Request<DropVersionsRequest>,
    ) -> Result<Response<DropVersionsResponse>, Status> {
        self.drop_versions_rpc(request).await
    }

    async fn share_version(
        &self,
        request: Request<ShareVersionRequest>,
    ) -> Result<Response<ShareVersionResponse>, Status> {
        self.share_version_rpc(request).await
    }

    async fn sync_cell(
        &self,
        request: Request<SyncCellRequest>,
    ) -> Result<Response<SyncCellResponse>, Status> {
        self.sync_cell_rpc(request).await
    }

    async fn stat_cell(
        &self,
        request: Request<StatCellRequest>,
    ) -> Result<Response<StatCellResponse>, Status> {
        self.stat_cell_rpc(request).await
    }

    async fn get_cell_disk_usage(
        &self,
        request: Request<GetCellDiskUsageRequest>,
    ) -> Result<Response<GetCellDiskUsageResponse>, Status> {
        self.get_cell_disk_usage_rpc(request).await
    }

    async fn list_cells(
        &self,
        request: Request<ListCellsRequest>,
    ) -> Result<Response<ListCellsResponse>, Status> {
        self.list_cells_rpc(request).await
    }

    async fn get_counters(
        &self,
        request: Request<GetCountersRequest>,
    ) -> Result<Response<GetCountersResponse>, Status> {
        self.get_counters_rpc(request).await
    }

    async fn get_stats(
        &self,
        request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        self.get_stats_rpc(request).await
    }

    async fn grant(
        &self,
        request: Request<GrantRequest>,
    ) -> Result<Response<GrantResponse>, Status> {
        self.grant_rpc(request).await
    }

    async fn revoke(
        &self,
        request: Request<RevokeRequest>,
    ) -> Result<Response<RevokeResponse>, Status> {
        self.revoke_rpc(request).await
    }

    async fn set_memory_limit(
        &self,
        request: Request<SetMemoryLimitRequest>,
    ) -> Result<Response<SetMemoryLimitResponse>, Status> {
        self.set_memory_limit_rpc(request).await
    }

    async fn set_memory_weight(
        &self,
        request: Request<SetMemoryWeightRequest>,
    ) -> Result<Response<SetMemoryWeightResponse>, Status> {
        self.set_memory_weight_rpc(request).await
    }

    async fn set_tenant_in_flight(
        &self,
        request: Request<SetTenantInFlightRequest>,
    ) -> Result<Response<SetTenantInFlightResponse>, Status> {
        self.set_tenant_in_flight_rpc(request).await
    }

    async fn shrink_memory(
        &self,
        request: Request<ShrinkMemoryRequest>,
    ) -> Result<Response<ShrinkMemoryResponse>, Status> {
        self.shrink_memory_rpc(request).await
    }

    async fn set_disk_limit(
        &self,
        request: Request<SetDiskLimitRequest>,
    ) -> Result<Response<SetDiskLimitResponse>, Status> {
        self.set_disk_limit_rpc(request).await
    }

    async fn get_tenant_disk(
        &self,
        request: Request<GetTenantDiskRequest>,
    ) -> Result<Response<GetTenantDiskResponse>, Status> {
        self.get_tenant_disk_rpc(request).await
    }

    async fn set_disk_weight(
        &self,
        request: Request<SetDiskWeightRequest>,
    ) -> Result<Response<SetDiskWeightResponse>, Status> {
        self.set_disk_weight_rpc(request).await
    }

    async fn set_scoped_peers(
        &self,
        request: Request<SetScopedPeersRequest>,
    ) -> Result<Response<SetPeersResponse>, Status> {
        self.set_scoped_peers_rpc(request).await
    }

    async fn set_peers(
        &self,
        request: Request<SetPeersRequest>,
    ) -> Result<Response<SetPeersResponse>, Status> {
        self.set_peers_rpc(request).await
    }

    async fn shred_cell(
        &self,
        request: Request<ShredCellRequest>,
    ) -> Result<Response<ShredCellResponse>, Status> {
        self.shred_cell_rpc(request).await
    }

    async fn forget_tenant_keys(
        &self,
        request: Request<ForgetTenantKeysRequest>,
    ) -> Result<Response<ForgetTenantKeysResponse>, Status> {
        self.forget_tenant_keys_rpc(request).await
    }

    async fn shred_tenant(
        &self,
        request: Request<ShredTenantRequest>,
    ) -> Result<Response<ShredTenantResponse>, Status> {
        self.shred_tenant_rpc(request).await
    }

    async fn reload_kms(
        &self,
        request: Request<ReloadKmsRequest>,
    ) -> Result<Response<ReloadKmsResponse>, Status> {
        self.reload_kms_rpc(request).await
    }

    async fn list_disks(
        &self,
        request: Request<ListDisksRequest>,
    ) -> Result<Response<ListDisksResponse>, Status> {
        self.list_disks_rpc(request).await
    }

    async fn set_disk_governance(
        &self,
        request: Request<SetDiskGovernanceRequest>,
    ) -> Result<Response<SetDiskGovernanceResponse>, Status> {
        self.set_disk_governance_rpc(request).await
    }

    async fn serve_vm_cells(
        &self,
        request: Request<tonic::Streaming<ServeVmCellsRequest>>,
    ) -> Result<Response<Self::ServeVmCellsStream>, Status> {
        self.serve_vm_cells_rpc(request).await
    }

    async fn verify_disk_dax(
        &self,
        request: Request<VerifyDiskDaxRequest>,
    ) -> Result<Response<VerifyDiskDaxResponse>, Status> {
        self.verify_disk_dax_rpc(request).await
    }
}
