// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Ephemeral migration, promotion, host decommissioning, memory post-copy, and live cell handover
//! RPCs for the control API.

use super::Control;
use super::proto::*;
use super::status::{bounded, bucket_status, cell_id, errno, status};
use crate::cells;
use crate::storage;
use cladefs_core::Errno;
use tonic::{Request, Response, Status};

/// cladefs: the most references one `DecommissionHost` retires unless asked for another count
/// (board 8523): its batches' requests, references then index entries, in one call.
const DECOMMISSION_MOST: usize = 10_000;

impl Control {
    pub(super) async fn migrate_ephemeral_cell_rpc(
        &self,
        request: Request<MigrateEphemeralCellRequest>,
    ) -> Result<Response<MigrateEphemeralCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::migrate").await;
        let MigrateEphemeralCellRequest { peer, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let migration = crate::migration::migrate_on(&self.daemon, cell_dir, peer).await?;
        Ok(Response::new(MigrateEphemeralCellResponse { migration }))
    }

    pub(super) async fn hand_over_ephemeral_cell_rpc(
        &self,
        request: Request<HandOverEphemeralCellRequest>,
    ) -> Result<Response<HandOverEphemeralCellResponse>, Status> {
        let HandOverEphemeralCellRequest { tenant, cell } = request.into_inner();
        let (id, cell_dir) = self.resolve_migrating_cell(tenant, cell).await?;
        crate::migration::hand_over_on(&self.daemon, cell_dir).await?;
        if let Some(pool) = self.daemon.disk_pool() {
            pool.forget_cell(id);
        }
        Ok(Response::new(HandOverEphemeralCellResponse {}))
    }

    pub(super) async fn abort_ephemeral_migration_rpc(
        &self,
        request: Request<AbortEphemeralMigrationRequest>,
    ) -> Result<Response<AbortEphemeralMigrationResponse>, Status> {
        let AbortEphemeralMigrationRequest { tenant, cell } = request.into_inner();
        let (id, cell_dir) = self.resolve_migrating_cell(tenant, cell).await?;
        let done = crate::migration::abort_on(&self.daemon, cell_dir).await;
        if let Err(ref err) = done
            && errno(err) == Some(Errno::EEXIST)
            && let Some(pool) = self.daemon.disk_pool()
        {
            pool.forget_cell(id);
        }
        done.map(|()| Response::new(AbortEphemeralMigrationResponse {}))
    }

    pub(super) async fn wait_ephemeral_hand_over_rpc(
        &self,
        request: Request<WaitEphemeralHandOverRequest>,
    ) -> Result<Response<WaitEphemeralHandOverResponse>, Status> {
        let WaitEphemeralHandOverRequest { tenant, cell, migration } = request.into_inner();
        let id = cell_id(tenant, cell)?;
        let waited = crate::migration::wait_hand_over_on(&self.daemon, id, migration).await?;
        Ok(Response::new(WaitEphemeralHandOverResponse {
            migration: waited.migration,
            tenant: waited.cell.tenant,
            cell: waited.cell.id,
        }))
    }

    pub(super) async fn prepare_ephemeral_promotion_rpc(
        &self,
        request: Request<PrepareEphemeralPromotionRequest>,
    ) -> Result<Response<PrepareEphemeralPromotionResponse>, Status> {
        let PrepareEphemeralPromotionRequest { tenant, cell, token } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let promoted = crate::promote::prepare_on(&self.daemon, cell_dir, token).await?;
        Ok(Response::new(PrepareEphemeralPromotionResponse {
            tenant: promoted.tenant,
            cell: promoted.id,
        }))
    }

    pub(super) async fn promote_ephemeral_cell_rpc(
        &self,
        request: Request<PromoteEphemeralCellRequest>,
    ) -> Result<Response<PromoteEphemeralCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::promote").await;
        let PromoteEphemeralCellRequest { tenant, cell, token } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let promoted = crate::promote::promote_on(&self.daemon, cell_dir, token).await?;
        Ok(Response::new(PromoteEphemeralCellResponse {
            tenant: promoted.cell.tenant,
            cell: promoted.cell.id,
            segments_uploaded: promoted.segments_uploaded,
            extents_uploaded: promoted.extents_uploaded,
            bytes_uploaded: promoted.bytes_uploaded,
        }))
    }

    pub(super) async fn abort_ephemeral_promotion_rpc(
        &self,
        request: Request<AbortEphemeralPromotionRequest>,
    ) -> Result<Response<AbortEphemeralPromotionResponse>, Status> {
        let AbortEphemeralPromotionRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        crate::promote::abort_on(&self.daemon, cell_dir).await?;
        Ok(Response::new(AbortEphemeralPromotionResponse {}))
    }

    pub(super) async fn decommission_host_rpc(
        &self,
        request: Request<DecommissionHostRequest>,
    ) -> Result<Response<DecommissionHostResponse>, Status> {
        let DecommissionHostRequest { incarnation, most } = request.into_inner();
        let most = match most {
            0 => DECOMMISSION_MOST,
            most => usize::try_from(most).unwrap_or(usize::MAX),
        };
        let said = base32_id::Short(incarnation);
        let decommissioned = async {
            // cladefs: an incarnation no host makes (each makes an odd one, `ephemeral_host`), or
            // this daemon's own, whose live cells' references it would retire (board 8519): a
            // mistyped ID, refused before anything is written. Its directory not opened (ENOTSUP),
            // the daemon has no incarnation to be.
            let own = cladefs_core::ephemeral_host::host_on(&self.daemon.host)
                .is_ok_and(|host| host.incarnation() == incarnation);
            if incarnation % 2 == 0 || own {
                log::warn!(
                    "cladefsd: decommissioning host {said}: refused, no host's to decommission"
                );
                return Err(status(Errno::EINVAL));
            }
            let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?;
            let what = format!("decommissioning host {said}");
            bucket_cell::gates::check_writable_or_reread(&*bucket)
                .await
                .map_err(|err| bucket_status(&what, err))?;
            let buckets = cladefs_core::caller::until_gone(
                bucket_cell::lifecycle::ephemeral_buckets(&*bucket),
            )
            .await
            .ok_or_else(|| status(Errno::ECONNABORTED))?
            .map_err(|err| bucket_status(&what, err))?;
            let decommissioning =
                bucket_cell::lifecycle::decommission(&*bucket, &buckets, incarnation, most);
            let done = decommissioning.await.map_err(|err| bucket_status(&what, err))?;
            let bucket_cell::lifecycle::Decommissioned { retired, left } = done;
            bucket_cell::events::publish(
                &*bucket,
                bucket_cell::events::Publish::HostDecommissioned(incarnation),
            )
            .await
            .map_err(|err| bucket_status(&what, err))?;
            match retired + left {
                0 => log::warn!("cladefsd: decommissioning host {said}: no references of its"),
                _ => log::info!(
                    "cladefsd: decommissioning host {said}: retired {retired}, left {left}"
                ),
            }
            Ok::<_, Status>(DecommissionHostResponse { retired: retired as u64, left: left as u64 })
        };
        decommissioned.await.map(Response::new)
    }

    pub(super) async fn list_ephemeral_hosts_rpc(
        &self,
        _: Request<ListEphemeralHostsRequest>,
    ) -> Result<Response<ListEphemeralHostsResponse>, Status> {
        let listed = async {
            let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?;
            let what = "listing the ephemeral cells' hosts";
            let buckets = cladefs_core::caller::until_gone(
                bucket_cell::lifecycle::ephemeral_buckets(&*bucket),
            )
            .await
            .ok_or_else(|| status(Errno::ECONNABORTED))?
            .map_err(|err| bucket_status(what, err))?;
            let hosts = cladefs_core::caller::until_gone(bucket_cell::lifecycle::ephemeral_hosts(
                &*bucket, &buckets,
            ))
            .await
            .ok_or_else(|| status(Errno::ECONNABORTED))?;
            let hosts = hosts.map_err(|refused| bucket_status(what, refused.into()))?;
            let hosts = hosts.into_iter().map(|(incarnation, host)| EphemeralHost {
                incarnation,
                references: host.references as u64,
                decommissioned: host.decommissioned,
            });
            Ok::<_, Status>(ListEphemeralHostsResponse { hosts: hosts.collect() })
        };
        let listed = listed.await?;
        bounded("ListEphemeralHosts", listed, "decommission hosts gone for good")
    }

    pub(super) async fn start_memory_post_copy_rpc(
        &self,
        request: Request<StartMemoryPostCopyRequest>,
    ) -> Result<Response<StartMemoryPostCopyResponse>, Status> {
        #[cfg(all(target_os = "linux", not(madsim)))]
        {
            let req = request.into_inner();
            crate::peers::check_on(&self.daemon, &[]).map_err(status)?;
            let path = self.memory_key(req.tenant, req.cell).await?;
            let transfer = self.daemon.memory_backends.start_copy(&path).map_err(status)?;
            Ok(Response::new(StartMemoryPostCopyResponse { transfer }))
        }
        #[cfg(not(all(target_os = "linux", not(madsim))))]
        {
            drop(request);
            Err(status(Errno::ENOTSUP))
        }
    }

    pub(super) async fn serve_post_copy_memory_rpc(
        &self,
        request: Request<ServePostCopyMemoryRequest>,
    ) -> Result<Response<ServeMemoryResponse>, Status> {
        if !cfg!(all(target_os = "linux", not(madsim))) {
            return Err(status(Errno::ENOTSUP));
        }
        let req = request.into_inner();
        let target = req.target.ok_or_else(|| status(Errno::EINVAL))?;
        if !target.diff_files.is_empty() || req.transfer.len() != 32 {
            return Err(status(Errno::EINVAL));
        }
        crate::peers::check_on(&self.daemon, std::slice::from_ref(&req.peer)).map_err(status)?;
        self.listen_for_memory(target, Some((req.peer, req.transfer))).await
    }

    pub(super) async fn allow_cell_pre_copy_rpc(
        &self,
        request: Request<AllowCellPreCopyRequest>,
    ) -> Result<Response<AllowCellPreCopyResponse>, Status> {
        crate::migration::handover::allow(&self.daemon, request.into_inner().plan).await?;
        Ok(Response::new(AllowCellPreCopyResponse {}))
    }

    pub(super) async fn cancel_cell_pre_copy_rpc(
        &self,
        request: Request<CancelCellPreCopyRequest>,
    ) -> Result<Response<CancelCellPreCopyResponse>, Status> {
        crate::migration::handover::cancel(&self.daemon, request.into_inner().plan).await?;
        Ok(Response::new(CancelCellPreCopyResponse {}))
    }

    pub(super) async fn pre_copy_cell_handover_rpc(
        &self,
        request: Request<PreCopyCellHandoverRequest>,
    ) -> Result<Response<PreCopyCellHandoverResponse>, Status> {
        crate::migration::handover::pre_copy(&self.daemon, request.into_inner())
            .await
            .map(Response::new)
    }

    pub(super) async fn quiesce_cell_handover_rpc(
        &self,
        request: Request<QuiesceCellHandoverRequest>,
    ) -> Result<Response<QuiesceCellHandoverResponse>, Status> {
        let req = request.into_inner();
        let (_, path) = self.resolve_cell(req.tenant, req.cell).await?;
        let (committed, writer_epoch) =
            cells::quiesce_handover(&self.daemon, &path, req.source_token).await.map_err(status)?;
        Ok(Response::new(QuiesceCellHandoverResponse { committed, writer_epoch }))
    }

    pub(super) async fn start_cell_handover_rpc(
        &self,
        request: Request<StartCellHandoverRequest>,
    ) -> Result<Response<StartCellHandoverResponse>, Status> {
        let req = request.into_inner();
        let digests =
            crate::migration::handover::start(&self.daemon, req.plan, req.transfer).await?;
        Ok(Response::new(StartCellHandoverResponse { digests }))
    }

    pub(super) async fn receive_cell_handover_rpc(
        &self,
        request: Request<ReceiveCellHandoverRequest>,
    ) -> Result<Response<ReceiveCellHandoverResponse>, Status> {
        let req = request.into_inner();
        let (receipt, transferred_bytes, reused_bytes) =
            crate::migration::handover::receive(&self.daemon, req.plan, req.peer, req.digests)
                .await?;
        Ok(Response::new(ReceiveCellHandoverResponse { receipt, transferred_bytes, reused_bytes }))
    }

    pub(super) async fn abort_cell_handover_rpc(
        &self,
        request: Request<AbortCellHandoverRequest>,
    ) -> Result<Response<AbortCellHandoverResponse>, Status> {
        crate::migration::handover::abort(&self.daemon, request.into_inner().plan).await?;
        Ok(Response::new(AbortCellHandoverResponse {}))
    }

    pub(super) async fn finish_vm_migration_rpc(
        &self,
        request: Request<FinishVmMigrationRequest>,
    ) -> Result<Response<FinishVmMigrationResponse>, Status> {
        #[cfg(any(target_os = "linux", madsim))]
        {
            self.daemon.finish_vm_migration(request.into_inner()).await?;
            Ok(Response::new(FinishVmMigrationResponse {}))
        }
        #[cfg(not(any(target_os = "linux", madsim)))]
        {
            drop(request);
            Err(status(Errno::ENOTSUP))
        }
    }

    pub(super) async fn finish_host_migration_rpc(
        &self,
        request: Request<FinishHostMigrationRequest>,
    ) -> Result<Response<FinishHostMigrationResponse>, Status> {
        #[cfg(any(target_os = "linux", madsim))]
        {
            self.daemon.finish_host_migration(request.into_inner())?;
            Ok(Response::new(FinishHostMigrationResponse {}))
        }
        #[cfg(not(any(target_os = "linux", madsim)))]
        {
            drop(request);
            Err(status(Errno::ENOTSUP))
        }
    }

    pub(super) async fn wait_memory_post_copy_rpc(
        &self,
        request: Request<WaitMemoryPostCopyRequest>,
    ) -> Result<Response<WaitMemoryPostCopyResponse>, Status> {
        #[cfg(all(target_os = "linux", not(madsim)))]
        {
            let req = request.into_inner();
            let path = self.memory_key(req.tenant, req.cell).await?;
            let receiver = self
                .daemon
                .memory_backends
                .wait_copy(&path, &req.transfer)
                .await
                .map_err(status)?;
            Ok(Response::new(WaitMemoryPostCopyResponse { receiver }))
        }
        #[cfg(not(all(target_os = "linux", not(madsim))))]
        {
            drop(request);
            Err(status(Errno::ENOTSUP))
        }
    }

    pub(super) async fn end_memory_post_copy_rpc(
        &self,
        request: Request<EndMemoryPostCopyRequest>,
    ) -> Result<Response<EndMemoryPostCopyResponse>, Status> {
        #[cfg(all(target_os = "linux", not(madsim)))]
        {
            let req = request.into_inner();
            let path = self.memory_key(req.tenant, req.cell).await?;
            self.daemon.memory_backends.end_copy(&path, &req.transfer).map_err(status)?;
            Ok(Response::new(EndMemoryPostCopyResponse {}))
        }
        #[cfg(not(all(target_os = "linux", not(madsim))))]
        {
            drop(request);
            Err(status(Errno::ENOTSUP))
        }
    }
}
