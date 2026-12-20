// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Managed disk pool inspection/governance and host counter/stats RPCs for the control API.

use super::Control;
use super::proto::*;
use super::status::{bounded, reply, saying, status};
use crate::Daemon;
use crate::cells;
use crate::storage;
use cladefs_core::Errno;
use std::sync::Arc;
use tonic::{Request, Response, Status};

/// The daemon's managed [`super::disks::DiskPool`], or `ENOTSUP` if unconfigured.
pub(super) fn disk_pool_of(daemon: &Daemon) -> Result<&Arc<crate::disks::DiskPool>, Status> {
    daemon.disk_pool().ok_or_else(|| {
        saying(
            Errno::ENOTSUP,
            "no managed disks configured (configure [[disks]] in TOML)".to_owned(),
        )
    })
}

/// cladefs: `stats`, as the API has it (TASK-111.4), the guests' histograms left out if
/// `leave_out_histograms`, and their stats if `leave_out_guests` (board 8581).
fn stats_response(
    daemon: &Daemon,
    stats: crate::stats::HostStats,
    (leave_out_histograms, leave_out_guests): (bool, bool),
) -> GetStatsResponse {
    let named = |pairs: &[(&str, u64)]| -> std::collections::HashMap<String, u64> {
        pairs.iter().map(|(name, value)| ((*name).to_owned(), *value)).collect()
    };
    let vms = stats.vms.into_iter().map(|vm| VmStats {
        connection: vm.connection,
        tenant: vm.cell.tenant,
        cell: vm.cell.id,
        build: vm.build.clone().unwrap_or_default(),
        counters: named(&vm.counters()),
        gauges: named(&vm.gauges()),
        window: vm.window().map_or_else(Default::default, |window| named(&window)),
        answered: vm.answered.is_some(),
        answer_ns: vm.answered.map_or(0, |took| took.as_nanos() as u64),
        guest: vm.guest.filter(|_| !leave_out_guests).map(|guest| GuestStats {
            build: guest.build.unwrap_or_default(),
            counters: guest.counters.into_iter().collect(),
            histograms: (guest.histograms.into_iter())
                .filter(|_| !leave_out_histograms)
                .map(|(name, buckets)| (name, Histogram { buckets }))
                .collect(),
        }),
    });
    let taken = stats.taken.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    GetStatsResponse {
        taken_unix_ns: taken.as_nanos() as u64,
        build: stats.build.to_owned(),
        counters: stats.counters.into_iter().collect(),
        gauges: named(&stats.gauges),
        vms: vms.collect(),
        // cladefs: its ephemeral cells' directory's incarnation (board 8521); none opened
        // (ENOTSUP), it keeps no ephemeral cells, which 0 says.
        incarnation: cladefs_core::ephemeral_host::host_on(&daemon.host)
            .map_or(0, |host| host.incarnation()),
        wal_id: daemon
            .peer_wal_incarnation()
            .map(bucket_cell::layout::format_wal_uuid)
            .unwrap_or_default(),
        wal_ids: daemon
            .peer_wal_incarnation()
            .into_iter()
            .map(bucket_cell::layout::format_wal_uuid)
            .collect(),
    }
}

impl Control {
    pub(super) async fn get_counters_rpc(
        &self,
        _request: Request<GetCountersRequest>,
    ) -> Result<Response<GetCountersResponse>, Status> {
        let cladefs_core::stats::Stats {
            maps,
            map_ns,
            faults,
            fault_ns,
            page_ins,
            page_in_bytes,
            fetched_bytes,
            reads,
            read_bytes,
            read_stored_bytes,
            prefetches,
            unpacks,
            // The VM processes' changes to their windows, as they told the daemon, which its
            // stats file and metrics report: not the API.
            stage_ops: _,
            stage_ns: _,
            commits,
            commit_ns,
            commit_store_ns,
            commit_wait_ns,
            segment_closes,
            segment_close_ns,
            // cladefs: the maps the daemon sent the VM processes' windows, which its stats file and
            // metrics report: not the API (TASK-108.1).
            stage_maps: _,
            stage_map_bytes: _,
            // And the VM processes' changes that took access away, as they told it (TASK-91.16).
            stage_overwrites: _,
            stage_leave_outs: _,
            // And the extent cache's trims (TASK-109.2).
            cache_trims: _,
            cache_trim_ns: _,
            // And the faults by kind (TASK-111.1).
            fault_refusals: _,
            fault_waits: _,
            // And the windows' runs of pages (TASK-131.1).
            stage_segments: _,
            // And the runs of private pages they made (TASK-164.10).
            stage_private_runs: _,
            stage_private_pages: _,
            stage_private_ns: _,
            vm_private_requests: _,
            vm_private_request_ns: _,
            // How well forks' boots were predicted, and what of it was read into memory ahead of
            // them, which its stats file and metrics report.
            predicted_units: _,
            predicted_read: _,
            predicted_unread: _,
            read_unpredicted: _,
            prefetch_page_ins: _,
        } = cladefs_core::stats::stats();
        use bucket_cell::object_bucket::{Request, Upload};
        let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?.stats();
        let object_storage = Some(ObjectStorageStats {
            requests: (Request::ALL.into_iter())
                .map(|request| (request.name().to_owned(), bucket.requests(request)))
                .collect(),
            uploaded_bytes: (Upload::ALL.into_iter())
                .map(|upload| (upload.name().to_owned(), bucket.uploaded(upload)))
                .collect(),
            downloaded_bytes: bucket.downloaded,
            failures: (Request::ALL.into_iter())
                .map(|request| (request.name().to_owned(), bucket.failures(request)))
                .collect(),
        });
        Ok(Response::new(GetCountersResponse {
            maps,
            map_ns,
            faults,
            fault_ns,
            page_ins,
            page_in_bytes,
            fetched_bytes,
            reads,
            read_bytes,
            read_stored_bytes,
            prefetches,
            unpacks,
            object_storage,
            commits,
            commit_ns,
            commit_store_ns,
            commit_wait_ns,
            segment_closes,
            segment_close_ns,
        }))
    }

    pub(super) async fn get_stats_rpc(
        &self,
        request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        let GetStatsRequest { wait_ms, leave_out_histograms, leave_out_guests, leave_out_vms } =
            request.into_inner();
        let wait = match wait_ms {
            0 => crate::stats::WAIT,
            ms => std::time::Duration::from_millis(ms.into()),
        };
        let stats = crate::stats::take_on(&self.daemon, wait, !leave_out_vms).await;
        let answer = stats_response(&self.daemon, stats, (leave_out_histograms, leave_out_guests));
        let smaller = match (leave_out_histograms, leave_out_guests, leave_out_vms) {
            (false, false, _) => "leave out the guests' histograms (leave_out_histograms)",
            (true, false, _) => "leave out the guests' stats (leave_out_guests)",
            (_, true, _) => "leave out the VM processes (leave_out_vms)",
        };
        bounded("GetStats", answer, smaller)
    }

    pub(super) async fn list_disks_rpc(
        &self,
        _request: Request<ListDisksRequest>,
    ) -> Result<Response<ListDisksResponse>, Status> {
        use bucket_cell::host_disk::{DiskHealthState, DiskPlacement};
        let pool = Arc::clone(self.disk_pool()?);
        let daemon = Arc::clone(&self.daemon);
        let disks = cells::blocking(move || {
            let mut out = Vec::with_capacity(pool.disks().len() + pool.degraded().len());
            for disk in pool.disks() {
                let hd = &disk.host_disk;
                let device = hd.dev().map_or_else(String::new, |dev| {
                    format!(
                        "{}:{}",
                        libc::major(dev as libc::dev_t),
                        libc::minor(dev as libc::dev_t)
                    )
                });
                // Sample failure on an offline/broken disk reports 0 size/free without failing the
                // whole ListDisks RPC.
                let (size_bytes, free_bytes) =
                    hd.sample().map_or((0, 0), |sample| (sample.size, sample.free));
                let state = match hd.health() {
                    DiskHealthState::Online => DiskHealthMode::DiskHealthOnline,
                    DiskHealthState::Suspect => DiskHealthMode::DiskHealthSuspect,
                    DiskHealthState::Offline => DiskHealthMode::DiskHealthOffline,
                    DiskHealthState::Returning => DiskHealthMode::DiskHealthReturning,
                } as i32;
                let placement = match disk.placement() {
                    DiskPlacement::ReadWrite => DiskPlacementMode::DiskPlacementReadWrite,
                    DiskPlacement::Drain => DiskPlacementMode::DiskPlacementDrain,
                    DiskPlacement::ReadOnly => DiskPlacementMode::DiskPlacementReadOnly,
                } as i32;
                let (wal_id, wal_used_bytes, wal_max_bytes) = (
                    daemon
                        .peer_wal_incarnation()
                        .map(bucket_cell::layout::format_wal_uuid)
                        .unwrap_or_default(),
                    hd.wal.get(),
                    0,
                );
                out.push(DiskInfo {
                    id: disk.id.clone(),
                    device,
                    state,
                    placement,
                    size_bytes,
                    free_bytes,
                    cap_bytes: disk.cap().unwrap_or(0),
                    headroom_bytes: hd.headroom(),
                    allowance_bytes: hd.allowance(),
                    cells_bytes: hd.cells.bytes(),
                    reserved_bytes: hd.cells.reserved() + hd.cells.pledged(),
                    cache_bytes: hd.cache.get(),
                    cache_cap_bytes: disk.cache_cap().unwrap_or(0),
                    spare_bytes: disk.spare(),
                    under_pressure: hd.under_pressure(),
                    dirty_budget_bytes: disk.dirty_budget().unwrap_or(0),
                    wal_id,
                    wal_used_bytes,
                    wal_max_bytes,
                });
            }
            for degraded in pool.degraded() {
                let placement = match degraded.policy.placement {
                    DiskPlacement::ReadWrite => DiskPlacementMode::DiskPlacementReadWrite,
                    DiskPlacement::Drain => DiskPlacementMode::DiskPlacementDrain,
                    DiskPlacement::ReadOnly => DiskPlacementMode::DiskPlacementReadOnly,
                } as i32;
                out.push(DiskInfo {
                    id: degraded.id.clone(),
                    device: String::new(),
                    state: DiskHealthMode::DiskHealthOffline as i32,
                    placement,
                    size_bytes: 0,
                    free_bytes: 0,
                    cap_bytes: degraded.policy.cap.unwrap_or(0),
                    headroom_bytes: 0,
                    allowance_bytes: 0,
                    cells_bytes: 0,
                    reserved_bytes: 0,
                    cache_bytes: 0,
                    cache_cap_bytes: degraded.policy.cache_cap.unwrap_or(0),
                    spare_bytes: 0,
                    under_pressure: false,
                    dirty_budget_bytes: degraded.policy.dirty_budget.unwrap_or(0),
                    wal_id: String::new(),
                    wal_used_bytes: 0,
                    wal_max_bytes: 0,
                });
            }
            Ok(out)
        })
        .await
        .map_err(status)?;
        bounded("ListDisks", ListDisksResponse { disks }, "fewer managed disks")
    }

    pub(super) async fn set_disk_governance_rpc(
        &self,
        request: Request<SetDiskGovernanceRequest>,
    ) -> Result<Response<SetDiskGovernanceResponse>, Status> {
        use bucket_cell::host_disk::{DiskHeadroom, DiskPlacement};
        let SetDiskGovernanceRequest {
            id,
            cap_bytes,
            clear_cap,
            cache_cap_bytes,
            clear_cache_cap,
            headroom_bytes,
            headroom_percent,
            clear_headroom,
            dirty_budget_bytes,
            clear_dirty_budget,
            placement,
        } = request.into_inner();
        if id.is_empty()
            || (cap_bytes.is_some() && clear_cap)
            || (cache_cap_bytes.is_some() && clear_cache_cap)
            || (headroom_bytes.is_some() && headroom_percent.is_some())
            || ((headroom_bytes.is_some() || headroom_percent.is_some()) && clear_headroom)
            || (dirty_budget_bytes.is_some() && clear_dirty_budget)
        {
            return Err(status(Errno::EINVAL));
        }
        let placement = match placement {
            None => None,
            Some(raw) => Some(match DiskPlacementMode::try_from(raw) {
                Ok(DiskPlacementMode::DiskPlacementReadWrite) => DiskPlacement::ReadWrite,
                Ok(DiskPlacementMode::DiskPlacementDrain) => DiskPlacement::Drain,
                Ok(DiskPlacementMode::DiskPlacementReadOnly) => DiskPlacement::ReadOnly,
                Err(_) => return Err(status(Errno::EINVAL)),
            }),
        };
        let headroom = if clear_headroom {
            Some(None)
        } else if let Some(bytes) = headroom_bytes {
            Some(Some(DiskHeadroom::Bytes(bytes)))
        } else {
            headroom_percent.map(|pct| Some(DiskHeadroom::Percent(u64::from(pct))))
        };
        let update = crate::disks::GovernanceUpdate {
            cap: if clear_cap { Some(None) } else { cap_bytes.map(Some) },
            cache_cap: if clear_cache_cap { Some(None) } else { cache_cap_bytes.map(Some) },
            headroom,
            dirty_budget: if clear_dirty_budget {
                Some(None)
            } else {
                dirty_budget_bytes.map(Some)
            },
            placement,
        };
        let pool = self.disk_pool()?;
        reply(pool.update_governance(&id, update).map(|()| SetDiskGovernanceResponse {}))
    }
}
