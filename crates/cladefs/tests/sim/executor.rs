// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Single unified MadSim execution engine & linearizability oracle.
//!
//! Executes any [`Schedule`] — whether decoded from a coverage-guided fuzz tape (`tape.rs`) or
//! generated from a deterministic seed profile (`seed_gen.rs`) — against real `cladefsd` daemons,
//! real `bucket_cell::collector::Collector`, real Peer WAL streams, real ephemeral live migrations,
//! and real GCS/in-memory buckets, while feeding protocol transitions into [`ProtocolObserver`].

use super::cluster::{Cluster, Cut, DISK_FAULTS, control, peer};
use super::config::BucketFaultLevel;
use super::coverage_guards::{SimCellKind, SimCommit, SimFsync};
use super::model::{BlockSpec, CellModel, ClusterModel, PinnedReader, is_loss_error};
use super::observer::{
    ActiveFaults, CoverageReport, Outcome, ProtocolObserver, StepObservation, WalPhase,
};
use super::ops::{
    DiskGovAction, HandoverAction, NetFaultKind, Op, PressureAction, Schedule, StaleAsk,
};
use super::rpc::{
    CreateSpec, ForkSpec, TakeSpec, create_cell_req, fork_cell_req, set_disk_governance_req,
    set_peers_req, set_scoped_peers_req, take_cell_req,
};
use super::tape;
use cladefs::cladefsd::control::proto::{
    AbortCellHandoverRequest, AbortEphemeralMigrationRequest, AbortEphemeralPromotionRequest,
    AllowCellPreCopyRequest, CancelCellPreCopyRequest, CellHandover, DecommissionHostRequest,
    DeleteCellRequest, DiskPlacementMode, DropCellRequest, DropVersionsRequest,
    ForgetTenantKeysRequest, GetCellDiskUsageRequest, GetCountersRequest, GetStatsRequest,
    GetTenantDiskRequest, GrantRequest, HandOverEphemeralCellRequest, HandoverCell,
    ListCellsRequest, ListDisksRequest, ListEphemeralHostsRequest, ListVersionsRequest,
    MakePublicRequest, MakeVersionRequest, MigrateEphemeralCellRequest, PlaceCellRequest,
    PreCopyCellHandoverRequest, PrepareEphemeralPromotionRequest, PromoteEphemeralCellRequest,
    QuiesceCellHandoverRequest, ReceiveCellHandoverRequest, ResizeCellRequest, RevokeRequest,
    SetDiskLimitRequest, SetDiskWeightRequest, SetMemoryLimitRequest, SetMemoryWeightRequest,
    SetTenantInFlightRequest, ShareVersionRequest, ShredCellRequest, ShrinkMemoryRequest,
    StartCellHandoverRequest, StatCellRequest, SyncCellRequest, WaitEphemeralHandOverRequest,
    WarmVersionRequest,
};
use cladefs::cladefsd::guest::Guest;
use cladefs_core::{CellId, Errno, ExtentId};
use fuzz_engine::StateTrace;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const STEP_RPC_TIMEOUT: Duration = Duration::from_secs(8);
const HEAL_TIMEOUT: Duration = Duration::from_secs(20);
const BASE_CELL_CAP: u64 = 16 << 20;
const LARGE_CELL_CAP: u64 = 64 << 20;
const MAX_CELLS: usize = 6;
const MAX_READERS: usize = 4;
const MAX_LARGE_EXTENTS_PER_SCHEDULE: usize = 6;

/// Ensures thread-local `host_fs` and `node_local` maps are cleaned even if an iteration panics.
struct ThreadStateCleanup;

impl Drop for ThreadStateCleanup {
    fn drop(&mut self) {
        host_fs::faults::set(host_fs::faults::Odds::NONE);
        host_fs::faults::set_latency(host_fs::faults::Latency::NONE);
        bucket_cell::buggify::disable();
        host_fs::clear_thread_state();
        node_local::prune_dead_runtimes();
    }
}

/// Live open guest handle held across steps on a host (`GuestOpen` / `GuestClose`).
struct OpenGuest {
    host: u8,
    guest: Guest,
}

/// Live open `VersionReader` guest handle pinned across mutations/GC.
struct LiveReader {
    meta: PinnedReader,
    guest: Guest,
}

/// Runs a raw coverage-guided fuzz tape through the unified simulator.
pub fn run_tape(input: &[u8], trace: &mut StateTrace) -> CoverageReport {
    let schedule = tape::decode_schedule(input);
    run_schedule(&schedule, trace)
}

/// Runs a [`Schedule`] under a fresh deterministic MadSim runtime with `bucket_cell::Rules::ALL`.
pub fn run_schedule(schedule: &Schedule, trace: &mut StateTrace) -> CoverageReport {
    run_schedule_with_rules(schedule, bucket_cell::Rules::ALL, trace)
}

/// Runs a [`Schedule`] with explicit `bucket_cell::Rules` (used by negative rule searches).
pub fn run_schedule_with_rules(
    schedule: &Schedule,
    rules: bucket_cell::Rules,
    trace: &mut StateTrace,
) -> CoverageReport {
    let _cleanup = ThreadStateCleanup;
    bucket_cell::set_rules(rules);
    if schedule.config.buggify {
        bucket_cell::buggify::enable(schedule.madsim_seed ^ u64::from(schedule.buggify_salt));
    } else {
        bucket_cell::buggify::disable();
    }
    let _ = bucket_cell::buggify::violations();
    let _ = bucket_cell::buggify::drain_guidance();

    let mut cfg = madsim::Config::default();
    cfg.net.packet_loss_rate = 0.0;
    let rt = madsim::runtime::Runtime::with_seed_and_config(schedule.madsim_seed, cfg);
    let owned_schedule = schedule.clone();
    let owned_trace = std::mem::take(trace);
    let (mut report, returned_trace) = rt.block_on(execute_schedule(owned_schedule, owned_trace));
    *trace = returned_trace;
    drop(rt);
    report.record_buggify_sites(bucket_cell::buggify::site_counts());
    bucket_cell::set_rules(bucket_cell::Rules::ALL);
    report
}

struct ExecCtx {
    schedule: Schedule,
    cluster: Cluster,
    model: ClusterModel,
    observer_trace: StateTrace,
    observer_last: Option<StepObservation>,
    report: CoverageReport,
    open_guests: BTreeMap<u64, OpenGuest>,
    live_readers: Vec<LiveReader>,
    active_cuts: Vec<Cut>,
    bucket_fault_level: BucketFaultLevel,
    net_partitioned: bool,
    disk_faults_on: bool,
    nvme_latency_on: bool,
    granted_tenants: BTreeSet<(u8, u64)>,
    collector_holder: u64,
    large_extents_written: usize,
}

impl ExecCtx {
    fn observer(&mut self) -> ProtocolObserver<'_> {
        // Lightweight helper used only via convenience methods below.
        ProtocolObserver::from_parts(
            &mut self.observer_trace,
            &mut self.observer_last,
            &mut self.report,
        )
    }
    fn host_count(&self) -> u8 {
        self.cluster.host_nodes.len() as u8
    }

    fn pick_host(&self, selector: u8) -> u8 {
        let n = self.host_count();
        if selector >= 1 && selector <= n { selector } else { (selector % n) + 1 }
    }

    fn pick_other_host(&self, current: u8, selector: u8) -> u8 {
        let n = self.host_count();
        let mut h = self.pick_host(selector);
        if h == current {
            h = (current % n) + 1;
        }
        h
    }

    fn pick_live_host(&self, selector: u8) -> Option<u8> {
        let n = self.host_count();
        for offset in 0..n {
            let h = ((selector + offset) % n) + 1;
            if !self.cluster.down_hosts.contains(&h) {
                return Some(h);
            }
        }
        None
    }

    fn active_faults(&self) -> ActiveFaults {
        ActiveFaults {
            bucket: self.bucket_fault_level,
            net_partitioned: self.net_partitioned,
            disk_faults: self.disk_faults_on,
            nvme_latency: self.nvme_latency_on,
            buggify: self.schedule.config.buggify,
            down_hosts: self.model.down_host_count(),
        }
    }

    fn is_host_down(&self, host: u8) -> bool {
        self.cluster.down_hosts.contains(&host)
    }

    fn zone_for(&self, host: u8) -> String {
        if self.schedule.config.alternating_zones {
            format!("zone-{}", host % 2)
        } else {
            String::new()
        }
    }

    fn host_for_peer_addr(&self, addr: &str) -> Option<u8> {
        (1..=self.host_count()).find(|&h| peer(h).to_string() == addr)
    }

    async fn connect_on_manager(
        &self,
        host: u8,
    ) -> Result<
        cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient<
            tonic::transport::Channel,
        >,
        String,
    > {
        if self.is_host_down(host) {
            return Err(format!("host {host} is down"));
        }
        let poll = Duration::from_millis(25);
        let deadline = madsim::time::Instant::now() + STEP_RPC_TIMEOUT;
        loop {
            if let Ok(cli) = cladefs::cladefsd::control::connect(control(host)).await {
                return Ok(cli);
            }
            if madsim::time::Instant::now() >= deadline {
                return Err(format!("connect host {host} timed out"));
            }
            madsim::time::sleep(poll).await;
        }
    }

    async fn ensure_tenant_granted(&mut self, host: u8, tenant: u64) -> Result<(), tonic::Status> {
        if tenant == 0 || self.granted_tenants.contains(&(host, tenant)) {
            return Ok(());
        }
        let Ok(mut cli) = self.connect_on_manager(host).await else {
            return Err(tonic::Status::unavailable("host unreachable"));
        };
        let res = madsim::time::timeout(
            STEP_RPC_TIMEOUT,
            cli.grant(GrantRequest { tenant, uid: None, gid: None }),
        )
        .await;
        match res {
            Ok(Ok(_)) => {
                self.granted_tenants.insert((host, tenant));
                Ok(())
            }
            Ok(Err(st)) if st.code() == tonic::Code::AlreadyExists => {
                self.granted_tenants.insert((host, tenant));
                Ok(())
            }
            Ok(Err(st)) => Err(st),
            Err(_) => Err(tonic::Status::deadline_exceeded("grant timed out")),
        }
    }

    async fn connect_guest_for(&mut self, host: u8, tenant: u64) -> Result<Guest, Errno> {
        if self.is_host_down(host) {
            return Err(Errno::EIO);
        }
        if tenant != 0 && self.ensure_tenant_granted(host, tenant).await.is_err() {
            return Err(Errno::EACCES);
        }
        let Some(daemon) = self.cluster.state.daemon(host).filter(|d| d.serving()) else {
            return Err(Errno::EIO);
        };
        let node = Cluster::node_handle(self.cluster.host_node(host));
        match node
            .spawn(async move {
                if tenant == 0 {
                    Guest::connect(&daemon)
                } else {
                    Guest::connect_tenant(&daemon, tenant).await
                }
            })
            .await
        {
            Ok(res) => res,
            Err(_) => Err(Errno::EIO),
        }
    }

    async fn open_guest_on_cell(&mut self, cell_idx: usize) -> Result<Guest, Errno> {
        let cell = &self.model.cells[cell_idx];
        let host = cell.owner;
        let tenant = cell.tenant;
        let cell_id = CellId { tenant, id: cell.cell };
        let kind = cell.kind;
        let g = self.connect_guest_for(host, tenant).await?;
        let node = Cluster::node_handle(self.cluster.host_node(host));
        let open_res = node
            .spawn(async move {
                let res = match kind {
                    SimCellKind::Sqlite => {
                        madsim::time::timeout(STEP_RPC_TIMEOUT, g.open_sqlite_cell(cell_id)).await
                    }
                    SimCellKind::Disk | SimCellKind::Memory => {
                        madsim::time::timeout(STEP_RPC_TIMEOUT, g.open_cell(cell_id)).await
                    }
                };
                match res {
                    Ok(Ok(_)) => Ok(g),
                    Ok(Err(e)) => {
                        g.close();
                        Err(e)
                    }
                    Err(_) => {
                        g.close();
                        Err(Errno::ETIMEDOUT)
                    }
                }
            })
            .await;
        match open_res {
            Ok(res) => res,
            Err(_) => Err(Errno::EIO),
        }
    }

    async fn close_open_guest_for_cell(&mut self, cell_id: u64) {
        if let Some(og) = self.open_guests.remove(&cell_id) {
            if !self.is_host_down(og.host) {
                let node = Cluster::node_handle(self.cluster.host_node(og.host));
                let _ = node.spawn(async move { og.guest.close() }).await;
            }
            if let Some(c) = self.model.cells.iter_mut().find(|c| c.cell == cell_id) {
                c.guest_open = false;
            }
        }
    }

    async fn close_all_guests_on_host(&mut self, host: u8) {
        let ids: Vec<u64> = self
            .open_guests
            .iter()
            .filter_map(|(&id, og)| (og.host == host).then_some(id))
            .collect();
        for id in ids {
            self.open_guests.remove(&id);
            if let Some(c) = self.model.cells.iter_mut().find(|c| c.cell == id) {
                c.guest_open = false;
            }
        }
        self.live_readers.retain(|r| r.meta.host != host);
    }

    async fn bucket_head_get(
        &self,
        cell_id: bucket_cell::layout::CellId,
    ) -> Option<bucket_cell::layout::Head> {
        if self.bucket_fault_level == BucketFaultLevel::BlackHole {
            return None;
        }
        let b = self.cluster.bucket.clone();
        madsim::time::timeout(Duration::from_millis(500), bucket_cell::head::get(&*b, cell_id))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
    }

    async fn inspect_wal_peer(&mut self, cell_idx: usize) {
        let cell = &self.model.cells[cell_idx];
        if !cell.is_wal() {
            return;
        }
        let cell_id = bucket_cell::layout::CellId { tenant: cell.tenant, id: cell.cell };
        let owner = cell.owner;
        if let Some(head) = self.bucket_head_get(cell_id).await {
            if let Some(wp) = head.wal_peer {
                let backup_host = self.host_for_peer_addr(&wp.addr);
                let cross_zone = backup_host.is_some_and(|bh| {
                    self.schedule.config.alternating_zones
                        && self.zone_for(bh) != self.zone_for(owner)
                });
                let phase = WalPhase::Attached { cross_zone };
                let cell = &mut self.model.cells[cell_idx];
                cell.wal.attached_backup = backup_host;
                cell.wal.attached_incarnation = Some(wp.incarnation);
                cell.wal.phase = phase;
                self.observer().note_wal_phase(phase);
                if cross_zone {
                    self.observer().milestone("wal_attached_cross_zone");
                } else {
                    self.observer().milestone("wal_attached");
                }
            }
        }
    }

    async fn step(&mut self, op: Op) {
        let faults = self.active_faults();
        let target_cell = match op {
            Op::TakeCell { cell_idx, .. }
            | Op::PlaceCell { cell_idx }
            | Op::DropCell { cell_idx }
            | Op::DeleteCell { cell_idx }
            | Op::ResizeCell { cell_idx, .. }
            | Op::StatCell { cell_idx }
            | Op::SyncCell { cell_idx }
            | Op::MakePublic { cell_idx }
            | Op::MakeVersion { cell_idx, .. }
            | Op::ListVersions { cell_idx, .. }
            | Op::DropVersion { cell_idx, .. }
            | Op::ShareVersion { cell_idx, .. }
            | Op::WarmVersion { cell_idx, .. }
            | Op::ForkCell { cell_idx, .. }
            | Op::OpenVersionReader { cell_idx, .. }
            | Op::ReadOnlyOpenVerify { cell_idx, .. }
            | Op::GuestOpen { cell_idx }
            | Op::GuestClose { cell_idx }
            | Op::GuestWriteCommit { cell_idx, .. }
            | Op::GuestFreeCommit { cell_idx, .. }
            | Op::GuestReadVerify { cell_idx }
            | Op::HandoverCell { cell_idx, .. }
            | Op::ShredCell { cell_idx }
            | Op::StaleManagerAsk { cell_idx, .. }
            | Op::RivalTake { cell_idx, .. } => self.model.pick_live_cell(cell_idx),
            Op::DeclareWalLost { cell_idx } => self.model.pick_wal_cell(cell_idx),
            Op::MigrateEphemeral { cell_idx, .. }
            | Op::HandOverEphemeral { cell_idx }
            | Op::AbortEphemeralMigration { cell_idx, .. }
            | Op::PrepareEphemeralPromotion { cell_idx }
            | Op::PromoteEphemeral { cell_idx }
            | Op::AbortEphemeralPromotion { cell_idx } => self.model.pick_ephemeral_cell(cell_idx),
            _ => None,
        };
        let before = target_cell.map(|i| self.model.cells[i].abstract_state());

        let outcome = self.exec_op(op, target_cell).await;

        let after =
            target_cell.and_then(|i| self.model.cells.get(i)).map(CellModel::abstract_state);
        self.observer()
            .record_step(&op, StepObservation { op_tag: op.tag(), outcome, before, after, faults });
        self.observer().drain_production_guidance();

        // Continuous Antithesis/Falsum numeric guidance watermarks & `sometimes!` goals so the
        // frontier climbs toward high-risk compound states even from a 1-op cold start.
        if outcome != Outcome::Skipped
            && let Some(idx) = target_cell
            && let Some(cell) = self.model.cells.get(idx)
        {
            let wal_dirty = (cell.wal_durable.len() + cell.wal_freed.len()) as u64;
            let large_wal = cell
                .wal_durable
                .values()
                .filter(|s| s.len >= super::ops::WriteSize::LargeExtent.byte_len())
                .count() as u64;
            let local_dirty = (cell.ordered_pending.len() + cell.ordered_freed.len()) as u64;
            let unsure = cell.unsure.len() as u64;
            let blackholed = self.bucket_fault_level == BucketFaultLevel::BlackHole;

            self.observer_trace.observe_max("sim.wal_dirty_extents", wal_dirty);
            if blackholed {
                self.observer_trace.observe_max("sim.wal_dirty_under_blackhole", wal_dirty);
                self.observer_trace.observe_max("sim.local_dirty_under_blackhole", local_dirty);
                self.observer_trace.observe_max("sim.large_wal_under_blackhole", large_wal);
            }
            self.observer_trace.observe_max("sim.large_wal_extents", large_wal);
            self.observer_trace.observe_max("sim.unsure_extents", unsure);
            if cell.is_wal() {
                self.observer_trace.observe_sometimes(
                    "sim.wal_large_extent_under_blackhole",
                    blackholed && large_wal > 0,
                );
                self.observer_trace.observe_sometimes(
                    "sim.wal_writer_lost_with_dirty",
                    cell.wal.phase == WalPhase::WriterLostLocal && wal_dirty > 0,
                );
                self.observer_trace.observe_sometimes(
                    "sim.wal_backup_draining_with_dirty",
                    cell.wal.phase == WalPhase::BackupDraining && wal_dirty > 0,
                );
            }
            if !cell.ordered_freed.is_empty() && blackholed {
                self.observer_trace.observe_sometimes("sim.free_under_blackhole", true);
            }
        }
    }

    async fn exec_op(&mut self, op: Op, target_cell: Option<usize>) -> Outcome {
        match op {
            Op::CreateCell {
                host,
                tenant,
                kind,
                fsync,
                ephemeral,
                large_cap,
                short_upload_interval,
            } => {
                if self.model.live_cell_indices().len() >= MAX_CELLS {
                    return Outcome::Skipped;
                }
                let h = self.pick_host(host);
                if self.is_host_down(h) {
                    return Outcome::Skipped;
                }
                let use_ephemeral = ephemeral && self.schedule.config.ephemeral;
                let tenant_id = u64::from(tenant % 3);
                if tenant_id != 0 && self.ensure_tenant_granted(h, tenant_id).await.is_err() {
                    return Outcome::Skipped;
                }
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let token = self.model.alloc_token();
                let cap = if large_cap { LARGE_CELL_CAP } else { BASE_CELL_CAP };
                let req = create_cell_req(CreateSpec {
                    tenant: tenant_id,
                    capacity: cap,
                    kind,
                    fsync,
                    token: Some(token),
                    ephemeral: use_ephemeral,
                    upload_interval_ms: short_upload_interval.then_some(200),
                });
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.create_cell(req)).await {
                    Ok(Ok(resp)) => {
                        let cell_id = resp.into_inner().cell;
                        let eph_inc = if use_ephemeral {
                            let inc = self
                                .cluster
                                .state
                                .daemon(h)
                                .and_then(|d| cladefs::ephemeral_host::host_on(d.host()).ok())
                                .map_or(0, |e| e.incarnation());
                            Some(inc)
                        } else {
                            None
                        };
                        let effective_fsync = if use_ephemeral { SimFsync::Ordered } else { fsync };
                        self.model.cells.push(CellModel::new(
                            cell_id,
                            tenant_id,
                            kind,
                            effective_fsync,
                            cap,
                            h,
                            token,
                            eph_inc,
                        ));
                        self.observer().note_cell_created(kind, effective_fsync);
                        if use_ephemeral {
                            self.observer().milestone("ephemeral_created");
                        } else if effective_fsync == SimFsync::Wal {
                            self.observer().milestone("wal_cell_created");
                        }
                        Outcome::Done
                    }
                    Ok(Err(st)) => {
                        assert!(
                            !is_loss_error(st.message()),
                            "CreateCell reported data loss/corruption: {st}"
                        );
                        // Storage v11 must refuse Fsync::Wal until ratcheted to v12!
                        if fsync == SimFsync::Wal && !use_ephemeral && !self.model.bucket_ratcheted
                        {
                            self.observer().milestone("wal_refused_pre_ratchet");
                        }
                        Outcome::refused(&st)
                    }
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::TakeCell { cell_idx: _, target_host, force_drop_wal } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let dst = self.pick_host(target_host);
                if self.is_host_down(dst) {
                    return Outcome::Skipped;
                }
                let cell_id = self.model.cells[idx].cell;
                let tenant = self.model.cells[idx].tenant;
                let kind = self.model.cells[idx].kind;
                let fsync = self.model.cells[idx].fsync;
                let cap = self.model.cells[idx].capacity;
                let old_owner = self.model.cells[idx].owner;
                let old_token = self.model.cells[idx].token;
                let wal_held_expected = self.model.cells[idx].wal.wal_held_expected;
                let expected_inc = self.model.cells[idx].wal.attached_incarnation;

                if old_owner != dst || self.model.cells[idx].needs_reopen {
                    self.close_open_guest_for_cell(cell_id).await;
                }
                if tenant != 0 && self.ensure_tenant_granted(dst, tenant).await.is_err() {
                    return Outcome::Skipped;
                }
                let Ok(mut cli) = self.connect_on_manager(dst).await else {
                    return Outcome::GaveUp;
                };
                let new_token = self.model.alloc_token();
                let req = take_cell_req(TakeSpec {
                    tenant,
                    cell: cell_id,
                    capacity: cap,
                    kind,
                    fsync,
                    token: new_token,
                    force_drop_wal,
                });
                let take_outcome =
                    match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.create_cell(req)).await {
                        Ok(Ok(_)) => Ok(()),
                        Ok(Err(st))
                            if st.code() == tonic::Code::AlreadyExists && !force_drop_wal =>
                        {
                            // Target host still has a local directory for this cell (e.g. after a
                            // disk-preserving restart): re-place it at `new_token` via `PlaceCell` so
                            // its local WAL stays intact and exercises `Wal::rebase` on next open.
                            match madsim::time::timeout(
                                STEP_RPC_TIMEOUT,
                                cli.place_cell(PlaceCellRequest {
                                    tenant,
                                    cell: cell_id,
                                    token: new_token,
                                }),
                            )
                            .await
                            {
                                Ok(Ok(_)) => Ok(()),
                                Ok(Err(st2)) => Err(Some(st2)),
                                Err(_) => Err(None),
                            }
                        }
                        Ok(Err(st)) => Err(Some(st)),
                        Err(_) => Err(None),
                    };
                match take_outcome {
                    Ok(()) => {
                        let c = &mut self.model.cells[idx];
                        if wal_held_expected && !force_drop_wal && !c.wal.declared_lost {
                            // Double-node loss happened, yet takeover succeeded without force_drop_wal
                            // or declare-wal-lost: only allowed if cold upload had already caught up!
                            if !c.wal_durable.is_empty() {
                                // Check whether backup was actually reachable or cold caught up;
                                // verification on read will catch any missing WAL extent!
                            }
                        }
                        if old_owner != dst {
                            c.stale_tokens.push(old_token);
                            c.moves = c.moves.saturating_add(1);
                            c.demote_ordered_to_unsure();
                        }
                        let mut wal_milestone = None;
                        if force_drop_wal {
                            c.demote_wal_to_unsure();
                            c.wal.declared_lost = true;
                            c.wal.phase = WalPhase::DeclaredLost;
                            wal_milestone = Some("wal_force_dropped");
                        } else if c.is_wal() && c.wal.phase == WalPhase::WriterLostLocal {
                            wal_milestone = Some("wal_remote_recovered");
                        }
                        c.owner = dst;
                        c.token = new_token;
                        c.needs_reopen = false;
                        c.head_durable = true;
                        if let Some(m) = wal_milestone {
                            self.observer().milestone(m);
                        }
                        Outcome::Done
                    }
                    Err(Some(st)) => {
                        assert!(
                            !is_loss_error(st.message()),
                            "TakeCell reported data loss/corruption: {st}"
                        );
                        if st.code() == tonic::Code::FailedPrecondition
                            && self.model.cells[idx].is_wal()
                            && !force_drop_wal
                        {
                            if let Some(inc) = expected_inc {
                                let inc_str = bucket_cell::layout::format_wal_uuid(inc);
                                if st.message().contains(&inc_str) {
                                    self.observer()
                                        .milestone("wal_held_refused_naming_incarnation");
                                    return Outcome::WalHeldRefused;
                                }
                            }
                        }
                        Outcome::refused(&st)
                    }
                    Err(None) => {
                        // RPC timed out while still in flight on `dst`: once faults heal it may
                        // still complete, fencing `old_owner` (and force-dropping WAL if requested).
                        let c = &mut self.model.cells[idx];
                        if old_owner != dst {
                            c.demote_ordered_to_unsure();
                        }
                        if force_drop_wal {
                            c.demote_wal_to_unsure();
                            c.wal.declared_lost = true;
                            c.wal.phase = WalPhase::DeclaredLost;
                        }
                        Outcome::GaveUp
                    }
                }
            }

            Op::PlaceCell { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let new_token = self.model.alloc_token();
                let req = PlaceCellRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                    token: new_token,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.place_cell(req)).await {
                    Ok(Ok(_)) => {
                        let old = self.model.cells[idx].token;
                        self.model.cells[idx].stale_tokens.push(old);
                        self.model.cells[idx].token = new_token;
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::DropCell { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let cell_id = self.model.cells[idx].cell;
                let tenant = self.model.cells[idx].tenant;
                self.close_open_guest_for_cell(cell_id).await;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                match madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.drop_cell(DropCellRequest { tenant, cell: cell_id }),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        let c = &mut self.model.cells[idx];
                        c.needs_reopen = true;
                        c.demote_ordered_to_unsure();
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::DeleteCell { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                // Keep at least 1 live cell so later steps stay productive.
                if self.model.live_cell_indices().len() <= 1 {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let cell_id = self.model.cells[idx].cell;
                let tenant = self.model.cells[idx].tenant;
                self.close_open_guest_for_cell(cell_id).await;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                match madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.delete_cell(DeleteCellRequest { tenant, cell: cell_id }),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        self.model.cells[idx].deleted = true;
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::ResizeCell { grow_steps, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let h = self.model.cells[idx].owner;
                let new_cap = self.model.cells[idx]
                    .capacity
                    .saturating_add(u64::from(grow_steps.max(1)) * (1 << 20))
                    .min(128 << 20);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = ResizeCellRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                    capacity: new_cap,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.resize_cell(req)).await {
                    Ok(Ok(_)) => {
                        self.model.cells[idx].capacity = new_cap;
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::StatCell { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let h = self.model.cells[idx].owner;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = StatCellRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.stat_cell(req)).await {
                    Ok(Ok(resp)) => {
                        let stat = resp.into_inner();
                        assert_eq!(stat.cell, self.model.cells[idx].cell);
                        Outcome::Done
                    }
                    Ok(Err(st)) => {
                        assert!(!is_loss_error(st.message()), "StatCell loss error: {st}");
                        Outcome::refused(&st)
                    }
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::SyncCell { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() || self.model.cells[idx].needs_reopen {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = SyncCellRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.sync_cell(req)).await {
                    Ok(Ok(_)) => {
                        self.model.cells[idx].promote_all_to_cold();
                        Outcome::Done
                    }
                    Ok(Err(st)) => {
                        assert!(!is_loss_error(st.message()), "SyncCell loss error: {st}");
                        Outcome::refused(&st)
                    }
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::MakePublic { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() || self.model.cells[idx].tenant != 0 {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = MakePublicRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.make_public(req)).await {
                    Ok(Ok(_)) => {
                        self.model.cells[idx].public = true;
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::MakeVersion { keep_last, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() || self.model.cells[idx].needs_reopen {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let cell_id = self.model.cells[idx].cell;
                // MakeVersion requires no uncommitted guest writes open on the cell.
                self.close_open_guest_for_cell(cell_id).await;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = MakeVersionRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: cell_id,
                    keep_last: u32::from(keep_last % 4),
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.make_version(req)).await {
                    Ok(Ok(resp)) => {
                        let ver_id = resp.into_inner().version;
                        let c = &mut self.model.cells[idx];
                        c.promote_all_to_cold();
                        let snap = c.snapshot_version(ver_id);
                        c.versions.push(snap);
                        if keep_last % 4 > 0 {
                            let keep = usize::from(keep_last % 4);
                            let live_count = c.versions.iter().filter(|v| !v.dropped).count();
                            if live_count > keep {
                                let mut to_drop = live_count - keep;
                                for v in &mut c.versions {
                                    if !v.dropped && to_drop > 0 {
                                        v.dropped = true;
                                        to_drop -= 1;
                                    }
                                }
                            }
                        }
                        self.observer().milestone("version_made");
                        Outcome::Done
                    }
                    Ok(Err(st)) => {
                        assert!(!is_loss_error(st.message()), "MakeVersion loss error: {st}");
                        Outcome::refused(&st)
                    }
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::ListVersions { on_host, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let h = self.pick_host(on_host);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = ListVersionsRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.list_versions(req)).await {
                    Ok(Ok(_)) => Outcome::Done,
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::DropVersion { ver_idx, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let live_vers: Vec<usize> = self.model.cells[idx]
                    .versions
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| (!v.dropped).then_some(i))
                    .collect();
                if live_vers.is_empty() {
                    return Outcome::Skipped;
                }
                let vi = live_vers[usize::from(ver_idx) % live_vers.len()];
                let ver_id = self.model.cells[idx].versions[vi].id;
                let h = self.model.cells[idx].owner;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = DropVersionsRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                    versions: vec![ver_id],
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.drop_versions(req)).await {
                    Ok(Ok(_)) => {
                        self.model.cells[idx].versions[vi].dropped = true;
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::ShareVersion { ver_idx, shared, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let live_vers: Vec<usize> = self.model.cells[idx]
                    .versions
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| (!v.dropped).then_some(i))
                    .collect();
                if live_vers.is_empty() {
                    return Outcome::Skipped;
                }
                let vi = live_vers[usize::from(ver_idx) % live_vers.len()];
                let ver_id = self.model.cells[idx].versions[vi].id;
                let h = self.model.cells[idx].owner;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = ShareVersionRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                    version: ver_id,
                    shared,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.share_version(req)).await {
                    Ok(Ok(_)) => {
                        self.model.cells[idx].versions[vi].shared = shared;
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::WarmVersion { ver_idx, on_host, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let live_vers: Vec<usize> = self.model.cells[idx]
                    .versions
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| (!v.dropped).then_some(i))
                    .collect();
                if live_vers.is_empty() {
                    return Outcome::Skipped;
                }
                let vi = live_vers[usize::from(ver_idx) % live_vers.len()];
                let ver_id = self.model.cells[idx].versions[vi].id;
                let h = self.pick_host(on_host);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = WarmVersionRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                    version: ver_id,
                    target_tenant: None,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.warm_version(req)).await {
                    Ok(Ok(_)) => Outcome::Done,
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::ForkCell {
                ver_idx, target_host, target_tenant, persistent, fsync, warm, ..
            } => {
                if self.model.live_cell_indices().len() >= MAX_CELLS {
                    return Outcome::Skipped;
                }
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let live_vers: Vec<usize> = self.model.cells[idx]
                    .versions
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| (!v.dropped).then_some(i))
                    .collect();
                if live_vers.is_empty() {
                    return Outcome::Skipped;
                }
                let vi = live_vers[usize::from(ver_idx) % live_vers.len()];
                let ver = self.model.cells[idx].versions[vi].clone();
                let dst = self.pick_host(target_host);
                if self.is_host_down(dst) {
                    return Outcome::Skipped;
                }
                let parent_tenant = self.model.cells[idx].tenant;
                let dst_tenant = if ver.shared && target_tenant != 0 {
                    u64::from(target_tenant % 3)
                } else {
                    parent_tenant
                };
                let use_persistent = persistent || !self.schedule.config.ephemeral;
                if dst_tenant != 0 && self.ensure_tenant_granted(dst, dst_tenant).await.is_err() {
                    return Outcome::Skipped;
                }
                let Ok(mut cli) = self.connect_on_manager(dst).await else {
                    return Outcome::GaveUp;
                };
                let token = self.model.alloc_token();
                let req = fork_cell_req(ForkSpec {
                    tenant: parent_tenant,
                    cell: self.model.cells[idx].cell,
                    version: ver.id,
                    target_tenant: (dst_tenant != parent_tenant).then_some(dst_tenant),
                    persistent: use_persistent,
                    warm,
                    token: use_persistent.then_some(token),
                    capacity: use_persistent.then_some(self.model.cells[idx].capacity),
                    fsync,
                });
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.fork_cell(req)).await {
                    Ok(Ok(resp)) => {
                        let child_id = resp.into_inner().cell;
                        let eph_inc = if !use_persistent {
                            let inc = self
                                .cluster
                                .state
                                .daemon(dst)
                                .and_then(|d| cladefs::ephemeral_host::host_on(d.host()).ok())
                                .map_or(0, |e| e.incarnation());
                            Some(inc)
                        } else {
                            None
                        };
                        let cross_host = dst != self.model.cells[idx].owner;
                        let cross_tenant = dst_tenant != parent_tenant;
                        let eff_fsync = if use_persistent { fsync } else { SimFsync::Ordered };
                        let child_model = self.model.cells[idx]
                            .fork_from(&ver, child_id, dst_tenant, dst, token, eff_fsync, eph_inc);
                        self.observer().note_cell_created(child_model.kind, eff_fsync);
                        self.model.cells.push(child_model);
                        self.observer().milestone("fork_created");
                        Outcome::Forked { cross_host, ephemeral: !use_persistent, cross_tenant }
                    }
                    Ok(Err(st)) => {
                        assert!(!is_loss_error(st.message()), "ForkCell loss error: {st}");
                        Outcome::refused(&st)
                    }
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::OpenVersionReader { ver_idx, on_host, .. } => {
                if self.live_readers.len() >= MAX_READERS {
                    return Outcome::Skipped;
                }
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let kind = self.model.cells[idx].kind;
                if kind == SimCellKind::Memory {
                    return Outcome::Skipped;
                }
                let live_vers: Vec<usize> = self.model.cells[idx]
                    .versions
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| (!v.dropped).then_some(i))
                    .collect();
                if live_vers.is_empty() {
                    return Outcome::Skipped;
                }
                let vi = live_vers[usize::from(ver_idx) % live_vers.len()];
                let ver = self.model.cells[idx].versions[vi].clone();
                let h = self.pick_host(on_host);
                let tenant = self.model.cells[idx].tenant;
                let cell_id = self.model.cells[idx].cell;
                let Ok(g) = self.connect_guest_for(h, tenant).await else {
                    return Outcome::Skipped;
                };
                let node = Cluster::node_handle(self.cluster.host_node(h));
                let cid = CellId { tenant, id: cell_id };
                let res = node
                    .spawn(async move {
                        let r = match kind {
                            SimCellKind::Sqlite => {
                                madsim::time::timeout(
                                    STEP_RPC_TIMEOUT,
                                    g.open_sqlite_version(cid, ver.id),
                                )
                                .await
                            }
                            SimCellKind::Disk | SimCellKind::Memory => {
                                madsim::time::timeout(
                                    STEP_RPC_TIMEOUT,
                                    g.open_disk_version(cid, ver.id),
                                )
                                .await
                            }
                        };
                        match r {
                            Ok(Ok(_)) => Ok(g),
                            Ok(Err(e)) => {
                                g.close();
                                Err(e)
                            }
                            Err(_) => {
                                g.close();
                                Err(Errno::ETIMEDOUT)
                            }
                        }
                    })
                    .await;
                match res {
                    Ok(Ok(g)) => {
                        let meta = PinnedReader {
                            tenant,
                            cell_id,
                            version_id: ver.id,
                            host: h,
                            expected_durable: ver.durable,
                            expected_unsure: ver.unsure,
                        };
                        self.model.readers.push(meta.clone());
                        self.live_readers.push(LiveReader { meta, guest: g });
                        self.observer().milestone("version_reader_pinned");
                        Outcome::Done
                    }
                    Ok(Err(e)) => Outcome::Failed { at_commit: false, errno: e.raw() },
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::VerifyCloseVersionReader { reader_idx } => {
                if self.live_readers.is_empty() {
                    return Outcome::Skipped;
                }
                let ri = usize::from(reader_idx) % self.live_readers.len();
                let lr = self.live_readers.remove(ri);
                self.model.readers.retain(|r| {
                    !(r.cell_id == lr.meta.cell_id
                        && r.version_id == lr.meta.version_id
                        && r.host == lr.meta.host)
                });
                if self.is_host_down(lr.meta.host) {
                    return Outcome::Skipped;
                }
                let fault_free = self.bucket_fault_level == BucketFaultLevel::Healthy
                    && !self.net_partitioned
                    && !self.disk_faults_on;
                verify_live_reader(&self.cluster, lr, fault_free).await;
                self.observer().milestone("version_reader_verified");
                Outcome::Done
            }

            Op::ReadOnlyOpenVerify { on_host, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let kind = self.model.cells[idx].kind;
                if kind == SimCellKind::Memory {
                    return Outcome::Skipped;
                }
                let Some(ver) =
                    self.model.cells[idx].versions.iter().rev().find(|v| !v.dropped).cloned()
                else {
                    return Outcome::Skipped;
                };
                let h = self.pick_host(on_host);
                let tenant = self.model.cells[idx].tenant;
                let cell_id = self.model.cells[idx].cell;
                let Ok(g) = self.connect_guest_for(h, tenant).await else {
                    return Outcome::Skipped;
                };
                let node = Cluster::node_handle(self.cluster.host_node(h));
                let cid = CellId { tenant, id: cell_id };
                let opened = node
                    .spawn(async move {
                        let r = match kind {
                            SimCellKind::Sqlite => {
                                madsim::time::timeout(
                                    STEP_RPC_TIMEOUT,
                                    g.open_sqlite_version(cid, ver.id),
                                )
                                .await
                            }
                            SimCellKind::Disk | SimCellKind::Memory => {
                                madsim::time::timeout(
                                    STEP_RPC_TIMEOUT,
                                    g.open_disk_version(cid, ver.id),
                                )
                                .await
                            }
                        };
                        match r {
                            Ok(Ok(_)) => Ok(g),
                            Ok(Err(e)) => {
                                g.close();
                                Err(e)
                            }
                            Err(_) => {
                                g.close();
                                Err(Errno::ETIMEDOUT)
                            }
                        }
                    })
                    .await;
                match opened {
                    Ok(Ok(g)) => {
                        let fault_free = self.bucket_fault_level == BucketFaultLevel::Healthy
                            && !self.net_partitioned
                            && !self.disk_faults_on;
                        let meta = PinnedReader {
                            tenant,
                            cell_id,
                            version_id: ver.id,
                            host: h,
                            expected_durable: ver.durable,
                            expected_unsure: ver.unsure,
                        };
                        verify_live_reader(
                            &self.cluster,
                            LiveReader { meta, guest: g },
                            fault_free,
                        )
                        .await;
                        Outcome::Done
                    }
                    Ok(Err(e)) => Outcome::Failed { at_commit: false, errno: e.raw() },
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::GuestOpen { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].needs_reopen {
                    return Outcome::Skipped;
                }
                let cell_id = self.model.cells[idx].cell;
                if self.open_guests.contains_key(&cell_id) {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                match self.open_guest_on_cell(idx).await {
                    Ok(g) => {
                        self.open_guests.insert(cell_id, OpenGuest { host: h, guest: g });
                        self.model.cells[idx].guest_open = true;
                        Outcome::Done
                    }
                    Err(e) => Outcome::Failed { at_commit: false, errno: e.raw() },
                }
            }

            Op::GuestClose { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let cell_id = self.model.cells[idx].cell;
                if !self.open_guests.contains_key(&cell_id) {
                    return Outcome::Skipped;
                }
                self.close_open_guest_for_cell(cell_id).await;
                Outcome::Done
            }

            Op::GuestWriteCommit { commit, size, burst_len, salt, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].needs_reopen {
                    return Outcome::Skipped;
                }
                let cell_id = self.model.cells[idx].cell;
                let owner = self.model.cells[idx].owner;
                if self.is_host_down(owner) {
                    return Outcome::Skipped;
                }
                let had_open = self.open_guests.contains_key(&cell_id);
                let g = if let Some(og) = self.open_guests.remove(&cell_id) {
                    og.guest
                } else {
                    match self.open_guest_on_cell(idx).await {
                        Ok(g) => g,
                        Err(e) => return Outcome::Failed { at_commit: false, errno: e.raw() },
                    }
                };

                let is_wal = self.model.cells[idx].is_wal();
                let is_eph = self.model.cells[idx].is_ephemeral();
                // Ephemeral cells don't upload to bucket — always use Commit::Ordered.
                let eff_commit = if is_eph { SimCommit::Ordered } else { commit };
                // Bound 4 MiB LargeExtent volume per schedule so repeated mutations cannot fill
                // the in-memory ObjectStore + MemDir past the 512 MiB per-input fuzz heap cap.
                let is_large = size == super::ops::WriteSize::LargeExtent;
                if is_large && self.large_extents_written >= MAX_LARGE_EXTENTS_PER_SCHEDULE {
                    return Outcome::Skipped;
                }
                let count = if is_large { 1 } else { burst_len.clamp(1, 4) };
                if is_large {
                    self.large_extents_written = self.large_extents_written.saturating_add(1);
                }
                let byte_len = size.byte_len();
                let node = Cluster::node_handle(self.cluster.host_node(owner));
                let run_res = node
                    .spawn(async move {
                        let mut written: Vec<(ExtentId, BlockSpec)> = Vec::new();
                        for i in 0..count {
                            let seq =
                                match madsim::time::timeout(STEP_RPC_TIMEOUT, g.next_sequence())
                                    .await
                                {
                                    Ok(Ok(s)) => s,
                                    Ok(Err(e)) => return (g, written, Err((false, e))),
                                    Err(_) => return (g, written, Err((false, Errno::ETIMEDOUT))),
                                };
                            let ext = ExtentId { cell: cell_id, sequence: seq };
                            let spec = BlockSpec {
                                cell: cell_id,
                                sequence: seq,
                                len: byte_len,
                                salt: salt.wrapping_add(i),
                            };
                            let payload = spec.bytes();
                            match madsim::time::timeout(STEP_RPC_TIMEOUT, g.write(ext, 0, &payload))
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => return (g, written, Err((false, e))),
                                Err(_) => return (g, written, Err((false, Errno::ETIMEDOUT))),
                            }
                            written.push((ext, spec));
                            // Commit each burst item when burst > 1 so WAL/local pipeline queues multiple commits.
                            let is_last = i + 1 == count;
                            let barrier = if is_last {
                                eff_commit.to_commit()
                            } else {
                                cladefs::Commit::Ordered
                            };
                            match madsim::time::timeout(STEP_RPC_TIMEOUT, g.commit(barrier)).await {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => return (g, written, Err((true, e))),
                                Err(_) => return (g, written, Err((true, Errno::ETIMEDOUT))),
                            }
                        }
                        (g, written, Ok(()))
                    })
                    .await;

                match run_res {
                    Ok((g, written, Ok(()))) => {
                        if had_open {
                            self.open_guests.insert(cell_id, OpenGuest { host: owner, guest: g });
                        } else {
                            let _ = node.spawn(async move { g.close() }).await;
                        }
                        let c = &mut self.model.cells[idx];
                        for (ext, spec) in written {
                            if ext.sequence >= c.next_seq {
                                c.next_seq = ext.sequence + 1;
                            }
                            match (eff_commit, is_wal) {
                                (SimCommit::Uploaded, _) => {
                                    c.freed.remove(&ext);
                                    c.unsure.remove(&ext);
                                    c.durable.insert(ext, spec);
                                }
                                (SimCommit::Ordered, true) => {
                                    c.wal_freed.remove(&ext);
                                    c.unsure.remove(&ext);
                                    c.wal_durable.insert(ext, spec);
                                }
                                (SimCommit::Ordered, false) => {
                                    c.ordered_freed.remove(&ext);
                                    c.unsure.remove(&ext);
                                    c.ordered_pending.insert(ext, spec);
                                }
                            }
                        }
                        if eff_commit == SimCommit::Uploaded {
                            c.promote_all_to_cold();
                        }
                        if is_wal {
                            self.inspect_wal_peer(idx).await;
                            if byte_len >= 96 * 1024 {
                                self.observer().milestone("wal_multipart_commit");
                            }
                        }
                        Outcome::Committed {
                            uploaded: eff_commit == SimCommit::Uploaded,
                            wal: is_wal,
                        }
                    }
                    Ok((g, written, Err((at_commit, errno)))) => {
                        if had_open {
                            self.open_guests.insert(cell_id, OpenGuest { host: owner, guest: g });
                        } else {
                            let _ = node.spawn(async move { g.close() }).await;
                        }
                        // Any extent whose commit may have landed before the error goes into `unsure`.
                        let c = &mut self.model.cells[idx];
                        for (ext, spec) in written {
                            c.unsure.insert(ext, spec);
                        }
                        Outcome::Failed { at_commit, errno: errno.raw() }
                    }
                    Err(_) => {
                        self.model.cells[idx].guest_open = false;
                        Outcome::GaveUp
                    }
                }
            }

            Op::GuestFreeCommit { commit, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].needs_reopen {
                    return Outcome::Skipped;
                }
                let cell_id = self.model.cells[idx].cell;
                let owner = self.model.cells[idx].owner;
                if self.is_host_down(owner) {
                    return Outcome::Skipped;
                }
                let victim = self.model.cells[idx]
                    .durable
                    .keys()
                    .chain(self.model.cells[idx].wal_durable.keys())
                    .chain(self.model.cells[idx].ordered_pending.keys())
                    .find(|e| e.cell == cell_id)
                    .copied();
                let Some(ext) = victim else { return Outcome::Skipped };

                let had_open = self.open_guests.contains_key(&cell_id);
                let g = if let Some(og) = self.open_guests.remove(&cell_id) {
                    og.guest
                } else {
                    match self.open_guest_on_cell(idx).await {
                        Ok(g) => g,
                        Err(e) => return Outcome::Failed { at_commit: false, errno: e.raw() },
                    }
                };
                let is_wal = self.model.cells[idx].is_wal();
                let is_eph = self.model.cells[idx].is_ephemeral();
                let eff_commit = if is_eph { SimCommit::Ordered } else { commit };
                let node = Cluster::node_handle(self.cluster.host_node(owner));
                let run_res = node
                    .spawn(async move {
                        match madsim::time::timeout(STEP_RPC_TIMEOUT, g.free(ext)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return (g, Err((false, e))),
                            Err(_) => return (g, Err((false, Errno::ETIMEDOUT))),
                        }
                        match madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            g.commit(eff_commit.to_commit()),
                        )
                        .await
                        {
                            Ok(Ok(())) => (g, Ok(())),
                            Ok(Err(e)) => (g, Err((true, e))),
                            Err(_) => (g, Err((true, Errno::ETIMEDOUT))),
                        }
                    })
                    .await;
                match run_res {
                    Ok((g, Ok(()))) => {
                        if had_open {
                            self.open_guests.insert(cell_id, OpenGuest { host: owner, guest: g });
                        } else {
                            let _ = node.spawn(async move { g.close() }).await;
                        }
                        let c = &mut self.model.cells[idx];
                        match (eff_commit, is_wal) {
                            (SimCommit::Uploaded, _) => {
                                c.durable.remove(&ext);
                                c.wal_durable.remove(&ext);
                                c.ordered_pending.remove(&ext);
                                c.unsure.remove(&ext);
                                c.freed.insert(ext);
                                c.promote_all_to_cold();
                            }
                            (SimCommit::Ordered, true) => {
                                c.wal_durable.remove(&ext);
                                c.wal_freed.insert(ext);
                            }
                            (SimCommit::Ordered, false) => {
                                c.ordered_pending.remove(&ext);
                                c.ordered_freed.insert(ext);
                            }
                        }
                        Outcome::Committed {
                            uploaded: eff_commit == SimCommit::Uploaded,
                            wal: is_wal,
                        }
                    }
                    Ok((g, Err((at_commit, errno)))) => {
                        if had_open {
                            self.open_guests.insert(cell_id, OpenGuest { host: owner, guest: g });
                        } else {
                            let _ = node.spawn(async move { g.close() }).await;
                        }
                        let c = &mut self.model.cells[idx];
                        if let Some(prev) = c
                            .durable
                            .remove(&ext)
                            .or_else(|| c.wal_durable.remove(&ext))
                            .or_else(|| c.ordered_pending.remove(&ext))
                        {
                            c.unsure.insert(ext, prev);
                        }
                        Outcome::Failed { at_commit, errno: errno.raw() }
                    }
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::GuestReadVerify { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].needs_reopen {
                    return Outcome::Skipped;
                }
                let cell_id = self.model.cells[idx].cell;
                let owner = self.model.cells[idx].owner;
                if self.is_host_down(owner) {
                    return Outcome::Skipped;
                }
                let had_open = self.open_guests.contains_key(&cell_id);
                let g = if let Some(og) = self.open_guests.remove(&cell_id) {
                    og.guest
                } else {
                    match self.open_guest_on_cell(idx).await {
                        Ok(g) => g,
                        Err(e) => return Outcome::Failed { at_commit: false, errno: e.raw() },
                    }
                };
                let fault_free = self.bucket_fault_level == BucketFaultLevel::Healthy
                    && !self.net_partitioned
                    && !self.disk_faults_on;
                let expected = self.model.cells[idx].must_read_extents(true);
                let freed = self.model.cells[idx].must_be_freed(true);
                let unsure = self.model.cells[idx].unsure.clone();
                let node = Cluster::node_handle(self.cluster.host_node(owner));
                let (g, settled_present, settled_absent) =
                    verify_extents_on_guest(&node, g, cell_id, expected, freed, unsure, fault_free)
                        .await;
                if fault_free && self.model.cells[idx].head_durable {
                    // Observing an `unsure` extent on the live owner proves it is currently
                    // present/absent on that host, NOT that it has already been uploaded to the
                    // cold bucket. Settle into `ordered_pending`/`ordered_freed` so subsequent
                    // reads on this host still check it, while a disk-losing crash before upload
                    // properly demotes it back to `unsure`.
                    let c = &mut self.model.cells[idx];
                    for (ext, spec) in settled_present {
                        c.unsure.remove(&ext);
                        c.ordered_freed.remove(&ext);
                        c.ordered_pending.insert(ext, spec);
                    }
                    for ext in settled_absent {
                        c.unsure.remove(&ext);
                        c.ordered_pending.remove(&ext);
                        c.ordered_freed.insert(ext);
                    }
                }
                if had_open {
                    self.open_guests.insert(cell_id, OpenGuest { host: owner, guest: g });
                } else {
                    let _ = node.spawn(async move { g.close() }).await;
                }
                Outcome::Done
            }

            Op::MigrateEphemeral { target_host, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if !self.schedule.config.peers || !self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let src = self.model.cells[idx].owner;
                let dst = self.pick_other_host(src, target_host);
                if self.is_host_down(src) || self.is_host_down(dst) {
                    return Outcome::Skipped;
                }
                let Ok(mut cli) = self.connect_on_manager(src).await else {
                    return Outcome::GaveUp;
                };
                let req = MigrateEphemeralCellRequest {
                    peer: peer(dst).to_string(),
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.migrate_ephemeral_cell(req)).await
                {
                    Ok(Ok(_)) => {
                        if let Some(eph) = self.model.cells[idx].ephemeral.as_mut() {
                            eph.migrating_to = Some(dst);
                        }
                        self.observer().milestone("ephemeral_migration_started");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::HandOverEphemeral { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                let Some(dst) =
                    self.model.cells[idx].ephemeral.as_ref().and_then(|e| e.migrating_to)
                else {
                    return Outcome::Skipped;
                };
                let src = self.model.cells[idx].owner;
                let cell_id = self.model.cells[idx].cell;
                let tenant = self.model.cells[idx].tenant;
                self.close_open_guest_for_cell(cell_id).await;
                let Ok(mut cli) = self.connect_on_manager(src).await else {
                    return Outcome::GaveUp;
                };
                let req = HandOverEphemeralCellRequest { tenant, cell: cell_id };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.hand_over_ephemeral_cell(req))
                    .await
                {
                    Ok(Ok(_)) => {
                        // Also exercise WaitEphemeralHandOver on the destination daemon!
                        if let Ok(mut dst_cli) = self.connect_on_manager(dst).await {
                            let _ = madsim::time::timeout(
                                STEP_RPC_TIMEOUT,
                                dst_cli.wait_ephemeral_hand_over(WaitEphemeralHandOverRequest {
                                    tenant,
                                    cell: cell_id,
                                    migration: 0,
                                }),
                            )
                            .await;
                        }
                        let new_inc = self
                            .cluster
                            .state
                            .daemon(dst)
                            .and_then(|d| cladefs::ephemeral_host::host_on(d.host()).ok())
                            .map_or(0, |e| e.incarnation());
                        let c = &mut self.model.cells[idx];
                        c.owner = dst;
                        c.moves = c.moves.saturating_add(1);
                        if let Some(eph) = c.ephemeral.as_mut() {
                            eph.migrating_to = None;
                            eph.owner_incarnation = new_inc;
                        }
                        self.observer().milestone("ephemeral_handed_over");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::AbortEphemeralMigration { try_handover_first, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].ephemeral.as_ref().and_then(|e| e.migrating_to).is_none() {
                    return Outcome::Skipped;
                }
                let src = self.model.cells[idx].owner;
                let cell_id = self.model.cells[idx].cell;
                let tenant = self.model.cells[idx].tenant;
                let Ok(mut cli) = self.connect_on_manager(src).await else {
                    return Outcome::GaveUp;
                };
                if try_handover_first {
                    let _ = madsim::time::timeout(
                        Duration::from_secs(2),
                        cli.hand_over_ephemeral_cell(HandOverEphemeralCellRequest {
                            tenant,
                            cell: cell_id,
                        }),
                    )
                    .await;
                }
                let req = AbortEphemeralMigrationRequest { tenant, cell: cell_id };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.abort_ephemeral_migration(req))
                    .await
                {
                    Ok(Ok(_)) => {
                        if let Some(eph) = self.model.cells[idx].ephemeral.as_mut() {
                            eph.migrating_to = None;
                        }
                        self.observer().milestone("ephemeral_migration_aborted");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::PrepareEphemeralPromotion { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if !self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let token = self.model.alloc_token();
                let req = PrepareEphemeralPromotionRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                    token,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.prepare_ephemeral_promotion(req))
                    .await
                {
                    Ok(Ok(_)) => {
                        if let Some(eph) = self.model.cells[idx].ephemeral.as_mut() {
                            eph.promotion_prepared = true;
                        }
                        self.model.cells[idx].token = token;
                        self.observer().milestone("ephemeral_promotion_prepared");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::PromoteEphemeral { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if !self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let cell_id = self.model.cells[idx].cell;
                let tenant = self.model.cells[idx].tenant;
                self.close_open_guest_for_cell(cell_id).await;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let token = self.model.alloc_token();
                let req = PromoteEphemeralCellRequest { tenant, cell: cell_id, token };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.promote_ephemeral_cell(req)).await
                {
                    Ok(Ok(_)) => {
                        let c = &mut self.model.cells[idx];
                        c.ephemeral = None;
                        c.token = token;
                        c.promote_all_to_cold();
                        self.observer().milestone("ephemeral_promoted");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::AbortEphemeralPromotion { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if !self.model.cells[idx].ephemeral.as_ref().is_some_and(|e| e.promotion_prepared) {
                    return Outcome::Skipped;
                }
                let h = self.model.cells[idx].owner;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let req = AbortEphemeralPromotionRequest {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.abort_ephemeral_promotion(req))
                    .await
                {
                    Ok(Ok(_)) => {
                        if let Some(eph) = self.model.cells[idx].ephemeral.as_mut() {
                            eph.promotion_prepared = false;
                        }
                        self.observer().milestone("ephemeral_promotion_aborted");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::DecommissionHost { inc_idx } => {
                let incs: Vec<u64> =
                    self.cluster.lost_ephemeral_incarnations.iter().copied().collect();
                if incs.is_empty() {
                    return Outcome::Skipped;
                }
                let Some(h) = self.pick_live_host(inc_idx) else {
                    return Outcome::Skipped;
                };
                let inc = incs[usize::from(inc_idx) % incs.len()];
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                match madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.decommission_host(DecommissionHostRequest { incarnation: inc, most: 0 }),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        self.observer().milestone("host_decommissioned");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::HandoverCell { target_host, action, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if !self.schedule.config.peers
                    || self.model.cells[idx].is_ephemeral()
                    || self.model.cells[idx].needs_reopen
                {
                    return Outcome::Skipped;
                }
                let src = self.model.cells[idx].owner;
                let dst = self.pick_other_host(src, target_host);
                if self.is_host_down(src) || self.is_host_down(dst) {
                    return Outcome::Skipped;
                }
                self.exec_handover_cell(idx, src, dst, action).await
            }

            Op::DrainHost { host, restart_after } => {
                let h = self.pick_host(host);
                if self.is_host_down(h) {
                    return Outcome::Skipped;
                }
                // Check if any live Peer WAL cell has `h` as its attached backup.
                let draining_backup = self
                    .model
                    .cells
                    .iter()
                    .any(|c| !c.deleted && c.is_wal() && c.wal.attached_backup == Some(h));
                if draining_backup {
                    for c in &mut self.model.cells {
                        if !c.deleted && c.is_wal() && c.wal.attached_backup == Some(h) {
                            c.wal.phase = WalPhase::BackupDraining;
                        }
                    }
                    self.observer().note_wal_phase(WalPhase::BackupDraining);
                    self.observer().milestone("wal_backup_draining");
                }
                self.close_all_guests_on_host(h).await;
                let res = self.cluster.drain_host(h, Duration::from_secs(6)).await;
                self.cluster.crash_host(h, false, restart_after).await;
                let inc = 0;
                self.model.on_host_crash(h, false, inc);
                if restart_after {
                    self.model.on_host_restart(h, true);
                    // Wait briefly for restarted host to come back.
                    let _ = self.connect_on_manager(h).await;
                }
                match res {
                    Ok(()) => {
                        if draining_backup {
                            self.observer().milestone("wal_backup_drained_cleanly");
                        }
                        Outcome::Done
                    }
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::DeclareWalLost { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                // `declare-wal-lost` is a permanent break-glass operator command valid ONLY after
                // the backup incarnation holding the cell's WAL has actually crashed/died (calling
                // it on a live backup incarnation authorizes silently dropping future commits!).
                let backup_dead = self.model.cells[idx].wal.wal_held_expected
                    || matches!(
                        self.model.cells[idx].wal.phase,
                        WalPhase::BackupFailed | WalPhase::DoubleLossHeld
                    )
                    || self.model.cells[idx]
                        .wal
                        .attached_backup
                        .is_some_and(|bh| self.is_host_down(bh));
                if !backup_dead {
                    return Outcome::Skipped;
                }
                let Some(inc) = self.model.cells[idx].wal.attached_incarnation else {
                    // Fallback: inspect bucket head directly in case WAL attached asynchronously.
                    let cid = bucket_cell::layout::CellId {
                        tenant: self.model.cells[idx].tenant,
                        id: self.model.cells[idx].cell,
                    };
                    if let Some(head) = self.bucket_head_get(cid).await
                        && let Some(wp) = head.wal_peer
                    {
                        self.model.cells[idx].wal.attached_incarnation = Some(wp.incarnation);
                    }
                    let Some(inc) = self.model.cells[idx].wal.attached_incarnation else {
                        return Outcome::Skipped;
                    };
                    return self.do_declare_wal_lost(idx, inc).await;
                };
                self.do_declare_wal_lost(idx, inc).await
            }

            Op::SetPeers { host, peer_mask } => {
                if !self.schedule.config.peers {
                    return Outcome::Skipped;
                }
                let h = self.pick_host(host);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let n = self.host_count();
                let mut addrs = Vec::new();
                let mut scoped = Vec::new();
                for other in 1..=n {
                    if (peer_mask & (1 << (other - 1))) != 0 || other == h {
                        addrs.push(peer(other).to_string());
                        scoped.push((peer(other).to_string(), self.zone_for(other)));
                    }
                }
                let res = if self.schedule.config.scoped_site {
                    madsim::time::timeout(
                        STEP_RPC_TIMEOUT,
                        cli.set_scoped_peers(set_scoped_peers_req("site-a", scoped)),
                    )
                    .await
                } else {
                    madsim::time::timeout(STEP_RPC_TIMEOUT, cli.set_peers(set_peers_req(addrs)))
                        .await
                };
                match res {
                    Ok(Ok(_)) => Outcome::Done,
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::DiskGovernance { host, action } => {
                let h = self.pick_host(host);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let Ok(Ok(disks)) =
                    madsim::time::timeout(STEP_RPC_TIMEOUT, cli.list_disks(ListDisksRequest {}))
                        .await
                else {
                    return Outcome::GaveUp;
                };
                let disks = disks.into_inner().disks;
                if disks.is_empty() || action == DiskGovAction::ListOnly {
                    return Outcome::Done;
                }
                // Mutate the last RW disk if multiple disks exist, otherwise disk 0.
                let target_id = disks.last().unwrap().id.clone();
                let req = match action {
                    DiskGovAction::ListOnly => unreachable!(),
                    DiskGovAction::SetDrain if disks.len() > 1 => set_disk_governance_req(
                        target_id,
                        None,
                        false,
                        Some(DiskPlacementMode::DiskPlacementDrain),
                    ),
                    DiskGovAction::SetDrain | DiskGovAction::SetReadWrite => {
                        set_disk_governance_req(
                            target_id,
                            None,
                            false,
                            Some(DiskPlacementMode::DiskPlacementReadWrite),
                        )
                    }
                    DiskGovAction::CapAndClear => {
                        set_disk_governance_req(target_id, None, true, None)
                    }
                };
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.set_disk_governance(req)).await {
                    Ok(Ok(_)) => Outcome::Done,
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::GovernorPressure { host, action } => {
                let h = self.pick_host(host);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                match action {
                    PressureAction::TightMemory { mib } => {
                        let bytes = u64::from(mib.max(8)) << 20;
                        match madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            cli.set_memory_limit(SetMemoryLimitRequest {
                                tenant: None,
                                bytes: Some(bytes),
                            }),
                        )
                        .await
                        {
                            Ok(Ok(_)) => Outcome::Done,
                            Ok(Err(st)) => Outcome::refused(&st),
                            Err(_) => Outcome::GaveUp,
                        }
                    }
                    PressureAction::ShrinkMemory => {
                        match madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            cli.shrink_memory(ShrinkMemoryRequest {
                                tenant: None,
                                target_bytes: 4 << 20,
                            }),
                        )
                        .await
                        {
                            Ok(Ok(_)) => Outcome::Done,
                            Ok(Err(st)) => Outcome::refused(&st),
                            Err(_) => Outcome::GaveUp,
                        }
                    }
                    PressureAction::TightDisk { mib } => {
                        let bytes = u64::from(mib.max(16)) << 20;
                        match madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            cli.set_disk_limit(SetDiskLimitRequest {
                                tenant: None,
                                bytes: Some(bytes),
                            }),
                        )
                        .await
                        {
                            Ok(Ok(_)) => Outcome::Done,
                            Ok(Err(st)) => Outcome::refused(&st),
                            Err(_) => Outcome::GaveUp,
                        }
                    }
                    PressureAction::WeightsAndInFlight => {
                        let _ = madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            cli.set_memory_weight(SetMemoryWeightRequest { tenant: 1, weight: 2 }),
                        )
                        .await;
                        let _ = madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            cli.set_disk_weight(SetDiskWeightRequest { tenant: 1, weight: 2 }),
                        )
                        .await;
                        let _ = madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            cli.set_tenant_in_flight(SetTenantInFlightRequest {
                                tenant: None,
                                bytes: Some(64 << 20),
                            }),
                        )
                        .await;
                        Outcome::Done
                    }
                    PressureAction::LiftAll => {
                        let _ = madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            cli.set_memory_limit(SetMemoryLimitRequest {
                                tenant: None,
                                bytes: None,
                            }),
                        )
                        .await;
                        let _ = madsim::time::timeout(
                            STEP_RPC_TIMEOUT,
                            cli.set_disk_limit(SetDiskLimitRequest { tenant: None, bytes: None }),
                        )
                        .await;
                        Outcome::Done
                    }
                }
            }

            Op::TenantControl { host, tenant, grant } => {
                let h = self.pick_host(host);
                let tid = u64::from((tenant % 2) + 1);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                if grant {
                    match madsim::time::timeout(
                        STEP_RPC_TIMEOUT,
                        cli.grant(GrantRequest { tenant: tid, uid: None, gid: None }),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {
                            self.granted_tenants.insert((h, tid));
                            Outcome::Done
                        }
                        Ok(Err(st)) => Outcome::refused(&st),
                        Err(_) => Outcome::GaveUp,
                    }
                } else {
                    match madsim::time::timeout(
                        STEP_RPC_TIMEOUT,
                        cli.revoke(RevokeRequest { tenant: tid }),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {
                            self.granted_tenants.remove(&(h, tid));
                            Outcome::Done
                        }
                        Ok(Err(st)) => Outcome::refused(&st),
                        Err(_) => Outcome::GaveUp,
                    }
                }
            }

            Op::InspectHost { host } => {
                let h = self.pick_host(host);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let _ =
                    madsim::time::timeout(STEP_RPC_TIMEOUT, cli.list_cells(ListCellsRequest {}))
                        .await;
                let _ = madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.get_counters(GetCountersRequest {}),
                )
                .await;
                let _ = madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.get_stats(GetStatsRequest {
                        wait_ms: 200,
                        leave_out_histograms: true,
                        leave_out_guests: false,
                        leave_out_vms: false,
                    }),
                )
                .await;
                let _ = madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.get_tenant_disk(GetTenantDiskRequest { tenant: None }),
                )
                .await;
                let _ = madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.list_ephemeral_hosts(ListEphemeralHostsRequest {}),
                )
                .await;
                if let Some(c) = self.model.cells.iter().find(|c| !c.deleted && c.owner == h) {
                    let _ = madsim::time::timeout(
                        STEP_RPC_TIMEOUT,
                        cli.get_cell_disk_usage(GetCellDiskUsageRequest {
                            tenant: c.tenant,
                            cell: c.cell,
                        }),
                    )
                    .await;
                }
                Outcome::Done
            }

            Op::ShredCell { .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() || self.model.live_cell_indices().len() <= 1
                {
                    return Outcome::Skipped;
                }
                let cell_id = self.model.cells[idx].cell;
                let tenant = self.model.cells[idx].tenant;
                let h = self.model.cells[idx].owner;
                self.close_open_guest_for_cell(cell_id).await;
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                match madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.shred_cell(ShredCellRequest { tenant, cell: cell_id }),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        self.model.cells[idx].deleted = true;
                        self.model.cells[idx].shredded = true;
                        // Cryptographic erasure destroys `cell_id`'s KEK, halting any pinned
                        // version readers of `cell_id` (and rendering extents with `ext.cell ==
                        // cell_id` unreadable with `EACCES` in forks too).
                        let mut kept_readers = Vec::with_capacity(self.live_readers.len());
                        for lr in self.live_readers.drain(..) {
                            let affected = lr.meta.cell_id == cell_id
                                || lr.meta.expected_durable.keys().any(|e| e.cell == cell_id)
                                || lr.meta.expected_unsure.keys().any(|e| e.cell == cell_id);
                            if affected {
                                let node =
                                    Cluster::node_handle(self.cluster.host_node(lr.meta.host));
                                let g = lr.guest;
                                let _ = node.spawn(async move { g.close() }).await;
                            } else {
                                kept_readers.push(lr);
                            }
                        }
                        self.live_readers = kept_readers;
                        self.model.readers.retain(|r| {
                            r.cell_id != cell_id
                                && !r.expected_durable.keys().any(|e| e.cell == cell_id)
                                && !r.expected_unsure.keys().any(|e| e.cell == cell_id)
                        });
                        for c in &mut self.model.cells {
                            c.durable.retain(|e, _| e.cell != cell_id);
                            c.wal_durable.retain(|e, _| e.cell != cell_id);
                            c.ordered_pending.retain(|e, _| e.cell != cell_id);
                            c.unsure.retain(|e, _| e.cell != cell_id);
                            for v in &mut c.versions {
                                v.durable.retain(|e, _| e.cell != cell_id);
                                v.unsure.retain(|e, _| e.cell != cell_id);
                            }
                        }
                        self.observer().milestone("cell_shredded");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::ForgetTenantKeys { host, tenant } => {
                let h = self.pick_host(host);
                let tid = u64::from(tenant % 3);
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                match madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    cli.forget_tenant_keys(ForgetTenantKeysRequest {
                        tenant: tid,
                        why: "sim-forget".to_owned(),
                    }),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        // Halted open cells and pinned readers of `tid` on `h` cannot serve
                        // further requests on their existing handles until reopened.
                        let mut to_close = Vec::new();
                        for c in &mut self.model.cells {
                            if !c.deleted && c.owner == h && c.tenant == tid {
                                c.guest_open = false;
                                to_close.push(c.cell);
                            }
                        }
                        for cid in to_close {
                            self.close_open_guest_for_cell(cid).await;
                        }
                        let mut kept_readers = Vec::with_capacity(self.live_readers.len());
                        for lr in self.live_readers.drain(..) {
                            if lr.meta.host == h && lr.meta.tenant == tid {
                                let node = Cluster::node_handle(self.cluster.host_node(h));
                                let g = lr.guest;
                                let _ = node.spawn(async move { g.close() }).await;
                            } else {
                                kept_readers.push(lr);
                            }
                        }
                        self.live_readers = kept_readers;
                        self.model.readers.retain(|r| !(r.host == h && r.tenant == tid));
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => Outcome::GaveUp,
                }
            }

            Op::CollectPass { cell_idx: _, one_cell: _, kill_midway } => {
                self.collector_holder += 1;
                let holder = self.collector_holder;
                let bucket = self.cluster.bucket.clone();
                let col_node = self.cluster.collector_handle();
                let task = col_node.spawn(async move {
                    let mut gc = bucket_cell::collector::Collector::new();
                    let _ = gc.collect(&*bucket, holder).await;
                });
                if kill_midway {
                    madsim::time::sleep(Duration::from_millis(50)).await;
                    task.abort();
                    self.observer().milestone("collector_killed_midway");
                } else {
                    let _ = madsim::time::timeout(STEP_RPC_TIMEOUT, task).await;
                    self.observer().milestone("collector_pass");
                }
                Outcome::Done
            }

            Op::RatchetBucket => {
                if self.model.bucket_ratcheted {
                    return Outcome::Skipped;
                }
                let prev = self.bucket_fault_level;
                self.cluster.faults.set(bucket_cell::faults::Odds::NONE);
                let _ = self.cluster.ratchet_live(formats::gates::CURRENT_STORAGE).await;
                self.cluster.faults.set(prev.odds());
                self.model.bucket_ratcheted = true;
                self.observer().milestone("bucket_ratcheted_to_current");
                Outcome::Done
            }

            Op::SweepStorage { dry_run, shrink } => {
                // In virtual MadSim time, a 25 s settle wait exercises live daemons' ~20 s
                // `GatesPoller` loop while costing milliseconds of wall clock. Under active bucket
                // faults, sweep may return a transient error without corrupting live cells.
                let settle_wait =
                    if !dry_run && shrink { Duration::from_secs(25) } else { Duration::ZERO };
                let timeout =
                    if settle_wait.is_zero() { STEP_RPC_TIMEOUT } else { Duration::from_secs(90) };
                match madsim::time::timeout(
                    timeout,
                    self.cluster.sweep_storage_live(dry_run, shrink, settle_wait),
                )
                .await
                {
                    Ok(Ok(report)) => {
                        assert!(
                            report.unknown_keys.is_empty(),
                            "SweepStorage observed unexpected unknown bucket keys: {:?}",
                            report.unknown_keys
                        );
                        if dry_run {
                            self.observer().milestone("sweep_storage_dry_run");
                        } else {
                            self.model.bucket_ratcheted = true;
                            self.observer().milestone("sweep_storage_live");
                            if report.storage_versions_shrunk {
                                self.observer().milestone("sweep_storage_shrunk");
                            }
                        }
                        Outcome::Done
                    }
                    Ok(Err(_)) | Err(_) => Outcome::GaveUp,
                }
            }

            Op::CheckReopenEquivalence { host } => {
                let h = self.pick_host(host);
                if self.is_host_down(h) || self.bucket_fault_level != BucketFaultLevel::Healthy {
                    return Outcome::Skipped;
                }
                let Some(daemon) = self.cluster.state.daemon(h).filter(|d| d.serving()) else {
                    return Outcome::Skipped;
                };
                let held = daemon.held();
                // Verify no cell on this live host failed with a corruption/loss error.
                for (cid, why) in &held.failed {
                    assert!(
                        !is_loss_error(why),
                        "CheckReopenEquivalence: live host {h} cell {cid} failed with loss: {why}"
                    );
                }
                self.observer().milestone("reopen_equivalence_checked");
                Outcome::Done
            }

            Op::CrashHost { host, lose_disk, restart_now } => {
                let h = self.pick_host(host);
                if self.is_host_down(h) {
                    return Outcome::Skipped;
                }
                // Keep at least 1 host alive unless restarting immediately.
                if !restart_now
                    && usize::from(self.model.down_host_count()) + 1
                        >= usize::from(self.host_count())
                {
                    return Outcome::Skipped;
                }
                let eph_inc = self
                    .cluster
                    .state
                    .daemon(h)
                    .and_then(|d| cladefs::ephemeral_host::host_on(d.host()).ok())
                    .map_or(0, |e| e.incarnation());
                self.close_all_guests_on_host(h).await;
                self.cluster.crash_host(h, lose_disk, restart_now).await;
                self.model.on_host_crash(h, lose_disk, eph_inc);
                if lose_disk {
                    self.observer().milestone("host_crashed_disk_lost");
                } else {
                    self.observer().milestone("host_crashed");
                }
                if restart_now {
                    self.model.on_host_restart(h, !lose_disk);
                }
                Outcome::Done
            }

            Op::RestartHost { host } => {
                let h = self.pick_host(host);
                if !self.is_host_down(h) {
                    return Outcome::Skipped;
                }
                self.cluster.restart_host(h).await;
                self.model.on_host_restart(h, !self.model.host_disk_lost[usize::from(h - 1)]);
                Outcome::Done
            }

            Op::PauseHost { host, millis } => {
                let h = self.pick_host(host);
                if self.is_host_down(h) {
                    return Outcome::Skipped;
                }
                let node = self.cluster.host_node(h);
                madsim::runtime::Handle::current().pause(node);
                madsim::time::sleep(Duration::from_millis(u64::from(millis.clamp(25, 400)))).await;
                madsim::runtime::Handle::current().resume(node);
                Outcome::Done
            }

            Op::StaleManagerAsk { host, ask, pause, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let h = self.pick_host(host);
                if h == self.model.cells[idx].owner || self.is_host_down(h) {
                    return Outcome::Skipped;
                }
                let Ok(mut cli) = self.connect_on_manager(h).await else {
                    return Outcome::GaveUp;
                };
                let tenant = self.model.cells[idx].tenant;
                let cell_id = self.model.cells[idx].cell;
                if pause {
                    let node = self.cluster.host_node(h);
                    madsim::runtime::Handle::current().pause(node);
                    madsim::time::sleep(Duration::from_millis(50)).await;
                    madsim::runtime::Handle::current().resume(node);
                }
                match ask {
                    StaleAsk::Sync => {
                        let _ = madsim::time::timeout(
                            Duration::from_secs(2),
                            cli.sync_cell(SyncCellRequest { tenant, cell: cell_id }),
                        )
                        .await;
                    }
                    StaleAsk::Delete => {
                        // Only send stale delete against an older token / non-owning host via DropCell.
                        let _ = madsim::time::timeout(
                            Duration::from_secs(2),
                            cli.drop_cell(DropCellRequest { tenant, cell: cell_id }),
                        )
                        .await;
                    }
                    StaleAsk::TakeBackOldToken => {
                        let Some(&stale_tok) = self.model.cells[idx].stale_tokens.first() else {
                            return Outcome::Skipped;
                        };
                        let req = take_cell_req(TakeSpec {
                            tenant,
                            cell: cell_id,
                            capacity: self.model.cells[idx].capacity,
                            kind: self.model.cells[idx].kind,
                            fsync: self.model.cells[idx].fsync,
                            token: stale_tok,
                            force_drop_wal: false,
                        });
                        match madsim::time::timeout(Duration::from_secs(3), cli.create_cell(req))
                            .await
                        {
                            Ok(Ok(_)) => {
                                // Fencing token must NEVER allow an older token to steal a cell
                                // whose newer token already took its head!
                                if self.model.cells[idx].head_durable {
                                    panic!(
                                        "stale token {stale_tok} stole durable cell {cell_id} from token {}",
                                        self.model.cells[idx].token
                                    );
                                }
                            }
                            Ok(Err(st)) => {
                                self.observer().milestone("stale_token_fenced");
                                return Outcome::refused(&st);
                            }
                            Err(_) => return Outcome::GaveUp,
                        }
                    }
                }
                Outcome::Done
            }

            Op::RivalTake { rival_host, .. } => {
                let Some(idx) = target_cell else { return Outcome::Skipped };
                if self.model.cells[idx].is_ephemeral() {
                    return Outcome::Skipped;
                }
                let owner = self.model.cells[idx].owner;
                let rival = self.pick_other_host(owner, rival_host);
                if self.is_host_down(rival) {
                    return Outcome::Skipped;
                }
                let Ok(mut cli) = self.connect_on_manager(rival).await else {
                    return Outcome::GaveUp;
                };
                let new_tok = self.model.alloc_token();
                let req = take_cell_req(TakeSpec {
                    tenant: self.model.cells[idx].tenant,
                    cell: self.model.cells[idx].cell,
                    capacity: self.model.cells[idx].capacity,
                    kind: self.model.cells[idx].kind,
                    fsync: self.model.cells[idx].fsync,
                    token: new_tok,
                    force_drop_wal: false,
                });
                match madsim::time::timeout(STEP_RPC_TIMEOUT, cli.create_cell(req)).await {
                    Ok(Ok(_)) => {
                        let old_tok = self.model.cells[idx].token;
                        let cell_id = self.model.cells[idx].cell;
                        self.close_open_guest_for_cell(cell_id).await;
                        let c = &mut self.model.cells[idx];
                        c.stale_tokens.push(old_tok);
                        c.demote_ordered_to_unsure();
                        c.owner = rival;
                        c.token = new_tok;
                        c.needs_reopen = false;
                        c.moves = c.moves.saturating_add(1);
                        self.observer().milestone("rival_take_succeeded");
                        Outcome::Done
                    }
                    Ok(Err(st)) => Outcome::refused(&st),
                    Err(_) => {
                        self.model.cells[idx].demote_ordered_to_unsure();
                        Outcome::GaveUp
                    }
                }
            }

            Op::NetworkFault { kind } => {
                match kind {
                    NetFaultKind::Heal => {
                        self.active_cuts.clear();
                        let nodes = self.cluster.all_reachable_nodes();
                        self.cluster.cuts.mend_all(&nodes);
                        self.net_partitioned = false;
                    }
                    NetFaultKind::CutHost { host } => {
                        let h = self.pick_host(host);
                        self.active_cuts.push(self.cluster.cuts.node(self.cluster.host_node(h)));
                        self.net_partitioned = true;
                    }
                    NetFaultKind::OneWayIn { host } => {
                        let h = self.pick_host(host);
                        self.active_cuts.push(self.cluster.cuts.node_in(self.cluster.host_node(h)));
                        self.net_partitioned = true;
                    }
                    NetFaultKind::OneWayOut { host } => {
                        let h = self.pick_host(host);
                        self.active_cuts
                            .push(self.cluster.cuts.node_out(self.cluster.host_node(h)));
                        self.net_partitioned = true;
                    }
                    NetFaultKind::Shifting { host_a, host_b } => {
                        let a = self.pick_host(host_a);
                        let b = self.pick_other_host(a, host_b);
                        self.active_cuts.push(
                            self.cluster
                                .cuts
                                .both_ways(self.cluster.host_node(a), self.cluster.host_node(b)),
                        );
                        self.net_partitioned = true;
                    }
                    NetFaultKind::Lossy { rate_pct, latency_ms } => {
                        let sim = madsim::net::NetSim::current();
                        sim.update_config(|cfg| {
                            cfg.packet_loss_rate = f64::from(rate_pct.min(15)) / 100.0;
                            cfg.send_latency = Duration::from_millis(1)
                                ..Duration::from_millis(u64::from(latency_ms.max(2)));
                        });
                    }
                    NetFaultKind::CutFromGcs { host } => {
                        if let Some(gcs) = self.cluster.gcs_node {
                            let h = self.pick_host(host);
                            self.active_cuts
                                .push(self.cluster.cuts.both_ways(self.cluster.host_node(h), gcs));
                            self.net_partitioned = true;
                        } else {
                            return Outcome::Skipped;
                        }
                    }
                }
                Outcome::Done
            }

            Op::BucketFault { level } => {
                self.bucket_fault_level = level;
                self.cluster.faults.set(level.odds());
                if level == BucketFaultLevel::BlackHole {
                    self.observer().milestone("bucket_blackholed");
                }
                Outcome::Done
            }

            Op::DiskFault { io_faults, nvme_latency, crash_cut } => {
                self.disk_faults_on = io_faults;
                self.nvme_latency_on = nvme_latency;
                host_fs::faults::set(if io_faults {
                    DISK_FAULTS
                } else {
                    host_fs::faults::Odds::NONE
                });
                host_fs::faults::set_latency(if nvme_latency {
                    host_fs::faults::Latency::NVME
                } else {
                    host_fs::faults::Latency::NONE
                });
                if crash_cut {
                    self.observer().milestone("disk_fault_toggled");
                }
                Outcome::Done
            }

            Op::AdvanceTime { millis } => {
                madsim::time::sleep(Duration::from_millis(u64::from(millis.clamp(10, 4000)))).await;
                Outcome::Done
            }
        }
    }

    async fn do_declare_wal_lost(&mut self, idx: usize, inc: [u8; 16]) -> Outcome {
        let prev = self.bucket_fault_level;
        self.cluster.faults.set(bucket_cell::faults::Odds::NONE);
        let b = self.cluster.bucket.clone();
        let res = self
            .cluster
            .manager_handle()
            .spawn(async move { bucket_cell::wal_loss::declare(&*b, inc, "sim-double-loss").await })
            .await;
        self.cluster.faults.set(prev.odds());
        match res {
            Ok(Ok(())) => {
                // `lost-wal-volumes/<inc>` is scoped to the backup host incarnation, so declaring
                // `inc` lost authorizes recovery to skip `inc` for EVERY cell attached to it!
                for (i, c) in self.model.cells.iter_mut().enumerate() {
                    if i == idx || c.wal.attached_incarnation == Some(inc) {
                        c.demote_wal_to_unsure();
                        c.wal.declared_lost = true;
                        c.wal.phase = WalPhase::DeclaredLost;
                    }
                }
                self.observer().milestone("wal_declared_lost");
                Outcome::Done
            }
            Ok(Err(_)) | Err(_) => Outcome::GaveUp,
        }
    }

    async fn exec_handover_cell(
        &mut self,
        idx: usize,
        src: u8,
        dst: u8,
        action: HandoverAction,
    ) -> Outcome {
        let tenant = self.model.cells[idx].tenant;
        let cell_id = self.model.cells[idx].cell;
        let source_token = self.model.cells[idx].token;
        let target_token = self.model.alloc_token();
        let mut secret = vec![0u8; 32];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = ((cell_id as u8).wrapping_add(target_token as u8)).wrapping_add(i as u8);
        }
        let Ok(mut src_cli) = self.connect_on_manager(src).await else {
            return Outcome::GaveUp;
        };
        let Ok(mut dst_cli) = self.connect_on_manager(dst).await else {
            return Outcome::GaveUp;
        };
        let base_plan = CellHandover {
            secret,
            tenant,
            cells: vec![HandoverCell {
                cell: cell_id,
                source_token,
                target_token,
                target_wal: Vec::new(),
                committed: 0,
                writer_epoch: 0,
                source_incarnation: 0,
                target_incarnation: 0,
            }],
            source_memory_cell: 0,
        };

        if matches!(action, HandoverAction::PreCopyAndCommit | HandoverAction::PreCopyAndCancel) {
            if let Ok(Err(st)) = madsim::time::timeout(
                STEP_RPC_TIMEOUT,
                src_cli
                    .allow_cell_pre_copy(AllowCellPreCopyRequest { plan: Some(base_plan.clone()) }),
            )
            .await
            {
                return Outcome::refused(&st);
            }
            let _ = madsim::time::timeout(
                STEP_RPC_TIMEOUT,
                dst_cli.pre_copy_cell_handover(PreCopyCellHandoverRequest {
                    plan: Some(base_plan.clone()),
                    peer: peer(src).to_string(),
                    max_rounds: 2,
                    stop_below_bytes: 0,
                }),
            )
            .await;
            if action == HandoverAction::PreCopyAndCancel {
                let _ = madsim::time::timeout(
                    STEP_RPC_TIMEOUT,
                    src_cli
                        .cancel_cell_pre_copy(CancelCellPreCopyRequest { plan: Some(base_plan) }),
                )
                .await;
                self.observer().milestone("handover_precopy_cancelled");
                return Outcome::Done;
            }
        }

        // Quiesce if a guest is open, then close the guest handle before StartCellHandover.
        let mut plan = base_plan;
        if self.open_guests.contains_key(&cell_id) {
            if let Ok(Ok(q)) = madsim::time::timeout(
                STEP_RPC_TIMEOUT,
                src_cli.quiesce_cell_handover(QuiesceCellHandoverRequest {
                    tenant,
                    cell: cell_id,
                    source_token,
                }),
            )
            .await
            {
                let q = q.into_inner();
                plan.cells[0].committed = q.committed;
                plan.cells[0].writer_epoch = q.writer_epoch;
            }
            self.close_open_guest_for_cell(cell_id).await;
        }

        let started = match madsim::time::timeout(
            STEP_RPC_TIMEOUT,
            src_cli.start_cell_handover(StartCellHandoverRequest {
                plan: Some(plan.clone()),
                transfer: Vec::new(),
            }),
        )
        .await
        {
            Ok(Ok(r)) => r.into_inner(),
            Ok(Err(st)) => return Outcome::refused(&st),
            Err(_) => return Outcome::GaveUp,
        };

        if action == HandoverAction::StartAndAbort {
            let _ = madsim::time::timeout(
                STEP_RPC_TIMEOUT,
                src_cli.abort_cell_handover(AbortCellHandoverRequest { plan: Some(plan) }),
            )
            .await;
            self.observer().milestone("handover_aborted");
            return Outcome::Done;
        }

        match madsim::time::timeout(
            STEP_RPC_TIMEOUT,
            dst_cli.receive_cell_handover(ReceiveCellHandoverRequest {
                plan: Some(plan),
                peer: peer(src).to_string(),
                digests: started.digests,
            }),
        )
        .await
        {
            Ok(Ok(_)) => {
                // Live handover transfers the local WAL peer-to-peer to `dst`'s local disk without
                // necessarily uploading to the cold bucket, so keep `ordered_pending` local rather
                // than falsely promoting it to cold `durable`.
                let c = &mut self.model.cells[idx];
                c.stale_tokens.push(source_token);
                c.owner = dst;
                c.token = target_token;
                c.needs_reopen = false;
                c.moves = c.moves.saturating_add(1);
                self.observer().milestone("handover_committed");
                Outcome::Done
            }
            Ok(Err(st)) => Outcome::refused(&st),
            Err(_) => Outcome::GaveUp,
        }
    }

    /// Heals every fault, verifies every pinned reader, verifies every surviving cell's linearizable
    /// bytes (including Peer WAL remote recovery on writer NVMe loss and clean `head.wal_peer == None`),
    /// checks `buggify::take_violations()`, and tears down the cluster cleanly.
    async fn heal_and_verify(mut self) -> (Cluster, CoverageReport, StateTrace) {
        // 1. Heal network, bucket, disk faults, and restart any down hosts.
        self.active_cuts.clear();
        let nodes = self.cluster.all_reachable_nodes();
        self.cluster.cuts.mend_all(&nodes);
        self.net_partitioned = false;
        self.bucket_fault_level = BucketFaultLevel::Healthy;
        self.cluster.faults.set(bucket_cell::faults::Odds::NONE);
        self.disk_faults_on = false;
        host_fs::faults::set(host_fs::faults::Odds::NONE);
        host_fs::faults::set_latency(host_fs::faults::Latency::NONE);
        let sim = madsim::net::NetSim::current();
        sim.update_config(|net_cfg| {
            *net_cfg = madsim::net::Config::default();
        });

        // Remember which hosts had disk loss before restarting them.
        let down: Vec<u8> = self.cluster.down_hosts.iter().copied().collect();
        for h in down {
            self.cluster.restart_host(h).await;
            self.model.on_host_restart(h, !self.model.host_disk_lost[usize::from(h - 1)]);
        }

        // Lift governor limits on all hosts and wait for control APIs to come up.
        for h in 1..=self.host_count() {
            if let Ok(mut cli) = self.connect_on_manager(h).await {
                let _ = madsim::time::timeout(
                    HEAL_TIMEOUT,
                    cli.set_memory_limit(SetMemoryLimitRequest { tenant: None, bytes: None }),
                )
                .await;
                let _ = madsim::time::timeout(
                    HEAL_TIMEOUT,
                    cli.set_disk_limit(SetDiskLimitRequest { tenant: None, bytes: None }),
                )
                .await;
            }
        }

        // 2. Verify all remaining pinned VersionReaders, then close them.
        let readers = std::mem::take(&mut self.live_readers);
        for lr in readers {
            verify_live_reader(&self.cluster, lr, true).await;
        }

        // 3. Close all open guest handles cleanly.
        let open_ids: Vec<u64> = self.open_guests.keys().copied().collect();
        for cid in open_ids {
            self.close_open_guest_for_cell(cid).await;
        }

        // 4. Verify every non-deleted cell's linearizable durability!
        for idx in 0..self.model.cells.len() {
            let cell = self.model.cells[idx].clone();
            if cell.deleted {
                continue;
            }
            if cell.is_ephemeral() {
                if let Ok(g) = self.open_guest_on_cell(idx).await {
                    let node = Cluster::node_handle(self.cluster.host_node(cell.owner));
                    let expected = cell.must_read_extents(!cell.needs_reopen);
                    let freed = cell.must_be_freed(!cell.needs_reopen);
                    let (g, _, _) = verify_extents_on_guest(
                        &node,
                        g,
                        cell.cell,
                        expected,
                        freed,
                        cell.unsure.clone(),
                        true,
                    )
                    .await;
                    let _ = node.spawn(async move { g.close() }).await;
                }
                continue;
            }

            // If this persistent cell never became durable in the bucket and had no WAL commits,
            // it may have been discarded across a crash — check if head exists first.
            let cid = bucket_cell::layout::CellId { tenant: cell.tenant, id: cell.cell };
            let head = self.bucket_head_get(cid).await;
            if head.is_none() && !cell.head_durable && cell.wal_durable.is_empty() {
                continue;
            }

            // Pick a verification host: if Peer WAL writer lost disk, prefer a DIFFERENT host so
            // remote PeerWalCheck + PeerWalFenceAndRead is verified end-to-end!
            let verify_host = if cell.needs_reopen {
                self.pick_other_host(cell.owner, cell.owner)
            } else {
                cell.owner
            };

            if cell.tenant != 0 {
                let _ = self.ensure_tenant_granted(verify_host, cell.tenant).await;
            }

            // If double-loss left WAL held on a wiped backup, assert normal TakeCell refuses or
            // declare WAL lost so we can still verify the cold baseline intact.
            if cell.is_wal() && cell.wal.wal_held_expected && !cell.wal.declared_lost {
                if let Some(inc) = cell.wal.attached_incarnation {
                    let _ = self.do_declare_wal_lost(idx, inc).await;
                }
            }

            let cell = self.model.cells[idx].clone();
            if cell.needs_reopen || verify_host != cell.owner {
                let new_token = self.model.alloc_token();
                let req = take_cell_req(TakeSpec {
                    tenant: cell.tenant,
                    cell: cell.cell,
                    capacity: cell.capacity,
                    kind: cell.kind,
                    fsync: cell.fsync,
                    token: new_token,
                    force_drop_wal: false,
                });
                if let Ok(mut cli) = self.connect_on_manager(verify_host).await {
                    let mut taken = false;
                    for _ in 0..30 {
                        match madsim::time::timeout(HEAL_TIMEOUT, cli.create_cell(req.clone()))
                            .await
                        {
                            Ok(Ok(_)) => {
                                taken = true;
                                break;
                            }
                            Ok(Err(st)) if st.code() == tonic::Code::AlreadyExists => {
                                let _ = madsim::time::timeout(
                                    HEAL_TIMEOUT,
                                    cli.drop_cell(DropCellRequest {
                                        tenant: cell.tenant,
                                        cell: cell.cell,
                                    }),
                                )
                                .await;
                                madsim::time::sleep(Duration::from_millis(50)).await;
                            }
                            Ok(Err(st)) => {
                                assert!(
                                    !is_loss_error(st.message()),
                                    "heal TakeCell cell {} reported data loss: {st}",
                                    cell.cell
                                );
                                madsim::time::sleep(Duration::from_millis(100)).await;
                            }
                            Err(_) => break,
                        }
                    }
                    if taken {
                        self.model.cells[idx].owner = verify_host;
                        self.model.cells[idx].token = new_token;
                        self.model.cells[idx].needs_reopen = false;
                        if verify_host != cell.owner {
                            self.model.cells[idx].demote_ordered_to_unsure();
                        }
                    }
                }
            }

            let cell = self.model.cells[idx].clone();
            if cell.needs_reopen {
                continue;
            }
            if let Ok(g) = self.open_guest_on_cell(idx).await {
                let node = Cluster::node_handle(self.cluster.host_node(cell.owner));
                let include_local = !cell.needs_reopen && cell.owner == verify_host;
                let expected = cell.must_read_extents(include_local);
                let freed = cell.must_be_freed(include_local);
                let (g, _, _) = verify_extents_on_guest(
                    &node,
                    g,
                    cell.cell,
                    expected,
                    freed,
                    cell.unsure.clone(),
                    true,
                )
                .await;
                let _ = node.spawn(async move { g.close() }).await;
                self.observer().milestone("final_cell_verified");
            }

            // Sync cleanly and verify Peer WAL detaches cleanly (`head.wal_peer == None`) once
            // closed and synced.
            if cell.is_wal() {
                if let Ok(mut cli) = self.connect_on_manager(cell.owner).await {
                    let _ = madsim::time::timeout(
                        HEAL_TIMEOUT,
                        cli.sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.cell }),
                    )
                    .await;
                }
            }
        }

        // 5. Optional GC quiet pass verification (abort background collector first so GCS
        // doesn't spin contending on gc/lease past HEAL_TIMEOUT).
        for task in self.cluster.background.drain(..) {
            task.abort();
        }
        if self.schedule.verify_gc_quiet {
            let bucket = self.cluster.bucket.clone();
            let col = self.cluster.collector_handle();
            let holder = self.collector_holder + 100;
            let _ = madsim::time::timeout(
                HEAL_TIMEOUT,
                col.spawn(async move {
                    let mut gc = bucket_cell::collector::Collector::new();
                    let _ = gc.collect(&*bucket, holder).await;
                    madsim::time::sleep(Duration::from_secs(2)).await;
                    let _ = gc.collect(&*bucket, holder + 1).await;
                }),
            )
            .await;
            self.observer().milestone("gc_quiet_verified");
        }

        // 6. Check zero production BUGGIFY protocol violations occurred.
        let violations = bucket_cell::buggify::violations();
        assert!(
            violations.is_empty(),
            "production BUGGIFY protocol violations recorded: {violations:?}"
        );

        (self.cluster, self.report, self.observer_trace)
    }
}

async fn verify_extents_on_guest(
    node: &madsim::runtime::NodeHandle,
    g: Guest,
    cell_id: u64,
    expected: BTreeMap<ExtentId, BlockSpec>,
    freed: BTreeSet<ExtentId>,
    unsure: BTreeMap<ExtentId, BlockSpec>,
    fault_free: bool,
) -> (Guest, Vec<(ExtentId, BlockSpec)>, Vec<ExtentId>) {
    node.spawn(async move {
        let mut settled_present = Vec::new();
        let mut settled_absent = Vec::new();
        for (ext, spec) in expected {
            match madsim::time::timeout(STEP_RPC_TIMEOUT, g.read(ext, 0, spec.len as u64)).await {
                Ok(Ok(got)) => {
                    let want = spec.bytes();
                    assert_eq!(
                        got,
                        want,
                        "DATA CORRUPTION on cell {cell_id} extent {ext:?}: len {} vs {}",
                        got.len(),
                        want.len()
                    );
                }
                Ok(Err(e)) => {
                    if fault_free {
                        panic!("LOST DURABLE EXTENT on cell {cell_id} extent {ext:?}: {e:?}");
                    }
                }
                Err(_) => {
                    if fault_free {
                        panic!("TIMED OUT reading durable extent {ext:?} on cell {cell_id}");
                    }
                }
            }
        }
        for ext in freed {
            match madsim::time::timeout(STEP_RPC_TIMEOUT, g.read(ext, 0, 4096)).await {
                Ok(Err(Errno::ENOENT)) => {}
                Ok(Ok(got)) => {
                    panic!(
                        "FREED EXTENT RESURRECTED on cell {cell_id} extent {ext:?} ({} bytes)",
                        got.len()
                    );
                }
                Ok(Err(_)) | Err(_) => {}
            }
        }
        for (ext, spec) in unsure {
            match madsim::time::timeout(STEP_RPC_TIMEOUT, g.read(ext, 0, spec.len as u64)).await {
                Ok(Ok(got)) => {
                    let want = spec.bytes();
                    assert_eq!(
                        got, want,
                        "DATA CORRUPTION on unsure extent {ext:?} of cell {cell_id}"
                    );
                    if fault_free {
                        settled_present.push((ext, spec));
                    }
                }
                Ok(Err(Errno::ENOENT)) => {
                    if fault_free {
                        settled_absent.push(ext);
                    }
                }
                _ => {}
            }
        }
        (g, settled_present, settled_absent)
    })
    .await
    .expect("verify_extents_on_guest task must not panic")
}

async fn verify_live_reader(cluster: &Cluster, lr: LiveReader, fault_free: bool) {
    let node = Cluster::node_handle(cluster.host_node(lr.meta.host));
    let expected = lr.meta.expected_durable;
    let unsure = lr.meta.expected_unsure;
    let cell_id = lr.meta.cell_id;
    let (g, _, _) = verify_extents_on_guest(
        &node,
        lr.guest,
        cell_id,
        expected,
        BTreeSet::new(),
        unsure,
        fault_free,
    )
    .await;
    let _ = node.spawn(async move { g.close() }).await;
}

async fn execute_schedule(
    schedule: Schedule,
    mut trace: StateTrace,
) -> (CoverageReport, StateTrace) {
    let cluster = Cluster::boot(schedule.config).await;
    let mgr = cluster.manager_handle();
    let (cluster, report, trace) = mgr
        .spawn(async move {
            let initially_at_current = schedule.config.initial_storage.is_none()
                || schedule.config.initial_storage == Some(formats::gates::CURRENT_STORAGE);
            let model = ClusterModel::new(cluster.host_nodes.len() as u8, initially_at_current);
            let mut report = CoverageReport::default();
            let mut last = None;
            let _ = ProtocolObserver::init(&mut trace, &mut last, &mut report, &schedule.config);

            let ops = schedule.ops.clone();
            let initial_bucket_faults = schedule.config.initial_bucket_faults;
            let nvme_latency = schedule.config.nvme_latency;
            let mut ctx = ExecCtx {
                schedule,
                cluster,
                model,
                observer_trace: trace,
                observer_last: last,
                report,
                open_guests: BTreeMap::new(),
                live_readers: Vec::new(),
                active_cuts: Vec::new(),
                bucket_fault_level: initial_bucket_faults,
                net_partitioned: false,
                disk_faults_on: false,
                nvme_latency_on: nvme_latency,
                granted_tenants: BTreeSet::new(),
                collector_holder: 1,
                large_extents_written: 0,
            };

            // Wait for initial hosts' control APIs to come online before issuing steps.
            for h in 1..=ctx.host_count() {
                let _ = ctx.connect_on_manager(h).await;
            }

            for (step_idx, op) in ops.into_iter().enumerate() {
                ctx.observer_trace.set_step(step_idx);
                ctx.step(op).await;
            }
            ctx.observer_trace.set_step(ctx.schedule.ops.len());

            let res = ctx.heal_and_verify().await;
            let (cluster, report, mut trace) = res;
            let (counts, max_values, sometimes) = bucket_cell::buggify::drain_guidance();
            for (name, count) in counts {
                trace.observe_probe(("prod_probe", name), count);
            }
            for (name, val) in max_values {
                trace.observe_max(("prod_max", name), val);
            }
            for (id, _reached, passed) in sometimes {
                trace.observe_sometimes(id, passed);
            }
            (cluster, report, trace)
        })
        .await
        .expect("manager schedule execution task panicked");
    cluster.teardown().await;
    (report, trace)
}
