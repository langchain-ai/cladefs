// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Programmatic seed corpus for the unified coverage-guided MadSim simulator.
//!
//! Each seed is authored in readable Rust [`Schedule`]s and encoded into the canonical fixed-width
//! byte tape (`tape::encode_schedule`) so the coverage-guided fuzzer starts from deep, valid,
//! multi-subsystem protocol states (Peer WAL, ephemeral migration/promotion, persistent handover,
//! versions/forks/pinned `VersionReader`s/GC, multi-tenant, GCS regional/zonal, storage v11->v12
//! ratchet, multi-disk JBOD, zombies/stale managers, reopen equivalence) on iteration 0.

use super::config::{BucketFaultLevel, ClusterConfig};
use super::coverage_guards::{BucketBackend, SimCellKind, SimCommit, SimFsync};
use super::ops::{
    DiskGovAction, HandoverAction, NetFaultKind, Op, PressureAction, Schedule, StaleAsk, WriteSize,
};
use super::tape;
use cladefs_core::config::RatchetPolicy;

fn base_schedule(seed: u64, config: ClusterConfig, ops: Vec<Op>) -> Schedule {
    Schedule { madsim_seed: seed, buggify_salt: 0x1234, config, ops, verify_gc_quiet: false }
}

/// Complete seed corpus spanning every active mode, config option, and distributed subsystem.
pub fn all_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    seeds.extend(peer_wal_seeds());
    seeds.extend(ephemeral_and_handover_seeds());
    seeds.extend(gc_forks_and_cleanup_seeds());
    seeds.extend(core_and_config_seeds());
    seeds
}

/// Seeds focused on distributed Peer WAL (`Fsync::Wal`, storage v12, drains, failovers, double
/// loss, cross-AZ preference, v11->v12 live ratchet, 96 KiB multi-part under bucket BlackHole).
pub fn peer_wal_seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // 1. Steady-state Peer WAL + 96 KiB multi-part commits under bucket BlackHole + cross-AZ +
    //    controlled SIGTERM backup drain (zero-pause B1 -> B2 handoff).
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.alternating_zones = true;
        cfg.nvme_latency = true;
        let ops = vec![
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Wal,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestOpen { cell_idx: 0 },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 1,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 2,
            },
            Op::BucketFault { level: BucketFaultLevel::BlackHole },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::MultiPart96K,
                burst_len: 2,
                salt: 3,
            },
            Op::BucketFault { level: BucketFaultLevel::Healthy },
            // Drain host 2 (zone-0, the cross-zone backup peer for host 1 in zone-1) -> B1 -> B2 handoff!
            Op::DrainHost { host: 2, restart_after: true },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 4,
            },
            Op::GuestReadVerify { cell_idx: 0 },
            Op::GuestClose { cell_idx: 0 },
            Op::SyncCell { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(101, cfg, ops)));
    }

    // 2. Uncontrolled writer crash + local NVMe loss -> surviving host remote recovery via
    //    PeerWalCheck + PeerWalFenceAndRead + PeerWalDrop.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.alternating_zones = true;
        cfg.nvme_latency = true;
        let ops = vec![
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Wal,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestOpen { cell_idx: 0 },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 11,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 12,
            },
            Op::BucketFault { level: BucketFaultLevel::BlackHole },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Medium16K,
                burst_len: 2,
                salt: 13,
            },
            // Kill writer (host 1) with total local NVMe loss.
            Op::CrashHost { host: 1, lose_disk: true, restart_now: false },
            Op::BucketFault { level: BucketFaultLevel::Healthy },
            // Host 3 takes over and recovers WAL tail remotely from backup peer (host 2).
            Op::TakeCell { cell_idx: 0, target_host: 3, force_drop_wal: false },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(102, cfg, ops)));
    }

    // 3. Double-node loss (writer + backup lost) -> WalHeld refusal naming incarnation UUID ->
    //    DeclareWalLost -> survivor recovers cold baseline cleanly.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.alternating_zones = true;
        let ops = vec![
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Wal,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestOpen { cell_idx: 0 },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 21,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 22,
            },
            Op::BucketFault { level: BucketFaultLevel::BlackHole },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 23,
            },
            // Simultaneous loss of host 1 (writer, zone-1) and host 2 (cross-zone backup, zone-0).
            Op::CrashHost { host: 1, lose_disk: true, restart_now: false },
            Op::CrashHost { host: 2, lose_disk: true, restart_now: false },
            Op::BucketFault { level: BucketFaultLevel::Healthy },
            // Host 3 tries normal take -> must be refused with WalHeld naming incarnation UUID.
            Op::TakeCell { cell_idx: 0, target_host: 3, force_drop_wal: false },
            Op::DeclareWalLost { cell_idx: 0 },
            Op::TakeCell { cell_idx: 0, target_host: 3, force_drop_wal: false },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(103, cfg, ops)));
    }

    // 4. Backup crash failover + writer continues committing + orphan self-drain on backup drain.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.alternating_zones = true;
        let ops = vec![
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Wal,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestOpen { cell_idx: 0 },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 31,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: 32,
            },
            // Crash backup (host 2) -> writer fails over to surviving host 3 / cold storage.
            Op::CrashHost { host: 2, lose_disk: false, restart_now: false },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: 33,
            },
            Op::AdvanceTime { millis: 500 },
            Op::RestartHost { host: 2 },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(104, cfg, ops)));
    }

    // 5. Storage v11 rolling-upgrade floor: Peer WAL refused pre-ratchet, ungated after RatchetBucket!
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.initial_storage = Some(formats::gates::OLDEST_WRITABLE_STORAGE);
        cfg.ratchet_policy = RatchetPolicy::Manual;
        let ops = vec![
            // Must fail on storage v11.
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Wal,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            // Ordered cell works on v11.
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 41,
            },
            // Live ratchet v11 -> v12!
            Op::RatchetBucket,
            // Now Peer WAL succeeds!
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Wal,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestWriteCommit {
                cell_idx: 1,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: 42,
            },
            Op::GuestReadVerify { cell_idx: 1 },
        ];
        out.push(tape::encode_schedule(&base_schedule(105, cfg, ops)));
    }

    // 6. Storage v11 rolling-upgrade floor -> live `SweepStorage` (dry-run + live shrink) while
    //    real `cladefsd` daemons hold active cells, versions, forks, and version readers!
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.initial_storage = Some(formats::gates::OLDEST_WRITABLE_STORAGE);
        cfg.ratchet_policy = RatchetPolicy::Manual;
        let ops = vec![
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: true,
            },
            Op::GuestOpen { cell_idx: 0 },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: 51,
            },
            Op::MakeVersion { cell_idx: 0, keep_last: 2 },
            Op::ForkCell {
                cell_idx: 0,
                ver_idx: 0,
                target_host: 2,
                target_tenant: 0,
                persistent: true,
                fsync: SimFsync::Ordered,
                warm: false,
            },
            Op::OpenVersionReader { cell_idx: 0, ver_idx: 0, on_host: 3 },
            // Dry-run sweep inspects storage-11 objects without mutating anything.
            Op::SweepStorage { dry_run: true, shrink: true },
            // Live sweep ratchets, rewrites, settles across daemon gates polls, and shrinks!
            Op::SweepStorage { dry_run: false, shrink: true },
            // Live writer on host 1 must keep committing without fencing, and Peer WAL now works!
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: 52,
            },
            Op::GuestReadVerify { cell_idx: 0 },
            Op::VerifyCloseVersionReader { reader_idx: 0 },
            Op::TakeCell { cell_idx: 0, target_host: 2, force_drop_wal: false },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(106, cfg, ops)));
    }

    out
}

/// Seeds focused on ephemeral live migration, promotion, aborts, decommission, and persistent cell
/// handover (pre-copy / cancel / quiesce / receive / abort).
pub fn ephemeral_and_handover_seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // 1. Ephemeral create -> write -> live migrate -> handover -> prepare promotion -> promote -> take!
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.ephemeral = true;
        cfg.extra_rw_disks = 1;
        let ops = vec![
            Op::CreateCell {
                host: 0,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: true,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: 51,
            },
            Op::MigrateEphemeral { cell_idx: 0, target_host: 1 },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 52,
            },
            Op::HandOverEphemeral { cell_idx: 0 },
            Op::GuestReadVerify { cell_idx: 0 },
            Op::PrepareEphemeralPromotion { cell_idx: 0 },
            Op::PromoteEphemeral { cell_idx: 0 },
            Op::TakeCell { cell_idx: 0, target_host: 2, force_drop_wal: false },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(201, cfg, ops)));
    }

    // 2. Ephemeral migration abort + promotion abort + disk wipe + DecommissionHost.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.ephemeral = true;
        let ops = vec![
            Op::CreateCell {
                host: 0,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: true,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 61,
            },
            Op::MigrateEphemeral { cell_idx: 0, target_host: 1 },
            Op::AbortEphemeralMigration { cell_idx: 0, try_handover_first: false },
            Op::PrepareEphemeralPromotion { cell_idx: 0 },
            Op::AbortEphemeralPromotion { cell_idx: 0 },
            Op::CrashHost { host: 0, lose_disk: true, restart_now: true },
            Op::DecommissionHost { inc_idx: 0 },
            Op::InspectHost { host: 1 },
        ];
        out.push(tape::encode_schedule(&base_schedule(202, cfg, ops)));
    }

    // 3. Persistent cell handover: PreCopyAndCancel, StartAndAbort, PreCopyAndCommit, CommitWithoutPreCopy.
    {
        let cfg = ClusterConfig::standard_3host();
        let ops = vec![
            Op::CreateCell {
                host: 0,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: 71,
            },
            Op::HandoverCell {
                cell_idx: 0,
                target_host: 1,
                action: HandoverAction::PreCopyAndCancel,
            },
            Op::HandoverCell { cell_idx: 0, target_host: 1, action: HandoverAction::StartAndAbort },
            Op::HandoverCell {
                cell_idx: 0,
                target_host: 1,
                action: HandoverAction::PreCopyAndCommit,
            },
            Op::GuestReadVerify { cell_idx: 0 },
            Op::HandoverCell {
                cell_idx: 0,
                target_host: 2,
                action: HandoverAction::CommitWithoutPreCopy,
            },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(203, cfg, ops)));
    }

    out
}

/// Seeds focused on versions, cross-host/cross-tenant forks, pinned `VersionReader`s, inline
/// cleanup, `cladefs-gc` collector passes (including dying collector), and `Kind::Sqlite`/`Memory`.
pub fn gc_forks_and_cleanup_seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // 1. SQLite cell + MakeVersion + pinned VersionReader + parent frees + DropVersion + GC +
    //    verify pinned reader intact + cross-tenant shared fork.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.inline_cleanup = true;
        cfg.tight_part_cache = true;
        let mut sched = base_schedule(
            301,
            cfg,
            vec![
                Op::CreateCell {
                    host: 1,
                    tenant: 0,
                    kind: SimCellKind::Sqlite,
                    fsync: SimFsync::Ordered,
                    ephemeral: false,
                    large_cap: false,
                    short_upload_interval: true,
                },
                Op::GuestWriteCommit {
                    cell_idx: 0,
                    commit: SimCommit::Uploaded,
                    size: WriteSize::Block4K,
                    burst_len: 2,
                    salt: 81,
                },
                Op::MakeVersion { cell_idx: 0, keep_last: 0 },
                Op::ShareVersion { cell_idx: 0, ver_idx: 0, shared: true },
                Op::WarmVersion { cell_idx: 0, ver_idx: 0, on_host: 2 },
                Op::OpenVersionReader { cell_idx: 0, ver_idx: 0, on_host: 2 },
                Op::ReadOnlyOpenVerify { cell_idx: 0, on_host: 3 },
                Op::TenantControl { host: 2, tenant: 1, grant: true },
                Op::ForkCell {
                    cell_idx: 0,
                    ver_idx: 0,
                    target_host: 2,
                    target_tenant: 0,
                    persistent: true,
                    fsync: SimFsync::Ordered,
                    warm: true,
                },
                Op::GuestFreeCommit { cell_idx: 0, commit: SimCommit::Uploaded },
                Op::DropVersion { cell_idx: 0, ver_idx: 0 },
                Op::CollectPass { cell_idx: 0, one_cell: true, kill_midway: false },
                Op::VerifyCloseVersionReader { reader_idx: 0 },
                Op::ListVersions { cell_idx: 0, on_host: 3 },
                Op::GuestReadVerify { cell_idx: 1 },
            ],
        );
        sched.verify_gc_quiet = true;
        out.push(tape::encode_schedule(&sched));
    }

    // 2. Kind::Memory cell + LargeExtent + MakePublic + dying collector + ShredCell + ForgetTenantKeys.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.compress_segments = false;
        cfg.defer_warm = true;
        let ops = vec![
            Op::CreateCell {
                host: 0,
                tenant: 0,
                kind: SimCellKind::Memory,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: true,
                short_upload_interval: false,
            },
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::LargeExtent,
                burst_len: 1,
                salt: 91,
            },
            Op::MakePublic { cell_idx: 0 },
            Op::ResizeCell { cell_idx: 1, grow_steps: 2 },
            Op::PlaceCell { cell_idx: 1 },
            Op::StatCell { cell_idx: 1 },
            Op::CollectPass { cell_idx: 0, one_cell: false, kill_midway: true },
            Op::CollectPass { cell_idx: 0, one_cell: false, kill_midway: false },
            Op::ShredCell { cell_idx: 1 },
            Op::ForgetTenantKeys { host: 0, tenant: 1 },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(302, cfg, ops)));
    }

    out
}

/// Seeds covering real deployment configs (GCS regional/zonal, scoped site peers, multi-disk JBOD,
/// disk/memory governor pressure, zombies/stale managers/rival takes, reopen equivalence).
pub fn core_and_config_seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // 1. GCS Regional + scoped site SetScopedPeers + multi-disk JBOD + DiskGovernance +
    //    GovernorPressure + CheckReopenEquivalence.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.host_count = 2;
        cfg.bucket = BucketBackend::GcsRegional;
        cfg.scoped_site = true;
        cfg.nvme_part_cache = true;
        cfg.extra_rw_disks = 2;
        cfg.more_cache_shards = 1;
        let ops = vec![
            Op::CreateCell {
                host: 0,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::SetPeers { host: 0, peer_mask: 0b11 },
            Op::DiskGovernance { host: 0, action: DiskGovAction::ListOnly },
            Op::DiskGovernance { host: 0, action: DiskGovAction::SetDrain },
            Op::DiskGovernance { host: 0, action: DiskGovAction::SetReadWrite },
            Op::GovernorPressure { host: 0, action: PressureAction::TightMemory { mib: 24 } },
            Op::GovernorPressure { host: 0, action: PressureAction::ShrinkMemory },
            Op::GovernorPressure { host: 0, action: PressureAction::WeightsAndInFlight },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: 101,
            },
            Op::GovernorPressure { host: 0, action: PressureAction::LiftAll },
            Op::NetworkFault { kind: NetFaultKind::CutFromGcs { host: 0 } },
            Op::NetworkFault { kind: NetFaultKind::Heal },
            Op::CheckReopenEquivalence { host: 0 },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(401, cfg, ops)));
    }

    // 2. GCS Zonal + PauseHost (zombie) + RivalTake + StaleManagerAsk + DropCell + DeleteCell + DiskFault.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.host_count = 3;
        cfg.bucket = BucketBackend::GcsZonal;
        let ops = vec![
            Op::CreateCell {
                host: 0,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 111,
            },
            Op::PauseHost { host: 0, millis: 100 },
            Op::RivalTake { cell_idx: 0, rival_host: 1 },
            Op::StaleManagerAsk {
                cell_idx: 0,
                host: 0,
                ask: StaleAsk::TakeBackOldToken,
                pause: false,
            },
            Op::DiskFault { io_faults: true, nvme_latency: true, crash_cut: true },
            Op::DiskFault { io_faults: false, nvme_latency: false, crash_cut: false },
            Op::DropCell { cell_idx: 0 },
            Op::TakeCell { cell_idx: 0, target_host: 2, force_drop_wal: false },
            Op::DeleteCell { cell_idx: 1 },
            Op::GuestReadVerify { cell_idx: 0 },
        ];
        out.push(tape::encode_schedule(&base_schedule(402, cfg, ops)));
    }

    // 3. InMemorySpaced (GCS 1s same-key rewrite spacing) + TenantControl Revoke + InspectHost.
    {
        let mut cfg = ClusterConfig::standard_3host();
        cfg.host_count = 2;
        cfg.bucket = BucketBackend::InMemorySpaced;
        let ops = vec![
            Op::TenantControl { host: 0, tenant: 1, grant: true },
            Op::CreateCell {
                host: 0,
                tenant: 1,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            },
            Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: 121,
            },
            Op::InspectHost { host: 0 },
            Op::TenantControl { host: 0, tenant: 1, grant: false },
        ];
        out.push(tape::encode_schedule(&base_schedule(403, cfg, ops)));
    }

    out
}

/// Canonical 6-byte encoded `Op` templates fed into `FuzzConfig::dictionary` so guided
/// `RecordMutOp::AppendDict` mutations inject structurally valid high-signal distributed
/// operations (e.g. `LargeExtent` commits, `GuestFreeCommit`, `BucketFault::BlackHole`,
/// `DrainHost`, `CrashHost { lose_disk: true }`, `TakeCell`, `ForkCell`, `MigrateEphemeral`)
/// instead of burning iterations on random unmapped bytes.
pub fn op_dictionary() -> Vec<Vec<u8>> {
    let ops = [
        // Cell creation across modes
        Op::CreateCell {
            host: 1,
            tenant: 0,
            kind: SimCellKind::Disk,
            fsync: SimFsync::Wal,
            ephemeral: false,
            large_cap: false,
            short_upload_interval: false,
        },
        Op::CreateCell {
            host: 1,
            tenant: 0,
            kind: SimCellKind::Disk,
            fsync: SimFsync::Ordered,
            ephemeral: false,
            large_cap: false,
            short_upload_interval: false,
        },
        Op::CreateCell {
            host: 1,
            tenant: 0,
            kind: SimCellKind::Disk,
            fsync: SimFsync::Ordered,
            ephemeral: true,
            large_cap: false,
            short_upload_interval: false,
        },
        // Guest I/O across sizes & durability barriers (including LargeExtent & GuestFreeCommit)
        Op::GuestOpen { cell_idx: 0 },
        Op::GuestClose { cell_idx: 0 },
        Op::GuestWriteCommit {
            cell_idx: 0,
            commit: SimCommit::Uploaded,
            size: WriteSize::Block4K,
            burst_len: 1,
            salt: 1,
        },
        Op::GuestWriteCommit {
            cell_idx: 0,
            commit: SimCommit::Ordered,
            size: WriteSize::Block4K,
            burst_len: 2,
            salt: 2,
        },
        Op::GuestWriteCommit {
            cell_idx: 0,
            commit: SimCommit::Ordered,
            size: WriteSize::MultiPart96K,
            burst_len: 1,
            salt: 3,
        },
        Op::GuestWriteCommit {
            cell_idx: 0,
            commit: SimCommit::Ordered,
            size: WriteSize::LargeExtent,
            burst_len: 1,
            salt: 4,
        },
        Op::GuestFreeCommit { cell_idx: 0, commit: SimCommit::Ordered },
        Op::GuestFreeCommit { cell_idx: 0, commit: SimCommit::Uploaded },
        Op::GuestReadVerify { cell_idx: 0 },
        Op::SyncCell { cell_idx: 0 },
        // Bucket, network, and host faults + Peer WAL drains/recovery (`pick_host` maps 1..=N
        // directly to host1..=hostN, so explicit 1, 2, 3 target writer, backup, and 3rd peer).
        Op::BucketFault { level: BucketFaultLevel::BlackHole },
        Op::BucketFault { level: BucketFaultLevel::Heavy },
        Op::BucketFault { level: BucketFaultLevel::Healthy },
        Op::CrashHost { host: 1, lose_disk: true, restart_now: false },
        Op::CrashHost { host: 1, lose_disk: false, restart_now: false },
        Op::CrashHost { host: 2, lose_disk: true, restart_now: false },
        Op::CrashHost { host: 2, lose_disk: false, restart_now: false },
        Op::CrashHost { host: 3, lose_disk: true, restart_now: false },
        Op::RestartHost { host: 1 },
        Op::RestartHost { host: 2 },
        Op::DrainHost { host: 2, restart_after: false },
        Op::DrainHost { host: 3, restart_after: false },
        Op::DeclareWalLost { cell_idx: 0 },
        Op::TakeCell { cell_idx: 0, target_host: 1, force_drop_wal: false },
        Op::TakeCell { cell_idx: 0, target_host: 2, force_drop_wal: false },
        Op::TakeCell { cell_idx: 0, target_host: 3, force_drop_wal: false },
        Op::TakeCell { cell_idx: 0, target_host: 2, force_drop_wal: true },
        Op::RivalTake { cell_idx: 0, rival_host: 2 },
        Op::RatchetBucket,
        Op::SweepStorage { dry_run: true, shrink: true },
        Op::SweepStorage { dry_run: false, shrink: true },
        Op::SweepStorage { dry_run: false, shrink: false },
        Op::AdvanceTime { millis: 500 },
        Op::AdvanceTime { millis: 1500 },
        // Versions, forks, GC, ephemeral, handover
        Op::MakeVersion { cell_idx: 0, keep_last: 2 },
        Op::ForkCell {
            cell_idx: 0,
            ver_idx: 0,
            target_host: 2,
            target_tenant: 0,
            persistent: true,
            fsync: SimFsync::Wal,
            warm: false,
        },
        Op::CollectPass { cell_idx: 0, one_cell: false, kill_midway: false },
        Op::MigrateEphemeral { cell_idx: 0, target_host: 2 },
        Op::HandOverEphemeral { cell_idx: 0 },
        Op::PrepareEphemeralPromotion { cell_idx: 0 },
        Op::PromoteEphemeral { cell_idx: 0 },
        Op::HandoverCell { cell_idx: 0, target_host: 2, action: HandoverAction::PreCopyAndCommit },
        Op::NetworkFault { kind: NetFaultKind::CutHost { host: 1 } },
        Op::NetworkFault { kind: NetFaultKind::Heal },
    ];
    ops.into_iter().map(|op| tape::encode_op(op).to_vec()).collect()
}
