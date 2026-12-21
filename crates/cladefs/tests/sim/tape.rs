// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Fixed-width bidirectional byte-tape codec (`HEADER_LEN = 16`, `RECORD_LEN = 6`) for
//! `fuzz_engine::RecordLayout`.
//!
//! - `decode_schedule(bytes)` deterministically maps ANY byte slice to a valid [`Schedule`] across
//!   all active `ClusterConfig` options, `Fsync` modes, `CellKind`s, storage versions, and `Op`s.
//! - `encode_schedule(&schedule)` encodes hand-crafted Rust seed schedules into compact binary
//!   tapes for the coverage-guided seed corpus (preserving exact round-trip semantics).

use super::config::{BucketFaultLevel, ClusterConfig};
use super::coverage_guards::{BucketBackend, RATCHET_POLICIES, SimCellKind, SimCommit, SimFsync};
use super::ops::{
    DiskGovAction, HandoverAction, NetFaultKind, Op, PressureAction, Schedule, StaleAsk, WriteSize,
};
use cladefs_core::config::RatchetPolicy;
use fuzz_engine::InputCursor;

/// Fixed schedule header size in bytes (`fuzz_engine::RecordLayout::header_bytes`).
pub const HEADER_LEN: usize = 16;
/// Fixed per-op record size in bytes (`fuzz_engine::RecordLayout::record_bytes`).
pub const RECORD_LEN: usize = 6;
/// Upper bound on ops decoded from one fuzz tape to keep per-input runtime fast.
pub const MAX_TAPE_OPS: usize = 40;
/// Maximum byte length of a fuzz tape (`HEADER_LEN + MAX_TAPE_OPS * RECORD_LEN`).
pub const MAX_TAPE_BYTES: usize = HEADER_LEN + MAX_TAPE_OPS * RECORD_LEN;

/// Decodes `input` into a deterministic [`Schedule`].
pub fn decode_schedule(input: &[u8]) -> Schedule {
    let mut cur = InputCursor::new(input);
    let madsim_seed = u64::from(cur.u32());
    let buggify_salt = cur.u16();
    let flags_a = cur.u16();
    let flags_b = cur.u16();
    let backend_byte = cur.u8();
    let fault_byte = cur.u8();
    let disk_byte = cur.u8();
    let storage_byte = cur.u8();
    let _reserved = cur.u16();

    let host_count = 2 + ((flags_a & 0x03) as u8 % 3); // 2..=4 hosts
    let peers = (flags_a & 0x04) != 0;
    let scoped_site = peers && (flags_a & 0x08) != 0;
    let alternating_zones = peers && (flags_a & 0x10) != 0;
    let part_cache = (flags_a & 0x20) != 0;
    let nvme_part_cache = (flags_a & 0x40) != 0;
    let tight_part_cache = (flags_a & 0x80) != 0;
    let ephemeral = peers && (flags_a & 0x0100) != 0;
    let compress_segments = (flags_a & 0x0200) == 0; // default true when 0
    let defer_warm = (flags_a & 0x0400) != 0;
    let inline_cleanup = (flags_a & 0x0800) == 0; // default true when 0
    let buggify = (flags_a & 0x1000) != 0;
    let nvme_latency = (flags_a & 0x2000) != 0;
    let background_collector = (flags_a & 0x4000) != 0;
    let verify_gc_quiet = (flags_a & 0x8000) != 0;

    let ratchet_policy = RATCHET_POLICIES[(usize::from(flags_b) & 1) % RATCHET_POLICIES.len()];
    // Bias in-memory buckets heavily for fuzz throughput, while still hitting Spaced + GCS Reg/Zon.
    let bucket = match backend_byte % 8 {
        0..=4 => BucketBackend::InMemory,
        5 => BucketBackend::InMemorySpaced,
        6 => BucketBackend::GcsRegional,
        _ => BucketBackend::GcsZonal,
    };
    let initial_bucket_faults = BucketFaultLevel::from_index(fault_byte);
    let extra_rw_disks = disk_byte % 3; // 0..=2
    let more_cache_shards = (disk_byte >> 4) & 1; // 0..=1
    let initial_storage = match storage_byte % 4 {
        3 => Some(formats::gates::OLDEST_WRITABLE_STORAGE),
        _ => None, // latest CURRENT_STORAGE
    };

    let config = ClusterConfig {
        host_count,
        bucket,
        peers,
        scoped_site,
        alternating_zones,
        part_cache,
        nvme_part_cache,
        tight_part_cache,
        ephemeral,
        extra_rw_disks,
        more_cache_shards,
        compress_segments,
        defer_warm,
        inline_cleanup,
        ratchet_policy,
        initial_storage,
        buggify,
        initial_bucket_faults,
        nvme_latency,
        memory_mib: 96,
        background_collector,
    };

    let tail = if input.len() > HEADER_LEN { &input[HEADER_LEN..] } else { &[] };
    let rec_count = (tail.len() / RECORD_LEN).min(MAX_TAPE_OPS);
    let mut ops = Vec::with_capacity(rec_count.max(1));
    for chunk in tail.chunks_exact(RECORD_LEN).take(MAX_TAPE_OPS) {
        ops.push(decode_op(chunk, host_count));
    }
    if ops.is_empty() {
        ops.push(Op::CreateCell {
            host: 1,
            tenant: 0,
            kind: SimCellKind::Disk,
            fsync: if peers { SimFsync::Wal } else { SimFsync::Ordered },
            ephemeral: false,
            large_cap: false,
            short_upload_interval: false,
        });
    }

    Schedule { madsim_seed, buggify_salt, config, ops, verify_gc_quiet }
}

fn decode_op(r: &[u8], host_count: u8) -> Op {
    let hc = host_count.max(2);
    let host_of = |b: u8| (b % hc) + 1;
    let tag = usize::from(r[0]) % Op::VARIANT_COUNT;
    let a = r[1];
    let b = r[2];
    let c = r[3];
    let d = r[4];
    let e = r[5];

    match tag {
        0 => Op::CreateCell {
            host: host_of(a),
            tenant: b % 3,
            kind: SimCellKind::from_index(c & 0x03),
            fsync: SimFsync::from_index((c >> 2) & 0x03),
            ephemeral: (c & 0x10) != 0,
            large_cap: (c & 0x20) != 0,
            short_upload_interval: (c & 0x40) != 0,
        },
        1 => Op::TakeCell { cell_idx: a, target_host: host_of(b), force_drop_wal: (c & 1) != 0 },
        2 => Op::PlaceCell { cell_idx: a },
        3 => Op::DropCell { cell_idx: a },
        4 => Op::DeleteCell { cell_idx: a },
        5 => Op::ResizeCell { cell_idx: a, grow_steps: (b % 3) + 1 },
        6 => Op::StatCell { cell_idx: a },
        7 => Op::SyncCell { cell_idx: a },
        8 => Op::MakePublic { cell_idx: a },
        9 => Op::MakeVersion { cell_idx: a, keep_last: b % 4 },
        10 => Op::ListVersions { cell_idx: a, on_host: host_of(b) },
        11 => Op::DropVersion { cell_idx: a, ver_idx: b },
        12 => Op::ShareVersion { cell_idx: a, ver_idx: b, shared: (c & 1) == 0 },
        13 => Op::WarmVersion { cell_idx: a, ver_idx: b, on_host: host_of(c) },
        14 => Op::ForkCell {
            cell_idx: a,
            ver_idx: b,
            target_host: host_of(c),
            target_tenant: d % 3,
            persistent: (e & 0x01) == 0,
            fsync: SimFsync::from_index((e >> 1) & 0x03),
            warm: (e & 0x08) != 0,
        },
        15 => Op::OpenVersionReader { cell_idx: a, ver_idx: b, on_host: host_of(c) },
        16 => Op::VerifyCloseVersionReader { reader_idx: a },
        17 => Op::ReadOnlyOpenVerify { cell_idx: a, on_host: host_of(b) },
        18 => Op::GuestOpen { cell_idx: a },
        19 => Op::GuestClose { cell_idx: a },
        20 => Op::GuestWriteCommit {
            cell_idx: a,
            commit: SimCommit::from_index(b & 1),
            size: WriteSize::from_index(c),
            burst_len: (d % 4) + 1,
            salt: e,
        },
        21 => Op::GuestFreeCommit { cell_idx: a, commit: SimCommit::from_index(b & 1) },
        22 => Op::GuestReadVerify { cell_idx: a },
        23 => Op::MigrateEphemeral { cell_idx: a, target_host: host_of(b) },
        24 => Op::HandOverEphemeral { cell_idx: a },
        25 => Op::AbortEphemeralMigration { cell_idx: a, try_handover_first: (b & 1) != 0 },
        26 => Op::PrepareEphemeralPromotion { cell_idx: a },
        27 => Op::PromoteEphemeral { cell_idx: a },
        28 => Op::AbortEphemeralPromotion { cell_idx: a },
        29 => Op::DecommissionHost { inc_idx: a },
        30 => Op::HandoverCell {
            cell_idx: a,
            target_host: host_of(b),
            action: match c % 4 {
                0 => HandoverAction::PreCopyAndCommit,
                1 => HandoverAction::PreCopyAndCancel,
                2 => HandoverAction::CommitWithoutPreCopy,
                _ => HandoverAction::StartAndAbort,
            },
        },
        31 => Op::DrainHost { host: host_of(a), restart_after: (b & 1) != 0 },
        32 => Op::DeclareWalLost { cell_idx: a },
        33 => Op::SetPeers { host: host_of(a), peer_mask: b.max(1) },
        34 => Op::DiskGovernance {
            host: host_of(a),
            action: match b % 4 {
                0 => DiskGovAction::ListOnly,
                1 => DiskGovAction::SetDrain,
                2 => DiskGovAction::SetReadWrite,
                _ => DiskGovAction::CapAndClear,
            },
        },
        35 => Op::GovernorPressure {
            host: host_of(a),
            action: match b % 5 {
                0 => PressureAction::TightMemory { mib: 4 + (c % 28) },
                1 => PressureAction::ShrinkMemory,
                2 => PressureAction::TightDisk { mib: 4 + (c % 60) },
                3 => PressureAction::WeightsAndInFlight,
                _ => PressureAction::LiftAll,
            },
        },
        36 => Op::TenantControl { host: host_of(a), tenant: (b % 2) + 1, grant: (c & 1) == 0 },
        37 => Op::InspectHost { host: host_of(a) },
        38 => Op::ShredCell { cell_idx: a },
        39 => Op::ForgetTenantKeys { host: host_of(a), tenant: (b % 2) + 1 },
        40 => Op::CollectPass { cell_idx: a, one_cell: (b & 1) != 0, kill_midway: (c & 1) != 0 },
        41 => Op::RatchetBucket,
        42 => Op::CheckReopenEquivalence { host: host_of(a) },
        43 => {
            Op::CrashHost { host: host_of(a), lose_disk: (b & 1) != 0, restart_now: (c & 1) != 0 }
        }
        44 => Op::RestartHost { host: host_of(a) },
        45 => Op::PauseHost { host: host_of(a), millis: 50 + u16::from(b) * 10 },
        46 => Op::StaleManagerAsk {
            cell_idx: a,
            host: host_of(b),
            ask: match c % 3 {
                0 => StaleAsk::Sync,
                1 => StaleAsk::Delete,
                _ => StaleAsk::TakeBackOldToken,
            },
            pause: (d & 1) != 0,
        },
        47 => Op::RivalTake { cell_idx: a, rival_host: host_of(b) },
        48 => Op::NetworkFault {
            kind: match a % 7 {
                0 => NetFaultKind::Heal,
                1 => NetFaultKind::CutHost { host: host_of(b) },
                2 => NetFaultKind::OneWayIn { host: host_of(b) },
                3 => NetFaultKind::OneWayOut { host: host_of(b) },
                4 => NetFaultKind::Shifting { host_a: host_of(b), host_b: host_of(c) },
                5 => NetFaultKind::Lossy { rate_pct: 1 + (b % 10), latency_ms: 5 + (c % 80) },
                _ => NetFaultKind::CutFromGcs { host: host_of(b) },
            },
        },
        49 => Op::BucketFault { level: BucketFaultLevel::from_index(a) },
        50 => Op::DiskFault {
            io_faults: (a & 1) != 0,
            nvme_latency: (b & 1) != 0,
            crash_cut: (c & 1) != 0,
        },
        51 => Op::AdvanceTime { millis: 50 + u16::from(a) * 25 },
        _ => Op::SweepStorage { dry_run: (a & 1) != 0, shrink: (b & 1) == 0 },
    }
}

/// Encodes a [`Schedule`] into the canonical fixed-width byte tape format so hand-crafted Rust
/// seeds and regression scenarios feed directly into `fuzz_engine`.
pub fn encode_schedule(schedule: &Schedule) -> Vec<u8> {
    let c = &schedule.config;
    let mut out = Vec::with_capacity(HEADER_LEN + schedule.ops.len() * RECORD_LEN);
    out.extend_from_slice(&(schedule.madsim_seed as u32).to_le_bytes());
    out.extend_from_slice(&schedule.buggify_salt.to_le_bytes());

    let host_bits = u16::from(c.host_count.saturating_sub(2).min(2));
    let mut flags_a = host_bits;
    if c.peers {
        flags_a |= 0x04;
    }
    if c.scoped_site {
        flags_a |= 0x08;
    }
    if c.alternating_zones {
        flags_a |= 0x10;
    }
    if c.part_cache {
        flags_a |= 0x20;
    }
    if c.nvme_part_cache {
        flags_a |= 0x40;
    }
    if c.tight_part_cache {
        flags_a |= 0x80;
    }
    if c.ephemeral {
        flags_a |= 0x0100;
    }
    if !c.compress_segments {
        flags_a |= 0x0200;
    }
    if c.defer_warm {
        flags_a |= 0x0400;
    }
    if !c.inline_cleanup {
        flags_a |= 0x0800;
    }
    if c.buggify {
        flags_a |= 0x1000;
    }
    if c.nvme_latency {
        flags_a |= 0x2000;
    }
    if c.background_collector {
        flags_a |= 0x4000;
    }
    if schedule.verify_gc_quiet {
        flags_a |= 0x8000;
    }
    out.extend_from_slice(&flags_a.to_le_bytes());

    let flags_b: u16 = match c.ratchet_policy {
        RatchetPolicy::Manual => 0,
        RatchetPolicy::Latest => 1,
    };
    out.extend_from_slice(&flags_b.to_le_bytes());

    let backend_byte: u8 = match c.bucket {
        BucketBackend::InMemory => 0,
        BucketBackend::InMemorySpaced => 5,
        BucketBackend::GcsRegional => 6,
        BucketBackend::GcsZonal => 7,
    };
    out.push(backend_byte);
    let fault_byte: u8 = match c.initial_bucket_faults {
        BucketFaultLevel::Healthy => 0,
        BucketFaultLevel::Light => 1,
        BucketFaultLevel::Medium => 2,
        BucketFaultLevel::Heavy => 3,
        BucketFaultLevel::BlackHole => 4,
    };
    out.push(fault_byte);
    let disk_byte = (c.extra_rw_disks.min(2)) | ((c.more_cache_shards.min(1)) << 4);
    out.push(disk_byte);
    let storage_byte = if c.initial_storage.is_some() { 3 } else { 0 };
    out.push(storage_byte);
    out.extend_from_slice(&0u16.to_le_bytes());
    debug_assert_eq!(out.len(), HEADER_LEN);

    for op in &schedule.ops {
        out.extend_from_slice(&encode_op(*op));
    }
    out
}

pub fn encode_op(op: Op) -> [u8; RECORD_LEN] {
    let h = |host: u8| host.saturating_sub(1);
    let tag = op.tag();
    let kind_idx = |k: SimCellKind| match k {
        SimCellKind::Disk => 0u8,
        SimCellKind::Memory => 1,
        SimCellKind::Sqlite => 2,
    };
    let fsync_idx = |f: SimFsync| match f {
        SimFsync::Ordered => 0u8,
        SimFsync::Wal => 1,
    };
    let commit_idx = |c: SimCommit| match c {
        SimCommit::Ordered => 0u8,
        SimCommit::Uploaded => 1,
    };
    let size_idx = |s: WriteSize| match s {
        WriteSize::Block4K => 0u8,
        WriteSize::Medium16K => 1,
        WriteSize::MultiPart96K => 2,
        WriteSize::LargeExtent => 3,
    };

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
            let mut flags = kind_idx(kind) | (fsync_idx(fsync) << 2);
            if ephemeral {
                flags |= 0x10;
            }
            if large_cap {
                flags |= 0x20;
            }
            if short_upload_interval {
                flags |= 0x40;
            }
            [tag, h(host), tenant, flags, 0, 0]
        }
        Op::TakeCell { cell_idx, target_host, force_drop_wal } => {
            [tag, cell_idx, h(target_host), u8::from(force_drop_wal), 0, 0]
        }
        Op::PlaceCell { cell_idx }
        | Op::DropCell { cell_idx }
        | Op::DeleteCell { cell_idx }
        | Op::StatCell { cell_idx }
        | Op::SyncCell { cell_idx }
        | Op::MakePublic { cell_idx }
        | Op::GuestOpen { cell_idx }
        | Op::GuestClose { cell_idx }
        | Op::GuestReadVerify { cell_idx }
        | Op::HandOverEphemeral { cell_idx }
        | Op::PrepareEphemeralPromotion { cell_idx }
        | Op::PromoteEphemeral { cell_idx }
        | Op::AbortEphemeralPromotion { cell_idx }
        | Op::DeclareWalLost { cell_idx }
        | Op::ShredCell { cell_idx } => [tag, cell_idx, 0, 0, 0, 0],
        Op::ResizeCell { cell_idx, grow_steps } => {
            [tag, cell_idx, grow_steps.saturating_sub(1), 0, 0, 0]
        }
        Op::MakeVersion { cell_idx, keep_last } => [tag, cell_idx, keep_last, 0, 0, 0],
        Op::ListVersions { cell_idx, on_host } | Op::ReadOnlyOpenVerify { cell_idx, on_host } => {
            [tag, cell_idx, h(on_host), 0, 0, 0]
        }
        Op::DropVersion { cell_idx, ver_idx } => [tag, cell_idx, ver_idx, 0, 0, 0],
        Op::ShareVersion { cell_idx, ver_idx, shared } => {
            [tag, cell_idx, ver_idx, u8::from(!shared), 0, 0]
        }
        Op::WarmVersion { cell_idx, ver_idx, on_host }
        | Op::OpenVersionReader { cell_idx, ver_idx, on_host } => {
            [tag, cell_idx, ver_idx, h(on_host), 0, 0]
        }
        Op::ForkCell { cell_idx, ver_idx, target_host, target_tenant, persistent, fsync, warm } => {
            let mut flags = u8::from(!persistent) | (fsync_idx(fsync) << 1);
            if warm {
                flags |= 0x08;
            }
            [tag, cell_idx, ver_idx, h(target_host), target_tenant, flags]
        }
        Op::VerifyCloseVersionReader { reader_idx } => [tag, reader_idx, 0, 0, 0, 0],
        Op::GuestWriteCommit { cell_idx, commit, size, burst_len, salt } => {
            [tag, cell_idx, commit_idx(commit), size_idx(size), burst_len.saturating_sub(1), salt]
        }
        Op::GuestFreeCommit { cell_idx, commit } => [tag, cell_idx, commit_idx(commit), 0, 0, 0],
        Op::MigrateEphemeral { cell_idx, target_host } => [tag, cell_idx, h(target_host), 0, 0, 0],
        Op::AbortEphemeralMigration { cell_idx, try_handover_first } => {
            [tag, cell_idx, u8::from(try_handover_first), 0, 0, 0]
        }
        Op::DecommissionHost { inc_idx } => [tag, inc_idx, 0, 0, 0, 0],
        Op::HandoverCell { cell_idx, target_host, action } => {
            let a = match action {
                HandoverAction::PreCopyAndCommit => 0,
                HandoverAction::PreCopyAndCancel => 1,
                HandoverAction::CommitWithoutPreCopy => 2,
                HandoverAction::StartAndAbort => 3,
            };
            [tag, cell_idx, h(target_host), a, 0, 0]
        }
        Op::DrainHost { host, restart_after } => [tag, h(host), u8::from(restart_after), 0, 0, 0],
        Op::SetPeers { host, peer_mask } => [tag, h(host), peer_mask, 0, 0, 0],
        Op::DiskGovernance { host, action } => {
            let a = match action {
                DiskGovAction::ListOnly => 0,
                DiskGovAction::SetDrain => 1,
                DiskGovAction::SetReadWrite => 2,
                DiskGovAction::CapAndClear => 3,
            };
            [tag, h(host), a, 0, 0, 0]
        }
        Op::GovernorPressure { host, action } => match action {
            PressureAction::TightMemory { mib } => [tag, h(host), 0, mib.saturating_sub(4), 0, 0],
            PressureAction::ShrinkMemory => [tag, h(host), 1, 0, 0, 0],
            PressureAction::TightDisk { mib } => [tag, h(host), 2, mib.saturating_sub(4), 0, 0],
            PressureAction::WeightsAndInFlight => [tag, h(host), 3, 0, 0, 0],
            PressureAction::LiftAll => [tag, h(host), 4, 0, 0, 0],
        },
        Op::TenantControl { host, tenant, grant } => {
            [tag, h(host), tenant.saturating_sub(1), u8::from(!grant), 0, 0]
        }
        Op::InspectHost { host }
        | Op::CheckReopenEquivalence { host }
        | Op::RestartHost { host } => [tag, h(host), 0, 0, 0, 0],
        Op::ForgetTenantKeys { host, tenant } => [tag, h(host), tenant.saturating_sub(1), 0, 0, 0],
        Op::CollectPass { cell_idx, one_cell, kill_midway } => {
            [tag, cell_idx, u8::from(one_cell), u8::from(kill_midway), 0, 0]
        }
        Op::RatchetBucket => [tag, 0, 0, 0, 0, 0],
        Op::CrashHost { host, lose_disk, restart_now } => {
            [tag, h(host), u8::from(lose_disk), u8::from(restart_now), 0, 0]
        }
        Op::PauseHost { host, millis } => {
            [tag, h(host), (millis.saturating_sub(50) / 10).min(255) as u8, 0, 0, 0]
        }
        Op::StaleManagerAsk { cell_idx, host, ask, pause } => {
            let a = match ask {
                StaleAsk::Sync => 0,
                StaleAsk::Delete => 1,
                StaleAsk::TakeBackOldToken => 2,
            };
            [tag, cell_idx, h(host), a, u8::from(pause), 0]
        }
        Op::RivalTake { cell_idx, rival_host } => [tag, cell_idx, h(rival_host), 0, 0, 0],
        Op::NetworkFault { kind } => match kind {
            NetFaultKind::Heal => [tag, 0, 0, 0, 0, 0],
            NetFaultKind::CutHost { host } => [tag, 1, h(host), 0, 0, 0],
            NetFaultKind::OneWayIn { host } => [tag, 2, h(host), 0, 0, 0],
            NetFaultKind::OneWayOut { host } => [tag, 3, h(host), 0, 0, 0],
            NetFaultKind::Shifting { host_a, host_b } => [tag, 4, h(host_a), h(host_b), 0, 0],
            NetFaultKind::Lossy { rate_pct, latency_ms } => {
                [tag, 5, rate_pct.saturating_sub(1), latency_ms.saturating_sub(5), 0, 0]
            }
            NetFaultKind::CutFromGcs { host } => [tag, 6, h(host), 0, 0, 0],
        },
        Op::BucketFault { level } => {
            let lvl = match level {
                BucketFaultLevel::Healthy => 0,
                BucketFaultLevel::Light => 1,
                BucketFaultLevel::Medium => 2,
                BucketFaultLevel::Heavy => 3,
                BucketFaultLevel::BlackHole => 4,
            };
            [tag, lvl, 0, 0, 0, 0]
        }
        Op::DiskFault { io_faults, nvme_latency, crash_cut } => {
            [tag, u8::from(io_faults), u8::from(nvme_latency), u8::from(crash_cut), 0, 0]
        }
        Op::AdvanceTime { millis } => {
            [tag, (millis.saturating_sub(50) / 25).min(255) as u8, 0, 0, 0, 0]
        }
        Op::SweepStorage { dry_run, shrink } => {
            [tag, u8::from(dry_run), u8::from(!shrink), 0, 0, 0]
        }
    }
}
