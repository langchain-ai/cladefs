// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Single canonical operation vocabulary (`Op`) and `Schedule` shared by coverage-guided fuzzing
//! (`tape.rs`) and deterministic seeded profiles (`seed_gen.rs`).

use super::config::{BucketFaultLevel, ClusterConfig};
use super::coverage_guards::{SimCellKind, SimCommit, SimFsync};

/// Payload size classes exercised by `Op::GuestWriteCommit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WriteSize {
    /// Standard 4 KiB block.
    Block4K,
    /// Medium 16 KiB extent.
    Medium16K,
    /// Multi-part 96 KiB Peer WAL extent (exercises chunked Peer WAL framing).
    MultiPart96K,
    /// Large extent (`local_cell::Options::default().large_extent`) uploaded as its own object.
    LargeExtent,
}

impl WriteSize {
    pub const ALL: &'static [Self] =
        &[Self::Block4K, Self::Medium16K, Self::MultiPart96K, Self::LargeExtent];

    pub const fn from_index(idx: u8) -> Self {
        Self::ALL[(idx as usize) % Self::ALL.len()]
    }

    pub fn byte_len(self) -> usize {
        match self {
            Self::Block4K => 4096,
            Self::Medium16K => 16 * 1024,
            Self::MultiPart96K => 96 * 1024,
            Self::LargeExtent => {
                usize::try_from(local_cell::Options::default().large_extent).unwrap()
            }
        }
    }
}

/// Network fault actions exercised by `Op::NetworkFault`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetFaultKind {
    Heal,
    CutHost { host: u8 },
    OneWayIn { host: u8 },
    OneWayOut { host: u8 },
    Shifting { host_a: u8, host_b: u8 },
    Lossy { rate_pct: u8, latency_ms: u8 },
    CutFromGcs { host: u8 },
}

/// Stale VM manager requests sent to a host cut off from the real manager (`workloads::stale`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StaleAsk {
    Sync,
    Delete,
    TakeBackOldToken,
}

/// Persistent cell handover actions (`AllowCellPreCopy`, `PreCopyCellHandover`,
/// `QuiesceCellHandover`, `StartCellHandover`, `ReceiveCellHandover`, `AbortCellHandover`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HandoverAction {
    PreCopyAndCommit,
    PreCopyAndCancel,
    CommitWithoutPreCopy,
    StartAndAbort,
}

/// Governor pressure / limit actions (`SetMemoryLimit`, `SetMemoryWeight`, `SetTenantInFlight`,
/// `ShrinkMemory`, `SetDiskLimit`, `SetDiskWeight`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PressureAction {
    TightMemory { mib: u8 },
    ShrinkMemory,
    TightDisk { mib: u8 },
    WeightsAndInFlight,
    LiftAll,
}

/// Per-disk governance actions (`ListDisks` + `SetDiskGovernance`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiskGovAction {
    ListOnly,
    SetDrain,
    SetReadWrite,
    CapAndClear,
}

/// One step of a unified distributed simulation schedule.
///
/// Every variant name matches its entry in `rpc_inventory.rs` so `test_sim_exhaustiveness.py`
/// statically verifies that every simulated RPC maps to a real `Op` variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    // --- Cell lifecycle & placement ---
    CreateCell {
        host: u8,
        tenant: u8,
        kind: SimCellKind,
        fsync: SimFsync,
        ephemeral: bool,
        large_cap: bool,
        short_upload_interval: bool,
    },
    TakeCell {
        cell_idx: u8,
        target_host: u8,
        force_drop_wal: bool,
    },
    PlaceCell {
        cell_idx: u8,
    },
    DropCell {
        cell_idx: u8,
    },
    DeleteCell {
        cell_idx: u8,
    },
    ResizeCell {
        cell_idx: u8,
        grow_steps: u8,
    },
    StatCell {
        cell_idx: u8,
    },
    SyncCell {
        cell_idx: u8,
    },
    MakePublic {
        cell_idx: u8,
    },

    // --- Versions, forks, & read-only readers ---
    MakeVersion {
        cell_idx: u8,
        keep_last: u8,
    },
    ListVersions {
        cell_idx: u8,
        on_host: u8,
    },
    DropVersion {
        cell_idx: u8,
        ver_idx: u8,
    },
    ShareVersion {
        cell_idx: u8,
        ver_idx: u8,
        shared: bool,
    },
    WarmVersion {
        cell_idx: u8,
        ver_idx: u8,
        on_host: u8,
    },
    ForkCell {
        cell_idx: u8,
        ver_idx: u8,
        target_host: u8,
        target_tenant: u8,
        persistent: bool,
        fsync: SimFsync,
        warm: bool,
    },
    OpenVersionReader {
        cell_idx: u8,
        ver_idx: u8,
        on_host: u8,
    },
    VerifyCloseVersionReader {
        reader_idx: u8,
    },
    ReadOnlyOpenVerify {
        cell_idx: u8,
        on_host: u8,
    },

    // --- Guest I/O & long-lived sessions ---
    GuestOpen {
        cell_idx: u8,
    },
    GuestClose {
        cell_idx: u8,
    },
    GuestWriteCommit {
        cell_idx: u8,
        commit: SimCommit,
        size: WriteSize,
        burst_len: u8,
        salt: u8,
    },
    GuestFreeCommit {
        cell_idx: u8,
        commit: SimCommit,
    },
    GuestReadVerify {
        cell_idx: u8,
    },

    // --- Ephemeral live migration, promotion, & host decommission ---
    MigrateEphemeral {
        cell_idx: u8,
        target_host: u8,
    },
    HandOverEphemeral {
        cell_idx: u8,
    },
    AbortEphemeralMigration {
        cell_idx: u8,
        try_handover_first: bool,
    },
    PrepareEphemeralPromotion {
        cell_idx: u8,
    },
    PromoteEphemeral {
        cell_idx: u8,
    },
    AbortEphemeralPromotion {
        cell_idx: u8,
    },
    DecommissionHost {
        inc_idx: u8,
    },

    // --- Persistent cell handover (pre-copy / quiesce / receive / abort) ---
    HandoverCell {
        cell_idx: u8,
        target_host: u8,
        action: HandoverAction,
    },

    // --- Peer WAL & cluster control ---
    DrainHost {
        host: u8,
        restart_after: bool,
    },
    DeclareWalLost {
        cell_idx: u8,
    },
    SetPeers {
        host: u8,
        peer_mask: u8,
    },
    DiskGovernance {
        host: u8,
        action: DiskGovAction,
    },
    GovernorPressure {
        host: u8,
        action: PressureAction,
    },
    TenantControl {
        host: u8,
        tenant: u8,
        grant: bool,
    },
    InspectHost {
        host: u8,
    },
    ShredCell {
        cell_idx: u8,
    },
    ForgetTenantKeys {
        host: u8,
        tenant: u8,
    },
    CollectPass {
        cell_idx: u8,
        one_cell: bool,
        kill_midway: bool,
    },
    RatchetBucket,
    SweepStorage {
        dry_run: bool,
        shrink: bool,
    },
    CheckReopenEquivalence {
        host: u8,
    },

    // --- Faults, crashes, zombies, stale managers, & time ---
    CrashHost {
        host: u8,
        lose_disk: bool,
        restart_now: bool,
    },
    RestartHost {
        host: u8,
    },
    PauseHost {
        host: u8,
        millis: u16,
    },
    StaleManagerAsk {
        cell_idx: u8,
        host: u8,
        ask: StaleAsk,
        pause: bool,
    },
    RivalTake {
        cell_idx: u8,
        rival_host: u8,
    },
    NetworkFault {
        kind: NetFaultKind,
    },
    BucketFault {
        level: BucketFaultLevel,
    },
    DiskFault {
        io_faults: bool,
        nvme_latency: bool,
        crash_cut: bool,
    },
    AdvanceTime {
        millis: u16,
    },
}

impl Op {
    /// Total number of distinct `Op` variants (used for opcode decoding & coverage tracking).
    pub const VARIANT_COUNT: usize = 53;

    /// Stable discriminant tag (`0..VARIANT_COUNT`) for `StateTrace` and corpus coverage tracking.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::CreateCell { .. } => 0,
            Self::TakeCell { .. } => 1,
            Self::PlaceCell { .. } => 2,
            Self::DropCell { .. } => 3,
            Self::DeleteCell { .. } => 4,
            Self::ResizeCell { .. } => 5,
            Self::StatCell { .. } => 6,
            Self::SyncCell { .. } => 7,
            Self::MakePublic { .. } => 8,
            Self::MakeVersion { .. } => 9,
            Self::ListVersions { .. } => 10,
            Self::DropVersion { .. } => 11,
            Self::ShareVersion { .. } => 12,
            Self::WarmVersion { .. } => 13,
            Self::ForkCell { .. } => 14,
            Self::OpenVersionReader { .. } => 15,
            Self::VerifyCloseVersionReader { .. } => 16,
            Self::ReadOnlyOpenVerify { .. } => 17,
            Self::GuestOpen { .. } => 18,
            Self::GuestClose { .. } => 19,
            Self::GuestWriteCommit { .. } => 20,
            Self::GuestFreeCommit { .. } => 21,
            Self::GuestReadVerify { .. } => 22,
            Self::MigrateEphemeral { .. } => 23,
            Self::HandOverEphemeral { .. } => 24,
            Self::AbortEphemeralMigration { .. } => 25,
            Self::PrepareEphemeralPromotion { .. } => 26,
            Self::PromoteEphemeral { .. } => 27,
            Self::AbortEphemeralPromotion { .. } => 28,
            Self::DecommissionHost { .. } => 29,
            Self::HandoverCell { .. } => 30,
            Self::DrainHost { .. } => 31,
            Self::DeclareWalLost { .. } => 32,
            Self::SetPeers { .. } => 33,
            Self::DiskGovernance { .. } => 34,
            Self::GovernorPressure { .. } => 35,
            Self::TenantControl { .. } => 36,
            Self::InspectHost { .. } => 37,
            Self::ShredCell { .. } => 38,
            Self::ForgetTenantKeys { .. } => 39,
            Self::CollectPass { .. } => 40,
            Self::RatchetBucket => 41,
            Self::CheckReopenEquivalence { .. } => 42,
            Self::CrashHost { .. } => 43,
            Self::RestartHost { .. } => 44,
            Self::PauseHost { .. } => 45,
            Self::StaleManagerAsk { .. } => 46,
            Self::RivalTake { .. } => 47,
            Self::NetworkFault { .. } => 48,
            Self::BucketFault { .. } => 49,
            Self::DiskFault { .. } => 50,
            Self::AdvanceTime { .. } => 51,
            Self::SweepStorage { .. } => 52,
        }
    }

    /// Human-readable variant name matching `rpc_inventory.rs`.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::CreateCell { .. } => "CreateCell",
            Self::TakeCell { .. } => "TakeCell",
            Self::PlaceCell { .. } => "PlaceCell",
            Self::DropCell { .. } => "DropCell",
            Self::DeleteCell { .. } => "DeleteCell",
            Self::ResizeCell { .. } => "ResizeCell",
            Self::StatCell { .. } => "StatCell",
            Self::SyncCell { .. } => "SyncCell",
            Self::MakePublic { .. } => "MakePublic",
            Self::MakeVersion { .. } => "MakeVersion",
            Self::ListVersions { .. } => "ListVersions",
            Self::DropVersion { .. } => "DropVersion",
            Self::ShareVersion { .. } => "ShareVersion",
            Self::WarmVersion { .. } => "WarmVersion",
            Self::ForkCell { .. } => "ForkCell",
            Self::OpenVersionReader { .. } => "OpenVersionReader",
            Self::VerifyCloseVersionReader { .. } => "VerifyCloseVersionReader",
            Self::ReadOnlyOpenVerify { .. } => "ReadOnlyOpenVerify",
            Self::GuestOpen { .. } => "GuestOpen",
            Self::GuestClose { .. } => "GuestClose",
            Self::GuestWriteCommit { .. } => "GuestWriteCommit",
            Self::GuestFreeCommit { .. } => "GuestFreeCommit",
            Self::GuestReadVerify { .. } => "GuestReadVerify",
            Self::MigrateEphemeral { .. } => "MigrateEphemeral",
            Self::HandOverEphemeral { .. } => "HandOverEphemeral",
            Self::AbortEphemeralMigration { .. } => "AbortEphemeralMigration",
            Self::PrepareEphemeralPromotion { .. } => "PrepareEphemeralPromotion",
            Self::PromoteEphemeral { .. } => "PromoteEphemeral",
            Self::AbortEphemeralPromotion { .. } => "AbortEphemeralPromotion",
            Self::DecommissionHost { .. } => "DecommissionHost",
            Self::HandoverCell { .. } => "HandoverCell",
            Self::DrainHost { .. } => "DrainHost",
            Self::DeclareWalLost { .. } => "DeclareWalLost",
            Self::SetPeers { .. } => "SetPeers",
            Self::DiskGovernance { .. } => "DiskGovernance",
            Self::GovernorPressure { .. } => "GovernorPressure",
            Self::TenantControl { .. } => "TenantControl",
            Self::InspectHost { .. } => "InspectHost",
            Self::ShredCell { .. } => "ShredCell",
            Self::ForgetTenantKeys { .. } => "ForgetTenantKeys",
            Self::CollectPass { .. } => "CollectPass",
            Self::RatchetBucket => "RatchetBucket",
            Self::CheckReopenEquivalence { .. } => "CheckReopenEquivalence",
            Self::CrashHost { .. } => "CrashHost",
            Self::RestartHost { .. } => "RestartHost",
            Self::PauseHost { .. } => "PauseHost",
            Self::StaleManagerAsk { .. } => "StaleManagerAsk",
            Self::RivalTake { .. } => "RivalTake",
            Self::NetworkFault { .. } => "NetworkFault",
            Self::BucketFault { .. } => "BucketFault",
            Self::DiskFault { .. } => "DiskFault",
            Self::AdvanceTime { .. } => "AdvanceTime",
            Self::SweepStorage { .. } => "SweepStorage",
        }
    }
}

/// Complete deterministic input to the unified simulation engine.
#[derive(Clone, Debug)]
pub struct Schedule {
    pub madsim_seed: u64,
    pub buggify_salt: u16,
    pub config: ClusterConfig,
    pub ops: Vec<Op>,
    /// Whether to run collector sweeps at heal and assert zero garbage leaked.
    pub verify_gc_quiet: bool,
}
