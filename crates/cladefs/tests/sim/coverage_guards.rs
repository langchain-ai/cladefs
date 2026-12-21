// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Compile-time exhaustiveness guards for the unified MadSim simulator.
//!
//! Every production distributed enum, daemon config section, and protocol rule table is matched
//! exhaustively here with `#[deny(clippy::wildcard_enum_match_arm)]` so adding a new `Fsync`,
//! `CellKind`, `Commit`, `gcs_server::Layout`, `RatchetPolicy`, `DiskPlacement`, `DrainMode`,
//! `Decision`, `Config` field, or `bucket_cell::Rules` entry fails to compile until wired into
//! the unified simulator (or explicitly classified with a reason).

#![deny(clippy::wildcard_enum_match_arm)]

use bucket_cell::cell::Kind as StorageKind;
use bucket_cell::gcs_server::Layout as GcsLayout;
use bucket_cell::layout::{Decision, Fsync};
use cladefs::Commit;
use cladefs::cladefsd::control::proto::{CellKind, FsyncLevel};
use cladefs_core::config::{
    BucketConfig, DaemonConfig, DiskDefaultsConfig, DiskEntryConfig, DiskPlacement, DrainMode,
    MemoryConfig, PeersConfig, RatchetPolicy,
};

/// Active fsync durability modes exercised by the unified simulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimFsync {
    Ordered,
    Wal,
}

impl SimFsync {
    pub const ALL: &'static [Self] = &[Self::Ordered, Self::Wal];

    pub const fn from_index(idx: u8) -> Self {
        Self::ALL[(idx as usize) % Self::ALL.len()]
    }

    pub const fn to_proto(self) -> FsyncLevel {
        match self {
            Self::Ordered => FsyncLevel::Ordered,
            Self::Wal => FsyncLevel::Wal,
        }
    }

    pub const fn to_storage(self) -> Fsync {
        match self {
            Self::Ordered => Fsync::Ordered,
            Self::Wal => Fsync::Wal,
        }
    }
}

/// Compile-time exhaustive audit of `bucket_cell::layout::Fsync`.
pub const fn classify_storage_fsync(fsync: Fsync) -> Option<SimFsync> {
    match fsync {
        Fsync::Ordered => Some(SimFsync::Ordered),
        Fsync::Wal => Some(SimFsync::Wal),
        // Retired frozen format 39+ decoder-only variants.
        Fsync::Replicated | Fsync::FastWal => None,
    }
}

/// Compile-time exhaustive audit of `proto::FsyncLevel`.
#[allow(deprecated)]
pub const fn classify_proto_fsync(level: FsyncLevel) -> Option<SimFsync> {
    match level {
        FsyncLevel::Ordered => Some(SimFsync::Ordered),
        // Deprecated alias for Ordered.
        FsyncLevel::Local => Some(SimFsync::Ordered),
        FsyncLevel::Wal => Some(SimFsync::Wal),
    }
}

/// Active cell kinds exercised by the unified simulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimCellKind {
    Disk,
    Memory,
    Sqlite,
}

impl SimCellKind {
    pub const ALL: &'static [Self] = &[Self::Disk, Self::Memory, Self::Sqlite];

    pub const fn from_index(idx: u8) -> Self {
        Self::ALL[(idx as usize) % Self::ALL.len()]
    }

    pub const fn to_proto(self) -> CellKind {
        match self {
            Self::Disk => CellKind::Disk,
            Self::Memory => CellKind::Memory,
            Self::Sqlite => CellKind::Sqlite,
        }
    }

    pub const fn to_storage(self) -> StorageKind {
        match self {
            Self::Disk => StorageKind::Disk,
            Self::Memory => StorageKind::Memory,
            Self::Sqlite => StorageKind::Sqlite,
        }
    }
}

/// Compile-time exhaustive audit of `bucket_cell::cell::Kind`.
pub const fn classify_storage_kind(kind: StorageKind) -> Option<SimCellKind> {
    match kind {
        StorageKind::Disk => Some(SimCellKind::Disk),
        StorageKind::Memory => Some(SimCellKind::Memory),
        StorageKind::Sqlite => Some(SimCellKind::Sqlite),
        // Retired Fxfs kind kept only for decoding historical metadata.
        StorageKind::RemovedFxfs => None,
    }
}

/// Compile-time exhaustive audit of `proto::CellKind`.
#[allow(deprecated)]
pub const fn classify_proto_kind(kind: CellKind) -> Option<SimCellKind> {
    match kind {
        CellKind::Disk => Some(SimCellKind::Disk),
        CellKind::Memory => Some(SimCellKind::Memory),
        CellKind::Sqlite => Some(SimCellKind::Sqlite),
        // Retired Fxfs kind.
        CellKind::Fxfs => None,
    }
}

/// Active guest commit barrier levels exercised by the unified simulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimCommit {
    Ordered,
    Uploaded,
}

impl SimCommit {
    pub const ALL: &'static [Self] = &[Self::Ordered, Self::Uploaded];

    pub const fn from_index(idx: u8) -> Self {
        Self::ALL[(idx as usize) % Self::ALL.len()]
    }

    pub const fn to_commit(self) -> Commit {
        match self {
            Self::Ordered => Commit::Ordered,
            Self::Uploaded => Commit::Uploaded,
        }
    }
}

/// Compile-time exhaustive audit of `cladefs::Commit`.
pub const fn classify_commit(commit: Commit) -> SimCommit {
    match commit {
        Commit::Ordered => SimCommit::Ordered,
        Commit::Uploaded => SimCommit::Uploaded,
    }
}

/// Object-storage bucket backend modes exercised by the unified simulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BucketBackend {
    /// Fast in-memory seeded bucket with randomized request ordering and faults.
    InMemory,
    /// In-memory seeded bucket with GCS 1-second same-key rewrite spacing.
    InMemorySpaced,
    /// Simulated GCS gRPC server (regional bucket) over the simulated network.
    GcsRegional,
    /// Simulated GCS gRPC server (zonal appendable bucket) over the simulated network.
    GcsZonal,
}

impl BucketBackend {
    pub const ALL: &'static [Self] =
        &[Self::InMemory, Self::InMemorySpaced, Self::GcsRegional, Self::GcsZonal];

    pub const fn from_index(idx: u8) -> Self {
        Self::ALL[(idx as usize) % Self::ALL.len()]
    }

    pub const fn gcs_layout(self) -> Option<GcsLayout> {
        match self {
            Self::InMemory | Self::InMemorySpaced => None,
            Self::GcsRegional => Some(GcsLayout::Regional),
            Self::GcsZonal => Some(GcsLayout::Zonal),
        }
    }
}

/// Compile-time exhaustive audit of `bucket_cell::gcs_server::Layout`.
pub const fn classify_gcs_layout(layout: GcsLayout) -> BucketBackend {
    match layout {
        GcsLayout::Regional => BucketBackend::GcsRegional,
        GcsLayout::Zonal => BucketBackend::GcsZonal,
    }
}

/// Compile-time exhaustive audit of `cladefs_core::config::RatchetPolicy`.
pub const RATCHET_POLICIES: &[RatchetPolicy] = &[RatchetPolicy::Manual, RatchetPolicy::Latest];

pub const fn classify_ratchet_policy(policy: RatchetPolicy) -> u8 {
    match policy {
        RatchetPolicy::Manual => 0,
        RatchetPolicy::Latest => 1,
    }
}

/// Compile-time exhaustive audit of `cladefs_core::config::DiskPlacement`.
pub const DISK_PLACEMENTS: &[DiskPlacement] =
    &[DiskPlacement::ReadWrite, DiskPlacement::Drain, DiskPlacement::ReadOnly];

pub const fn classify_disk_placement(placement: DiskPlacement) -> u8 {
    match placement {
        DiskPlacement::ReadWrite => 0,
        DiskPlacement::Drain => 1,
        DiskPlacement::ReadOnly => 2,
    }
}

/// Compile-time exhaustive audit of `cladefs_core::config::DrainMode`.
pub const fn classify_drain_mode(mode: DrainMode) -> u8 {
    match mode {
        DrainMode::Bucket => 0,
    }
}

/// Compile-time exhaustive audit of `bucket_cell::layout::Decision`.
pub const fn classify_handover_decision(decision: Decision) -> u8 {
    match decision {
        Decision::Accept => 0,
        Decision::Abort => 1,
    }
}

/// Compile-time audit of writable storage version bounds (`formats::gates`).
pub const WRITABLE_STORAGE_VERSIONS: [u32; 2] =
    [formats::gates::OLDEST_WRITABLE_STORAGE, formats::gates::CURRENT_STORAGE];

const _: () = {
    assert!(formats::gates::OLDEST_WRITABLE_STORAGE <= formats::gates::CURRENT_STORAGE);
    assert!(formats::gates::CURRENT_STORAGE >= 12);
};

/// Compile-time exhaustive audit of every field in `cladefs_core::config`'s daemon configuration
/// sections. Adding any new daemon knob fails compilation here until it is wired into
/// [`super::config::ClusterConfig`] (or explicitly documented as outside MadSim).
pub fn audit_daemon_config_fields(
    bucket: &BucketConfig,
    daemon: &DaemonConfig,
    disk: &DiskDefaultsConfig,
    disk_entry: &DiskEntryConfig,
    memory: &MemoryConfig,
    peers: &PeersConfig,
) {
    let BucketConfig {
        url: _,
        // Simulated via ClusterConfig / defaults:
        upload_memory: _,
        upload_interval_secs: _,
        zstd_level: _,
        threads: _, // MadSim is single-threaded
        defer_warm: _,
        ratchet: _,
        inline_cleanup: _,
    } = bucket;

    let DaemonConfig {
        vm_socket: _,
        control_socket: _,
        tenants_dir: _,
        token: _,
        drain_secs: _,
        drain_mode: _,
        events_poll_ms: _,
        pager_threads: _, // MadSim runs tasks inline
    } = daemon;

    let DiskDefaultsConfig {
        cap: _,
        headroom: _,
        cache_cap: _,
        dirty_budget: _,
        ephemeral_journal: _,
        part_cache: _,
        part_cache_dirs: _,
    } = disk;

    let DiskEntryConfig {
        id: _,
        path: _,
        cap: _,
        headroom: _,
        cache_cap: _,
        dirty_budget: _,
        placement: _,
    } = disk_entry;

    let MemoryConfig {
        bytes: _,
        headroom: _,
        floor: _,
        vm_cgroup_delegated: _, // Linux cgroup-only
        disk_private_bytes: _,  // Linux DAX pmem-only
    } = memory;

    let PeersConfig {
        address: _,
        site: _,
        zone: _,
        peers: _,
        tls_dir: _,
        insecure_disable_mtls: _,
        migration_idle_secs: _,
    } = peers;
}

/// Compile-time exhaustive audit of `bucket_cell::Rules`: adding any new protocol safety rule
/// fails compilation here until classified into a MadSim negative rule search or documented as
/// spec-model-only.
pub const fn audit_bucket_rules(rules: bucket_cell::Rules) -> usize {
    let bucket_cell::Rules {
        head_swap,
        epoch_keys,
        collector_epochs,
        epoch_sequences,
        candidates_first,
        tokens,
        delete_tokens,
        forks_check_versions,
        forks_pending,
        collector_abandons,
        wal_follows,
        references,
        clones_refer_first,
        references_held,
        references_relisted,
        origins_kept,
        clones_record_first,
        retirements_marked,
        versions_kept,
        versions_carried,
        versions_acked,
        prefix_before_get,
        states_trusted,
        collector_reread,
        reread_after_listing,
        contiguous_prefix,
        dropped_named,
        collector_to_state_end,
        record_before_upload,
        trusted_cleanup,
        wal_refuse_foreign,
        wal_preserve_on_take,
        wal_cas_before_ack,
        wal_detach_waits_in_flight,
        wal_coalesce_covers_punched,
        wal_drop_refuses_attached,
        writer_counts,
        writer_lists_after,
        writer_keeps_recovery,
    } = rules;
    head_swap as usize
        + epoch_keys as usize
        + collector_epochs as usize
        + epoch_sequences as usize
        + candidates_first as usize
        + tokens as usize
        + delete_tokens as usize
        + forks_check_versions as usize
        + forks_pending as usize
        + collector_abandons as usize
        + wal_follows as usize
        + references as usize
        + clones_refer_first as usize
        + references_held as usize
        + references_relisted as usize
        + origins_kept as usize
        + clones_record_first as usize
        + retirements_marked as usize
        + versions_kept as usize
        + versions_carried as usize
        + versions_acked as usize
        + prefix_before_get as usize
        + states_trusted as usize
        + collector_reread as usize
        + reread_after_listing as usize
        + contiguous_prefix as usize
        + dropped_named as usize
        + collector_to_state_end as usize
        + record_before_upload as usize
        + trusted_cleanup as usize
        + wal_refuse_foreign as usize
        + wal_preserve_on_take as usize
        + wal_cas_before_ack as usize
        + wal_detach_waits_in_flight as usize
        + wal_coalesce_covers_punched as usize
        + wal_drop_refuses_attached as usize
        + writer_counts as usize
        + writer_lists_after as usize
        + writer_keeps_recovery as usize
}
