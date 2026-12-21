// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unified cluster configuration covering all real daemon configuration options, storage versions,
//! and bucket backends.

use super::coverage_guards::BucketBackend;
use bucket_cell::faults::Odds;
use cladefs_core::config::RatchetPolicy;
use std::time::Duration;

/// Bucket fault intensity levels selectable by both tape schedules and seeded profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BucketFaultLevel {
    Healthy,
    Light,
    Medium,
    Heavy,
    BlackHole,
}

impl BucketFaultLevel {
    pub const ALL: &'static [Self] =
        &[Self::Healthy, Self::Light, Self::Medium, Self::Heavy, Self::BlackHole];

    pub const fn from_index(idx: u8) -> Self {
        Self::ALL[(idx as usize) % Self::ALL.len()]
    }

    pub const fn odds(self) -> Odds {
        match self {
            Self::Healthy => Odds::NONE,
            Self::Light => Odds {
                fail_before: 0.03,
                fail_after: 0.02,
                out_of_reach: 0.0,
                out_for: Duration::from_millis(100),
            },
            Self::Medium => Odds {
                fail_before: 0.05,
                fail_after: 0.05,
                out_of_reach: 0.01,
                out_for: Duration::from_millis(300),
            },
            Self::Heavy => Odds {
                fail_before: 0.10,
                fail_after: 0.10,
                out_of_reach: 0.03,
                out_for: Duration::from_millis(500),
            },
            Self::BlackHole => Odds { fail_before: 1.0, ..Odds::NONE },
        }
    }
}

/// Complete configuration for one simulated cladefs cluster run.
///
/// Every real daemon knob relevant to distributed behaviour is represented explicitly here so
/// both coverage-guided schedules and deterministic seed sweeps explore all real deployment
/// configurations (Peer WAL, alternating AZs, scoped sites, multi-disk JBOD, NVMe part cache,
/// zstd on/off, `defer_warm`, `inline_cleanup` on/off, storage v11 vs v12 + live ratchet, GCS
/// regional/zonal, NVMe disk latency, BUGGIFY).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterConfig {
    /// Number of simulated hosts (`2..=4`).
    pub host_count: u8,
    /// Object-storage backend (`InMemory`, `InMemorySpaced`, `GcsRegional`, `GcsZonal`).
    pub bucket: BucketBackend,
    /// Enable peer-to-peer mTLS service (`[peers].address`, required for Peer WAL & live migration).
    pub peers: bool,
    /// Use a topology-scoped site label (`[peers].site = Some("site-a")`) with `SetScopedPeers`.
    pub scoped_site: bool,
    /// Assign alternating failure-domain zones (`zone-0` / `zone-1`) via `[peers].zone`.
    pub alternating_zones: bool,
    /// Enable local disk part cache (`[disk].part_cache`).
    pub part_cache: bool,
    /// Place part cache on a dedicated NVMe directory (`[disk].part_cache_dirs`).
    pub nvme_part_cache: bool,
    /// Enable tight part-cache cap (64 KiB) to force evictions.
    pub tight_part_cache: bool,
    /// Enable ephemeral cell metadata journal (`[disk].ephemeral_journal`).
    pub ephemeral: bool,
    /// Extra `ReadWrite` JBOD disks (`0..=2`, giving 1..=3 managed disks per host).
    pub extra_rw_disks: u8,
    /// Extra `Drain` cache-shard disks (`0..=1`).
    pub more_cache_shards: u8,
    /// `[bucket].zstd_level`: `true` = default compressed (`Some(1)`), `false` = uncompressed (`Some(0)`).
    pub compress_segments: bool,
    /// `[bucket].defer_warm`: defer conditional-write probe & ID block warm-up to background.
    pub defer_warm: bool,
    /// `[bucket].inline_cleanup`: writer inline dead-data deletion vs collector-only cleanup.
    pub inline_cleanup: bool,
    /// `[bucket].ratchet`: `Manual` vs `Latest`.
    pub ratchet_policy: RatchetPolicy,
    /// Initial bucket storage version (`None` = fresh bucket formatted at `CURRENT_STORAGE`;
    /// `Some(OLDEST_WRITABLE_STORAGE)` = pre-ratchet rolling-upgrade floor, ungatable via `RatchetBucket`).
    pub initial_storage: Option<u32>,
    /// Enable `bucket_cell::buggify` with `madsim_seed ^ buggify_salt`.
    pub buggify: bool,
    /// Initial bucket fault intensity.
    pub initial_bucket_faults: BucketFaultLevel,
    /// Enable `host_fs::faults::Latency::NVME` per-op disk latency & pre-op yields.
    pub nvme_latency: bool,
    /// Per-host memory budget in MiB (`64` for fast fuzzing, `256` for full-scale).
    pub memory_mib: u16,
    /// Run background `cladefs-gc` collector passes alongside the schedule.
    pub background_collector: bool,
}

impl ClusterConfig {
    /// Canonical production-like 3-host cluster at the latest storage format (`CURRENT_STORAGE`)
    /// with Peer WAL, alternating AZs, part cache, ephemeral support, inline cleanup, and BUGGIFY.
    pub const fn standard_3host() -> Self {
        Self {
            host_count: 3,
            bucket: BucketBackend::InMemory,
            peers: true,
            scoped_site: false,
            alternating_zones: true,
            part_cache: true,
            nvme_part_cache: false,
            tight_part_cache: false,
            ephemeral: true,
            extra_rw_disks: 0,
            more_cache_shards: 0,
            compress_segments: true,
            defer_warm: false,
            inline_cleanup: true,
            ratchet_policy: RatchetPolicy::Manual,
            initial_storage: None,
            buggify: true,
            initial_bucket_faults: BucketFaultLevel::Healthy,
            nvme_latency: false,
            memory_mib: 96,
            background_collector: false,
        }
    }

    /// Compact summary tuple for `StateTrace` novelty tracking.
    pub fn state_key(&self) -> (u8, BucketBackend, bool, bool, bool, bool, bool, bool, bool, bool, Option<u32>, bool) {
        (
            self.host_count,
            self.bucket,
            self.peers,
            self.scoped_site,
            self.alternating_zones,
            self.ephemeral,
            self.extra_rw_disks > 0,
            self.compress_segments,
            self.defer_warm,
            self.inline_cleanup,
            self.initial_storage,
            self.nvme_latency,
        )
    }
}
