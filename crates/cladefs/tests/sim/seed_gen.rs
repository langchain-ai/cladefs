// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Deterministic seeded [`Schedule`] generator for the unified simulator.
//!
//! Replaces the old `madsim.rs` `Profile` + `workloads/*` generator with one unified generator
//! producing the exact same [`Schedule`] and [`Op`] stream that the coverage-guided fuzzer mutates.

use super::config::{BucketFaultLevel, ClusterConfig};
use super::coverage_guards::{BucketBackend, SimCellKind, SimCommit, SimFsync};
use super::ops::{
    DiskGovAction, HandoverAction, NetFaultKind, Op, PressureAction, Schedule, StaleAsk, WriteSize,
};
use cladefs_core::config::RatchetPolicy;

/// Minimal deterministic SplitMix64 PRNG so schedule generation is 100% reproducible across
/// platforms and toolchains.
#[derive(Clone, Copy, Debug)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn chance(&mut self, num: u32, den: u32) -> bool {
        (self.next_u64() % u64::from(den)) < u64::from(num)
    }

    fn range(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            lo
        } else {
            lo + (self.next_u64() as usize % (hi - lo))
        }
    }
}

/// Feature profile controlling what [`generate_schedule`] mixes into a seeded run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedProfile {
    /// Full swarm: draws across ALL active modes, daemon configs, Peer WAL, ephemeral, handover,
    /// forks/GC/inline cleanup, zombies, stale managers, multi-disk JBOD, GCS, v11->v12 ratchet.
    Swarm,
    /// Core multi-host persistence + bucket/network/crash faults.
    Plain,
    /// Focused distributed Peer WAL (`Fsync::Wal`, 3 hosts, alternating AZs, backup drains,
    /// writer/backup/double crashes, 96 KiB multi-part under bucket BlackHole, orphan drain).
    PeerWal,
    /// Background collector sweeps + deletes + forks.
    Collected,
    /// Public bases + shared versions + multi-tenant forks.
    Bases,
    /// GCS 1-second same-key rewrite spacing (`InMemorySpaced`).
    GcsSpaced,
    /// Simulated GCS gRPC server (regional).
    GcsGrpcRegional,
    /// Simulated GCS gRPC server (zonal appendable).
    GcsGrpcZonal,
    /// Paused hosts / zombie writers / rival takes.
    Zombies,
    /// Recreated cells / drop + retake churn.
    Recreated,
    /// Stale VM manager requests against cut/paused hosts.
    Stale,
    /// Late-arriving commits + rival takes + restarts.
    Late,
    /// Versions, cross-host forks, version drops, pinned `VersionReader`s.
    Forks,
    /// Heavy write/free/re-write + GC cycles.
    Freed,
    /// Forked cells under late rival takes and collector passes.
    ForkedLate,
    /// Collector passes abandoned/killed mid-way.
    Abandoning,
    /// Heavy disk crash cuts & host restarts.
    Cutting,
    /// Dying collector + stale lease takeover.
    CollectorDies,
    /// Writer inline cleanup + pinned `VersionReader` + `KeepLast` version drops.
    InlineCleanup,
    /// Ephemeral cells + live migration + promotion + host decommission.
    Ephemeral,
    /// Ephemeral cells + disk pressure + multi-disk JBOD governance.
    EphemeralDisk,
    /// Ephemeral live migration + promotion abort/cancel churn.
    EphemeralAborts,
    /// Negative-rule focus for `wal_follows` (ported from `local_cell::sim`): `Ordered` + `Wal`
    /// commits interleaved with host restarts, disk loss, and cross-host takes.
    WalFollows,
}

impl SeedProfile {
    /// Generates a complete deterministic [`Schedule`] from `seed`.
    pub fn generate(self, seed: u64) -> Schedule {
        let mut rng = Rng::new(seed);
        let config = self.build_config(&mut rng);
        let op_count = match self {
            Self::Swarm => rng.range(18, 32),
            Self::PeerWal | Self::Ephemeral | Self::InlineCleanup => rng.range(16, 26),
            _ => rng.range(14, 24),
        };
        let mut ops = Vec::with_capacity(op_count + 4);

        // Seed 1-2 initial cells appropriate to the profile so schedules are immediately productive.
        self.push_initial_ops(&mut rng, &config, &mut ops);

        for _ in 0..op_count {
            ops.push(self.next_op(&mut rng, &config));
        }

        let verify_gc_quiet = matches!(
            self,
            Self::Swarm
                | Self::Collected
                | Self::Forks
                | Self::Freed
                | Self::InlineCleanup
                | Self::CollectorDies
                | Self::Abandoning
        );

        Schedule {
            madsim_seed: seed,
            buggify_salt: (rng.next_u64() & 0xffff) as u16,
            config,
            ops,
            verify_gc_quiet,
        }
    }

    fn build_config(self, rng: &mut Rng) -> ClusterConfig {
        let mut cfg = ClusterConfig::standard_3host();
        match self {
            Self::Swarm => {
                cfg.host_count = match rng.next_u8() % 4 {
                    0 => 2,
                    1 | 2 => 3,
                    _ => 4,
                };
                cfg.bucket = match rng.next_u8() % 10 {
                    0..=5 => BucketBackend::InMemory,
                    6 => BucketBackend::InMemorySpaced,
                    7 | 8 => BucketBackend::GcsRegional,
                    _ => BucketBackend::GcsZonal,
                };
                cfg.peers = true;
                cfg.scoped_site = rng.chance(1, 3);
                cfg.alternating_zones = rng.chance(2, 3);
                cfg.part_cache = rng.chance(3, 4);
                cfg.nvme_part_cache = cfg.part_cache && rng.chance(1, 3);
                cfg.tight_part_cache = cfg.part_cache && rng.chance(1, 3);
                cfg.ephemeral = true;
                cfg.extra_rw_disks = rng.next_u8() % 3;
                cfg.more_cache_shards = if cfg.part_cache && rng.chance(1, 3) { 1 } else { 0 };
                cfg.compress_segments = rng.chance(3, 4);
                cfg.defer_warm = rng.chance(1, 3);
                cfg.inline_cleanup = rng.chance(2, 3);
                cfg.ratchet_policy = if rng.chance(1, 4) {
                    RatchetPolicy::Latest
                } else {
                    RatchetPolicy::Manual
                };
                // 20% of swarm seeds start on storage v11 (rolling-upgrade floor) and ratchet live.
                cfg.initial_storage = if rng.chance(1, 5) {
                    Some(formats::gates::OLDEST_WRITABLE_STORAGE)
                } else {
                    None
                };
                cfg.buggify = true;
                cfg.initial_bucket_faults = match rng.next_u8() % 5 {
                    0 | 1 => BucketFaultLevel::Healthy,
                    2 => BucketFaultLevel::Light,
                    3 => BucketFaultLevel::Medium,
                    _ => BucketFaultLevel::Heavy,
                };
                cfg.nvme_latency = rng.chance(1, 3);
                cfg.background_collector = rng.chance(1, 2);
            }
            Self::PeerWal => {
                cfg.host_count = 3;
                cfg.peers = true;
                cfg.alternating_zones = true;
                cfg.scoped_site = rng.chance(1, 3);
                cfg.nvme_latency = true;
                cfg.buggify = true;
                cfg.initial_bucket_faults = BucketFaultLevel::Healthy;
                cfg.initial_storage = if rng.chance(1, 4) {
                    Some(formats::gates::OLDEST_WRITABLE_STORAGE)
                } else {
                    None
                };
            }
            Self::Plain => {
                cfg.host_count = 2;
                cfg.initial_bucket_faults = BucketFaultLevel::Medium;
            }
            Self::Collected | Self::Abandoning | Self::CollectorDies => {
                cfg.host_count = 3;
                cfg.background_collector = true;
                cfg.inline_cleanup = false;
                cfg.initial_bucket_faults = BucketFaultLevel::Light;
            }
            Self::Bases => {
                cfg.host_count = 3;
                cfg.part_cache = true;
                cfg.tight_part_cache = true;
            }
            Self::GcsSpaced => {
                cfg.host_count = 2;
                cfg.bucket = BucketBackend::InMemorySpaced;
                cfg.initial_bucket_faults = BucketFaultLevel::Light;
            }
            Self::GcsGrpcRegional => {
                cfg.host_count = 2;
                cfg.bucket = BucketBackend::GcsRegional;
                cfg.initial_bucket_faults = BucketFaultLevel::Light;
            }
            Self::GcsGrpcZonal => {
                cfg.host_count = 2;
                cfg.bucket = BucketBackend::GcsZonal;
                cfg.initial_bucket_faults = BucketFaultLevel::Light;
            }
            Self::Zombies | Self::Stale | Self::Late | Self::ForkedLate => {
                cfg.host_count = 3;
                cfg.initial_bucket_faults = BucketFaultLevel::Medium;
            }
            Self::Recreated | Self::Forks | Self::Freed => {
                cfg.host_count = 3;
                cfg.background_collector = true;
            }
            Self::Cutting => {
                cfg.host_count = 2;
                cfg.nvme_latency = true;
            }
            Self::InlineCleanup => {
                cfg.host_count = 3;
                cfg.inline_cleanup = true;
                cfg.background_collector = false;
            }
            Self::Ephemeral | Self::EphemeralAborts => {
                cfg.host_count = 3;
                cfg.ephemeral = true;
                cfg.peers = true;
            }
            Self::EphemeralDisk => {
                cfg.host_count = 3;
                cfg.ephemeral = true;
                cfg.peers = true;
                cfg.extra_rw_disks = 2;
                cfg.more_cache_shards = 1;
            }
            Self::WalFollows => {
                cfg.host_count = 2;
                cfg.peers = true;
                cfg.alternating_zones = false;
                cfg.nvme_latency = false;
                cfg.initial_bucket_faults = BucketFaultLevel::Healthy;
                cfg.buggify = true;
            }
        }
        cfg
    }

    fn push_initial_ops(self, rng: &mut Rng, cfg: &ClusterConfig, ops: &mut Vec<Op>) {
        // If starting at v11 and focusing on Peer WAL, try a pre-ratchet create then ratchet!
        if cfg.initial_storage == Some(formats::gates::OLDEST_WRITABLE_STORAGE) {
            ops.push(Op::CreateCell {
                host: 0,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Wal,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            });
            ops.push(Op::RatchetBucket);
        }

        // WalFollows: construct a diverged local upload WAL on host 1 (BlackHole -> local Ordered
        // free/write -> disk-preserving crash -> host 2 takes & uploads new commit -> host 1
        // restarts & takes back with stale local WAL on disk -> rebase must detect divergence!).
        if self == Self::WalFollows {
            ops.push(Op::CreateCell {
                host: 1,
                tenant: 0,
                kind: SimCellKind::Disk,
                fsync: SimFsync::Ordered,
                ephemeral: false,
                large_cap: false,
                short_upload_interval: false,
            });
            ops.push(Op::GuestOpen { cell_idx: 0 });
            ops.push(Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: rng.next_u8(),
            });
            ops.push(Op::BucketFault { level: BucketFaultLevel::BlackHole });
            // Host 1 frees an extent locally while bucket is blackholed (creates un-uploaded local WAL).
            ops.push(Op::GuestFreeCommit { cell_idx: 0, commit: SimCommit::Ordered });
            ops.push(Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Ordered,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: rng.next_u8(),
            });
            // Flush local WAL segment to host 1's disk before crash (bucket stays blackholed!).
            ops.push(Op::AdvanceTime { millis: 1500 });
            // Crash host 1 preserving its local disk (and stale un-uploaded WAL!).
            ops.push(Op::CrashHost { host: 1, lose_disk: false, restart_now: false });
            ops.push(Op::BucketFault { level: BucketFaultLevel::Healthy });
            // Host 2 takes the cell, observes extent 1 still live (settling it durable!), and
            // uploads a new durable commit, diverging from host 1's stale local WAL!
            ops.push(Op::TakeCell { cell_idx: 0, target_host: 2, force_drop_wal: false });
            ops.push(Op::GuestReadVerify { cell_idx: 0 });
            ops.push(Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 2,
                salt: rng.next_u8(),
            });
            // Host 1 restarts with its stale local disk and re-places via TakeCell -> PlaceCell!
            ops.push(Op::RestartHost { host: 1 });
            ops.push(Op::TakeCell { cell_idx: 0, target_host: 1, force_drop_wal: false });
            ops.push(Op::GuestWriteCommit {
                cell_idx: 0,
                commit: SimCommit::Uploaded,
                size: WriteSize::Block4K,
                burst_len: 1,
                salt: rng.next_u8(),
            });
            ops.push(Op::GuestReadVerify { cell_idx: 0 });
            return;
        }

        let (kind, fsync, ephemeral) = match self {
            Self::PeerWal => (SimCellKind::Disk, SimFsync::Wal, false),
            Self::Ephemeral | Self::EphemeralDisk | Self::EphemeralAborts => {
                (SimCellKind::Disk, SimFsync::Ordered, true)
            }
            Self::InlineCleanup => (SimCellKind::Sqlite, SimFsync::Ordered, false),
            Self::Swarm => (
                SimCellKind::from_index(rng.next_u8()),
                if rng.chance(1, 2) { SimFsync::Wal } else { SimFsync::Ordered },
                rng.chance(1, 4),
            ),
            _ => (SimCellKind::Disk, SimFsync::Ordered, false),
        };

        ops.push(Op::CreateCell {
            host: 0,
            tenant: 0,
            kind,
            fsync,
            ephemeral,
            large_cap: false,
            short_upload_interval: rng.chance(1, 2),
        });
        ops.push(Op::GuestWriteCommit {
            cell_idx: 0,
            commit: if ephemeral { SimCommit::Ordered } else { SimCommit::Uploaded },
            size: WriteSize::Block4K,
            burst_len: 1,
            salt: rng.next_u8(),
        });
    }

    fn next_op(self, rng: &mut Rng, cfg: &ClusterConfig) -> Op {
        let r = rng.next_u8();
        let a = rng.next_u8();
        let b = rng.next_u8();
        match self {
            Self::PeerWal | Self::WalFollows => match r % 16 {
                0 => Op::GuestOpen { cell_idx: a },
                1..=4 => Op::GuestWriteCommit {
                    cell_idx: a,
                    commit: if b % 4 == 0 { SimCommit::Uploaded } else { SimCommit::Ordered },
                    size: if b % 3 == 0 {
                        WriteSize::MultiPart96K
                    } else {
                        WriteSize::Block4K
                    },
                    burst_len: (b % 3) + 1,
                    salt: r,
                },
                5 => Op::BucketFault {
                    level: if b % 2 == 0 {
                        BucketFaultLevel::BlackHole
                    } else {
                        BucketFaultLevel::Healthy
                    },
                },
                6 => Op::DrainHost { host: a, restart_after: b % 2 == 0 },
                7 => Op::CrashHost { host: a, lose_disk: b % 2 == 0, restart_now: b % 3 == 0 },
                8 => Op::TakeCell { cell_idx: a, target_host: b, force_drop_wal: false },
                9 => Op::DeclareWalLost { cell_idx: a },
                10 => Op::RestartHost { host: a },
                11 => Op::GuestReadVerify { cell_idx: a },
                12 => Op::SyncCell { cell_idx: a },
                13 => Op::GuestClose { cell_idx: a },
                14 => Op::CreateCell {
                    host: a,
                    tenant: 0,
                    kind: SimCellKind::Disk,
                    fsync: SimFsync::Wal,
                    ephemeral: false,
                    large_cap: false,
                    short_upload_interval: true,
                },
                _ => Op::AdvanceTime { millis: 250 },
            },
            Self::Ephemeral | Self::EphemeralDisk | Self::EphemeralAborts => match r % 14 {
                0 => Op::CreateCell {
                    host: a,
                    tenant: 0,
                    kind: if b % 4 == 0 { SimCellKind::Memory } else { SimCellKind::Disk },
                    fsync: SimFsync::Ordered,
                    ephemeral: true,
                    large_cap: false,
                    short_upload_interval: false,
                },
                1..=3 => Op::GuestWriteCommit {
                    cell_idx: a,
                    commit: SimCommit::Ordered,
                    size: WriteSize::Block4K,
                    burst_len: (b % 2) + 1,
                    salt: r,
                },
                4 => Op::MigrateEphemeral { cell_idx: a, target_host: b },
                5 => {
                    if self == Self::EphemeralAborts && b % 2 == 0 {
                        Op::AbortEphemeralMigration { cell_idx: a, try_handover_first: b % 4 == 0 }
                    } else {
                        Op::HandOverEphemeral { cell_idx: a }
                    }
                }
                6 => Op::PrepareEphemeralPromotion { cell_idx: a },
                7 => {
                    if self == Self::EphemeralAborts && b % 2 == 0 {
                        Op::AbortEphemeralPromotion { cell_idx: a }
                    } else {
                        Op::PromoteEphemeral { cell_idx: a }
                    }
                }
                8 => Op::GuestReadVerify { cell_idx: a },
                9 => Op::CrashHost { host: a, lose_disk: true, restart_now: true },
                10 => Op::DecommissionHost { inc_idx: a },
                11 => Op::DiskGovernance {
                    host: a,
                    action: match b % 4 {
                        0 => DiskGovAction::ListOnly,
                        1 => DiskGovAction::SetDrain,
                        2 => DiskGovAction::SetReadWrite,
                        _ => DiskGovAction::CapAndClear,
                    },
                },
                12 => Op::GovernorPressure {
                    host: a,
                    action: if b % 2 == 0 {
                        PressureAction::TightDisk { mib: 32 }
                    } else {
                        PressureAction::LiftAll
                    },
                },
                _ => Op::InspectHost { host: a },
            },
            Self::InlineCleanup | Self::Forks => match r % 12 {
                0..=2 => Op::GuestWriteCommit {
                    cell_idx: a,
                    commit: if b % 2 == 0 { SimCommit::Uploaded } else { SimCommit::Ordered },
                    size: WriteSize::Block4K,
                    burst_len: 2,
                    salt: r,
                },
                3 => Op::MakeVersion { cell_idx: a, keep_last: b % 3 },
                4 => Op::OpenVersionReader { cell_idx: a, ver_idx: b, on_host: r },
                5 => Op::GuestFreeCommit { cell_idx: a, commit: SimCommit::Uploaded },
                6 => Op::DropVersion { cell_idx: a, ver_idx: b },
                7 => Op::ForkCell {
                    cell_idx: a,
                    ver_idx: b,
                    target_host: r,
                    target_tenant: 0,
                    persistent: true,
                    fsync: SimFsync::Ordered,
                    warm: b % 2 == 0,
                },
                8 => Op::VerifyCloseVersionReader { reader_idx: a },
                9 => Op::CollectPass { cell_idx: a, one_cell: b % 2 == 0, kill_midway: false },
                10 => Op::WarmVersion { cell_idx: a, ver_idx: b, on_host: r },
                _ => Op::GuestReadVerify { cell_idx: a },
            },
            Self::Stale | Self::Zombies | Self::Late | Self::ForkedLate => match r % 10 {
                0..=2 => Op::GuestWriteCommit {
                    cell_idx: a,
                    commit: if b % 2 == 0 { SimCommit::Uploaded } else { SimCommit::Ordered },
                    size: WriteSize::Block4K,
                    burst_len: 1,
                    salt: r,
                },
                3 => Op::PauseHost { host: a, millis: 150 },
                4 => Op::RivalTake { cell_idx: a, rival_host: b },
                5 => Op::StaleManagerAsk {
                    cell_idx: a,
                    host: b,
                    ask: match r % 3 {
                        0 => StaleAsk::Sync,
                        1 => StaleAsk::Delete,
                        _ => StaleAsk::TakeBackOldToken,
                    },
                    pause: b % 2 == 0,
                },
                6 => Op::TakeCell { cell_idx: a, target_host: b, force_drop_wal: false },
                7 => Op::NetworkFault {
                    kind: match b % 4 {
                        0 => NetFaultKind::Heal,
                        1 => NetFaultKind::CutHost { host: a },
                        2 => NetFaultKind::OneWayOut { host: a },
                        _ => NetFaultKind::Shifting { host_a: a, host_b: b },
                    },
                },
                8 => Op::GuestReadVerify { cell_idx: a },
                _ => Op::SyncCell { cell_idx: a },
            },
            // Comprehensive Swarm & all other profiles draw across the full Op surface!
            _ => match r % 32 {
                0 => Op::CreateCell {
                    host: a,
                    tenant: b % 3,
                    kind: SimCellKind::from_index(b),
                    fsync: if b & 1 == 0 { SimFsync::Wal } else { SimFsync::Ordered },
                    ephemeral: cfg.ephemeral && (b & 4 != 0),
                    large_cap: (b & 8) != 0,
                    short_upload_interval: (b & 16) != 0,
                },
                1..=4 => Op::GuestWriteCommit {
                    cell_idx: a,
                    commit: SimCommit::from_index(b),
                    size: WriteSize::from_index(b >> 2),
                    burst_len: (b % 3) + 1,
                    salt: r,
                },
                5 => Op::GuestFreeCommit { cell_idx: a, commit: SimCommit::from_index(b) },
                6 => Op::GuestReadVerify { cell_idx: a },
                7 => Op::TakeCell { cell_idx: a, target_host: b, force_drop_wal: false },
                8 => Op::SyncCell { cell_idx: a },
                9 => Op::MakeVersion { cell_idx: a, keep_last: b % 3 },
                10 => Op::ForkCell {
                    cell_idx: a,
                    ver_idx: b,
                    target_host: r,
                    target_tenant: b % 3,
                    persistent: (b & 1) == 0,
                    fsync: SimFsync::from_index(b >> 1),
                    warm: (b & 4) != 0,
                },
                11 => Op::OpenVersionReader { cell_idx: a, ver_idx: b, on_host: r },
                12 => Op::VerifyCloseVersionReader { reader_idx: a },
                13 => Op::DropVersion { cell_idx: a, ver_idx: b },
                14 => Op::ShareVersion { cell_idx: a, ver_idx: b, shared: (b & 1) == 0 },
                15 => Op::DrainHost { host: a, restart_after: true },
                16 => Op::CrashHost {
                    host: a,
                    lose_disk: (b & 1) == 0,
                    restart_now: (b & 2) == 0,
                },
                17 => Op::RestartHost { host: a },
                18 => Op::HandoverCell {
                    cell_idx: a,
                    target_host: b,
                    action: match b % 4 {
                        0 => HandoverAction::PreCopyAndCommit,
                        1 => HandoverAction::PreCopyAndCancel,
                        2 => HandoverAction::CommitWithoutPreCopy,
                        _ => HandoverAction::StartAndAbort,
                    },
                },
                19 => Op::MigrateEphemeral { cell_idx: a, target_host: b },
                20 => Op::HandOverEphemeral { cell_idx: a },
                21 => Op::PromoteEphemeral { cell_idx: a },
                22 => Op::CollectPass {
                    cell_idx: a,
                    one_cell: (b & 1) == 0,
                    kill_midway: matches!(self, Self::Abandoning | Self::CollectorDies)
                        || (b & 6) == 6,
                },
                23 => Op::SetPeers { host: a, peer_mask: b | 1 },
                24 => Op::DiskGovernance {
                    host: a,
                    action: match b % 4 {
                        0 => DiskGovAction::ListOnly,
                        1 => DiskGovAction::SetDrain,
                        2 => DiskGovAction::SetReadWrite,
                        _ => DiskGovAction::CapAndClear,
                    },
                },
                25 => Op::GovernorPressure {
                    host: a,
                    action: match b % 5 {
                        0 => PressureAction::TightMemory { mib: 24 },
                        1 => PressureAction::ShrinkMemory,
                        2 => PressureAction::TightDisk { mib: 32 },
                        3 => PressureAction::WeightsAndInFlight,
                        _ => PressureAction::LiftAll,
                    },
                },
                26 => Op::NetworkFault {
                    kind: match b % 5 {
                        0 => NetFaultKind::Heal,
                        1 => NetFaultKind::CutHost { host: a },
                        2 => NetFaultKind::Shifting { host_a: a, host_b: b },
                        3 => NetFaultKind::OneWayOut { host: a },
                        _ => NetFaultKind::Lossy { rate_pct: 5, latency_ms: 10 },
                    },
                },
                27 => Op::BucketFault { level: BucketFaultLevel::from_index(b) },
                28 => Op::StaleManagerAsk {
                    cell_idx: a,
                    host: b,
                    ask: StaleAsk::TakeBackOldToken,
                    pause: (b & 1) == 0,
                },
                29 => Op::RivalTake { cell_idx: a, rival_host: b },
                30 => Op::CheckReopenEquivalence { host: a },
                _ => Op::InspectHost { host: a },
            },
        }
    }
}
