// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unified linearizability and durability model for all cladefs cell modes (persistent `Ordered`,
//! Peer WAL `Fsync::Wal`, ephemeral + live migration + promotion, versions, forks, and pinned
//! `VersionReader`s).

use super::coverage_guards::{SimCellKind, SimFsync};
use super::observer::{CellAbstractState, WalPhase};
use cladefs_core::ExtentId;
use std::collections::{BTreeMap, BTreeSet};

/// Compact deterministic specification of one extent's bytes (never stores raw 96 KiB / 1 MiB
/// buffers in the model, keeping fuzz heap usage tiny while verifying every single byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockSpec {
    pub cell: u64,
    pub sequence: u64,
    pub len: usize,
    pub salt: u8,
}

impl BlockSpec {
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.len];
        let seed = self
            .cell
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ self.sequence.wrapping_mul(0xbf58_476d_1ce4_e5b9)
            ^ u64::from(self.salt).wrapping_mul(0x94d0_49bb_1331_11eb)
            ^ (self.len as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        // 4-way unrolled independent SplitMix64 lanes so large 4 MiB extents fill at memory
        // bandwidth instead of stalling on serial loop-carried dependency chains.
        let mut s0 = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut s1 = seed.wrapping_add(0x3c6e_f372_fe94_f82a);
        let mut s2 = seed.wrapping_add(0xdaa6_6d2c_7de2_743f);
        let mut s3 = seed.wrapping_add(0x78dd_e6e5_fd2f_f054);
        const STEP: u64 = 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(4);
        let mut chunks = out.chunks_exact_mut(32);
        for chunk in &mut chunks {
            let mut z0 = s0;
            let mut z1 = s1;
            let mut z2 = s2;
            let mut z3 = s3;
            s0 = s0.wrapping_add(STEP);
            s1 = s1.wrapping_add(STEP);
            s2 = s2.wrapping_add(STEP);
            s3 = s3.wrapping_add(STEP);
            z0 = (z0 ^ (z0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z1 = (z1 ^ (z1 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z2 = (z2 ^ (z2 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z3 = (z3 ^ (z3 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z0 = (z0 ^ (z0 >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z1 = (z1 ^ (z1 >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z2 = (z2 ^ (z2 >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z3 = (z3 ^ (z3 >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            chunk[0..8].copy_from_slice(&(z0 ^ (z0 >> 31)).to_le_bytes());
            chunk[8..16].copy_from_slice(&(z1 ^ (z1 >> 31)).to_le_bytes());
            chunk[16..24].copy_from_slice(&(z2 ^ (z2 >> 31)).to_le_bytes());
            chunk[24..32].copy_from_slice(&(z3 ^ (z3 >> 31)).to_le_bytes());
        }
        for chunk in chunks.into_remainder().chunks_exact_mut(8) {
            let mut z = s0;
            s0 = s0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        out
    }
}

/// Returns `true` if a control-API or guest error message indicates data loss or corruption
/// (always a protocol bug — never an acceptable transient failure).
pub fn is_loss_error(message: &str) -> bool {
    ["lost:", "corrupt:", "missing during recovery", "checksum mismatch", "truncated extent"]
        .iter()
        .any(|needle| message.contains(needle))
}

/// Point-in-time snapshot of a cell's model when `MakeVersion` succeeded.
#[derive(Clone, Debug)]
pub struct VersionSnapshot {
    pub id: u64,
    pub durable: BTreeMap<ExtentId, BlockSpec>,
    pub freed: BTreeSet<ExtentId>,
    pub unsure: BTreeMap<ExtentId, BlockSpec>,
    pub shared: bool,
    pub dropped: bool,
}

/// An open read-only `VersionReader` handle pinned on a host to exercise GC ref-retention.
#[derive(Clone, Debug)]
pub struct PinnedReader {
    pub tenant: u64,
    pub cell_id: u64,
    pub version_id: u64,
    pub host: u8,
    pub expected_durable: BTreeMap<ExtentId, BlockSpec>,
    pub expected_unsure: BTreeMap<ExtentId, BlockSpec>,
}

/// Ephemeral-cell lifecycle state tracked alongside [`CellModel`].
#[derive(Clone, Debug)]
pub struct EphemeralModel {
    /// Target host currently holding a prepared live-migration receiver (`MigrateEphemeral`).
    pub migrating_to: Option<u8>,
    /// True after `PrepareEphemeralPromotion` staged cold data before `PromoteEphemeral`.
    pub promotion_prepared: bool,
    /// Host ephemeral incarnation (`GetStatsResponse.incarnation`) that owns local state.
    pub owner_incarnation: u64,
}

/// Peer WAL lifecycle state tracked for `SimFsync::Wal` cells.
#[derive(Clone, Debug)]
pub struct WalModel {
    pub phase: WalPhase,
    /// Backup host index observed as attached (`head.wal_peer`), if known.
    pub attached_backup: Option<u8>,
    /// Backup host incarnation UUIDv7 bytes observed as attached, if known.
    pub attached_incarnation: Option<[u8; 16]>,
    /// True once `DeclareWalLost` or `TakeCell(force_drop_wal: true)` explicitly gave up WAL.
    pub declared_lost: bool,
    /// True when the writer lost local disk AND the attached backup is down/lost, meaning normal
    /// `TakeCell(force_drop_wal: false)` must refuse with `WalHeld` until backup returns or
    /// `DeclareWalLost` is invoked.
    pub wal_held_expected: bool,
}

impl Default for WalModel {
    fn default() -> Self {
        Self {
            phase: WalPhase::NotWal,
            attached_backup: None,
            attached_incarnation: None,
            declared_lost: false,
            wal_held_expected: false,
        }
    }
}

/// Model of one cell's linearizable & durable state across hosts, faults, crashes, Peer WAL
/// replication/failover, ephemeral migrations/promotions, versions, and forks.
#[derive(Clone, Debug)]
pub struct CellModel {
    pub cell: u64,
    pub tenant: u64,
    pub kind: SimCellKind,
    pub fsync: SimFsync,
    pub capacity: u64,
    pub owner: u8,
    pub token: u64,
    pub next_seq: u64,
    /// True once cold storage has a durable head (`Commit::Uploaded`, `SyncCell`, `MakeVersion`,
    /// `PromoteEphemeral`, or observed bucket head).
    pub head_durable: bool,
    /// True when the cell is still ephemeral (not yet promoted to persistent).
    pub ephemeral: Option<EphemeralModel>,
    /// True after the owning host crashed/restarted and the cell must be taken/reopened.
    pub needs_reopen: bool,
    /// True if the cell has been permanently deleted or shredded.
    pub deleted: bool,
    /// True if the cell was shredded (cryptographically erased; reads must fail).
    pub shredded: bool,
    /// True if `MakePublic` was called on this cell.
    pub public: bool,
    /// True if a long-lived guest session is currently open on `owner`.
    pub guest_open: bool,
    /// Extents acknowledged durable in cold storage (survive any crash/takeover).
    pub durable: BTreeMap<ExtentId, BlockSpec>,
    /// Extents durably freed in cold storage.
    pub freed: BTreeSet<ExtentId>,
    /// Extents acknowledged via `Commit::Ordered` on a `SimFsync::Wal` cell (replicated to backup
    /// peer before ack; survive single-host crash + local NVMe loss via remote `PeerWalFenceAndRead`).
    pub wal_durable: BTreeMap<ExtentId, BlockSpec>,
    /// Extents freed via `Commit::Ordered` on a `SimFsync::Wal` cell.
    pub wal_freed: BTreeSet<ExtentId>,
    /// Extents written with `Commit::Ordered` on `SimFsync::Ordered` or ephemeral since last sync.
    pub ordered_pending: BTreeMap<ExtentId, BlockSpec>,
    /// Extents freed with `Commit::Ordered` on `SimFsync::Ordered` or ephemeral since last sync.
    pub ordered_freed: BTreeSet<ExtentId>,
    /// Extents whose write or free was interrupted by error, crash, forced takeover, or rival race:
    /// allowed to read either exact `BlockSpec::bytes()` or `ENOENT`, NEVER corrupted bytes.
    pub unsure: BTreeMap<ExtentId, BlockSpec>,
    /// Peer WAL state for `SimFsync::Wal` cells.
    pub wal: WalModel,
    /// Point-in-time versions created via `MakeVersion`.
    pub versions: Vec<VersionSnapshot>,
    /// True if forked from another cell's version.
    pub forked: bool,
    /// Number of host moves (`TakeCell` / `HandOverEphemeral` / `HandoverCell`).
    pub moves: u8,
    /// Older ownership tokens (used by `StaleManagerAsk` to test fencing).
    pub stale_tokens: Vec<u64>,
}

impl CellModel {
    pub fn new(
        cell: u64,
        tenant: u64,
        kind: SimCellKind,
        fsync: SimFsync,
        capacity: u64,
        owner: u8,
        token: u64,
        ephemeral_incarnation: Option<u64>,
    ) -> Self {
        let wal = if fsync == SimFsync::Wal && ephemeral_incarnation.is_none() {
            WalModel { phase: WalPhase::Detached, ..WalModel::default() }
        } else {
            WalModel::default()
        };
        Self {
            cell,
            tenant,
            kind,
            fsync,
            capacity,
            owner,
            token,
            next_seq: 1,
            head_durable: false,
            ephemeral: ephemeral_incarnation.map(|owner_incarnation| EphemeralModel {
                migrating_to: None,
                promotion_prepared: false,
                owner_incarnation,
            }),
            needs_reopen: false,
            deleted: false,
            shredded: false,
            public: false,
            guest_open: false,
            durable: BTreeMap::new(),
            freed: BTreeSet::new(),
            wal_durable: BTreeMap::new(),
            wal_freed: BTreeSet::new(),
            ordered_pending: BTreeMap::new(),
            ordered_freed: BTreeSet::new(),
            unsure: BTreeMap::new(),
            wal,
            versions: Vec::new(),
            forked: false,
            moves: 0,
            stale_tokens: Vec::new(),
        }
    }

    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral.is_some()
    }

    pub fn is_wal(&self) -> bool {
        self.fsync == SimFsync::Wal && self.ephemeral.is_none()
    }

    /// Creates a child cell model forked from `ver` on `owner`.
    pub fn fork_from(
        &self,
        ver: &VersionSnapshot,
        child: u64,
        tenant: u64,
        owner: u8,
        token: u64,
        fsync: SimFsync,
        ephemeral_incarnation: Option<u64>,
    ) -> Self {
        let mut child_model = Self::new(
            child,
            tenant,
            self.kind,
            fsync,
            self.capacity,
            owner,
            token,
            ephemeral_incarnation,
        );
        child_model.durable = ver.durable.clone();
        child_model.freed = ver.freed.clone();
        child_model.unsure = ver.unsure.clone();
        child_model.forked = true;
        child_model
    }

    /// Snapshot of currently expected visible state for `MakeVersion` (after cold upload).
    pub fn snapshot_version(&self, id: u64) -> VersionSnapshot {
        VersionSnapshot {
            id,
            durable: self.durable.clone(),
            freed: self.freed.clone(),
            unsure: self.unsure.clone(),
            shared: false,
            dropped: false,
        }
    }

    /// Compact abstract protocol state for `StateTrace` novelty tracking.
    pub fn abstract_state(&self) -> CellAbstractState {
        let bit = |set: bool, at: u32| u32::from(set) << at;
        let bits = bit(self.head_durable, 0)
            | bit(self.needs_reopen, 1)
            | bit(!self.ordered_pending.is_empty() || !self.ordered_freed.is_empty(), 2)
            | bit(!self.wal_durable.is_empty() || !self.wal_freed.is_empty(), 3)
            | bit(!self.unsure.is_empty(), 4)
            | bit(!self.freed.is_empty(), 5)
            | bit(self.durable.keys().any(|e| e.cell == self.cell), 6)
            | bit(self.forked, 7)
            | bit(self.is_ephemeral(), 8)
            | bit(self.ephemeral.as_ref().is_some_and(|e| e.migrating_to.is_some()), 9)
            | bit(self.ephemeral.as_ref().is_some_and(|e| e.promotion_prepared), 10)
            | bit(self.guest_open, 11)
            | bit(!self.versions.is_empty(), 12)
            | bit(self.deleted, 13)
            | (u32::from(self.moves.min(3)) << 14)
            | (u32::from(self.kind as u8) << 16);
        CellAbstractState { bits, wal_phase: self.wal.phase }
    }

    /// Promote all `ordered_pending` and `wal_durable` extents to cold-storage `durable`
    /// (after `Commit::Uploaded`, `SyncCell`, `MakeVersion`, or `PromoteEphemeral`).
    pub fn promote_all_to_cold(&mut self) {
        self.head_durable = true;
        for (extent, spec) in std::mem::take(&mut self.wal_durable) {
            self.freed.remove(&extent);
            self.unsure.remove(&extent);
            self.durable.insert(extent, spec);
        }
        for extent in std::mem::take(&mut self.wal_freed) {
            self.durable.remove(&extent);
            self.unsure.remove(&extent);
            self.freed.insert(extent);
        }
        for (extent, spec) in std::mem::take(&mut self.ordered_pending) {
            self.freed.remove(&extent);
            self.unsure.remove(&extent);
            self.durable.insert(extent, spec);
        }
        for extent in std::mem::take(&mut self.ordered_freed) {
            self.durable.remove(&extent);
            self.unsure.remove(&extent);
            self.freed.insert(extent);
        }
        self.wal.wal_held_expected = false;
    }

    /// Demote non-WAL `ordered_pending`/`ordered_freed` to `unsure` (e.g., on host crash or
    /// un-synced cross-host takeover). Notice `wal_durable` is NOT demoted here — Peer WAL
    /// guarantees survival across single-host crash + local NVMe loss!
    pub fn demote_ordered_to_unsure(&mut self) {
        for (extent, spec) in std::mem::take(&mut self.ordered_pending) {
            self.unsure.insert(extent, spec);
        }
        for extent in std::mem::take(&mut self.ordered_freed) {
            if let Some(prev) = self.durable.remove(&extent) {
                self.unsure.insert(extent, prev);
            } else if let Some(prev) = self.wal_durable.remove(&extent) {
                self.unsure.insert(extent, prev);
            }
        }
    }

    /// Demote `wal_durable` / `wal_freed` to `unsure` (ONLY permitted after explicit
    /// `DeclareWalLost`, `TakeCell(force_drop_wal: true)`, or when testing disabled WAL rules).
    pub fn demote_wal_to_unsure(&mut self) {
        for (extent, spec) in std::mem::take(&mut self.wal_durable) {
            self.unsure.insert(extent, spec);
        }
        for extent in std::mem::take(&mut self.wal_freed) {
            if let Some(prev) = self.durable.remove(&extent) {
                self.unsure.insert(extent, prev);
            }
        }
        self.wal.wal_held_expected = false;
    }

    /// Returns every extent currently guaranteed to be readable (cold + WAL + ordered if still on
    /// same live owner without crash).
    pub fn must_read_extents(&self, include_local_ordered: bool) -> BTreeMap<ExtentId, BlockSpec> {
        let mut expected = self.durable.clone();
        for (k, v) in &self.wal_durable {
            expected.insert(*k, *v);
        }
        for k in &self.wal_freed {
            expected.remove(k);
        }
        if include_local_ordered {
            for (k, v) in &self.ordered_pending {
                expected.insert(*k, *v);
            }
            for k in &self.ordered_freed {
                expected.remove(k);
            }
        }
        expected
    }

    /// Returns every extent currently guaranteed to be absent (`ENOENT`).
    pub fn must_be_freed(&self, include_local_ordered: bool) -> BTreeSet<ExtentId> {
        let mut freed = self.freed.clone();
        for k in &self.wal_freed {
            freed.insert(*k);
        }
        if include_local_ordered {
            for k in &self.ordered_freed {
                freed.insert(*k);
            }
        }
        for k in self.durable.keys().chain(self.wal_durable.keys()) {
            freed.remove(k);
        }
        if include_local_ordered {
            for k in self.ordered_pending.keys() {
                freed.remove(k);
            }
        }
        for k in self.unsure.keys() {
            freed.remove(k);
        }
        freed
    }
}

/// Top-level model of the simulated cluster across all cells, hosts, and open version readers.
#[derive(Clone, Debug, Default)]
pub struct ClusterModel {
    pub cells: Vec<CellModel>,
    pub readers: Vec<PinnedReader>,
    pub next_cell_id: u64,
    pub next_token: u64,
    /// Host ephemeral incarnations whose disks were destroyed (`CrashHost { lose_disk: true }`),
    /// available for `DecommissionHost`.
    pub lost_incarnations: Vec<(u8, u64)>,
    /// Per-host crashed state (`true` = down / stopped).
    pub host_down: Vec<bool>,
    /// Per-host disk-lost flag since last restart (for tracking double-loss Peer WAL).
    pub host_disk_lost: Vec<bool>,
    /// Whether the bucket has already been ratcheted to `CURRENT_STORAGE`.
    pub bucket_ratcheted: bool,
}

impl ClusterModel {
    pub fn new(host_count: u8, initially_at_current: bool) -> Self {
        let n = usize::from(host_count);
        Self {
            cells: Vec::new(),
            readers: Vec::new(),
            next_cell_id: 1,
            next_token: 1,
            lost_incarnations: Vec::new(),
            host_down: vec![false; n],
            host_disk_lost: vec![false; n],
            bucket_ratcheted: initially_at_current,
        }
    }

    pub fn alloc_cell_id(&mut self) -> u64 {
        let id = self.next_cell_id;
        self.next_cell_id += 1;
        id
    }

    pub fn alloc_token(&mut self) -> u64 {
        let tok = self.next_token;
        self.next_token += 1;
        tok
    }

    pub fn live_cell_indices(&self) -> Vec<usize> {
        self.cells
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (!c.deleted).then_some(i))
            .collect()
    }

    pub fn pick_live_cell(&self, selector: u8) -> Option<usize> {
        let live = self.live_cell_indices();
        if live.is_empty() {
            None
        } else {
            Some(live[usize::from(selector) % live.len()])
        }
    }

    pub fn pick_wal_cell(&self, selector: u8) -> Option<usize> {
        let wal: Vec<usize> = self
            .cells
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (!c.deleted && c.is_wal()).then_some(i))
            .collect();
        if wal.is_empty() {
            None
        } else {
            Some(wal[usize::from(selector) % wal.len()])
        }
    }

    pub fn pick_ephemeral_cell(&self, selector: u8) -> Option<usize> {
        let eph: Vec<usize> = self
            .cells
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (!c.deleted && c.is_ephemeral()).then_some(i))
            .collect();
        if eph.is_empty() {
            None
        } else {
            Some(eph[usize::from(selector) % eph.len()])
        }
    }

    pub fn down_host_count(&self) -> u8 {
        self.host_down.iter().filter(|&&d| d).count() as u8
    }

    fn host_idx(host: u8) -> usize {
        usize::from(host.saturating_sub(1))
    }

    /// Record a host crash (`lose_disk = true` wipes local NVMe/ephemeral data on `host`).
    pub fn on_host_crash(&mut self, host: u8, lose_disk: bool, ephemeral_incarnation: u64) {
        let h = Self::host_idx(host);
        if h < self.host_down.len() {
            self.host_down[h] = true;
            if lose_disk {
                self.host_disk_lost[h] = true;
                if ephemeral_incarnation != 0 {
                    self.lost_incarnations.push((host, ephemeral_incarnation));
                }
            }
        }
        // Drop pinned version readers on the crashed host.
        self.readers.retain(|r| r.host != host);

        for cell in &mut self.cells {
            if cell.deleted {
                continue;
            }
            // If `host` was this cell's attached Peer WAL backup, update Peer WAL phase.
            if cell.is_wal() && cell.wal.attached_backup == Some(host) {
                cell.wal.phase = WalPhase::BackupFailed;
                let owner_idx = Self::host_idx(cell.owner);
                let owner_disk_lost = self.host_disk_lost.get(owner_idx).copied().unwrap_or(false);
                if cell.owner == host || (cell.needs_reopen && owner_disk_lost) {
                    // Both writer local disk and backup are gone!
                    if !cell.wal_durable.is_empty() || !cell.wal_freed.is_empty() {
                        cell.wal.phase = WalPhase::DoubleLossHeld;
                        cell.wal.wal_held_expected = true;
                    }
                }
            }
            if cell.owner == host {
                cell.guest_open = false;
                if cell.is_ephemeral() {
                    if lose_disk {
                        // Ephemeral cell on a wiped disk is permanently lost (no cold copy).
                        cell.deleted = true;
                    } else {
                        cell.needs_reopen = true;
                        cell.demote_ordered_to_unsure();
                    }
                    continue;
                }
                cell.needs_reopen = true;
                cell.demote_ordered_to_unsure();
                if cell.is_wal() && lose_disk {
                    if !cell.wal_durable.is_empty() || !cell.wal_freed.is_empty() {
                        // A Peer WAL backup store is process-scoped: once the backup host crashed
                        // (`BackupFailed`), its old incarnation is permanently gone even if that
                        // host subsequently restarted with a fresh incarnation.
                        let backup_lost = cell.wal.phase == WalPhase::BackupFailed
                            || cell.wal.attached_backup.is_some_and(|b| {
                                let bi = Self::host_idx(b);
                                self.host_down.get(bi).copied().unwrap_or(false)
                                    || self.host_disk_lost.get(bi).copied().unwrap_or(false)
                            });
                        if backup_lost {
                            cell.wal.phase = WalPhase::DoubleLossHeld;
                            cell.wal.wal_held_expected = true;
                        } else {
                            cell.wal.phase = WalPhase::WriterLostLocal;
                        }
                    }
                }
            }
        }
    }

    /// Record a host restart (`disk_preserved = true` means local NVMe files survived).
    pub fn on_host_restart(&mut self, host: u8, disk_preserved: bool) {
        let h = Self::host_idx(host);
        if h < self.host_down.len() {
            self.host_down[h] = false;
            if disk_preserved {
                self.host_disk_lost[h] = false;
            }
        }
    }
}
