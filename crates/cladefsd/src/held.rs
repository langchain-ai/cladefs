// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what a daemon holds in memory that mirrors what it keeps durable, read at one instant
//! (board 15001): what the madsim world's reopening compares with what a daemon started afresh on
//! a copy of the same host's disk and bucket computes again (`tests/madsim/reopen.rs`, doc-24's
//! "Reopening anywhere"). A daemon's state recomputed from storage is the state it holds, or one of
//! them is wrong: an error, retry or resume path left memory differing from what is stored, which
//! a restart, or the daemon's own next read of it, turns into another state.
//!
//! Each read here is synchronous, awaiting nothing, so that the state a test reads and the disk
//! and bucket it copies beside it are of one instant: madsim runs no other task between. What can
//! only be read awaiting (a writer's head, its lock held across a swap) is read if free this
//! instant, and left out otherwise.

use crate::Daemon;
use bucket_cell::cell::Kind;
use cladefs_core::{CellId, ExtentId};
use extent_keys::Secret;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

/// What a daemon holds ([`Daemon::held`]).
pub struct Held {
    /// The cells VM processes' connections write, open: what a daemon started afresh opens again
    /// as their VM processes reconnect.
    pub cells: BTreeMap<CellId, Cell>,
    /// The cells VM processes' connections write that failed, refusing all since (a flush's
    /// failure fails its cell, as `local_cell` has it), with why: their VM processes' to open again,
    /// as a daemon started afresh opens them.
    pub failed: BTreeMap<CellId, String>,
    /// The directories of every cell it has open, by any: written, kept open for forks, closing.
    /// Those of cells at versions are its own, volatile, which a daemon started afresh makes again
    /// as forks ask, and removes at its start meanwhile.
    pub open: BTreeSet<PathBuf>,
    /// What its part cache keeps, if it has one.
    pub part_cache: Option<bucket_cell::cache::Holdings>,
    /// The cells' KEKs its KMS keeps, by cell and generation, in order: each its cell's head's.
    pub keks: Vec<(CellId, u32, Arc<Secret>)>,
    /// Temporary `cladefs-versions/` directories whose discard failed (e.g. `EIO`) and is pending
    /// background retry (board 15050).
    pub pending_version_discards: BTreeSet<PathBuf>,
}

/// What a daemon holds of a cell open ([`Held::cells`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    /// Where it is, as the daemon's table keys it.
    pub path: PathBuf,
    pub kind: Option<Kind>,
    pub capacity: u64,
    /// The number of its last commit.
    pub last_commit: u64,
    /// Its extents, with their lengths, in order.
    pub extents: Vec<(ExtentId, u64)>,
    /// The bytes of its own extents, and of those it inherits.
    pub own: u64,
    pub inherited: u64,
    /// The IDs of its versions, uploaded or not; none if its writer's head was busy.
    pub versions: Option<BTreeSet<u64>>,
}

impl Daemon {
    /// cladefs: what it holds in memory that mirrors what it keeps durable, this instant (the
    /// module's docs).
    pub fn held(&self) -> Held {
        let (mut cells, mut failed) = (BTreeMap::new(), BTreeMap::new());
        for (path, open) in self.table.written() {
            match Self::cell_held(path, &open) {
                Ok(cell) => drop(cells.insert(open.cell(), cell)),
                Err(why) => drop(failed.insert(open.cell(), why)),
            }
        }
        // A cell is keyed by its directory; one kept is no instance of the table's.
        let instances = self.table.instances().into_iter().map(|(key, _)| key);
        let open = instances.chain(self.table.kept_keys()).collect();
        let part_cache = crate::storage::opened_cache(self).map(|cache| cache.holdings());
        let mut keks =
            cladefs_core::bucket::made_kms_on(&self.host).map_or_else(Vec::new, |kms| kms.keks());
        // In order, as a test reads them: the simulation's runs the same, whatever a map's hasher.
        keks.sort_by_key(|&(cell, generation, _)| (cell, generation));
        let pending_version_discards = self
            .pending_version_discards
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Held { cells, failed, open, part_cache, keks, pending_version_discards }
    }

    /// What it holds of `open`, the cell at `path`: why not, if the cell failed.
    fn cell_held(path: PathBuf, open: &cladefs_core::OpenCell) -> Result<Cell, String> {
        let info = open.info().map_err(|err| err.to_string())?;
        let holding = open.holding().map_err(|err| err.to_string())?;
        let local = open.local();
        Ok(Cell {
            kind: open.kind(),
            capacity: info.capacity,
            last_commit: local.last_commit().map_err(|err| err.to_string())?,
            extents: local.extents().map_err(|err| err.to_string())?,
            own: holding.bytes.own,
            inherited: holding.bytes.inherited,
            versions: open.try_versions(),
            path,
        })
    }

    /// cladefs: KEK generation `generation` of `cell`, unwrapped afresh from its head in the
    /// daemon's bucket, as a host that never held it unwraps it: what a KEK another host keeps of
    /// it must be ([`Held::keks`]). None if the bucket holds no head of the cell.
    pub async fn head_kek(
        self: &Arc<Self>,
        cell: CellId,
        generation: u32,
    ) -> Result<Option<Arc<Secret>>, String> {
        let bucket = crate::storage::daemon_bucket_on(self).map_err(|errno| errno.to_string())?;
        let head = bucket_cell::head::get(&*bucket, cell).await.map_err(|err| err.to_string())?;
        let Some(head) = head else { return Ok(None) };
        let kms = cladefs_core::bucket::kms_on(&self.host).map_err(|err| format!("{err:?}"))?;
        let keys = bucket_cell::keys::CellKeys::fresh(cell, &head, kms);
        keys.kek(generation).await.map(Some).map_err(|err| err.to_string())
    }
}
