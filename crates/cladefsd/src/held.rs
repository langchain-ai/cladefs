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
use cladefs_core::{CellId, Errno, ExtentId};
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
    /// What its part cache kept as it opened, if it has one: what it found on the disk, before the
    /// daemon's boot or work kept anything in it ([`bucket_cell::cache::Cache::opened_holdings`]).
    pub part_cache_opened: Option<bucket_cell::cache::Holdings>,
    /// The cells' KEKs its KMS keeps, by cell and generation, in order: each its cell's head's.
    pub keks: Vec<(CellId, u32, Arc<Secret>)>,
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
    /// The IDs of its versions, uploaded or not, together with whether lazy open has finished
    /// settling (`true` = exact set, `false` = already-counted subset); none if its writer's head
    /// was busy (review 1031 #5659).
    pub versions: Option<(BTreeSet<u64>, bool)>,
    /// If the open cell's uploader has stopped permanently, the errno it refuses further mutations
    /// with (e.g. `EROFS` for a fenced or given-up local fork, board 16816).
    pub upload_failed: Option<Errno>,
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
        let cache = crate::storage::opened_cache(self);
        let part_cache = cache.as_ref().map(|cache| cache.holdings());
        let part_cache_opened = cache.as_ref().map(|cache| cache.opened_holdings().clone());
        let mut keks =
            cladefs_core::bucket::made_kms_on(&self.host).map_or_else(Vec::new, |kms| kms.keks());
        // In order, as a test reads them: the simulation's runs the same, whatever a map's hasher.
        keks.sort_by_key(|&(cell, generation, _)| (cell, generation));
        Held { cells, failed, open, part_cache, part_cache_opened, keks }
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
            upload_failed: open.uploading().err(),
            path,
        })
    }

    /// cladefs: KEK generation `generation` of `cell`, unwrapped afresh from its head in the
    /// daemon's bucket, as a host that never held it unwraps it: what a KEK another host keeps of
    /// it must be ([`Held::keks`]). None if the bucket holds no head of the cell or only a
    /// never-born tombstone (a cell deleted or a fork given up before its head ever landed,
    /// board 16816).
    pub async fn head_kek(
        self: &Arc<Self>,
        cell: CellId,
        generation: u32,
    ) -> Result<Option<Arc<Secret>>, String> {
        let bucket = crate::storage::daemon_bucket_on(self).map_err(|errno| errno.to_string())?;
        let head = bucket_cell::head::get(&*bucket, cell).await.map_err(|err| err.to_string())?;
        let Some(head) = head else { return Ok(None) };
        if !head.shredded
            && head.deleted()
            && head.keks.is_empty()
            && head.end == 0
            && head.checkpoint.is_none()
            && head.versions.is_empty()
        {
            return Ok(None);
        }
        let kms = cladefs_core::bucket::kms_on(&self.host).map_err(|err| format!("{err:?}"))?;
        let keys = bucket_cell::keys::CellKeys::fresh(cell, &head, kms);
        keys.kek(generation).await.map(Some).map_err(|err| err.to_string())
    }

    /// cladefs: whether `cell`'s head in the daemon's bucket is explicitly ended (`Head::FINAL`,
    /// `head.deleted() == true`): concrete snapshot evidence used by `madsim::reopen` before
    /// excusing `Errno::EROFS` on a shadow open (review 949 #5464).
    pub async fn head_deleted(self: &Arc<Self>, cell: CellId) -> Result<bool, String> {
        let bucket = crate::storage::daemon_bucket_on(self).map_err(|errno| errno.to_string())?;
        let head = bucket_cell::head::get(&*bucket, cell).await.map_err(|err| err.to_string())?;
        Ok(head.is_some_and(|head| head.deleted()))
    }

    /// cladefs: whether `cell`'s head in the daemon's bucket is a local fork's being made, live
    /// (not ended, `Made::Forking`, claimed by its maker: epoch past 0, as a restore's of the
    /// bucket's path is not) at the placement `token`: what `madsim::reopen` refuses to excuse a
    /// fresh daemon's `ENOENT` for, as an opening there of that placement finishes its making
    /// (board 17659).
    pub async fn head_being_made(
        self: &Arc<Self>,
        cell: CellId,
        token: u64,
    ) -> Result<bool, String> {
        let bucket = crate::storage::daemon_bucket_on(self).map_err(|errno| errno.to_string())?;
        let head = bucket_cell::head::get(&*bucket, cell).await.map_err(|err| err.to_string())?;
        Ok(head.is_some_and(|head| {
            !head.deleted() && head.forking().is_some() && head.epoch != 0 && head.token == token
        }))
    }
}
