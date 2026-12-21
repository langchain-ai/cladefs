// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The frozen format 43 taking record (before `Record::wal_peer` in format 44).
use super::{EpochState, Fsync, Transfer};
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) struct Record {
    pub format: u32,
    pub owner: u64,
    pub made: crate::record::Made,
    pub kind: Option<crate::cell::Kind>,
    pub keks: Vec<crate::keys::Kek>,
    pub shredded: bool,
    pub deks: Vec<crate::keys::Dek>,
    pub inherited: Vec<crate::keys::InheritedDek>,
    pub epoch: u64,
    pub holder: u64,
    pub token: u64,
    pub swaps: u64,
    pub promoting: Option<u64>,
    pub opened: Option<u64>,
    pub legacy: Option<EpochState>,
    pub paths_from: u64,
    pub origin_paths_from: Option<u64>,
    pub level: Option<Fsync>,
    pub wal: Option<[u8; 16]>,
    pub transfer: Option<Transfer>,
    pub ephemeral_owner: Option<u64>,
}

impl From<Record> for super::Record {
    fn from(r: Record) -> Self {
        Self {
            format: r.format,
            owner: r.owner,
            made: r.made,
            kind: r.kind,
            keks: r.keks,
            shredded: r.shredded,
            deks: r.deks,
            inherited: r.inherited,
            epoch: r.epoch,
            holder: r.holder,
            token: r.token,
            swaps: r.swaps,
            promoting: r.promoting,
            opened: r.opened,
            legacy: r.legacy,
            paths_from: r.paths_from,
            origin_paths_from: r.origin_paths_from,
            level: r.level,
            wal: r.wal,
            transfer: r.transfer,
            ephemeral_owner: r.ephemeral_owner,
            wal_peer: None,
        }
    }
}

impl Record {
    pub(crate) fn for_storage(r: &super::Record, format: u32) -> Self {
        Self {
            format,
            owner: r.owner,
            made: r.made,
            kind: r.kind,
            keks: r.keks.clone(),
            shredded: r.shredded,
            deks: r.deks.clone(),
            inherited: r.inherited.clone(),
            epoch: r.epoch,
            holder: r.holder,
            token: r.token,
            swaps: r.swaps,
            promoting: r.promoting,
            opened: r.opened,
            legacy: r.legacy.clone(),
            paths_from: r.paths_from,
            origin_paths_from: r.origin_paths_from,
            level: r.level,
            wal: r.wal,
            transfer: r.transfer.clone(),
            ephemeral_owner: r.ephemeral_owner,
        }
    }
}
