// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The first encoding of the bucket layout 39 taking record.

use super::v39;
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Record {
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
    pub(crate) legacy: Option<v39::EpochState>,
    pub paths_from: u64,
    pub origin_paths_from: Option<u64>,
}

impl Record {
    /// The record, naming `level`: none of a record its first writers wrote.
    pub(crate) fn naming(self, level: Option<v39::Fsync>) -> super::Record {
        super::Record {
            format: self.format,
            owner: self.owner,
            made: self.made,
            kind: self.kind,
            keks: self.keks,
            shredded: self.shredded,
            deks: self.deks,
            inherited: self.inherited,
            epoch: self.epoch,
            holder: self.holder,
            token: self.token,
            swaps: self.swaps,
            promoting: self.promoting,
            opened: self.opened,
            legacy: self.legacy.map(v39::EpochState::into_current),
            paths_from: self.paths_from,
            origin_paths_from: self.origin_paths_from,
            level: level.map(v39::Fsync::into_current),
            wal: None,
            transfer: None,
            ephemeral_owner: None,
            wal_peer: None,
        }
    }
}
