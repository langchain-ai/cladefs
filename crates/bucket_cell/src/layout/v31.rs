// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Frozen bucket layout 31 types and conversions.

use super::{CellId, Configuration, Version};
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) enum Fsync {
    #[default]
    Ordered,
    Local,
    Replicated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) struct Wish {
    pub(crate) f: u8,
    pub(crate) fsync: Fsync,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) struct Replication {
    pub(crate) wish: Wish,
    pub(crate) configuration: Option<Configuration>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) struct Head {
    pub(crate) format: u32,
    pub(crate) owner: u64,
    pub(crate) made: crate::record::Made,
    pub(crate) kind: Option<crate::cell::KindV1>,
    pub(crate) keks: Vec<crate::keys::Kek>,
    pub(crate) shredded: bool,
    pub(crate) deks: Vec<crate::keys::Dek>,
    pub(crate) inherited: Vec<crate::keys::InheritedDek>,
    pub(crate) epoch: u64,
    pub(crate) holder: u64,
    pub(crate) token: u64,
    pub(crate) end: u64,
    pub(crate) swaps: u64,
    pub(crate) runs: Vec<(u64, u64)>,
    pub(crate) checkpoint: Option<(u64, u64)>,
    pub(crate) versions: Vec<Version>,
    pub(crate) replication: Option<Replication>,
}

impl Head {
    pub(crate) fn into_current(self, cell: CellId) -> super::Head {
        let replication = self.replication.map(|replication| {
            let fsync = match replication.wish.fsync {
                Fsync::Ordered => super::Fsync::Ordered,
                Fsync::Local => {
                    log::warn!(
                        "cladefs: cell {cell}'s format 31 head uses removed Fsync::Local; \
                         treating as Fsync::Ordered"
                    );
                    super::Fsync::Ordered
                }
                Fsync::Replicated => super::Fsync::Replicated,
            };
            super::Replication {
                wish: super::Wish { f: replication.wish.f, fsync },
                configuration: replication.configuration,
            }
        });
        super::Head {
            format: self.format,
            owner: self.owner,
            made: self.made,
            kind: self.kind.map(crate::cell::KindV1::into_current),
            keks: self.keks,
            shredded: self.shredded,
            deks: self.deks,
            inherited: self.inherited,
            epoch: self.epoch,
            holder: self.holder,
            token: self.token,
            end: self.end,
            swaps: self.swaps,
            runs: self.runs,
            checkpoint: self.checkpoint,
            versions: self.versions,
            replication,
            fast_wal: None,
            promoting: None,
            ..super::Head::default()
        }
    }
}
