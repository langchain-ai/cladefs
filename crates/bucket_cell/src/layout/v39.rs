// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Frozen bucket layout 39 types and conversions.

use super::{ActiveWal, Configuration, Version};
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) enum Fsync {
    #[default]
    Ordered,
    Replicated,
    FastWal,
}

impl Fsync {
    pub(crate) fn into_current(self) -> super::Fsync {
        match self {
            Self::Ordered => super::Fsync::Ordered,
            Self::Replicated => super::Fsync::Replicated,
            Self::FastWal => super::Fsync::FastWal,
        }
    }

    pub(crate) fn try_from_current(fsync: super::Fsync) -> Option<Self> {
        match fsync {
            super::Fsync::Ordered => Some(Self::Ordered),
            super::Fsync::Replicated => Some(Self::Replicated),
            super::Fsync::FastWal => Some(Self::FastWal),
            super::Fsync::Wal => None,
        }
    }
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

impl Replication {
    pub(crate) fn into_current(self) -> super::Replication {
        super::Replication {
            wish: super::Wish { f: self.wish.f, fsync: self.wish.fsync.into_current() },
            configuration: self.configuration,
        }
    }

    pub(crate) fn try_from_current(r: &super::Replication) -> Option<Self> {
        Some(Self {
            wish: Wish { f: r.wish.f, fsync: Fsync::try_from_current(r.wish.fsync)? },
            configuration: r.configuration.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) struct FastWal {
    pub(crate) fsync: Fsync,
    pub(crate) active: Option<ActiveWal>,
}

impl FastWal {
    pub(crate) fn into_current(self) -> super::FastWal {
        super::FastWal { fsync: self.fsync.into_current(), active: self.active }
    }

    pub(crate) fn try_from_current(fw: &super::FastWal) -> Option<Self> {
        Some(Self { fsync: Fsync::try_from_current(fw.fsync)?, active: fw.active.clone() })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) struct EpochState {
    pub(crate) format: u32,
    pub(crate) epoch: u64,
    pub(crate) n: u64,
    pub(crate) end: u64,
    pub(crate) runs: Vec<(u64, u64)>,
    pub(crate) closed_end: u64,
    pub(crate) checkpoint: Option<(u64, u64)>,
    pub(crate) versions: Vec<Version>,
    pub(crate) dropped: Vec<u64>,
    pub(crate) fast_wal: Option<FastWal>,
}

impl EpochState {
    pub(crate) fn into_current(self) -> super::EpochState {
        super::EpochState {
            format: self.format,
            epoch: self.epoch,
            n: self.n,
            end: self.end,
            runs: self.runs,
            closed_end: self.closed_end,
            checkpoint: self.checkpoint,
            versions: self.versions,
            dropped: self.dropped,
            fast_wal: self.fast_wal.map(FastWal::into_current),
        }
    }

    pub(crate) fn try_from_current(state: &super::EpochState) -> Option<Self> {
        let fast_wal = match &state.fast_wal {
            Some(fw) => Some(FastWal::try_from_current(fw)?),
            None => None,
        };
        Some(Self {
            format: super::FORMAT_STORAGE_V6,
            epoch: state.epoch,
            n: state.n,
            end: state.end,
            runs: state.runs.clone(),
            closed_end: state.closed_end,
            checkpoint: state.checkpoint,
            versions: state.versions.clone(),
            dropped: state.dropped.clone(),
            fast_wal,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) struct Record {
    pub(crate) format: u32,
    pub(crate) owner: u64,
    pub(crate) made: crate::record::Made,
    pub(crate) kind: Option<crate::cell::Kind>,
    pub(crate) keks: Vec<crate::keys::Kek>,
    pub(crate) shredded: bool,
    pub(crate) deks: Vec<crate::keys::Dek>,
    pub(crate) inherited: Vec<crate::keys::InheritedDek>,
    pub(crate) epoch: u64,
    pub(crate) holder: u64,
    pub(crate) token: u64,
    pub(crate) swaps: u64,
    pub(crate) promoting: Option<u64>,
    pub(crate) opened: Option<u64>,
    pub(crate) legacy: Option<EpochState>,
    pub(crate) paths_from: u64,
    pub(crate) origin_paths_from: Option<u64>,
    pub(crate) level: Option<Fsync>,
}

impl Record {
    pub(crate) fn try_from_current(record: &super::Record) -> Option<Self> {
        if record.wal.is_some() {
            return None;
        }
        let level = match record.level {
            Some(level) => Some(Fsync::try_from_current(level)?),
            None => None,
        };
        let legacy = match &record.legacy {
            Some(legacy) => Some(EpochState::try_from_current(legacy)?),
            None => None,
        };
        Some(Self {
            format: super::FORMAT_STORAGE_V6,
            owner: record.owner,
            made: record.made,
            kind: record.kind,
            keks: record.keks.clone(),
            shredded: record.shredded,
            deks: record.deks.clone(),
            inherited: record.inherited.clone(),
            epoch: record.epoch,
            holder: record.holder,
            token: record.token,
            swaps: record.swaps,
            promoting: record.promoting,
            opened: record.opened,
            legacy,
            paths_from: record.paths_from,
            origin_paths_from: record.origin_paths_from,
            level,
        })
    }
}
