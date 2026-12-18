// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Frozen bucket layout 38 types and conversions.

use super::{Version, v39};
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};

/// Format 38's host-shared stream coordinates: a stream of `fast wal` v2, with no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct SharedWal {
    pub host_incarnation: u64,
    pub stream_epoch: u64,
    pub start_seg: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct ActiveWal {
    pub epoch: u64,
    pub bucket: String,
    pub shared: Option<SharedWal>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct FastWal {
    pub(crate) fsync: v39::Fsync,
    pub active: Option<ActiveWal>,
}

impl FastWal {
    pub(crate) fn into_current(self) -> super::FastWal {
        super::FastWal {
            fsync: self.fsync.into_current(),
            active: self.active.map(|active| super::ActiveWal {
                epoch: active.epoch,
                bucket: active.bucket,
                shared: active.shared.map(|shared| super::SharedWal {
                    host_incarnation: shared.host_incarnation,
                    stream_epoch: shared.stream_epoch,
                    start_seg: shared.start_seg,
                    key: None,
                }),
            }),
        }
    }

    /// `fw` as 38 holds it: none if it names a stream of `fast wal` v3, by its key, which only
    /// 39 holds, or `Fsync::Wal`, which only 40 holds.
    pub(crate) fn of(fw: &super::FastWal) -> Option<Self> {
        let fsync = v39::Fsync::try_from_current(fw.fsync)?;
        let active = match &fw.active {
            Some(active) => Some(ActiveWal {
                epoch: active.epoch,
                bucket: active.bucket.clone(),
                shared: match active.shared {
                    Some(shared) if shared.key.is_some() => return None,
                    Some(shared) => Some(SharedWal {
                        host_incarnation: shared.host_incarnation,
                        stream_epoch: shared.stream_epoch,
                        start_seg: shared.start_seg,
                    }),
                    None => None,
                },
            }),
            None => None,
        };
        Some(Self { fsync, active })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Head {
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
    pub end: u64,
    pub swaps: u64,
    pub runs: Vec<(u64, u64)>,
    pub checkpoint: Option<(u64, u64)>,
    pub versions: Vec<Version>,
    pub(crate) replication: Option<v39::Replication>,
    pub fast_wal: Option<FastWal>,
    pub promoting: Option<u64>,
}

impl Head {
    pub(crate) fn into_current(self) -> super::Head {
        super::Head {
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
            end: self.end,
            swaps: self.swaps,
            runs: self.runs,
            checkpoint: self.checkpoint,
            versions: self.versions,
            replication: self.replication.map(v39::Replication::into_current),
            fast_wal: self.fast_wal.map(FastWal::into_current),
            promoting: self.promoting,
            ..super::Head::default()
        }
    }

    /// `head` as format 38 holds it: what a head of an older format, or one of 38, holds; none
    /// if it names a stream of `fast wal` v3 (39+) or `Fsync::Wal` (40+).
    pub fn try_of(head: &super::Head) -> Option<Self> {
        let replication = match &head.replication {
            Some(r) => Some(v39::Replication::try_from_current(r)?),
            None => None,
        };
        let fast_wal = match &head.fast_wal {
            Some(fw) => Some(FastWal::of(fw)?),
            None => None,
        };
        Some(Self {
            format: super::FORMAT_STORAGE_V5,
            owner: head.owner,
            made: head.made,
            kind: head.kind,
            keks: head.keks.clone(),
            shredded: head.shredded,
            deks: head.deks.clone(),
            inherited: head.inherited.clone(),
            epoch: head.epoch,
            holder: head.holder,
            token: head.token,
            end: head.end,
            swaps: head.swaps,
            runs: head.runs.clone(),
            checkpoint: head.checkpoint,
            versions: head.versions.clone(),
            replication,
            fast_wal,
            promoting: head.promoting,
        })
    }
}
