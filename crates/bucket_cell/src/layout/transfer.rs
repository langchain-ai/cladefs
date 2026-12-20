// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! An outstanding reservation for a group of cells. The group identifies one
//! decision shared by the cells. A reservation never authorizes the receiver to
//! write, nor does its presence authorize dropping the source's WAL.

use super::{CellId, Fsync, Record, is_valid_wal_uuid};
use crate::{Error, cell::Kind};
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Outcome recorded once, on the first member. Never infer abort from
/// a missing reply or an unreachable receiver.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Decision {
    Abort,
    Accept,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transfer(Fields);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Fields {
    group: [u8; 16],
    // (cell number, pre-reservation swap counter), sorted in one tenant.
    members: Vec<(u64, u64)>,
    decision: Option<Decision>,
    holder: u64,
    token: u64,
    wal: Option<[u8; 16]>,
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_json::Value>,
}

impl Transfer {
    pub(crate) fn new(
        group: [u8; 16],
        members: Vec<(u64, u64)>,
        holder: u64,
        token: u64,
        wal: Option<[u8; 16]>,
    ) -> Self {
        Self(Fields {
            group,
            members,
            decision: None,
            holder,
            token,
            wal,
            unknown: BTreeMap::new(),
        })
    }

    pub fn members(&self) -> &[(u64, u64)] {
        &self.0.members
    }

    pub fn decision(&self) -> Option<Decision> {
        self.0.decision
    }

    pub(crate) fn decided(&self, decision: Decision) -> Self {
        let mut decided = self.clone();
        decided.0.decision = Some(decision);
        decided
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(crate) fn check_cell(&self, cell: CellId, swaps: u64) -> Result<(), Error> {
        let Some((index, &(_, before))) =
            self.members().iter().enumerate().find(|(_, m)| m.0 == cell.id)
        else {
            return Err(Error::Corrupt("cell outside hand-over".into()));
        };
        if swaps <= before || (index != 0 && self.decision().is_some()) {
            return Err(Error::Corrupt("invalid hand-over decision or swap count".into()));
        }
        Ok(())
    }

    pub fn group(&self) -> [u8; 16] {
        self.0.group
    }

    pub fn target(&self) -> (u64, u64, Option<[u8; 16]>) {
        (self.0.holder, self.0.token, self.0.wal)
    }

    /// Destination host incarnation for an ephemeral or promoting cell hand-over (layout 43+).
    pub fn target_incarnation(&self) -> u64 {
        self.0.holder
    }

    pub(super) fn check(&self, record: &Record) -> Result<(), Error> {
        let target = &self.0;
        let common_invalid = target.members.is_empty()
            || target.members.len() > 64
            || !target.members.is_sorted_by(|a, b| a.0 < b.0)
            || target.members.iter().any(|&(id, swaps)| id == 0 || swaps >= u64::MAX - 4)
            || record.deleted()
            || record.shredded
            || !matches!(record.kind, Some(Kind::Disk | Kind::Memory | Kind::Sqlite))
            || target.group == [0; 16]
            || target.holder == 0
            || matches!(record.made, crate::record::Made::Forking { .. })
            || record.level == Some(Fsync::FastWal);
        let mode_invalid = if let Some(owner_inc) = record.ephemeral_owner.or(record.promoting) {
            owner_inc == 0
                || target.holder == owner_inc
                || target.token != 0
                || target.wal.is_some()
                || record.wal.is_some()
                || record.wal_peer.is_some()
        } else {
            record.epoch == 0
                || record.epoch >= super::Head::FINAL - 2
                || record.holder == 0
                || target.holder == record.holder
                || target.token <= record.token
                || target.wal.is_some_and(|wal| !is_valid_wal_uuid(wal) || Some(wal) == record.wal)
                // Legacy v40–43 EBS WAL heads carry a target volume UUID; format 44+ Peer WAL
                // cells attach/detach `Record::wal_peer` without an attached volume UUID.
                || ((record.wal.is_some()
                    || (record.format < 44 && record.level == Some(Fsync::Wal)))
                    && target.wal.is_none())
        };
        if common_invalid || mode_invalid {
            return Err(Error::Corrupt("invalid pending hand-over".into()));
        }
        // Unknown fields survive read/modify/write. Check the canonical
        // encoding before the CAS, including every outcome a reservation
        // still has to accommodate. A decision must remain readable even
        // after the only copy of the reservation has been overwritten.
        self.check_size()?;
        if self.decision().is_none() {
            for outcome in [Decision::Accept, Decision::Abort] {
                self.decided(outcome).check_size()?;
            }
        }
        Ok(())
    }

    fn check_size(&self) -> Result<(), Error> {
        let json = serde_json::to_string(&self.0).map_err(|e| Error::Corrupt(e.to_string()))?;
        if json.len() > MAX_BYTES {
            return Err(Error::Corrupt("oversized hand-over".into()));
        }
        Ok(())
    }
}

// JSON inside a length-delimited bincode string, so future fields survive
// read/modify/write. Limit the borrowed input before building a JSON tree.
const MAX_BYTES: usize = 4096;

impl Serialize for Transfer {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let json = serde_json::to_string(&self.0).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&json)
    }
}

impl<'de> Deserialize<'de> for Transfer {
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let json = <&str>::deserialize(deserializer)?;
        if json.len() > MAX_BYTES {
            return Err(D::Error::custom("oversized hand-over"));
        }
        serde_json::from_str(json).map(Self).map_err(D::Error::custom)
    }
}

impl TypeFingerprint for Transfer {
    fn fingerprint() -> String {
        "String(JSON group:[u8;16],members:Vec<(u64,u64)>,decision:Option<Abort|Accept>,holder:u64,token:u64,wal:Option<[u8;16]>,...)".into()
    }
}
