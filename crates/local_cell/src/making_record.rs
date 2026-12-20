// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: retired read-only decoder for the frozen `unborn making` format family (`FORMAT`,
//! doc-28, board 18522).
//!
//! Unborn cells and local making records have been removed: `CreateCell` and `ForkCell` commit
//! synchronously in the bucket. This module retains the read-only [`MakingRecord`] decoder, its
//! frozen [`FORMAT`] declaration, and its golden corpus tests so `formats/unborn-making/` remains
//! readable and `scripts/format-freeze.py` stays green.

use anyhow::{Context as _, Error, anyhow, ensure};
use bucket_cell::layout::{CellId, Head, Origin};
use serde::{Deserialize, Serialize};

/// The frozen family of making records (retired; read-only decoder retained for frozen corpus).
pub const FORMAT: formats::Format = formats::Format::new("unborn making", 1, 1);

/// The most a making record holds (1 MiB): read back untrusted, never decoded past it.
pub const MAX_BYTES: usize = 1 << 20;

/// A retired unborn-cell making record (read-only decoder; see module docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MakingRecord {
    /// [`FORMAT`]'s version.
    pub format: u32,
    /// The cell, as its directory's description names it.
    pub cell: CellId,
    /// The storage version its head was planned at, as `head` encodes it.
    pub storage: u32,
    /// Its head as planned, as its making created it ([`bucket_cell::head::planned_encode`]):
    /// claimed by its first writer, its keys wrapped in it. In hexadecimal ([`hex`]).
    #[serde(with = "hex")]
    pub head: Vec<u8>,
    /// Of a local fork, the version it forked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<Fork>,
    /// The fields of builds newer than this one, which it keeps as it found them.
    #[serde(flatten)]
    pub unknown: serde_json::Map<String, serde_json::Value>,
}

/// The version a local fork's making forked ([`MakingRecord::fork`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Fork {
    /// The version's ID.
    pub version: u64,
    /// Its cell and where in it the version is.
    pub origin: Origin,
    /// The fields of builds newer than this one, which it keeps as it found them.
    #[serde(flatten)]
    pub unknown: serde_json::Map<String, serde_json::Value>,
}

impl MakingRecord {
    /// The making record of `cell`, whose head is planned as `head` at `storage`, of the fork of
    /// `fork`'s version if it is a local fork's child (used by frozen golden corpus tests).
    #[cfg(test)]
    pub fn of(
        cell: CellId,
        (head, storage): (&Head, u32),
        fork: Option<(u64, Origin)>,
    ) -> Result<Self, Error> {
        let encoded = bucket_cell::head::planned_encode(head, storage)?;
        let fork =
            fork.map(|(version, origin)| Fork { version, origin, unknown: serde_json::Map::new() });
        let record = Self {
            format: FORMAT.current,
            cell,
            storage,
            head: encoded,
            fork,
            unknown: serde_json::Map::new(),
        };
        let len = record.encode().len();
        ensure!(len <= MAX_BYTES, "cell {cell}'s making record of {len} bytes, past its bound");
        record.checked()
    }

    /// Its head as planned.
    pub fn head(&self) -> Result<Head, Error> {
        Ok(bucket_cell::head::planned_decode(self.cell, &self.head)?)
    }

    /// It as its file holds it: JSON, indented (used by frozen golden corpus tests).
    #[cfg(test)]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self)
            // Numbers, IDs, bytes and values decoded from JSON: nothing that fails to encode.
            .expect("a making record encodes");
        bytes.push(b'\n');
        bytes
    }

    /// Decodes `bytes`, refusing what means nothing: a format this build doesn't read, a head that
    /// is no head of its cell, or one its making could not have planned (unclaimed, or of another
    /// making than its fork's), a fork of its own cell.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        ensure!(bytes.len() <= MAX_BYTES, "a making record of {} bytes", bytes.len());
        let record: Self = serde_json::from_slice(bytes).context("a making record")?;
        FORMAT.check(record.format).map_err(|refused| anyhow!("{refused}"))?;
        record.checked()
    }

    /// It, if what it says can be (its [`MakingRecord::decode`]'s refusals).
    fn checked(self) -> Result<Self, Error> {
        let cell = self.cell;
        let head = self.head()?;
        ensure!(
            head.epoch == 1 && !head.deleted(),
            "cell {cell}'s making record: a head not claimed at its first epoch"
        );
        match (&self.fork, head.origin()) {
            (None, None) => {}
            (Some(fork), Some(origin)) => {
                ensure!(origin == fork.origin, "cell {cell}'s making record: another origin");
                ensure!(origin.parent != cell, "cell {cell}'s making record: a fork of itself");
                // Being made, of its version, as its making creates it; a clone only where the
                // rule that has it so is off (`forks_pending`): a head made already is no making's
                // plan, which its protocol would refuse (hotbed review 1380 #6190).
                let planned = match bucket_cell::rules().forks_pending {
                    true => head.forking() == Some(fork.version),
                    false => head.forking().is_none(),
                };
                ensure!(
                    planned,
                    "cell {cell}'s making record: a head no fork of another version plans"
                );
            }
            _ => return Err(anyhow!("cell {cell}'s making record: its head not of its making")),
        }
        Ok(self)
    }
}

/// Bytes as a JSON string of their hexadecimal digits, lower case, two a byte: what a making
/// record holds its planned head as, as an operator reads it ([`MakingRecord::head`]).
mod hex {
    use serde::{Deserialize as _, Deserializer, Serializer, de::Error as _};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], to: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write as _;
        let mut text = String::with_capacity(bytes.len().saturating_mul(2));
        for byte in bytes {
            // A `String` takes whatever is written to it.
            let _ = write!(text, "{byte:02x}");
        }
        to.serialize_str(&text)
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(from)?;
        if !text.len().is_multiple_of(2) {
            return Err(D::Error::custom("an odd number of hexadecimal digits"));
        }
        let lower = |c: &u8| c.is_ascii_digit() || (b'a'..=b'f').contains(c);
        if let Some(c) = text.bytes().find(|c| !lower(c)) {
            return Err(D::Error::custom(format!(
                "{:?} is no lower-case hexadecimal digit",
                c as char
            )));
        }
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).map_err(D::Error::custom)?;
                u8::from_str_radix(pair, 16).map_err(D::Error::custom)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bucket_cell::cell::Kind;
    use bucket_cell::layout::{
        STORAGE_EPHEMERAL_HEAD, STORAGE_LOCAL_PUNCH_TAIL, STORAGE_PEER_WAL, STORAGE_TRANSFER,
    };
    use bucket_cell::record::Made;
    use formats::gates::{CURRENT_STORAGE, OLDEST_STORAGE};

    const CELL: CellId = CellId { tenant: 0x2f, id: 0x4_0000_0001 };
    const ORIGIN: Origin = Origin { parent: CellId { tenant: 0x2f, id: 7 }, at: 12, epoch: 3 };
    const VERSION: u64 = 0x99;

    /// A head as a making plans it: claimed at its first epoch, at a placement's token.
    fn planned(made: Made) -> Head {
        Head {
            epoch: 1,
            holder: 0x5eed,
            token: 0x51,
            kind: Some(Kind::Sqlite),
            opened: Some(1),
            ..Head::of(made, 0x0ae1)
        }
    }

    fn root(storage: u32) -> MakingRecord {
        MakingRecord::of(CELL, (&planned(Made::Root), storage), None).expect("a root's record")
    }

    fn fork(storage: u32) -> MakingRecord {
        let head = planned(Made::Forking { origin: ORIGIN, version: VERSION });
        MakingRecord::of(CELL, (&head, storage), Some((VERSION, ORIGIN))).expect("a fork's record")
    }

    /// The frozen layout-42 (`STORAGE_TRANSFER`, storage 10) root `Record` bytes embedded in
    /// `formats/unborn-making/1/root-storage-10.bin` (below `OLDEST_WRITABLE_STORAGE` = 11).
    const LEGACY_STORAGE_10_ROOT_HEAD: &[u8] = &[
        0x2a, 0x00, 0x00, 0x00, 0xe1, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xed, 0x5e, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    /// The frozen layout-42 (`STORAGE_TRANSFER`, storage 10) fork `Record` bytes embedded in
    /// `formats/unborn-making/1/fork-storage-10.bin` (below `OLDEST_WRITABLE_STORAGE` = 11).
    const LEGACY_STORAGE_10_FORK_HEAD: &[u8] = &[
        0x2a, 0x00, 0x00, 0x00, 0xe1, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, 0x2f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xed, 0x5e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x51, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    /// The frozen layout-39 (`OLDEST_STORAGE`, storage 6) `Record` bytes embedded in
    /// `formats/unborn-making/1/root-oldest-storage.bin`. This build no longer writes layouts
    /// below `OLDEST_WRITABLE_STORAGE` (10), so `Makings::write` tests the frozen format-1 JSON
    /// encoding around these bytes while `Makings::read` / `written` still decode the records.
    const LEGACY_STORAGE_6_HEAD: &[u8] = &[
        0x27, 0x00, 0x00, 0x00, 0xe1, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xed, 0x5e, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    /// The frozen layout-41 (`STORAGE_LOCAL_PUNCH_TAIL`, storage 9) root `Record` bytes embedded
    /// in `formats/unborn-making/1/root.bin`.
    const LEGACY_STORAGE_9_ROOT_HEAD: &[u8] = &[
        0x29, 0x00, 0x00, 0x00, 0xe1, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xed, 0x5e, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    /// The frozen layout-41 (`STORAGE_LOCAL_PUNCH_TAIL`, storage 9) fork `Record` bytes embedded
    /// in `formats/unborn-making/1/fork.bin`.
    const LEGACY_STORAGE_9_FORK_HEAD: &[u8] = &[
        0x29, 0x00, 0x00, 0x00, 0xe1, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, 0x2f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xed, 0x5e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x51, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    fn legacy_fixture(storage: u32, head: &[u8], fork: Option<(u64, Origin)>) -> MakingRecord {
        MakingRecord {
            format: FORMAT.current,
            cell: CELL,
            storage,
            head: head.to_vec(),
            fork: fork.map(|(version, origin)| Fork {
                version,
                origin,
                unknown: serde_json::Map::new(),
            }),
            unknown: serde_json::Map::new(),
        }
        .checked()
        .expect("legacy making record remains readable")
    }

    struct Makings;

    impl formats::golden::Family for Makings {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            vec![
                // The original cases contain pre-floor layout 39/41 heads, frozen at storage 6/9.
                (
                    "root",
                    legacy_fixture(STORAGE_LOCAL_PUNCH_TAIL, LEGACY_STORAGE_9_ROOT_HEAD, None)
                        .encode(),
                ),
                (
                    "root-oldest-storage",
                    legacy_fixture(OLDEST_STORAGE, LEGACY_STORAGE_6_HEAD, None).encode(),
                ),
                (
                    "fork",
                    legacy_fixture(
                        STORAGE_LOCAL_PUNCH_TAIL,
                        LEGACY_STORAGE_9_FORK_HEAD,
                        Some((VERSION, ORIGIN)),
                    )
                    .encode(),
                ),
                (
                    "root-storage-10",
                    legacy_fixture(STORAGE_TRANSFER, LEGACY_STORAGE_10_ROOT_HEAD, None).encode(),
                ),
                (
                    "fork-storage-10",
                    legacy_fixture(
                        STORAGE_TRANSFER,
                        LEGACY_STORAGE_10_FORK_HEAD,
                        Some((VERSION, ORIGIN)),
                    )
                    .encode(),
                ),
            ]
        }

        fn written(version: u32, _case: &str, bytes: &[u8]) -> Result<String, String> {
            assert_eq!(version, 1);
            let record = MakingRecord::decode(bytes).map_err(|err| format!("{err:#}"))?;
            let head = record.head().map_err(|err| format!("{err:#}"))?;
            let mut text = format!("{record:#?}\n{head:#?}");
            // Pre-42/pre-43 heads had no transfer / ephemeral_owner field in their frozen debug
            // output. Only the absent value may be omitted from that rendering.
            if record.storage < STORAGE_TRANSFER {
                text = text.replace("\n    transfer: None,", "");
            }
            if record.storage < STORAGE_EPHEMERAL_HEAD {
                text = text.replace("\n    ephemeral_owner: None,", "");
            }
            if record.storage < STORAGE_PEER_WAL {
                text = text.replace("\n    wal_peer: None,", "");
            }
            Ok(text)
        }

        fn read(_case: &str, bytes: &[u8]) -> Result<(), String> {
            let record = MakingRecord::decode(bytes).map_err(|err| format!("{err:#}"))?;
            record.head().map(drop).map_err(|err| format!("{err:#}"))
        }

        // None: its readers keep fields they don't know, which a fingerprint of its types would
        // refuse to see added.
    }

    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<Makings>(env!("CARGO_MANIFEST_DIR"));
    }

    /// A newer build's fields, of the record and of its fork, kept through a decode and an encode.
    #[test]
    fn fields_it_does_not_know_are_kept() {
        let mut json: serde_json::Value =
            serde_json::from_slice(&fork(CURRENT_STORAGE).encode()).unwrap();
        json["later"] = serde_json::json!({"a": [1, 2]});
        json["fork"]["later_too"] = serde_json::json!("x");
        let record = MakingRecord::decode(&serde_json::to_vec(&json).unwrap()).unwrap();
        let again: serde_json::Value = serde_json::from_slice(&record.encode()).unwrap();
        assert_eq!(again, json);
    }

    /// What can't be a making's record, refused, each by name.
    #[test]
    fn what_no_making_planned_is_refused() {
        let refused = |record: serde_json::Value, why: &str| {
            let err = MakingRecord::decode(&serde_json::to_vec(&record).unwrap())
                .expect_err(&format!("{why}: refused"));
            let said = format!("{err:#}");
            assert!(said.contains(why), "{why}: refused saying {said}");
        };
        let fork: serde_json::Value =
            serde_json::from_slice(&fork(CURRENT_STORAGE).encode()).unwrap();
        let root: serde_json::Value =
            serde_json::from_slice(&root(CURRENT_STORAGE).encode()).unwrap();
        let with = |mut json: serde_json::Value, path: &[&str], value: serde_json::Value| {
            let mut at = &mut json;
            for key in path {
                at = &mut at[*key];
            }
            *at = value;
            json
        };
        refused(with(root.clone(), &["format"], 2.into()), "unborn making");
        refused(with(root.clone(), &["format"], 0.into()), "unborn making");
        refused(with(root.clone(), &["head"], serde_json::json!("")), "");
        refused(with(root.clone(), &["head"], serde_json::json!("ffffffff")), "");
        refused(with(root.clone(), &["head"], serde_json::json!("abc")), "odd number");
        refused(with(root.clone(), &["head"], serde_json::json!("zz")), "no lower-case");
        refused(with(root.clone(), &["head"], serde_json::json!("AB")), "no lower-case");
        refused(with(root.clone(), &["head"], serde_json::json!([1, 2])), "");
        refused(with(fork.clone(), &["fork", "origin", "at"], 13.into()), "another origin");
        refused(with(fork.clone(), &["fork", "version"], 0x98.into()), "another version");
        let clone = planned(Made::Clone(ORIGIN));
        let bytes = bucket_cell::head::planned_encode(&clone, CURRENT_STORAGE).unwrap();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        refused(with(fork.clone(), &["head"], serde_json::json!(hex)), "another version");
        let mut no_fork = fork.clone();
        no_fork.as_object_mut().unwrap().remove("fork");
        refused(no_fork, "not of its making");
        refused(with(root.clone(), &["fork"], fork["fork"].clone()), "not of its making");
        let unclaimed = planned(Made::Root);
        let unclaimed = Head { epoch: 0, opened: None, ..unclaimed };
        let bytes = bucket_cell::head::planned_encode(&unclaimed, CURRENT_STORAGE).unwrap();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        refused(with(root.clone(), &["head"], serde_json::json!(hex)), "first epoch");
        let too_long = vec![b' '; MAX_BYTES + 1];
        assert!(MakingRecord::decode(&too_long).is_err(), "a record past its bound");
        let of_itself = Origin { parent: CELL, ..ORIGIN };
        let head = planned(Made::Forking { origin: of_itself, version: VERSION });
        assert!(
            MakingRecord::of(CELL, (&head, CURRENT_STORAGE), Some((VERSION, of_itself))).is_err(),
            "a fork of itself"
        );
        // Planning below this build's write floor is refused, while the floor and current succeed.
        let floor = formats::gates::OLDEST_WRITABLE_STORAGE;
        let below = MakingRecord::of(CELL, (&planned(Made::Root), floor - 1), None)
            .expect_err("storage below write floor must be refused");
        assert!(
            below.to_string().contains("write floor"),
            "expected write floor error, got: {below:#}"
        );
        MakingRecord::of(CELL, (&planned(Made::Root), floor), None).unwrap();
    }
}
