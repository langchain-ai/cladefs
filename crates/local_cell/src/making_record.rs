// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: an unborn cell's making record (board 18522): what the next boot of its host needs to
//! resume its making, kept in its cell's directory, [`MAKING`], from before its maker is told it is
//! made until its making ends.
//!
//! An unborn cell's head is made in the background ([`crate::takings`], board 16305): its caller is
//! told it is made, and its writer commits, before its bucket holds anything of it. What its
//! making creates, its head as planned, is the only copy of its keys (its KEK and DEK, wrapped),
//! of its owner, and of its first claim, under which its local log is written. Kept in memory
//! alone, a restart lost all of it, and with it the cell, its directory left holding commits
//! nothing could read. So its maker keeps it here, durably ([`write`]), before the cell is made
//! (its directory's `unmade` removed), and a boot finds it and makes the head
//! (`upload::resume_making`). It is removed once the making ends ([`remove`]): its head landed,
//! or given up, or found another's.
//!
//! JSON, its own frozen family, [`FORMAT`] (doc-28): a field added to it bumps no version, its
//! readers keeping what they don't know ([`MakingRecord::unknown`]), as `bucket_cell::metadata`.
//! Older builds read no part of it, and pass it over: one rolled back to loses a making as it did,
//! and the next build resumes it, or finds it ended. The head inside it is the bucket layout's, as
//! the making creates it at the storage version the bucket's ratchet gates.

use anyhow::{Context as _, Error, anyhow, ensure};
use bucket_cell::layout::{CellId, Head, Origin};
use serde::{Deserialize, Serialize};

use crate::dir::Dir;

/// The making record's file, in its cell's directory.
pub const MAKING: &str = "making";

/// The frozen family of making records.
pub const FORMAT: formats::Format = formats::Format::new("unborn making", 1, 1);

/// The most a making record holds (1 MiB): its host's own disk's bytes, read back untrusted all
/// the same, never decoded past it; and refused as written past it, a making that can't be kept
/// never told made (hotbed review 1380 #6188). Its head, in hexadecimal, carries the keys its cell
/// inherits, one more of each fork down a chain of forks: past a thousand generations' (about 64
/// bytes each, wrapped, twice that in hexadecimal) before it is reached.
pub const MAX_BYTES: usize = 1 << 20;

/// An unborn cell's making, as its next boot resumes it (the module's docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MakingRecord {
    /// [`FORMAT`]'s version.
    pub format: u32,
    /// The cell, as its directory's description names it.
    pub cell: CellId,
    /// The storage version its head was planned at, as `head` encodes it.
    pub storage: u32,
    /// Its head as planned, as its making creates it ([`bucket_cell::head::planned_encode`]):
    /// claimed by its first writer, its keys wrapped in it. In hexadecimal ([`hex`]).
    #[serde(with = "hex")]
    pub head: Vec<u8>,
    /// Of a local fork, the version it forks: its making is the fork's protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<Fork>,
    /// The fields of builds newer than this one, which it keeps as it found them.
    #[serde(flatten)]
    pub unknown: serde_json::Map<String, serde_json::Value>,
}

/// The version a local fork's making forks ([`MakingRecord::fork`]).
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
    /// `fork`'s version if it is a local fork's child.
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

    /// It as its file holds it: JSON, indented, as an operator reads it.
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

/// Keeps `record` in `dir`, a cell's directory, as [`Dir::replace`] writes: written, synced,
/// renamed over any there. Durable once `dir`'s entries are synced, which making the cell does
/// (its `unmade` removed), its caller told it is made after.
pub fn write<D: Dir>(dir: &D, record: &MakingRecord) -> Result<(), Error> {
    fail::fail_point!("making_record::write", |_| Err(anyhow!("making_record::write")));
    dir.replace(MAKING, &record.encode()).context("writing the cell's making record")
}

/// The making record `dir`, a cell's directory, holds, if any, refused if it is of another cell
/// than `cell`.
pub fn read<D: Dir>(dir: &D, cell: CellId) -> Result<Option<MakingRecord>, Error> {
    let file = match dir.open(MAKING, false) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        opened => opened.context("opening the cell's making record")?,
    };
    let len = crate::dir::File::size(&file).context("the cell's making record")?;
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    ensure!(len <= MAX_BYTES, "cell {cell}'s making record of {len} bytes");
    let mut bytes = vec![0; len];
    crate::dir::File::read_at(&file, &mut bytes, 0).context("reading the cell's making record")?;
    let record = MakingRecord::decode(&bytes)?;
    ensure!(record.cell == cell, "cell {cell}'s making record names cell {}", record.cell);
    Ok(Some(record))
}

/// Removes `dir`'s making record, its making ended: durably, before anything takes the cell on
/// past its making. A record a crash brought back once the cell was opened again would be resumed
/// into finding its head at a later epoch, as another's would be, and the cell given up for it.
/// Synced if found gone too, as a removal before may have been, its sync lost.
pub fn remove<D: Dir>(dir: &D) -> Result<(), Error> {
    match dir.remove(MAKING) {
        // Gone already: what is left is its removal's sync.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        removed => removed.context("removing the cell's making record")?,
    }
    dir.sync_dir("").context("syncing the cell's directory, its making record removed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bucket_cell::cell::Kind;
    use bucket_cell::layout::{STORAGE_LOCAL_PUNCH_TAIL, STORAGE_TRANSFER};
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

    struct Makings;

    impl formats::golden::Family for Makings {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            vec![
                // The original cases contain layout 41 heads, frozen at storage 9.
                ("root", root(STORAGE_LOCAL_PUNCH_TAIL).encode()),
                ("root-oldest-storage", root(OLDEST_STORAGE).encode()),
                ("fork", fork(STORAGE_LOCAL_PUNCH_TAIL).encode()),
                ("root-storage-10", root(STORAGE_TRANSFER).encode()),
                ("fork-storage-10", fork(STORAGE_TRANSFER).encode()),
            ]
        }

        fn written(version: u32, _case: &str, bytes: &[u8]) -> Result<String, String> {
            assert_eq!(version, 1);
            let record = MakingRecord::decode(bytes).map_err(|err| format!("{err:#}"))?;
            let head = record.head().map_err(|err| format!("{err:#}"))?;
            let text = format!("{record:#?}\n{head:#?}");
            // A pre-42 head had no transfer field in its frozen debug output.
            // Only the absent value may be omitted from that rendering.
            if record.storage < STORAGE_TRANSFER {
                return Ok(text.replace("\n    transfer: None,", ""));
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

    /// A power loss at any point of keeping a record, and of removing it, its writes since their
    /// files' last syncs corrupted: the record read back whole, or none, never a torn one; whole
    /// once its directory's entries were synced, as the cell's making syncs them before its caller
    /// is told it is made.
    #[test]
    fn a_power_loss_leaves_a_record_whole_or_none() {
        let record = fork(CURRENT_STORAGE);
        let (mut whole, mut none) = (0, 0);
        for seed in 0..64u64 {
            for failing in 0..16u64 {
                let dir = crate::MemDir::serial();
                dir.fail_after(Some(failing));
                let synced = write(&dir, &record).is_ok() && dir.sync_dir("").is_ok();
                // Its removal tried, perhaps failing past its unlink, its sync not done.
                let removing = synced && failing % 2 == 1;
                let removed = removing && remove(&dir).is_ok();
                dir.fail_after(None);
                let crashed = dir.crash_corrupting(seed);
                match read(&crashed, CELL) {
                    Ok(Some(found)) => {
                        assert_eq!(found, record, "seed {seed}, failing after {failing}");
                        // A record removed, then brought back by a crash, is resumed once its cell
                        // was opened again, its head taken for another's.
                        assert!(!removed, "seed {seed}: a record removed, back after a crash");
                        whole += 1;
                    }
                    Ok(None) => {
                        assert!(
                            !synced || removing,
                            "seed {seed}: a record synced, its directory too, lost to a crash"
                        );
                        none += 1;
                    }
                    Err(err) => panic!("seed {seed}, failing after {failing}: torn: {err:#}"),
                }
            }
        }
        // Both outcomes reached: crashes before the record was kept, and after.
        assert!(whole > 0 && none > 0, "{whole} whole, {none} none");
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
    }
}
