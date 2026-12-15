// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a bucket's metadata ([`layout::METADATA`](crate::layout::METADATA), `metadata.json`,
//! board 17383): its storage-version ratchet's gates (doc-28), and every storage version whose
//! objects it may hold, as JSON.
//!
//! A field is added to it with no version of anything bumped: its readers keep what they don't
//! know ([`Metadata::unknown`]), and write it back as they found it when they change what they
//! do. So that this build's golden cases stay what it writes, a field added later is optional and
//! left out while it has no value (`#[serde(default, skip_serializing_if = ...)]`), with a case of
//! its own. [`FORMAT`]'s version rises only for a change no older reader may read past.
//!
//! It replaced the text `formats` (format gates v1), whose readers refuse every key they don't
//! know, so that adding one to it locked every deployed build out of the bucket.

use formats::gates::{GateError, Gates};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The frozen family of a bucket's metadata.
pub const FORMAT: formats::Format = formats::Format::new("bucket metadata", 1, 1);

/// The most a bucket's metadata is read of (64 KiB): untrusted bytes, never decoded past it.
pub const MAX_BYTES: usize = 64 << 10;

/// A bucket's metadata, as `metadata.json` holds it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
    /// [`FORMAT`]'s version.
    pub format: u32,
    /// The storage version its hosts write ([`Gates::storage`]).
    pub storage: u32,
    /// The retired guest Fxfs version ([`Gates::removed_fxfs`]), kept as `formats` kept it.
    pub fxfs: u32,
    /// Every storage version whose objects it may hold: each one its gates were at, recorded as
    /// they moved to it, so never one fewer than it holds. Only added to, for now: what rewrites
    /// a version's objects as a later one's will take it out.
    pub storage_versions: BTreeSet<u32>,
    /// The fields of builds newer than this one, which it keeps as it found them.
    #[serde(flatten)]
    pub unknown: serde_json::Map<String, serde_json::Value>,
}

impl Metadata {
    /// A bucket's metadata at `gates`, holding objects of `storage_versions` and of `gates`'.
    pub fn new(gates: Gates, mut storage_versions: BTreeSet<u32>) -> Self {
        storage_versions.insert(gates.storage);
        Self {
            format: FORMAT.current,
            storage: gates.storage,
            fxfs: gates.removed_fxfs,
            storage_versions,
            unknown: serde_json::Map::new(),
        }
    }

    /// Its gates.
    pub fn gates(&self) -> Gates {
        Gates { storage: self.storage, removed_fxfs: self.fxfs }
    }

    /// It, its gates moved to `to`, whose storage version it may hold from then on.
    pub fn moved_to(&self, to: Gates) -> Self {
        let mut moved = self.clone();
        moved.storage = to.storage;
        moved.fxfs = to.removed_fxfs;
        moved.storage_versions.insert(to.storage);
        moved
    }

    /// It as `metadata.json` holds it: JSON, indented, as an operator reads it in the bucket.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self)
            // Numbers, a set of them, and values decoded from JSON: nothing that fails to encode.
            .expect("a bucket's metadata encodes");
        bytes.push(b'\n');
        bytes
    }

    /// Decodes `bytes`, untrusted, refusing what means nothing: a format this build doesn't read,
    /// a version 0, or a storage version its gates are at that it says it holds no objects of.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, GateError> {
        if bytes.len() > MAX_BYTES {
            return Err(GateError::TooLarge { len: bytes.len() });
        }
        let corrupt = |why: String| GateError::Corrupt(format!("{}: {why}", FORMAT.name));
        let metadata: Self =
            serde_json::from_slice(bytes).map_err(|err| corrupt(err.to_string()))?;
        FORMAT.check(metadata.format)?;
        if metadata.storage == 0 || metadata.fxfs == 0 {
            return Err(corrupt("a version 0".to_owned()));
        }
        if metadata.storage_versions.contains(&0) {
            return Err(corrupt("storage version 0 among its storage versions".to_owned()));
        }
        if !metadata.storage_versions.contains(&metadata.storage) {
            return Err(corrupt(format!(
                "gated at storage version {}, which it holds no objects of",
                metadata.storage
            )));
        }
        Ok(metadata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, OLDEST_STORAGE};

    struct BucketMetadata;

    /// A bucket formatted at the oldest storage version, then ratcheted to this build's.
    fn ratcheted() -> Metadata {
        let formatted = Gates { storage: OLDEST_STORAGE, removed_fxfs: CURRENT_REMOVED_FXFS };
        Metadata::new(formatted, BTreeSet::new()).moved_to(Gates::current())
    }

    impl formats::golden::Family for BucketMetadata {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let formatted = Gates { storage: 1, removed_fxfs: 66 };
            vec![
                ("formatted", Metadata::new(formatted, BTreeSet::new()).encode()),
                (
                    "ratcheted",
                    Metadata::new(formatted, BTreeSet::new())
                        .moved_to(Gates { storage: 9, removed_fxfs: 66 })
                        .encode(),
                ),
            ]
        }

        fn written(version: u32, _case: &str, bytes: &[u8]) -> Result<String, String> {
            assert_eq!(version, 1);
            Metadata::decode(bytes)
                .map(|metadata| format!("{metadata:#?}"))
                .map_err(|e| e.to_string())
        }

        fn read(_case: &str, bytes: &[u8]) -> Result<(), String> {
            Metadata::decode(bytes).map(drop).map_err(|err| err.to_string())
        }

        // None: its readers keep fields they don't know, which a fingerprint of its types would
        // refuse to see added.
    }

    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<BucketMetadata>(env!("CARGO_MANIFEST_DIR"));
    }

    /// What a newer build adds is read past and kept: decoded, moved and encoded again, it is
    /// there as it was.
    #[test]
    fn fields_it_does_not_know_are_kept() {
        let newer = br#"{
            "format": 1,
            "storage": 1,
            "fxfs": 66,
            "storage_versions": [1],
            "scanned": {"through": 1, "at": "2027-01-01"},
            "zones": ["a", "b"]
        }"#;
        let metadata = Metadata::decode(newer).unwrap();
        assert_eq!(metadata.gates(), Gates { storage: 1, removed_fxfs: 66 });
        let moved = Metadata::decode(&metadata.moved_to(Gates::current()).encode()).unwrap();
        assert_eq!(moved.unknown, metadata.unknown);
        assert_eq!(moved.unknown.len(), 2);
        assert_eq!(moved.storage_versions, BTreeSet::from([1, CURRENT_STORAGE]));
    }

    #[test]
    fn what_means_nothing_is_refused() {
        let json = |format: &str, storage: &str, fxfs: &str, versions: &str| {
            format!(
                r#"{{"format":{format},"storage":{storage},"fxfs":{fxfs},"storage_versions":{versions}}}"#
            )
        };
        for bad in [
            String::new(),
            "not json".to_owned(),
            "[]".to_owned(),
            r#"{"storage":1,"fxfs":66,"storage_versions":[1]}"#.to_owned(),
            r#"{"format":1,"fxfs":66,"storage_versions":[1]}"#.to_owned(),
            r#"{"format":1,"storage":1,"storage_versions":[1]}"#.to_owned(),
            r#"{"format":1,"storage":1,"fxfs":66}"#.to_owned(),
            json("0", "1", "66", "[1]"),
            json("2", "1", "66", "[1]"),
            json("4294967296", "1", "66", "[1]"),
            json("1", "0", "66", "[0]"),
            json("1", "1", "0", "[1]"),
            json("1", "-1", "66", "[1]"),
            json("1", "1.5", "66", "[1]"),
            json("1", "4294967296", "66", "[1]"),
            json("1", "1", "66", "[]"),
            json("1", "2", "66", "[1]"),
            json("1", "1", "66", "[0, 1]"),
            json("1", "1", "66", r#"["1"]"#),
            json("1", "1", "66", "[1, -1]"),
        ] {
            assert!(Metadata::decode(bad.as_bytes()).is_err(), "should refuse {bad:?}");
        }
        let unread = Metadata::decode(json("2", "1", "66", "[1]").as_bytes()).unwrap_err();
        assert!(unread.to_string().contains("bucket metadata version 2"), "{unread}");
        let oversized = vec![b' '; MAX_BYTES + 1];
        assert!(matches!(Metadata::decode(&oversized), Err(GateError::TooLarge { .. })));
    }

    #[test]
    fn edge_versions_are_read_as_they_are() {
        for storage in formats::adversarial::boundary_u32s(CURRENT_STORAGE) {
            let decoded = Metadata::decode(
                format!(
                    r#"{{"format":1,"storage":{storage},"fxfs":66,"storage_versions":[1,{storage}]}}"#
                )
                .as_bytes(),
            );
            if storage == 0 {
                assert!(decoded.is_err());
            } else {
                // Read as it says: whether this build writes it is its ratchet's to refuse.
                assert_eq!(decoded.unwrap().storage, storage);
            }
        }
        formats::adversarial::assert_decoder_survives(
            "bucket metadata",
            &ratcheted().encode(),
            Metadata::decode,
        );
    }
}
