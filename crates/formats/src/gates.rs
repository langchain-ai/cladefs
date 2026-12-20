// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Storage-version upgrade ratchets stored in each bucket (`formats`, doc-28).
//!
//! Separate from per-format golden-corpus pinning (`formats/<family>/`), the upgrade ratchet
//! collapses cluster-wide write gating to a single active monotonic `storage` number stored at
//! bucket format time (plus the retired `fxfs 66` line kept for wire compatibility):
//!
//! - **`storage`** (reads `OLDEST_STORAGE..=CURRENT_STORAGE`, writes
//!   `OLDEST_WRITABLE_STORAGE..=CURRENT_STORAGE`): single linear version for the host release
//!   train (`cladefsd`, `cladefs-gc`, `cladefsctl`, VMM). Writers write `CURRENT_STORAGE` and
//!   `CURRENT_STORAGE - 1` (`OLDEST_WRITABLE_STORAGE`), branching on `ratchet.storage() >= N`
//!   only at that live boundary, and refuse hard to write to a bucket ratcheted below
//!   [`OLDEST_WRITABLE_STORAGE`]; existing per-format header numbers stay private to each format's
//!   decoder.
//! - **`removed_fxfs`** (`OLDEST_REMOVED_FXFS..=CURRENT_REMOVED_FXFS`, serialized on disk as
//!   `fxfs 66`): retired guest Fxfs on-disk format version (removed per hotbed question 673),
//!   preserved in the frozen `format-gates` v1 text wire format so existing buckets stay readable.
//!
//! Since board 17383 a bucket keeps its gates in `metadata.json` (`bucket_cell::gates`), JSON whose
//! readers keep what they don't know, and this object is no build's to read where that is: version
//! 2 of it says the bucket moved, with the gates it had then, so that builds before the move
//! (which read version 1 alone) refuse the bucket by name, and one whose move was cut short before
//! its `metadata.json` was written is read from it. Every build also checks `metadata.json`'s
//! `storage_versions` against `OLDEST_STORAGE..=CURRENT_STORAGE` ([`check_storage_versions`]) and
//! refuses hard if the bucket holds objects of a storage version this build does not read.
//!
//! Wire format ([`FORMAT`], frozen; version 1 shown, version 2 the same under `cladefs format 2`):
//! ```text
//! cladefs format 1
//! storage 6
//! fxfs 66
//! ```
//!
//! Purpose: during partial/rolling upgrades and one-step rollbacks, nodes running the new build
//! read all old versions (`oldest..=current`) while continuing to write the bucket's gated version
//! (`OLDEST_WRITABLE_STORAGE`) until an operator explicitly ratchets forward once all nodes run
//! the new build. Upgrading across several storage versions goes through the last build that
//! writes each, or ratchets first.

use crate::{Format, Refused};
use std::fmt::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

/// Frozen format family of the bucket's `formats` ratchet object.
pub const FORMAT: Format = Format::new("format gates", 1, 2);

/// The version of [`FORMAT`] that says its bucket moved to `metadata.json` (board 17383): the
/// gates it had then, which builds before the move refuse by name.
pub const MOVED: u32 = 2;

/// First line prefix of the `formats` ratchet object.
const HEADER: &str = "cladefs format ";

/// Maximum encoded size accepted from untrusted bucket bytes (4 KiB).
pub const MAX_BYTES: usize = 4 << 10;

/// Oldest host `storage` profile version supported by this build (raised from 1 to 6 by hotbed
/// question 738 when bucket layouts before 39 were dropped).
pub const OLDEST_STORAGE: u32 = 6;

/// Newest host `storage` version supported by this build.
/// Bump by 1 whenever any host-side storage format change ships, and gate the new writer path on
/// `ratchet.storage() >= N`.
/// 6 (doc-33, board 16319): `bucket layout` v39, the taking record and per-epoch states, commits
/// acknowledged by a GET of the record.
/// 7 (board 16717): `bucket layout` v40 (`Fsync::Wal`, `Record::wal` UUIDv7) and `local wal` v1.
/// 8 (board 16957): `bucket layout` v41 (`Kind::ReaderPin` expiring GC pins for read-only opens).
/// 9 (board 17310): `cell directory` v21 (in-place `Encryption::Sectors` local segments and
/// authenticated local punch-tail journals for bucket-backed cells' un-uploaded tails).
/// 10: `bucket layout` v42 (a pending peer hand-over in the taking record).
/// 11: `bucket layout` v43 (`Record::ephemeral_owner` unifying ephemeral cell ownership,
/// promotion, and live migration onto `<C>head` + `Transfer` CAS).
/// 12: `bucket layout` v44 (`Record::wal_peer` for process-scoped NVMe Peer WAL, replacing
/// attached `WalVolume`s).
pub const CURRENT_STORAGE: u32 = 12;

/// Oldest host `storage` version this build writes: `CURRENT_STORAGE - 1`, never below
/// [`OLDEST_STORAGE`] (the user, 2026-12-17; board 18791). Reading stays
/// `OLDEST_STORAGE..=CURRENT_STORAGE`; writers refuse any bucket ratcheted below this floor.
pub const OLDEST_WRITABLE_STORAGE: u32 =
    if CURRENT_STORAGE > OLDEST_STORAGE { CURRENT_STORAGE - 1 } else { OLDEST_STORAGE };

/// Oldest retired guest `fxfs` version accepted in frozen `format-gates` v1 objects (hotbed
/// question 673).
pub const OLDEST_REMOVED_FXFS: u32 = 66;

/// Newest retired guest `fxfs` version written in frozen `format-gates` v1 objects (hotbed
/// question 673).
pub const CURRENT_REMOVED_FXFS: u32 = 66;

const _: () = {
    assert!(OLDEST_STORAGE <= OLDEST_WRITABLE_STORAGE);
    assert!(OLDEST_WRITABLE_STORAGE <= CURRENT_STORAGE);
    assert!(OLDEST_REMOVED_FXFS <= CURRENT_REMOVED_FXFS);
};

/// Errors decoding, validating, or advancing a bucket's format gates.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GateError {
    #[error("format gates: {len} bytes exceeds limit of {MAX_BYTES}")]
    TooLarge { len: usize },
    #[error("format gates: {0}")]
    Corrupt(String),
    #[error("format gates: {0}")]
    UnsupportedHeader(#[from] Refused),
    #[error("{knob} is gated at version {gated}, which this build does not support ({supported})")]
    IncompatibleGate { knob: &'static str, gated: u32, supported: String },
    #[error(
        "bucket storage version {gated} is below this build's write floor \
         ({floor}..={CURRENT_STORAGE}); run `cladefsctl ratchet` to raise it"
    )]
    BelowWriteFloor { gated: u32, floor: u32 },
    #[error(
        "bucket holds objects of storage version(s) {unreadable}, outside what this build reads \
         ({readable}); run a build that reads them (a version leaves storage_versions only once a \
         scan has rewritten its objects, which no build does yet)"
    )]
    UnreadableStorageVersions { unreadable: String, readable: String },
    #[error(
        "cannot ratchet {knob} backward from version {current} to {requested}: \
         format gates are monotonic"
    )]
    CannotDowngrade { knob: &'static str, current: u32, requested: u32 },
    #[error(
        "cannot ratchet {knob} to version {requested}: \
         this build only supports up to version {max}"
    )]
    BeyondBuild { knob: &'static str, requested: u32, max: u32 },
}

/// Serializable ratchet state stored in a bucket's `formats` object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gates {
    /// Host storage-profile version (`OLDEST_STORAGE..=CURRENT_STORAGE`).
    pub storage: u32,
    /// Retired guest Fxfs format version (`OLDEST_REMOVED_FXFS..=CURRENT_REMOVED_FXFS`; serialized
    /// on disk under the frozen `fxfs` key).
    pub removed_fxfs: u32,
}

impl Gates {
    /// Initial ratchet for a freshly formatted bucket: this build's latest supported versions.
    pub const fn current() -> Self {
        Self { storage: CURRENT_STORAGE, removed_fxfs: CURRENT_REMOVED_FXFS }
    }

    /// Ratchet pinning both knobs to this build's oldest supported versions.
    pub const fn oldest() -> Self {
        Self { storage: OLDEST_STORAGE, removed_fxfs: OLDEST_REMOVED_FXFS }
    }

    /// Componentwise monotonic join of two valid ratchets (never regresses either knob).
    pub const fn merge_monotonic(self, other: Self) -> Self {
        Self {
            storage: if self.storage >= other.storage { self.storage } else { other.storage },
            removed_fxfs: if self.removed_fxfs >= other.removed_fxfs {
                self.removed_fxfs
            } else {
                other.removed_fxfs
            },
        }
    }

    /// Validates that both `storage` and `removed_fxfs` fall within this build's readable ranges.
    pub fn validate(&self) -> Result<(), GateError> {
        if !(OLDEST_STORAGE..=CURRENT_STORAGE).contains(&self.storage) {
            return Err(incompatible("storage", self.storage, OLDEST_STORAGE, CURRENT_STORAGE));
        }
        if !(OLDEST_REMOVED_FXFS..=CURRENT_REMOVED_FXFS).contains(&self.removed_fxfs) {
            return Err(incompatible(
                "fxfs",
                self.removed_fxfs,
                OLDEST_REMOVED_FXFS,
                CURRENT_REMOVED_FXFS,
            ));
        }
        Ok(())
    }

    /// Validates `self` for reading and checks that `self.storage` is at or above this build's
    /// write floor ([`OLDEST_WRITABLE_STORAGE`]). Refuses any lower bucket hard, naming its level,
    /// the floor, and `cladefsctl ratchet`.
    pub fn check_writable(&self) -> Result<(), GateError> {
        self.validate()?;
        if self.storage < OLDEST_WRITABLE_STORAGE {
            return Err(GateError::BelowWriteFloor {
                gated: self.storage,
                floor: OLDEST_WRITABLE_STORAGE,
            });
        }
        Ok(())
    }

    /// Monotonically advances `storage` and/or `removed_fxfs`. Returns `(next, changed)`.
    /// Refuses downgrades and versions past this build's maximum.
    pub fn ratchet(
        &self,
        storage: Option<u32>,
        removed_fxfs: Option<u32>,
    ) -> Result<(Self, bool), GateError> {
        self.validate()?;
        let mut next = *self;
        if let Some(target) = storage {
            if target > CURRENT_STORAGE {
                return Err(GateError::BeyondBuild {
                    knob: "storage",
                    requested: target,
                    max: CURRENT_STORAGE,
                });
            }
            if target < next.storage {
                return Err(GateError::CannotDowngrade {
                    knob: "storage",
                    current: next.storage,
                    requested: target,
                });
            }
            next.storage = target;
        }
        if let Some(target) = removed_fxfs {
            if target > CURRENT_REMOVED_FXFS {
                return Err(GateError::BeyondBuild {
                    knob: "fxfs",
                    requested: target,
                    max: CURRENT_REMOVED_FXFS,
                });
            }
            if target < next.removed_fxfs {
                return Err(GateError::CannotDowngrade {
                    knob: "fxfs",
                    current: next.removed_fxfs,
                    requested: target,
                });
            }
            next.removed_fxfs = target;
        }
        let changed = next != *self;
        Ok((next, changed))
    }

    /// Advances both `storage` and `removed_fxfs` to this build's current versions.
    pub fn ratchet_all(&self) -> Result<(Self, bool), GateError> {
        self.ratchet(Some(CURRENT_STORAGE), Some(CURRENT_REMOVED_FXFS))
    }

    /// Encodes `self` as [`FORMAT`]'s current version: version 2, the object of a bucket moved to
    /// `metadata.json` (board 17383), which builds before the move refuse by name.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        let _ = writeln!(out, "{HEADER}{}", FORMAT.current);
        let _ = writeln!(out, "storage {}", self.storage);
        let _ = writeln!(out, "fxfs {}", self.removed_fxfs);
        out.into_bytes()
    }

    /// Decodes untrusted bytes from a bucket's `formats` object.
    pub fn decode(bytes: &[u8]) -> Result<Self, GateError> {
        Ok(Self::decode_versioned(bytes)?.0)
    }

    /// [`Gates::decode`], with the version of [`FORMAT`] the object says: 1, a build's before
    /// `metadata.json`; 2, a bucket moved to it (board 17383).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode_versioned(bytes: &[u8]) -> Result<(Self, u32), GateError> {
        if bytes.len() > MAX_BYTES {
            return Err(GateError::TooLarge { len: bytes.len() });
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|err| GateError::Corrupt(format!("not utf-8: {err}")))?;
        let mut lines = text.lines();
        let first = lines.next().ok_or_else(|| GateError::Corrupt("missing header".to_owned()))?;
        let raw_version = first
            .strip_prefix(HEADER)
            .ok_or_else(|| GateError::Corrupt(format!("bad header {first:?}")))?;
        let header_version = crate::parse_u32(raw_version)
            .ok_or_else(|| GateError::Corrupt(format!("bad header version {raw_version:?}")))?;
        let version = FORMAT.check(header_version)?;

        let mut storage: Option<u32> = None;
        let mut removed_fxfs: Option<u32> = None;
        for line in lines {
            if line.is_empty() {
                return Err(GateError::Corrupt("blank line".to_owned()));
            }
            let (key, raw_val) = line
                .split_once(' ')
                .ok_or_else(|| GateError::Corrupt(format!("bad entry {line:?}")))?;
            let value = crate::parse_u32(raw_val)
                .filter(|&v| v > 0)
                .ok_or_else(|| GateError::Corrupt(format!("bad version for {key}: {raw_val:?}")))?;
            match key {
                "storage" => {
                    if storage.replace(value).is_some() {
                        return Err(GateError::Corrupt("duplicate storage entry".to_owned()));
                    }
                }
                "fxfs" => {
                    if removed_fxfs.replace(value).is_some() {
                        return Err(GateError::Corrupt("duplicate fxfs entry".to_owned()));
                    }
                }
                other => {
                    return Err(GateError::Corrupt(format!("unknown key {other:?}")));
                }
            }
        }
        let storage = storage.ok_or_else(|| GateError::Corrupt("missing storage".to_owned()))?;
        let removed_fxfs =
            removed_fxfs.ok_or_else(|| GateError::Corrupt("missing fxfs".to_owned()))?;
        Ok((Self { storage, removed_fxfs }, version))
    }
}

/// Lock-free per-host runtime ratchet holding the active `storage` and retired `fxfs` versions.
///
/// Owned explicitly by `bucket_cell::Host` (and shared by `local_cell::Host`, `cladefs_core::Host`,
/// and `ObjectBucket`) so simulated hosts under `madsim` have independent ratchets with zero
/// cross-node static leakage.
#[derive(Debug)]
pub struct Ratchet {
    storage: AtomicU32,
    removed_fxfs: AtomicU32,
}

impl Ratchet {
    /// Initializes both knobs to this build's current versions (default for fresh buckets and
    /// standalone unit tests).
    pub const fn current() -> Self {
        Self {
            storage: AtomicU32::new(CURRENT_STORAGE),
            removed_fxfs: AtomicU32::new(CURRENT_REMOVED_FXFS),
        }
    }

    /// Initializes both knobs to this build's oldest supported versions.
    pub const fn oldest() -> Self {
        Self {
            storage: AtomicU32::new(OLDEST_STORAGE),
            removed_fxfs: AtomicU32::new(OLDEST_REMOVED_FXFS),
        }
    }

    /// Builds a runtime ratchet from decoded [`Gates`], failing if outside this build's range.
    pub fn from_gates(gates: Gates) -> Result<Self, GateError> {
        gates.validate()?;
        Ok(Self {
            storage: AtomicU32::new(gates.storage),
            removed_fxfs: AtomicU32::new(gates.removed_fxfs),
        })
    }

    /// Shared read-only ratchet pinned at current versions for default `Bucket::ratchet()` impls
    /// (immutable: never mutated at runtime, safe across all hosts and `madsim`).
    pub fn default_current() -> &'static Self {
        // A process-wide constant for readers pinned to the current version.
        static DEFAULT: OnceLock<Ratchet> = OnceLock::new();
        DEFAULT.get_or_init(Self::current)
    }

    /// Active gated host `storage` version (one atomic load).
    #[inline]
    pub fn storage(&self) -> u32 {
        self.storage.load(Ordering::Acquire)
    }

    /// Active retired guest `fxfs` version (one atomic load).
    #[inline]
    pub fn removed_fxfs(&self) -> u32 {
        self.removed_fxfs.load(Ordering::Acquire)
    }

    /// Validates `gates` and installs them on boot (replacing initial defaults, allowing lower
    /// gated versions when joining an older bucket).
    pub fn load(&self, gates: Gates) -> Result<(), GateError> {
        gates.validate()?;
        self.storage.store(gates.storage, Ordering::Release);
        self.removed_fxfs.store(gates.removed_fxfs, Ordering::Release);
        Ok(())
    }

    /// Validates `gates` and monotonically advances either knob if it increased. Never lowers an
    /// active version; returns `Ok(true)` if either knob advanced.
    pub fn advance(&self, gates: Gates) -> Result<bool, GateError> {
        gates.validate()?;
        let prev_storage = self.storage.fetch_max(gates.storage, Ordering::AcqRel);
        let prev_fxfs = self.removed_fxfs.fetch_max(gates.removed_fxfs, Ordering::AcqRel);
        Ok(gates.storage > prev_storage || gates.removed_fxfs > prev_fxfs)
    }

    /// Snapshot of the active gated versions as [`Gates`].
    pub fn snapshot(&self) -> Gates {
        Gates { storage: self.storage(), removed_fxfs: self.removed_fxfs() }
    }

    /// Checks that the currently loaded gates are writable by this build
    /// ([`Gates::check_writable`]).
    pub fn check_writable(&self) -> Result<(), GateError> {
        self.snapshot().check_writable()
    }
}

/// Checks that `storage` lies within this build's writable range
/// (`OLDEST_WRITABLE_STORAGE..=CURRENT_STORAGE`).
pub fn check_writable_storage(storage: u32) -> Result<(), GateError> {
    if !(OLDEST_STORAGE..=CURRENT_STORAGE).contains(&storage) {
        return Err(incompatible("storage", storage, OLDEST_STORAGE, CURRENT_STORAGE));
    }
    if storage < OLDEST_WRITABLE_STORAGE {
        return Err(GateError::BelowWriteFloor { gated: storage, floor: OLDEST_WRITABLE_STORAGE });
    }
    Ok(())
}

/// Checks that every storage version in `versions` lies within `readable`, returning
/// [`GateError::UnreadableStorageVersions`] listing every offending version (sorted, deduplicated)
/// if any falls outside `readable`.
pub fn check_storage_versions_in(
    versions: impl IntoIterator<Item = u32>,
    readable: std::ops::RangeInclusive<u32>,
) -> Result<(), GateError> {
    let mut bad: Vec<u32> = versions.into_iter().filter(|v| !readable.contains(v)).collect();
    if bad.is_empty() {
        return Ok(());
    }
    bad.sort_unstable();
    bad.dedup();
    let unreadable = bad.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    let readable = crate::Versions(*readable.start(), *readable.end()).to_string();
    Err(GateError::UnreadableStorageVersions { unreadable, readable })
}

/// Checks that every storage version a bucket may hold objects of (`metadata.json`'s
/// `storage_versions`) lies within this build's readable range
/// (`OLDEST_STORAGE..=CURRENT_STORAGE`).
pub fn check_storage_versions(versions: impl IntoIterator<Item = u32>) -> Result<(), GateError> {
    check_storage_versions_in(versions, OLDEST_STORAGE..=CURRENT_STORAGE)
}

/// Returns [`GateError::IncompatibleGate`] for a bucket gated at `storage` outside this build's
/// supported `OLDEST_STORAGE..=CURRENT_STORAGE` range (including pre-ratchet storage-1 buckets).
pub fn incompatible_storage(gated: u32) -> GateError {
    incompatible("storage", gated, OLDEST_STORAGE, CURRENT_STORAGE)
}

fn incompatible(knob: &'static str, gated: u32, oldest: u32, current: u32) -> GateError {
    let supported = crate::Versions(oldest, current).to_string();
    GateError::IncompatibleGate { knob, gated, supported }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FormatGatesCorpus;

    impl crate::golden::Family for FormatGatesCorpus {
        const FORMAT: Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            vec![("gates", Gates { storage: 1, removed_fxfs: 66 }.encode())]
        }

        fn written(version: u32, _case: &str, bytes: &[u8]) -> Result<String, String> {
            let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
            let first = text.lines().next().unwrap_or_default();
            let expected = format!("{HEADER}{version}");
            if first != expected {
                return Err(format!("expected header {expected:?}, found {first:?}"));
            }
            let decoded = Gates::decode(bytes).map_err(|e| e.to_string())?;
            // `formats/format-gates/1/gates.txt` was frozen when `Gates.removed_fxfs` was named
            // `fxfs` (the wire key `"fxfs 66"` is unchanged).
            Ok(format!("{decoded:#?}").replace("    removed_fxfs: ", "    fxfs: "))
        }

        fn read(_case: &str, bytes: &[u8]) -> Result<(), String> {
            Gates::decode(bytes).map(drop).map_err(|e| e.to_string())
        }
    }

    #[test]
    fn every_frozen_version_is_read() {
        crate::golden::check::<FormatGatesCorpus>(env!("CARGO_MANIFEST_DIR"));
    }

    #[test]
    fn gates_validate_ratchet_and_refuse_downgrades_or_future_versions() {
        let current = Gates::current();
        current.validate().unwrap();
        assert_eq!(current.storage, CURRENT_STORAGE);
        assert_eq!(Gates::decode(&current.encode()).unwrap(), current);

        // Idempotent ratchet reports unchanged.
        let (same, changed) =
            current.ratchet(Some(CURRENT_STORAGE), Some(CURRENT_REMOVED_FXFS)).unwrap();
        assert!(!changed);
        assert_eq!(same, current);

        // Beyond build's maximum is refused for both knobs.
        assert!(matches!(
            current.ratchet(Some(CURRENT_STORAGE + 1), None),
            Err(GateError::BeyondBuild { knob: "storage", .. })
        ));
        assert!(matches!(
            current.ratchet(None, Some(CURRENT_REMOVED_FXFS + 1)),
            Err(GateError::BeyondBuild { knob: "fxfs", .. })
        ));

        // Downgrade below current gate is refused.
        assert!(matches!(
            current.ratchet(Some(0), None),
            Err(GateError::CannotDowngrade { knob: "storage", .. })
        ));
        assert!(matches!(
            current.ratchet(None, Some(OLDEST_REMOVED_FXFS - 1)),
            Err(GateError::CannotDowngrade { knob: "fxfs", .. })
        ));

        // Future bucket ratcheted past this build is refused by validate() and Ratchet::load().
        let future_storage =
            Gates { storage: CURRENT_STORAGE + 1, removed_fxfs: CURRENT_REMOVED_FXFS };
        assert!(matches!(
            future_storage.validate(),
            Err(GateError::IncompatibleGate { knob: "storage", .. })
        ));
        // Buckets below OLDEST_STORAGE (1..=5, pre-layout-39) are refused by validate(),
        // Ratchet::from_gates(), Ratchet::load(), Ratchet::advance(), and Gates::ratchet().
        for old in 1..OLDEST_STORAGE {
            let old_gates = Gates { storage: old, removed_fxfs: CURRENT_REMOVED_FXFS };
            assert!(matches!(
                old_gates.validate(),
                Err(GateError::IncompatibleGate { knob: "storage", gated, .. }) if gated == old
            ));
            assert!(matches!(
                Ratchet::from_gates(old_gates),
                Err(GateError::IncompatibleGate { knob: "storage", gated, .. }) if gated == old
            ));
            assert!(matches!(
                old_gates.ratchet(Some(CURRENT_STORAGE), None),
                Err(GateError::IncompatibleGate { knob: "storage", gated, .. }) if gated == old
            ));
            let ratchet = Ratchet::current();
            assert!(matches!(
                ratchet.load(old_gates),
                Err(GateError::IncompatibleGate { knob: "storage", gated, .. }) if gated == old
            ));
            assert!(matches!(
                ratchet.advance(old_gates),
                Err(GateError::IncompatibleGate { knob: "storage", gated, .. }) if gated == old
            ));
        }
        // Ratcheting below OLDEST_STORAGE from an oldest-supported bucket is also refused.
        assert!(matches!(
            Gates::oldest().ratchet(Some(OLDEST_STORAGE - 1), None),
            Err(GateError::CannotDowngrade { knob: "storage", .. })
        ));
        let future_fxfs =
            Gates { storage: CURRENT_STORAGE, removed_fxfs: CURRENT_REMOVED_FXFS + 1 };
        assert!(matches!(
            future_fxfs.validate(),
            Err(GateError::IncompatibleGate { knob: "fxfs", .. })
        ));
        let ratchet = Ratchet::current();
        assert!(ratchet.load(future_storage).is_err());
        assert!(ratchet.advance(future_fxfs).is_err());
        assert_eq!(ratchet.snapshot(), current);
    }

    #[test]
    fn malformed_and_hostile_gates_are_refused() {
        for bad in [
            &[][..],
            b"wrong header\nstorage 1\nfxfs 66\n",
            b"cladefs format 3\nstorage 1\nfxfs 66\n",
            b"cladefs format 0\nstorage 1\nfxfs 66\n",
            b"cladefs format 1\nstorage 0\nfxfs 66\n",
            b"cladefs format 1\nstorage 1\n",
            b"cladefs format 1\nfxfs 66\n",
            b"cladefs format 1\nstorage 1\nstorage 1\nfxfs 66\n",
            b"cladefs format 1\nstorage 1\nfxfs 66\nfxfs 66\n",
            b"cladefs format 1\nstorage 1\nfxfs 66\nextra 1\n",
            b"cladefs format 1\nstorage +1\nfxfs 66\n",
            b"cladefs format 1\n\nstorage 1\nfxfs 66\n",
        ] {
            assert!(
                Gates::decode(bad).is_err(),
                "should refuse {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let oversized = vec![b'a'; MAX_BYTES + 1];
        assert!(matches!(Gates::decode(&oversized), Err(GateError::TooLarge { .. })));
    }

    #[test]
    fn adversarial_boundaries_and_tamper_resistance() {
        let valid = Gates::current().encode();
        crate::adversarial::assert_decoder_survives("format-gates", &valid, Gates::decode);
        for storage in crate::adversarial::boundary_u32s(CURRENT_STORAGE) {
            let text =
                format!("cladefs format 1\nstorage {storage}\nfxfs {CURRENT_REMOVED_FXFS}\n");
            let res = Gates::decode(text.as_bytes()).and_then(|g| g.validate().map(|()| g));
            if (OLDEST_STORAGE..=CURRENT_STORAGE).contains(&storage) {
                assert_eq!(res.unwrap().storage, storage);
            } else {
                assert!(res.is_err(), "storage={storage} must be refused");
            }
        }
        for fxfs in crate::adversarial::boundary_u32s(CURRENT_REMOVED_FXFS) {
            let text = format!("cladefs format 1\nstorage {CURRENT_STORAGE}\nfxfs {fxfs}\n");
            let res = Gates::decode(text.as_bytes()).and_then(|g| g.validate().map(|()| g));
            if (OLDEST_REMOVED_FXFS..=CURRENT_REMOVED_FXFS).contains(&fxfs) {
                assert_eq!(res.unwrap().removed_fxfs, fxfs);
            } else {
                assert!(res.is_err(), "fxfs={fxfs} must be refused");
            }
        }
    }

    #[test]
    fn write_floor_accepts_current_and_previous_and_refuses_older() {
        assert_eq!(OLDEST_WRITABLE_STORAGE, CURRENT_STORAGE - 1);
        for storage in [OLDEST_WRITABLE_STORAGE, CURRENT_STORAGE] {
            let gates = Gates { storage, removed_fxfs: CURRENT_REMOVED_FXFS };
            gates.check_writable().unwrap();
            check_writable_storage(storage).unwrap();
        }
        for storage in OLDEST_STORAGE..OLDEST_WRITABLE_STORAGE {
            let gates = Gates { storage, removed_fxfs: CURRENT_REMOVED_FXFS };
            // Reading stays valid across OLDEST_STORAGE..=CURRENT_STORAGE.
            gates.validate().unwrap();
            let err = gates.check_writable().unwrap_err();
            assert_eq!(
                err,
                GateError::BelowWriteFloor { gated: storage, floor: OLDEST_WRITABLE_STORAGE }
            );
            let msg = err.to_string();
            assert!(msg.contains(&storage.to_string()), "{msg}");
            assert!(msg.contains(&OLDEST_WRITABLE_STORAGE.to_string()), "{msg}");
            assert!(msg.contains("cladefsctl ratchet"), "{msg}");
            assert_eq!(check_writable_storage(storage), Err(err));
        }
        assert!(matches!(
            check_writable_storage(CURRENT_STORAGE + 1),
            Err(GateError::IncompatibleGate { knob: "storage", .. })
        ));
    }

    #[test]
    fn storage_versions_check_drives_every_range_edge() {
        let range = 3..=6;
        // Empty set and both ends of the range pass.
        check_storage_versions_in([], range.clone()).unwrap();
        check_storage_versions_in([3], range.clone()).unwrap();
        check_storage_versions_in([6], range.clone()).unwrap();
        check_storage_versions_in([3, 4, 5, 6], range.clone()).unwrap();

        // Below range alone.
        let below = check_storage_versions_in([2, 3, 5], range.clone()).unwrap_err();
        assert_eq!(
            below,
            GateError::UnreadableStorageVersions {
                unreadable: "2".to_owned(),
                readable: "versions 3 to 6".to_owned(),
            }
        );
        let msg = below.to_string();
        assert!(msg.contains("versions 3 to 6") && msg.contains("storage_versions"), "{msg}");

        // Above range alone.
        let above = check_storage_versions_in([4, 7], range.clone()).unwrap_err();
        assert_eq!(
            above,
            GateError::UnreadableStorageVersions {
                unreadable: "7".to_owned(),
                readable: "versions 3 to 6".to_owned(),
            }
        );

        // Both below and above, unsorted with duplicates -> sorted & deduplicated.
        let both = check_storage_versions_in([9, 1, 7, 2, 1, 6, 7], range.clone()).unwrap_err();
        assert_eq!(
            both,
            GateError::UnreadableStorageVersions {
                unreadable: "1, 2, 7, 9".to_owned(),
                readable: "versions 3 to 6".to_owned(),
            }
        );

        // Live build range helper.
        check_storage_versions([OLDEST_STORAGE, CURRENT_STORAGE]).unwrap();
        assert!(matches!(
            check_storage_versions([CURRENT_STORAGE, CURRENT_STORAGE + 1]),
            Err(GateError::UnreadableStorageVersions { .. })
        ));
    }
}
