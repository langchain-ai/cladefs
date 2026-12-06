// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A segment's footer (doc-7, Segments), the same in a cell's closed segments and in object
//! storage, which hold the same bytes: a closed local segment is uploaded as it is; and the chain
//! of one writer's footers ([`Chain`]), which stamps every footer its segments close with, a
//! cell's and a writer's alike, and admits those another closed for it.

use crate::{Corrupt, Error};
use base32_id::{Padded, Short};
use bincode::Options as _;
use fprint::TypeFingerprint;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use storage_device::ExtentId;

/// Serde + `TypeFingerprint` bridge for `Arc<str>` keeping the exact wire encoding and
/// fingerprint of `String` (board 2272 / TASK-472).
mod arc_str {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::sync::Arc;

    pub fn fingerprint<T>() -> String {
        "String".to_owned()
    }

    pub fn serialize<S: Serializer>(key: &Arc<str>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(key)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Arc<str>, D::Error> {
        String::deserialize(deserializer).map(Arc::from)
    }
}

/// Where an extent's bytes are: a range of the data of an object.
///
/// `key` is shared (`Arc<str>`) across all extents sealed in the same segment object (board 2272 /
/// TASK-472), serialized identically to `String` on the wire.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TypeFingerprint,
)]
pub struct Location {
    #[serde(with = "arc_str")]
    pub key: Arc<str>,
    pub offset: u64,
    pub len: u64,
}

/// cladefs: a tenant's cell: its tenant, and its ID, unique across buckets, which its bucket's
/// allocator gives under the bucket's number (doc-20, doc-23): what its keys are under, and what an
/// extent's ID names as the cell that wrote it. Tenants are IDs alone; what they stand for, their
/// callers keep.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    TypeFingerprint,
)]
pub struct CellId {
    pub tenant: u64,
    pub id: u64,
}

impl CellId {
    /// The prefix of the keys of the cell's objects: `tenants/<tenant>/cells/<id>/`.
    pub fn prefix(self) -> String {
        format!("tenants/{}/cells/{}/", Padded(self.tenant), Padded(self.id))
    }
}

/// cladefs: a cell as operators read and write it: `TENANT/CELL`, each in base 32
/// (`cladefs-gc --cell`, TASK-395.4).
impl std::fmt::Display for CellId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", Short(self.tenant), Short(self.id))
    }
}

impl std::str::FromStr for CellId {
    type Err = String;

    /// The cell `TENANT/CELL` names, each in base 32, as it is displayed.
    fn from_str(text: &str) -> Result<Self, String> {
        let parsed = match text.split('/').collect::<Vec<_>>()[..] {
            [tenant, id] => base32_id::parse(tenant).zip(base32_id::parse(id)),
            _ => None,
        };
        let parsed = parsed.map(|(tenant, id)| Self { tenant, id });
        parsed.ok_or_else(|| format!("no cell, TENANT/CELL in base 32: {text}"))
    }
}

/// What a segment holds after its data: its place in its writer's chain, and the commits it makes,
/// its [`Contents`]. A segment with no data is a footer alone: commits that only free extents or
/// set the root, or make versions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Footer {
    pub cell: CellId,
    pub segment: u64,
    /// The epoch of its writer's taking, which its key names too: a segment is the cell's only
    /// once the cell's head names it, by its number and epoch (doc-7, The head; TASK-407).
    pub epoch: u64,
    /// What its commits made.
    pub contents: Contents,
}

impl Footer {
    /// Encodes the footer prefixed with its bucket layout `version` (doc-28, board 10038).
    pub fn encode(&self, version: u32) -> Vec<u8> {
        let mut bytes = version.to_le_bytes().to_vec();
        bincode::serialize_into(&mut bytes, self).expect("footers serialize");
        bytes
    }

    /// Decodes a version-prefixed footer, checking its version against `format` and refusing
    /// trailing bytes (doc-28, board 10038).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8], format: formats::Format) -> Result<Self, Error> {
        let (version, rest) =
            bytes.split_first_chunk::<4>().ok_or_else(|| Corrupt("a footer: no version".into()))?;
        let version = format.check(u32::from_le_bytes(*version))?;
        let options = bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
        let footer: Self = match version {
            _ => options
                .deserialize(rest)
                .map_err(|err| Error::Corrupt(Corrupt(format!("a footer: {err}"))))?,
        };
        if footer.segment == u64::MAX {
            return Err(Error::Corrupt(Corrupt(
                "a footer: segment number u64::MAX overflow".into(),
            )));
        }
        footer.contents.validate()?;
        Ok(footer)
    }

    /// Validates that every run in this footer lies within `0..=data_len` (board 14713).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn validate_runs_within(&self, data_len: u64) -> Result<(), Corrupt> {
        for &(extent, offset, len) in self.contents.runs() {
            let end = offset.checked_add(len).ok_or_else(|| {
                Corrupt(format!(
                    "a footer: extent {extent:?} range {offset:#x} + {len:#x} overflows u64"
                ))
            })?;
            if end > data_len {
                return Err(Corrupt(format!(
                    "a footer: extent {extent:?} range {offset:#x}..{end:#x} past data_len {data_len:#x}"
                )));
            }
        }
        Ok(())
    }

    /// The extents its commits sealed that are stored on their own, the cell's, and where each
    /// is: the object its writer uploaded before it, at the key naming the writer's epoch and it
    /// ([`Paths::extent`]), which tells the collector whose it is; `paths`, its cell's.
    pub fn own(&self, paths: Paths) -> impl Iterator<Item = (ExtentId, Location)> + '_ {
        self.contents.own_at(self.cell, self.epoch, self.segment, paths)
    }

    /// The extents its commits sealed that are stored on their own, the cell's, without where:
    /// for what needs them alone, not their keys ([`Footer::own`]).
    pub fn own_extents(&self) -> impl Iterator<Item = ExtentId> + '_ {
        let cell = self.cell.id;
        self.contents.own.iter().map(move |&(sequence, _)| ExtentId { cell, sequence })
    }
}

/// What a segment's commits made, which its footer holds, stamped with its place by its writer's
/// chain ([`Chain::close`]): its commits' tags, unique to each commit (a cell's segment names the
/// last of its commits, [`tag`]); the extents they sealed in its data, at an offset, of a length;
/// the cell's extents they sealed that are stored on their own, by their sequence numbers, of a
/// length, at the writer's keys ([`Footer::own`]): an inherited extent a cell uploads goes in its
/// data, as a key of the extents a cell uploads names that cell alone (TASK-150.1); the extents
/// they free, the cell's, or inherited; the root, if they set one; the cell's next sequence
/// number as of them, at least; and the cell's
/// capacity, the most bytes its extents may hold, if they set it: a resize is a commit's, ordered
/// with the others, so that the cell has it wherever it is taken, its forks inherit it, and a
/// version keeps it as it was (TASK-165.3). cladefs: and the runs in its data of the commit it ends
/// inside of, if it does, which the next segment goes on with ([`Continued`], TASK-92.41).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Contents {
    pub commits: Vec<u64>,
    pub extents: Vec<(ExtentId, u64, u64)>,
    pub own: Vec<(u64, u64)>,
    pub frees: Vec<ExtentId>,
    pub root: Option<Vec<u8>>,
    pub next_sequence: u64,
    pub capacity: Option<u64>,
    pub continued: Option<Continued>,
    /// cladefs: the versions made at its end, which the acknowledgement naming it names in the
    /// head ([`NewVersion`], TASK-476).
    pub versions: Vec<NewVersion>,
}

/// cladefs: a version made at a segment's end (doc-18, doc-20): a name for its cell's state as of
/// the segment, of no record, kept for as long as the head names it, which the acknowledgement
/// naming the segment does, in the same swap. Making it is local: the commit closing the segment
/// in the cell's log, nothing in the bucket, which the upload names later. Its ID is random,
/// unique to its making, as an owner is: the segment's number may change, as a WAL is put after the
/// cell's end (its `Wal::rebase`), its ID never. The commit making it seals nothing, its
/// cell quiescent.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    TypeFingerprint,
)]
pub struct NewVersion {
    pub id: u64,
    /// The versions of its cell its maker asked to keep, itself among them, the newest: once
    /// the head names it, the others are dropped, in the same swap. None, all.
    pub keep_last: Option<u32>,
}

/// cladefs: the runs a commit sealed in a segment's data, past the commits the segment ends, which
/// the segments after it go on with: a commit spanning segments (TASK-92.41, the user's decision
/// of 2026-10-23). A guest writing more than a segment between two commits fills segments that
/// hold no commit; the commit after seals each extent where it was written, in whichever of them
/// it is one run of, and each of those segments names its runs of the commit, its tag `commit`,
/// as this; the segment the commit ends in names the commit with the rest of it, its frees, its
/// root, its extents of their own, as any segment names a commit it ends. Footers name runs in
/// their own segments alone. A reader holds what a segment continues until the segment that ends
/// the commit, then seals it with the rest ([`Contents::ends`]); a segment after that neither goes
/// on with it nor ends it, as a fence a later writer put there, leaves it unsealed: the commit,
/// never ended, never was. Before, the commit copied every such extent out, into a file of its own
/// each (TASK-79.2, TASK-310).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Continued {
    pub commit: u64,
    pub extents: Vec<(ExtentId, u64, u64)>,
}

impl Contents {
    /// Validates decoded contents against protocol invariants: no extent or free of the last
    /// sequence (`u64::MAX`), no run whose `offset + len` overflows `u64`, and no summed extent
    /// length across runs and own extents overflowing `u64` (boards 14713, 14727).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn validate(&self) -> Result<(), Corrupt> {
        self.validate_sequences_and_totals()?;
        for &(extent, offset, len) in self.runs() {
            offset.checked_add(len).ok_or_else(|| {
                Corrupt(format!(
                    "a footer: extent {extent:?} range {offset:#x} + {len:#x} overflows u64"
                ))
            })?;
        }
        Ok(())
    }

    /// Validates sequence numbers (refusing `u64::MAX`) and summed extent lengths (refusing `u64`
    /// overflow) without checking run `offset + len` bounds, used when a caller checks run bounds
    /// separately against on-disk data (e.g. torn WAL `Runs::Checked`/`Runs::Held` records).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn validate_sequences_and_totals(&self) -> Result<(), Corrupt> {
        let mut total_len: u64 = 0;
        for &(extent, _, len) in self.runs() {
            if extent.sequence == u64::MAX {
                return Err(Corrupt(format!("a footer: extent {extent:?} has last sequence")));
            }
            total_len = total_len.checked_add(len).ok_or_else(|| {
                Corrupt(format!(
                    "a footer: total extent length overflows u64 at {extent:?} (+{len:#x})"
                ))
            })?;
        }
        for &(sequence, len) in &self.own {
            if sequence == u64::MAX {
                return Err(Corrupt("a footer: own extent has last sequence".into()));
            }
            total_len = total_len.checked_add(len).ok_or_else(|| {
                Corrupt(format!(
                    "a footer: total extent length overflows u64 at own sequence {sequence} (+{len:#x})"
                ))
            })?;
        }
        for &extent in &self.frees {
            if extent.sequence == u64::MAX {
                return Err(Corrupt(format!(
                    "a footer: freed extent {extent:?} has last sequence"
                )));
            }
        }
        Ok(())
    }

    /// cladefs: the runs sealed in its segment's data: those of the commits it ends, then those of
    /// the commit it goes on with, if any ([`Continued`]).
    pub fn runs(&self) -> impl Iterator<Item = &(ExtentId, u64, u64)> + '_ {
        let continued = self.continued.iter().flat_map(|continued| &continued.extents);
        self.extents.iter().chain(continued)
    }

    /// cladefs: whether a segment of these contents, following one that went on with commit
    /// `commit` ([`Continued`]), ends it: it names a commit of `commit`'s writer, `commit` or a
    /// later one, as the segment a cell's commit ends in names its last; one that names none, a
    /// fence, ends it not, nor does one going on with it.
    pub fn ends(&self, commit: u64) -> bool {
        self.commits.last().is_some_and(|&last| {
            writer_of(last) == writer_of(commit) && epoch_of(last) >= epoch_of(commit)
        })
    }

    /// cladefs: whether a segment of these contents, following one that went on with commit
    /// `commit`, goes on with it too, ending no commit.
    pub fn continues(&self, commit: u64) -> bool {
        self.commits.is_empty()
            && self.continued.as_ref().is_some_and(|continued| continued.commit == commit)
    }

    /// The extents sealed on their own, `cell`'s, and where each is, in segment `segment` of the
    /// writer of epoch `epoch`: the object that writer uploaded before it ([`Paths::extent`]), at
    /// the keys `paths`, its cell's, give that epoch.
    pub fn own_at(
        &self,
        cell: CellId,
        epoch: u64,
        segment: u64,
        paths: Paths,
    ) -> impl Iterator<Item = (ExtentId, Location)> + '_ {
        self.own.iter().map(move |&(sequence, len)| {
            let extent = ExtentId { cell: cell.id, sequence };
            let key = Arc::from(paths.extent(cell, epoch, segment, extent));
            (extent, Location { key, offset: 0, len })
        })
    }
}

/// One writer's footers, in the order its segments close (doc-7, The head): numbered on without
/// gaps from the cell's end as its head named it; all of the writer's epoch, their extents
/// of their own at its keys; the next sequence number each names never below its floor nor the one
/// before's. Whatever closes a writer's segments, a cell
/// or the writer, stamps their footers with the writer's chain, and the writer admits each footer
/// only if its chain would have stamped it so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain {
    cell: CellId,
    epoch: u64,
    /// The number of the next segment.
    next_segment: u64,
    /// The next sequence number the next footer names, at least.
    next_sequence: u64,
}

impl Chain {
    /// The chain of the writer of epoch `epoch` of `cell`, whose next segment is numbered
    /// `next_segment`; the footers it stamps name `next_sequence`, the writer's floor, as the
    /// cell's next sequence number at least.
    pub const fn new(cell: CellId, epoch: u64, next_segment: u64, next_sequence: u64) -> Self {
        Self { cell, epoch, next_segment, next_sequence }
    }

    pub fn cell(&self) -> CellId {
        self.cell
    }

    /// The epoch of its writer's taking.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The number of the next segment.
    pub fn next_segment(&self) -> u64 {
        self.next_segment
    }

    /// The cell's next sequence number, as of the last footer: what the writer's guest mints
    /// from.
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// The tag its writer gives the cell's commit `epoch` ([`tag`]).
    pub fn tag(&self, epoch: u64) -> u64 {
        tag(self.epoch, epoch)
    }

    /// The footer of the next segment, which holds `contents`, stamped with the chain's place,
    /// which names its extents of their own at the writer's keys. The chain goes on after it.
    pub fn close(&mut self, contents: Contents) -> Footer {
        self.try_close(contents).expect("segment number overflow")
    }

    /// Fallible [`Self::close`], refusing segment number exhaustion at `u64::MAX` (board 15308).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn try_close(&mut self, contents: Contents) -> Result<Footer, Corrupt> {
        let next_sequence = contents.next_sequence.max(self.next_sequence);
        let footer = Footer {
            cell: self.cell,
            segment: self.next_segment,
            epoch: self.epoch,
            contents: Contents { next_sequence, ..contents },
        };
        self.follow(&footer)?;
        Ok(footer)
    }

    /// The chain after `footer`, which another closed for it, if it is the next footer it would
    /// have stamped: of its cell, number and epoch.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn admit(&self, footer: &Footer) -> Result<Self, Corrupt> {
        let wanted = (self.cell, self.next_segment, self.epoch);
        if (footer.cell, footer.segment, footer.epoch) != wanted {
            return Err(Corrupt(format!(
                "a segment of cell {}, number {}, epoch {}, not {wanted:?}",
                footer.cell, footer.segment, footer.epoch
            )));
        }
        let mut chain = *self;
        chain.follow(footer)?;
        Ok(chain)
    }

    /// Goes on after `footer`, its next segment's.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn follow(&mut self, footer: &Footer) -> Result<(), Corrupt> {
        self.next_segment = footer
            .segment
            .checked_add(1)
            .ok_or_else(|| Corrupt(format!("segment number {} overflow", footer.segment)))?;
        self.next_sequence = self.next_sequence.max(footer.contents.next_sequence);
        Ok(())
    }
}

/// Commits' tags: the writer's epoch above this bit, the cell's epoch below, so that no two
/// writers' commits share one.
pub const TAG_SHIFT: u32 = 40;

/// The tag of the cell's commit `epoch` that the writer of epoch `writer` uploads.
pub fn tag(writer: u64, epoch: u64) -> u64 {
    (writer << TAG_SHIFT) | epoch
}

/// The cell's epoch a commit's tag names.
pub fn epoch_of(tag: u64) -> u64 {
    tag & ((1 << TAG_SHIFT) - 1)
}

/// The epoch of the writer that uploads the commit a tag names.
pub fn writer_of(tag: u64) -> u64 {
    tag >> TAG_SHIFT
}

/// The key of the object of an extent stored on its own, uploaded by the writer of epoch
/// `epoch` before its segment `segment`, whose footer names it. cladefs: the segment's number tells
/// the collector whether the object is ahead of its segment, which may yet land, or a landed one's,
/// which no state naming it frees it: what the cell's next sequence number can't tell, as its
/// extents are committed in no order of their sequence numbers (TASK-79.3). Under the prefix of
/// `cell`, its cell's (TASK-364).
pub fn extent_key(cell: CellId, epoch: u64, segment: u64, extent: ExtentId) -> String {
    format!(
        "{}extents/{}.{}.{}",
        cell.prefix(),
        Padded(epoch),
        Padded(segment),
        Padded(extent.sequence)
    )
}

/// cladefs: which keys each epoch of a cell's objects has (doc-33, Keys; the user, 2026-12-06): an
/// epoch before `from` format 38's flat keys (`<C>segments/<E>.<seg>`, [`extent_key`], ...), one at
/// or past it every object under one path of its own, `<C>e/<E>/` ([`Paths::epoch`]), so that a
/// bucket of cells with nothing below `from` lists only by prefixes ending in `/`, as S3 Express
/// One Zone's and GCS Rapid's directory buckets do. A cell's record names `from`: 1 for a cell made
/// of format 39, its conversion's epoch for a cell of 38 converted by a take; a cell of 38 has
/// every epoch's flat ([`Paths::FLAT`]). A key is a function of (cell, epoch, `from`): one
/// comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Paths {
    /// The first epoch whose objects are under `<C>e/<E>/`.
    pub from: u64,
}

/// A cell of format 38's, as a head of 38 decodes: [`Paths::FLAT`].
impl Default for Paths {
    fn default() -> Self {
        Self::FLAT
    }
}

impl Paths {
    /// A cell of format 38's: every epoch's keys flat.
    pub const FLAT: Self = Self { from: u64::MAX };
    /// A cell made of format 39's: every epoch's under its own path.
    pub const NEW: Self = Self { from: 1 };

    /// Whether `epoch`'s objects are under `<C>e/<E>/`.
    pub fn per_epoch(self, epoch: u64) -> bool {
        epoch >= self.from
    }

    /// The path of `cell`'s objects of `epoch`, at or past `from`: `<C>e/<E>/`.
    pub fn epoch(cell: CellId, epoch: u64) -> String {
        format!("{}{}", Self::epochs(cell), EpochPath(epoch))
    }

    /// The path of every epoch path of `cell`'s, `<C>e/`, which a listing by delimiter `/` lists
    /// the epochs of.
    pub fn epochs(cell: CellId) -> String {
        format!("{}{EPOCHS}", cell.prefix())
    }

    /// The object of an extent of `cell`'s stored on its own, uploaded by the writer of epoch
    /// `epoch` before its segment `segment`: [`extent_key`] for an epoch before `from`, else
    /// `<C>e/<E>/ext/<seg>/<sequence>`.
    pub fn extent(self, cell: CellId, epoch: u64, segment: u64, extent: ExtentId) -> String {
        match self.per_epoch(epoch) {
            false => extent_key(cell, epoch, segment, extent),
            true => format!(
                "{}{EXTENTS}{}/{}",
                Self::epoch(cell, epoch),
                Padded(segment),
                Padded(extent.sequence)
            ),
        }
    }
}

/// cladefs: under a cell's prefix, the paths of its epochs at or past [`Paths::from`].
pub const EPOCHS: &str = "e/";
/// cladefs: under an epoch's path, its extents stored on their own ([`Paths::extent`]).
pub const EXTENTS: &str = "ext/";

/// An epoch's path segment, `<E>/`.
struct EpochPath(u64);

impl std::fmt::Display for EpochPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/", Padded(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cell of the tests' cells.
    const CELL: CellId = CellId { tenant: 1, id: 2 };

    /// The cell `id` of `CELL`'s tenant.
    const fn cell(id: u64) -> CellId {
        CellId { tenant: CELL.tenant, id }
    }

    /// A footer decodes as it was encoded: a cell's segments and the bucket's objects hold them.
    #[test]
    fn footers_decode_as_encoded() {
        let footer = Footer {
            cell: cell(2),
            segment: 9,
            epoch: 4,
            contents: Contents {
                commits: vec![tag(4, 11), tag(4, 12)],
                extents: vec![(ExtentId { cell: 2, sequence: 5 }, 0, 4096)],
                own: vec![(6, 512)],
                frees: vec![ExtentId { cell: 1, sequence: 1 }],
                root: Some(b"root".to_vec()),
                next_sequence: 13,
                capacity: Some(1 << 30),
                continued: Some(Continued {
                    commit: tag(4, 13),
                    extents: vec![(ExtentId { cell: 2, sequence: 14 }, 4096, 8192)],
                }),
                versions: vec![NewVersion { id: 0xbe, keep_last: Some(3) }],
            },
        };
        let format = formats::Format { name: "test segment", oldest: 31, current: 31 };
        let bytes = footer.encode(format.current);
        assert_eq!(Footer::decode(&bytes, format).unwrap(), footer);
        assert!(matches!(
            Footer::decode(&bytes[..bytes.len() - 1], format),
            Err(Error::Corrupt(_))
        ));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(Footer::decode(&trailing, format), Err(Error::Corrupt(_))));
        let mut newer = bytes.clone();
        newer[..4].copy_from_slice(&(format.current + 1).to_le_bytes());
        assert_eq!(
            Footer::decode(&newer, format),
            Err(Error::Format(formats::Refused { format, found: format.current + 1 }))
        );
    }

    /// cladefs: a commit a segment goes on with is ended by a segment naming it, or a later commit
    /// of its writer's, as the segment a cell's commit ends in names its last; gone on with by one
    /// naming no commit and going on with it; and neither by a fence, nor by another writer's
    /// segment, nor by one going on with another commit (TASK-92.41). A segment's runs are its
    /// commits', then its continued commit's.
    #[test]
    fn continued_commits_end_in_their_writers_segments() {
        let commit = tag(4, 13);
        let extent = |sequence| ExtentId { cell: 2, sequence };
        let continuing = |commit| Contents {
            continued: Some(Continued { commit, extents: vec![(extent(2), 0, 8)] }),
            ..Contents::default()
        };
        let naming = |last| Contents { commits: vec![last], ..Contents::default() };
        assert!(naming(commit).ends(commit) && naming(tag(4, 20)).ends(commit));
        assert!(!naming(tag(4, 12)).ends(commit) && !naming(tag(5, 13)).ends(commit));
        assert!(!Contents::default().ends(commit) && !continuing(commit).ends(commit));
        assert!(continuing(commit).continues(commit));
        assert!(!continuing(tag(4, 14)).continues(commit));
        assert!(!Contents::default().continues(commit));
        let both = Contents { commits: vec![tag(4, 12)], ..continuing(commit) };
        assert!(!both.continues(commit), "a segment ending a commit goes on with none before it");
        let runs = Contents { extents: vec![(extent(1), 8, 8)], ..continuing(commit) };
        assert_eq!(runs.runs().collect::<Vec<_>>(), [&(extent(1), 8, 8), &(extent(2), 0, 8)]);
    }

    /// cladefs: a cell reads as it displays, `TENANT/CELL` in base 32; anything else is no
    /// cell.
    #[test]
    fn cells_parse_as_they_display() {
        let cell = CellId { tenant: 10, id: 33 };
        assert_eq!(cell.to_string(), "a/11");
        assert_eq!("a/11".parse(), Ok(cell));
        assert_eq!("000000000000a/0000000000011".parse(), Ok(cell));
        for wrong in ["11", "a/bp/11", "a/xu", "a/B", "a/", ""] {
            let refused = format!("no cell, TENANT/CELL in base 32: {wrong}");
            assert_eq!(wrong.parse::<CellId>(), Err(refused));
        }
    }

    /// A chain numbers the segments it closes on from where it starts, of its writer's epoch; the
    /// next sequence number each names is the chain's floor at least, and never below the one
    /// before's.
    #[test]
    fn chains_number_what_they_close() {
        let own = ExtentId { cell: 2, sequence: 7 };
        let mut chain = Chain::new(cell(2), 4, 9, 100);
        let contents = Contents {
            commits: vec![tag(4, 1)],
            extents: vec![(ExtentId { cell: 2, sequence: 6 }, 0, 4096)],
            own: vec![(own.sequence, 512)],
            next_sequence: 50,
            ..Contents::default()
        };
        assert_eq!(
            chain.close(contents),
            Footer {
                cell: cell(2),
                segment: 9,
                epoch: 4,
                contents: Contents {
                    commits: vec![tag(4, 1)],
                    extents: vec![(ExtentId { cell: 2, sequence: 6 }, 0, 4096)],
                    own: vec![(own.sequence, 512)],
                    next_sequence: 100,
                    ..Contents::default()
                },
            }
        );
        let second = chain.close(Contents { next_sequence: 200, ..Contents::default() });
        let place = |footer: &Footer| (footer.segment, footer.contents.next_sequence);
        assert_eq!(place(&second), (10, 200));
        let third = chain.close(Contents { next_sequence: 150, ..Contents::default() });
        assert_eq!(place(&third), (11, 200));
        let place = (chain.cell(), chain.epoch(), chain.next_segment());
        assert_eq!((place, chain.next_sequence()), ((cell(2), 4, 12), 200));
        assert_eq!(chain.tag(5), tag(4, 5));
    }

    /// A copy of a chain admits the footer the chain closed, and goes on from it as the chain did;
    /// it refuses one of another cell, number or epoch, and goes on from none.
    #[test]
    fn chains_admit_only_what_they_would_close() {
        let start = Chain::new(cell(2), 4, 9, 100);
        let mut closing = start;
        let footer = closing.close(Contents { own: vec![(7, 512)], ..Contents::default() });
        assert_eq!(start.admit(&footer), Ok(closing));
        // A footer of another place than the next the chain closes: refused, saying both.
        let misplaced =
            |place: &str| format!("a segment of cell {place}, not {:?}", (cell(2), 9, 4));
        for (wrong, refused) in [
            (Footer { cell: cell(3), ..footer.clone() }, misplaced("1/3, number 9, epoch 4")),
            (
                Footer { cell: CellId { tenant: 5, ..cell(2) }, ..footer.clone() },
                misplaced("5/2, number 9, epoch 4"),
            ),
            (Footer { segment: 10, ..footer.clone() }, misplaced("1/2, number 10, epoch 4")),
            (Footer { epoch: 5, ..footer }, misplaced("1/2, number 9, epoch 5")),
        ] {
            assert_eq!(start.admit(&wrong), Err(Corrupt(refused)), "{wrong:?}");
        }
        assert_eq!(start, Chain::new(cell(2), 4, 9, 100));
    }

    /// Boards 14713, 14727: `Footer::decode` refuses segment `u64::MAX`, extents or frees of the
    /// last sequence (`u64::MAX`), run `offset + len` overflow, and summed extent lengths past
    /// `u64::MAX` across `extents`, `continued.extents`, and `own`; `validate_runs_within`
    /// enforces every run's bounds against `data_len` at edge values.
    #[test]
    fn footers_reject_edge_values_and_overflows() {
        let format = formats::Format { name: "test segment", oldest: 31, current: 31 };
        let base = Footer { cell: cell(2), segment: 0, epoch: 1, contents: Contents::default() };
        let check = |footer: &Footer| Footer::decode(&footer.encode(format.current), format);

        // Valid edge values: 0, 1, u64::MAX - 1 for segment and sequence; sums right at u64::MAX.
        for seg in [0, 1, u64::MAX - 1] {
            for seq in [0, 1, u64::MAX - 1] {
                let valid = Footer {
                    segment: seg,
                    contents: Contents {
                        extents: vec![(ExtentId { cell: 2, sequence: seq }, 0, 1)],
                        own: vec![(seq, u64::MAX - 2)],
                        frees: vec![ExtentId { cell: 2, sequence: seq }],
                        continued: Some(Continued {
                            commit: tag(1, 1),
                            extents: vec![(ExtentId { cell: 2, sequence: seq }, 1, 1)],
                        }),
                        next_sequence: u64::MAX,
                        ..Contents::default()
                    },
                    ..base.clone()
                };
                assert_eq!(check(&valid), Ok(valid));
            }
        }

        // Rejected invalid footers.
        let bad_cases: Vec<Footer> = vec![
            Footer { segment: u64::MAX, ..base.clone() },
            Footer {
                contents: Contents {
                    extents: vec![(ExtentId { cell: 2, sequence: u64::MAX }, 0, 1)],
                    ..Contents::default()
                },
                ..base.clone()
            },
            Footer {
                contents: Contents {
                    continued: Some(Continued {
                        commit: tag(1, 1),
                        extents: vec![(ExtentId { cell: 2, sequence: u64::MAX }, 0, 1)],
                    }),
                    ..Contents::default()
                },
                ..base.clone()
            },
            Footer {
                contents: Contents { own: vec![(u64::MAX, 1)], ..Contents::default() },
                ..base.clone()
            },
            Footer {
                contents: Contents {
                    frees: vec![ExtentId { cell: 2, sequence: u64::MAX }],
                    ..Contents::default()
                },
                ..base.clone()
            },
            Footer {
                contents: Contents {
                    extents: vec![(ExtentId { cell: 2, sequence: 1 }, u64::MAX, 1)],
                    ..Contents::default()
                },
                ..base.clone()
            },
            Footer {
                contents: Contents {
                    continued: Some(Continued {
                        commit: tag(1, 1),
                        extents: vec![(ExtentId { cell: 2, sequence: 1 }, u64::MAX - 1, 2)],
                    }),
                    ..Contents::default()
                },
                ..base.clone()
            },
            // Summed lengths across runs and own overflow u64.
            Footer {
                contents: Contents {
                    extents: vec![
                        (ExtentId { cell: 2, sequence: 1 }, 0, u64::MAX),
                        (ExtentId { cell: 2, sequence: 2 }, 0, 1),
                    ],
                    ..Contents::default()
                },
                ..base.clone()
            },
            Footer {
                contents: Contents {
                    extents: vec![(ExtentId { cell: 2, sequence: 1 }, 0, u64::MAX)],
                    own: vec![(2, 1)],
                    ..Contents::default()
                },
                ..base.clone()
            },
            Footer {
                contents: Contents { own: vec![(1, u64::MAX), (2, 1)], ..Contents::default() },
                ..base.clone()
            },
        ];
        for bad in bad_cases {
            assert!(matches!(check(&bad), Err(Error::Corrupt(_))), "expected Corrupt for {bad:?}");
        }

        // `validate_runs_within` edge checks at 0, 1, data_len, data_len + 1, u64::MAX.
        let data_len = 4096u64;
        for (offset, len, ok) in [
            (0, 0, true),
            (0, 1, true),
            (0, data_len, true),
            (data_len, 0, true),
            (data_len - 1, 1, true),
            (data_len, 1, false),
            (1, data_len, false),
            (data_len + 1, 0, false),
            (u64::MAX, 0, false),
            (u64::MAX, 1, false),
        ] {
            let footer = Footer {
                contents: Contents {
                    extents: vec![(ExtentId { cell: 2, sequence: 1 }, offset, len)],
                    ..Contents::default()
                },
                ..base.clone()
            };
            assert_eq!(
                footer.validate_runs_within(data_len).is_ok(),
                ok,
                "offset={offset} len={len} data_len={data_len}"
            );
        }
    }

    /// Board 2272 (TASK-472): interning `Location::key` as `Arc<str>` must keep its
    /// `TypeFingerprint` and bincode wire representation identical to `String`.
    #[test]
    fn location_arc_str_preserves_wire_and_fingerprint() {
        #[derive(Serialize, Deserialize, TypeFingerprint)]
        struct StringLocation {
            key: String,
            offset: u64,
            len: u64,
        }
        assert_eq!(Location::fingerprint(), StringLocation::fingerprint());
        let old = StringLocation {
            key: "tenants/1/cells/2/segments/3".to_owned(),
            offset: 4096,
            len: 8192,
        };
        let new = Location { key: Arc::from(old.key.as_str()), offset: 4096, len: 8192 };
        let old_bytes = bincode::serialize(&old).unwrap();
        let new_bytes = bincode::serialize(&new).unwrap();
        assert_eq!(new_bytes, old_bytes);
        let decoded: Location = bincode::deserialize(&old_bytes).unwrap();
        assert_eq!(decoded, new);
    }
}
