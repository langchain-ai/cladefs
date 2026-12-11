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
use extent_device::ExtentId;
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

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
