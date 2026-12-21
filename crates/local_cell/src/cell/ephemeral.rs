// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: an ephemeral cell (doc-25, TASK-698.2, board 6905): a child of a version of a cell kept
//! in the bucket, kept on this host's disk alone, never uploaded. Its parent's version is its
//! lower layer, read as every fork reads its origin; its own extents are its upper layer, in its
//! segments, framed in place as `Encryption::Sectors` in `segments/`.
//!
//! - **Its segments** close and frame through the same pipeline as any cell's, always in place as
//!   `Encryption::Sectors` (`segments/<cell>/<n>`, no `kept/` directory or extra `Phase`s). Reads
//!   decrypt sector-by-sector (`Source::Raw`) so freed 4 KiB runs can be punched in place without
//!   invalidating 1 MiB part tags. Its extents are all in segments: none is stored on its own.
//! - **Its local checkpoint**, `local-checkpoint` ([`LocalCheckpoint`]): encoded as an
//!   authenticated [`extent_frame::table`] (the same format as bucket checkpoints, authenticated
//!   under the cell's DEK, readable without keys for CRCs). It holds the cell's own extents
//!   (entries in the table) and, in the footer's `rest`, its parent origin, parent extents freed,
//!   root, next sequence, last commit, spent set, capacity, runs punched by the last checkpoint,
//!   last covered segment number (`through`), and wrapped keys.
//! - **A checkpoint** ([`LocalCell::checkpoint`]) covers closed, framed segments whose commits are
//!   local, in order: their footers applied to the local checkpoint, the local checkpoint written
//!   whole, then the write-ahead log's start moved past them, as an acknowledgement moves it.
//!   Covered segments are acknowledged in `Segments` so freed runs are given back
//!   ([`crate::File::punch`]) once nothing reads them and empty segments are reaped. A crash
//!   between the local checkpoint and the rest is finished by the next opening ([`settle`]),
//!   before its write-ahead log is recovered.
//! - **Recovery** applies the authenticated local checkpoint over its parent's version
//!   ([`EphemeralOpening::parent`]), then the footers recovery finds in `segments/` and `logs/`
//!   after `through` ([`crate::wal::recover`]); closes any open segment in place as
//!   `Encryption::Sectors`; removes any unreferenced segments `<= through`; and re-punches the runs
//!   the last checkpoint gave back.

use super::*;
use crate::framed::Framed;
use crate::layout::{LOCAL_CHECKPOINT, OPEN_SEGMENTS};
use crate::raw::{RawEncryption, RawFile};
use extent_frame::Keys as _;
use extent_frame::spent::Spent;
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};

/// cladefs: marker file written in an ephemeral cell's directory while its local files are being
/// flipped to a bucket-backed cell directory after the bucket head has been swapped (board 14975).
/// Any opening refuses with `EBUSY` while it exists, and retrying `PromoteEphemeralCell` finishes
/// the flip cleanly.
pub const PROMOTING_MARKER: &str = "promoting";

/// cladefs: marker file written in an ephemeral cell's directory when `PrepareEphemeralPromotion`
/// has created an unpromoted bucket `Head` (`end == 0`), so deleting the ephemeral cell after an
/// aborted promotion knows to end that head without extra bucket I/O on ordinary ephemeral deletes
/// (board 14975).
pub const PROMOTE_PREPARED_MARKER: &str = "promote-prepared";

/// cladefs: marker file written durably in a promoted cell's directory once `store` has flipped to
/// `ephemeral: false` (board 14975, review 231 finding 1176), so an idempotent retry of
/// `PromoteEphemeralCell` after a lost RPC reply or daemon restart succeeds instead of returning
/// `ENOTSUP`, while natively bucket-backed cells (which never carry this marker) still return
/// `ENOTSUP`.
pub const PROMOTED_MARKER: &str = "promoted";

/// The version of a cell kept in the bucket an ephemeral cell was forked from: what its opener
/// reads its parent's state of ([`EphemeralOpening::parent`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Parent {
    pub cell: CellId,
    pub version: u64,
    /// The segment of the parent's the version is at: its origin.
    pub at: u64,
    /// The epoch of the parent's writer that wrote segment `at`.
    pub epoch: u64,
}

/// Frozen cell-directory v18 layout of `TableFooter::rest` in a [`LocalCheckpoint`] (doc-28,
/// board 10044): every v18 ephemeral cell was forked from a bucket version (`parent: Parent`).
/// Kept in its own module so its type name stays `Rest` (matching its frozen golden debug output)
/// and never edited; v18 checkpoints decode into it and convert into [`Rest`].
mod v18 {
    use super::{ExtentId, Parent, Spent};
    use formats::TypeFingerprint;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(super) struct Rest {
        pub(super) parent: Parent,
        pub(super) freed: Vec<ExtentId>,
        pub(super) root: Option<Vec<u8>>,
        pub(super) next_sequence: u64,
        pub(super) last_commit: Option<u64>,
        pub(super) spent: Spent,
        pub(super) capacity: Option<u64>,
        pub(super) punch: Vec<(u64, u64, u64)>,
        pub(super) through: Option<u64>,
        pub(super) keys: Vec<u8>,
    }
}

/// The non-extent state stored in `TableFooter::rest` of a [`LocalCheckpoint`] (cell-directory v19):
/// `parent` is `None` for a standalone host-local ephemeral cell (such as an ephemeral memory cell)
/// with no parent version in a bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
struct Rest {
    parent: Option<Parent>,
    freed: Vec<ExtentId>,
    root: Option<Vec<u8>>,
    next_sequence: u64,
    last_commit: Option<u64>,
    spent: Spent,
    capacity: Option<u64>,
    punch: Vec<(u64, u64, u64)>,
    through: Option<u64>,
    keys: Vec<u8>,
}

impl From<v18::Rest> for Rest {
    fn from(v18: v18::Rest) -> Self {
        Self {
            parent: Some(v18.parent),
            freed: v18.freed,
            root: v18.root,
            next_sequence: v18.next_sequence,
            last_commit: v18.last_commit,
            spent: v18.spent,
            capacity: v18.capacity,
            punch: v18.punch,
            through: v18.through,
            keys: v18.keys,
        }
    }
}

/// Decodes a versioned [`Rest`] from `bytes` (cell-directory v18..=v20).
fn decode_rest(bytes: &[u8]) -> Result<Rest, Error> {
    use bincode::Options as _;
    let options = bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
    crate::layout::read_versioned_with(bytes, |version, payload| match version {
        18 => Ok(Rest::from(options.deserialize::<v18::Rest>(payload)?)),
        19.. => Ok(options.deserialize::<Rest>(payload)?),
        _ => unreachable!("FORMAT.check admitted unknown cell directory version {version}"),
    })
}

/// cladefs: the corpus's local checkpoint's rest for a forked ephemeral cell, as its file holds it
/// (doc-28): the cell directory's part of the file, whose table is the bucket layout's checkpoints'
/// and frame the extent frames', and whose salt is drawn at random.
#[cfg(test)]
pub(crate) fn golden_rest() -> Vec<u8> {
    let mut spent = Spent::default();
    spent.insert(3);
    spent.insert(4);
    let rest = Rest {
        parent: Some(Parent {
            cell: CellId { tenant: 0x2f, id: 7 },
            version: 0x99,
            at: 12,
            epoch: 3,
        }),
        freed: vec![ExtentId::new(7, 2)],
        root: Some(vec![1, 2, 3]),
        next_sequence: 9,
        last_commit: Some(0x1_0000_0002),
        spent,
        capacity: Some(1 << 30),
        punch: vec![(1, 4096, 8192)],
        through: Some(5),
        keys: crate::upload::golden_keys(),
    };
    crate::layout::versioned(&rest)
}

/// cladefs: the corpus's local checkpoint's rest for a standalone (parentless) ephemeral cell
/// (cell-directory v19).
#[cfg(test)]
pub(crate) fn golden_rest_root() -> Vec<u8> {
    let rest = Rest {
        parent: None,
        freed: Vec::new(),
        root: Some(vec![4, 5, 6]),
        next_sequence: 3,
        last_commit: Some(2),
        spent: Spent::default(),
        capacity: Some(64 << 20),
        punch: Vec::new(),
        through: Some(1),
        keys: crate::upload::golden_keys(),
    };
    crate::layout::versioned(&rest)
}

/// cladefs: a local checkpoint's rest, `bytes`, decoded as the version `version` wrote it, as its
/// `{:#?}`.
#[cfg(test)]
pub(crate) fn rest_written(version: u32, bytes: &[u8]) -> Result<String, Error> {
    use bincode::Options as _;
    let options = bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
    crate::layout::read_versioned_with(bytes, |found, payload| {
        ensure!(found == version, "expected version {version}, found {found}");
        match version {
            18 => Ok(format!("{:#?}", options.deserialize::<v18::Rest>(payload)?)),
            19 | 20 | 21 => Ok(format!("{:#?}", options.deserialize::<Rest>(payload)?)),
            _ => bail!("no local checkpoint rest decoder for version {version}"),
        }
    })
}

/// cladefs: a local checkpoint's rest, `bytes`, read by this build's current reader.
#[cfg(test)]
pub(crate) fn rest_read(bytes: &[u8]) -> Result<(), Error> {
    decode_rest(bytes).map(drop)
}

/// cladefs: the layout of a local checkpoint's rest's types for `version`.
#[cfg(test)]
pub(crate) fn rest_fingerprint(version: u32) -> Option<String> {
    match version {
        18 => Some(<v18::Rest as TypeFingerprint>::fingerprint()),
        19 | 20 | 21 => Some(<Rest as TypeFingerprint>::fingerprint()),
        _ => None,
    }
}

/// An ephemeral cell's local checkpoint (see the module's docs): its state, as of the last segment
/// a checkpoint covered, over its parent's version (or standalone when `parent` is `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalCheckpoint {
    parent: Option<Parent>,
    /// Its own extents, where they are in its segments ([`key`]), sorted by [`ExtentId`].
    own: Vec<(ExtentId, Location)>,
    /// The extents of its parent's version it freed.
    freed: Vec<ExtentId>,
    root: Option<Vec<u8>>,
    next_sequence: u64,
    last_commit: Option<u64>,
    spent: Spent,
    capacity: Option<u64>,
    /// The runs its last checkpoint gave back: of its segments, offsets and lengths.
    punch: Vec<(u64, u64, u64)>,
    /// The last segment a checkpoint covered, if any did.
    through: Option<u64>,
    /// Its keys, as its caller keeps them, wrapped.
    keys: Vec<u8>,
}

impl LocalCheckpoint {
    /// The local checkpoint of a new ephemeral cell, forked from `parent`, whose state at the
    /// version, as its child's, is `state`, its extents its parent's
    /// (`bucket_cell::State::inheriting` makes such); `keys` its keys, wrapped, as its caller keeps
    /// them.
    pub fn fork(parent: Parent, state: &bucket_cell::State, keys: Vec<u8>) -> Self {
        Self {
            parent: Some(parent),
            own: Vec::new(),
            freed: Vec::new(),
            root: state.root.clone(),
            next_sequence: state.next_sequence,
            last_commit: state.last_commit,
            // The parent's spent are of its own extents, none of the child's.
            spent: Spent::default(),
            capacity: state.capacity,
            punch: Vec::new(),
            through: None,
            keys,
        }
    }

    /// The local checkpoint of a new standalone (parentless) ephemeral cell of `capacity` bytes,
    /// with `keys` wrapped as its caller keeps them: no parent version, no bucket reference.
    pub fn root(capacity: u64, keys: Vec<u8>) -> Self {
        Self {
            parent: None,
            own: Vec::new(),
            freed: Vec::new(),
            root: None,
            next_sequence: 0,
            last_commit: None,
            spent: Spent::default(),
            capacity: Some(capacity),
            punch: Vec::new(),
            through: None,
            keys,
        }
    }

    /// The version it was forked from, or `None` for a standalone host-local ephemeral cell.
    pub fn parent(&self) -> Option<Parent> {
        self.parent
    }

    /// Its keys, wrapped, as its caller gave them.
    pub fn keys(&self) -> &[u8] {
        &self.keys
    }

    fn try_encode_as(
        &self,
        encrypting: impl bucket_cell::layout::KeyArg,
        bucket_format: u32,
        dir_format: u32,
    ) -> Result<Vec<u8>, Error> {
        let mut own = self.own.clone();
        own.sort_unstable_by_key(|(id, _)| *id);
        let rest = Rest {
            parent: self.parent,
            freed: self.freed.clone(),
            root: self.root.clone(),
            next_sequence: self.next_sequence,
            last_commit: self.last_commit,
            spent: self.spent.clone(),
            capacity: self.capacity,
            punch: self.punch.clone(),
            through: self.through,
            keys: self.keys.clone(),
        };
        let rest_bytes = crate::layout::versioned_as(&rest, dir_format);
        ensure!(
            rest_bytes.len() as u64 <= crate::MAX_LOCAL_CHECKPOINT_BYTES,
            "local checkpoint state size {} exceeds limit {}",
            rest_bytes.len(),
            crate::MAX_LOCAL_CHECKPOINT_BYTES
        );
        let entries = own.iter().map(|(id, at)| (*id, &*at.key, at.offset, at.len));
        // Its rest says the cell directory's version (doc-28): the table around it is the bucket
        // layout's checkpoints', tagged with the bucket's storage-gated format (board 15048,
        // review 241 finding 1241), and its frame the extent frames'.
        let encoded = extent_frame::table::try_encode(
            entries,
            rest_bytes,
            &[],
            encrypting.as_key(),
            bucket_format,
        )
        .context("encoding an ephemeral cell's local checkpoint")?;
        ensure!(
            encoded.len() as u64 <= crate::MAX_LOCAL_CHECKPOINT_BYTES,
            "local checkpoint size {} exceeds limit {}",
            encoded.len(),
            crate::MAX_LOCAL_CHECKPOINT_BYTES
        );
        Ok(encoded)
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn decode(bytes: &[u8], keys: &dyn extent_frame::Keys) -> Result<Self, Error> {
        let extent_frame::table::Decoded { footer, entries, .. } =
            extent_frame::table::decode(bytes, keys, bucket_cell::layout::DATA_FOOTER_FORMAT)
                .context("decoding an ephemeral cell's local checkpoint")?;
        let Rest {
            parent,
            freed,
            root,
            next_sequence,
            last_commit,
            spent,
            capacity,
            punch,
            through,
            keys,
        } = decode_rest(&footer.rest)
            .context("decoding an ephemeral cell's local checkpoint state")?;
        let own = entries
            .into_iter()
            .map(|entry| {
                (entry.id, Location { key: entry.key, offset: entry.offset, len: entry.len })
            })
            .collect();
        Ok(Self {
            parent,
            own,
            freed,
            root,
            next_sequence,
            last_commit,
            spent,
            capacity,
            punch,
            through,
            keys,
        })
    }

    /// Decodes a local checkpoint from `bytes`, checking its table CRCs and frozen formats without
    /// requiring the cell's encryption keys (board 15174).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode_unauthenticated(bytes: &[u8]) -> Result<Self, Error> {
        Self::decode(bytes, &extent_frame::NoKeys)
    }

    /// Decodes a local checkpoint from `bytes`, authenticating its table, footer, and parts under
    /// `keys` (review 402 #2453).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode_under(bytes: &[u8], keys: &dyn extent_frame::Keys) -> Result<Self, Error> {
        Self::decode(bytes, keys)
    }

    /// Relative paths (under the cell directory) of every local segment file referenced by live
    /// extents in this checkpoint (review 273 #1511).
    pub fn required_segments(&self, cell: CellId) -> Result<BTreeSet<String>, Error> {
        Ok(self.required_segment_extents(cell)?.into_keys().collect())
    }

    /// Relative paths (under the cell directory), segment numbers, and sorted non-overlapping live
    /// `(ExtentId, offset, len)` tuples for every local segment file referenced by live extents in
    /// this checkpoint (review 397 #2428, review 402 #2451, #2459).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn required_segment_extents(
        &self,
        cell: CellId,
    ) -> Result<BTreeMap<String, (u64, Vec<(ExtentId, u64, u64)>)>, Error> {
        let mut by_segment: BTreeMap<String, (u64, Vec<(ExtentId, u64, u64)>)> = BTreeMap::new();
        for &(extent, ref location) in &self.own {
            let number = number_of(cell, &location.key).with_context(|| {
                format!("bad segment key {:?} in cell {cell}'s local checkpoint", location.key)
            })?;
            let _end = location.offset.checked_add(location.len).ok_or_else(|| {
                anyhow::anyhow!(
                    "extent {extent:?} range {} + {} overflows u64 in cell {cell}'s local checkpoint",
                    location.offset,
                    location.len
                )
            })?;
            let path = segment_path(SegmentId { cell: cell.id, number });
            by_segment.entry(path).or_insert_with(|| (number, Vec::new())).1.push((
                extent,
                location.offset,
                location.len,
            ));
        }
        for (path, (_, extents)) in &mut by_segment {
            extents.sort_unstable_by_key(|&(extent, offset, len)| (offset, len, extent));
            let mut prev_end: u64 = 0;
            for &(extent, offset, len) in extents.iter() {
                if len > 0 && offset < prev_end {
                    bail!(
                        "overlapping live extent {extent:?} ({offset}..+{len}) in {path} of cell \
                         {cell}'s local checkpoint (previous extent ended at {prev_end})"
                    );
                }
                let end = offset.checked_add(len).ok_or_else(|| {
                    anyhow::anyhow!("extent {extent:?} range overflows u64 in {path}")
                })?;
                prev_end = prev_end.max(end);
            }
        }
        Ok(by_segment)
    }

    /// The local checkpoint in `dir`, checked by its CRCs alone (no key required).
    pub fn read<D: Dir>(dir: &D) -> Result<Self, Error> {
        Self::read_under(dir, &extent_frame::NoKeys)
    }

    /// The local checkpoint in `dir`, authenticated under `keys`, together with its encoded byte
    /// length on disk (board 14993).
    pub(crate) fn read_under_sized<D: Dir>(
        dir: &D,
        keys: &dyn extent_frame::Keys,
    ) -> Result<(Self, u64), Error> {
        let file = dir
            .open(LOCAL_CHECKPOINT, false)
            .context("opening an ephemeral cell's local checkpoint")?;
        let bytes = read_file(&file, crate::MAX_LOCAL_CHECKPOINT_BYTES)?;
        let len = bytes.len() as u64;
        Ok((Self::decode(&bytes, keys)?, len))
    }

    /// The local checkpoint in `dir`, authenticated under `keys`.
    pub(crate) fn read_under<D: Dir>(
        dir: &D,
        keys: &dyn extent_frame::Keys,
    ) -> Result<Self, Error> {
        Self::read_under_sized(dir, keys).map(|(checkpoint, _)| checkpoint)
    }

    /// Writes it in `dir`, whole, durably, authenticated under `encrypting`, over the one there,
    /// returning the written encoded byte length (board 14993).
    pub(crate) fn write<D: Dir>(
        &self,
        dir: &D,
        encrypting: impl bucket_cell::layout::KeyArg,
    ) -> Result<u64, Error> {
        let bucket_format = super::bucket_layout_format(dir.host(), None)?;
        let dir_format = crate::layout::format_for_dir(dir)?;
        let encoded = self.try_encode_as(encrypting, bucket_format, dir_format)?;
        let len = encoded.len() as u64;
        dir.replace(LOCAL_CHECKPOINT, &encoded)
            .context("writing an ephemeral cell's local checkpoint")?;
        dir.sync_dir("").context("syncing an ephemeral cell's local checkpoint")?;
        Ok(len)
    }
}

/// Computes an ephemeral cell's next sequence number past `replayed_next` (from the local
/// checkpoint and WAL footers), all `spent` runs, and all live own extents (board 15160):
/// ephemeral cells have no uploader writer-epoch floor, so freeing the highest-sequence own extent
/// must never let reopen or promotion regress `next_sequence` into `spent`.
fn ephemeral_next_sequence(
    cell: CellId,
    replayed_next: u64,
    spent: &Spent,
    own_sequences: impl IntoIterator<Item = u64>,
) -> Result<u64, Error> {
    let mut next_sequence = replayed_next;
    for (_, end) in spent.runs() {
        next_sequence = next_sequence.max(end);
    }
    for sequence in own_sequences {
        let after = sequence.checked_add(1).with_context(|| {
            format!("ephemeral cell {cell} extent sequence {sequence} overflows u64")
        })?;
        next_sequence = next_sequence.max(after);
    }
    Ok(next_sequence)
}

/// The key of the runs of segment `number` of `cell`, an ephemeral cell's (see the module's docs):
/// of epoch 0, using flat keys, as no bucket keys it ([`PATHS`]).
pub(crate) fn key(cell: CellId, number: u64) -> String {
    bucket_cell::layout::flat::segment(cell, number, 0)
}

/// cladefs: the keys an ephemeral cell's segments have, local alone, never a bucket's until a
/// promotion frames them anew under its writer's (doc-33, Keys).
pub(crate) const PATHS: bucket_cell::layout::Paths = bucket_cell::layout::Paths::FLAT;

/// Parses the segment number out of an ephemeral segment [`key`] for `cell`.
fn number_of(cell: CellId, segment_key: &str) -> Option<u64> {
    let rest = segment_key.strip_prefix(&bucket_cell::layout::flat::segments(cell))?;
    let (_, number) = rest.split_once('.')?;
    base32_id::parse_padded(number)
}

/// Finishes in `dir`, an ephemeral cell, `cell`'s, a checkpoint a crash cut short (see the module's
/// docs): removes any lingering `open-segments/` and `logs/` covered by `checkpoint.through`, and
/// moves the write-ahead log's start to `checkpoint.last_commit` if behind. Returns
/// `checkpoint.through` for [`crate::wal::recover`].
pub(crate) fn settle<D: Dir>(dir: &D, cell: CellId) -> Result<Option<u64>, Error> {
    let checkpoint = LocalCheckpoint::read(dir)?;
    if let Some(through) = checkpoint.through {
        let segment = |number| SegmentId { cell: cell.id, number };
        let open = list_numbers(dir, &cell_dir(OPEN_SEGMENTS, cell.id))?
            .into_iter()
            .filter(|&number| number <= through)
            .map(|number| open_segment_path(segment(number)));
        let logs = list_numbers(dir, &cell_dir(LOGS, cell.id))?
            .into_iter()
            .filter(|&number| number <= through)
            .map(|number| log_path(segment(number)));
        let mut removed = false;
        for path in open.chain(logs) {
            match dir.remove(&path) {
                Err(err) if not_found(&err) => {}
                gone => gone.with_context(|| format!("removing {path}"))?,
            }
            removed = true;
        }
        if removed {
            for kind in [OPEN_SEGMENTS, LOGS] {
                dir.sync_dir(&cell_dir(kind, cell.id))?;
            }
        }
    }
    let (mut start, at) = StartFile::read(dir)?;
    if at != checkpoint.last_commit {
        start.write(dir, checkpoint.last_commit)?;
    }
    Ok(checkpoint.through)
}

/// What an ephemeral cell opens with, besides its directory ([`Recovering::open_ephemeral`]).
pub struct EphemeralOpening {
    /// Its parent's state at the version it was forked from ([`LocalCheckpoint::parent`]), as
    /// decoded once for every fork of it ([`bucket_cell::Recovered::layer`]): its extents its lower
    /// layer; `None` for a standalone (parentless) ephemeral cell.
    pub parent: Option<Arc<bucket_cell::State>>,
    /// Its keys: its own DEK, which its segments are encrypted under, and those it inherits.
    pub keys: Arc<Ring>,
    /// The host's cache of the bucket's objects, which its parent's are read through.
    pub cache: Option<Arc<Cache>>,
    /// What holds the parts of segments packed as they fill ([`Opening::held`]).
    pub held: Option<Arc<HeldParts>>,
}

/// An ephemeral cell's own extents and those of its parent's it freed, as a replay of its footers
/// over its local checkpoint places them ([`Ephemeral`]).
#[derive(Clone, Debug, Default)]
struct Based {
    own: BTreeMap<ExtentId, Location>,
    freed: BTreeSet<ExtentId>,
}

impl Places for Based {
    fn seal(&mut self, extent: ExtentId, (Seal::Run(location) | Seal::Own(location)): Seal) {
        self.own.insert(extent, location);
    }

    fn free(&mut self, extent: ExtentId) {
        if self.own.remove(&extent).is_none() {
            self.freed.insert(extent);
        }
    }
}

/// An open ephemeral cell's local checkpoint as it stands (see the module's docs), which its
/// checkpoints move on, one at a time.
pub(crate) struct Ephemeral {
    parent: Option<Parent>,
    based: bucket_cell::State<Based>,
    through: Option<u64>,
    keys: Vec<u8>,
    /// Freed runs `(segment_number, offset, len)` covered by a checkpoint and not yet confirmed
    /// durably punched on disk or reaped, coalesced and carried forward in every
    /// `LocalCheckpoint::punch` until punched and synced (board 5432, review 460 #2925, #2928).
    unpunched: std::collections::BTreeSet<(u64, u64, u64)>,
    /// Reaped segment numbers whose `dir.remove` failed transiently and must be retried on later
    /// checkpoints (review 460 #2926).
    pending_unlinks: std::collections::BTreeSet<u64>,
}

impl Ephemeral {
    /// The local checkpoint `checkpoint` of `cell`, as it stands, carrying `unpunched` runs that
    /// were not yet durably punched on disk and `pending_unlinks` segments awaiting unlink retry.
    fn of(
        cell: CellId,
        checkpoint: &LocalCheckpoint,
        unpunched: std::collections::BTreeSet<(u64, u64, u64)>,
        pending_unlinks: std::collections::BTreeSet<u64>,
    ) -> Self {
        let own = checkpoint.own.iter().cloned().collect();
        let freed = checkpoint.freed.iter().copied().collect();
        let based = bucket_cell::State {
            root: checkpoint.root.clone(),
            next_sequence: checkpoint.next_sequence,
            last_commit: checkpoint.last_commit,
            spent: checkpoint.spent.clone(),
            capacity: checkpoint.capacity,
            ..bucket_cell::State::of(cell, Based { own, freed })
        };
        Self {
            parent: checkpoint.parent,
            based,
            through: checkpoint.through,
            keys: checkpoint.keys.clone(),
            unpunched,
            pending_unlinks,
        }
    }

    /// Its local checkpoint, as it stands, its last checkpoint having given back `punch`.
    fn local_checkpoint(&self, punch: Vec<(u64, u64, u64)>) -> LocalCheckpoint {
        let based = &self.based;
        LocalCheckpoint {
            parent: self.parent,
            own: based.extents.own.iter().map(|(extent, at)| (*extent, at.clone())).collect(),
            freed: based.extents.freed.iter().copied().collect(),
            root: based.root.clone(),
            next_sequence: based.next_sequence,
            last_commit: based.last_commit,
            spent: based.spent.clone(),
            capacity: based.capacity,
            punch,
            through: self.through,
            keys: self.keys.clone(),
        }
    }
}

/// How many closed segments wait before a checkpoint covers them, but at a drain: what recovery
/// reads of segments and logs after the local checkpoint at most.
pub(crate) const CHECKPOINT_SEGMENTS: usize = 8;

impl<D: Dir> Recovering<D> {
    /// Whether it is an ephemeral cell (doc-25, TASK-698.2), which opens as one
    /// ([`Recovering::open_ephemeral`]).
    pub fn is_ephemeral(&self) -> bool {
        self.file.ephemeral
    }

    /// Its local checkpoint, of an ephemeral cell: what its opener reads its parent's state and its
    /// keys of.
    pub fn local_checkpoint(&self) -> Result<LocalCheckpoint, Error> {
        ensure!(self.file.ephemeral, "cell {} is no ephemeral cell's", self.file.cell);
        LocalCheckpoint::read(&*self.dir)
    }

    /// Opens an ephemeral cell as `opening` says (see the module's docs): its authenticated local
    /// checkpoint over its parent's version, then its segments after it (closing any open one in
    /// place as `Encryption::Sectors`); another segment opens, past them. Its extents are all in
    /// segments: `options`' large extents are none.
    pub fn open_ephemeral(
        self,
        mut options: Options,
        opening: EphemeralOpening,
    ) -> Result<LocalCell<D>, Error> {
        let Self { dir, taken, claim, file, wal: mut recovered, bucket_ratchet } = self;
        let CellFile { block_size, cell, bucket, capacity, kind, version, ephemeral, .. } = file;
        ensure!(ephemeral, "cell {cell} is no ephemeral cell's");
        ensure!(version.is_none(), "an ephemeral cell is at no version");
        options.large_extent = u64::MAX;
        let EphemeralOpening { parent, keys, cache, held } = opening;
        // Authenticate the local checkpoint under the cell's own DEK.
        let (checkpoint, checkpoint_len) =
            LocalCheckpoint::read_under_sized(&*dir, &keys.of(cell.id))?;
        let checkpoint_bytes = bucket_cell::host_disk::counted(checkpoint_len);
        ensure!(
            checkpoint.parent.is_some() == parent.is_some(),
            "ephemeral cell {cell} parent mismatch: checkpoint has {:?}, opening gave {}",
            checkpoint.parent,
            parent.is_some()
        );
        let segment = |number| SegmentId { cell: cell.id, number };
        // Close any segments left open at a crash in place as Encryption::Sectors.
        recovered.close(&*dir, cell, &keys, true, bucket_ratchet.as_deref())?;

        // Its extents: its parent's version's (if forked), its local checkpoint's over them, its
        // WAL's over those.
        let mut by_key = HashMap::new();
        let mut covered_segments = BTreeSet::new();
        for (_, location) in &checkpoint.own {
            let number = number_of(cell, &location.key).with_context(|| {
                format!("bad segment key {:?} in cell {cell}'s local checkpoint", location.key)
            })?;
            by_key.insert(location.key.to_string(), segment(number));
            covered_segments.insert(number);
        }
        for (_, number) in &recovered.segments {
            by_key.insert(key(cell, *number), segment(*number));
        }
        let lower = match parent {
            Some(parent) => Extents::over(parent.extents.clone(), Some(parent), cell),
            None => Extents::over(bucket_cell::recovery::Extents::new(), None, cell),
        };
        let mut replay = bucket_cell::State {
            root: checkpoint.root.clone(),
            next_sequence: checkpoint.next_sequence,
            last_commit: checkpoint.last_commit,
            spent: checkpoint.spent.clone(),
            capacity: checkpoint.capacity,
            ..bucket_cell::State::of(cell, Local { extents: lower, segments: by_key })
        };
        for &extent in &checkpoint.freed {
            replay.extents.free(extent);
        }
        for (extent, location) in &checkpoint.own {
            replay.extents.seal(*extent, Seal::Run(location.clone()));
        }
        for (footer, number) in &recovered.segments {
            replay.apply_contents(*number, 0, &footer.contents, PATHS);
        }
        ensure!(replay.begun.is_none(), "cell {cell}'s log ends inside a commit");
        let epoch = replay.last_commit.map_or(0, epoch_of);
        let restate = replay.capacity.is_none();
        let capacity = replay.capacity.unwrap_or(capacity);
        let bucket_cell::State {
            extents: Local { extents, .. },
            root,
            spent,
            next_sequence: replayed_next,
            ..
        } = replay;
        let next_sequence = ephemeral_next_sequence(
            cell,
            replayed_next,
            &spent,
            extents.lens().filter(|(extent, _)| extent.cell == cell.id).map(|(e, _)| e.sequence),
        )?;
        let root = root.unwrap_or_default();

        // Remove any unreferenced segments <= through that a crash left behind after reaping, and
        // drop every unreferenced covered segment from `covered_segments` even if an earlier
        // reopen already unlinked its file before a second crash/kill (board 6905). Keep any
        // failed unlinks in `pending_unlinks` so later checkpoints retry removing them
        // (review 460 #2926).
        let mut pending_unlinks = BTreeSet::new();
        if let Some(through) = checkpoint.through {
            let referenced: BTreeSet<u64> = extents
                .own()
                .flat_map(|(_, entry)| match &entry.data {
                    Data::Pieces(pieces) => pieces.as_slice(),
                    _ => &[],
                })
                .map(|piece| piece.segment.number)
                .collect();
            covered_segments.retain(|number| referenced.contains(number));
            for number in list_numbers(&*dir, &cell_dir(SEGMENTS, cell.id))? {
                if number <= through && !referenced.contains(&number) {
                    let path = segment_path(segment(number));
                    if let Err(err) = dir.remove(&path)
                        && !not_found(&err)
                    {
                        log::warn!("extent store: removing reaped {path}: {err}");
                        pending_unlinks.insert(number);
                    }
                }
            }
        }
        remove_unheld(&*dir, cell.id, &extents, &BTreeSet::new())?;

        // Its segments: acknowledged ones covered by the local checkpoint, and unacknowledged
        // ones from the WAL after it.
        let mut tracked: BTreeMap<SegmentId, (u64, bool)> = BTreeMap::new();
        for number in covered_segments {
            tracked.insert(segment(number), (0, true));
        }
        for (_, number) in &recovered.segments {
            tracked.insert(segment(*number), (0, false));
        }
        let holding = Holding::try_of(cell.id, extents.lens())?;
        for (extent, entry) in extents.own() {
            match &entry.data {
                Data::Pieces(pieces) => {
                    for piece in pieces {
                        let held = tracked.get_mut(&piece.segment);
                        let held = held.with_context(|| format!("{extent:?} in no segment"))?;
                        held.0 = held.0.checked_add(piece.len).with_context(|| {
                            format!("{extent:?} overflows segment {:?} bytes", piece.segment)
                        })?;
                    }
                }
                Data::Own => bail!("{extent:?} of ephemeral cell {cell} is stored on its own"),
                Data::Bucket(_) => {}
            }
        }
        // cladefs: never reuse a segment number covered by the local checkpoint or still tracked
        // (board 5428): `wal::recover` removes empty open segments, so a reopen after a failed open
        // (or after a covered segment was reaped) could otherwise pick a number `<= through` that
        // `settle` would unlink on the next crash before WAL replay.
        let after_through = match checkpoint.through {
            Some(through) => through.checked_add(1).with_context(|| {
                format!("ephemeral cell {cell} checkpoint through {through} overflows u64")
            })?,
            None => 0,
        };
        let mut after_tracked = 0u64;
        for id in tracked.keys() {
            let after = id.number.checked_add(1).with_context(|| {
                format!("ephemeral cell {cell} segment number {} overflows u64", id.number)
            })?;
            after_tracked = after_tracked.max(after);
        }
        let next = recovered.next.max(after_through).max(after_tracked);
        let chain = Chain::new(cell, 0, next, 0);
        let opened = (epoch, next, chain);
        let tracked_nums: BTreeSet<u64> = tracked.keys().map(|id| id.number).collect();
        let files = (options.open_files, keys.clone());
        let mut segments = Segments::open(&*dir, (cell.id, tracked), opened, files, true)?;
        for (extent, entry) in extents.own() {
            segments.place(*extent, &entry.data);
        }
        let queued = (recovered.segments.iter()).map(|(footer, number)| {
            let bytes = segments.len(segment(*number));
            Queued::new(*number, footer.clone(), false, bytes)
        });
        let queue = Queue::new(recovered.start, queued.collect::<Vec<_>>());
        // Validate every recovered punch run against checked bounds, `checkpoint.through`,
        // segment data lengths, and live extent ranges BEFORE performing any destructive punch I/O
        // (board 15827, review 460 #2929).
        let live_by_seg = coalesce_intervals(extents.own().flat_map(|(_, entry)| {
            match &entry.data {
                Data::Pieces(pieces) => pieces
                    .iter()
                    .map(|piece| (piece.segment.number, piece.offset, piece.len))
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            }
        }));
        for &(number, offset, len) in &checkpoint.punch {
            let end = offset.checked_add(len).with_context(|| {
                format!(
                    "ephemeral cell {cell} checkpoint punch ({number}, {offset}..+{len}) overflows u64"
                )
            })?;
            if len == 0 {
                continue;
            }
            ensure!(
                checkpoint.through.is_some_and(|through| number <= through),
                "ephemeral cell {cell} checkpoint punch segment {number} exceeds through {:?}",
                checkpoint.through
            );
            if let Some(live_runs) = live_by_seg.get(&number) {
                let idx = live_runs.partition_point(|&(_, le)| le <= offset);
                if let Some(&(ls, le)) = live_runs.get(idx)
                    && ls < end
                {
                    bail!(
                        "ephemeral cell {cell} checkpoint punch ({number}, {offset}..{end}) \
                         overlaps live extent range {ls}..{le}"
                    );
                }
            }
            let seg = segment(number);
            if tracked_nums.contains(&number) {
                let data_len = segments.len(seg);
                ensure!(
                    end <= data_len,
                    "ephemeral cell {cell} checkpoint punch ({number}, {offset}..{end}) exceeds \
                     segment data length {data_len}"
                );
            }
        }
        // What its last checkpoint gave back, again: a crash may have cut it short. Coalesce per
        // segment and sync each affected segment before retiring its runs; retain any run whose
        // punch or sync failed so the next checkpoint keeps trying (board 5432, review 460 #2925).
        // Skip segments not in `tracked_nums` (including `pending_unlinks`, which are already
        // unreferenced and retried for whole-file unlink at the next checkpoint) so recovery never
        // punches a segment whose frame `data_len` was not validated above (review 469 #2967).
        let punch_pins = dir.punch_pins();
        let mut unpunched = BTreeSet::new();
        for (number, runs) in coalesce_intervals(checkpoint.punch.iter().copied()) {
            let seg = segment(number);
            if !tracked_nums.contains(&number) {
                continue;
            }
            let runs: Vec<(u64, u64)> =
                runs.into_iter().map(|(start, end)| (start, end.saturating_sub(start))).collect();
            // Defer checkpoint punches on any segment still pinned by an outstanding reader or
            // `LocatedParts` from an earlier opening of this directory (board 15828, review 477
            // #3012).
            if punch_pins.is_pinned(number) {
                for (offset, len) in runs {
                    unpunched.insert((number, offset, len));
                }
                continue;
            }
            let file = segments.closed_file(&*dir, seg);
            for (offset, len) in punch_and_sync_segment(&*dir, file, seg, &runs) {
                unpunched.insert((number, offset, len));
            }
        }
        let assembled = Assembled {
            options,
            extents,
            capacity,
            restate,
            holding,
            epoch,
            root,
            next_sequence,
            spent,
            segments,
            own_sizes: HashMap::new(),
            queue,
            version: false,
            cuts: BTreeMap::new(),
            start_file: recovered.start_file,
            cache,
            held,
            keys,
            ephemeral: Some(Ephemeral::of(cell, &checkpoint, unpunched, pending_unlinks)),
            checkpoint_bytes,
            bucket_ratchet,
            paths: PATHS,
            local_punch_enabled: false,
            local_punch: LocalPunchState::default(),
        };
        Ok(LocalCell::assemble(
            (dir, taken, claim),
            (block_size, cell, bucket, kind, version),
            assembled,
        ))
    }

    /// cladefs: recovers an ephemeral cell's local delta (its live own extents, freed parent
    /// extents, spent own sequences, root, capacity, next sequence, and last commit) without
    /// reading its parent's version from the bucket, closing any open segment left by a crash
    /// (board 14975). Used by `PromoteEphemeralCell` to re-pack live extents into bucket segments.
    pub fn open_ephemeral_delta(self, keys: Arc<Ring>) -> Result<EphemeralDelta<D>, Error> {
        let Self { dir, taken, claim, file, wal: mut recovered, bucket_ratchet } = self;
        let CellFile { cell, capacity, ephemeral, version, .. } = file;
        ensure!(ephemeral, "cell {cell} is no ephemeral cell's");
        ensure!(version.is_none(), "an ephemeral cell is at no version");
        let checkpoint = LocalCheckpoint::read_under(&*dir, &keys.of(cell.id))?;
        // Close any segments left open at a crash in place as `Encryption::Sectors`.
        recovered.close(&*dir, cell, &keys, true, bucket_ratchet.as_deref())?;

        let mut replay = Ephemeral::of(cell, &checkpoint, BTreeSet::new(), BTreeSet::new());
        for (footer, number) in &recovered.segments {
            replay.based.apply_contents(*number, 0, &footer.contents, PATHS);
        }
        ensure!(replay.based.begun.is_none(), "cell {cell}'s log ends inside a commit");

        let mut own = BTreeMap::new();
        for (extent, location) in replay.based.extents.own {
            let seg = number_of(cell, &location.key).with_context(|| {
                format!("bad segment key {:?} in cell {cell}'s ephemeral delta", location.key)
            })?;
            own.insert(extent, (seg, location.offset, location.len));
        }
        let next_sequence = ephemeral_next_sequence(
            cell,
            replay.based.next_sequence,
            &replay.based.spent,
            own.keys().map(|extent| extent.sequence),
        )?;
        let freed: Vec<ExtentId> = replay.based.extents.freed.into_iter().collect();
        let capacity = replay.based.capacity.unwrap_or(capacity);
        Ok(EphemeralDelta {
            dir,
            _taken: taken,
            _claim: claim,
            cell,
            parent: checkpoint.parent,
            own,
            freed,
            spent: replay.based.spent,
            root: replay.based.root,
            capacity,
            next_sequence,
            last_commit: replay.based.last_commit,
            keys,
            raw_files: HashMap::new(),
        })
    }
}

/// cladefs: an ephemeral cell's recovered local delta over its parent's version (or empty root),
/// holding the directory lock and reading decrypted live own extents directly from its closed
/// `Encryption::Sectors` segments (board 14975).
pub struct EphemeralDelta<D: Dir> {
    dir: Arc<D>,
    _taken: Arc<TakenDir<D>>,
    _claim: Claim<D>,
    cell: CellId,
    parent: Option<Parent>,
    /// Live own extents: `(segment_number, offset_in_segment, len)`.
    own: BTreeMap<ExtentId, (u64, u64, u64)>,
    freed: Vec<ExtentId>,
    spent: Spent,
    root: Option<Vec<u8>>,
    capacity: u64,
    next_sequence: u64,
    last_commit: Option<u64>,
    keys: Arc<Ring>,
    /// Bounded cache of opened sector-encrypted segment files (`OPEN_CACHE_CAP` entries max).
    raw_files: HashMap<u64, Arc<RawFile<D::File>>>,
}

const OPEN_CACHE_CAP: usize = 32;

impl<D: Dir> EphemeralDelta<D> {
    pub fn cell(&self) -> CellId {
        self.cell
    }

    pub fn parent(&self) -> Option<Parent> {
        self.parent
    }

    /// All live own extents `(ExtentId, len)`, sorted by [`ExtentId`].
    pub fn own_extents(&self) -> Vec<(ExtentId, u64)> {
        self.own.iter().map(|(&extent, &(_, _, len))| (extent, len)).collect()
    }

    /// Whether `extent` is currently live among this cell's own extents.
    pub fn contains_own(&self, extent: ExtentId) -> bool {
        self.own.contains_key(&extent)
    }

    /// Parent extents freed by this ephemeral cell.
    pub fn freed(&self) -> &[ExtentId] {
        &self.freed
    }

    /// Own sequence numbers spent (freed) by this ephemeral cell.
    pub fn spent(&self) -> &Spent {
        &self.spent
    }

    pub fn root(&self) -> Option<&[u8]> {
        self.root.as_deref()
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    pub fn last_commit(&self) -> Option<u64> {
        self.last_commit
    }

    /// Reads and decrypts the full plaintext bytes of live own `extent` directly from its closed
    /// sector-encrypted segment file (bypassing the host OS page cache via `Dir`).
    pub fn read_own(&mut self, extent: ExtentId) -> Result<Vec<u8>, Error> {
        let &(number, offset, len) = self
            .own
            .get(&extent)
            .ok_or_else(|| anyhow!("ephemeral cell {} has no own extent {extent:?}", self.cell))?;
        let mut buf = vec![0u8; usize::try_from(len).context("extent length exceeds usize")?];
        if len == 0 {
            return Ok(buf);
        }
        let raw = self.segment_raw(number)?;
        raw.read_at(&mut buf, offset).with_context(|| {
            format!("reading ephemeral extent {extent:?} from segment {number}")
        })?;
        Ok(buf)
    }

    fn segment_raw(&mut self, number: u64) -> Result<Arc<RawFile<D::File>>, Error> {
        if let Some(raw) = self.raw_files.get(&number) {
            return Ok(raw.clone());
        }
        if self.raw_files.len() >= OPEN_CACHE_CAP {
            self.raw_files.clear();
        }
        let segment = SegmentId { cell: self.cell.id, number };
        let path = segment_path(segment);
        let keys = self.keys.of(self.cell.id);
        let framed = Framed::open(
            self.dir.open(&path, true)?,
            &path,
            &keys,
            crate::framed::unpacked_for(self.dir.host()),
        )?;
        let extent_frame::Encryption::Sectors { key, salt } = framed.parts.frame.encryption else {
            bail!("ephemeral segment {segment:?} is not sector-encrypted");
        };
        let dek = keys
            .dek(key)
            .ok_or_else(|| anyhow!("no key {key:?} for ephemeral segment {segment:?}"))?;
        let encryption = Arc::new(RawEncryption::of(dek, key, salt));
        let raw = Arc::new(RawFile::from_arc(framed.file.clone(), encryption));
        self.raw_files.insert(number, raw.clone());
        Ok(raw)
    }
}

/// cladefs: flips an ephemeral cell directory `dir` into a bucket-backed cell directory after its
/// bucket `Head` has been durably swapped to `last_commit` (board 14975).
///
/// Crash-safe ordering:
/// 1. Acquire exclusive directory lock + claim (`dir.take()` + `dir.claim()`) so no concurrent
///    writer or overlapping flip can mutate files (review 231 finding 1173).
/// 2. Write `PROMOTING_MARKER` durably so no concurrent or restarted opener reads half-flipped state.
/// 3. Remove ephemeral segment/log/extent files (keeping `local-checkpoint` intact until `store` flips).
/// 4. Write `StartFile` to `last_commit`.
/// 5. Atomically replace `store` (`ephemeral: false`, `token`, `capacity`).
/// 6. Write `PROMOTED_MARKER` durably so lost-reply retries stay idempotent (review 231 finding 1176).
/// 7. Remove `local-checkpoint`, `PROMOTE_PREPARED_MARKER`, and `PROMOTING_MARKER`.
pub(crate) fn promote_dir<D: Dir>(
    dir: D,
    last_commit: Option<u64>,
    token: Option<u64>,
    capacity: Option<u64>,
) -> Result<(), Error> {
    dir.take().context("taking cell directory for promotion")?;
    let dir = Arc::new(dir);
    let _taken = TakenDir(dir.clone());
    dir.claim().context("claiming cell directory for promotion")?;
    let _claim = Claim(dir.clone());

    dir.replace(PROMOTING_MARKER, b"1").context("writing promoting marker")?;
    dir.sync_dir("").context("syncing promoting marker")?;

    let file = dir.open(DESCRIPTION, false).context("opening cell description")?;
    let mut text = vec![0; file.size()? as usize];
    file.read_at(&mut text, 0).context("reading cell description")?;
    let mut described = CellFile::parse(std::str::from_utf8(&text)?)?;
    let cell_id = described.cell.id;

    if described.ephemeral {
        for kind in [OPEN_SEGMENTS, LOGS, SEGMENTS, EXTENTS] {
            let sub = cell_dir(kind, cell_id);
            let entries = match dir.list(&sub) {
                Ok(entries) => entries,
                Err(err) if not_found(&err) => continue,
                Err(err) => return Err(err).with_context(|| format!("listing {sub}")),
            };
            let mut removed = false;
            for name in entries {
                let path = format!("{sub}/{name}");
                match dir.remove(&path) {
                    Err(err) if not_found(&err) => {}
                    res => res.with_context(|| format!("removing {path}"))?,
                }
                removed = true;
            }
            if removed {
                dir.sync_dir(&sub).with_context(|| format!("syncing {sub}"))?;
            }
        }
        let (mut start, _) = StartFile::read(&*dir)?;
        start.write(&*dir, last_commit)?;
        described.ephemeral = false;
        described.token = token;
        if let Some(capacity) = capacity {
            described.capacity = capacity;
        }
        described.forced = None;
        described.forced_after = None;
        described.writer_copies.clear();
        let text = described.text_for_storage(crate::layout::storage_for_dir(&*dir))?;
        dir.replace(DESCRIPTION, text.as_bytes())
            .context("replacing cell description for promoted cell")?;
        dir.sync_dir("").context("syncing promoted cell description")?;
    }

    dir.replace(PROMOTED_MARKER, b"1").context("writing promoted marker")?;
    for marker in [LOCAL_CHECKPOINT, PROMOTE_PREPARED_MARKER, PROMOTING_MARKER] {
        match dir.remove(marker) {
            Err(err) if not_found(&err) => {}
            res => res.with_context(|| format!("removing {marker}"))?,
        }
    }
    dir.sync_dir("").context("syncing promoted cell directory")?;
    Ok(())
}

/// Coalesces overlapping or adjacent `(segment, offset, len)` punch runs into sorted disjoint
/// intervals `(start, end)` per segment in O(N log N) time (review 460 #2927, #2928).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn coalesce_intervals(
    runs: impl IntoIterator<Item = (u64, u64, u64)>,
) -> BTreeMap<u64, Vec<(u64, u64)>> {
    let mut by_seg: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for (seg, off, len) in runs {
        if len == 0 {
            continue;
        }
        let end = off.saturating_add(len);
        if end > off {
            by_seg.entry(seg).or_default().push((off, end));
        }
    }
    for intervals in by_seg.values_mut() {
        intervals.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
        for (start, end) in intervals.drain(..) {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        *intervals = merged;
    }
    by_seg
}

/// Coalesces `pending` punch runs and subtracts already-durable `punched` runs in O((U + P) log
/// (U + P)) time, returning `(remaining_unpunched, consumed_punched)` (review 460 #2927, #2928).
///
/// `consumed_punched` holds entries from `punched` whose entire interval was covered by `pending`,
/// so callers retire them from `LocalCell::ephemeral_punched` only after the checkpoint is durable
/// without dropping punched runs whose frees are not yet covered by a checkpoint.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn reconcile_punches(
    pending: impl IntoIterator<Item = (u64, u64, u64)>,
    punched: &BTreeSet<(u64, u64, u64)>,
) -> (BTreeSet<(u64, u64, u64)>, Vec<(u64, u64, u64)>) {
    let pending_by_seg = coalesce_intervals(pending);
    let punched_by_seg = coalesce_intervals(punched.iter().copied());
    let mut remaining = BTreeSet::new();
    for (&seg, pending_runs) in &pending_by_seg {
        let Some(punched_runs) = punched_by_seg.get(&seg) else {
            for &(start, end) in pending_runs {
                remaining.insert((seg, start, end.saturating_sub(start)));
            }
            continue;
        };
        let mut pi = 0usize;
        for &(start, end) in pending_runs {
            let mut cur = start;
            while let Some(&(_, pe)) = punched_runs.get(pi) {
                if pe <= cur {
                    pi = pi.saturating_add(1);
                } else {
                    break;
                }
            }
            let mut j = pi;
            while let Some(&(ps, pe)) = punched_runs.get(j) {
                if ps >= end {
                    break;
                }
                if ps > cur {
                    remaining.insert((seg, cur, ps.saturating_sub(cur)));
                }
                cur = cur.max(pe);
                if cur >= end {
                    break;
                }
                j = j.saturating_add(1);
            }
            if cur < end {
                remaining.insert((seg, cur, end.saturating_sub(cur)));
            }
        }
    }
    let mut consumed = Vec::new();
    for &(seg, off, len) in punched {
        if len == 0 {
            consumed.push((seg, off, len));
            continue;
        }
        let end = off.saturating_add(len);
        if let Some(pending_runs) = pending_by_seg.get(&seg) {
            let idx = pending_runs.partition_point(|&(s, _)| s <= off);
            if let Some(prev) = idx.checked_sub(1)
                && let Some(&(_, pe)) = pending_runs.get(prev)
                && end <= pe
            {
                consumed.push((seg, off, len));
            }
        }
    }
    (remaining, consumed)
}

/// Gives back `runs` (`(offset, len)`) in `segment` and syncs the segment inode so the holes are
/// durable across power loss before any caller retires them (board 5432, review 460 #2925). When
/// `file` is `Ok(None)` (e.g. after `Segments::reap()` removed a segment whose unlink failed),
/// opens the segment path directly so only a genuine `NotFound` retires the runs
/// (review 460 #2926). Returns the subset of `runs` that could not be durably punched.
fn punch_and_sync_segment<D: Dir>(
    dir: &D,
    file: Result<Option<Arc<D::File>>, Error>,
    segment: SegmentId,
    runs: &[(u64, u64)],
) -> Vec<(u64, u64)> {
    let file = match file {
        Ok(Some(file)) => file,
        Ok(None) => match dir.open(&segment_path(segment), true) {
            Ok(file) => Arc::new(file),
            Err(err) if not_found(&err) => return Vec::new(),
            Err(err) => {
                log::warn!(
                    "extent store: opening {segment:?} to give back {} runs: {err:#}",
                    runs.len()
                );
                return runs.to_vec();
            }
        },
        Err(err) => {
            log::warn!(
                "extent store: opening {segment:?} to give back {} runs: {err:#}",
                runs.len()
            );
            return runs.to_vec();
        }
    };
    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for &(offset, len) in runs {
        if len == 0 {
            continue;
        }
        match file.punch(offset, len) {
            Ok(()) => succeeded.push((offset, len)),
            Err(err) => {
                log::warn!(
                    "extent store: giving back {len} bytes at {offset} of {segment:?}: {err:#}"
                );
                failed.push((offset, len));
            }
        }
    }
    if !succeeded.is_empty()
        && let Err(err) = file.sync()
    {
        log::warn!("extent store: syncing {segment:?} after giving back runs: {err:#}");
        failed.extend(succeeded);
    }
    failed
}

impl<D: Dir> LocalCell<D> {
    /// cladefs: makes a new ephemeral cell in `dir` (doc-25, TASK-698.2, board 6905), as
    /// [`LocalCell::make`] does, its description naming `bucket`, its parent's, which its parent's
    /// extents are read in, and `kind`, its cell's; and `checkpoint`, its local checkpoint,
    /// authenticated under `encrypting`. Unmade until its maker says it is whole
    /// ([`LocalCell::made`]).
    pub fn make_ephemeral(
        dir: &D,
        description: Description,
        bucket: Option<&str>,
        kind: Option<Kind>,
        checkpoint: &LocalCheckpoint,
        encrypting: impl bucket_cell::layout::KeyArg,
        extra: impl FnOnce(&mut crate::Making<'_, D>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let unmade_marker = bucket.map(|_| crate::host::UNMADE_OWNED_MARKER);
        Self::make_described(
            dir,
            description,
            bucket,
            kind,
            (None, true, unmade_marker),
            |making| {
                extra(making)?;
                let dir = making.dir();
                checkpoint.write(dir, encrypting)?;
                StartFile::read(dir)?.0.write(dir, checkpoint.last_commit)
            },
        )
    }

    /// cladefs: whether its cell is ephemeral (doc-25, TASK-698.2).
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral.is_some()
    }

    /// cladefs: returns all live sealed own extents `(ExtentId, len)` currently held by this
    /// ephemeral cell, sorted by [`ExtentId`], for background pre-copy promotion into the bucket
    /// (board 14975).
    pub fn ephemeral_live_own(&self) -> Result<Vec<(ExtentId, u64)>, Error> {
        ensure!(self.is_ephemeral(), "cell {} is no ephemeral cell's", self.cell);
        let state = self.state()?;
        let mut live: Vec<(ExtentId, u64)> = state
            .extents
            .own()
            .filter_map(|(&extent, entry)| {
                (extent.cell == self.cell.id && matches!(state.life(extent), Life::Held(_)))
                    .then_some((extent, entry.len))
            })
            .collect();
        live.sort_unstable_by_key(|(extent, _)| *extent);
        Ok(live)
    }

    /// cladefs: of an ephemeral cell, covers the closed, framed segments whose commits are local,
    /// in order, if there are [`CHECKPOINT_SEGMENTS`] of them, or any if `drain` (see the module's
    /// docs): returns whether it covered any. Nothing, of a cell kept in the bucket. A failure
    /// fails the cell, as what it holds may be ahead of its files.
    pub async fn checkpoint(&self, drain: bool) -> Result<bool, Error> {
        let Some(ephemeral) = &self.ephemeral else { return Ok(false) };
        let durable = self.durability.with(Mutex::lock).local();
        let wait_through = {
            let state = self.state()?;
            let covered = state.wal.covering(durable);
            if covered.is_empty() || (!drain && covered.len() < CHECKPOINT_SEGMENTS) {
                return Ok(false);
            }
            covered.last().map(|(number, _)| *number)
        };
        if drain {
            self.wait_framed().await?;
        } else if let Some(last) = wait_through {
            self.wait_framed_through(last).await?;
        }
        // cladefs: the flush's lock first, as a flush takes it, then the cell's own: the segments
        // a checkpoint covers leave the logs a flush holds (board 2944).
        let mut logs = self.flushing.lock().await;
        let mut ephemeral = ephemeral.lock().unwrap();
        let checkpointed =
            crate::upload::blocking(|| self.checkpoint_locked(&mut ephemeral, &mut logs, drain));
        if let Err(error) = &checkpointed {
            self.lock().fail(error);
        }
        checkpointed
    }

    /// [`LocalCell::checkpoint`], holding `ephemeral`.
    fn checkpoint_locked(
        &self,
        ephemeral: &mut Ephemeral,
        logs: &mut Logs<D::File>,
        drain: bool,
    ) -> Result<bool, Error> {
        let cell = self.cell;
        let segment = |number| SegmentId { cell: cell.id, number };
        let durable = self.durability.with(Mutex::lock).local();
        let covered = {
            let state = self.state()?;
            let mut covered = state.wal.covering(durable);
            if let Some(at) =
                covered.iter().position(|(number, _)| state.segments.is_framing(segment(*number)))
            {
                covered.truncate(at);
                while covered.last().is_some_and(|(_, footer)| footer.contents.continued.is_some())
                {
                    covered.pop();
                }
            }
            if covered.is_empty() || (!drain && covered.len() < CHECKPOINT_SEGMENTS) {
                return Ok(false);
            }
            covered
        };
        // The local checkpoint, its footers applied; what they let go of among its own extents'
        // runs, each where it was, to give back.
        let before = ephemeral.based.extents.own.clone();
        for (number, footer) in &covered {
            ephemeral.based.apply_contents(*number, 0, &footer.contents, PATHS);
        }
        ensure!(ephemeral.based.begun.is_none(), "a checkpoint of cell {cell} inside a commit");
        let last = covered.last().map(|(number, _)| *number).expect("covers some");
        ephemeral.through = Some(last);
        let sealed: Vec<(ExtentId, Location)> = (covered.iter())
            .flat_map(|(number, footer)| {
                let key: Arc<str> = Arc::from(key(cell, *number));
                let continued = footer.contents.continued.iter().flat_map(|c| &c.extents);
                (footer.contents.extents.iter().chain(continued)).map(
                    move |&(extent, offset, len)| {
                        (extent, Location { key: Arc::clone(&key), offset, len })
                    },
                )
            })
            .collect();
        let after = &ephemeral.based.extents.own;
        let given_back: Vec<(u64, u64, u64)> = (before.into_iter().chain(sealed))
            .filter(|(extent, at)| after.get(extent) != Some(at))
            .filter_map(|(_, at)| Some((number_of(cell, &at.key)?, at.offset, at.len)))
            .collect();

        // Carry forward any previously freed runs that have not yet been confirmed durably punched
        // on disk, coalescing adjacent runs and subtracting durable punches in `ephemeral_punched`
        // before publishing the checkpoint (board 5432, review 460 #2925, #2927, #2928).
        let (next_unpunched, consumed_punched) = {
            let punched =
                self.ephemeral_punched.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            reconcile_punches(ephemeral.unpunched.iter().copied().chain(given_back), &punched)
        };
        let punch_list: Vec<(u64, u64, u64)> = next_unpunched.iter().copied().collect();

        // All covered segments are already framed durably in `segments/<cell>/<n>`.
        let written_checkpoint_len = ephemeral
            .local_checkpoint(punch_list)
            .write(&*self.dir, self.keys.try_encrypting()?)?;
        ephemeral.unpunched = next_unpunched;
        if !consumed_punched.is_empty() {
            let mut punched =
                self.ephemeral_punched.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            for run in consumed_punched {
                punched.remove(&run);
            }
        }
        self.start.with(Mutex::lock).write(&*self.dir, ephemeral.based.last_commit)?;
        for (number, _) in &covered {
            logs.by_segment.remove(&segment(*number));
        }

        // Acknowledge covered segments so freed runs are punched once released, and empty
        // segments are reaped uniformly with bucket cells.
        let (reaped, punches, raw) = {
            let mut state = self.state()?;
            let state = &mut *state;
            for (number, _) in &covered {
                state.segments.acknowledge(segment(*number), None);
            }
            for (number, _) in &covered {
                let whole = state.wal.acknowledge(*number);
                let whole =
                    whole.with_context(|| format!("{:?} first no more", segment(*number)))?;
                for queued in &whole {
                    state.release_kept(queued.last_commit);
                }
            }
            state.trim_kept(state.epoch);
            state.checkpoint_bytes = bucket_cell::host_disk::counted(written_checkpoint_len);
            self.update_ephemeral_checkpoint_reserve(state);
            let reaped = state.segments.reap();
            let punches = state.segments.take_punches();
            let raw = state.segments.raw(durable);
            (reaped, punches, raw)
        };
        self.remove_raw(raw);
        for (seg, _) in reaped {
            ephemeral.pending_unlinks.insert(seg.number);
        }
        let mut removed_nums = std::collections::HashSet::new();
        for &number in &ephemeral.pending_unlinks {
            let path = segment_path(segment(number));
            match self.dir.remove(&path) {
                Ok(()) => {
                    removed_nums.insert(number);
                }
                Err(err) if not_found(&err) => {
                    removed_nums.insert(number);
                }
                Err(err) => {
                    log::warn!("extent store: failed to remove {path}: {err}");
                }
            }
        }
        if !removed_nums.is_empty() {
            ephemeral.pending_unlinks.retain(|num| !removed_nums.contains(num));
            ephemeral.unpunched.retain(|&(num, _, _)| !removed_nums.contains(&num));
            self.ephemeral_punched
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|&(num, _, _)| !removed_nums.contains(&num));
        }
        let coalesced = coalesce_intervals(
            punches
                .into_iter()
                .map(|(seg, off, len)| (seg.number, off, len))
                .chain(ephemeral.unpunched.iter().copied())
                .filter(|&(num, _, _)| !removed_nums.contains(&num)),
        );
        let to_punch: Vec<(SegmentId, u64, u64)> = coalesced
            .into_iter()
            .flat_map(|(num, runs)| {
                runs.into_iter()
                    .map(move |(start, end)| (segment(num), start, end.saturating_sub(start)))
            })
            .collect();
        let deferred = self.give_back(to_punch);
        if !deferred.is_empty() {
            self.lock().segments.requeue_punches(deferred);
        }
        Ok(true)
    }

    /// cladefs: gives back `punches`, runs of acknowledged ephemeral segments that nothing reads
    /// any more ([`Segments::take_punches`], TASK-698.2, board 6905). Groups runs by segment and
    /// syncs each affected segment inode before marking its runs durably punched in
    /// `ephemeral_punched` (review 460 #2925). Defers any segment currently pinned by an in-flight
    /// located read (board 15828, review 460 #2930) and returns all deferred/failed runs.
    pub(crate) fn give_back(
        &self,
        punches: Vec<(SegmentId, u64, u64)>,
    ) -> Vec<(SegmentId, u64, u64)> {
        if punches.is_empty() {
            return Vec::new();
        }
        let mut by_segment: BTreeMap<SegmentId, Vec<(u64, u64)>> = BTreeMap::new();
        for (segment, offset, len) in punches {
            if len > 0 {
                by_segment.entry(segment).or_default().push((offset, len));
            }
        }
        let mut retired = Vec::new();
        let mut deferred = Vec::new();
        for (segment, runs) in by_segment {
            if self.punch_pins.is_pinned(segment.number) {
                for (offset, len) in runs {
                    deferred.push((segment, offset, len));
                }
                continue;
            }
            // Resolve the segment file handle without doing any disk I/O under `self.lock()` (M22):
            // bind the cached lookup in its own statement so the mutex guard drops before `open`.
            let cached = self.lock().segments.closed_file_cached(segment);
            let file = match cached {
                None => Ok(None),
                Some(Some(cached)) => Ok(Some(cached)),
                Some(None) => {
                    self.dir.open(&segment_path(segment), true).map(|f| Some(Arc::new(f))).map_err(
                        |err| Error::new(err).context(format!("opening {}", segment_path(segment))),
                    )
                }
            };
            let failed = punch_and_sync_segment(&*self.dir, file, segment, &runs);
            if failed.is_empty() {
                if self.ephemeral.is_some() {
                    for (offset, len) in runs {
                        retired.push((segment.number, offset, len));
                    }
                }
            } else {
                let failed_set: std::collections::HashSet<(u64, u64)> =
                    failed.iter().copied().collect();
                for (offset, len) in runs {
                    if failed_set.contains(&(offset, len)) {
                        deferred.push((segment, offset, len));
                    } else if self.ephemeral.is_some() {
                        retired.push((segment.number, offset, len));
                    }
                }
            }
        }
        if !retired.is_empty() {
            let mut punched =
                self.ephemeral_punched.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            punched.extend(retired);
        }
        deferred
    }
}
