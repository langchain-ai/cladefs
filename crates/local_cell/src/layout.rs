// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What a cell keeps in its directory. See the crate's docs.

use crate::dir::Dir;
use anyhow::{Context as _, Error, anyhow, ensure};
use base32_id::Padded;
use bucket_cell::cell::Kind;
use extent_device::ExtentId;
use extent_frame::segment::CellId;
#[cfg(test)]
use extent_frame::segment::Contents;
use extent_frame::segment::Location;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};

/// The first line of a cell's description: its format. cladefs: 6 names the bucket a host's cell
/// keeps its cells in (TASK-165.6); 7 places an extent whose data is in the bucket by its
/// location there (TASK-165.8), and holds one cell, no cell records (TASK-165.7); 8 has no
/// index: its cell is the bucket's, its write-ahead log and its segments' logs of their
/// commits, and its description names its capacity until a commit sets one, and its placement's
/// fencing token, if placed (TASK-165.9); 9's footers and its logs' records name the runs of a
/// commit spanning segments in each segment it spans (TASK-92.41); 10's logs' headers name their
/// segments, and every log has one (`wal::LOG_MAGIC`, TASK-341); 11's description names its cell
/// with its tenant's cell, `TENANT/CELL` (TASK-364); 12's names the cell it is as
/// `cell NAME`, not `volume NAME` (TASK-482); 13's footers and its logs' records name the versions
/// cut at their ends, and its description may name a version of its cell it is a copy of
/// (TASK-476); 14 writes every ID in base 32, its description's and its files' names, which
/// were in hexadecimal (`base32_id`, TASK-504); 15's description names its cell's kind alone, as a
/// cell has one kind, of no cell's name (doc-20, TASK-508.1); 16's logs carry a keyless header
/// hash (`FXLOG\0\0\x04`, board 6902) and ephemeral cells store closed segments in `segments/`
/// with an authenticated `extent_frame::table` `local-checkpoint` (board 6905); 17's framed files
/// are extent frames of version 3, their version a number (board 10040).
///
/// 18, frozen (doc-28, board 10044): every file of a cell directory says its version: the
/// description its first line, [`DESCRIPTION_HEADER`] and the version; the write-ahead log's start each slot;
/// each segment's log its header (`wal::LOG_MAGIC`); an ephemeral cell's local checkpoint its rest.
/// Every later build reads every version from 18 on. Its framed files are the extent frames' family
/// and, within, the bucket layout's; its markers (`unmade`) are names alone.
/// 19: an ephemeral cell's local checkpoint rest holds `parent: Option<Parent>` so standalone
/// (parentless) host-local ephemeral cells — such as ephemeral memory cells for local VM
/// suspend/resume — need no parent version in a bucket.
/// 20: a cell description may name `kind disk` (`Kind::Disk`, ungated at `storage` v3); version
/// 18 and 19 descriptions refuse `kind disk`.
/// 21 (board 17310, ungated at `storage` v9): bucket-backed cell directories may frame closed
/// local segments in place as `Encryption::Sectors` and maintain an authenticated `local-punch`
/// file recording dead extents punched via `FALLOC_FL_PUNCH_HOLE` prior to coalesced upload.
pub const FORMAT: formats::Format = formats::Format::new("cell directory", 18, 21);

/// Cell directory format written when a bucket's `storage` ratchet is below `STORAGE_DISK_KIND`
/// (v1 or v2, doc-28), keeping local directories readable across rolling upgrades and rollbacks.
pub const FORMAT_STORAGE_V2: u32 = 19;

/// Cell directory format written when a bucket's `storage` ratchet is at least `STORAGE_DISK_KIND`
/// (v3) and below `STORAGE_LOCAL_PUNCH_TAIL` (v9, doc-28).
pub const FORMAT_STORAGE_V3: u32 = 20;

/// Returns the cell directory format version to write for a bucket gated at `storage` (doc-28).
pub const fn format_for_storage(storage: u32) -> u32 {
    if storage >= bucket_cell::layout::STORAGE_LOCAL_PUNCH_TAIL {
        FORMAT.current
    } else if storage >= bucket_cell::layout::STORAGE_DISK_KIND {
        FORMAT_STORAGE_V3
    } else {
        FORMAT_STORAGE_V2
    }
}

/// A routed bucket's gate takes precedence. Look up the host only if needed.
pub(crate) fn storage_for<'a>(
    host: impl FnOnce() -> Option<&'a std::sync::Arc<crate::Host>>,
    bucket_storage: Option<u32>,
) -> u32 {
    bucket_storage
        .or_else(|| host().map(|h| h.bucket().ratchet().storage()))
        .unwrap_or(formats::gates::CURRENT_STORAGE)
}

/// Returns the storage ratchet version governing `dir` (defaulting to `CURRENT_STORAGE` for
/// unkept local-only test directories with no host bucket).
pub(crate) fn storage_for_dir<D: Dir>(dir: &D) -> u32 {
    storage_for(|| dir.host(), None)
}

/// Returns the cell directory format version to write for `dir` based on its bucket's storage
/// ratchet.
pub(crate) fn format_for_dir<D: Dir>(dir: &D) -> u32 {
    format_for_storage(storage_for_dir(dir))
}

/// What a cell's description starts with, its version after it.
pub const DESCRIPTION_HEADER: &str = "cladefs cell directory ";

/// cladefs: the error of a cell whose description says a version this build doesn't read, or no
/// version of [`FORMAT`] at all, as a description before 18 doesn't: refused, as nothing reads it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a cell directory saying {found:?}: this build reads {DESCRIPTION_HEADER}{} to {}", FORMAT.oldest, FORMAT.current)]
pub struct Format {
    /// The description's first line.
    pub found: String,
}

/// The version a description's first line, `found`, says, if this build reads it.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn version_of(found: &str) -> Result<u32, Format> {
    let refused = || Format { found: found.to_owned() };
    let version = found.strip_prefix(DESCRIPTION_HEADER).ok_or_else(refused)?;
    // Digits alone: `u32::from_str` would take a sign too.
    if version.is_empty() || !version.bytes().all(|digit| digit.is_ascii_digit()) {
        return Err(refused());
    }
    let version = version.parse().map_err(|_| refused())?;
    FORMAT.check(version).map_err(|_| refused())
}

/// A cell, as its user sees it: the size of the blocks extents are read and written in, the most
/// bytes its extents may hold, and its cell, whose extents its user mints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Description {
    pub block_size: u32,
    pub capacity: u64,
    pub cell: CellId,
}

/// The cell's description, its `store` file: its format, block size, and cell; and cladefs: the
/// URL of the bucket its cell is kept in, which every cell in a host's directory names
/// (`create_host`, TASK-165.6), and a cell of memory's need not; the capacity its cell has
/// until a commit sets one, as a cell made for it, or taken into it, says none; and the fencing
/// token of its placement, if it was placed (TASK-39.7), which takes the cell,
/// and so its head (TASK-165.9, TASK-364); and whether that placement's takings are forced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CellFile {
    pub block_size: u32,
    pub cell: CellId,
    pub bucket: Option<String>,
    pub capacity: u64,
    pub token: Option<u64>,
    /// cladefs: the token of the placement whose takings of a replicated cell are forced, if one
    /// is (`PlaceCell`'s `force`, TASK-681): they go on with the members of the configuration its
    /// head names that answer, too few for a take, the commits only the others held lost. A later
    /// placement, of another token, is forced only if it is asked to be.
    pub forced: Option<u64>,
    /// cladefs: of a forced placement whose taking fenced fewer members than a take needs, the
    /// epoch of the last commit the bucket held then, past which commits told replicated may be
    /// lost (TASK-681): what the cell's status says while that placement holds it.
    pub forced_after: Option<u64>,
    /// cladefs: the epochs of the replicated cell's configurations it is its writer's copy of
    /// (TASK-683): of each, its write-ahead log holds what the writer synced and the bucket
    /// doesn't hold yet, all of it, or, empty, nothing the bucket doesn't. Its takes add theirs;
    /// a write-ahead log dropped clears them.
    pub writer_copies: Vec<u64>,
    /// cladefs: its cell's kind, if it is kept in a bucket (TASK-364, doc-20).
    pub kind: Option<Kind>,
    /// cladefs: the version of its cell it is at, if it is one: its cell's state at the
    /// version, which nothing writes, as a cell at a version (doc-18, TASK-476).
    pub version: Option<u64>,
    /// cladefs: whether its cell is ephemeral (doc-25, TASK-698.2): kept on this host's disk alone,
    /// never uploaded, its closed segments raw, recovered from its local checkpoint
    /// ([`crate::ephemeral`]).
    pub ephemeral: bool,
}

/// The keys a description may name: any other is refused, as a frozen format grows by a version,
/// never by a key an older build would pass over (doc-28).
const KEYS: [&str; 11] = [
    "block_size",
    "cell",
    "capacity",
    "bucket",
    "token",
    "forced",
    "forced_after",
    "writer_copies",
    "kind",
    "version",
    "ephemeral",
];

/// The fields of a description's lines of `key value`, after its first: each of [`KEYS`], once.
fn fields<'a>(lines: impl Iterator<Item = &'a str>) -> Result<HashMap<String, String>, Error> {
    let mut fields = HashMap::new();
    for line in lines {
        let (key, value) = line.split_once(' ').ok_or_else(|| anyhow!("bad line {line:?}"))?;
        ensure!(KEYS.contains(&key), "a key of no description: {key:?}");
        ensure!(fields.insert(key.to_owned(), value.to_owned()).is_none(), "{key} twice");
    }
    Ok(fields)
}

fn number(fields: &HashMap<String, String>, key: &str) -> Result<u64, Error> {
    let value = fields.get(key).ok_or_else(|| anyhow!("no {key}"))?;
    value.parse().with_context(|| format!("bad {key}"))
}

impl CellFile {
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        Self::parse_with_version(text).map(|(_, file)| file)
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub(crate) fn parse_with_version(text: &str) -> Result<(u32, Self), Error> {
        let mut lines = text.lines();
        let format = version_of(lines.next().unwrap_or_default())?;
        let fields = fields(lines)?;
        let token = fields.contains_key("token").then(|| number(&fields, "token")).transpose()?;
        let forced =
            fields.contains_key("forced").then(|| number(&fields, "forced")).transpose()?;
        let forced_after = (fields.contains_key("forced_after"))
            .then(|| number(&fields, "forced_after"))
            .transpose()?;
        let writer_copies = match fields.get("writer_copies") {
            None => Vec::new(),
            Some(epochs) => (epochs.split(' '))
                .map(|epoch| epoch.parse().with_context(|| format!("bad writer_copies {epochs:?}")))
                .collect::<Result<_, Error>>()?,
        };
        let version = (fields.get("version"))
            .map(|id| base32_id::parse_padded(id).ok_or_else(|| anyhow!("bad version {id:?}")))
            .transpose()?;
        let kind = (fields.get("kind"))
            .map(|kind| Kind::named(kind).ok_or_else(|| anyhow!("bad kind {kind:?}")))
            .transpose()?;
        ensure!(
            format >= 20 || kind != Some(Kind::Disk),
            "bad kind \"disk\" for cell directory version {format}"
        );
        let ephemeral = match fields.get("ephemeral").map(String::as_str) {
            None => false,
            Some("yes") => true,
            Some(value) => return Err(anyhow!("bad ephemeral {value:?}")),
        };
        Ok((
            format,
            Self {
                block_size: number(&fields, "block_size")?.try_into().context("bad block_size")?,
                cell: (fields.get("cell").ok_or_else(|| anyhow!("no cell"))?)
                    .parse()
                    .map_err(|err: String| anyhow!("bad cell: {err}"))?,
                bucket: fields.get("bucket").cloned(),
                capacity: number(&fields, "capacity")?,
                token,
                forced,
                forced_after,
                writer_copies,
                kind,
                version,
                ephemeral,
            },
        ))
    }

    /// Formats `self` for a bucket gated at `storage` (doc-28): writes v20 when `storage >= 3`,
    /// or v19 when `storage < 3` (refusing `Kind::Disk` with `bucket_cell::Error::FormatGated`).
    pub(crate) fn text_for_storage(&self, storage: u32) -> Result<String, Error> {
        if storage < bucket_cell::layout::STORAGE_DISK_KIND && self.kind == Some(Kind::Disk) {
            return Err(bucket_cell::Error::FormatGated {
                family: "storage",
                needed: bucket_cell::layout::STORAGE_DISK_KIND,
                gated: storage,
            }
            .into());
        }
        Ok(self.text_as(format_for_storage(storage)))
    }

    #[cfg(test)]
    pub(crate) fn text(&self) -> String {
        self.text_as(FORMAT.current)
    }

    fn text_as(&self, format: u32) -> String {
        let Self {
            block_size,
            cell,
            bucket,
            capacity,
            token,
            forced,
            forced_after,
            writer_copies,
            kind,
            version,
            ephemeral,
        } = self;
        let mut text =
            format!("{DESCRIPTION_HEADER}{format}\nblock_size {block_size}\ncell {cell}\n");
        text += &format!("capacity {capacity}\n");
        if let Some(url) = bucket {
            text += &format!("bucket {url}\n");
        }
        if let Some(token) = token {
            text += &format!("token {token}\n");
        }
        if let Some(forced) = forced {
            text += &format!("forced {forced}\n");
        }
        if let Some(after) = forced_after {
            text += &format!("forced_after {after}\n");
        }
        if !writer_copies.is_empty() {
            let epochs: Vec<_> = writer_copies.iter().map(u64::to_string).collect();
            text += &format!("writer_copies {}\n", epochs.join(" "));
        }
        if let Some(kind) = kind {
            text += &format!("kind {}\n", kind.name());
        }
        if let Some(id) = version {
            text += &format!("version {}\n", Padded(*id));
        }
        if *ephemeral {
            text += "ephemeral yes\n";
        }
        text
    }
}

/// The description's file.
pub const DESCRIPTION: &str = "store";
/// The directory of segments, a directory for each cell's.
pub(crate) const SEGMENTS: &str = "segments";
/// The directory of extents stored on their own, a directory for each cell's.
pub(crate) const EXTENTS: &str = "extents";
/// cladefs: the directory of the open segments' logs, a directory for each cell's: the commits each
/// holds, appended and synced by the flushes that make them durable (TASK-165.9).
pub(crate) const LOGS: &str = "logs";
/// cladefs: an ephemeral cell's local checkpoint: its state as of the last segment it covers
/// ([`crate::ephemeral::LocalCheckpoint`], TASK-698.2).
pub const LOCAL_CHECKPOINT: &str = "local-checkpoint";
/// Cell-directory v21 (`storage >= 9`, board 17310): authenticated record of dead extents punched
/// via `FALLOC_FL_PUNCH_HOLE` out of closed un-uploaded `Encryption::Sectors` segments, together
/// with the minimum commit boundary `punched_through_commit` that coalesced upload must cover
/// atomically before releasing those segments.
pub const LOCAL_PUNCH: &str = "local-punch";
/// Shared upper bound on the encoded byte size of `<cell_dir>/local-punch`, enforced identically
/// by both the writer and crash recovery so a long overwrite backlog can never produce a journal
/// that recovery refuses to open.
pub const MAX_LOCAL_PUNCH_BYTES: usize = 16 << 20;

/// Authenticated cell-directory v21 (`storage >= 9`, board 17310) record of dead extents whose
/// sectors were punched via `FALLOC_FL_PUNCH_HOLE` in closed un-uploaded local segments prior to
/// coalesced upload.
#[derive(
    Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint,
)]
pub struct LocalPunchTail {
    /// Highest durably synced local commit that freed one or more extents in `punched_extents`.
    /// Any coalesced upload group covering a segment with punched extents must include at least
    /// through this commit (and never crosses a `MakeVersion` cut).
    pub punched_through_commit: u64,
    /// Extents sealed in closed un-uploaded segments and freed at or before
    /// `punched_through_commit` whose 4 KiB-aligned sectors have been (or are being) punched.
    pub punched_extents: BTreeSet<ExtentId>,
}

impl LocalPunchTail {
    /// Encodes `self` as a v21 cell-directory record with a trailing CRC32C checksum, gated on
    /// `storage >= STORAGE_LOCAL_PUNCH_TAIL` (9).
    pub fn encode_for_storage(&self, storage: u32) -> Result<Vec<u8>, Error> {
        if storage < bucket_cell::layout::STORAGE_LOCAL_PUNCH_TAIL {
            return Err(bucket_cell::Error::FormatGated {
                family: "storage",
                needed: bucket_cell::layout::STORAGE_LOCAL_PUNCH_TAIL,
                gated: storage,
            }
            .into());
        }
        ensure!(
            self.punched_extents.is_empty() || self.punched_through_commit > 0,
            "local-punch tail has punched extents with punched_through_commit == 0"
        );
        let mut bytes = versioned_as(self, FORMAT.current);
        let crc = extent_frame::crc(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        Ok(bytes)
    }

    /// Decodes and validates a v21 `local-punch` file, refusing versions below 21, bad CRCs,
    /// trailing bytes, or illegal field combinations (`punched_through_commit == 0` with non-empty
    /// `punched_extents`).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        use bincode::Options as _;
        let payload_len =
            bytes.len().checked_sub(4).ok_or_else(|| anyhow!("local-punch truncated"))?;
        let (payload, crc_slice) =
            bytes.split_at_checked(payload_len).ok_or_else(|| anyhow!("local-punch truncated"))?;
        let crc_bytes: [u8; 4] = crc_slice.try_into()?;
        let expected_crc = u32::from_le_bytes(crc_bytes);
        let actual_crc = extent_frame::crc(payload);
        ensure!(
            actual_crc == expected_crc,
            "local-punch crc mismatch: expected {expected_crc:#x}, got {actual_crc:#x}"
        );
        read_versioned_with(payload, |version, record| {
            ensure!(
                version >= 21,
                "local-punch requires cell directory version >= 21, got {version}"
            );
            let options =
                bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
            let parsed: Self = options.deserialize(record)?;
            ensure!(
                parsed.punched_extents.is_empty() || parsed.punched_through_commit > 0,
                "local-punch illegal combination: non-empty punched_extents with \
                 punched_through_commit == 0"
            );
            Ok(parsed)
        })
    }
}

/// The directory of open segments' files, raw, a directory for each cell's.
pub(crate) const OPEN_SEGMENTS: &str = "open-segments";
/// The directory of the files of open extents stored on their own, raw, a directory for each
/// cell's.
pub(crate) const OPEN_EXTENTS: &str = "open-extents";

/// The directory of `cell`'s files of `kind` (`SEGMENTS`, `EXTENTS`, `LOGS`, ...).
pub(crate) fn cell_dir(kind: &'static str, cell: u64) -> String {
    format!("{kind}/{}", Padded(cell))
}

/// The path of file `number` of `cell`'s of `kind`: a segment's, a log's, an extent's.
pub(crate) fn numbered_path(kind: &'static str, cell: u64, number: u64) -> String {
    format!("{}/{}", cell_dir(kind, cell), Padded(number))
}

/// A segment: the cell that wrote it, and its number among the cell's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) struct SegmentId {
    pub cell: u64,
    pub number: u64,
}

/// The path of a segment.
pub(crate) fn segment_path(segment: SegmentId) -> String {
    numbered_path(SEGMENTS, segment.cell, segment.number)
}

/// The path of the raw file of a segment while it is open.
pub(crate) fn open_segment_path(segment: SegmentId) -> String {
    numbered_path(OPEN_SEGMENTS, segment.cell, segment.number)
}

/// The path of the raw file of `extent`, stored on its own, for a specific `opening` while it is
/// open: opening-qualified so a deferred unlink of a freed opening never collides with a later
/// reopening of the same `ExtentId` (board 15270, review 273 #1514).
pub(crate) fn open_extent_path(extent: ExtentId, opening: u64) -> String {
    format!("{}/{}-{opening:x}", cell_dir(OPEN_EXTENTS, extent.cell), Padded(extent.sequence))
}

/// The path of the file of `extent`, stored on its own, in its cell's directory.
pub(crate) fn extent_path(extent: ExtentId) -> String {
    numbered_path(EXTENTS, extent.cell, extent.sequence)
}

/// cladefs: the path of the log of the commits of a segment, while it is open (TASK-165.9).
pub(crate) fn log_path(segment: SegmentId) -> String {
    numbered_path(LOGS, segment.cell, segment.number)
}

/// The number in a file's name: a segment's, a log's, an extent's sequence number, or a cell's
/// directory's.
pub(crate) fn parse_number(name: &str) -> Option<u64> {
    base32_id::parse_padded(name)
}

/// cladefs: the prefix of the names of spare logs, in a cell's directory of logs: logs of segments
/// gone, kept to be the logs of segments to come (`segments::Segments::recycle`, TASK-301).
pub(crate) const SPARE: &str = "spare-";

/// cladefs: the path of the spare log that was the log of `segment`.
pub(crate) fn spare_path(segment: SegmentId) -> String {
    format!("{}/{SPARE}{}", cell_dir(LOGS, segment.cell), Padded(segment.number))
}

/// cladefs: the prefix of the names of segments' framed files being made durable, in a cell's
/// directory of segments: renamed to theirs once their raw files' and logs' entries are durable
/// (`segments::make_durable`, TASK-310), so that no framed file's entry is durable before those;
/// an opening removes any left.
pub(crate) const FRAMING: &str = "framing-";

/// cladefs: the path of `segment`'s framed file being made durable ([`FRAMING`]).
pub(crate) fn framing_path(segment: SegmentId) -> String {
    format!("{}/{FRAMING}{}", cell_dir(SEGMENTS, segment.cell), Padded(segment.number))
}

/// The numbers of the files in `path`, in order; cladefs: but spare logs, which hold none, and
/// framed files being made durable ([`FRAMING`]).
pub(crate) fn list_numbers<D: Dir>(dir: &D, path: &str) -> Result<Vec<u64>, Error> {
    let mut numbers = Vec::new();
    let named = |name: &String| !name.starts_with(SPARE) && !name.starts_with(FRAMING);
    for name in dir.list(path)?.into_iter().filter(named) {
        numbers.push(parse_number(&name).ok_or_else(|| anyhow!("{path}/{name} is no file"))?);
    }
    numbers.sort_unstable();
    Ok(numbers)
}

/// The directories of a cell's files, each a directory for each cell's.
pub(crate) const KINDS: [&str; 5] = [SEGMENTS, EXTENTS, LOGS, OPEN_SEGMENTS, OPEN_EXTENTS];

/// Creates the directories of segments, extents, logs and open files, and `cell`'s in each, where
/// there are none: durable at the next sync of anything on their disk ([`make_dir`]).
pub(crate) fn create_cell_dirs<D: Dir>(dir: &D, cell: u64) -> Result<(), Error> {
    for kind in KINDS {
        make_dir(dir, kind)?;
        make_dir(dir, &cell_dir(kind, cell))?;
    }
    Ok(())
}

/// cladefs: makes the directory at `path` in `dir`, unless it is there: durable at the next sync
/// of anything on its disk, which commits its file system's journal, and lost at a crash before,
/// with all under it (board 5748), as ext4 and XFS have it.
pub(crate) fn make_dir<D: Dir>(dir: &D, path: &str) -> Result<(), Error> {
    match dir.create_dir(path) {
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        made => made.with_context(|| format!("creating {path}")),
    }
}

/// `len` bytes of an extent's data, from `extent_offset` in the extent, at `offset` in segment
/// `segment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Piece {
    pub segment: SegmentId,
    pub offset: u64,
    pub extent_offset: u64,
    pub len: u64,
}

impl Piece {
    /// cladefs: this piece and `other` as one, if they are one run: one right after the other in
    /// the extent, and so in the segment, whichever comes first.
    fn joined(&self, other: &Piece) -> Option<Piece> {
        let (first, second) =
            if self.extent_offset < other.extent_offset { (self, other) } else { (other, self) };
        let run = first.segment == second.segment
            && first.extent_offset + first.len == second.extent_offset
            && first.offset + first.len == second.offset;
        run.then(|| Piece { len: first.len + second.len, ..*first })
    }
}

/// Adds `piece`, written last, to `pieces`, an extent's, joined to the last while they are one run:
/// they hold none of each other's bytes, so that which is painted over which does not matter.
/// cladefs: an extent written in runs one after another in a segment, as the guest's device splits
/// a write larger than its most I/O, is so one piece, which its commit seals where it is, rather
/// than reading it back and writing it again (TASK-92.1).
pub(crate) fn add_piece(pieces: &mut Vec<Piece>, mut piece: Piece) {
    while let Some(joined) = pieces.last().and_then(|last| last.joined(&piece)) {
        pieces.pop();
        piece = joined;
    }
    pieces.push(piece);
}

/// Where an extent's data is: pieces in segments, the later of overlapping pieces holding the data
/// written last, or a file of its own; or, cladefs, in the bucket, at its location there, which the
/// cell's user reads it from (TASK-165.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Data {
    Pieces(Vec<Piece>),
    Own,
    Bucket(Location),
}

/// An extent: its length, the end of its furthest write, and where its data is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Extent {
    pub len: u64,
    pub data: Data,
}

/// A file of extents' data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FileKey {
    Segment(SegmentId),
    Own(ExtentId),
}

/// The files `extents`' data is in: of a cell's, those of its own layer
/// ([`Extents::own`](crate::extents::Extents::own)), the bucket's in the bucket.
pub(crate) fn files_of<'a>(
    extents: impl IntoIterator<Item = (&'a ExtentId, &'a Extent)>,
) -> BTreeSet<FileKey> {
    let mut files = BTreeSet::new();
    for (extent, entry) in extents {
        match &entry.data {
            Data::Pieces(pieces) => {
                files.extend(pieces.iter().map(|piece| FileKey::Segment(piece.segment)));
            }
            Data::Own => {
                files.insert(FileKey::Own(*extent));
            }
            Data::Bucket(_) => {}
        }
    }
    files
}

/// A change a commit makes to the cell, which the next commit records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// A piece of the extent's data was written to a segment.
    Write { extent: ExtentId, piece: Piece },
    /// The extent's own file was written, which it holds `len` bytes of now.
    WriteOwn { extent: ExtentId, len: u64 },
    /// The extent was freed.
    Free(ExtentId),
    /// The extent's data was copied to the pieces, which replace its others: sealing it in one
    /// run.
    Move { extent: ExtentId, pieces: Vec<Piece> },
    /// The extent's data was copied to its own file, sealing it at its length.
    MoveOwn { extent: ExtentId },
}

/// cladefs: of `changes`, an epoch's, the extents it freed that a commit held: but those written in
/// it, open, which their frees let go of before any commit held them (TASK-79.1). Those of them
/// that are the cell's own it spends, as the cell spends them as it frees them (TASK-79.6);
/// and a footer frees them alone, so that what its readers spend of it, all its frees, is that
/// too (TASK-160.15).
pub(crate) fn held_frees(changes: &[Change]) -> HashSet<ExtentId> {
    let (mut written, mut freed) = (HashSet::new(), HashSet::new());
    for change in changes {
        match change {
            Change::Write { extent, .. } | Change::WriteOwn { extent, .. } => {
                written.insert(*extent);
            }
            Change::Free(extent) if !written.contains(extent) => {
                freed.insert(*extent);
            }
            _ => {}
        }
    }
    freed
}

/// Where an extent's data is, as a cell's user sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// One run in a segment of a cell's, at an offset: the extent is sealed.
    Run { cell: u64, number: u64, offset: u64 },
    /// Its own file.
    Own,
    /// cladefs: in the bucket, at its location there.
    Bucket(Location),
    /// Pieces, as it was written: the extent is open.
    Pieces,
}

/// A record's header: its payload's length, and its hash.
const HEADER: usize = 4 + 8;

/// The seed of records' hashes.
const SEED: u64 = 0x6678_6461_7832_0001;

fn hash(payload: &[u8]) -> u64 {
    rapidhash::rapidhash_seeded(payload, SEED ^ payload.len() as u64)
}

/// cladefs: `record` as a file of a cell directory holds it: the version it is of (`format`),
/// then its bincode (doc-28): what [`read_versioned`] reads.
pub(crate) fn versioned_as<R: Serialize>(record: &R, format: u32) -> Vec<u8> {
    let mut bytes = format.to_le_bytes().to_vec();
    bincode::serialize_into(&mut bytes, record).expect("records serialize");
    bytes
}

/// cladefs: `record` tagged with [`FORMAT`]'s current version (tests only: production callers
/// must use [`versioned_as`] with the directory's storage-gated format, doc-28).
#[cfg(test)]
pub(crate) fn versioned<R: Serialize>(record: &R) -> Vec<u8> {
    versioned_as(record, FORMAT.current)
}

/// cladefs: the record `bytes` hold, as [`versioned`] wrote it: refused if its version is one this
/// build doesn't read, or if it doesn't decode, as that version's, whole, with no bytes past it.
/// What says the version is read first, whatever follows, so that a record of another version is
/// named, never taken for one torn.
pub(crate) fn read_versioned<R: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<R, Error> {
    use bincode::Options as _;
    read_versioned_with(bytes, |_, record| {
        let options = bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
        Ok(options.deserialize(record)?)
    })
}

/// cladefs: as [`read_versioned`], handing the checked cell-directory version and trailing bincode
/// payload to `decode` for types whose schema changed across frozen versions (doc-28).
pub(crate) fn read_versioned_with<R>(
    bytes: &[u8],
    decode: impl FnOnce(u32, &[u8]) -> Result<R, Error>,
) -> Result<R, Error> {
    let (version, record) = bytes.split_first_chunk::<4>().ok_or_else(|| anyhow!("no version"))?;
    let version = FORMAT.check(u32::from_le_bytes(*version))?;
    decode(version, record)
}

/// `record`, as a log holds it: its header, then its payload.
#[cfg(test)]
pub(crate) fn encode<R: Serialize>(record: &R) -> Vec<u8> {
    encode_salted(record, 0)
}

/// cladefs: `record`, encoded as [`encode`] does, its hash salted with `salt`: what reads it with
/// another salt finds torn, as a log reused finds what it held before (TASK-301).
#[cfg(test)]
pub(crate) fn encode_salted<R: Serialize>(record: &R, salt: u64) -> Vec<u8> {
    frame_salted(&bincode::serialize(record).expect("records serialize"), salt)
}

/// cladefs: `payload`, a record's, as a log holds it, its hash salted with `salt`: its header, then
/// it ([`encode_salted`]).
pub(crate) fn frame_salted(payload: &[u8], salt: u64) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("a record is under 4 GiB");
    let mut bytes = Vec::with_capacity(HEADER + payload.len());
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(&(hash(payload) ^ salt).to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// The records at the start of `bytes` that are whole and intact, and how many bytes they take.
#[cfg(test)]
pub(crate) fn decode<R: serde::de::DeserializeOwned>(bytes: &[u8]) -> (Vec<R>, usize) {
    use bincode::Options as _;
    let options = bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
    // Not whole: the records before it are, as a log a crash cut short holds.
    decode_with(bytes, 0, |_, payload| options.deserialize(payload).ok())
}

/// cladefs: the records at the start of `bytes` that are whole and intact, their hashes salted with
/// `salt` ([`encode_salted`]), each payload's as `parse` reads it, given where in `bytes` its
/// record starts, and how many bytes they take.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn decode_with<R>(
    bytes: &[u8],
    salt: u64,
    parse: impl Fn(usize, &[u8]) -> Option<R>,
) -> (Vec<R>, usize) {
    let mut records = Vec::new();
    let mut at = 0usize;
    while let Some(header_end) = at.checked_add(HEADER)
        && let Some(header) = bytes.get(at..header_end)
    {
        let Some((len_bytes, rest)) = header.split_first_chunk::<4>() else { break };
        let Some((expected_bytes, _)) = rest.split_first_chunk::<8>() else { break };
        let len = u32::from_le_bytes(*len_bytes) as usize;
        let expected = u64::from_le_bytes(*expected_bytes);
        let Some(payload_end) = header_end.checked_add(len) else { break };
        let Some(payload) = bytes.get(header_end..payload_end) else { break };
        if len == 0 || hash(payload) ^ salt != expected {
            break;
        }
        let Some(record) = parse(at, payload) else { break };
        records.push(record);
        at = payload_end;
    }
    (records, at)
}
