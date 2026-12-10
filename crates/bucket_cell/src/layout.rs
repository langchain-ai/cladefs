// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Where cells keep what, in a bucket, and what the objects hold (doc-7, Layout).
//!
//! Numbers in keys are fixed-width base 32 ([`Padded`]), so keys list in numeric order. Objects are
//! read from a bucket, by ranged reads, as [`crate::object`] reads them.

use base32_id::Padded;
use bincode::Options as _;
use extent_device::ExtentId;
use formats::TypeFingerprint;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use extent_frame::segment::{
    CellId, Chain, Contents, Continued, Footer, Location, NewVersion, epoch_of, tag, writer_of,
};

/// cladefs: a fork's child: its cell, and its owner, which every record of the child names,
/// whoever writes it (TASK-79.82, TASK-153.9).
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
pub struct Child {
    pub cell: CellId,
    pub owner: u64,
}

/// cladefs: the format of a cell's objects, which its record says first
/// ([`Record::format`](crate::record::Record::format)): a reader refuses a cell of any other, newer
/// or older, naming it, and reads none of it (doc-11, rule 1; TASK-141.2). 2: a footer holds its
/// segment's [`Contents`], with the capacity its commits set, and a checkpoint the cell's capacity
/// (TASK-165.3); nothing reads 1's, as nothing keeps any (AGENTS.md). 3: a commit may span
/// segments, a footer naming the runs in its data of the commit it goes on with
/// (`Contents::continued`, TASK-92.41); nothing reads 2's. 4: a checkpoint names the cell's fences,
/// which the collector keeps ([`State::fences`](crate::recovery::State::fences), TASK-371); nothing
/// reads 3's. 5: a cell's objects are under its tenant's cell's prefix, and footers, forks and
/// origins name cells with their cells ([`CellId`], TASK-364); nothing reads 4's. 6: a checkpoint's
/// fences count the cell's strays (TASK-383); nothing reads 5's, whose fences lack them. 7: a
/// checkpoint names the cell's strays apart from its fences, each void or late
/// ([`Stray`](crate::recovery::Stray), TASK-388); nothing reads 6's. 8: a version's record says
/// whether other tenants may fork it ([`Record::shared`](crate::record::Record::shared),
/// TASK-395.7); nothing reads 7's. 9: everything a cell's collection reads is under the cell's
/// prefix: its objects' moves, its collector's lease and marks ([`collector_lease`];
/// marks went, board 10545), and the references of forks of its cells ([`reference`]), so that a pass of the
/// collector lists the cell alone (TASK-395.2); nothing reads 8's, whose moves and collector's
/// lease were at the bucket's root. 10: a cell's object keeps its KEKs, wrapped by its tenant's in
/// a KMS, and a record its cell's DEKs, wrapped by its cell's ([`crate::keys`], doc-16,
/// TASK-411.3); objects are framed in extent_frame's FORMAT 2, encrypted under their cell's DEK
/// (none in the clear since TASK-411.28, which changed no format), own extents' footers naming
/// their extents, and moves' the object they are the moves of; nothing reads 9's. 11: a key is
/// written once (TASK-407): segments' and checkpoints' keys name their writers' epochs, a cell's
/// head ([`head`], [`Head`]) names the segments it holds and its newest checkpoint, replacing its
/// lease, and footers name no segment they follow; nothing reads 10's. 12: a fork of a version,
/// made, says so ([`Made::Clone`](crate::record::Made::Clone)), so that the collector removes a
/// dead cell of given roots and clones whole (TASK-455); nothing reads 11's. 13: a fork of a
/// version says whether another than its host resumed it ([`Head::resumed`]), whose clone's
/// reference is retired marked (TASK-455's review); nothing reads 12's. 14: a cell's head names its
/// versions, and a footer those made at its end ([`Head::versions`], [`NewVersion`]; doc-18,
/// TASK-476); a fork being made says whether it is of a version or a version; nothing reads 13's.
/// 15: every number in a key is in base 32 ([`Padded`], TASK-504), as a [`CellId`] is displayed in
/// its records; nothing reads 14's, whose keys were in hexadecimal. 16: a cell has one kind
/// (doc-20, TASK-508.1): its object names its one cell and kind, not a map of cells, and a version
/// names no cut of several cells; nothing reads 15's. 17: forks are of versions alone: a record
/// names no version, nor a version it is being forked from (TASK-508.2); nothing reads 16's. 18: no
/// writable forks: a record is its kind, not flags, and a footer names no forks (TASK-508.3);
/// nothing reads 17's. 19: a cell's head is its one swapped object, holding what its record and its
/// cell's object held (TASK-515); nothing reads 18's. 20: a bucket has a number, in its identity
/// object ([`IDENTITY`]), which the high bits of every cell ID it gives carry ([`crate::identity`],
/// doc-23, TASK-633.9); nothing reads 19's. 21: a cell's head says whether it is replicated, and
/// names its active configuration ([`Head::replication`], doc-21, TASK-537.3.1); nothing reads
/// 20's. 22: a version forked into another bucket is mirrored there (doc-23, Mirrors; TASK-633.8):
/// its pin, a reference of the mirror's own ([`pin`]), and its marker ([`mirror`]), under the
/// parent's prefix in that bucket; nothing reads 21's. 23: a cell's head is in its bucket's count
/// of objects, its slots, each written in turn (TASK-691), as GCS takes
/// about one write a second of an object, and a bucket's identity holds its settings;
/// nothing reads 22's, whose head was one object. 24: a version's
/// read evidence, what forks of it read of it as they opened, each tenant's under the version's
/// cell's prefix ([`evidence`], [`crate::evidence`], TASK-702.2); nothing reads 23's. 25: an origin
/// and a version name the epoch of their segment, whose checkpoint is read by its key, with no read
/// of its cell's head (board 6017); nothing reads 24's. 26: a checkpoint keeps the length of the
/// data of each of its cell's own segments its extents are in ([`crate::State::lengths`], doc-27),
/// which its writer measures their density against; nothing reads 25's. 27: an ephemeral cell's
/// index entry is kept, and routed, in its reference's bucket, which its key names, beside its
/// host's incarnation's tombstone ([`ephemeral_index`], [`decommissioned`], boards 8517, 8519);
/// nothing reads 26's, whose entries were by incarnation alone, in the bucket of the daemon that
/// wrote them, which no decommissioning would find. 28: the collector compacts nothing, its writers
/// relocating out of their sparse segments (doc-27 step 2): no moves; nothing reads 27's. 29: a
/// cell's head is one object, swapped in place (doc-27 step 4): no slots, no marks, and a bucket's
/// identity holds no settings; a cell holding the head slots of 28's is refused ([`Kind::Former`]);
/// nothing reads 28's. 30: its
/// framed objects are extent frames of version 3, their version a number (board 10040); nothing
/// reads 29's, whose frames were of 2.
/// 31, frozen (doc-28, board 10038): every bucket object kind says its version (segment footers,
/// own-extent footers, checkpoint tables/states/appendices, objectid blocks, read evidence, heads,
/// collector leases, identity, registry, references, retired marks and mirrors), readers check by
/// range ([`formats::Format::check`]) and refuse trailing bytes, and bucket numbers in keys
/// ([`ephemeral_hosts`], [`hold`]) are fixed-width base 32 ([`Padded`]). Every later build reads
/// every version from 31 on.
/// 32: `Fsync::Local` removed from `Head`'s replication wish (`Ordered` and `Replicated` alone);
/// version 31 heads carrying `v31::Fsync::Local` decode as [`Fsync::Ordered`] with a warning.
/// 33 (board 11699): per-run write-once mirror pin (`refs/<at>/mirror-pins/<run>`) and hold
/// (`refs/<at>/mirror-holds/<B>/<run>`) keys added under `/`-terminated prefixes so `releasesOwn`
/// holds by key disjointness under plain unconditional `DELETE` (deleting `Bucket::delete_if`)
/// without colliding with legacy files on `file://` buckets; legacy v31/v32 single-key pins
/// (`refs/<at>/mirror`) and holds (`refs/<at>/mirror.<B>`) still decode as [`Kind::Pin`] and
/// [`Kind::Hold`] and are cleaned up by the collector.
/// 34 (board 9498): [`Mirror`] carries [`MirrorState`] (`Copying { owner }` or `Marked`) so a
/// mirror claims `mirrors/<at>` in `Copying` before copying and transitions it conditionally
/// (`PutMode::Update`) to `Marked`, preventing a late marker write from marking a collected or
/// taken-over copy; v31..=v33 markers decode as [`MirrorState::Marked`].
/// 35: Fast WAL commit mode (doc-29): [`Fsync::FastWal`], [`Head::fast_wal`] ([`FastWal`],
/// [`ActiveWal`]), and per-epoch fast WAL keys ([`wal`], [`Kind::Wal`]); version 32, 33, and 34
/// heads decode with `fast_wal: None`.
/// 36 (board 15005, review 236): [`Head::promoting`] (`Option<u64>`) records the preparing host's
/// incarnation on an unpromoted ephemeral-promotion head so remote takes are fenced without
/// overloading `token == u64::MAX`, cross-host decommissioning cannot end another host's active
/// promotion, and the collector reaps stranded prepared heads (forks and standalone cells alike)
/// once that incarnation is decommissioned; version 31..=35 heads decode with `promoting: None`.
/// 37: [`crate::cell::Kind::Disk`] distinguishes `VIRTIO_EXTENT_F_DISK` block-device cells from
/// Fxfs cells; version 31..=36 heads decode through frozen `KindV1` (rejecting `Kind::Disk`).
/// 38: [`ActiveWal::shared`] records host-shared multi-cell fast WAL stream coordinates
/// (`hosts/<incarnation>/wal/<stream_epoch>/<segment>`, `fast wal` v2) ungated at `storage` v5;
/// version 35..=37 heads decode through frozen `v37::FastWal` (`shared: None`).
/// 39 (doc-33, board 16319), ungated at `storage` v6 ([`STORAGE_EPOCH_STATES`]): the head object is
/// the cell's taking record ([`Record`]), which only a take's claim, a deletion, a shred, a key
/// rotation and a promotion's cutover write; a writer's progress is its per-epoch states
/// ([`EpochState`], [`state`]), each written once, and its commits are acknowledged by a GET of the
/// record ([`crate::states`]). Version 31..=38 heads decode through frozen [`v38::Head`] and read as
/// a record whose progress is the head's own ([`Head::opened_epoch`]).
/// 40 (board 16717), ungated at `storage` v7 ([`STORAGE_WAL`]): [`Fsync::Wal`] (POSIX WAL, local
/// NVMe or attached zonal block storage) and [`Record::wal`] (`Option<[u8; 16]>` RFC 9562 UUIDv7
/// naming the WAL volume holding un-uploaded commits for this cell); version 39 records decode
/// through frozen [`v39::Record`] (`wal: None`).
/// 41 (board 16957), ungated at `storage` v8 ([`STORAGE_READER_PINS`]): [`Kind::ReaderPin`]
/// (`<C>refs/<at>/reader-pins/<run>`), expiring per-reader GC pins that keep a read-only open's
/// snapshot alive in the bucket without modifying the cell's head.
pub const FORMAT: formats::Format = formats::Format::new("bucket layout", 31, 41);

/// Bucket `storage` ratchet version that ungates `bucket layout` v36 ([`Head::promoting`]).
pub const STORAGE_PROMOTING_HEAD: u32 = 2;

/// Bucket `storage` ratchet version that ungates `bucket layout` v37 ([`crate::cell::Kind::Disk`]).
pub const STORAGE_DISK_KIND: u32 = 3;

/// Bucket `storage` ratchet version that ungates `block device` v3 (root-indexed delta journal).
pub const STORAGE_BLOCK_DEVICE_JOURNAL: u32 = 4;

/// Bucket `storage` ratchet version that ungates `bucket layout` v38 ([`ActiveWal::shared`]) and
/// `fast wal` v2 (host-shared multi-cell fast WAL streams).
pub const STORAGE_SHARED_FAST_WAL: u32 = 5;

/// Bucket `storage` ratchet version that ungates `bucket layout` v39: the taking [`Record`], the
/// per-epoch [`EpochState`]s, and acknowledgements by a GET of the record (doc-33, board 16319).
pub const STORAGE_EPOCH_STATES: u32 = 6;

/// Bucket `storage` ratchet version that ungates `bucket layout` v40 ([`Fsync::Wal`] and
/// [`Record::wal`] UUIDv7) and `local wal` v1 (board 16717).
pub const STORAGE_WAL: u32 = 7;

/// Bucket `storage` ratchet version that ungates `bucket layout` v41 ([`Kind::ReaderPin`]
/// expiring GC pins for read-only opens, board 16957).
pub const STORAGE_READER_PINS: u32 = 8;

/// Minimum `storage` ratchet version required to decode a cell's persisted `root` bytes.
///
/// Block-device roots begin with `"CLADEBLK"` followed by a little-endian `u32` format version;
/// v3+ roots carry the delta journal ungated at [`STORAGE_BLOCK_DEVICE_JOURNAL`]. Older
/// block-device roots and non-block-device roots require no higher storage gate.
pub fn root_required_storage(root: Option<&[u8]>) -> u32 {
    const BLOCK_MAGIC: &[u8; 8] = b"CLADEBLK";
    const BLOCK_V3: u32 = 3;
    let Some(bytes) = root else {
        return formats::gates::OLDEST_STORAGE;
    };
    if bytes.len() >= 12 && &bytes[..8] == BLOCK_MAGIC {
        let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version >= BLOCK_V3 {
            return STORAGE_BLOCK_DEVICE_JOURNAL;
        }
    }
    formats::gates::OLDEST_STORAGE
}

/// Bucket layout format written when a bucket's `storage` ratchet is still at version 1 (doc-28).
pub const FORMAT_STORAGE_V1: u32 = 35;

/// Bucket layout format written when a bucket's `storage` ratchet is still at version 2 (doc-28).
pub const FORMAT_STORAGE_V2: u32 = 36;

/// Bucket layout format written when a bucket's `storage` ratchet is at version 3 or 4 (doc-28).
pub const FORMAT_STORAGE_V3: u32 = 37;

/// Bucket layout format written when a bucket's `storage` ratchet is at version 5 (doc-28): heads
/// of [`v38::Head`], acknowledged by their swaps.
pub const FORMAT_STORAGE_V5: u32 = 38;

/// Bucket layout format written when a bucket's `storage` ratchet is at version 6 (doc-28): taking
/// records of [`v39::Record`] and per-epoch [`v39::EpochState`]s without [`Record::wal`].
pub const FORMAT_STORAGE_V6: u32 = 39;

/// Bucket layout format written when a bucket's `storage` ratchet is at version 7 (doc-28):
/// `Fsync::Wal` / `Record::wal`, without `Kind::ReaderPin`.
pub const FORMAT_STORAGE_V7: u32 = 40;

/// Returns the bucket layout format version to write for a bucket gated at `storage` (doc-28).
pub const fn format_for_storage(storage: u32) -> u32 {
    if storage >= STORAGE_READER_PINS {
        FORMAT.current
    } else if storage >= STORAGE_WAL {
        FORMAT_STORAGE_V7
    } else if storage >= STORAGE_EPOCH_STATES {
        FORMAT_STORAGE_V6
    } else if storage >= STORAGE_SHARED_FAST_WAL {
        FORMAT_STORAGE_V5
    } else if storage >= STORAGE_DISK_KIND {
        FORMAT_STORAGE_V3
    } else if storage >= STORAGE_PROMOTING_HEAD {
        FORMAT_STORAGE_V2
    } else {
        FORMAT_STORAGE_V1
    }
}

/// Returns whether `uuid` carries RFC 9562 UUIDv7 version (`0x7`) and variant (`0b10`) bits.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub const fn is_valid_wal_uuid(uuid: [u8; 16]) -> bool {
    (uuid[6] >> 4) == 0x7 && (uuid[8] >> 6) == 0b10
}

/// Generates a fresh RFC 9562 UUIDv7 (`48-bit unix_ts_ms | 0x7 | 12-bit rand_a | 0b10 | 62-bit rand_b`)
/// identifying a POSIX WAL volume (board 16717).
#[cfg(feature = "full")]
pub fn new_wal_uuid_v7() -> [u8; 16] {
    #[cfg(madsim)]
    let (mut bytes, ts) = host_fs::sim_uuid_v7_source();
    #[cfg(not(madsim))]
    let (mut bytes, ts) = {
        let mut bytes = [0u8; 16];
        extent_keys::random::fill(&mut bytes);
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        (bytes, u64::try_from(ms).unwrap_or(u64::MAX))
    };
    let ts_be = ts.to_be_bytes();
    bytes[0..6].copy_from_slice(&ts_be[2..8]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

/// Formats a 16-byte WAL UUID in canonical lowercase RFC 9562 hyphenated form
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn format_wal_uuid(uuid: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (idx, &byte) in uuid.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

/// Parses a canonical 36-character RFC 9562 hyphenated UUIDv7 string (case-insensitive).
/// Returns `None` if malformed or if the version/variant bits are not UUIDv7.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn parse_wal_uuid(s: &str) -> Option<[u8; 16]> {
    let raw = s.as_bytes();
    if raw.len() != 36 {
        return None;
    }
    let hex_nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
            b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
            b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
            _ => None,
        }
    };
    let mut out = [0u8; 16];
    let mut pos: usize = 0;
    for (idx, slot) in out.iter_mut().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            if *raw.get(pos)? != b'-' {
                return None;
            }
            pos = pos.checked_add(1)?;
        }
        let hi = hex_nibble(*raw.get(pos)?)?;
        let next = pos.checked_add(1)?;
        let lo = hex_nibble(*raw.get(next)?)?;
        *slot = (hi << 4) | lo;
        pos = next.checked_add(1)?;
    }
    is_valid_wal_uuid(out).then_some(out)
}

/// cladefs: the prefix of every tenant's cells' objects: all the bucket's cells (TASK-364).
pub const TENANTS: &str = "tenants/";
/// cladefs: under a cell's prefix, the collector's own: its lease, and what else its passes over
/// the cell keep there; never a pass's candidate (TASK-395.2).
const GC: &str = "gc/";
const GC_LEASE: &str = "gc/lease";
/// Under a cell's prefix, in formats before 29, the slots of its head ([`Kind::Former`]).
const HEAD_SLOTS: &str = "head/";
/// cladefs: under a cell's prefix, the references of forks of its cells ([`reference`]).
const REFS: &str = "refs/";
/// cladefs: under a cell's prefix, the marks of the references retired or taken back ([`retired`]).
const RETIRED: &str = "retired/";
/// cladefs: under a cell's prefix in another bucket, the markers of its versions mirrored there
/// ([`mirror`], TASK-633.8).
const MIRRORS: &str = "mirrors/";
/// cladefs: the legacy v31/v32 name of a mirror's pin key and hold prefix ([`legacy_pin`]).
const PIN: &str = "mirror";
/// cladefs: v33 `/`-terminated prefix of per-run mirror pins under `refs/<at>/` ([`pins`]).
const MIRROR_PINS: &str = "mirror-pins/";
/// cladefs: v41 `/`-terminated prefix of per-reader expiring GC pins under `refs/<at>/`
/// ([`reader_pins`], board 16957).
const READER_PINS: &str = "reader-pins/";
/// cladefs: v33 `/`-terminated prefix of per-run mirror holds under `refs/<at>/` ([`holds`]).
const MIRROR_HOLDS: &str = "mirror-holds/";
/// cladefs: where an ephemeral cell's reference names its host's incarnation, before its child
/// ([`ephemeral_reference`], doc-25); and, at the bucket's root, the prefix of the index of those
/// references by bucket and incarnation ([`ephemeral_index`]) and of incarnations' tombstones
/// ([`decommissioned`]).
const EPHEMERAL: &str = "ephemeral";
/// cladefs: the last word of an incarnation's tombstone ([`decommissioned`], board 8519).
const DECOMMISSIONED: &str = "decommissioned";
/// cladefs: under a cell's prefix, the read evidence of its versions ([`evidence`], TASK-702.2).
const READS: &str = "reads/";
/// cladefs: under a cell's prefix, fast WAL segments in an appendable zonal bucket ([`wal`],
/// doc-29).
const WAL: &str = "wal/";
/// cladefs: under an epoch's path, its states ([`state`], doc-33).
pub const STATES: &str = "state/";
/// cladefs: under an epoch's path, its segments ([`Keys::segment`], doc-33).
pub const SEGMENTS: &str = "seg/";
/// cladefs: under an epoch's path, its checkpoints ([`Keys::checkpoint`], doc-33).
pub const CHECKPOINTS: &str = "ckpt/";
/// cladefs: under a cell's prefix in a zonal bucket, its zonal made record ([`made`], doc-33).
const MADE: &str = "made";
/// cladefs: under a format-39 cell's prefix, its epochs' paths ([`Paths`], doc-33).
const EPOCHS: &str = extent_frame::segment::EPOCHS;
/// cladefs: prefix of host-shared multi-cell fast WAL streams in an appendable zonal bucket
/// ([`shared_wal`], `storage` v5).
const HOSTS: &str = "hosts/";
/// cladefs: the prefix of the blocks of object IDs taken ([`objectid_block`]).
const OBJECTIDS: &str = "objectid/";
/// cladefs: the bucket's identity object: its format and its number, written once by its formatting
/// ([`crate::identity`], TASK-633.9). No cell's, and no candidate of any pass.
pub const IDENTITY: &str = "identity";
/// cladefs: the record of every bucket, the root bucket's own or a copy of it ([`crate::identity`],
/// TASK-633.9). No cell's, and no candidate of any pass.
pub const BUCKETS: &str = "buckets";
/// cladefs: the global control-plane event log and durable state in the root bucket
/// ([`crate::events`]): a single protobuf object polled via `If-None-Match` by extent daemons and
/// read by the collector. No cell's, and no candidate of any pass.
pub const EVENTS: &str = "events";
/// cladefs: the bucket's monotonic storage-version upgrade ratchet ([`crate::gates`], doc-28):
/// written at format time in each bucket (`identity::format`, `identity::add`) and advanced
/// monotonically by `cladefsctl ratchet`. No cell's, and no candidate of any pass.
pub const FORMATS: &str = "formats";

/// The epoch a key names: its writer's (rule `epoch_keys`); without the rule, none, every writer's
/// objects of one number at one key, as a test shows it needed.
fn keyed(epoch: u64) -> u64 {
    if crate::rules().epoch_keys { epoch } else { 0 }
}

/// cladefs: format 38's flat keys of a cell's objects (doc-7): every epoch's of a cell of 38, and
/// the epochs before [`Paths::from`] of a cell a take converted (doc-33, Keys). Read them through
/// [`Keys`], of the cell's paths, unless the cell is known to be of 38.
pub mod flat {
    use super::*;

    pub fn segments(cell: CellId) -> String {
        format!("{}segments/", cell.prefix())
    }

    /// Segment `segment` of `cell` by the writer of epoch `epoch`: `segment` counts from 0 without
    /// gaps, and a writer writes each of its numbers once, so that no key is written twice; the segment
    /// is the cell's once its head names it ([`Head`], TASK-407). The epoch first, as an extent's
    /// key has it: a writer's keys share all but their numbers, which a checkpoint's table, keeping
    /// keys front-coded, stores once.
    pub fn segment(cell: CellId, segment: u64, epoch: u64) -> String {
        format!("{}{}.{}", segments(cell), Padded(keyed(epoch)), Padded(segment))
    }

    pub fn extents(cell: CellId) -> String {
        format!("{}extents/", cell.prefix())
    }

    /// The object of an extent of `cell`'s stored on its own, uploaded by the writer of epoch `epoch`
    /// before its segment `segment`, which names it.
    pub fn extent(cell: CellId, epoch: u64, segment: u64, extent: ExtentId) -> String {
        extent_frame::segment::extent_key(cell, epoch, segment, extent)
    }

    pub fn checkpoints(cell: CellId) -> String {
        format!("{}checkpoints/", cell.prefix())
    }

    /// The checkpoint of `cell` as of its segment `segment`, by the writer of epoch `epoch`: the
    /// cell's newest once its head names it ([`Head::checkpoint`], TASK-407).
    pub fn checkpoint(cell: CellId, segment: u64, epoch: u64) -> String {
        format!("{}{}.{}", checkpoints(cell), Padded(keyed(epoch)), Padded(segment))
    }

    /// cladefs: the prefix of `cell`'s fast WAL objects in its appendable zonal bucket (doc-29).
    pub fn wal_prefix(cell: CellId) -> String {
        format!("{}{WAL}", cell.prefix())
    }

    /// cladefs: the prefix of `cell`'s fast WAL segments for writer epoch `epoch` (doc-29).
    pub fn wal_epoch_prefix(cell: CellId, epoch: u64) -> String {
        format!("{}{}/", wal_prefix(cell), Padded(epoch))
    }

    /// cladefs: fast WAL segment `segment` of `cell` for writer epoch `epoch` (doc-29):
    /// `tenants/<T>/cells/<C>/wal/<epoch>/<segment>`, created at byte offset 0 and appended to via
    /// offset-checked appends until rolled or fenced.
    pub fn wal(cell: CellId, epoch: u64, segment: u64) -> String {
        format!("{}{}", wal_epoch_prefix(cell, epoch), Padded(segment))
    }
}

/// The head of `cell` ([`Head`]): what made the cell, its keys, its writer's taking, the segments
/// it holds, its newest checkpoint and its versions, one object swapped in place with a condition
/// (TASK-407, TASK-515, doc-27).
pub fn head(cell: CellId) -> String {
    format!("{}head", cell.prefix())
}

/// cladefs: the path of the states of `cell`'s writer of epoch `epoch` ([`state`]):
/// `<C>e/<E>/state/`. A state is of an epoch of format 39, at or past [`Paths::from`], so always
/// under its epoch's path.
pub fn states_of(cell: CellId, epoch: u64) -> String {
    format!("{}{STATES}", Paths::epoch(cell, epoch))
}

/// cladefs: state `n` of `cell`'s writer of epoch `epoch` ([`EpochState`], doc-33):
/// `<C>e/<E>/state/<n>`, written once, by that writer alone, each built on the one before (`n`
/// from 0 up), never conditional on another object; it counts once a GET of the record after it
/// finds the record that writer's taking still ([`crate::states`]).
pub fn state(cell: CellId, epoch: u64, n: u64) -> String {
    format!("{}{}", states_of(cell, epoch), Padded(n))
}

pub use extent_frame::segment::Paths;

/// cladefs: how a writer frames a segment's objects: the format its bucket's gate writes (doc-28),
/// and its cell's paths, which key its extents stored on their own (doc-33, Keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Framing {
    pub format: u32,
    pub paths: Paths,
}

impl Framing {
    /// This build's format, of a cell made at the tests' storage gate ([`crate::testing::paths`]):
    /// what tests frame with unless their writer's framing says other
    /// ([`crate::Writer::framing`]).
    #[cfg(any(test, feature = "testing"))]
    pub fn current() -> Self {
        Self { format: FORMAT.current, paths: crate::testing::paths() }
    }

    /// Format `format`'s, of a cell of 38's flat keys: what tests of the formats before 39 frame
    /// with.
    #[cfg(any(test, feature = "testing"))]
    pub const fn flat(format: u32) -> Self {
        Self { format, paths: Paths::FLAT }
    }
}

/// cladefs: the keys of a cell's objects of each epoch as its [`Paths`] give them (doc-33, Keys):
/// format 38's flat ones before [`Paths::from`] ([`flat`]), and under
/// `<C>e/<E>/` from it. Every writer and reader of a cell's segments, checkpoints and fast WAL
/// builds their keys here, of the paths its record names.
pub trait Keys {
    /// Segment `segment` of `cell` by the writer of epoch `epoch`: `<C>e/<E>/seg/<segment>`.
    fn segment(self, cell: CellId, segment: u64, epoch: u64) -> String;
    /// The checkpoint of `cell` as of its segment `segment` by the writer of epoch `epoch`:
    /// `<C>e/<E>/ckpt/<segment>`.
    fn checkpoint(self, cell: CellId, segment: u64, epoch: u64) -> String;
    /// The path of `cell`'s fast WAL segments of writer epoch `epoch` in its zonal bucket:
    /// `<C>e/<E>/wal/`.
    fn wal_epoch(self, cell: CellId, epoch: u64) -> String;
    /// Fast WAL segment `segment` of `cell` of writer epoch `epoch` (doc-29):
    /// `<C>e/<E>/wal/<segment>`.
    fn wal(self, cell: CellId, epoch: u64, segment: u64) -> String;
    /// The path a listing of `cell`'s segments of epoch `epoch` lists: `<C>e/<E>/seg/`; format
    /// 38's flat `segments/`, every flat epoch's, else.
    fn segments(self, cell: CellId, epoch: u64) -> String;
}

impl Keys for Paths {
    fn segment(self, cell: CellId, at: u64, epoch: u64) -> String {
        match self.per_epoch(epoch) {
            false => flat::segment(cell, at, epoch),
            true => format!("{}{SEGMENTS}{}", Paths::epoch(cell, keyed(epoch)), Padded(at)),
        }
    }

    fn checkpoint(self, cell: CellId, at: u64, epoch: u64) -> String {
        match self.per_epoch(epoch) {
            false => flat::checkpoint(cell, at, epoch),
            true => format!("{}{CHECKPOINTS}{}", Paths::epoch(cell, keyed(epoch)), Padded(at)),
        }
    }

    fn wal_epoch(self, cell: CellId, epoch: u64) -> String {
        match self.per_epoch(epoch) {
            false => flat::wal_epoch_prefix(cell, epoch),
            true => format!("{}{WAL}", Paths::epoch(cell, epoch)),
        }
    }

    fn wal(self, cell: CellId, epoch: u64, segment: u64) -> String {
        format!("{}{}", self.wal_epoch(cell, epoch), Padded(segment))
    }

    fn segments(self, cell: CellId, epoch: u64) -> String {
        match self.per_epoch(epoch) {
            false => flat::segments(cell),
            true => format!("{}{SEGMENTS}", Paths::epoch(cell, keyed(epoch))),
        }
    }
}

/// cladefs: root prefix of host-shared multi-cell fast WAL streams (`hosts/`, `storage` v5).
pub const SHARED_WAL_HOSTS_PREFIX: &str = HOSTS;

/// cladefs: the prefixes, each ending in `/`, under which `cell`'s per-cell fast WAL segments are
/// in a zonal bucket, of either layout's keys ([`flat::wal`], [`Keys::wal`]): what a listing of them
/// lists, its order unrelied on.
pub fn wal_prefixes(cell: CellId) -> [String; 2] {
    [flat::wal_prefix(cell), format!("{}{EPOCHS}", cell.prefix())]
}

/// cladefs: `cell`'s zonal made record (doc-33, "Cells made off the bucket path", board 16305): in
/// the appendable zonal bucket of its maker's fast WAL, created once, before its cold record, holding
/// its taking record's bytes unchanged ([`Record::encode`]), so that a cell made at the Fast WAL
/// level outlives its host; its epoch's WAL is the per-cell one of that bucket ([`Keys::wal`]). Deleted
/// once its cold record and a state naming that WAL exist.
pub fn made(cell: CellId) -> String {
    format!("{}{MADE}", cell.prefix())
}

/// cladefs: prefix of a host's shared multi-cell fast WAL stream (`hosts/<incarnation>/wal/<stream_epoch>/`,
/// `storage` v5).
pub fn shared_wal_prefix(host_incarnation: u64, stream_epoch: u64) -> String {
    format!("{HOSTS}{}/{WAL}{}/", Padded(host_incarnation), Padded(stream_epoch))
}

/// cladefs: host-shared multi-cell fast WAL segment `segment` of host `host_incarnation` in stream
/// epoch `stream_epoch`: `hosts/<incarnation>/wal/<stream_epoch>/<segment>` (`fast wal` v2).
pub fn shared_wal(host_incarnation: u64, stream_epoch: u64, segment: u64) -> String {
    format!("{}{}", shared_wal_prefix(host_incarnation, stream_epoch), Padded(segment))
}

/// cladefs: the block of object IDs `block` taken, by one allocator of one process's
/// ([`crate::objectid`], TASK-364): there once taken, and kept for good, so that no other takes
/// it, and none of its IDs is given twice.
pub fn objectid_block(block: u64) -> String {
    format!("{OBJECTIDS}{}", Padded(block))
}

/// cladefs: the prefix of `tenant`'s cells: listed by delimiter, its cells' prefixes
/// ([`crate::cell::of_tenant`]).
pub fn cells_of(tenant: u64) -> String {
    format!("{TENANTS}{}/cells/", Padded(tenant))
}

/// cladefs: the tenant a prefix of a delimiter listing of [`TENANTS`] names, `tenants/<tenant>/`.
pub fn tenant_of_prefix(prefix: &str) -> Option<u64> {
    number(prefix.strip_prefix(TENANTS)?.strip_suffix('/')?)
}

/// cladefs: `tenant`'s KEK object, under the bucket KMS (doc-16, The bucket KMS; TASK-411.27): its
/// KEK wrapped by a master key, created (create-only) on the tenant's first wrap, rewrapped by a
/// rotation of the master keys (conditional), and replaced by a tombstone when the tenant is
/// shredded (`bucket_cell::bucket_kms`). Under the tenant's prefix, beside its cells', no cell's:
/// no collector pass lists it, and none deletes it.
pub fn kek(tenant: u64) -> String {
    format!("{TENANTS}{}/{KEK}", Padded(tenant))
}

/// cladefs: what [`kek`] names under a tenant's prefix.
const KEK: &str = "kek";

/// cladefs: the cell whose prefix `key` is under, and the rest of it: none for a key of no cell's.
fn in_cell(key: &str) -> Option<(CellId, &str)> {
    let (tenant, rest) = key.strip_prefix(TENANTS)?.split_once('/')?;
    let (id, rest) = rest.strip_prefix("cells/")?.split_once('/')?;
    Some((CellId { tenant: number(tenant)?, id: number(id)? }, rest))
}

/// cladefs: the cell whose prefix `key` is under, a key or a prefix: none for one of no cell's.
pub fn cell_of(key: &str) -> Option<CellId> {
    in_cell(key).map(|(cell, _)| cell)
}

/// cladefs: the number of the bucket a request of `key`, a key or a prefix, goes to (TASK-633.4):
/// that of the bucket its cell's ID carries ([`crate::objectid::bucket_of`]), or, for a key of the
/// ephemeral cells' index, the bucket it names, its references' (board 8517, [`ephemeral_index`]);
/// none for a key of no cell, or of a cell tests name (number [`crate::identity::NAMED`]), whose
/// requests stay in the bucket asked. What a routed bucket routes by, and the simulation's buckets
/// of regions.
pub fn routed_to(key: &str) -> Option<u16> {
    let number = match ephemeral_under(key) {
        Some((bucket, _)) => bucket,
        None => crate::objectid::bucket_of(cell_of(key)?.id),
    };
    (number != crate::identity::NAMED).then_some(number)
}

/// cladefs: the cell whose whole prefix `prefix` is, as a listing of every object of the cell's
/// names it: none for any other prefix.
pub fn cell_of_prefix(prefix: &str) -> Option<CellId> {
    in_cell(prefix).filter(|(_, rest)| rest.is_empty()).map(|(cell, _)| cell)
}

/// cladefs: the longest key, in bytes, the buckets cells live in take (S3, GCS, Azure; a macOS file
/// bucket's PATH_MAX): a request of a longer one each refuses, for good (board 5861).
pub const MAX_KEY: usize = 1024;

/// cladefs: the collector's lease over `cell`, which its passes over the cell take (doc-7, Garbage
/// collection; TASK-395.2), a [`crate::passed::CollectorLease`]: passes over other
/// cells run beside them, unfenced.
pub fn collector_lease(cell: CellId) -> String {
    format!("{}{GC_LEASE}", cell.prefix())
}

/// cladefs: the prefix of the references of forks of `cell` ([`reference`]): listed by delimiter,
/// its distinct origins, which a pass over it keeps the states of ([`origin`]).
pub fn references(cell: CellId) -> String {
    format!("{}{REFS}", cell.prefix())
}

/// cladefs: the prefix of the references of the forks of `parent` at the end of its segment `at`:
/// listed, their children.
pub fn origin(parent: CellId, at: u64) -> String {
    format!("{}{}/", references(parent), Padded(at))
}

/// cladefs: the reference of the fork of `parent` at the end of its segment `at` to `child`, under
/// the parent's cell, the cell holding what the child inherits, whatever the child's (doc-7,
/// References; TASK-395.2): while it stands, the parent's cell's passes keep the parent's whole
/// state at the origin. Its bytes are a [`Reference`], unique to the fork, so that every writer
/// of it writes the same; the child's cell's passes retire it, computing it from the child's
/// record's origin, never listing it.
pub fn reference(parent: CellId, at: u64, child: CellId) -> String {
    format!("{}{}", origin(parent, at), child_name(child))
}

/// cladefs: the reference of an ephemeral cell, `child`, kept on the host of incarnation
/// `incarnation` alone, forked from `parent`'s version at the end of its segment `at` (doc-25,
/// TASK-698.3): among the version's children's references, keeping the parent's state at the
/// origin while it stands, as theirs do. No pass retires it, nor deletes it: no record of its
/// child's is ever in a bucket. Its host deletes it, its cell gone, or, the host gone for good,
/// its decommissioning ([`crate::lifecycle::decommission`]), by its index ([`ephemeral_index`]).
pub fn ephemeral_reference(parent: CellId, at: u64, incarnation: u64, child: CellId) -> String {
    format!("{}{EPHEMERAL}.{}.{}", origin(parent, at), Padded(incarnation), child_name(child))
}

/// cladefs: the number of the bucket an ephemeral cell forked from `parent` has its reference and
/// its index entry in: `parent`'s, the bucket the parent's ID carries.
pub fn ephemeral_bucket(parent: CellId) -> u16 {
    crate::objectid::bucket_of(parent.id)
}

/// cladefs: the prefix of the index of the ephemeral cells' references in the bucket numbered
/// `bucket`, every incarnation's, and of its incarnations' tombstones ([`decommissioned`]):
/// listed, every host's with ephemeral cells forked from cells of that bucket.
pub fn ephemeral_hosts(bucket: u16) -> String {
    format!("{EPHEMERAL}/{}/", Padded(u64::from(bucket)))
}

/// cladefs: the prefix of the index of the ephemeral cells' references in the bucket numbered
/// `bucket` whose host is of incarnation `incarnation` ([`ephemeral_index`]).
pub fn ephemeral_indexes(bucket: u16, incarnation: u64) -> String {
    format!("{}{}/", ephemeral_hosts(bucket), Padded(incarnation))
}

/// cladefs: the index entry of the reference of the ephemeral cell `child` of incarnation
/// `incarnation`'s host, forked from `parent`'s version at the end of its segment `at`
/// ([`ephemeral_reference`]): at the bucket's root, by the bucket of its reference
/// ([`ephemeral_bucket`]), then the incarnation, so that it is kept, and routed
/// ([`routed_to`]), in the bucket its reference is in, whichever host wrote it and whichever's
/// bucket it went through, and decommissioning the incarnation finds it listing that prefix in
/// each bucket (board 8517, hotbed question 479; [`crate::lifecycle::decommission`]). Written
/// before the reference, and deleted after it.
pub fn ephemeral_index(incarnation: u64, parent: CellId, at: u64, child: CellId) -> String {
    format!(
        "{}{}.{}.{}",
        ephemeral_indexes(ephemeral_bucket(parent), incarnation),
        child_name(parent),
        Padded(at),
        child_name(child)
    )
}

/// cladefs: the tombstone of incarnation `incarnation` in the bucket numbered `bucket` (board
/// 8519): there once its decommissioning began, for good, in every bucket. A host's reference of
/// that incarnation written in that bucket is taken back and refused once it is seen there
/// ([`crate::lifecycle::refer_ephemeral`]); beside its index entries' prefix, never under it, so
/// that listing them lists not it.
pub fn decommissioned(bucket: u16, incarnation: u64) -> String {
    format!("{}{}.{DECOMMISSIONED}", ephemeral_hosts(bucket), Padded(incarnation))
}

/// cladefs: of a key or a prefix under the ephemeral cells' index, the bucket it names and the
/// rest after it: none for any other. The bucket's number written as [`ephemeral_hosts`] writes
/// it, fixed-width base 32 ([`Padded`]), alone.
fn ephemeral_under(key: &str) -> Option<(u16, &str)> {
    let rest = key.strip_prefix(EPHEMERAL)?.strip_prefix('/')?;
    let (bucket, rest) = rest.split_once('/')?;
    // Not a bucket's number: no key of the index.
    let number = u16::try_from(number(bucket)?).ok()?;
    Some((number, rest))
}

/// cladefs: the parent, origin and child an ephemeral cell's index entry names, and its
/// incarnation, by its key ([`ephemeral_index`]), if it is one: in the bucket of its parent's.
pub fn ephemeral_indexed(key: &str) -> Option<(u64, CellId, u64, CellId)> {
    let (bucket, rest) = ephemeral_under(key)?;
    let (incarnation, rest) = rest.split_once('/')?;
    let words: Vec<&str> = rest.split('.').collect();
    let [parent_tenant, parent, at, tenant, child] = words[..] else { return None };
    let parent = CellId { tenant: number(parent_tenant)?, id: number(parent)? };
    let child = CellId { tenant: number(tenant)?, id: number(child)? };
    let indexed = (number(incarnation)?, parent, number(at)?, child);
    (ephemeral_bucket(parent) == bucket).then_some(indexed)
}

/// cladefs: the bucket and incarnation an incarnation's tombstone names, by its key
/// ([`decommissioned`]), if it is one.
pub fn decommissioned_of(key: &str) -> Option<(u16, u64)> {
    let (bucket, rest) = ephemeral_under(key)?;
    let incarnation = rest.strip_suffix(DECOMMISSIONED)?.strip_suffix('.')?;
    Some((bucket, number(incarnation)?))
}

/// cladefs: the legacy v31/v32 single-key mirror pin of `parent`'s version at `at` in another
/// bucket (`refs/<at>/mirror`), retained for backwards-compatible decoding and GC cleanup.
pub fn legacy_pin(parent: CellId, at: u64) -> String {
    format!("{}{PIN}", origin(parent, at))
}

/// cladefs: the `/`-terminated prefix of every v33 per-run mirror pin of `parent`'s version at
/// the end of its segment `at` in another bucket (`refs/<at>/mirror-pins/`, board 11699).
pub fn pins(parent: CellId, at: u64) -> String {
    format!("{}{MIRROR_PINS}", origin(parent, at))
}

/// cladefs: the write-once pin of mirror run `run` for `parent`'s version at the end of its
/// segment `at` in another bucket (doc-23, Mirrors; TASK-633.8; board 11699): a reference of the
/// mirror run's own, among those of the version's children there, which keeps the copy from that
/// bucket's collector while it is made, as a child's reference keeps what it inherits. Disjoint per
/// run so plain unconditional DELETE letting go never removes another run's pin.
pub fn pin(parent: CellId, at: u64, run: u64) -> String {
    format!("{}{}", pins(parent, at), Padded(run))
}

/// cladefs: the `/`-terminated prefix of every v41 expiring per-reader GC pin of `parent` at the
/// end of its segment `at` (`refs/<at>/reader-pins/`, board 16957).
pub fn reader_pins(parent: CellId, at: u64) -> String {
    format!("{}{READER_PINS}", origin(parent, at))
}

/// cladefs: the expiring GC pin of read-only open `run` for `parent` at the end of its segment
/// `at` (board 16957): keeps `parent`'s state at `at` from being collected while refreshed within
/// [`crate::reader_pin::PIN_STALE`], without modifying `parent`'s head. Disjoint per open so
/// unconditional `DELETE` on close never removes another reader's pin.
pub fn reader_pin(parent: CellId, at: u64, run: u64) -> String {
    format!("{}{}", reader_pins(parent, at), Padded(run))
}

/// cladefs: the legacy v31/v32 single-key mirror hold of `parent`'s version at `at` for `bucket`
/// in the parent's bucket (`refs/<at>/mirror.<B>`), retained for backwards-compatible decoding and
/// GC cleanup.
pub fn legacy_hold(parent: CellId, at: u64, bucket: u16) -> String {
    format!("{}{PIN}.{}", origin(parent, at), Padded(u64::from(bucket)))
}

/// cladefs: the `/`-terminated prefix of every v33 per-run mirror hold of `parent`'s version at
/// the end of its segment `at` for the bucket numbered `bucket`, in the parent's bucket
/// (`refs/<at>/mirror-holds/<B>/`, board 11699).
pub fn holds(parent: CellId, at: u64, bucket: u16) -> String {
    format!("{}{MIRROR_HOLDS}{}/", origin(parent, at), Padded(u64::from(bucket)))
}

/// cladefs: the write-once hold of mirror run `run` for `parent`'s version at the end of its
/// segment `at` in the bucket numbered `bucket`, in the parent's bucket (doc-23, Mirrors;
/// TASK-633.8; board 11699): a reference of the mirror run's own, among those of the version's
/// children there, which keeps the version's state there whole, and the parent's cell from being
/// removed, with what the version inherits from other cells, while the copy stands. Disjoint per
/// run so plain unconditional DELETE letting go never removes another run's hold; the mirror's
/// bucket's collector lists [`holds`] (and checks [`legacy_hold`]) and deletes all holds for
/// `bucket` as the copy goes.
pub fn hold(parent: CellId, at: u64, bucket: u16, run: u64) -> String {
    format!("{}{}", holds(parent, at, bucket), Padded(run))
}

/// cladefs: the hold key in the parent's bucket corresponding to pin key `key` in `bucket`
/// (board 11699): maps a v33 per-run pin (`refs/<at>/mirror-pins/<run>`) to its matching per-run
/// hold (`refs/<at>/mirror-holds/<B>/<run>`) and a legacy v31/v32 pin (`refs/<at>/mirror`) to its
/// legacy hold (`refs/<at>/mirror.<B>`). None if `key` is not a pin.
pub fn hold_of_pin(key: &str, bucket: u16) -> Option<String> {
    let (cell, rest) = in_cell(key)?;
    let rest = rest.strip_prefix(REFS)?;
    let (at, name) = rest.split_once('/')?;
    let at = number(at)?;
    if name == PIN {
        return Some(legacy_hold(cell, at, bucket));
    }
    let run = name.strip_prefix(MIRROR_PINS)?;
    Some(hold(cell, at, bucket, number(run)?))
}

/// cladefs: the marker of the mirror of `parent`'s version at the end of its segment `at` in
/// another bucket (doc-23, Mirrors; TASK-633.8): created once every object of the version is
/// copied there, never before; the switch of the version's reads, and of its children's
/// references, to that bucket ([`Mirror`]).
pub fn mirror(parent: CellId, at: u64) -> String {
    format!("{}{MIRRORS}{}", parent.prefix(), Padded(at))
}

/// cladefs: the prefix of the read evidence of `cell`'s versions ([`evidence`]).
pub fn evidence_of_cell(cell: CellId) -> String {
    format!("{}{READS}", cell.prefix())
}

/// cladefs: the prefix of the read evidence of `parent`'s version at the end of its segment `at`
/// that `tenant`'s forks of it wrote ([`evidence`]): what those forks read of it.
pub fn evidence_of(parent: CellId, at: u64, tenant: u64) -> String {
    format!("{}{}/{}/", evidence_of_cell(parent), Padded(at), Padded(tenant))
}

/// cladefs: a recording of what a fork of `parent`'s version at the end of its segment `at`, a
/// cell of `tenant`'s, read of it as it opened ([`crate::evidence`], TASK-702.2): created once, by
/// the fork's host, at an ID it drew, under the version's cell, so that the pass over that cell
/// deletes it with the version, or once newer evidence of the tenant's replaces it.
pub fn evidence(parent: CellId, at: u64, tenant: u64, id: u64) -> String {
    format!("{}{}", evidence_of(parent, at, tenant), Padded(id))
}

/// cladefs: the prefix of the markers of `parent`'s versions mirrored in a bucket ([`mirror`]).
pub fn mirrors(parent: CellId) -> String {
    format!("{}{MIRRORS}", parent.prefix())
}

/// cladefs: `child` as the last part of a reference's key, or its mark's: `TENANT.CELL`.
fn child_name(child: CellId) -> String {
    format!("{}.{}", Padded(child.tenant), Padded(child.id))
}

/// cladefs: the mark of the reference of the fork of `parent` at the end of its segment `at` to
/// `child` ([`reference`]), retired or taken back, under the parent's cell beside the references,
/// outside their prefix, which a pass lists by delimiter (TASK-395.13, TASK-395.14): written before
/// the reference is deleted, and kept for good, its bytes a [`Retired`]. The reference is garbage
/// from then on, no record ever to name its fork: one a writer whose read of the child's record
/// came before writes again after, the pass over the parent's cell that lists it beside its mark
/// deletes. Nothing else would look at it again.
pub fn retired(parent: CellId, at: u64, child: CellId) -> String {
    format!("{}{RETIRED}{}/{}", parent.prefix(), Padded(at), child_name(child))
}

/// cladefs: the mark of the reference at `key` ([`retired`]), if it is a reference's key.
pub fn retired_of(key: &str) -> Option<String> {
    match kind(key) {
        Kind::Reference { parent, at, child } => Some(retired(parent, at, child)),
        _ => None,
    }
}

/// cladefs: the origin a prefix of `parent`'s references names, `<C>refs/<at>/`, as a delimiter
/// listing of [`references`] gives it.
pub fn referenced_at(parent: CellId, prefix: &str) -> Option<u64> {
    number(prefix.strip_prefix(&references(parent))?.strip_suffix('/')?)
}

/// cladefs: the origin segment `at` named by an object key under `parent`'s references prefix
/// (`<C>refs/<at>/...`), matching the prefix set returned by `list_delimited(&references(parent))`
/// (board 16736).
pub fn referenced_at_key(refs_prefix: &str, key: &str) -> Option<u64> {
    let (at, _) = key.strip_prefix(refs_prefix)?.split_once('/')?;
    number(at)
}

/// What kind of object a key names, and what its key says. cladefs: an extent's says the segment
/// that names it, `segment`, of the writer of `epoch`, which uploaded it before: what it may yet be
/// named by, as its writer declares it (TASK-79.3, TASK-153.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Segment {
        cell: CellId,
        segment: u64,
        epoch: u64,
    },
    Extent {
        cell: CellId,
        epoch: u64,
        segment: u64,
        sequence: u64,
    },
    Checkpoint {
        cell: CellId,
        segment: u64,
        epoch: u64,
    },
    /// cladefs: a cell's head ([`head`]).
    Head {
        cell: CellId,
    },
    /// cladefs: a block of object IDs taken ([`objectid_block`]).
    ObjectIds {
        block: u64,
    },
    /// cladefs: the bucket's identity ([`IDENTITY`]): kept for good.
    Identity,
    /// cladefs: the record of every bucket ([`BUCKETS`]): kept for good.
    Buckets,
    /// cladefs: a tenant's KEK object under the bucket KMS ([`kek`], TASK-411.27): no cell's, kept
    /// for good.
    Kek {
        tenant: u64,
    },
    /// cladefs: the collector's lease over a cell ([`gc_lease`]).
    CollectorLease {
        cell: CellId,
    },
    /// cladefs: a key of the cell's of a format before this one that nothing of this one makes or
    /// reads (doc-27): the slots of a head kept in many objects (28's), of `format`, the newest
    /// that wrote such a key. Refused ([`crate::Error::Format`]) where found.
    Former {
        cell: CellId,
        format: u32,
    },
    /// cladefs: the reference of the fork of `parent`, of the cell it is under, at the end of its
    /// segment `at`, to `child` ([`reference`]): never a candidate.
    Reference {
        parent: CellId,
        at: u64,
        child: CellId,
    },
    /// cladefs: the mark of that reference, retired or taken back ([`retired`]): never a candidate.
    Retired {
        parent: CellId,
        at: u64,
        child: CellId,
    },
    /// cladefs: the pin of the mirror of `parent`'s version at `at` in another bucket ([`pin`]): a
    /// reference of the mirror's own, never a candidate.
    Pin {
        parent: CellId,
        at: u64,
    },
    /// cladefs: an expiring GC pin of a read-only open of `parent` at `at` ([`reader_pin`],
    /// board 16957): keeps `parent`'s state at `at` while refreshed within
    /// [`crate::reader_pin::PIN_STALE`], and is reaped by the collector once stale.
    ReaderPin {
        parent: CellId,
        at: u64,
    },
    /// cladefs: the hold of the mirror of `parent`'s version at `at` in the bucket numbered
    /// `bucket`, in the parent's bucket ([`hold`]): a reference of the mirror's own, never a
    /// candidate.
    Hold {
        parent: CellId,
        at: u64,
        bucket: u16,
    },
    /// cladefs: the marker of the mirror of `cell`'s version at `at` in another bucket
    /// ([`mirror`]).
    Mirror {
        cell: CellId,
        at: u64,
    },
    /// cladefs: an ephemeral cell's reference ([`ephemeral_reference`], doc-25): never a candidate,
    /// its host's to delete.
    Ephemeral {
        parent: CellId,
        at: u64,
        incarnation: u64,
        child: CellId,
    },
    /// cladefs: the index entry of an ephemeral cell's reference ([`ephemeral_index`]): no cell's,
    /// never a candidate, its host's or its decommissioning's to delete.
    EphemeralIndex {
        incarnation: u64,
    },
    /// cladefs: the tombstone of a host's incarnation decommissioned ([`decommissioned`], board
    /// 8519): no cell's, never a candidate, kept for good.
    Decommissioned {
        incarnation: u64,
    },
    /// cladefs: a recording of what a fork of `parent`'s version at `at`, of `tenant`'s, read of
    /// it ([`evidence`], TASK-702.2): no pass's candidate, nor in its listing's digest; the pass
    /// over `parent` trims it ([`crate::evidence::doomed`]).
    Evidence {
        parent: CellId,
        at: u64,
        tenant: u64,
    },
    /// cladefs: a fast WAL segment in an appendable zonal bucket ([`wal`], doc-29): never deleted
    /// by the cold-bucket collector (managed by fast-WAL rollover and epoch sweep using 36-byte
    /// authenticated tombstones).
    Wal {
        cell: CellId,
        epoch: u64,
        segment: u64,
    },
    /// cladefs: a host-shared multi-cell fast WAL segment in an appendable zonal bucket
    /// ([`shared_wal`], `storage` v5): managed by shared fast-WAL rollover tombstones and the
    /// fast-bucket collector sweep once no live cell head names `(host_incarnation, stream_epoch)`
    /// (board 16165, review 624 #3940).
    SharedWal {
        host_incarnation: u64,
        stream_epoch: u64,
        segment: u64,
    },
    /// cladefs: a per-epoch state of a cell's writer of `epoch`, its `n`th ([`state`], doc-33).
    State {
        cell: CellId,
        epoch: u64,
        n: u64,
    },
    /// cladefs: a cell's zonal made record, in a zonal bucket ([`made`], doc-33): never the cold
    /// collector's, its maker's or its taker's to delete.
    Made {
        cell: CellId,
    },
    Unknown,
}

impl Kind {
    /// cladefs: its name, as an operator reads it (`cladefs-gc --dry-run`).
    pub fn name(&self) -> &'static str {
        match self {
            Self::Segment { .. } => "segment",
            Self::Extent { .. } => "extent",
            Self::Checkpoint { .. } => "checkpoint",
            Self::Head { .. } => "head",
            Self::ObjectIds { .. } => "objectid",
            Self::Identity => "identity",
            Self::Buckets => "buckets",
            Self::Kek { .. } => "kek",
            Self::CollectorLease { .. } => "gc-lease",
            Self::Former { .. } => "former",
            Self::Reference { .. } => "reference",
            Self::Retired { .. } => "retired",
            Self::Pin { .. } => "pin",
            Self::ReaderPin { .. } => "reader-pin",
            Self::Hold { .. } => "hold",
            Self::Mirror { .. } => "mirror",
            Self::Ephemeral { .. } => "ephemeral",
            Self::EphemeralIndex { .. } => "ephemeral-index",
            Self::Decommissioned { .. } => "decommissioned",
            Self::Evidence { .. } => "evidence",
            Self::Wal { .. } => "wal",
            Self::SharedWal { .. } => "shared-wal",
            Self::State { .. } => "state",
            Self::Made { .. } => "made",
            Self::Unknown => "unknown",
        }
    }
}

/// cladefs: the cell whose object `key` is, if a cell's: every kind under its prefix, the moves of
/// its objects and of their moves, its collector's lease, and the references of forks of
/// its cells, under the parent's cell (`cladefs-gc --usage`, TASK-394, TASK-395.2).
pub fn owner(key: &str) -> Option<CellId> {
    match kind(key) {
        Kind::Segment { cell, .. }
        | Kind::Extent { cell, .. }
        | Kind::Checkpoint { cell, .. }
        | Kind::Head { cell, .. }
        | Kind::Wal { cell, .. }
        | Kind::State { cell, .. }
        | Kind::Made { cell }
        | Kind::Reference { parent: cell, .. }
        | Kind::Retired { parent: cell, .. }
        | Kind::Pin { parent: cell, .. }
        | Kind::ReaderPin { parent: cell, .. }
        | Kind::Hold { parent: cell, .. }
        | Kind::Ephemeral { parent: cell, .. }
        | Kind::Evidence { parent: cell, .. }
        | Kind::Mirror { cell, .. } => Some(cell),
        Kind::CollectorLease { cell } => Some(cell),
        Kind::Former { cell, .. } => Some(cell),
        Kind::ObjectIds { .. }
        | Kind::EphemeralIndex { .. }
        | Kind::Decommissioned { .. }
        | Kind::Identity
        | Kind::Buckets
        | Kind::Kek { .. }
        | Kind::SharedWal { .. }
        | Kind::Unknown => None,
    }
}

/// The number a key's part writes ([`Padded`]).
fn number(text: &str) -> Option<u64> {
    base32_id::parse_padded(text)
}

pub fn kind(key: &str) -> Kind {
    let parsed = || -> Option<Kind> {
        if key == IDENTITY {
            return Some(Kind::Identity);
        }
        if key == BUCKETS {
            return Some(Kind::Buckets);
        }
        if let Some(block) = key.strip_prefix(OBJECTIDS) {
            return Some(Kind::ObjectIds { block: number(block)? });
        }
        if let Some((incarnation, ..)) = ephemeral_indexed(key) {
            return Some(Kind::EphemeralIndex { incarnation });
        }
        if let Some((_, incarnation)) = decommissioned_of(key) {
            return Some(Kind::Decommissioned { incarnation });
        }
        if let Some(rest) = key.strip_prefix(HOSTS)
            && let Some((incarnation, rest)) = rest.split_once('/')
            && let Some(rest) = rest.strip_prefix(WAL)
            && let Some((stream_epoch, segment)) = rest.split_once('/')
            && !segment.contains('/')
        {
            return Some(Kind::SharedWal {
                host_incarnation: number(incarnation)?,
                stream_epoch: number(stream_epoch)?,
                segment: number(segment)?,
            });
        }
        if let Some(tenant) =
            (key.strip_prefix(TENANTS)).and_then(|rest| rest.strip_suffix(KEK)?.strip_suffix('/'))
        {
            return Some(Kind::Kek { tenant: number(tenant)? });
        }
        let (cell, rest) = in_cell(key)?;
        if rest.starts_with(HEAD_SLOTS) {
            return Some(Kind::Former { cell, format: 28 });
        }
        if let Some(rest) = rest.strip_prefix(GC) {
            if rest == GC_LEASE.strip_prefix(GC)? {
                return Some(Kind::CollectorLease { cell });
            }
            // cladefs: no other: the marks of mark-only passes went (board 10545).
            return None;
        }
        // A reference's key, or its mark's, the rest after their prefixes alike.
        let fork = |rest: &str| -> Option<(CellId, u64, CellId)> {
            let (at, child) = rest.split_once('/')?;
            let (tenant, child) = child.split_once('.')?;
            let child = CellId { tenant: number(tenant)?, id: number(child)? };
            Some((cell, number(at)?, child))
        };
        if let Some(rest) = rest.strip_prefix(REFS) {
            if let Some((at, name)) = rest.split_once('/') {
                if name == PIN {
                    return Some(Kind::Pin { parent: cell, at: number(at)? });
                }
                if let Some(run) = name.strip_prefix(MIRROR_PINS) {
                    number(run)?;
                    return Some(Kind::Pin { parent: cell, at: number(at)? });
                }
                if let Some(run) = name.strip_prefix(READER_PINS) {
                    number(run)?;
                    return Some(Kind::ReaderPin { parent: cell, at: number(at)? });
                }
                if let Some(rest) = name.strip_prefix(MIRROR_HOLDS) {
                    let (bucket, run) = rest.split_once('/')?;
                    number(run)?;
                    // Not a bucket's number: no hold's key.
                    let bucket = u16::try_from(number(bucket)?).ok()?;
                    return Some(Kind::Hold { parent: cell, at: number(at)?, bucket });
                }
                if let Some(bucket) = name.strip_prefix(PIN).and_then(|rest| rest.strip_prefix('.'))
                {
                    // Legacy v31/v32 single-key hold (`refs/<at>/mirror.<B>`).
                    let bucket = u16::try_from(number(bucket)?).ok()?;
                    return Some(Kind::Hold { parent: cell, at: number(at)?, bucket });
                }
                if let Some(rest) = name.strip_prefix(EPHEMERAL).and_then(|r| r.strip_prefix('.')) {
                    let (incarnation, child) = rest.split_once('.')?;
                    let (tenant, child) = child.split_once('.')?;
                    let child = CellId { tenant: number(tenant)?, id: number(child)? };
                    let (at, incarnation) = (number(at)?, number(incarnation)?);
                    return Some(Kind::Ephemeral { parent: cell, at, incarnation, child });
                }
            }
            let (parent, at, child) = fork(rest)?;
            return Some(Kind::Reference { parent, at, child });
        }
        if let Some(at) = rest.strip_prefix(MIRRORS) {
            return Some(Kind::Mirror { cell, at: number(at)? });
        }
        if let Some(rest) = rest.strip_prefix(READS) {
            let [at, tenant, id] = rest.split('/').collect::<Vec<_>>()[..] else { return None };
            number(id)?;
            return Some(Kind::Evidence { parent: cell, at: number(at)?, tenant: number(tenant)? });
        }
        if let Some(rest) = rest.strip_prefix(RETIRED) {
            let (parent, at, child) = fork(rest)?;
            return Some(Kind::Retired { parent, at, child });
        }
        if rest == "head" {
            return Some(Kind::Head { cell });
        }
        if rest == MADE {
            return Some(Kind::Made { cell });
        }
        // A segment's or a checkpoint's key: its writer's epoch, then its number.
        let numbered = |rest: &str| -> Option<(u64, u64)> {
            let (epoch, segment) = rest.split_once('.')?;
            Some((number(segment)?, number(epoch)?))
        };
        if let Some(rest) = rest.strip_prefix("segments/") {
            let (segment, epoch) = numbered(rest)?;
            return Some(Kind::Segment { cell, segment, epoch });
        }
        if let Some(rest) = rest.strip_prefix("checkpoints/") {
            let (segment, epoch) = numbered(rest)?;
            return Some(Kind::Checkpoint { cell, segment, epoch });
        }
        if let Some(rest) = rest.strip_prefix("extents/") {
            let [epoch, segment, sequence] = rest.split('.').collect::<Vec<_>>()[..] else {
                return None;
            };
            let (epoch, segment, sequence) = (number(epoch)?, number(segment)?, number(sequence)?);
            return Some(Kind::Extent { cell, epoch, segment, sequence });
        }
        if let Some(rest) = rest.strip_prefix(WAL) {
            let (epoch, segment) = rest.split_once('/')?;
            return Some(Kind::Wal { cell, epoch: number(epoch)?, segment: number(segment)? });
        }
        // cladefs: an object of an epoch at or past its cell's paths' `from`, under its path
        // (doc-33, Keys).
        if let Some(rest) = rest.strip_prefix(extent_frame::segment::EPOCHS) {
            let (epoch, rest) = rest.split_once('/')?;
            let epoch = number(epoch)?;
            if let Some(n) = rest.strip_prefix(STATES) {
                return Some(Kind::State { cell, epoch, n: number(n)? });
            }
            if let Some(segment) = rest.strip_prefix(SEGMENTS) {
                return Some(Kind::Segment { cell, segment: number(segment)?, epoch });
            }
            if let Some(segment) = rest.strip_prefix(CHECKPOINTS) {
                return Some(Kind::Checkpoint { cell, segment: number(segment)?, epoch });
            }
            if let Some(rest) = rest.strip_prefix(extent_frame::segment::EXTENTS) {
                let (segment, sequence) = rest.split_once('/')?;
                let (segment, sequence) = (number(segment)?, number(sequence)?);
                return Some(Kind::Extent { cell, epoch, segment, sequence });
            }
            if let Some(segment) = rest.strip_prefix(WAL) {
                return Some(Kind::Wal { cell, epoch, segment: number(segment)? });
            }
        }
        None
    };
    parsed().unwrap_or(Kind::Unknown)
}

/// A segment: its data, then its footer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub data: Vec<u8>,
    pub footer: Footer,
}

/// cladefs: the cell of tests' cells, of tenant 1.
#[cfg(any(test, feature = "testing"))]
pub const TEST_CELL: CellId = CellId { tenant: 1, id: 1 };

/// cladefs: tests' cell `id`, of [`TEST_CELL`]'s tenant.
#[cfg(any(test, feature = "testing"))]
pub const fn test_cell(id: u64) -> CellId {
    CellId { tenant: TEST_CELL.tenant, id }
}

/// cladefs: the default tenant (TASK-364), of the cells made for no tenant: public bases, images,
/// tests'. Its versions fork into any tenant's cells, shared or not ([`Version::shared`]).
pub const DEFAULT_TENANT: u64 = 0;

/// cladefs: whether a fork of a version of `parent` into a cell of `tenant`'s crosses tenants: one
/// that does forks only a version shared ([`Version::shared`], TASK-395.7), the default tenant's
/// versions forking into any tenant's cells.
pub fn crosses(parent: CellId, tenant: u64) -> bool {
    parent.tenant != tenant && parent.tenant != DEFAULT_TENANT
}

/// Where a cell was forked from: ordered by its parent, then its segment, so that the forks made
/// at one segment sort together. Carries the writer `epoch` of segment `at` so cross-cell recovery
/// reads `checkpoint(parent, at, epoch)` directly without reading `parent`'s head (board 6017).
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
pub struct Origin {
    pub parent: CellId,
    pub at: u64,
    pub epoch: u64,
}

/// A cell's head as a reader finds it (TASK-407, TASK-515, doc-33): what made it and whose it is
/// ([`crate::record`]), its keys ([`crate::keys`]), its kind ([`crate::cell`]), its writer's
/// taking, of the epoch after the taking before, by `holder`, with the fencing token `token`; and
/// what the cell holds, its segments to `end`, its newest checkpoint and its versions.
///
/// Of a head of format 38 or older ([`v38::Head`]), one object holds all of it, swapped with a
/// condition (S3 If-Match, GCS generation) by its writer alone while it holds it: a segment or a
/// checkpoint is the cell's only once the head names it. Of format 39 ([`Record`]), the object is
/// the taking record alone, and what the cell holds is its newest per-epoch state's
/// ([`EpochState`]), or the progress a 38 head had when a claim converted it ([`Record::legacy`]):
/// [`crate::head::read`] reads the record, then the newest state, and joins them here. Epoch 0 is a
/// head made and never taken, a fork's child's until its fork is made; [`Head::FINAL`] a deleted
/// cell's: no writer takes it again. Heads are never deleted, but with a dead cell
/// ([`Head::removable`]).
///
/// Never encoded as it is: a writer writes a [`v38::Head`] ([`Head::encode_for_storage`]) or a
/// [`Record`] and its states ([`Record::of`], [`EpochState::of`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Head {
    /// The format of the cell's objects ([`FORMAT`]), first, so that a reader of any format reads
    /// it before the rest, which it reads only if it is of its own ([`Head::decode`], TASK-141.2,
    /// TASK-165.3).
    pub format: u32,
    /// The cell's owner: a number its maker chose at random, unique to that making, which every
    /// head of the cell names, whoever writes it ([`Child::owner`]). So no two makers of one cell
    /// ID write the same bytes, and a create that finds a head there tells its own, landed though
    /// its answer was lost, from another's (TASK-79.82, TASK-153.9).
    pub owner: u64,
    /// What made the cell ([`crate::record::Made`]).
    pub made: crate::record::Made,
    /// cladefs: what the cell holds, which says what opens it, given by its first writer (doc-20).
    pub kind: Option<crate::cell::Kind>,
    /// cladefs: the cell's KEK, every generation of it, each wrapped by its tenant's KEK in the
    /// KMS (doc-16, TASK-411.3): every cell is made with one, none in the clear (TASK-411.28).
    pub keks: Vec<crate::keys::Kek>,
    /// cladefs: whether the cell was shredded, its KEKs taken out ([`crate::keys::shred`],
    /// TASK-411.7): no one takes it again.
    pub shredded: bool,
    /// cladefs: the cell's DEK, each generation of it, wrapped by its KEK, oldest first: given by
    /// its first writer's taking ([`crate::keys::taking`]); a writer's ring of a head with none is
    /// refused (TASK-411.28).
    pub deks: Vec<crate::keys::Dek>,
    /// cladefs: the DEKs of every ancestor of another cell whose objects the cell reads, each
    /// generation, rewrapped under its own KEK (doc-16, Forks and shared versions; TASK-411.4),
    /// given by its fork's host as it makes the fork, so that its readers need no other cell's
    /// KEK, nor another tenant's KMS.
    pub inherited: Vec<crate::keys::InheritedDek>,
    pub epoch: u64,
    /// Who took it: unique to each taking, so that a write of it is recognised.
    pub holder: u64,
    /// The fencing token it was taken with, its writer's placement's, which no lower one takes the
    /// head from (TASK-39.7); `u64::MAX` once deleted.
    pub token: u64,
    /// The number of segments the cell holds: 0 to `end`, without gaps.
    pub end: u64,
    /// cladefs: the swaps of the head before this one ([`crate::head`]): one more each swap, so
    /// that every write of the head writes bytes of its own. A backend that conditions a write on
    /// an ETag of the object's bytes (S3's MD5) then never takes a delayed write, conditional on a
    /// version the head held, for one it holds again: a share then an unshare would bring back
    /// the bytes, and the ETag, of before.
    pub swaps: u64,
    /// The epochs of the writers of those segments, in runs: from each run's first number on, to
    /// the next run's, the segments are of its epoch. A run a takeover, at most.
    pub runs: Vec<(u64, u64)>,
    /// The cell's newest checkpoint, by its number and its writer's epoch, if it has one.
    pub checkpoint: Option<(u64, u64)>,
    /// cladefs: the cell's versions, oldest first (doc-18, TASK-476): each a name for its state
    /// as of a segment it names, kept for as long as it names it. The acknowledgement naming a
    /// segment names the versions cut at its end, in the same swap; a takeover names what the
    /// head did; its writer drops one by a swap; a deletion's final head names none.
    pub versions: Vec<Version>,
    /// cladefs: whether the cell is replicated, and how (doc-21, TASK-537): its commits on f+1 of
    /// 2f+1 hosts' disks before the bucket. None, as every cell was before, for a cell whose
    /// commits are durable off their host once uploaded alone. Given by a taking
    /// ([`crate::head::Taking::replication`]); its configuration swapped by its writer.
    pub replication: Option<Replication>,
    /// cladefs: whether the cell commits to an appendable fast WAL bucket (doc-29): S3 Express One
    /// Zone or GCS Rapid Storage, keeping compute nodes stateless cache-only. Mutually exclusive
    /// with active peer replication (`f >= 1`). `active` stays pointing to the previous epoch's
    /// fast WAL across a takeover until the taker fences, recovers, flushes recovered commits to
    /// cold segments, and switches `active` in the same head CAS.
    pub fast_wal: Option<FastWal>,
    /// cladefs: host incarnation currently preparing an ephemeral-to-bucket promotion (board 14975,
    /// board 15005, v36): `Some(incarnation)` while the cell's head is staged before cutover
    /// (fencing non-promotion takes without overloading `token == u64::MAX`, and letting the
    /// collector reap the stranded head + segments if `incarnation` is decommissioned), cleared
    /// atomically to `None` on cutover (`Writer::acknowledge_with_checkpoint`).
    pub promoting: Option<u64>,
    /// cladefs (format 39): the epoch the cell's first claim opened, as its record says; none for
    /// a cell never opened by a claim, and for heads of older formats ([`Head::opened_epoch`]).
    pub opened: Option<u64>,
    /// cladefs (format 39): the versions dropped that the state's `end` does not cover the cutting
    /// segments of ([`EpochState::dropped`]), so that a taker counting segments past it does not
    /// bring them back.
    pub dropped: Vec<u64>,
    /// cladefs (format 39): the progress a 38 head held when a claim converted it ([`Record::legacy`]),
    /// as the record keeps it.
    pub legacy: Option<EpochState>,
    /// cladefs (format 39): the state the progress is read from, by its epoch and number; none if
    /// from [`Head::legacy`], from no state, or of a head of an older format.
    pub state: Option<(u64, u64)>,
    /// cladefs: the keys of each epoch's objects (doc-33, Keys): its record's
    /// [`Record::paths_from`]; every epoch's flat for a head of 38 or older ([`Paths::FLAT`]).
    pub paths: Paths,
    /// cladefs: the keys of its origin's epochs, its parent's paths as its fork read them
    /// ([`Record::origin_paths_from`]); none known of a head of 38 or older, nor of a record a take
    /// converted from one: its parent's bucket may be gated apart, and its origin's checkpoint
    /// at either layout's key (doc-33, Keys).
    pub origin_paths: Option<Paths>,
    /// cladefs (format 39): the level its maker made the cell at, as its record names it
    /// ([`Record::level`], board 16425); none for a cell made without fast WAL, a record written
    /// before it named it, and heads of older formats.
    pub level: Option<Fsync>,
    /// cladefs (format 40, board 16717): RFC 9562 UUIDv7 identifying the POSIX WAL volume that
    /// may currently hold acknowledged commits not yet uploaded to object storage for this cell.
    /// Written via CAS before acknowledging WAL-backed commits and cleared via CAS as soon as
    /// cold uploads catch up (or on clean close / startup drain). Always `None` on formats <= 39
    /// and on deleted/shredded/unclaimed cells.
    pub wal: Option<[u8; 16]>,
}

/// cladefs: host-shared multi-cell fast WAL stream coordinates (`bucket layout` v38, `storage`
/// >= 5). When [`ActiveWal::shared`] is `Some`, this cell's commits for [`ActiveWal::epoch`] are
/// multiplexed into `hosts/<host_incarnation>/wal/<stream_epoch>/<segment>` starting at
/// `start_seg`, with each cell's inner payload still encrypted and authenticated under that cell's
/// own DEK (`doc-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct SharedWal {
    pub host_incarnation: u64,
    pub stream_epoch: u64,
    pub start_seg: u64,
    /// cladefs (format 39, `fast wal` v3, board 16189, doc-33 "Fast WAL v3"): the stream's key K,
    /// wrapped under this cell's DEK, which authenticates everything of the stream a recovery
    /// trusts; none for a stream of `fast wal` v2, which a 38 head named, or a 39 state carrying
    /// what one named (its first state since the ratchet).
    pub key: Option<SharedWalKey>,
}

/// cladefs: a host-shared fast WAL stream's key K (`fast wal` v3, doc-33): 32 random bytes the
/// host drew for its `(host_incarnation, stream_epoch)`, wrapped with AES-KW (RFC 3394) under the
/// cell's DEK of generation `dek_generation`, as KEKs wrap DEKs (doc-16).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct SharedWalKey {
    pub dek_generation: u32,
    #[serde(with = "wrapped_key")]
    pub wrapped: [u8; extent_keys::WRAPPED_LEN],
}

impl std::fmt::Debug for SharedWalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedWalKey")
            .field("dek_generation", &self.dek_generation)
            .field("wrapped", &self.wrapped.as_slice())
            .finish()
    }
}

/// cladefs: a wrapped key's 40 bytes as serde writes a fixed array, one after another, with no
/// length (serde's own arrays stop at 32).
mod wrapped_key {
    use serde::de::{Error as _, SeqAccess, Visitor};
    use serde::ser::SerializeTuple as _;
    use serde::{Deserializer, Serializer};

    const LEN: usize = extent_keys::WRAPPED_LEN;

    /// Its layout, as `formats::TypeFingerprint` fingerprints a field serialized through it: the array's.
    pub(super) fn fingerprint<T: formats::TypeFingerprint>() -> String {
        T::fingerprint()
    }

    pub(super) fn serialize<S: Serializer>(bytes: &[u8; LEN], to: S) -> Result<S::Ok, S::Error> {
        let mut tuple = to.serialize_tuple(LEN)?;
        for byte in bytes {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<[u8; LEN], D::Error> {
        struct Bytes;
        impl<'de> Visitor<'de> for Bytes {
            type Value = [u8; LEN];
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{LEN} bytes")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = [0; LEN];
                for (at, byte) in bytes.iter_mut().enumerate() {
                    *byte =
                        seq.next_element()?.ok_or_else(|| A::Error::invalid_length(at, &self))?;
                }
                Ok(bytes)
            }
        }
        from.deserialize_tuple(LEN, Bytes)
    }
}

/// cladefs: the currently active fast WAL epoch, bucket URL, and optional host-shared stream
/// coordinates recorded in [`Head::fast_wal`] (doc-29, `bucket layout` v38). Keeping `bucket` in
/// the head lets a taker in another availability zone fence and recover the previous writer's
/// zonal fast WAL before switching to its own local zonal bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct ActiveWal {
    pub epoch: u64,
    pub bucket: String,
    pub shared: Option<SharedWal>,
}

/// cladefs: a cell's fast WAL configuration in [`Head::fast_wal`] (doc-29).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct FastWal {
    /// What a guest's `fsync` waits for on this cell: [`Fsync::Ordered`] or [`Fsync::FastWal`].
    pub fsync: Fsync,
    /// The active fast WAL epoch and bucket URL that may contain commits not yet acknowledged in
    /// the cold bucket head. None until the writer activates its WAL (or after recovery completes
    /// when disabling fast WAL).
    pub active: Option<ActiveWal>,
}

/// cladefs: what a guest's fsync waits for in a cell (doc-12, doc-21, doc-29, board 16717): its
/// commit's level. The sync family (sync, syncfs, unmount) waits for [`Fsync::Wal`] in a POSIX
/// WAL cell, and for its upload in an [`Fsync::Ordered`] cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub enum Fsync {
    /// In the daemon's memory, in order: survives what leaves the daemon alive.
    #[default]
    Ordered,
    /// On f+1 members' disks (or uploaded): survives the writer's host (retired, kept for frozen
    /// v31..=39 decoders).
    Replicated,
    /// Appended to the cell's fast WAL in appendable zonal object storage (retired, kept for
    /// frozen v35..=39 decoders).
    FastWal,
    /// Appended and `fdatasync`ed to the host's POSIX WAL volume (local NVMe or attached zonal
    /// block storage) with the WAL's UUIDv7 CAS-recorded in `<C>head` (board 16717).
    Wal,
}

/// Frozen format 31 head types, kept for decoding existing version 31 heads (doc-28).
pub(crate) mod v31 {
    use super::{CellId, Configuration, Version};
    use formats::TypeFingerprint;
    use serde::{Deserialize, Serialize};

    #[derive(
        Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint,
    )]
    pub(crate) enum Fsync {
        #[default]
        Ordered,
        Local,
        Replicated,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Wish {
        pub(crate) f: u8,
        pub(crate) fsync: Fsync,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Replication {
        pub(crate) wish: Wish,
        pub(crate) configuration: Option<Configuration>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Head {
        pub(crate) format: u32,
        pub(crate) owner: u64,
        pub(crate) made: crate::record::Made,
        pub(crate) kind: Option<crate::cell::KindV1>,
        pub(crate) keks: Vec<crate::keys::Kek>,
        pub(crate) shredded: bool,
        pub(crate) deks: Vec<crate::keys::Dek>,
        pub(crate) inherited: Vec<crate::keys::InheritedDek>,
        pub(crate) epoch: u64,
        pub(crate) holder: u64,
        pub(crate) token: u64,
        pub(crate) end: u64,
        pub(crate) swaps: u64,
        pub(crate) runs: Vec<(u64, u64)>,
        pub(crate) checkpoint: Option<(u64, u64)>,
        pub(crate) versions: Vec<Version>,
        pub(crate) replication: Option<Replication>,
    }

    impl Head {
        pub(crate) fn into_current(self, cell: CellId) -> super::Head {
            let replication = self.replication.map(|replication| {
                let fsync = match replication.wish.fsync {
                    Fsync::Ordered => super::Fsync::Ordered,
                    Fsync::Local => {
                        log::warn!(
                            "cladefs: cell {cell}'s format 31 head uses removed Fsync::Local; \
                             treating as Fsync::Ordered"
                        );
                        super::Fsync::Ordered
                    }
                    Fsync::Replicated => super::Fsync::Replicated,
                };
                super::Replication {
                    wish: super::Wish { f: replication.wish.f, fsync },
                    configuration: replication.configuration,
                }
            });
            super::Head {
                format: self.format,
                owner: self.owner,
                made: self.made,
                kind: self.kind.map(crate::cell::KindV1::into_current),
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
                replication,
                fast_wal: None,
                promoting: None,
                ..super::Head::default()
            }
        }
    }
}

/// Frozen format 32 head types, kept for decoding existing version 32 heads (doc-28, doc-29).
pub(crate) mod v32 {
    use super::{Configuration, Version};
    use formats::TypeFingerprint;
    use serde::{Deserialize, Serialize};

    #[derive(
        Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint,
    )]
    pub(crate) enum Fsync {
        #[default]
        Ordered,
        Replicated,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Wish {
        pub(crate) f: u8,
        pub(crate) fsync: Fsync,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Replication {
        pub(crate) wish: Wish,
        pub(crate) configuration: Option<Configuration>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Head {
        pub(crate) format: u32,
        pub(crate) owner: u64,
        pub(crate) made: crate::record::Made,
        pub(crate) kind: Option<crate::cell::KindV1>,
        pub(crate) keks: Vec<crate::keys::Kek>,
        pub(crate) shredded: bool,
        pub(crate) deks: Vec<crate::keys::Dek>,
        pub(crate) inherited: Vec<crate::keys::InheritedDek>,
        pub(crate) epoch: u64,
        pub(crate) holder: u64,
        pub(crate) token: u64,
        pub(crate) end: u64,
        pub(crate) swaps: u64,
        pub(crate) runs: Vec<(u64, u64)>,
        pub(crate) checkpoint: Option<(u64, u64)>,
        pub(crate) versions: Vec<Version>,
        pub(crate) replication: Option<Replication>,
    }

    impl Head {
        pub(crate) fn into_current(self) -> super::Head {
            let replication = self.replication.map(|replication| {
                let fsync = match replication.wish.fsync {
                    Fsync::Ordered => super::Fsync::Ordered,
                    Fsync::Replicated => super::Fsync::Replicated,
                };
                super::Replication {
                    wish: super::Wish { f: replication.wish.f, fsync },
                    configuration: replication.configuration,
                }
            });
            super::Head {
                format: self.format,
                owner: self.owner,
                made: self.made,
                kind: self.kind.map(crate::cell::KindV1::into_current),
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
                replication,
                fast_wal: None,
                promoting: None,
                ..super::Head::default()
            }
        }
    }
}

/// Frozen format 35 head type, kept for reading existing v35 heads and encoding heads on buckets
/// whose `storage` ratchet is still at version 1 (doc-28, board 15005).
pub(crate) mod v35 {
    use super::{Version, v37, v39};
    use formats::TypeFingerprint;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Head {
        pub(crate) format: u32,
        pub(crate) owner: u64,
        pub(crate) made: crate::record::Made,
        pub(crate) kind: Option<crate::cell::KindV1>,
        pub(crate) keks: Vec<crate::keys::Kek>,
        pub(crate) shredded: bool,
        pub(crate) deks: Vec<crate::keys::Dek>,
        pub(crate) inherited: Vec<crate::keys::InheritedDek>,
        pub(crate) epoch: u64,
        pub(crate) holder: u64,
        pub(crate) token: u64,
        pub(crate) end: u64,
        pub(crate) swaps: u64,
        pub(crate) runs: Vec<(u64, u64)>,
        pub(crate) checkpoint: Option<(u64, u64)>,
        pub(crate) versions: Vec<Version>,
        pub(crate) replication: Option<v39::Replication>,
        pub(crate) fast_wal: Option<v37::FastWal>,
    }

    impl Head {
        pub(crate) fn into_current(self) -> super::Head {
            super::Head {
                format: self.format,
                owner: self.owner,
                made: self.made,
                kind: self.kind.map(crate::cell::KindV1::into_current),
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
                fast_wal: self.fast_wal.map(v37::FastWal::into_current),
                promoting: None,
                ..super::Head::default()
            }
        }

        pub(crate) fn try_from_current(head: &super::Head) -> Option<Self> {
            let kind = match head.kind {
                Some(kind) => Some(crate::cell::KindV1::try_from_current(kind)?),
                None => None,
            };
            let replication = match &head.replication {
                Some(r) => Some(v39::Replication::try_from_current(r)?),
                None => None,
            };
            let fast_wal = match &head.fast_wal {
                Some(fw) => Some(v37::FastWal::try_from_current(fw)?),
                None => None,
            };
            Some(Self {
                format: super::FORMAT_STORAGE_V1,
                owner: head.owner,
                made: head.made,
                kind,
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
            })
        }
    }
}

/// Frozen format 36 head type, kept for reading existing v36 heads and encoding heads on buckets
/// whose `storage` ratchet is still at version 2 (doc-28, before `Kind::Disk` at storage v3).
pub(crate) mod v36 {
    use super::{Version, v37, v39};
    use formats::TypeFingerprint;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Head {
        pub(crate) format: u32,
        pub(crate) owner: u64,
        pub(crate) made: crate::record::Made,
        pub(crate) kind: Option<crate::cell::KindV1>,
        pub(crate) keks: Vec<crate::keys::Kek>,
        pub(crate) shredded: bool,
        pub(crate) deks: Vec<crate::keys::Dek>,
        pub(crate) inherited: Vec<crate::keys::InheritedDek>,
        pub(crate) epoch: u64,
        pub(crate) holder: u64,
        pub(crate) token: u64,
        pub(crate) end: u64,
        pub(crate) swaps: u64,
        pub(crate) runs: Vec<(u64, u64)>,
        pub(crate) checkpoint: Option<(u64, u64)>,
        pub(crate) versions: Vec<Version>,
        pub(crate) replication: Option<v39::Replication>,
        pub(crate) fast_wal: Option<v37::FastWal>,
        pub(crate) promoting: Option<u64>,
    }

    impl Head {
        pub(crate) fn into_current(self) -> super::Head {
            super::Head {
                format: self.format,
                owner: self.owner,
                made: self.made,
                kind: self.kind.map(crate::cell::KindV1::into_current),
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
                fast_wal: self.fast_wal.map(v37::FastWal::into_current),
                promoting: self.promoting,
                ..super::Head::default()
            }
        }

        pub(crate) fn try_from_current(head: &super::Head) -> Option<Self> {
            let kind = match head.kind {
                Some(kind) => Some(crate::cell::KindV1::try_from_current(kind)?),
                None => None,
            };
            let replication = match &head.replication {
                Some(r) => Some(v39::Replication::try_from_current(r)?),
                None => None,
            };
            let fast_wal = match &head.fast_wal {
                Some(fw) => Some(v37::FastWal::try_from_current(fw)?),
                None => None,
            };
            Some(Self {
                format: super::FORMAT_STORAGE_V2,
                owner: head.owner,
                made: head.made,
                kind,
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
}

/// Frozen format 37 head and fast-WAL types, kept for reading existing v35..=v37 heads and
/// encoding heads on buckets whose `storage` ratchet is at version 3 or 4 (doc-28, before
/// `ActiveWal::shared` at storage v5).
pub(crate) mod v37 {
    use super::{Version, v39};
    use formats::TypeFingerprint;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct ActiveWal {
        pub(crate) epoch: u64,
        pub(crate) bucket: String,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct FastWal {
        pub(crate) fsync: v39::Fsync,
        pub(crate) active: Option<ActiveWal>,
    }

    impl FastWal {
        pub(crate) fn into_current(self) -> super::FastWal {
            super::FastWal {
                fsync: self.fsync.into_current(),
                active: self.active.map(|a| super::ActiveWal {
                    epoch: a.epoch,
                    bucket: a.bucket,
                    shared: None,
                }),
            }
        }

        pub(crate) fn try_from_current(fw: &super::FastWal) -> Option<Self> {
            let fsync = v39::Fsync::try_from_current(fw.fsync)?;
            let active = match &fw.active {
                Some(a) => {
                    if a.shared.is_some() {
                        return None;
                    }
                    Some(ActiveWal { epoch: a.epoch, bucket: a.bucket.clone() })
                }
                None => None,
            };
            Some(Self { fsync, active })
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Head {
        pub(crate) format: u32,
        pub(crate) owner: u64,
        pub(crate) made: crate::record::Made,
        pub(crate) kind: Option<crate::cell::Kind>,
        pub(crate) keks: Vec<crate::keys::Kek>,
        pub(crate) shredded: bool,
        pub(crate) deks: Vec<crate::keys::Dek>,
        pub(crate) inherited: Vec<crate::keys::InheritedDek>,
        pub(crate) epoch: u64,
        pub(crate) holder: u64,
        pub(crate) token: u64,
        pub(crate) end: u64,
        pub(crate) swaps: u64,
        pub(crate) runs: Vec<(u64, u64)>,
        pub(crate) checkpoint: Option<(u64, u64)>,
        pub(crate) versions: Vec<Version>,
        pub(crate) replication: Option<v39::Replication>,
        pub(crate) fast_wal: Option<FastWal>,
        pub(crate) promoting: Option<u64>,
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

        pub(crate) fn try_from_current(head: &super::Head) -> Option<Self> {
            let replication = match &head.replication {
                Some(r) => Some(v39::Replication::try_from_current(r)?),
                None => None,
            };
            let fast_wal = match &head.fast_wal {
                Some(fw) => Some(FastWal::try_from_current(fw)?),
                None => None,
            };
            Some(Self {
                format: super::FORMAT_STORAGE_V3,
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
}

/// Frozen format 38 head (doc-28): the one object a cell's head was before 39 split it into the
/// taking [`Record`] and per-epoch [`EpochState`]s, written still on buckets whose `storage` ratchet
/// is at version 5, and read through [`Head`].
pub mod v38 {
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
}

/// Frozen format 39 types (doc-28, board 16717): 3-variant [`Fsync`] (`Ordered`, `Replicated`,
/// `FastWal`), [`Record`] without `wal: Option<[u8; 16]>`, and [`EpochState`], kept for decoding
/// existing format 35..=39 objects and encoding format 39 objects on buckets gated at `storage` v6.
pub(crate) mod v39 {
    use super::{ActiveWal, Configuration, Version};
    use formats::TypeFingerprint;
    use serde::{Deserialize, Serialize};

    #[derive(
        Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint,
    )]
    pub(crate) enum Fsync {
        #[default]
        Ordered,
        Replicated,
        FastWal,
    }

    impl Fsync {
        pub(crate) fn into_current(self) -> super::Fsync {
            match self {
                Self::Ordered => super::Fsync::Ordered,
                Self::Replicated => super::Fsync::Replicated,
                Self::FastWal => super::Fsync::FastWal,
            }
        }

        pub(crate) fn try_from_current(fsync: super::Fsync) -> Option<Self> {
            match fsync {
                super::Fsync::Ordered => Some(Self::Ordered),
                super::Fsync::Replicated => Some(Self::Replicated),
                super::Fsync::FastWal => Some(Self::FastWal),
                super::Fsync::Wal => None,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Wish {
        pub(crate) f: u8,
        pub(crate) fsync: Fsync,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Replication {
        pub(crate) wish: Wish,
        pub(crate) configuration: Option<Configuration>,
    }

    impl Replication {
        pub(crate) fn into_current(self) -> super::Replication {
            super::Replication {
                wish: super::Wish { f: self.wish.f, fsync: self.wish.fsync.into_current() },
                configuration: self.configuration,
            }
        }

        pub(crate) fn try_from_current(r: &super::Replication) -> Option<Self> {
            Some(Self {
                wish: Wish { f: r.wish.f, fsync: Fsync::try_from_current(r.wish.fsync)? },
                configuration: r.configuration.clone(),
            })
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct FastWal {
        pub(crate) fsync: Fsync,
        pub(crate) active: Option<ActiveWal>,
    }

    impl FastWal {
        pub(crate) fn into_current(self) -> super::FastWal {
            super::FastWal { fsync: self.fsync.into_current(), active: self.active }
        }

        pub(crate) fn try_from_current(fw: &super::FastWal) -> Option<Self> {
            Some(Self { fsync: Fsync::try_from_current(fw.fsync)?, active: fw.active.clone() })
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct EpochState {
        pub(crate) format: u32,
        pub(crate) epoch: u64,
        pub(crate) n: u64,
        pub(crate) end: u64,
        pub(crate) runs: Vec<(u64, u64)>,
        pub(crate) closed_end: u64,
        pub(crate) checkpoint: Option<(u64, u64)>,
        pub(crate) versions: Vec<Version>,
        pub(crate) dropped: Vec<u64>,
        pub(crate) fast_wal: Option<FastWal>,
    }

    impl EpochState {
        pub(crate) fn into_current(self) -> super::EpochState {
            super::EpochState {
                format: self.format,
                epoch: self.epoch,
                n: self.n,
                end: self.end,
                runs: self.runs,
                closed_end: self.closed_end,
                checkpoint: self.checkpoint,
                versions: self.versions,
                dropped: self.dropped,
                fast_wal: self.fast_wal.map(FastWal::into_current),
            }
        }

        pub(crate) fn try_from_current(state: &super::EpochState) -> Option<Self> {
            let fast_wal = match &state.fast_wal {
                Some(fw) => Some(FastWal::try_from_current(fw)?),
                None => None,
            };
            Some(Self {
                format: super::FORMAT_STORAGE_V6,
                epoch: state.epoch,
                n: state.n,
                end: state.end,
                runs: state.runs.clone(),
                closed_end: state.closed_end,
                checkpoint: state.checkpoint,
                versions: state.versions.clone(),
                dropped: state.dropped.clone(),
                fast_wal,
            })
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub(crate) struct Record {
        pub(crate) format: u32,
        pub(crate) owner: u64,
        pub(crate) made: crate::record::Made,
        pub(crate) kind: Option<crate::cell::Kind>,
        pub(crate) keks: Vec<crate::keys::Kek>,
        pub(crate) shredded: bool,
        pub(crate) deks: Vec<crate::keys::Dek>,
        pub(crate) inherited: Vec<crate::keys::InheritedDek>,
        pub(crate) epoch: u64,
        pub(crate) holder: u64,
        pub(crate) token: u64,
        pub(crate) swaps: u64,
        pub(crate) promoting: Option<u64>,
        pub(crate) opened: Option<u64>,
        pub(crate) legacy: Option<EpochState>,
        pub(crate) paths_from: u64,
        pub(crate) origin_paths_from: Option<u64>,
        pub(crate) level: Option<Fsync>,
    }

    impl Record {
        pub(crate) fn try_from_current(record: &super::Record) -> Option<Self> {
            if record.wal.is_some() {
                return None;
            }
            let level = match record.level {
                Some(level) => Some(Fsync::try_from_current(level)?),
                None => None,
            };
            let legacy = match &record.legacy {
                Some(legacy) => Some(EpochState::try_from_current(legacy)?),
                None => None,
            };
            Some(Self {
                format: super::FORMAT_STORAGE_V6,
                owner: record.owner,
                made: record.made,
                kind: record.kind,
                keks: record.keks.clone(),
                shredded: record.shredded,
                deks: record.deks.clone(),
                inherited: record.inherited.clone(),
                epoch: record.epoch,
                holder: record.holder,
                token: record.token,
                swaps: record.swaps,
                promoting: record.promoting,
                opened: record.opened,
                legacy,
                paths_from: record.paths_from,
                origin_paths_from: record.origin_paths_from,
                level,
            })
        }
    }
}

/// cladefs: a cell's taking record, format 39+ (doc-33, board 16319; format 40 adds `wal`, board
/// 16717): its head object, which holds what a take, a deletion, a shred, a key rotation, a
/// promotion's cutover, and a POSIX WAL attach/detach change, with the condition every head write
/// has (S3 If-Match, GCS generation, Azure ETag). A writer's progress is in its [`EpochState`]s;
/// no ordinary commit writes the record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Record {
    /// [`FORMAT`], 39 or later, first, as every head's.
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
    /// One more each write, so that every write of the record writes bytes of its own (S3's ETag
    /// is the bytes' MD5, and record writes can repeat bytes: a promotion handed A to B to A).
    pub swaps: u64,
    pub promoting: Option<u64>,
    /// The epoch a cell's first claim opened, set by that claim alone (a cell never opened, with
    /// nothing to carry, opens at its claim): until that epoch's writer writes a state, readers
    /// find it here; once any state is written, the newest state's epoch is the one opened.
    pub opened: Option<u64>,
    /// The progress the 38 head held that the first claim since the ratchet converted (doc-33,
    /// Format and ratchet): read as its epoch's state until a state of a 39 epoch lands, so that a
    /// taker crashing before its first state leaves the next one all the 38 head named.
    pub legacy: Option<EpochState>,
    /// The first epoch whose objects are under `<C>e/<E>/` (doc-33, Keys; [`Paths`]): 1 for a cell
    /// made of 39, the claim's epoch for a cell of 38 that a take converted, whose epochs before it
    /// keep format 38's flat keys. Only an offline move of an epoch's objects lowers it, by a CAS
    /// of the record keeping its epoch and holder (board 16396); nothing raises it.
    pub paths_from: u64,
    /// Of a cell with an origin, its parent's `paths_from` as the fork read it (doc-33, Keys; the
    /// user, 2026-12-06, hotbed question 694): what its recovery keys the parent's checkpoint at
    /// its version by, with no read of the parent's bucket; `u64::MAX` for a parent of 38. A
    /// recovery finding that checkpoint gone, its parent's epoch moved since, reads the parent's
    /// record again. None for a cell of no origin, and where not known: a cell of 38 a take
    /// converted, whose parent's bucket may be gated apart, its origin's checkpoint at either
    /// layout's key, tried in turn.
    pub origin_paths_from: Option<u64>,
    /// The level its maker made the cell at (board 16425; the user, 2026-12-06, in conversation):
    /// `Ordered`, `FastWal`, or `Wal`, of a cell made at layout 39+; set by its making, and
    /// carried by every write of the record after, as `made` is. A record of 39 written before it
    /// ([`v39_first::Record`]) decodes naming none.
    pub level: Option<Fsync>,
    /// Format 40 (board 16717): RFC 9562 UUIDv7 naming the POSIX WAL volume that may hold
    /// acknowledged commits not yet uploaded to object storage for this cell. Always `None` on
    /// format 39 records and on deleted, shredded, promoting, or unclaimed (`epoch == 0`) records.
    pub wal: Option<[u8; 16]>,
}

/// cladefs: the taking record of format 39 as its first writers wrote it, before it named its
/// cell's level ([`Record::level`], board 16425): its fields, in order, which a format 39 record's
/// bytes begin with; frozen, so that a record they wrote is read ([`Record::decode`]).
pub mod v39_first {
    use super::v39;
    use formats::TypeFingerprint;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub struct Record {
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
        pub swaps: u64,
        pub promoting: Option<u64>,
        pub opened: Option<u64>,
        pub(crate) legacy: Option<v39::EpochState>,
        pub paths_from: u64,
        pub origin_paths_from: Option<u64>,
    }

    impl Record {
        /// The record, naming `level`: none of a record its first writers wrote.
        pub(crate) fn naming(self, level: Option<v39::Fsync>) -> super::Record {
            super::Record {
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
                swaps: self.swaps,
                promoting: self.promoting,
                opened: self.opened,
                legacy: self.legacy.map(v39::EpochState::into_current),
                paths_from: self.paths_from,
                origin_paths_from: self.origin_paths_from,
                level: level.map(v39::Fsync::into_current),
                wal: None,
            }
        }
    }
}

/// cladefs: what a cell's writer of `epoch` acknowledged, as of its `n`th state, format 39
/// (doc-33, board 16319): written at [`state`], once, after everything it names was acknowledged;
/// it counts once a GET of the record after it finds the record that writer's taking still.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct EpochState {
    /// [`FORMAT`], 39 or later, first.
    pub format: u32,
    /// Its writer's epoch, and its number: its key's ([`state`]), which a reader checks it holds.
    pub epoch: u64,
    pub n: u64,
    /// The cell's segments acknowledged: `0..end`, a lower bound of the cell's.
    pub end: u64,
    /// The runs of the epochs closed before `epoch`, each from its first segment on, to the next
    /// run's, the last to `closed_end`; segments `closed_end..end` are `epoch`'s.
    pub runs: Vec<(u64, u64)>,
    /// Where the closed epochs end: its first state's take froze it there.
    pub closed_end: u64,
    /// The newest checkpoint named, by its segment and its writer's epoch.
    pub checkpoint: Option<(u64, u64)>,
    /// The cell's versions, oldest first.
    pub versions: Vec<Version>,
    /// The versions dropped whose cutting segments `end` does not cover yet: a taker counting
    /// segments past `end` does not bring them back from their footers (rule `dropped_named`).
    pub dropped: Vec<u64>,
    /// The cell's fast WAL, its active one among it (doc-29).
    pub fast_wal: Option<FastWal>,
}

impl Record {
    /// `head`'s record: what its taking holds, its progress none of. Of this format, 40.
    pub fn of(head: &Head) -> Self {
        Self {
            format: FORMAT.current,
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
            swaps: head.swaps,
            promoting: head.promoting,
            opened: head.opened,
            legacy: head.legacy.clone(),
            paths_from: head.paths.from,
            origin_paths_from: head.origin().and(head.origin_paths).map(|paths| paths.from),
            level: head.level,
            wal: head.wal,
        }
    }

    pub fn deleted(&self) -> bool {
        self.epoch == Head::FINAL
    }

    /// The record of `cell` that `bytes` encode, of format 39 or later: refused as corrupt if what
    /// it says can't be (an untrusted bucket's object, as a head is).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(cell: CellId, bytes: &[u8]) -> Result<Self, crate::Error> {
        let format: u32 = decode(bytes.get(..4).unwrap_or(bytes))?;
        let format = FORMAT.check(format).map_err(|_| crate::Error::Format { cell, format })?;
        let record = match format {
            39 => Self::decode_v39_fields(bytes)?,
            40 | 41 => decode::<Self>(bytes)?,
            _ => return Err(crate::Error::Format { cell, format }),
        };
        let corrupt = |what: String| Err(crate::Error::Corrupt(format!("{cell}'s record: {what}")));
        if record.epoch == Head::FINAL.saturating_sub(1) {
            return corrupt(format!("live epoch {} exhausted (adjacent to FINAL)", record.epoch));
        }
        if record.swaps == u64::MAX {
            return corrupt("swaps counter exhausted".into());
        }
        if record.promoting.is_some() && record.deleted() {
            return corrupt(format!("promoting {:?} once deleted", record.promoting));
        }
        if let Some(opened) = record.opened
            && (opened == 0
                || opened >= Head::FINAL.saturating_sub(1)
                || (!record.deleted() && opened > record.epoch))
        {
            return corrupt(format!("opened {opened} at epoch {}", record.epoch));
        }
        if let Some(legacy) = &record.legacy {
            legacy.check(cell)?;
            if legacy.epoch >= record.epoch {
                return corrupt(format!("legacy of epoch {} at {}", legacy.epoch, record.epoch));
            }
        }
        if record.made.origin().is_some_and(|origin| origin.parent == cell) {
            return corrupt("names the cell itself as its origin".into());
        }
        // Its first epoch under its own path: 1, or a converting claim's, never past the record's
        // epoch (a deleted record keeps the one it had).
        if record.paths_from == 0
            || (!record.deleted() && record.paths_from > record.epoch.max(1))
            || record.paths_from >= Head::FINAL.saturating_sub(1)
        {
            return corrupt(format!("paths from {} at epoch {}", record.paths_from, record.epoch));
        }
        // Its origin's paths, a cell's of an origin alone, from 1 on.
        if (record.origin_paths_from.is_some() && record.made.origin().is_none())
            || record.origin_paths_from == Some(0)
        {
            return corrupt(format!(
                "origin paths {:?} of {:?}",
                record.origin_paths_from, record.made
            ));
        }
        // Its level (board 16425, board 16717, review 899 #5291):
        // - `Fsync::Replicated` is retired and never valid.
        // - `Fsync::Ordered` / `Fsync::FastWal` came only from layout 39+ creation (`opened ==
        //   Some(1)` and no `legacy` layout-38 bridge).
        // - `Fsync::Wal` (v40+) may be enabled on a cell converted from layout 38 after ratcheting
        //   to storage v7 (`legacy.is_some()` or `paths_from > 1` once state clears `legacy`),
        //   while still refusing unclaimed (`epoch == 0`) or never-opened (`opened == None &&
        //   legacy == None && paths_from <= 1`) records.
        if let Some(level) = record.level {
            let invalid = match level {
                Fsync::Replicated => true,
                Fsync::Wal => {
                    record.epoch == 0
                        || (record.opened.is_none()
                            && record.legacy.is_none()
                            && record.paths_from <= 1)
                }
                Fsync::Ordered | Fsync::FastWal => {
                    record.opened != Some(1) || record.legacy.is_some()
                }
            };
            if invalid {
                return corrupt(format!(
                    "level {level:?} of a cell epoch {}, opened {:?}, legacy {}, paths_from {}",
                    record.epoch,
                    record.opened,
                    record.legacy.is_some(),
                    record.paths_from
                ));
            }
        }
        // Format 40 POSIX WAL identity (board 16717): must be a valid RFC 9562 UUIDv7 and present
        // only on an active, claimed, non-deleted, non-shredded, non-promoting record.
        if let Some(wal) = record.wal {
            if !is_valid_wal_uuid(wal) {
                return corrupt(format!("invalid WAL UUIDv7 {}", format_wal_uuid(wal)));
            }
            if record.deleted()
                || record.shredded
                || record.epoch == 0
                || record.promoting.is_some()
            {
                return corrupt(format!(
                    "WAL {} on non-active record (epoch {}, shredded {}, promoting {:?})",
                    format_wal_uuid(wal),
                    record.epoch,
                    record.shredded,
                    record.promoting
                ));
            }
        }
        Ok(record)
    }

    /// Decodes a frozen format 39 taking record's fields, unchecked: [`v39_first::Record`]'s,
    /// then, from the writers that name it on, its level (`Option<v39::Fsync>`, board 16425):
    /// bytes ending with the first ones name none. Nothing may follow.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn decode_v39_fields(bytes: &[u8]) -> Result<Self, crate::Error> {
        let options = bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes();
        // A reader of a slice, which a read moves past what it read.
        let mut rest = bytes;
        let first: v39_first::Record = options
            .deserialize_from(&mut rest)
            .map_err(|error| crate::Error::Corrupt(error.to_string()))?;
        let level = match rest.is_empty() {
            true => None,
            false => decode::<Option<v39::Fsync>>(rest)?,
        };
        Ok(first.naming(level))
    }

    /// Encodes `self` for a bucket gated at `storage` (doc-28, board 16717, board 16957): writes
    /// format 40/41 when `storage >= STORAGE_WAL`, or frozen format 39 ([`v39::Record`]) when
    /// `storage == STORAGE_EPOCH_STATES` (refusing `wal.is_some()` or `level == Some(Fsync::Wal)`
    /// with [`crate::Error::FormatGated`]).
    pub fn encode_for_storage(&self, storage: u32) -> Result<(u32, Vec<u8>), crate::Error> {
        if storage >= STORAGE_WAL {
            let format = format_for_storage(storage);
            return Ok((format, encode(&Self { format, ..self.clone() })));
        }
        if storage < STORAGE_EPOCH_STATES {
            return Err(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_EPOCH_STATES,
                gated: storage,
            });
        }
        let v39 = v39::Record::try_from_current(self).ok_or(crate::Error::FormatGated {
            family: "storage",
            needed: STORAGE_WAL,
            gated: storage,
        })?;
        Ok((FORMAT_STORAGE_V6, encode(&v39)))
    }

    /// Encodes `self` at [`FORMAT.current`] (test/testing helper only; production writers must
    /// call [`Self::encode_for_storage`] with the bucket's storage gate, doc-28).
    #[cfg(any(test, feature = "testing"))]
    pub fn encode(&self) -> Vec<u8> {
        encode(&Self { format: FORMAT.current, ..self.clone() })
    }
}

impl EpochState {
    /// The state of the writer of `epoch`, its `n`th, naming what `head` holds: its runs of other
    /// epochs closed, and its segments of `epoch`'s after them.
    pub fn of(head: &Head, epoch: u64, n: u64) -> Self {
        let mut runs = head.runs.clone();
        let closed_end = match runs.last() {
            Some(&(from, last)) if last == epoch => {
                runs.pop();
                from
            }
            _ => head.end,
        };
        Self {
            format: FORMAT.current,
            epoch,
            n,
            end: head.end,
            runs,
            closed_end,
            checkpoint: head.checkpoint,
            versions: head.versions.clone(),
            dropped: head.dropped.clone(),
            fast_wal: head.fast_wal.clone(),
        }
    }

    /// The runs it names, those of `epoch`'s among them: every segment of `0..end`.
    pub fn all_runs(&self) -> Vec<(u64, u64)> {
        let mut runs = self.runs.clone();
        if self.end > self.closed_end {
            runs.push((self.closed_end, self.epoch));
        }
        runs
    }

    /// The state at `cell`'s key of `epoch`'s `n`th that `bytes` encode: refused as corrupt if it
    /// says it is another's, or what it says can't be.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(cell: CellId, epoch: u64, n: u64, bytes: &[u8]) -> Result<Self, crate::Error> {
        let format: u32 = decode(bytes.get(..4).unwrap_or(bytes))?;
        let format = FORMAT.check(format).map_err(|_| crate::Error::Format { cell, format })?;
        let state: Self = match format {
            39 => decode::<v39::EpochState>(bytes)?.into_current(),
            40 | 41 => decode(bytes)?,
            _ => return Err(crate::Error::Format { cell, format }),
        };
        if (state.epoch, state.n) != (epoch, n) {
            return Err(crate::Error::Corrupt(format!(
                "{}: holds the state of {}.{}",
                self::state(cell, epoch, n),
                state.epoch,
                state.n
            )));
        }
        state.check(cell)?;
        Ok(state)
    }

    /// Encodes `self` for a bucket gated at `storage` (doc-28): writes format 40/41 when
    /// `storage >= STORAGE_WAL`, or frozen format 39 ([`v39::EpochState`]) when `storage ==
    /// STORAGE_EPOCH_STATES`.
    pub fn encode_for_storage(&self, storage: u32) -> Result<(u32, Vec<u8>), crate::Error> {
        if storage >= STORAGE_WAL {
            let format = format_for_storage(storage);
            return Ok((format, encode(&Self { format, ..self.clone() })));
        }
        if storage < STORAGE_EPOCH_STATES {
            return Err(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_EPOCH_STATES,
                gated: storage,
            });
        }
        let v39 = v39::EpochState::try_from_current(self).ok_or(crate::Error::FormatGated {
            family: "storage",
            needed: STORAGE_WAL,
            gated: storage,
        })?;
        Ok((FORMAT_STORAGE_V6, encode(&v39)))
    }

    /// Encodes `self` at [`FORMAT.current`] (test/testing helper only; production writers must
    /// call [`Self::encode_for_storage`], doc-28).
    #[cfg(any(test, feature = "testing"))]
    pub fn encode(&self) -> Vec<u8> {
        encode(&Self { format: FORMAT.current, ..self.clone() })
    }

    /// Whether what it says can be: its runs name every segment of `0..closed_end`, in order, of
    /// closed epochs; its checkpoint and versions are of segments it names.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn check(&self, cell: CellId) -> Result<(), crate::Error> {
        let corrupt = |what: String| {
            Err(crate::Error::Corrupt(format!("{cell}'s state {}.{}: {what}", self.epoch, self.n)))
        };
        if self.epoch == 0 || self.epoch >= Head::FINAL.saturating_sub(1) || self.n == u64::MAX {
            return corrupt("no epoch's".into());
        }
        if self.end == u64::MAX || self.closed_end > self.end {
            return corrupt(format!("closed end {} past end {}", self.closed_end, self.end));
        }
        let from_zero = self.runs.first().is_none_or(|&(from, _)| from == 0);
        let ascending =
            self.runs.windows(2).all(|pair| matches!(pair, [(a, e), (b, f)] if a < b && e < f));
        let within =
            self.runs.iter().all(|&(from, run)| from < self.closed_end && run < self.epoch);
        let named = self.closed_end == 0 || !self.runs.is_empty();
        if !(from_zero && ascending && within && named) {
            return corrupt(format!(
                "runs {:?} not naming every segment to {}, in order",
                self.runs, self.closed_end
            ));
        }
        if self.checkpoint.is_some_and(|(segment, _)| segment >= self.end) {
            return corrupt(format!("checkpoint {:?} past end {}", self.checkpoint, self.end));
        }
        if self.versions.iter().any(|version| version.at >= self.end) {
            return corrupt(format!("a version past end {}", self.end));
        }
        if self.fast_wal.as_ref().is_some_and(|fw| fw.fsync == Fsync::Wal) {
            return corrupt("retired fast_wal field cannot carry Fsync::Wal".into());
        }
        if let Some(shared) =
            self.fast_wal.as_ref().and_then(|fw| fw.active.as_ref()).and_then(|a| a.shared)
            && (shared.host_incarnation == 0
                || shared.stream_epoch == 0
                || shared.start_seg == u64::MAX)
        {
            return corrupt(format!("invalid shared fast WAL coordinates {shared:?}"));
        }
        Ok(())
    }
}

/// cladefs: the most f a cell is replicated with: 2f+1 = 7 copies.
pub const MAX_F: u8 = 3;

/// cladefs: what a replicated cell asks for, as its taking gives it ([`Head::replication`]): its
/// f, and what its guest's fsync waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Wish {
    pub f: u8,
    pub fsync: Fsync,
}

impl Wish {
    /// A wish of `f` and `fsync`, unless `f` is past [`MAX_F`], `fsync` is [`Fsync::FastWal`] or
    /// [`Fsync::Wal`], or `fsync` waits for copies an f of 0 never makes.
    pub fn new(f: u8, fsync: Fsync) -> Option<Self> {
        (f <= MAX_F
            && !matches!(fsync, Fsync::FastWal | Fsync::Wal)
            && !(f == 0 && fsync == Fsync::Replicated))
            .then_some(Self { f, fsync })
    }
}

/// cladefs: a replicated cell's replication (doc-21): what it asks for, and the configuration
/// its writer's commits are replicated in, once it has one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Replication {
    pub wish: Wish,
    /// The active configuration: none until a writer installs one.
    pub configuration: Option<Configuration>,
}

/// cladefs: a configuration of a replicated cell (doc-21): its writer and 2f members, holding a
/// write-once log of the commits the head does not name yet. Made by a taking, or by its writer
/// replacing members, and active once the head names it. An f of 0, its writer alone, holds no
/// quorum: a taker of a cell whose head names it reads the bucket alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Configuration {
    /// Its number, greater than every configuration's before it in the cell.
    pub number: u64,
    /// The epoch of the writer that made it, the only one that appends to its log.
    pub epoch: u64,
    pub f: u8,
    /// Its members, its writer first.
    pub members: Vec<Member>,
}

/// cladefs: a member of a configuration (doc-21): a host, by its peer address, in one incarnation
/// of its replica directory, which a host that lost its disk, and the promises on it, is no more.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, TypeFingerprint)]
pub struct Member {
    /// `HOST:PORT`, as the hosts sharing the bucket name it (`CLADEFSD_PEERS`).
    pub address: String,
    pub incarnation: u64,
}

/// cladefs: a version a head names ([`Head::versions`], doc-18, doc-20): its ID, which the footer
/// of the segment making it named ([`NewVersion`]); the segment it is at and that segment's writer
/// `epoch` (board 6017); and whether forks of it may be of other tenants' cells (doc-7, Shared
/// versions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Version {
    pub id: u64,
    pub at: u64,
    pub epoch: u64,
    pub shared: bool,
}

/// cladefs: the most versions a head names (doc-18): an acknowledgement writes them all, 25 bytes
/// each, so that a head stays a few KB. A cut past it is refused, unless its window drops the
/// oldest.
pub const MAX_VERSIONS: usize = 256;

/// cladefs: what a record and the newest state read after it make ([`Head::joined`], doc-33).
#[derive(Debug)]
pub enum Joined {
    /// The cell's head.
    Head(Head),
    /// The state is of an epoch past the record's: a take landed between the two reads, its claim
    /// and its taker's state. A race, never corruption: each reader says what it does then, as it
    /// read the record (board 16361).
    Behind,
}

impl Head {
    pub const FINAL: u64 = u64::MAX;

    /// A head of `cell` made by `made`, of `owner`, of this format, never taken.
    pub fn of(made: crate::record::Made, owner: u64) -> Self {
        Self { format: FORMAT.current, owner, made, ..Self::default() }
    }

    /// The head of `cell` that `bytes` encode, unless it is of a format version this build doesn't
    /// read, which its first bytes say ([`crate::Error::Format`]). cladefs: refused as corrupt
    /// unless its runs name every segment of `0..end` (board 8545): a bucket's object, untrusted
    /// until a MAC is checked, which the keyless collector checks none of; past here, the epoch of
    /// each segment it names is there ([`Head::segments`]).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(cell: CellId, bytes: &[u8]) -> Result<Self, crate::Error> {
        let format: u32 = decode(bytes.get(..4).unwrap_or(bytes))?;
        let format = FORMAT.check(format).map_err(|_| crate::Error::Format { cell, format })?;
        let head: Self = match format {
            31 => decode::<v31::Head>(bytes)?.into_current(cell),
            32..=34 => decode::<v32::Head>(bytes)?.into_current(),
            35 => decode::<v35::Head>(bytes)?.into_current(),
            36 => decode::<v36::Head>(bytes)?.into_current(),
            37 => decode::<v37::Head>(bytes)?.into_current(),
            38 => decode::<v38::Head>(bytes)?.into_current(),
            // A taking record alone is no head: its progress is in its states, which a read of the
            // bucket joins it with ([`crate::head::read`], doc-33). Refused by its format here, so
            // that what reads raw head bytes never takes a record for a head that holds nothing.
            39.. => return Err(crate::Error::Format { cell, format }),
            _ => unreachable!("FORMAT.check enforces oldest..=current"),
        };
        // Runs name every segment: the first from 0, each after the one before, within 0..end.
        let from_zero = head.runs.first().is_none_or(|&(from, _)| from == 0);
        let ascending = head.runs.windows(2).all(|pair| matches!(pair, [(a, _), (b, _)] if a < b));
        let within = head.runs.iter().all(|&(from, _)| from < head.end);
        let named = head.end == 0 || !head.runs.is_empty();
        if !(from_zero && ascending && within && named) {
            return Err(crate::Error::Corrupt(format!(
                "{cell}'s head: runs {:?} not naming every segment to {}, in order",
                head.runs, head.end
            )));
        }
        // A promoting head is always staged empty (`end == 0`) and live (`!deleted()`); no valid
        // state transition emits `promoting.is_some()` on a committed or deleted head (board 15048,
        // review 241 finding 1258).
        if head.promoting.is_some() && (head.end > 0 || head.deleted()) {
            return Err(crate::Error::Corrupt(format!(
                "{cell}'s head: promoting {:?} with end {} and epoch {}",
                head.promoting, head.end, head.epoch
            )));
        }
        // Reject exhausted monotonic counters at decode so downstream state machines cannot
        // silently delete live cells (`FINAL - 1`), wrap `swaps`/`end` to `0`, or overflow
        // `checkpoint.through + 1` (boards 15302, 15303, 15308).
        if head.epoch == Self::FINAL.saturating_sub(1) {
            return Err(crate::Error::Corrupt(format!(
                "{cell}'s head: live epoch {} exhausted (adjacent to FINAL)",
                head.epoch
            )));
        }
        if head.swaps == u64::MAX {
            return Err(crate::Error::Corrupt(format!("{cell}'s head: swaps counter exhausted")));
        }
        if head.end == u64::MAX {
            return Err(crate::Error::Corrupt(format!("{cell}'s head: segment end exhausted")));
        }
        if head.checkpoint.is_some_and(|(seg, _)| seg == u64::MAX) {
            return Err(crate::Error::Corrupt(format!(
                "{cell}'s head: checkpoint segment exhausted"
            )));
        }
        // A cell cannot be its own origin (in-cell forks were removed; a crafted or corrupt head
        // naming `cell` as its own origin would otherwise recurse without bound during recovery;
        // board 14525).
        if head.origin().is_some_and(|origin| origin.parent == cell) {
            return Err(crate::Error::Corrupt(format!(
                "{cell}'s head names the cell itself as its origin"
            )));
        }
        // Validate v38 host-shared fast WAL coordinates at decode boundary: incarnation and
        // stream_epoch are 1-based, and start_seg == u64::MAX would overflow during takeover walk.
        if let Some(shared) =
            head.fast_wal.as_ref().and_then(|fw| fw.active.as_ref()).and_then(|a| a.shared)
            && (shared.host_incarnation == 0
                || shared.stream_epoch == 0
                || shared.start_seg == u64::MAX)
        {
            return Err(crate::Error::Corrupt(format!(
                "{cell}'s head has invalid shared fast WAL coordinates {shared:?}"
            )));
        }
        Ok(head)
    }

    /// Encodes `self` as a head of format 38 or older, one object holding its progress, for a
    /// bucket whose `storage` ratchet is at `storage` (doc-28, board 15005); never a record of 39,
    /// which [`Record::of`] encodes: writes v38 when `storage >= STORAGE_SHARED_FAST_WAL`, v37 when `storage >=
    /// STORAGE_DISK_KIND` (refusing `ActiveWal::shared`), v36 when `storage >=
    /// STORAGE_PROMOTING_HEAD` (refusing `Kind::Disk`), or v35 when `storage < 2` (refusing
    /// `Kind::Disk` or `promoting`).
    pub fn encode_for_storage(&self, storage: u32) -> Result<(u32, Vec<u8>), crate::Error> {
        if self.wal.is_some() || self.level == Some(Fsync::Wal) {
            return Err(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_WAL,
                gated: storage,
            });
        }
        if storage >= STORAGE_SHARED_FAST_WAL {
            let head = v38::Head::try_of(self).ok_or(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_EPOCH_STATES,
                gated: storage,
            })?;
            return Ok((FORMAT_STORAGE_V5, encode(&head)));
        }
        if self
            .fast_wal
            .as_ref()
            .and_then(|fw| fw.active.as_ref())
            .is_some_and(|a| a.shared.is_some())
        {
            return Err(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_SHARED_FAST_WAL,
                gated: storage,
            });
        }
        if storage >= STORAGE_DISK_KIND {
            let head = v37::Head::try_from_current(self).ok_or(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_SHARED_FAST_WAL,
                gated: storage,
            })?;
            return Ok((FORMAT_STORAGE_V3, encode(&head)));
        }
        if self.kind == Some(crate::cell::Kind::Disk) {
            return Err(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_DISK_KIND,
                gated: storage,
            });
        }
        if storage >= STORAGE_PROMOTING_HEAD {
            let head = v36::Head::try_from_current(self).ok_or(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_DISK_KIND,
                gated: storage,
            })?;
            return Ok((FORMAT_STORAGE_V2, encode(&head)));
        }
        if self.promoting.is_some() {
            return Err(crate::Error::FormatGated {
                family: "storage",
                needed: STORAGE_PROMOTING_HEAD,
                gated: storage,
            });
        }
        let head = v35::Head::try_from_current(self).ok_or(crate::Error::FormatGated {
            family: "storage",
            needed: STORAGE_DISK_KIND,
            gated: storage,
        })?;
        Ok((FORMAT_STORAGE_V1, encode(&head)))
    }

    /// Whether the cell was deleted: no writer takes it again.
    pub fn deleted(&self) -> bool {
        self.epoch == Self::FINAL
    }

    /// cladefs: `cell`'s head as a reader finds it of `record` and its newest state, `state`, if it
    /// has one, read after it (doc-33): the record's taking, and the progress of the state, else
    /// of the 38 head it converted ([`Record::legacy`]), else none. A deleted cell's versions are
    /// gone with it. [`Joined::Behind`] if the state is of an epoch past the record's: a claim
    /// that landed after the record was read, and its taker's state, which no record read after
    /// them is ever behind (the spec's `OpenedFor`, whose read is one step, never sees it). A
    /// state of an epoch a converted 38 head's progress covers is corrupt: no state of it was
    /// ever written.
    pub fn joined(
        cell: CellId,
        record: Record,
        state: Option<EpochState>,
    ) -> Result<Joined, crate::Error> {
        if let Some(state) = &state {
            if state.epoch > record.epoch {
                return Ok(Joined::Behind);
            }
            if let Some(legacy) =
                record.legacy.as_ref().filter(|legacy| state.epoch <= legacy.epoch)
            {
                return Err(crate::Error::Corrupt(format!(
                    "{cell}: a state of epoch {} beside a record converting a head of epoch {}",
                    state.epoch, legacy.epoch
                )));
            }
        }
        let (progress, from) = match state {
            Some(state) => {
                let from = (state.epoch, state.n);
                (Some(state), Some(from))
            }
            None => (record.legacy.clone(), None),
        };
        let progress = progress.unwrap_or_default();
        let deleted = record.deleted();
        Ok(Joined::Head(Self {
            format: record.format,
            owner: record.owner,
            made: record.made,
            kind: record.kind,
            keks: record.keks,
            shredded: record.shredded,
            deks: record.deks,
            inherited: record.inherited,
            epoch: record.epoch,
            holder: record.holder,
            token: record.token,
            end: progress.end,
            swaps: record.swaps,
            runs: progress.all_runs(),
            checkpoint: progress.checkpoint,
            versions: if deleted { Vec::new() } else { progress.versions },
            replication: None,
            fast_wal: progress.fast_wal,
            promoting: record.promoting,
            opened: record.opened,
            dropped: progress.dropped,
            legacy: record.legacy,
            state: from,
            paths: Paths { from: record.paths_from },
            origin_paths: record.origin_paths_from.map(|from| Paths { from }),
            level: record.level,
            wal: record.wal,
        }))
    }

    /// cladefs: the level of the epoch opened while no state names one (board 16425): of a record
    /// of 39 with no state, nor a converted 38 head's progress, the level its maker made the cell
    /// at ([`Head::level`]). A cell made at a fast WAL level then has its epoch 1's WAL named by its
    /// zonal made record alone ([`layout::made`](made)), which a taker needs to open it; none once
    /// a state of it exists, which names its fast WAL itself.
    pub fn unstated_level(&self) -> Option<Fsync> {
        self.level.filter(|_| self.of_states() && self.state.is_none() && self.legacy.is_none())
    }

    /// cladefs: the level a cell its zonal made record names the WAL of is opened at (doc-33, board
    /// 16425): its record's; of a record written before it named one, Fast WAL, as every taker took
    /// such a cell then: a zonal made record was written of a cell made with fast WAL alone, and the
    /// stronger level keeps what its maker promised at either.
    pub fn made_level(&self) -> Fsync {
        self.level.unwrap_or(Fsync::FastWal)
    }

    /// cladefs: whether the head is a record of format 39 or later, its progress in states
    /// (doc-33): acknowledged by GETs, not by swaps.
    pub fn of_states(&self) -> bool {
        self.format >= 39
    }

    /// cladefs: the epoch whose progress the head holds, the one opened last (doc-33): of a record,
    /// its newest state's, else its legacy's, else the one its first claim opened; of a head of
    /// format 38 or older, its epoch, none for one never taken, or a promotion staged and not cut
    /// over (`end == 0` with `promoting`, or v35's `end == 0, token == u64::MAX`); for a deleted
    /// one, the epoch of its last run.
    pub fn opened_epoch(&self) -> Option<u64> {
        if self.of_states() {
            return self
                .state
                .map(|(epoch, _)| epoch)
                .or(self.legacy.as_ref().map(|legacy| legacy.epoch))
                .or(self.opened);
        }
        let staged = self.end == 0
            && (self.promoting.is_some()
                || (self.format <= FORMAT_STORAGE_V1 && self.token == u64::MAX));
        if self.deleted() {
            self.runs.last().map(|&(_, epoch)| epoch)
        } else if self.epoch == 0 || staged {
            None
        } else {
            Some(self.epoch)
        }
    }

    /// cladefs: whether a reader may act on the progress it holds (rule `states_trusted`, doc-33):
    /// not while a take is mid-way, the record's epoch past the one opened, when a late state of
    /// the epoch taken over (a drop, a share, never counted) may be newer than what its taker
    /// carries. A head of format 38 or older is one object, always so; a terminal cell's (deleted,
    /// shredded) is no take mid-way.
    pub fn trusted(&self) -> bool {
        !crate::rules().states_trusted || !self.mid_take()
    }

    /// cladefs: whether a take of the cell is mid-way (doc-33): a record of 39, live, whose epoch
    /// is past the one opened, its taker's first state yet to land. A head of format 38 or older is
    /// one object, never so; nor is a terminal cell's (deleted, shredded), which no epoch opens
    /// after.
    pub fn mid_take(&self) -> bool {
        self.of_states()
            && !self.deleted()
            && !self.shredded
            && self.opened_epoch().is_some_and(|opened| opened != self.epoch)
    }

    /// The epoch of the writer of segment `segment`, if the head names it.
    pub fn epoch_of(&self, segment: u64) -> Option<u64> {
        if segment >= self.end {
            return None;
        }
        let run = self.runs.partition_point(|&(from, _)| from <= segment);
        run.checked_sub(1).map(|run| self.runs[run].1)
    }

    /// The segments the head names from `segment` on, each by its number and its writer's epoch:
    /// those of its runs, each to the next's first or its end. A decoded head's runs name every
    /// segment to its end ([`Head::decode`], board 8545).
    pub fn segments(&self, segment: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let end = self.end;
        let next = self.runs.iter().skip(1).map(|&(from, _)| from).chain(std::iter::once(end));
        self.runs.iter().zip(next).flat_map(move |(&(from, epoch), to)| {
            (from.max(segment)..to.min(end)).map(move |segment| (segment, epoch))
        })
    }

    /// The key of segment `segment` of `cell`, if the head names it.
    pub fn segment(&self, cell: CellId, segment: u64) -> Option<String> {
        self.epoch_of(segment).map(|epoch| self.paths.segment(cell, segment, epoch))
    }

    /// The key of `cell`'s newest checkpoint, if it has one.
    pub fn checkpoint(&self, cell: CellId) -> Option<String> {
        self.checkpoint.map(|(segment, epoch)| self.paths.checkpoint(cell, segment, epoch))
    }

    /// The head with the segments of the writer of `epoch` to `end` named too: the next ones its
    /// writer acknowledges.
    pub fn holding(mut self, epoch: u64, end: u64) -> Self {
        if end > self.end {
            if self.runs.last().is_none_or(|&(_, last)| last != epoch) {
                self.runs.push((self.end, epoch));
            }
            self.end = end;
        }
        self
    }

    /// cladefs: the head with the versions cut at the ends of the segments `cuts` names, each by
    /// its number, named too, in order (doc-18, TASK-476): each after the versions named, and its
    /// window, if it asks for one, keeping it and the newest before it alone.
    pub fn naming<'a>(mut self, cuts: impl IntoIterator<Item = (u64, &'a NewVersion)>) -> Self {
        for (at, cut) in cuts {
            if self.version(cut.id).is_some() {
                continue;
            }
            let NewVersion { id, keep_last } = *cut;
            let epoch = self.epoch_of(at).unwrap_or(self.epoch);
            self.versions.push(Version { id, at, epoch, shared: false });
            if let Some(keep) = keep_last {
                let keep = usize::try_from(keep).unwrap_or(usize::MAX).max(1);
                let dropped = self.versions.len().saturating_sub(keep);
                self.versions.drain(..dropped);
            }
        }
        self
    }

    /// cladefs: the version of ID `id` it names, if it does.
    pub fn version(&self, id: u64) -> Option<&Version> {
        self.versions.iter().find(|version| version.id == id)
    }

    /// cladefs: the head naming none of the versions `ids` names.
    pub fn without(mut self, ids: &BTreeSet<u64>) -> Self {
        self.versions.retain(|version| !ids.contains(&version.id));
        self
    }

    /// cladefs: the head with its version of ID `id` shared, if `shared`, or no longer: other
    /// tenants' cells may fork it while it is (doc-7, Shared versions).
    pub fn sharing(mut self, id: u64, shared: bool) -> Self {
        for version in self.versions.iter_mut().filter(|version| version.id == id) {
            version.shared = shared;
        }
        self
    }
}

/// cladefs: a reference's bytes ([`reference`]): the format of the bucket's objects, first, as a
/// record's, and the fork's owner, its child's ([`Child::owner`], a clone's its restore's): unique
/// to the fork, so that every writer of it writes the same, a writable fork's host, its parent's
/// writers and its parent's deletion alike, and a create landed though its answer was lost is taken
/// for its own (TASK-395.3). What the collector keeps by is the key alone; nothing reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Reference {
    pub format: u32,
    pub owner: u64,
}

impl Reference {
    /// The reference of the fork whose child's owner is `owner` (tests only: production callers
    /// must pass the bucket's storage-gated format via [`Reference::of_format`], board 15048).
    #[cfg(any(test, feature = "testing"))]
    pub fn of(owner: u64) -> Self {
        Self::of_format(owner, FORMAT.current)
    }

    /// The reference of `owner` tagged with bucket layout version `format`.
    pub const fn of_format(owner: u64, format: u32) -> Self {
        Self { format, owner }
    }

    /// Decodes a reference object, checking its format version against [`FORMAT`] (doc-28, board
    /// 10038).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, crate::Error> {
        let format: u32 = decode(bytes.get(..4).unwrap_or(bytes))?;
        let format = FORMAT.check(format).map_err(|_| crate::Error::BucketFormat(format))?;
        match format {
            31.. => decode(bytes),
            _ => unreachable!("FORMAT.check enforces oldest..=current"),
        }
    }
}

/// Frozen v31..=v33 mirror marker encoding (just the format version; always represents `Marked`).
pub(crate) mod v33 {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub struct Mirror {
        pub format: u32,
    }
}

/// cladefs: a mirror's state at [`mirror`] (v34+, board 9498): `Copying { owner }` while a mirror
/// run owns the marker slot and is copying objects (unmarked), transitioned conditionally
/// (`PutMode::Update`) to `Marked` once every object is copied so a marker write landing past
/// `PIN_STALE` cannot mark a copy another run took over or B's collector deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub enum MirrorState {
    Copying { owner: u64 },
    Marked,
}

/// cladefs: a mirror's object's bytes ([`mirror`], TASK-633.8, board 6017, board 9498): its format
/// version and [`MirrorState`]; the checkpoint epoch is carried directly in `Origin`. Versions
/// 31..=33 stored only the format and decode as [`MirrorState::Marked`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Mirror {
    pub format: u32,
    pub state: MirrorState,
}

impl Mirror {
    #[cfg(any(test, feature = "testing"))]
    pub const NOW: Self = Self { format: FORMAT.current, state: MirrorState::Marked };

    pub const fn marked_as(format: u32) -> Self {
        Self { format, state: MirrorState::Marked }
    }

    #[cfg(any(test, feature = "testing"))]
    pub const fn copying(owner: u64) -> Self {
        Self::copying_as(owner, FORMAT.current)
    }

    pub const fn copying_as(owner: u64, format: u32) -> Self {
        Self { format, state: MirrorState::Copying { owner } }
    }

    pub const fn is_marked(&self) -> bool {
        matches!(self.state, MirrorState::Marked)
    }

    /// Decodes a mirror object, checking its format version against [`FORMAT`] (doc-28,
    /// board 10038, board 9498).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, crate::Error> {
        let format: u32 = decode(bytes.get(..4).unwrap_or(bytes))?;
        let format = FORMAT.check(format).map_err(|_| crate::Error::BucketFormat(format))?;
        match format {
            31..=33 => {
                let _: v33::Mirror = decode(bytes)?;
                Ok(Self { format: FORMAT.current, state: MirrorState::Marked })
            }
            34.. => decode(bytes),
            _ => unreachable!("FORMAT.check enforces oldest..=current"),
        }
    }
}

/// cladefs: a reference's mark's bytes ([`retired`]): the format of the bucket's objects alone, the
/// same whoever writes it. What a pass deletes by is its key alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Retired {
    pub format: u32,
}

impl Retired {
    #[cfg(any(test, feature = "testing"))]
    pub const NOW: Self = Self { format: FORMAT.current };

    pub const fn of_format(format: u32) -> Self {
        Self { format }
    }

    /// Decodes a retired-reference mark, checking its format version against [`FORMAT`] (doc-28,
    /// board 10038).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, crate::Error> {
        let format: u32 = decode(bytes.get(..4).unwrap_or(bytes))?;
        let format = FORMAT.check(format).map_err(|_| crate::Error::BucketFormat(format))?;
        match format {
            31.. => decode(bytes),
            _ => unreachable!("FORMAT.check enforces oldest..=current"),
        }
    }
}

/// `head` as a bucket before the ratchet to 39 holds it, a head of format 38 holding its
/// progress ([`v38::Head`]): what tests write raw.
#[cfg(any(test, feature = "testing"))]
pub fn encode_head(head: &Head) -> Vec<u8> {
    encode(&v38::Head::try_of(head).expect("a head of 38 names no fast WAL v3 stream"))
}

pub fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    bincode::serialize(value).expect("objects serialize")
}

/// Decodes a bincode-encoded bucket object, refusing trailing bytes (doc-28, board 10038).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, crate::Error> {
    let options = bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
    options.deserialize(bytes).map_err(|error| crate::Error::Corrupt(error.to_string()))
}

/// Encodes `value` prefixed with the current bucket layout version (tests only: production callers
/// must use [`encode_versioned_as`] with the bucket's storage-gated format, board 15048).
#[cfg(any(test, feature = "testing"))]
pub fn encode_versioned<T: Serialize>(value: &T) -> Vec<u8> {
    encode_versioned_as(value, FORMAT.current)
}

/// Encodes `value` prefixed with bucket layout version `format` (doc-28).
pub fn encode_versioned_as<T: Serialize>(value: &T, format: u32) -> Vec<u8> {
    let mut bytes = format.to_le_bytes().to_vec();
    bincode::serialize_into(&mut bytes, value).expect("objects serialize");
    bytes
}

/// Splits and checks a leading [`FORMAT`] version prefix on `bytes`.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn check_version(bytes: &[u8]) -> Result<(u32, &[u8]), crate::Error> {
    let (version, rest) =
        bytes.split_first_chunk::<4>().ok_or_else(|| crate::Error::Corrupt("no version".into()))?;
    let format = u32::from_le_bytes(*version);
    let version = FORMAT.check(format).map_err(|_| crate::Error::BucketFormat(format))?;
    Ok((version, rest))
}

/// Decodes a version-prefixed value written by [`encode_versioned`], checking its version against
/// [`FORMAT`] and refusing trailing bytes (doc-28, board 10038).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode_versioned<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, crate::Error> {
    let (version, rest) = check_version(bytes)?;
    match version {
        31.. => decode(rest),
        _ => unreachable!("FORMAT.check enforces oldest..=current"),
    }
}

pub use extent_frame::{Frame, PART, TRAILER, crc};

/// How a writer encrypts what it frames: under its cell's DEK, the newest, and which it is
/// ([`crate::keys::Ring::encrypting`], TASK-411.3). Nothing is framed in the clear (TASK-411.28).
#[cfg(any(feature = "full", feature = "wasm-client"))]
pub type EncryptionKey<'a> = (&'a extent_frame::Secret, extent_frame::KeyId);

/// cladefs: borrowed or owned encryption key accepted by framing helpers so revocable `Ring`s can
/// hand out owned `Arc<Secret>` keys without breaking borrowed callers (TASK-637, board 2704).
#[cfg(any(feature = "full", feature = "wasm-client"))]
pub trait KeyArg {
    fn as_key(&self) -> EncryptionKey<'_>;
}

#[cfg(any(feature = "full", feature = "wasm-client"))]
impl KeyArg for (&extent_frame::Secret, extent_frame::KeyId) {
    fn as_key(&self) -> EncryptionKey<'_> {
        (self.0, self.1)
    }
}

#[cfg(any(feature = "full", feature = "wasm-client"))]
impl KeyArg for (std::sync::Arc<extent_frame::Secret>, extent_frame::KeyId) {
    fn as_key(&self) -> EncryptionKey<'_> {
        (&self.0, self.1)
    }
}

#[cfg(any(feature = "full", feature = "wasm-client"))]
impl KeyArg for &(std::sync::Arc<extent_frame::Secret>, extent_frame::KeyId) {
    fn as_key(&self) -> EncryptionKey<'_> {
        (&self.0, self.1)
    }
}

/// The bytes of an object of `data` and `footer`, framed (`extent_frame`): the data's parts,
/// compressed, the footer, the table of where the parts are, then the [`TRAILER`]. cladefs:
/// encrypted as `encrypting` says (TASK-411.3).
#[cfg(any(feature = "full", feature = "wasm-client"))]
pub fn with_footer<T: Serialize>(data: &[u8], footer: &T, encrypting: impl KeyArg) -> Vec<u8> {
    extent_frame::framed(data, &encode(footer), encrypting.as_key())
}

/// cladefs: the versioned footer of a segment's object (tests only: production callers must use
/// [`encode_segment_footer_as`] with the bucket's storage-gated format, board 15048).
#[cfg(any(test, feature = "testing"))]
pub fn encode_segment_footer(footer: &Footer) -> Vec<u8> {
    encode_segment_footer_as(footer, FORMAT.current)
}

/// cladefs: the versioned footer of a segment's object tagged with bucket layout version `format`.
pub fn encode_segment_footer_as(footer: &Footer, format: u32) -> Vec<u8> {
    footer.encode(format)
}

/// cladefs: decodes a versioned segment footer, checking its version against [`FORMAT`] (doc-28,
/// board 10038).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode_segment_footer(bytes: &[u8]) -> Result<Footer, crate::Error> {
    Ok(Footer::decode(bytes, FORMAT)?)
}

/// cladefs: the versioned footer of an extent stored on its own (tests only: production callers
/// must use [`own_extent_footer_as`] with the bucket's storage-gated format, board 15048).
#[cfg(any(test, feature = "testing"))]
pub fn own_extent_footer(extent: ExtentId) -> Vec<u8> {
    own_extent_footer_as(extent, FORMAT.current)
}

/// cladefs: the versioned footer of an extent stored on its own tagged with `format`.
pub fn own_extent_footer_as(extent: ExtentId, format: u32) -> Vec<u8> {
    encode_versioned_as(&extent, format)
}

/// cladefs: decodes the versioned footer of an extent stored on its own, checking its version
/// against [`FORMAT`] (doc-28, board 10038).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode_own_extent_footer(bytes: &[u8]) -> Result<ExtentId, crate::Error> {
    let extent: ExtentId = decode_versioned(bytes)?;
    if extent.sequence == u64::MAX {
        return Err(crate::Error::Corrupt(format!(
            "own extent footer names last sequence {extent:?}"
        )));
    }
    Ok(extent)
}

/// cladefs: the object of `extent`, stored on its own, of `data`: its footer names it and its
/// bucket layout version, so that one copied to another key, encrypted, is refused (TASK-411.3,
/// doc-28, board 10038), encrypted as `encrypting` says.
#[cfg(all(feature = "full", any(test, feature = "testing")))]
pub fn own_extent(extent: ExtentId, data: &[u8], encrypting: impl KeyArg) -> Vec<u8> {
    own_extent_as(extent, data, encrypting, FORMAT.current)
}

/// cladefs: like [`own_extent`], tagging the own-extent footer with bucket layout `format`
/// (doc-28, board 15048).
#[cfg(any(feature = "full", feature = "wasm-client"))]
pub fn own_extent_as(
    extent: ExtentId,
    data: &[u8],
    encrypting: impl KeyArg,
    format: u32,
) -> Vec<u8> {
    extent_frame::framed(data, &own_extent_footer_as(extent, format), encrypting.as_key())
}

/// The data of a whole object [`with_footer`] made, checked against its CRCs, by a reader holding
/// `keys` (TASK-411.3): none of an object encrypted under a key not of them
/// ([`crate::Error::NoKey`]).
pub fn data_under(bytes: &[u8], keys: &dyn extent_frame::Keys) -> Result<Vec<u8>, crate::Error> {
    Ok(extent_frame::data(bytes, keys)?)
}

impl Segment {
    /// Its object (tests only: production callers must use [`Segment::encode_as`] with the
    /// bucket's storage-gated format, board 15048).
    #[cfg(all(feature = "full", any(test, feature = "testing")))]
    pub fn encode(&self, encrypting: impl KeyArg) -> Vec<u8> {
        self.encode_as(encrypting, FORMAT.current)
    }

    /// Its object tagged with bucket layout version `format` (doc-28, board 15048).
    #[cfg(any(feature = "full", feature = "wasm-client"))]
    pub fn encode_as(&self, encrypting: impl KeyArg, format: u32) -> Vec<u8> {
        extent_frame::framed(
            &self.data,
            &encode_segment_footer_as(&self.footer, format),
            encrypting.as_key(),
        )
    }

    /// The footer of a segment's object, checked against its CRC and [`FORMAT`].
    pub fn footer(bytes: &[u8]) -> Result<Footer, crate::Error> {
        Self::footer_under(bytes, &extent_frame::NoKeys)
    }

    /// The footer of a segment's object, checked against its MAC under `keys` and [`FORMAT`].
    pub fn footer_under(
        bytes: &[u8],
        keys: &dyn extent_frame::Keys,
    ) -> Result<Footer, crate::Error> {
        let footer = decode_segment_footer(extent_frame::footer(bytes, keys)?)?;
        let frame = extent_frame::Frame::of(bytes)?;
        footer.validate_runs_within(frame.data_len)?;
        Ok(footer)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::flat::*;
    use super::*;

    /// TASK-395.2: a delimiter listing of a cell's references gives the parents with forks, and one
    /// of a parent's, its distinct origins: each prefix read back as what it names, and no
    /// other.
    #[test]
    fn references_list_by_origin() {
        let (parent, child) = (CellId { tenant: 0xa, id: 0xc }, CellId { tenant: 1, id: 5 });
        let key = reference(parent, 7, child);
        assert!(key.starts_with(&origin(parent, 7)));
        assert!(origin(parent, 7).starts_with(&references(parent)));
        assert_eq!(referenced_at(parent, &origin(parent, 7)), Some(7));
        assert_eq!(referenced_at(parent, &references(parent)), None);
        let other = CellId { tenant: 0xa, id: 0xd };
        assert_eq!(referenced_at(other, &origin(parent, 7)), None);
    }

    #[test]
    fn kinds() {
        let cell = CellId { tenant: 0xa, id: 0xc };
        let id = ExtentId::new(3, 9);
        assert_eq!(kind(&segment(cell, 7, 2)), Kind::Segment { cell, segment: 7, epoch: 2 });
        let own = Kind::Extent { cell, epoch: 2, segment: 4, sequence: 9 };
        assert_eq!(kind(&extent(cell, 2, 4, id)), own);
        // A key naming no segment declares nothing: no extent's.
        let earlier = format!("{}extents/0000000000003/0000000000002.0000000000009", cell.prefix());
        assert_eq!(kind(&earlier), Kind::Unknown);
        assert_eq!(kind(&checkpoint(cell, 7, 2)), Kind::Checkpoint { cell, segment: 7, epoch: 2 });
        assert_eq!(kind(&head(cell)), Kind::Head { cell });
        assert_eq!(objectid_block(0x2a), "objectid/000000000001a");
        assert_eq!(kind(&objectid_block(0x2a)), Kind::ObjectIds { block: 0x2a });
        assert_eq!(kind("objectid/2a"), Kind::Unknown);
        assert_eq!((kind(IDENTITY), kind(IDENTITY).name()), (Kind::Identity, "identity"));
        assert_eq!(kind("identity/1"), Kind::Unknown);
        assert_eq!((kind(BUCKETS), kind(BUCKETS).name()), (Kind::Buckets, "buckets"));
        assert_eq!(kind("tenants/2a/encrypted"), Kind::Unknown);
        assert_eq!(kek(0x2a), "tenants/000000000001a/kek");
        assert_eq!(kind(&kek(0x2a)), Kind::Kek { tenant: 0x2a });
        assert_eq!((kind(&kek(0x2a)).name(), owner(&kek(0x2a))), ("kek", None));
        assert_eq!(kind("tenants/2a/kek"), Kind::Unknown);
        assert_eq!(kind(&format!("{}kek", cell.prefix())), Kind::Unknown);
        assert_eq!(kind(&format!("{}encrypted", cell.prefix())), Kind::Unknown);
        assert_eq!(kind(&collector_lease(cell)), Kind::CollectorLease { cell });
        // cladefs: what mark-only passes marked, which went (board 10545): of no kind now.
        assert_eq!(kind(&format!("{}gc/marks/000000000001a", cell.prefix())), Kind::Unknown);
        assert_eq!(kind(&format!("{}gc/other", cell.prefix())), Kind::Unknown);
        // cladefs: format 27's moves are Kind::Unknown (board 10612); a head's slots of format 28
        // are refused where found (doc-27).
        let of = "segments/0000000000002.0000000000007";
        let moves = format!("{}moves/{of}/0000000000001", cell.prefix());
        assert_eq!(kind(&moves), Kind::Unknown);
        let slot = format!("{}head/0000000000003", cell.prefix());
        assert_eq!(kind(&slot), Kind::Former { cell, format: 28 });
        let child = CellId { tenant: 1, id: 5 };
        assert_eq!(
            kind(&reference(cell, 7, child)),
            Kind::Reference { parent: cell, at: 7, child }
        );
        assert_eq!(kind(&retired(cell, 7, child)), Kind::Retired { parent: cell, at: 7, child });
        assert_eq!(retired_of(&reference(cell, 7, child)), Some(retired(cell, 7, child)));
        assert_eq!(retired_of(&retired(cell, 7, child)), None);
        assert!(!retired(cell, 7, child).starts_with(&references(cell)));
        // cladefs: a mirror's pin and hold — both v33 per-run and legacy v31/v32 single-key forms
        // (TASK-633.8, board 11699) — and its marker.
        assert_eq!(kind(&legacy_pin(cell, 7)), Kind::Pin { parent: cell, at: 7 });
        assert_eq!(kind(&pin(cell, 7, 0)), Kind::Pin { parent: cell, at: 7 });
        assert_eq!(kind(&pin(cell, 7, 0x2a)), Kind::Pin { parent: cell, at: 7 });
        assert_eq!(kind(&pin(cell, 7, u64::MAX)), Kind::Pin { parent: cell, at: 7 });
        assert!(pins(cell, 7).ends_with('/'));
        assert!(pin(cell, 7, 0x2a).starts_with(&pins(cell, 7)));
        assert_eq!(kind(&legacy_hold(cell, 7, 3)), Kind::Hold { parent: cell, at: 7, bucket: 3 });
        assert_eq!(kind(&hold(cell, 7, 3, 0x2a)), Kind::Hold { parent: cell, at: 7, bucket: 3 });
        assert!(holds(cell, 7, 3).ends_with('/'));
        assert!(hold(cell, 7, 3, 0x2a).starts_with(&holds(cell, 7, 3)));
        assert_eq!(
            hold(cell, 7, 0x1234, 0x2a),
            format!("{}mirror-holds/{}/{}", origin(cell, 7), Padded(0x1234), Padded(0x2a))
        );
        assert_eq!(hold_of_pin(&legacy_pin(cell, 7), 3), Some(legacy_hold(cell, 7, 3)));
        assert_eq!(hold_of_pin(&pin(cell, 7, 0x2a), 3), Some(hold(cell, 7, 3, 0x2a)));
        assert_eq!(hold_of_pin(&hold(cell, 7, 3, 0x2a), 3), None);
        assert_eq!(
            kind(&format!("{}mirror.0003", origin(cell, 7))),
            Kind::Unknown,
            "hex bucket numbers are refused after format 31"
        );
        assert_eq!(
            kind(&format!("{}mirror.{}", origin(cell, 7), Padded(u64::from(u16::MAX) + 1))),
            Kind::Unknown,
            "bucket numbers past u16::MAX are refused"
        );
        for malformed in [
            format!("{}mirror-pins/bad", origin(cell, 7)),
            format!("{}mirror-pins/{}/extra", origin(cell, 7), Padded(1)),
            format!("{}mirror-holds/{}/bad", origin(cell, 7), Padded(3)),
            format!("{}mirror-holds/{}/{}/extra", origin(cell, 7), Padded(3), Padded(1)),
            format!(
                "{}mirror-holds/{}/{}",
                origin(cell, 7),
                Padded(u64::from(u16::MAX) + 1),
                Padded(1)
            ),
        ] {
            assert_eq!(kind(&malformed), Kind::Unknown, "{malformed}");
        }
        assert_eq!(owner(&hold(cell, 7, 3, 0x2a)), Some(cell));
        assert!(pin(cell, 7, 0x2a).starts_with(&origin(cell, 7)));
        assert_eq!(retired_of(&pin(cell, 7, 0x2a)), None);
        assert_eq!(kind(&mirror(cell, 7)), Kind::Mirror { cell, at: 7 });
        // cladefs: an ephemeral cell's reference, among its version's, and its index (doc-25).
        let ephemeral = ephemeral_reference(cell, 7, 0x2a, child);
        assert!(ephemeral.starts_with(&origin(cell, 7)));
        assert_eq!(
            kind(&ephemeral),
            Kind::Ephemeral { parent: cell, at: 7, incarnation: 0x2a, child }
        );
        assert_eq!((owner(&ephemeral), retired_of(&ephemeral)), (Some(cell), None));
        // Its index entry, in its parent's bucket, and its incarnation's tombstone beside the
        // entries' prefix, never under it (boards 8517, 8519), its bucket in base 32 (board 10038).
        let index = ephemeral_index(0x2a, cell, 7, child);
        assert!(index.starts_with(&ephemeral_indexes(ephemeral_bucket(cell), 0x2a)));
        assert_eq!(ephemeral_indexed(&index), Some((0x2a, cell, 7, child)));
        assert_eq!(kind(&index), Kind::EphemeralIndex { incarnation: 0x2a });
        assert_eq!(owner(&index), None);
        let theirs = CellId { tenant: 1, id: 3 << 48 | 5 };
        let there = ephemeral_index(0x2a, theirs, 7, child);
        assert_eq!(
            there,
            "ephemeral/0000000000003/000000000001a/0000000000001.000r000000005.0000000000007.0000000000001.0000000000005"
        );
        assert_eq!((routed_to(&there), routed_to(&ephemeral_hosts(3))), (Some(3), Some(3)));
        assert_eq!(routed_to(&index), None, "a named cell's stays in the bucket asked");
        let forged = there.replacen("/0000000000003/", "/0000000000002/", 1);
        assert_eq!((ephemeral_indexed(&forged), kind(&forged)), (None, Kind::Unknown));
        let tombstone = decommissioned(3, 0x2a);
        assert_eq!(tombstone, "ephemeral/0000000000003/000000000001a.decommissioned");
        assert!(!tombstone.starts_with(&ephemeral_indexes(3, 0x2a)));
        assert!(tombstone.starts_with(&ephemeral_hosts(3)));
        assert_eq!(decommissioned_of(&tombstone), Some((3, 0x2a)));
        assert_eq!(kind(&tombstone), Kind::Decommissioned { incarnation: 0x2a });
        assert_eq!((owner(&tombstone), routed_to(&tombstone)), (None, Some(3)));
        for malformed in [
            "ephemeral/3/000000000001a.decommissioned",
            "ephemeral/0003/000000000001a.decommissioned",
            "ephemeral/+003/000000000001a.decommissioned",
            "ephemeral/0000000002000/000000000001a.decommissioned",
            "ephemeral/0000000000003/1a.decommissioned",
            "ephemeral/0000000000003/000000000001a.decommissione",
        ] {
            assert_eq!(kind(malformed), Kind::Unknown, "{malformed}");
        }
        assert!(mirror(cell, 7).starts_with(&mirrors(cell)));
        assert_eq!((owner(&pin(cell, 7, 0x2a)), owner(&mirror(cell, 7))), (Some(cell), Some(cell)));
        assert_eq!(kind(&format!("{}mirrors/x", cell.prefix())), Kind::Unknown);
        assert_eq!(kind(&format!("{}2", origin(cell, 7))), Kind::Unknown);
        assert_eq!(kind(&origin(cell, 7)), Kind::Unknown);
        // cladefs: a version's read evidence, each tenant's under its own prefix (TASK-702.2).
        let evidence = evidence(cell, 7, 3, 0x2a);
        assert_eq!(
            evidence,
            "tenants/000000000000a/cells/000000000000c/reads/0000000000007/0000000000003/000000000001a"
        );
        assert!(evidence.starts_with(&evidence_of(cell, 7, 3)));
        assert!(evidence_of(cell, 7, 3).starts_with(&evidence_of_cell(cell)));
        assert_eq!(kind(&evidence), Kind::Evidence { parent: cell, at: 7, tenant: 3 });
        assert_eq!(owner(&evidence), Some(cell));
        assert_eq!(kind(&evidence_of(cell, 7, 3)), Kind::Unknown);
        assert_eq!(kind(&format!("{}x", evidence_of(cell, 7, 3))), Kind::Unknown);
        // cladefs: fast WAL segments under a cell's prefix (doc-29).
        let wal_key = wal(cell, 2, 7);
        assert!(wal_key.starts_with(&wal_epoch_prefix(cell, 2)));
        assert!(wal_epoch_prefix(cell, 2).starts_with(&wal_prefix(cell)));
        // cladefs: host-shared multi-cell fast WAL segments under `hosts/` (storage v5).
        let shared_key = shared_wal(0x55, 3, 9);
        assert!(shared_key.starts_with(&shared_wal_prefix(0x55, 3)));
        assert!(shared_key.starts_with(SHARED_WAL_HOSTS_PREFIX));
        assert_eq!(
            kind(&shared_key),
            Kind::SharedWal { host_incarnation: 0x55, stream_epoch: 3, segment: 9 }
        );
        assert_eq!(kind(&shared_key).name(), "shared-wal");
        assert_eq!(owner(&shared_key), None);
        assert_eq!(kind("hosts/0000000000001/wal/0000000000001/0/extra"), Kind::Unknown);
        assert_eq!(kind(&wal_key), Kind::Wal { cell, epoch: 2, segment: 7 });
        assert_eq!(owner(&wal_key), Some(cell));
        assert_eq!(kind(&format!("{}x", wal_prefix(cell))), Kind::Unknown);
        // The layout before cells, and keys of cells' prefixes malformed, are no objects of a
        // cell; nor the collector's lease, marks and moves at the bucket's root, as format 8 had
        // them (TASK-395.2).
        assert_eq!(kind("segments/0000000000003/0000000000007"), Kind::Unknown);
        assert_eq!(kind("cells/0000000000003"), Kind::Unknown);
        assert_eq!(kind("tenants/a/cells/000000000000c/cell"), Kind::Unknown);
        assert_eq!(kind("tenants/000000000000a/cell/000000000000c/cell"), Kind::Unknown);
        let short = format!("{}segments/0000000000003/7", cell.prefix());
        assert_eq!(kind(&short), Kind::Unknown);
        // A segment's or a checkpoint's key names its writer's epoch, since format 10 (TASK-407).
        let unwritten = format!("{}segments/0000000000003/0000000000007", cell.prefix());
        assert_eq!(kind(&unwritten), Kind::Unknown);
        assert_eq!(kind("gc/lease"), Kind::Unknown);
        assert_eq!(kind("gc/marks/000000000001a"), Kind::Unknown);
        assert_eq!(kind(&format!("moves/{}", segment(cell, 7, 2))), Kind::Unknown);
        assert_eq!(cell_of_prefix(&cell.prefix()), Some(cell));
        assert_eq!(cell_of_prefix(&head(cell)), None);
        assert_eq!(cell_of_prefix(""), None);
    }

    /// doc-33, Keys: an epoch at or past its cell's paths' `from` keeps every object under
    /// `<C>e/<E>/`, one before format 38's flat keys; either way a key's kind names its cell,
    /// epoch and number, and a per-epoch key malformed names nothing.
    #[test]
    fn epochs_keys_follow_their_paths() {
        let cell = CellId { tenant: 0xa, id: 0xc };
        let paths = Paths { from: 3 };
        let id = ExtentId::new(0xc, 9);
        for epoch in [2, 3] {
            let keys = [
                Keys::segment(paths, cell, 7, epoch),
                Keys::checkpoint(paths, cell, 7, epoch),
                paths.extent(cell, epoch, 4, id),
                Keys::wal(paths, cell, epoch, 7),
            ];
            let under = keys.iter().all(|key| key.starts_with(&Paths::epoch(cell, epoch)));
            assert_eq!(under, epoch >= 3, "{keys:?}");
            assert_eq!(kind(&keys[0]), Kind::Segment { cell, segment: 7, epoch });
            assert_eq!(kind(&keys[1]), Kind::Checkpoint { cell, segment: 7, epoch });
            assert_eq!(kind(&keys[2]), Kind::Extent { cell, epoch, segment: 4, sequence: 9 });
            assert_eq!(kind(&keys[3]), Kind::Wal { cell, epoch, segment: 7 });
            assert!(keys.iter().all(|key| owner(key) == Some(cell)), "{keys:?}");
            let listed = Keys::segments(paths, cell, epoch);
            assert!(listed.ends_with('/') && keys[0].starts_with(&listed), "{listed}");
        }
        assert_eq!(kind(&state(cell, 3, 2)), Kind::State { cell, epoch: 3, n: 2 });
        assert!(state(cell, 3, 2).starts_with(&states_of(cell, 3)));
        assert!(states_of(cell, 3).starts_with(&Paths::epoch(cell, 3)));
        assert!(!Paths::FLAT.per_epoch(Head::FINAL - 2) && Paths::NEW.per_epoch(1));
        for bad in ["e/x/seg/0000000000007", "e/0000000000003/seg/x", "e/0000000000003/x/7", "e/3"]
        {
            assert_eq!(kind(&format!("{}{bad}", cell.prefix())), Kind::Unknown, "{bad}");
        }
    }

    /// doc-33, Keys: a record names its first epoch under its own path, 1 or a converting
    /// claim's, never 0 nor past its epoch; refused as corrupt else.
    #[test]
    fn records_name_paths_their_epochs_can_have() {
        let made = Head { format: FORMAT.current, epoch: 4, paths: Paths::NEW, ..Head::default() };
        let decoded = |from: u64| {
            let record = Record { paths_from: from, ..Record::of(&made) };
            Record::decode(TEST_CELL, &record.encode()).map(|record| record.paths_from)
        };
        assert_eq!([1, 4].map(decoded), [Ok(1), Ok(4)]);
        for from in [0, 5, Head::FINAL - 1, Head::FINAL] {
            assert!(matches!(decoded(from), Err(crate::Error::Corrupt(_))), "from {from}");
        }
        let deleted = Head { epoch: Head::FINAL, ..made };
        let record = Record { paths_from: 4, ..Record::of(&deleted) };
        assert_eq!(Record::decode(TEST_CELL, &record.encode()).map(|r| r.paths_from), Ok(4));
    }

    /// Board 16425: a record names the level its maker made the cell at, Ordered or Fast WAL, of a
    /// cell made at layout 39 (opened at epoch 1 by its making, no 38 head's progress): the level
    /// of a record of its first writers, which ends before it, none; refused as corrupt else, and
    /// with anything past it.
    #[test]
    fn records_name_the_level_their_cells_were_made_at() {
        let made = Head {
            format: FORMAT.current,
            epoch: 1,
            opened: Some(1),
            paths: Paths::NEW,
            ..Head::default()
        };
        let decoded = |head: &Head, level: Option<Fsync>| {
            let record = Record { level, ..Record::of(head) };
            Record::decode(TEST_CELL, &record.encode()).map(|record| record.level)
        };
        for level in [None, Some(Fsync::Ordered), Some(Fsync::FastWal), Some(Fsync::Wal)] {
            assert_eq!(decoded(&made, level), Ok(level), "{level:?}");
            // Taken since, and deleted: the making's level carried.
            let taken = Head { epoch: 2, ..made.clone() };
            assert_eq!(decoded(&taken, level), Ok(level), "{level:?} taken");
            let deleted = Head { epoch: Head::FINAL, ..made.clone() };
            assert_eq!(decoded(&deleted, level), Ok(level), "{level:?} deleted");
        }
        let corrupt =
            |head: &Head, level| matches!(decoded(head, level), Err(crate::Error::Corrupt(_)));
        assert!(corrupt(&made, Some(Fsync::Replicated)), "a retired level");
        let unopened = Head { opened: None, ..made.clone() };
        assert!(corrupt(&unopened, Some(Fsync::FastWal)), "a level of a cell no making opened");
        assert!(corrupt(&unopened, Some(Fsync::Wal)), "Fsync::Wal of a cell no making opened");
        let claimed = Head { epoch: 3, opened: Some(3), ..made.clone() };
        assert!(corrupt(&claimed, Some(Fsync::FastWal)), "a level of a cell a claim opened");
        let legacy = Some(EpochState { epoch: 1, ..EpochState::default() });
        let converted = Head { epoch: 2, legacy, paths: Paths { from: 2 }, ..made.clone() };
        assert!(corrupt(&converted, Some(Fsync::FastWal)), "a level of a converted 38 head");
        assert_eq!(
            decoded(&converted, Some(Fsync::Wal)),
            Ok(Some(Fsync::Wal)),
            "Fsync::Wal is allowed on a converted 38 head after storage v7 ratchet"
        );
        let converted_post_state =
            Head { epoch: 3, opened: None, legacy: None, paths: Paths { from: 2 }, ..made.clone() };
        assert_eq!(
            decoded(&converted_post_state, Some(Fsync::Wal)),
            Ok(Some(Fsync::Wal)),
            "Fsync::Wal remains valid once state clears legacy on a converted 38 head"
        );
        assert_eq!(decoded(&converted, None), Ok(None));

        // A record of 39's first writers, its bytes ending with `origin_paths_from`: no level.
        let first = v39_first::Record {
            format: 39,
            owner: 7,
            epoch: 1,
            opened: Some(1),
            paths_from: 1,
            ..v39_first::Record::default()
        };
        let bytes = encode(&first);
        let read = Record::decode(TEST_CELL, &bytes).expect("a record of its first writers");
        assert_eq!(read, first.clone().naming(None));
        // v39 records with level=None are `first`'s bytes plus 1 byte (Option::None).
        let (fmt39, named39) = Record::of(&Head { owner: 7, ..made.clone() })
            .encode_for_storage(STORAGE_EPOCH_STATES)
            .unwrap();
        assert_eq!(fmt39, FORMAT_STORAGE_V6);
        assert_eq!(named39.len(), bytes.len() + 1);
        assert_eq!(named39[..bytes.len()], bytes[..]);
        // v40 records append `wal: Option<[u8; 16]>` (1 byte for None).
        let named40 = Record::of(&Head { owner: 7, ..made.clone() }).encode();
        assert_eq!(named40.len(), bytes.len() + 2);
        // Anything past its fields, or past v39's fields with a bad tag, is refused.
        let mut trailing = Record { level: Some(Fsync::FastWal), ..read.clone() }.encode();
        trailing.push(0);
        assert!(matches!(Record::decode(TEST_CELL, &trailing), Err(crate::Error::Corrupt(_))));
        let mut unlevelled = bytes.clone();
        unlevelled.push(9);
        assert!(matches!(Record::decode(TEST_CELL, &unlevelled), Err(crate::Error::Corrupt(_))));
    }

    /// Board 16717: format 40 `Record::wal` UUIDv7 validation, storage 6->7 gating, and refusal
    /// of illegal combinations (invalid UUIDv7 bits, deleted/shredded/unclaimed/promoting records,
    /// forged v39 records carrying `wal` or `Fsync::Wal`).
    #[test]
    fn record_wal_uuid_and_storage_v7_gating() {
        let valid_uuid: [u8; 16] = [
            0x01, 0x95, 0xa3, 0xb2, 0xc4, 0xd5, 0x7a, 0xbc, 0x91, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        assert!(is_valid_wal_uuid(valid_uuid));
        let formatted = format_wal_uuid(valid_uuid);
        assert_eq!(formatted, "0195a3b2-c4d5-7abc-9123-456789abcdef");
        assert_eq!(parse_wal_uuid(&formatted), Some(valid_uuid));
        assert_eq!(parse_wal_uuid(&formatted.to_uppercase()), Some(valid_uuid));
        assert_eq!(parse_wal_uuid("00000000-0000-0000-0000-000000000000"), None);
        assert_eq!(parse_wal_uuid("not-a-uuid"), None);
        assert!(!is_valid_wal_uuid([0u8; 16]));
        // Wrong version nibble (v4 instead of v7).
        let mut v4 = valid_uuid;
        v4[6] = (v4[6] & 0x0f) | 0x40;
        assert!(!is_valid_wal_uuid(v4));
        // Wrong variant bits (0b00 instead of 0b10).
        let mut bad_variant = valid_uuid;
        bad_variant[8] &= 0x3f;
        assert!(!is_valid_wal_uuid(bad_variant));

        #[cfg(feature = "full")]
        {
            let generated = new_wal_uuid_v7();
            assert!(is_valid_wal_uuid(generated));
            assert_eq!(parse_wal_uuid(&format_wal_uuid(generated)), Some(generated));
        }

        let live = Head {
            format: FORMAT.current,
            epoch: 2,
            holder: 9,
            opened: Some(1),
            paths: Paths::NEW,
            wal: Some(valid_uuid),
            level: Some(Fsync::Wal),
            ..Head::default()
        };
        let rec = Record::of(&live);
        // Storage v6 must refuse `wal.is_some()` and `level == Some(Fsync::Wal)`.
        assert!(matches!(
            rec.encode_for_storage(STORAGE_EPOCH_STATES),
            Err(crate::Error::FormatGated { needed: STORAGE_WAL, gated: STORAGE_EPOCH_STATES, .. })
        ));
        assert!(matches!(
            Record { wal: None, ..rec.clone() }.encode_for_storage(STORAGE_EPOCH_STATES),
            Err(crate::Error::FormatGated { needed: STORAGE_WAL, gated: STORAGE_EPOCH_STATES, .. })
        ));
        assert!(matches!(
            Record { level: None, ..rec.clone() }.encode_for_storage(STORAGE_EPOCH_STATES),
            Err(crate::Error::FormatGated { needed: STORAGE_WAL, gated: STORAGE_EPOCH_STATES, .. })
        ));
        // Storage v7 encodes v40 and decodes back faithfully.
        let (fmt, bytes) = rec.encode_for_storage(STORAGE_WAL).unwrap();
        assert_eq!(fmt, 40);
        let decoded = Record::decode(TEST_CELL, &bytes).unwrap();
        assert_eq!(decoded.wal, Some(valid_uuid));
        assert_eq!(decoded.level, Some(Fsync::Wal));

        // Forging a v40 record's format down to 39 must fail decode (either `Fsync::Wal`
        // discriminant or trailing `wal` bytes).
        let mut forged = bytes.clone();
        forged[..4].copy_from_slice(&39u32.to_le_bytes());
        assert!(matches!(Record::decode(TEST_CELL, &forged), Err(crate::Error::Corrupt(_))));

        let mut forged_wal_only =
            Record { level: None, ..rec.clone() }.encode_for_storage(STORAGE_WAL).unwrap().1;
        forged_wal_only[..4].copy_from_slice(&39u32.to_le_bytes());
        assert!(matches!(
            Record::decode(TEST_CELL, &forged_wal_only),
            Err(crate::Error::Corrupt(_))
        ));

        // Illegal combinations on v40 decode must be rejected as corrupt.
        for bad in [
            Record { wal: Some([0u8; 16]), ..rec.clone() },
            Record { wal: Some(v4), ..rec.clone() },
            Record { wal: Some(bad_variant), ..rec.clone() },
            Record { epoch: Head::FINAL, ..rec.clone() },
            Record { shredded: true, ..rec.clone() },
            Record { epoch: 0, opened: None, level: None, ..rec.clone() },
            Record { promoting: Some(42), ..rec.clone() },
        ] {
            let encoded = bad.encode();
            assert!(
                matches!(Record::decode(TEST_CELL, &encoded), Err(crate::Error::Corrupt(_))),
                "illegal v40 record must be rejected: {bad:?}"
            );
        }
    }

    /// TASK-394, TASK-395.2: every kind of a cell's objects is the cell's, the head slots of
    /// formats before 29 too, its collector's lease, and the references under it, of forks of its
    /// cells to other cells; object-ID blocks and keys of no kind are no cell's.
    #[test]
    fn owners() {
        let cell = CellId { tenant: 0xa, id: 0xc };
        let child = CellId { tenant: 1, id: 5 };
        let keys = [
            segment(cell, 7, 2),
            extent(cell, 2, 4, ExtentId::new(3, 9)),
            checkpoint(cell, 7, 2),
            head(cell),
            wal(cell, 2, 7),
            format!("{}head/0000000000003", cell.prefix()),
            collector_lease(cell),
            reference(cell, 7, child),
            retired(cell, 7, child),
        ];
        for key in keys {
            assert_eq!(owner(&key), Some(cell), "{key}");
        }
        let keys = [
            "gc/lease".to_owned(),
            "gc/marks/0000000000001".to_owned(),
            objectid_block(1),
            IDENTITY.to_owned(),
            BUCKETS.to_owned(),
            "probe/0000000000001".to_owned(),
            "moves/probe/0000000000001".to_owned(),
            format!("{}moves/segments/0000000000002.0000000000007/0000000000001", cell.prefix()),
            format!("{}heads/3", cell.prefix()),
        ];
        for key in keys {
            assert_eq!(owner(&key), None, "{key}");
        }
    }

    /// board 8545: a head's runs, forged, its end too, of every edge (0, 1, the end and its
    /// neighbours, u64::MAX) in every order of up to three: decoded only if they name every segment
    /// of 0..end, in order, else refused as corrupt; and each decoded names, of its segments, those
    /// its runs give, its last few read as `epoch_of` reads them, never a panic.
    #[test]
    fn heads_whose_runs_name_not_every_segment_are_refused() {
        let cell = test_cell(3);
        for end in [0, 1, 2, 3, u64::MAX - 1, u64::MAX] {
            let edges = [0, 1, end.saturating_sub(1), end, end.saturating_add(1), u64::MAX];
            let mut cases: Vec<Vec<u64>> = vec![vec![]];
            for _ in 0..3 {
                let longer: Vec<Vec<u64>> = (cases.iter())
                    .flat_map(|case| {
                        edges.iter().map(move |&edge| [case.clone(), vec![edge]].concat())
                    })
                    .collect();
                cases.extend(longer);
            }
            cases.sort();
            cases.dedup();
            for froms in cases {
                let runs: Vec<(u64, u64)> =
                    (froms.iter()).zip(10..).map(|(&f, e)| (f, e)).collect();
                let head =
                    Head { end, runs: runs.clone(), ..Head::of(crate::record::Made::Own, 7) };
                let valid = end < u64::MAX
                    && froms.first().is_none_or(|&first| first == 0)
                    && froms.windows(2).all(|pair| pair[0] < pair[1])
                    && froms.iter().all(|&from| from < end)
                    && (end == 0 || !froms.is_empty());
                let decoded = Head::decode(cell, &encode_head(&head));
                if !valid {
                    assert!(matches!(decoded, Err(crate::Error::Corrupt(_))), "{end} {runs:?}");
                    continue;
                }
                let decoded = decoded.unwrap_or_else(|err| panic!("{end} {runs:?}: {err}"));
                let from = end.saturating_sub(3);
                let named: Vec<(u64, u64)> = decoded.segments(from).take(3).collect();
                let read: Vec<(u64, u64)> = (from..end)
                    .map(|segment| (segment, decoded.epoch_of(segment).unwrap()))
                    .collect();
                assert_eq!(named, read, "{end} {runs:?}");
                assert_eq!(
                    decoded.segments(0).next().map(|(segment, _)| segment),
                    (end > 0).then_some(0)
                );
            }
        }
    }

    /// TASK-476: a head names the versions cut at the segments it names, in order, each once; a
    /// window keeps the version cutting it and the newest before it alone; and a version is
    /// dropped, or shared, by its ID. cladefs: each at the epoch of its segment's writer, the
    /// head's own for a segment it names not (board 6017).
    #[test]
    fn heads_name_their_versions() {
        let cut = |id, keep_last| NewVersion { id, keep_last };
        let named = |head: &Head| -> Vec<(u64, u64)> {
            head.versions.iter().map(|version| (version.id, version.at)).collect()
        };
        let head = Head::default().naming([(2, &cut(10, None)), (3, &cut(11, None))]);
        assert_eq!(named(&head), [(10, 2), (11, 3)]);
        assert_eq!(named(&head.clone().naming([(2, &cut(10, None))])), named(&head), "once");
        let windowed = head.clone().naming([(4, &cut(12, Some(2)))]);
        assert_eq!(named(&windowed), [(11, 3), (12, 4)]);
        let alone = head.clone().naming([(4, &cut(12, Some(0)))]);
        assert_eq!(named(&alone), [(12, 4)], "a window keeps its own version, at least");
        let dropped = windowed.clone().without(&BTreeSet::from([11]));
        assert_eq!(named(&dropped), [(12, 4)]);
        let twelve = Version { id: 12, at: 4, epoch: 0, shared: false };
        assert_eq!(windowed.version(12), Some(&twelve));
        assert!(windowed.clone().sharing(12, true).version(12).unwrap().shared);
        assert_eq!(windowed.version(10), None);
        let held = Head { epoch: 5, ..Head::default() }.holding(3, 2);
        let versions = held.naming([(1, &cut(13, None)), (4, &cut(14, None))]).versions;
        assert_eq!(versions.iter().map(|version| version.epoch).collect::<Vec<_>>(), [3, 5]);
    }

    /// TASK-407: a head names each of its segments by its writer's epoch, from its runs, a run a
    /// takeover; and none past its end. A writer's segments it names next go on its last run if
    /// it is the writer's, or start one.
    #[test]
    fn heads_name_their_segments_by_epoch() {
        let cell = test_cell(1);
        let head = Head { end: 0, ..Head::default() }.holding(1, 3).holding(1, 4).holding(3, 6);
        assert_eq!((head.end, &head.runs[..]), (6, &[(0, 1), (4, 3)][..]));
        let named: Vec<_> = head.segments(2).collect();
        assert_eq!(named, [(2, 1), (3, 1), (4, 3), (5, 3)]);
        assert_eq!(
            (head.epoch_of(3), head.epoch_of(4), head.epoch_of(6)),
            (Some(1), Some(3), None)
        );
        assert_eq!(head.segment(cell, 5), Some(segment(cell, 5, 3)));
        assert_eq!(head.clone().holding(3, 5), head, "nothing named twice, nor taken back");
        let checkpointed = Head { checkpoint: Some((4, 3)), ..head };
        assert_eq!(checkpointed.checkpoint(cell), Some(checkpoint(cell, 4, 3)));
    }

    /// doc-33, Format and ratchet: a 38 head reads as a record opened at its epoch, its progress
    /// the state its first claim since the ratchet keeps as legacy; but none opened for a head
    /// never taken, nor for a promotion staged and not cut over (v36's `promoting`, v35's
    /// `end == 0, token == u64::MAX`), and a deleted head's the epoch of its last run, never FINAL.
    #[test]
    fn heads_of_38_open_their_epoch_but_untaken_staged_and_deleted_ones() {
        let made = Head { format: 38, ..Head::of(crate::record::Made::Root, 7) };
        let live = Head { epoch: 4, end: 5, runs: vec![(0, 1), (3, 4)], ..made.clone() };
        assert_eq!(live.opened_epoch(), Some(4));
        let legacy = EpochState::of(&live, 4, 0);
        assert_eq!((legacy.runs, legacy.closed_end, legacy.end), (vec![(0, 1)], 3, 5));
        assert_eq!(made.opened_epoch(), None, "never taken");
        let staged = Head { epoch: 1, promoting: Some(9), ..made.clone() };
        assert_eq!(staged.opened_epoch(), None, "a promotion staged");
        let v35 = Head { format: 35, epoch: 1, token: u64::MAX, ..made.clone() };
        assert_eq!(v35.opened_epoch(), None, "a v35 promotion staged");
        let deleted = Head { epoch: Head::FINAL, ..live.clone() };
        assert_eq!(deleted.opened_epoch(), Some(4), "its last run's");
        let taken_since = Head { epoch: 5, ..live };
        let legacy = EpochState::of(&taken_since, 5, 0);
        assert_eq!((legacy.closed_end, legacy.runs.len()), (5, 2), "nothing of epoch 5's yet");
    }
}
