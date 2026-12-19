// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bucket object keys, their owners and the kinds of objects they name.

use super::*;

/// cladefs: the prefix of every tenant's cells' objects: all the bucket's cells (TASK-364).
pub const TENANTS: &str = "tenants/";
/// cladefs: under a cell's prefix, the collector's own: its lease, and what else its passes over
/// the cell keep there; never a pass's candidate (TASK-395.2).
pub(super) const GC: &str = "gc/";
pub(super) const GC_LEASE: &str = "gc/lease";
/// Under a cell's prefix, in formats before 29, the slots of its head ([`Kind::Former`]).
pub(super) const HEAD_SLOTS: &str = "head/";
/// cladefs: under a cell's prefix, the references of forks of its cells ([`reference`]).
pub(super) const REFS: &str = "refs/";
/// cladefs: under a cell's prefix, the marks of the references retired or taken back ([`retired`]).
pub(super) const RETIRED: &str = "retired/";
/// cladefs: under a cell's prefix in another bucket, the markers of its versions mirrored there
/// ([`mirror`], TASK-633.8).
pub(super) const MIRRORS: &str = "mirrors/";
/// cladefs: the legacy v31/v32 name of a mirror's pin key and hold prefix ([`legacy_pin`]).
pub(super) const PIN: &str = "mirror";
/// cladefs: v33 `/`-terminated prefix of per-run mirror pins under `refs/<at>/` ([`pins`]).
pub(super) const MIRROR_PINS: &str = "mirror-pins/";
/// cladefs: v41 `/`-terminated prefix of per-reader expiring GC pins under `refs/<at>/`
/// ([`reader_pins`], board 16957).
pub(super) const READER_PINS: &str = "reader-pins/";
/// cladefs: v33 `/`-terminated prefix of per-run mirror holds under `refs/<at>/` ([`holds`]).
pub(super) const MIRROR_HOLDS: &str = "mirror-holds/";
/// cladefs: where an ephemeral cell's reference names its host's incarnation, before its child
/// ([`ephemeral_reference`], doc-25); and, at the bucket's root, the prefix of the index of those
/// references by bucket and incarnation ([`ephemeral_index`]) and of incarnations' tombstones
/// ([`decommissioned`]).
pub(super) const EPHEMERAL: &str = "ephemeral";
/// cladefs: the last word of an incarnation's tombstone ([`decommissioned`], board 8519).
pub(super) const DECOMMISSIONED: &str = "decommissioned";
/// cladefs: under a cell's prefix, the read evidence of its versions ([`evidence`], TASK-702.2).
pub(super) const READS: &str = "reads/";
/// cladefs: under a cell's prefix, fast WAL segments in an appendable zonal bucket ([`wal`],
/// doc-29).
pub(super) const WAL: &str = "wal/";
/// cladefs: under an epoch's path, its states ([`state`], doc-33).
pub const STATES: &str = "state/";
/// cladefs: under an epoch's path, its segments ([`Keys::segment`], doc-33).
pub const SEGMENTS: &str = "seg/";
/// cladefs: under an epoch's path, its checkpoints ([`Keys::checkpoint`], doc-33).
pub const CHECKPOINTS: &str = "ckpt/";
/// cladefs: under a cell's prefix in a zonal bucket, its zonal made record ([`made`], doc-33).
pub(super) const MADE: &str = "made";
/// cladefs: prefix of host-shared multi-cell fast WAL streams in an appendable zonal bucket
/// ([`shared_wal`], `storage` v5).
pub(super) const HOSTS: &str = "hosts/";
/// cladefs: the prefix of the blocks of object IDs taken ([`objectid_block`]).
pub(crate) const OBJECTIDS: &str = "objectid/";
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
/// cladefs: the bucket's monotonic storage-version upgrade ratchet as builds before [`METADATA`]
/// kept it ([`crate::gates`], doc-28), and, once the bucket moved to [`METADATA`], what makes those
/// builds refuse it (format gates v2, board 17383). No cell's, and no candidate of any pass.
pub const FORMATS: &str = "formats";
/// cladefs: the bucket's metadata ([`crate::metadata`], board 17383): its storage-version ratchet's
/// gates and the storage versions it holds objects of, written at format time in each bucket
/// (`identity::format`, `identity::add`) and advanced monotonically ([`crate::gates`]). No cell's,
/// and no candidate of any pass.
pub const METADATA: &str = "metadata.json";

/// The epoch a key names: its writer's (rule `epoch_keys`); without the rule, none, every writer's
/// objects of one number at one key, as a test shows it needed.
pub(super) fn keyed(epoch: u64) -> u64 {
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
pub(super) const KEK: &str = "kek";

/// cladefs: the cell whose prefix `key` is under, and the rest of it: none for a key of no cell's.
pub(super) fn in_cell(key: &str) -> Option<(CellId, &str)> {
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
pub(super) fn ephemeral_under(key: &str) -> Option<(u16, &str)> {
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
pub(super) fn child_name(child: CellId) -> String {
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

/// cladefs: the prefix of every retired-reference mark under `parent`'s cell (`<C>retired/`).
pub fn retired_prefix(parent: CellId) -> String {
    format!("{}{RETIRED}", parent.prefix())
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

/// Closed classification of every [`Kind`] for garbage collection (board 17158).
///
/// Destructive collector paths match this enum exhaustively under
/// `#[deny(clippy::wildcard_enum_match_arm)]` so adding any new object or keeper kind cannot
/// compile without defining its liveness check, fail-safe error behavior, and deletion rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A key under `<C>refs/<at>/` that retains an origin `(parent, at)` against collection.
    Keeper(Keeper),
    /// A cell-owned data or writer-state object evaluated against recovered states and epochs.
    CellData(CellData),
    /// The cell's head/taking record (retained until whole-cell removal; legacy mirror payload).
    Head { cell: CellId },
    /// Per-tenant read evidence trimmed by `evidence::doomed`.
    Evidence { parent: CellId, at: u64, tenant: u64 },
    /// A retired-reference mark (`<C>retired/<at>/<child>`).
    Retired { parent: CellId, at: u64, child: CellId },
    /// A cross-bucket mirror marker (`<C>mirrors/<at>`).
    Mirror { cell: CellId, at: u64 },
    /// The collector's own lease (`<C>gc/lease`).
    CollectorLease { cell: CellId },
    /// A key from an unsupported older format: stops the pass with [`crate::Error::Format`].
    Former { cell: CellId, format: u32 },
    /// Global, host-owned, or zonal metadata never deleted by a cell's cold-bucket GC pass.
    External,
    /// Unrecognized key: fail-safe (never deleted; treated as a live keeper when under `refs/`).
    Unknown,
}

/// Every recognized object kind that retains an origin `(parent, at)` under `<C>refs/<at>/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keeper {
    /// A durable fork's reference (`refs/<at>/<child>`).
    Fork { parent: CellId, at: u64, child: CellId },
    /// A host-ephemeral fork's reference (`refs/<at>/ephemeral/<incarnation>/<child>`).
    Ephemeral { parent: CellId, at: u64, incarnation: u64, child: CellId },
    /// An expiring read-only open pin (`refs/<at>/reader-pins/<run>`).
    ReaderPin { parent: CellId, at: u64 },
    /// A cross-bucket mirror hold in the parent's home bucket (`refs/<at>/mirror-holds/<B>/<run>`).
    MirrorHold { parent: CellId, at: u64, bucket: u16 },
    /// A cross-bucket mirror pin in the mirror's bucket (`refs/<at>/mirror-pins/<run>`).
    MirrorPin { parent: CellId, at: u64 },
}

impl Keeper {
    /// The `(parent, at)` origin retained by this keeper.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn origin(self) -> (CellId, u64) {
        match self {
            Self::Fork { parent, at, .. }
            | Self::Ephemeral { parent, at, .. }
            | Self::ReaderPin { parent, at }
            | Self::MirrorHold { parent, at, .. }
            | Self::MirrorPin { parent, at } => (parent, at),
        }
    }
}

/// Cell-owned data and writer-state objects evaluated against recovered live states and epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellData {
    Segment { cell: CellId, segment: u64, epoch: u64 },
    Extent { cell: CellId, epoch: u64, segment: u64, sequence: u64 },
    Checkpoint { cell: CellId, segment: u64, epoch: u64 },
    State { cell: CellId, epoch: u64, n: u64 },
}

impl Kind {
    /// Closed collector role for this object kind (board 17158).
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn role(self) -> Role {
        match self {
            Self::Segment { cell, segment, epoch } => {
                Role::CellData(CellData::Segment { cell, segment, epoch })
            }
            Self::Extent { cell, epoch, segment, sequence } => {
                Role::CellData(CellData::Extent { cell, epoch, segment, sequence })
            }
            Self::Checkpoint { cell, segment, epoch } => {
                Role::CellData(CellData::Checkpoint { cell, segment, epoch })
            }
            Self::State { cell, epoch, n } => Role::CellData(CellData::State { cell, epoch, n }),
            Self::Head { cell } => Role::Head { cell },
            Self::Evidence { parent, at, tenant } => Role::Evidence { parent, at, tenant },
            Self::Retired { parent, at, child } => Role::Retired { parent, at, child },
            Self::Mirror { cell, at } => Role::Mirror { cell, at },
            Self::CollectorLease { cell } => Role::CollectorLease { cell },
            Self::Former { cell, format } => Role::Former { cell, format },
            Self::Reference { parent, at, child } => {
                Role::Keeper(Keeper::Fork { parent, at, child })
            }
            Self::Ephemeral { parent, at, incarnation, child } => {
                Role::Keeper(Keeper::Ephemeral { parent, at, incarnation, child })
            }
            Self::ReaderPin { parent, at } => Role::Keeper(Keeper::ReaderPin { parent, at }),
            Self::Hold { parent, at, bucket } => {
                Role::Keeper(Keeper::MirrorHold { parent, at, bucket })
            }
            Self::Pin { parent, at } => Role::Keeper(Keeper::MirrorPin { parent, at }),
            Self::ObjectIds { .. }
            | Self::Identity
            | Self::Buckets
            | Self::Kek { .. }
            | Self::EphemeralIndex { .. }
            | Self::Decommissioned { .. }
            | Self::Wal { .. }
            | Self::SharedWal { .. }
            | Self::Made { .. } => Role::External,
            Self::Unknown => Role::Unknown,
        }
    }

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
pub(super) fn number(text: &str) -> Option<u64> {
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
