---
id: doc-7
title: 'Object storage: how the host keeps branches in S3 and GCS'
type: specification
created_date: '2026-10-17 01:31'
updated_date: '2026-11-20 17:40'
---
# Object storage: how the host keeps branches in S3 and GCS

Status: agreed design, 2026-10-16; the protocol (layout, fencing, forks, collection) settled by its
simulation (TASK-28.1, then `crates/extent_remote`, now `crates/extent_bucket`), 2026-10-17. It turns doc-2's milestone 3 (m-5) into a
plan, from a survey of open-source systems that keep data in object storage (below). Tasks: TASK-28
and its subtasks. *Rewritten 2026-11-07 (TASK-165.10)* for the host as it is since TASK-165 (doc-14):
a branch lives in the bucket alone; a host keeps, on local disk, its cells' write-ahead logs, of
what the bucket doesn't have yet, and its part cache, of copies of what it does; opening a cell is
one recovery, from the bucket and the log. No local lineage, local checkpoint, index or marker is
left, and what this document said of them is gone from it; doc-14 says what went and why.
*Revised 2026-11-15 (TASK-407, format 11):* every key of a branch's objects is written once, and
a branch's **head** says who writes it and what it holds: a commit is its PUTs, then the head's
swap; the lease, fences, void segments and the collector's pins are gone (The head).

doc-2 settled what milestone 3 must give:

- a commit is safe once uploaded, with a bounded lag (requirement 11);
- extents packed into segments, with an index, compacted to reclaim freed extents (12);
- fork lineage and frees in object storage, one writer per branch fenced by a lease, and no other
  service (13);
- memory and NVMe caches, both disposable (14).

This document says how. Where it differs from doc-2's sketch, it says so: the index is the bucket's
checkpoints and segments' footers, and lineage is in the bucket alone.

## Where it stands (2026-11-07)

- **The protocol** is `crates/extent_bucket`: writers, readers, branch records and forks, points,
  the collector (`cladefs-gc`), checkpoints as block-indexed tables, the WAL's rebase (`Wal::rebase`),
  and `object_store` behind it (S3, GCS, Azure Blob Storage; RustFS in `scripts/test-rustfs.sh`),
  or a directory of the host's (`file:///DIR`, `extent_bucket::local`). Its simulation and a TLA+
  spec check it (Testing).
- **Every cell has a bucket**, which its description names (TASK-165.6): on a host of cladefs's
  system, the host's (`CLADEFSD_REMOTE`); an image of the cladefs CLI's, or a test's, a file
  bucket of its own beside its directory (`<image>.bucket`), which its forks share. A cell's
  directory holds one branch.
- **On the host** (doc-14, `crates/extent_store`): the guest's writes go to the cell's open
  segment, raw, and each commit's record to the segment's log, synced by the flush that makes the
  commit local; a segment closes when full, at the upload interval (1 s), when a commit waits for
  its upload, at a fork, or as the uploader stops, and is framed on a thread of its own, its footer
  stamped by the writer's chain; in place, if compressing saves under an eighth, its data written
  once.
  One filled between commits waits for the next, which seals in it what is one run there, a commit
  spanning segments (Segments, TASK-92.41). Closed segments are the cell's **write-ahead log**
  (WAL): each the very object it will be in the bucket, synced before its PUT. The **uploader**
  (`extent_store::upload`) PUTs them, and the extents of their own they name, up to 16 of a cell's
  at once (`IN_FLIGHT`, 512 MiB of the host's upload budget over 32 MiB segments) and 64 requests
  for the host, acknowledges them in order, by swapping the branch's head to name them (The head,
  TASK-407), and moves each acknowledged
  file into the host's **part cache** (`Cache::adopt`), or removes it. Commits stall at a lag bound
  in commits (4,096) and in bytes of WAL (1 GiB). What waits is on the host's disk; of it, the
  host holds in memory only what it uploads at once, its **upload memory** (512 MiB,
  `CLADEFSD_UPLOAD_MEMORY`), however far behind the bucket is (Uploads, Memory).
- **Opening a cell**, here or anywhere, the first time or after a crash, is one recovery (doc-14,
  Opening a cell): its writer takes the branch's head with the placement's token and recovers the
  branch from what the head names; a segment left open is closed again from its log; the
  WAL is put after the branch's end by its commits (Recovery on the same host). An empty cell of
  a branch (`cladefsctl take`) takes it so, holding its extents without their data, which is
  fetched as it is read.
- **Forks, points and deletion** are the bucket's alone (TASK-165.7): a fork is a commit of the
  parent's naming the child, whose acknowledgement gives the child its record; the child's
  directory is made only then, and opening it recovers the child from the bucket (Forks).
- **Reading** (TASK-28.9): by 1 MiB parts of objects, each checked against the CRC its object
  carries; one GET per part however many reads want it; a host's GETs bounded (64 requests,
  64 MiB), demand before read-ahead; parts kept in the host's part cache
  (`CLADEFSD_PART_CACHE`, within `CLADEFSD_PART_CACHE_BYTES` and what the disk governor leaves
  it, doc-22), across restarts, read least recently evicted first by punching holes; read-ahead
  doubling along
  sequential reads, to 16 parts; a part another host owns asked of it before the bucket
  (Reading).
- **Compression** (TASK-29, settled with the user on 2026-10-17): every object holding data, a
  WAL segment or extent and every object in the bucket alike, is framed by `extent_frame` in parts
  of 1 MiB, each compressed with zstd (level 1) on its own, or raw where that is no smaller, at
  4 KiB-aligned offsets, with a table of where each is stored. A segment is written raw while open
  (`open-segments/`), and framed when it closes; an extent of its own, raw until sealed
  (`open-extents/`). Guests never map a cell directory's files: DAX windows map cladefsd's memory, which reads
  fill, so all data on disk and in the bucket is compressed, and memory holds it uncompressed.
  Reads decompress the parts they touch, a host fetches each part with one GET of its stored
  bytes, and its cache keeps them as stored.
- **Measured** on GCE against GCS and against file buckets (docs/measurements/
  real-bucket-guest-suites-2026-11-06.md), and against main before the restructure
  (docs/measurements/restructure-before-after-2026-11-07.md): the perf gate the same or better,
  forked DAX 58% faster and a VM 557 MiB cheaper; forks 12 ms; a cold host's page-ins of a fork's
  data slower than reading it from local files was (TASK-225).

- **Versioning and shredding** (doc-16, Shredding; TASK-411.7). Nothing of cladefs needs object
  versions: every object is create-only or updated by a conditional write. A cell is shredded by
  taking its wrapped KEKs out of its object (`<C>cell`, `extent_bucket::cell::shred`), which holds
  only while no older version of that object is kept: a bucket with versioning on needs a
  lifecycle rule expiring non-current versions (S3 `NoncurrentVersionExpiration`; GCS versioning
  off, or a lifecycle `Delete` of non-current versions), or versioning off. A tenant shredded by
  its KEK destroyed in the KMS needs no rule: every version of every cell object of it is wrapped
  by that KEK. The README says it for operators.

## Decisions

Settled with the user on 2026-10-16:

1. **One format, locally and in the bucket.** The local extent store (TASK-26.10) keeps segments in the
   format they are uploaded in. A closed local segment is byte for byte the object uploaded, so an
   upload is a PUT of the file. *Revised 2026-11-06 (TASK-165.8, 165.9):* the closed segments are
   the WAL, and once acknowledged a segment's file leaves the cell for the host's part cache,
   whose files are sparse copies of objects (Reading); a segment restamped by a rebase is restamped
   in memory, and its upload restamps the bytes (`extent_frame::restamp`).
2. **The client is the `object_store` crate** (Apache-2.0/MIT), for S3 and GCS, and Azure Blob
   Storage (*added 2026-10-19, TASK-46:* `az://container/prefix`, its conditional writes If-None-Match
   and If-Match on ETags, credentials from `AZURE_*`). *Revised 2026-12-06 (doc-34, board 16527):* GCS is reached
   over gRPC by a client of cladefs's own (`bucket_cell::gcs`), every request, zonal buckets
   too; `object_store` finds its credentials alone.
3. **When the lag reaches its bound, commits stall.** `COMMIT` stops completing; `WRITE`s and reads
   go on. A host that cannot reach object storage stops its guests' commits rather than lose more
   than the bound, as a hard NFS mount hangs.
4. **Takeover is explicit.** No head expires and no host heartbeats. Whatever moves a VM takes its
   branch's head (The head; its lease until TASK-407); the host that had it learns at its next
   acknowledgement, its swap of the head failing, stops taking commits (`EROFS`) and stops the VM.
   It can lose at most its unacknowledged suffix, which its guest was never promised.
   *Added 2026-10-18 (TASK-39.7):* a head carries the **fencing token** of the placement that took
   it, its boot ID, which a later placement's exceeds; a writer takes the head only with a token
   as high, so a host cut off takes no branch back from the placement after it (`ESTALE`). A
   cell's copy on a host carries its placement's token (`cladefsctl place`, `take … TOKEN`). Before
   a clean stop, the system waits for a cell's uploads (`cladefsctl sync`, the extent daemon's control API's `SyncCell`).
5. **A fork is made once the parent's fork point is uploaded.** The child's `branches/` record is
   created only after the parent's uploads reach the fork point. *Revised 2026-11-05 (TASK-165.7):*
   it was local at once, a record in the parent's local lineage; there is no local fork now, and the
   child's cell is made once its record exists (Forks).
6. **Forks are of a branch's head only.** No snapshots or forks of past points, for now.
   *Refined 2026-11-02 (TASK-158):* a fork at a point in time is a point: a record naming a place in
   its parent (Points).
7. **Compression, no encryption** in this milestone. *Revised 2026-10-17 (TASK-29):* the first
   ruling, no compression, held because compressed bytes cannot land straight in DAX pages. They
   need not: the DAX window maps cladefsd's memory, which the pager fills by reading the cell, and
   never maps a cell directory's files. So each 1 MiB part of an object is compressed with zstd on its own
   (Segments), and a read decompresses only the parts it touches. *Level 1, measured 2026-10-19
   (TASK-29.4,* docs/measurements/gce-fs-bench-zstd-{0,1,3} and gce-fs-bench-pgbench-zstd-{0,1},
   c3-standard-8, Fxfs in the guest over DAX, branches in GCS): against parts stored raw, level 1
   cuts what pgbench uploads from 1.9 GiB to 124 MiB, initializes its database in 4.1 s rather
   than 5.0 and runs 14% more transactions per second (1,442 against 1,262); the fs bench's other
   workloads uploaded 705 MiB rather than 1.2 GiB, alike within noise but sequential writes, 6%
   slower (65.8 MiB/s against 70.3). Level 3 compressed them no further (705.5 MiB) and wrote 6%
   slower again (61.8 MiB/s). `CLADEFS_ZSTD_LEVEL` sets another, 0 storing parts raw, to measure.
8. **Garbage collection is its own process,** `cladefs-gc`, one per bucket prefix, holding a collector
   lease of its own. Any host can run it.
9. **Tests use RustFS** (Apache-2.0) as a local S3 server, Azurite (MIT) as a local Blob Storage
   (`scripts/test-azurite.sh`), and GCS on GCE. Real S3 once credentials
   are available. *Added 2026-11-04 (TASK-165.1):* and a directory of the host's, `file:///DIR`
   (`extent_bucket::local`): `object_store`'s `LocalFileSystem`, which refuses conditional updates,
   with them added under a `flock` of the bucket's; every bucket runs one conformance suite
   (`bucket::conformance`).
10. **Branches come first.** The cell learned O(1) forks (doc-2's milestone 2 part) before uploads,
   because the bucket's layout needs lineage from the start. *Since TASK-165.7* lineage is the
   bucket's alone: a fork is O(1) in the bucket, a record and the parent's commit, and the child's
   opening recovers its state, O(extents) of the parent at the fork (doc-14, Decisions).

## Layout

*Rewritten 2026-11-11 (TASK-364, format 5):* every branch is a vdisk of a tenant's **cell**, and
its objects are under the cell's prefix, `tenants/<tenant>/cells/<cell>/`, the tenant and the cell
each an ID in base 32, 13 digits (`base32_id::Padded`; 16 hexadecimal digits before TASK-504, format 15), which callers keep the meaning of. The flat layout before it,
`segments/<branch>/...` at the bucket's root, is refused by format (`layout::FORMAT` 5): nothing
reads it.

Per bucket prefix, `<C>` a cell's prefix `tenants/<tenant>/cells/<cell>/`:

| Key | What | Written |
|---|---|---|
| `<C>cell` | the cell's object: who holds it, at what epoch, by which placement's fencing token, its vdisks by name (each a branch of the cell's, and a kind: `fxfs` or `sqlite`), whether it was deleted (Cells) | created, then updated with a condition |
| `<C>segments/<branch>/<epoch>.<segment>` | sealed extents and a footer; `segment` dense from 0, `epoch` its writer's (The head) | create-only, by the writer of `epoch` alone |
| `<C>extents/<branch>/<epoch>.<segment>.<sequence>` | an extent of 4 MiB or more, raw, uploaded by the writer of `epoch` before its segment `segment`, which names it: the key is the writer's declaration of what may yet name it, which the collector goes by (Garbage collection) | create-only, before the segment naming it |
| `<C>checkpoints/<branch>/<epoch>.<segment>` | the branch's state as of segment `segment`, by the writer of `epoch`; at a fork point to another cell, by whoever records the fork, of the epoch of the segment there (Forks) | create-only |
| `<C>branches/<branch>` | the format of the branch's objects, first; its owner; where it was forked from, whether it is a fork's, whether deleted, whether a point, whether its fork of a point is being made, or made, and whether another than its host resumed it, whether a failed fork's claim | create; updated with a condition |
| `<C>head` | the cell's head, one object (doc-27; Head slots, TASK-691, retired): its writer's epoch, who took it, and the token it was taken with (its cell's epoch, Cells); the end of its segments, the runs of epochs they were written in, and its newest checkpoint (The head, TASK-407); its versions, each its ID, the segment it is at and its cell's cut (Versions, TASK-476) | created, then swapped with a condition; deleted only with its cell, dead (Dead cells removed whole); or, of a branch of no record listed, if no deletion's (Fences kept) |
| `<C>gc/lease` | the collector's epoch over the cell, which its passes take, and what the last pass over the cell to end recorded: its listing's digest, what it deferred, what the cell takes (Garbage collection, Passes that skip; TASK-395.2, TASK-395.6, TASK-395.8) | likewise |
| `<C>moves/<rest>/<pass>` | the live extents of the object at `<C><rest>`, compacted by the cell's pass of epoch `pass`, and where in it each is; `<C>moves/moves/<rest>/<pass>/<pass>` those moves' (Garbage collection, TASK-407.1) | create-only, by the collector |
| `<C>refs/<parent>/<at>/<tenant>.<cell>.<child>` | a reference of a fork of the cell's branch `parent` to a child of another cell, or a point's fork's (Garbage collection, References) | create-only, before the child's record; retired by the child's cell's pass, marked first; deleted by the cell's pass where listed marked |
| `<C>retired/<parent>/<at>/<tenant>.<cell>.<child>` | the mark of that reference, retired or taken back, which no record will ever name again (References, Marked; TASK-395.13, TASK-395.14) | create-only, before the reference is deleted; kept for good, as is its cell; none for a point's fork's made by its host alone, of an ID an allocator gave (Dead cells removed whole) |
| `objectid/<block>` | a block of object IDs taken by one allocator, which gives its IDs out, each once (Object IDs) | create-only; kept for good |
| `identity` | cladefs: the bucket's identity: its format, its **bucket number** and a random ID (`bucket_cell::identity`, TASK-633.9, doc-23) | create-only, by the bucket's formatting (`cladefsctl format-bucket`, or an allocator's before its first block) or its addition (`cladefsctl add-bucket`); kept for good |
| `buckets` | cladefs: the record of every bucket: its version, and each bucket's number, identity ID, provider, cloud region, URL, endpoint, KMS and master key's ID; the root bucket's (number 1) is the authority, every other's a copy (doc-23) | the root's: created by its formatting, then updated with a condition by each addition, which serializes them; a copy: created, or updated with a condition, never by an older version; kept for good |
| `tenants/<tenant>/kek` | cladefs: the tenant's KEK under the bucket KMS, wrapped by a master key (`fxkt`, format 1: the tenant, the KEK's ID, the master key's ID, the KEK under AES-KW), or, once the tenant is shredded, a tombstone, the header alone (doc-16, The bucket KMS; TASK-411.27) | create-only, by the first host to wrap a key for the tenant, hosts racing taking the one that landed; updated with a condition by a rotation of the master keys (`cladefs-gc --rotate-master-key`) and by shredding the tenant (`ShredTenant`, the tombstone); never deleted: no cell's, so no pass lists it, and the collector keeps it (`Kind::Kek`) if one did. With versioning on, a lifecycle rule must expire its non-current versions, which hold the KEK a shredding replaced |

*Format 11 (TASK-407):* every key but a head's, a record's, a cell's object, the collector's lease
and a tenant's KEK object (TASK-411.27) is **written once**: created once, never written again, nor created again once
deleted, so that a key names one object for as long as anyone reads it, and readers and caches go by
the key alone (specs/bucket's `KeysWrittenOnce`; Reading). Keys of a writer's objects name its
epoch, first, so that a checkpoint's table front-codes them; moves', their pass's.

A branch is named by its cell and its ID (`layout::Branch`, displayed `TENANT/CELL/ID`): footers,
fork children (`Child`) and origins (`Origin`) name branches so, so that recovery and the collector
reach a parent or a child in another cell, or another tenant's. An extent's ID names its branch by
the ID alone, as forks share their parents' extents by it and a host's extent cache keys them by
it, so a branch's ID is unique in its bucket, whatever its cell (Object IDs). The collector lists
a cell's `branches/` for the records it reads again, a cell at a time (Garbage collection). A checkpoint's table stores its keys front-coded (`extent_frame::table`), as
a branch's keys share their cell's prefix and their kind's. A tenant's KEK object under the bucket
KMS is under its prefix beside `cells/` (TASK-411.27; its sealed marker, there too, went with
TASK-411.28): the delimiter
listings of `tenants/` and of a tenant's `cells/` that find the cells for a sweep (Sweeps) list
neither, nor does any pass, which lists a cell's prefix.

### Cells

A cell is a tenant's unit of placement: one host at a time holds it, and writes every vdisk of
it, each a branch of its own with a log, a head and uploads of its own (one log per vdisk, the
user's choice of 2026-11-11, over one log per cell, which would have had the cell multiplex
vdisks). Taking a cell is one compare-and-swap of its object (`extent_bucket::cell::take`): the
epoch after its last taking's, refused to a placement of a lower token than the one holding it
(`Stale`), refused once deleted. A vdisk's writer takes its branch's head with the cell's epoch as
its token (`extent_store::upload`): a later taking of the cell, elsewhere, takes the vdisks' heads
from it as any later writer does, and its writers learn of it at their next acknowledgement; it
takes none back, its epoch lower. So a cell moves whole, fenced by the branches' own heads, which cells change
nothing of (specs/bucket's model holds as it is). Every process of the host holding a cell takes it
as one holder, its placement's token, so that a second taking by that holder goes on at its epoch
rather than fencing the first: the extent daemon serving a cell's vdisks to VMs and a FUSE mount
showing others share it.

A writer's opening takes its cell (not a point's, which no writer takes and any
number of hosts open), making it if it has no object yet (a new branch, or a fork's child), and
has it hold its vdisk, named as its description says (`vdisk NAME`, `kind KIND`) unless the cell
names its branch already: a vdisk's name is its branch's from its first, whatever directory
its cell directory is taken into. All in one compare-and-swap of the cell's object (`cell::hold`), a read
alone when nothing changes. Only the holder changes a cell's vdisks, conditional on the epoch and
holder it took it at (`Fenced` otherwise). Deleting a branch takes its cell first, deletes the
branch with the cell's epoch, and takes its vdisk out of the cell. *(TASK-455: but with its cell,
dead, removed whole: Dead cells removed whole.)* A cell's object stays, as
branches' records do: its epoch fences its vdisks' heads, so made anew at epoch 1 it would leave
a branch whose head a higher epoch took unopenable.

A cell made alone, a VM's disk or an image, is the one vdisk of a new cell; a fork of one is the
one vdisk of a new cell of its tenant's. Forking a cell of several vdisks whole, at one cut, is
the next step (TASK-364.1).

The extent daemon's tenants are the bucket's: a tenant's grant (the control API's `Grant`) names
its ID, and the cell directories in its directory are those of its own cells. Its VM processes make
new cells of its own, and its VM manager the same (`CreateCell` and `ImportImage` of a new cell
there of another tenant are refused, `EPERM`; `ForkCell` into its directory makes a cell of its
own, whatever the parent's); they open no cell of another tenant's (`EACCES`), refused by its
description before its opening would take its branch from the other tenant's writer. A point of
another tenant's the VM manager gives it (TASK-154), they fork, each fork a new cell of their own. The daemon's own socket's VM processes, its user's, reach any cell, and
make cells of the default tenant.

### Object IDs

Every new branch's ID is an object ID of its bucket's (`extent_bucket::objectid`, TASK-364), which
no other branch of the bucket has, nor will: a cell made, a fork, a point, a point's fork, a
vdisk a FUSE mount makes. Nothing names a new branch's ID itself: a VM process's `FORK` and the
control API's `ForkCell` name none, and are told the one given; `CreateCell` of a branch the
bucket has not is refused (`ENOENT`). Before cells, a branch's record, keyed by its ID alone, was
what refused a second branch of one ID; under cells, records are keyed by their cells too, and two
branches of one ID in two cells would share a host's cache entries, the one's VM reading the
other's pages.

An allocator, one per bucket in a process, takes a block of 2^24 IDs by creating its object,
`objectid/<block>`, which only one taking does; it gives the block's IDs in order, each once, an ID
costing no request but its block's first. A block is chosen at random, so that allocators taking
blocks at once seldom meet, and kept for good, as an ID is never given again (an ID of a block taken
is *given*, to one making alone, which no fork names, `objectid::given`, what removing a dead cell
goes by): an allocator going, its block's IDs not given go with it. A fork's child takes no ID of a
branch its parent holds extents of all the same (`extent_store::InheritedId`), as a test's fork may
name its child.

*Format 20 (TASK-633.9, doc-23):* IDs are unique across buckets, not in one alone, so that a fork's
child may live in another bucket than its parent. An ID is `bucket << 48 | block << 24 | n`: its
bucket's **number** (16 bits), a block of that bucket's (24 bits) and its number in the block (24
bits); a block's object is `objectid/<bucket << 24 | block>`. Numbers are sequential from the
**root bucket**, number 1: a bucket's number is in its identity object, `identity`, written once by
its **formatting**, which makes a bucket never formatted a root of its own (`cladefsctl
format-bucket`, or an allocator before its first block), or by its **addition** to a root's
buckets (`cladefsctl add-bucket`), which takes the next number by a conditional write of the root's
record of every bucket, `buckets`, then copies that record to every bucket's root. A bucket of
another format is refused (`Error::BucketFormat`). No bucket's number is 0, under which are the
IDs tests name (`objectid::named`; TASK-455's block 0 was its part), nor 65535, so that no ID is
`u64::MAX`.

doc-2's separate `index/` deltas and `frees/` objects are gone: a segment's footer is its delta,
and its frees, and a branch's history can be rebuilt from its segments alone. A batch with no data
(frees, a root, forks) is a segment with only a footer.

Numbers are fixed-width base 32, 13 digits of Crockford's alphabet in lower case, whose ASCII order is their values' (`base32_id`, TASK-504), so listings sort. Where operators read and type IDs (`TENANT/CELL/ID`), they are base 32 with no leading zeros.

**Formats** *(added 2026-11-03, TASK-141.2; doc-11, rule 1).* A branch's record says first the
format of its objects (`layout::FORMAT`, 11 then, 15 now, its every key's numbers in base 32 since TASK-504: footers and checkpoints hold the capacity,
TASK-165.3, a footer the runs of a commit it goes on with, TASK-92.41, a branch's objects are under
its cell's prefix, TASK-364, keys and moves, its collection's, under it, TASK-395.2, records and
cells keep keys, TASK-411.3, and a branch's head names what it holds, its keys written once,
TASK-407), so that a reader of
any format reads it before the rest: one of another format, newer or older, is refused (`Error::Format`, naming the branch and the format) before anything else of
the branch is read or written. A bucket's identity says its format too (`identity`, format 20,
TASK-633.9), and a bucket of another is refused before its allocator gives an ID. Every reader of a branch reads its record first: a
writer taking it, a host attaching it, the collector, whose pass stops, deleting nothing in a
bucket it can't read. Every framed object (segments, extents on their own, checkpoints, moves)
ends with its frame's format, the last byte of its trailer's magic (`cladefs2` since TASK-411.2), which a reader of
an older frame names rather than calls corrupt. A head goes with its branch's record.

**Kinds of record** *(added 2026-11-03, TASK-160.14).* A record's flags say together one of six
kinds of branch, deleted or not: a root, of no parent; a fork's child with a branch of its own, its
fork made nowhere in the bucket, or one a deletion found no record of; a fork's child, of an
origin; a point, of an origin; a fork of a point being made, of the point's origin; and a failed
fork's claim, of an origin. Only a root has no `forked`; only a root and a branch of its own have no
origin; `point`, `forking` and `claimed` each go with an origin, one at most; `shared` goes with
`point` alone (cladefs, TASK-395.7: Shared points, under Points). Any other combination
is refused as corrupt as the record is read (`record::Kind`), and what a record allows (whether a
writer takes it, whether it is a given fork's child, whether the collector may drop it, whether
its recovery failing lost nothing) is asked of its kind. Every create or update of a record is one
compare-and-swap loop (`branch::transition`), its rules in what it makes of what it finds; a head's,
a swap from the version its holder read (`head`).

## Segments

A segment's data holds sealed extents, each in one run, 4 KiB-aligned, from offset 0: an extent's
place is its offset in the data. The data is stored in parts of 1 MiB, each compressed with zstd on
its own, or raw where that does not shrink it, at offsets in the object that are multiples of
4 KiB. After the parts, a footer:

- the branch, `segment`, the writer's epoch, and the commits it holds, by tags unique to each (it names
  no segment it follows since TASK-407: the head names the branch's segments);
- for each extent sealed in it: ID, offset, length;
- the extents of their own committed with it, and where they are;
- the frees committed with it, the branch's own extents and inherited ones;
- the root, if a commit in it set one, and the branch's next sequence;
- the forks made at its end: each child's branch, its owner (Forks), and whether it is a point;
- *added 2026-11-10 (TASK-92.41):* the runs in its data of the commit it goes on with past the
  commits it ends, if any, by that commit's tag (`Contents::continued`): a commit spanning
  segments (below);
- then, as in every object that holds data (segments, extents of their own, compaction's moves,
  checkpoints), a table of each part's stored offset and length, the CRC32C of its stored bytes,
  its encoding, and its AES-GCM tag, and a trailer: the lengths of the data, of the parts stored
  and of the footer, the footer's CRC, the object's encryption (encrypted or authenticated under
  which branch's DEK of which generation, from which salt, or framed in place under its raw file's
  XTS key; an encryption saying unencrypted is corrupt, TASK-411.28), the MACs of the footer
  and of the table, the table's CRC, and a magic number (doc-16; FORMAT 2, TASK-411.2).

A reader finds the footer and the table with one ranged GET of the object's end (two if they are
longer than 4 KiB). A host fetching extents fetches whole parts, each with one ranged GET of its
stored bytes, checks each against its CRC, then decompresses it (Reading). Incompressible data
costs its table, 33 bytes a part, and nothing more. *Implemented differently
from the first plan, of per-extent CRCs per 64 KiB in the footer: CRCs of the object's parts move
with nothing (compaction recomputes them for what it copies, from data it checked), need no entry
per extent in checkpoints, and match what a host fetches.*

**On the host** *(rewritten 2026-11-07; doc-14).* A cell's open segment holds pieces of open
extents as they were written, raw, and its log the commits made in it, each the `Contents` its
footer will hold. A commit seals the extents written before it, each copied into one run in the
open segment if its pieces are not one already (the pieces left are dead bytes, gone with the
segment's raw file), or into a file of its own if large; whether an extent is stored on its own is
decided by its sealed length. A segment closes once no write is in progress in it and the commit
sealing its last extents is made; its framing writes the footer, stamped by the writer's chain,
and syncs the framed file into the WAL, and its raw file and log go once that is durable. Nothing
the bucket has not acknowledged leaves the host: a free's data stays (`extent_store::kept`) until
the commit freeing it is acknowledged.

*Added 2026-11-10 (TASK-310, TASK-92.41; the user's decision of 2026-10-23, commits spanning
segments, not footers naming runs in other objects):*

- **A segment framed in place.** One compressing its 1 MiB parts would save less than an eighth of,
  no write in progress in it, is framed where it is, every part stored raw: its raw file, its tail
  (footer, table, trailer) appended and synced, is
  linked into `segments/` as its framed file, the raw name going once its commits are local, as a
  raw file does. Its data is written once, as the guest wrote it, not raw and then framed again: a
  sandbox host's daemon wrote some 2.3 times what its guests did, its framings waiting seconds
  behind its own writes on a disk its VMs and bucket shared (TASK-310). One that compresses more is
  framed in a copy, compressed, as before. A crash before the link is durable leaves the raw file and log,
  which an opening closes the segment again from.
- **A commit spanning segments.** A guest writing more than a segment between two commits (a large
  file before its fsync) fills segments: each, full at a segment and an extent (TASK-79.2), takes no
  more writes and waits for the next commit, which seals each extent one run in it where it is,
  copying nothing, and closes it. Its footer names, after what the commits before made in it (the
  first may hold some), the runs of that commit in its data (`continued`), with the commit's tag;
  the commit ends in the open segment, whose footer names it, its frees, its root, its extents of
  their own, and its runs there. Extents not one run where they are (written in pieces with others'
  between, or across two segments) are copied into the open segment, and past its room into the
  next, which the commit goes on with in turn. Before, a segment filled holding no commit was set
  aside and the commit copied every extent in it out, into a file of its own each past the open
  segment's room (cell-bench's burst: 640 own files, each created, framed, synced and uploaded),
  and one holding commits was closed, the extents written since copied out of it alike. Footers
  name runs in their own segments alone. Each segment's log holds its part of the commit, a record
  of its runs, checked or held as any record's runs are (`wal::LogRecord`); recovery drops a
  continuation no segment after it completes, one after another, to the one ending it: a crash
  between keeps the commit only whole. The segments upload once the commit is local, as any
  segment of its commits, and the uploader's closing between commits closes the first segment
  filled if it holds commits (its extents written since then copied out by the next commit); its
  interval leaves one the guest is filling (filled, or past 8 MiB written since the last commit)
  for the next commit, up to 30 s (`upload::Options::filling_wait`), unless a commit waits for
  its upload.
- **Framed segments made durable together, off their framings** *(TASK-310)*. A framing reads,
  frames and writes its segment under a name of its own (`segments/<b>/framing-<n>`), syncing
  nothing, then hands it to a thread of the cell's that makes the segments framed meanwhile
  durable at once: the directories of raw files and logs first, if a segment opened since they were
  synced; their framed files synced together; each renamed its segment's; the directory of framed
  files synced once. The segment's framing ends only then, so the uploader, a closing between
  commits and a branch's closing wait for it durable as before, and its raw file and log go no
  sooner. Each framing had synced its file, then the directories of framed and raw files, one
  after another, the next framing waiting: on a disk VMs share, each sync a journal commit and a
  flush of the disk's cache behind the others' writes, 0.3-1.4 s each with eight VMs writing. No
  flush syncs the directory of framed files. Recovery doesn't rely on framings being durable one
  after another: it removes `framing-` files; a whole framed file is its segment's record only
  while every segment before it is whole; after the first that isn't, a segment whose raw file and
  log are both still there is closed again from them; and what is kept ends at a log refusing a
  record's runs, at a segment holding no local commit, or at a log not following the last commit
  kept (TASK-334): the commits a flush made local are in the logs. A spanning commit's segments
  are let go of together once the last is acknowledged (TASK-338); one ending a commit and going
  on with the next, landed alone, a rebase stamps again with its continuation alone (TASK-345).
- **Readers** (`recovery::State::apply_contents`, the one replay) hold the runs a segment goes on
  with (`State::begun`) and seal them, where they are, as the segment ending the commit is applied,
  before its own; a head whose end comes before the segment ending the commit, its writer taken
  over, leaves them unsealed: the commit, never acknowledged, never was. **Writers
  acknowledge only segments that end their commits** (`Writer::acknowledge`), so that what a cell
  lets go of, once acknowledged, the bucket has whole, and no acknowledged state, nor any
  checkpoint, holds a commit begun. A WAL is put after a branch's end by its commits
  (`Wal::rebase`): its segments going on with a commit the head left unended are no end of the
  branch, and are stamped again after it, with the rest of the commit.

## Checkpoints

A checkpoint is a table sorted by extent ID, in blocks of 64 KiB with a CRC32C each, a block index
and a trailer, so a host looks an extent up with a suffix GET, the index, and one block, without
loading the whole index. It also holds the root, the next sequence, the last segment applied, the
forks, and each segment's live bytes, which compaction reads. (The simulation keeps it as one
record; TASK-28.6 gives it this format.)

A writer writes one every 64 segments (`upload::CHECKPOINT_EVERY`), on clean shutdown, and as an
acknowledgement carries forks (each as of the last segment it acknowledged, which ends its commits,
TASK-92.41), which the checkpoint makes, recording there where the collector
moved extents, and dropping forks whose children were deleted (32 children's records read at most
a checkpoint, in turn: TASK-92.4).
It names the extents moved where they went itself before it writes the checkpoint, only forward
along their ways (another checkpoint of its own may have taken them further): so a checkpoint of
the writer holding the head names no extent further along its moves than the writer does, which the
collector relies on (Garbage collection, TASK-175).

**A branch's state** is what its head names *(rewritten 2026-11-15, TASK-407)*: its checkpoint,
then the footers of the segments it names after it, in order, read by their tails, 32 at once, their
keys known (`recovery`; no listing, nothing void to skip). A checkpoint names itself in the head
once its writer swaps it in, after creating it; one created and never named is no reader's. A
branch with no checkpoint starts from its parent's state at its fork: the parent's newest checkpoint
up to the fork point, then the segments its head names to it, or, with none, from the parent's own
origin; a fork to another cell reads the parent's checkpoint at the fork point alone, by its key
(Forks). **A reader that finds something its head named gone** reads the head again: changed, a
newer checkpoint may cover what went, and it starts again; unchanged, the branch is lost. The
collector removes a segment only once a checkpoint its head names covers it, so this is exact. So
does a reader that found no checkpoint of a branch and finds what it went to instead gone, its
parent's record or state: if the branch's head names one since, the collector, recovering the
branch from it, may have removed that, a deleted parent's record, and the reader starts again
(TASK-177).

## The head

*Rewritten 2026-11-15 (TASK-407, format 11), replacing Fencing (TASK-28 to TASK-388):* the lease,
the fence a writer created as it took a branch, the links between segments, void and late segments,
gaps and the collector's pins of the positions a writer may still create at are gone. The head says
who writes a branch and what the branch holds; keys written once do the rest. specs/bucket models
it (Bucket.tla, every model; `KeysWrittenOnce`, `HeadsCurrent`, `NoAckedLost`).

- **The head**, `<C>heads/<branch>` (`layout::Head`, `extent_bucket::head`): the epoch of its
  writer's taking, who took it, and the fencing token it was taken with (its cell's epoch, Cells);
  the end of the branch's segments, the runs of epochs they were written in, from which a segment's
  key follows (`Head::epoch_of`), and the branch's newest checkpoint, by its number and its writer's
  epoch. Its writer swaps it with a condition (S3 `If-Match`, GCS generation), from the version it
  last wrote (`head::swap`). Nothing deletes it: a deleted branch's, final, fences its writers.
- **Keys written once.** A writer's segment is at `segments/<branch>/<epoch>.<segment>`, its checkpoint
  at `checkpoints/<branch>/<epoch>.<segment>`, an extent of its own at
  `extents/<branch>/<epoch>.<segment>.<sequence>`, each created by the writer of `epoch` alone: two
  writers' segments of one number land at two keys (rule `epoch_keys`; specs/bucket's
  `NoEpochKeys`, whose writers of one key overwrite each other). A create that finds its key taken
  is corrupt: no other writer writes it.
- **A commit is its PUTs, then the head's swap** (`Writer::acknowledge`): once a segment and every
  one before it are created, its extents of their own before it, the writer swaps the head to name
  them, its end past them. Only what the head names is the branch's: a segment its writer uploaded
  and never named, taken over first, never is, nor ever will be, and the collector deletes it
  (`collector_epochs`, Garbage collection). A swap that finds the head changed is a later taking's
  or a deletion's: the writer stops (`Fenced`), and answers `EROFS` from then on (doc-4), its VMM
  stopping the guest. Written whatever is there, a writer taken over would write the head over its
  successor's, which named the successor's commits (rule `head_swap`; `NoHeadSwap`: an
  acknowledged commit lost).
- **Taking a branch** (opening it, the first time or after a crash, here or elsewhere): the head
  swapped from epoch E to E+1, unless its token is higher than the taker's placement's (TASK-39.7,
  `Stale`), naming what it named; the branch recovered from it (Checkpoints); and the writer going
  on from its end. What an earlier writer uploaded past the end, never named, is nothing of the
  branch's: no fence, no gap to fill. A take reads the head once and swaps it, its record read at
  once (TASK-165.11); the head it took is what it recovers from, read no more.
- **Deletion** swaps the head to the final epoch (`Head::FINAL`), which no writer takes, naming
  what it named, and recovers the branch from it: nothing swaps it after, so every deletion of the
  branch finds the same forks, and gives their children their records before the branch is marked
  deleted (TASK-183). A point, which no writer has, has no head to end.
- **Minting:** a writer mints extent IDs from its epoch's range, the epoch shifted above bit 40
  (`EPOCH_SHIFT`): what it recovered is what the head it took names, no later writer's segment
  among it, and no other writer mints from its range, so no ID names two extents, even one an
  earlier writer uploaded after a later took over. Host caches keyed by extent ID rely on this.
- **An ambiguous swap or create** (an error after it took effect, retried into a failed condition)
  is resolved by reading the object back: if it holds what was written, it took effect. Heads name
  who took them, so a taking's swap is recognised the same way.
- **What it costs.** An uploaded commit is two round trips one after the other, the segment's create
  and the head's swap; before, its create alone, the fencing (TASK-371, which had taken a third
  away). A take is the head's read and swap, then the recovery's reads, all of them at once, as
  their keys are known; cladefs: the record, the head and the cell's object read at once, the
  recovery from that head, and, of a branch the host just made, none of them (What a host knows,
  TASK-449). *Measured on ubu1 (TASK-407.5, 2026-11-15,
  docs/measurements/durable-commits-under-the-head-2026-11-15.md):* a guest's sync-loop round
  through the daemon, at 25 ms a request, about 60 ms under the head against about 33 ms before:
  one round trip more, a sync loop of about 17 a second where it was 30.
- **Head slots** *(added 2026-11-20, TASK-691, format 23)*: GCS takes about one write a second
  to an object, and a cell's head was swapped once an uploaded segment. So a head is kept in its
  bucket's count of slots, `<C>head/<slot>` (`Settings::head_slots`, set at `format` and carried
  by `add`, default 10, at most 64, the simulation 2): version k of the head is written to slot
  k mod N, conditional on the version that slot held (the spec's `slotCondition`), each slot swapped no
  faster than once a second (TASK-690). A read gets every slot at once and takes the newest
  (`newestOfSlots`), and only if every slot is filled or one holds the deletion's head
  (`whole_or_final`): the creator creates all N at birth (`slots_at_birth`, slot 0 first, the
  rest at once), and a head with slots missing is being made, read as none. A half-made head is
  never completed: a deletion, or the collector once it is an hour old (`UNMADE_FOR`), fails it by
  creating **marks** (`Head.failed`) in its empty slots, and any read that finds a mark fails
  (`marks_fail`, `Error::Unmade`), so its creator's remaining creates find their keys taken. The
  collector deletes a failed head's slots, its marks only once a day old (`MARKS_KEPT`,
  `marks_kept`), past any creator still at work. specs/head-slots (HeadSlots.tla: `FencedWrites`,
  `SlotsNewest`, `OneHead`, `DeletedStays`, `FailedStays`) modelled it; specs/bucket keeps one head.
  *Retired 2026-11-23 (doc-27 step 4, board 6220, format 29)*: the head is one object, `<C>head`,
  swapped in place, its swaps spaced as TASK-690 spaces them; slots, marks, `head_slots` and
  specs/head-slots are gone.
- **Startup** probes that the cell honours conditional creates and updates, and refuses to run if
  not.

## Uploads

Each branch's commits go through:

1. **Ordered:** `COMMIT` completes (doc-4).
2. **Local:** within 50 ms at the median, and doc-12's crash bound at most (TASK-221).
3. **Closed:** the segment is full or old enough (the lag's time bound).
4. **Uploaded:** segments and extents of their own upload in parallel, each a single create-only
   PUT (an extent is 64 MiB at most; no multipart upload), extents before the segments that name
   them, up to 16 segments of a cell at once within the host's upload budget (64 requests, its
   upload memory: 512 MiB unless `CLADEFSD_UPLOAD_MEMORY` says otherwise; Memory, below).
5. **Acknowledged:** once every segment before it is uploaded too, by the head's swap naming it
   (The head, TASK-407); a segment going on with a commit, with the segment ending it (Segments,
   TASK-92.41). Then `COMMIT_UPLOADED` waiters up to it complete, the WAL's
   start moves past it, durably, and its files leave the cell for the host's part cache.

Invariants: what is uploaded never exceeds what is local; a branch's committed segments are
a contiguous prefix; an object is uploaded before anything that names it.

**The lag** is bounded in commits (`Options::max_lag`, 4,096) and in bytes of WAL
(`Options::max_lag_bytes`, 1 GiB, what local disk holds until uploaded), and a local commit waits
at most the upload interval (1 s) before its segment closes for the uploader; at either bound,
commits stall (decision 3). A request object storage fails is retried, from 50 ms, doubling, to
5 s apart (`extent_bucket::object_bucket`), for as long as it fails, an ambiguous one resolved by reading
back (The head); the host reports each cell's upload progress (`UploadStatus`: what is not yet
acknowledged, and since when). *Added 2026-11-10 (TASK-314):* the cell counts the requests that
fail by kind and logs each kind's run of failures with the bucket's own error, as it starts, every
30 s, and as it ends, so that a bucket failing for good (full, out of reach, refusing its
credentials) says why its guests' commits wait; doc-12 says what the guest sees.
*Added 2026-11-21 (board 5861):* a failure no retry changes is not retried: a bucket refusing the
request for good, its credentials (HTTP 401 or 403, a file bucket's permissions) or the request
itself (another 4xx but 408, 409 and 429; a key past the 1,024 bytes buckets take, `layout::MAX_KEY`),
is `Error::Refused`, which every retrying helper of `bucket_cell::bucket` returns at once, naming
the key (`bucket::Refused`), and its callers fail with: a pass of the collector, a sweep's listing,
a cell's upload (`EACCES` for credentials, `EIO` for a request). A bucket out of reach, a server's
error (5xx), a throttle, stays a failure that passes, retried as above. Before, both were retried
for ever: a key the collector made too long hung its sweeps (TASK-572), credentials an addition of
a bucket opened wrong hung it (board 5550).
A failure of its writer's, a swap of the head refused as another took the branch among them, stops
the uploader, and its commits waiting to be uploaded fail. (A writer displaced by a late segment
took the branch again until TASK-407: no segment lands where another's goes now.)

**Memory** *(added 2026-11-10, TASK-317).* A bucket that takes less than the guests write costs a
host disk, not memory: what waits is the cells' write-ahead logs, synced to its disk (decision 3),
within the lag bound, and the uploader takes at most `IN_FLIGHT` segments of a cell's at a time,
reading none until its upload goes. What a host's extent daemon holds in memory for it is bounded
by its **upload memory**, `CLADEFSD_UPLOAD_MEMORY` (512 MiB by default, 64 MiB at least, an
extent's most, which goes alone), every cell's uploads together: each object read only once that
budget has room for it (`extent_bucket::fetch::Budget`), held once while its PUT goes, however
often it is retried (`Bucket::put` takes `bytes::Bytes`, which each try shares), and let go as it
lands. Besides, the daemon holds, whatever the backlog, each cell's framing of one segment, its
data and its framed bytes (~2-4 segments' size, TASK-325), the host's fetches (64 MiB in flight,
64 MiB of tails, 64 MiB of parts recent), its tenants' bytes in flight (doc-4) and its extent cache
(`MEMORY_BYTES`, shared memory). The stats line's `uploads:` says what the uploads hold, the most
they held and the budget, and so do the metrics `cladefsd_upload_held_bytes`,
`cladefsd_upload_held_max_bytes` and `cladefsd_upload_memory_bytes`.

What the daemon frees, it gives back: glibc's allocator maps each allocation of 1 MiB or more on
its own and unmaps it as it is freed (`cladefsd::memory::return_large_allocations`, mallopt's
`M_MMAP_THRESHOLD`). By default glibc raises that threshold to the largest buffer freed, up to
32 MiB, and keeps buffers below it in its arenas, one a thread, up to eight times the CPUs.
*Measured on ubu1* (fxfs-guest-docker-build-dax, 8 vCPUs, three builds of 512 MiB; `MEMORY_BYTES`
2 GiB; a file bucket on disk behind 300 ms a request; commits stalled at the lag bound 8 times,
cladefsd in a systemd scope of its own, scripts/test-e2e.sh's `CLADEFSD_MEMORY_MAX`): before,
its anonymous memory reached 5.9 GB (4.4 GB under heaptrack, and 4.8 GB idle after that run),
its heap 1.3 GB at most: its 512 MiB of uploads held twice, a copy for each PUT's try, and 2.6 GB
in 134 of glibc's per-thread arenas of 64 MiB, buffers freed; the host's OOM killer took it at
5-6 GB on a loaded host (TASK-311). After, 666-718 MB at most in two runs, its uploads holding
510 MiB at most of their 512 MiB, and the run passed in a scope limited to 3 GiB, its 2 GiB extent
cache included, with no kill.

*Added 2026-11-10 (TASK-330.2):* the daemon holds itself to that sum, its **anonymous memory's
budget** (`cladefs::cladefsd::process`): its upload memory, a cell's framing and sealing for each
cell written at once, the most so far (twice a segment and an extent, TASK-325's whole-segment
framing, and a commit's copy of an extent, 288 MiB), its fetches (192 MiB), its
tenants' bytes in flight, as much as they held at most, the cells' maps of their extents (TASK-453: each
decoded state the cells share once, at `extent_bucket::recovery::ENTRY_BYTES` an entry, and what
each cell holds of its own, at `extent_store::OWN_ENTRY_BYTES`, the most so far; and each run of
changes, side by side, to a map shared with another, a state's made of another's or a cell's
writer's of its bucket's layer, at `extent_bucket::recovery::RUN_BYTES`, the path of the persistent
map's nodes it copies, a full copy at most: a free scattered over a shared map holds ~2 KB, not an
entry's 512 or 1,024 bytes), and its own
(64 MiB). It samples its anonymous
memory (`RssAnon`) as it keeps its stats, every 200 ms, against that budget as of then, and counts
the samples past it: the stats line's `process:` (`max-anon`, `anon-budget`, `over-budget`), and
the metrics `cladefsd_process_anon_bytes`, `_anon_max_bytes`, `_anon_budget_bytes` and
`_anon_over_budget_total`, what an operator alerts on. A sample past it is memory no part holds, a
copy no budget counts or what the allocator kept: both of TASK-317's bugs. The guest tests fail a
run whose daemon passed it (`scripts/budgets.py`), and the daemon's soak against a degraded bucket
holds it to it (`cladefsd::tests::soak`, TASK-330.3).

**Recovery on the same host** *(rewritten 2026-11-07; doc-14, Opening a cell)* is opening the
cell: its writer takes the branch's head; a segment left open is closed again from the
whole records of its log, writes after the last local commit dropped; and the WAL is put after
the branch's end by its commits (`Wal::rebase`). If the branch's last commit is one of the WAL's,
the WAL's segments to it landed: acknowledged now, into the cache. If it is the WAL's start, or the
last the WAL's segments landed to, the rest are restamped on the new chain after the head's end and
upload as any closed segment: the guest keeps every commit made local here. Otherwise another
writer's commits moved the branch on, and the cell refuses to open (`Diverged`, `ESTALE`) until
`cladefsctl take` drops its WAL, losing what its guest was never promised. Extents committed again
are uploaded under the new writer's epoch, at its keys.

**Opening on another host** is the same with an empty WAL, which never diverges: it takes the
head, recovers the checkpoint it names and the footers of the segments it names after it, and serves the guest from
the host's part cache, fetching what it lacks.

## Forks

- A fork is a barrier: it seals the parent's open extents and closes the parent's segment, at
  whose end it is recorded, with the child's new branch ID.
- **The child's record**, `branches/<child>` with its parent and fork point, is created once that
  segment is acknowledged (decision 5): by the parent's writer, or the next one, which records the
  forks in the state it recovers, or the parent's deletion. A child gets no record for a fork whose
  segment never made it into the branch.
- **Owners** *(added 2026-11-03, TASK-153.9).* Every record names its branch's owner: a number
  its maker chose at random, unique to that making. A fork's host chooses its child's as it makes
  the fork's commit, and the fork's footer names it, so that whoever writes the child's record, the fork's
  host, the parent's writers or the parent's deletion, writes the same bytes; a plain branch's is
  its creator's. A record is a fork's if it names the fork's owner: a fork's deletion deletes no
  other, and two forks naming one child, neither's segment landing, both taking a record of their
  own, no longer both succeed, which a create reading back identical bytes took for its own
  (TASK-79.82). Every create-only write's bytes are so unique to their writer: segments by their
  epochs, heads by their holders, records by their owners. An owner is no tenant: tenants are
  authorized on each host by their directory and their VM manager (TASK-154).
- **Inheriting is free:** the child's state starts as its parent's at the fork point, and the
  child's first checkpoint records it in full. Extents keep their IDs and locations in the parent's
  objects, which the collector keeps while the child holds them.
- A free of an inherited extent drops only the freeing branch's claim: the parent's frees after the
  fork point do not touch the child, and the child's do not touch the parent.
- **Deleting a branch** swaps its head to the final epoch (no writer takes it again, and the one it
  has stops at its next acknowledgement), recovers it from that head (The head), gives the
  children of the forks in its state their records, then marks its record deleted. Deleting a
  fork's child before it has its record creates the record deleted. A deletion whose recovery of
  the branch finds something lost, the record deleted since by another deletion (a placement cut
  off deletes once the latest one's deletion ended the head), is done: that one gave the children
  their records, and the collector may have reclaimed what recovering the branch needs since
  (TASK-178).
- **Deleted branches' records stay**, forks' children's and roots' alike: a parent's writer slow to
  record a fork could otherwise make the record again, of a fork's child, or of a root that took the
  ID the fork's guest named and was deleted, naming what the collector reclaimed (TASK-174).
  Collecting them needs a bound on how long a writer can stall; they are small, and their number
  is bounded by the branches made.
- **On the host** *(since TASK-165.7, 165.9)*, a fork is the bucket's alone: the parent's cell
  commits the fork, which closes its segment (`Store::commit_fork`); the fork waits for the
  segment's acknowledgement and the child's record (`Uploader::forked`); only then is the child's
  directory made, a cell holding nothing of its own, whose opening recovers the child from the
  bucket, its extents read from the parent's objects there or the host's cache
  (`host_store::fork`). A child whose ID another branch has fails with `EEXIST`, making nothing. A
  fork failing once its commit was made is deleted in the bucket, as the fork's alone
  (`Uploader::unfork`, `branch::delete_fork`), so that its segment, landing late, makes nothing, and
  its directory goes; its host crashing part way leaves a directory with no cell, which deleting
  finishes, and a fork that stands or never was, as the bucket has it. This replaced `copy_store`,
  which forked by copying every file, and then local lineage, a record in the parent's cell.
- **Keys** *(cladefs, TASK-411.4; doc-16, What TASK-411.4 made).* A fork of an encrypted branch into
  another cell, as every fork a host makes is, asks before anything is made for what its child
  inherits (`Uploader::inheriting`): the keys its parent's cell holds and a KEK for the child's
  cell from the host's pool, no KMS call; refused (`EACCES`) it makes nothing. Once
  the child's record is made, its host makes the child's cell with that KEK, create-only, and
  gives the record the child's first DEK and the inherited ones rewrapped under the KEK, by a
  conditional update, before the child's directory is made; a failure there fails the fork, which
  is deleted as any. The record stays create-only and the same whoever writes it (its keys come
  after, by its child's host or first writer). The parent's checkpoint at the fork point
  (References, below) is authenticated under the parent's DEK by whoever writes it: its writer,
  its deletion under the host's KMS, a failed fork's claim likewise.

## Points

*Added 2026-11-02 (TASK-158).* A VM snapshot's state must fork on any number of hosts at once, which a
fork by a commit of its parent's rules out: every host's copy would be a writer of one branch. A point is
immutable instead.

- **A point is a name for a state.** The fork that makes one, what a VM snapshot sends, is an ordinary
  fork of the VM's branch S, a commit of S's, whose footer lists the child in `points` too. Its
  record says `point` from the first, and names S at the segment `at`. It has no head, no segment
  and no checkpoint, then or ever: no writer takes it (`Error::Point`), before touching a head, so
  that no path can. Its state is S's at `at`, for ever.
- **A fork of a point is its child's record alone.** It names the point's origin as its own, so that
  to recovery and the collector the child is a fork of S at `at`, and nothing of the point's or S's
  is written. Any number of hosts do this at once, none's being any other's business.
- **A host's copy** recovers the state from the bucket, takes it if it holds nothing, and has no
  writer. Nothing it commits goes to the bucket. It can't go stale. A VM opening it to write fails
  with `EROFS`.

The steps of a fork of point P to child C:

1. C's record, created saying the fork is being made (`forking: P`): a record there refuses the
   fork, another's as `IdTaken`, no look made first (TASK-449). cladefs: then its reference under
   the cell of the branch P names (Garbage collection, References; after the record since
   TASK-395.10), and at once C's cell held by its host (What a host knows, TASK-449).
2. A read of P's record: deleted, the fork fails. cladefs: so does it if C is of another tenant's cell
   than P, and the record doesn't say P is shared (`Error::NotShared`, `EACCES`; TASK-395.7). The
   read is made then whatever the rule that checks for deletion says.
3. C's record, updated with a condition, from the version its create left: no longer being made.
   Only then does the fork succeed.
4. cladefs (TASK-411.4): if what P names is encrypted, C being of another cell, as every point's fork
   a host makes is: C's cell, made with a KEK of the host's pool, and C's record given its keys by a
   conditional update: its DEK and those it inherits, from the host's copy of P, rewrapped under
   that KEK (doc-16). A point keeps no key; its copies read under its origin's cell's. Asked for
   before step 1, from the copy's keys, a fork whose keys the host can't give (its origin's tenant
   heard revoked, C's tenant with no KEK) makes nothing.

**What keeps C's data.** C needs just what P does. A pass that finds P live keeps that; so does one
that finds C. The danger is a pass that finds neither, or takes P for deleted with C unseen:

- A pass that read P deleted did so after the deletion. If step 2 found P live, step 1 came before
  the deletion, and so before that read, and the pass lists the records again after it reads any
  new one, so it finds C.
- It then gives C up if C is still being made, with a condition (`branch::abandon`): if that wins,
  step 3 fails and no one was told; if step 3 wins, C is live, and kept. So nothing being made
  stops a pass, whatever it names, nor stays for ever.
- A pass that listed the records before P's existed may read S's state after P was made, forked,
  deleted and dropped from S's state by a checkpoint (the *fork deleted* rule of Checkpoints),
  and S freed what P held. So a pass lists the records **again after it reads the states**, and
  recovers what it finds, again as long as what it recovers has a checkpoint of its own, as only
  such a state can have dropped a fork. A record made after that holds what the pass kept, or what
  it never listed: a fork after a state it read inherits what that state holds or a later object;
  a fork before it, that state names.

**A host dying** at any step leaves C's record being made, or made, and a directory with no cell,
which deleting removes (Forks); or a cell of C, which opening resumes (`branch::resume_point_fork`,
TASK-455's review): C's record said resumed, with a condition, then its reference written, as the
host would have, then steps 2 and 3. A fork of P to C forked again, finding C's record its own and
being made, resumes it likewise. A record made stands as a fork's orphan, for
`cladefs-gc --delete-branch` (TASK-165.7); one being made holds what P holds until the collector gives
it up, once P goes, or an operator deletes it. A dead host's create landing late finds a deleted
record, and its update, being conditional, fails.

**A failed fork's claim.** The deletion of a fork whose child has no record makes one, live, in case a
later placement holds the child. That its parent has a segment of that number proves nothing: it may
not be the fork's. So the record says `claimed`, and a pass that can't recover a claim no writer has
deletes it and goes on: nothing ever read it. Every other `Lost` stops the pass.

**Any cell makes one.** ForkCell's `point` makes a point of a cell as a VM snapshot does, so that a
base, from `ImportImage` or anything else, forks on any number of hosts at once: each takes a copy of
the point (CreateCell of its branch) and forks that. The base keeps its writer, and what it writes
after reaches no fork of the point. A point of a point is refused (`EINVAL`): it would name the same
state, and its forks fork the point itself (TASK-158).

**Deleting a point** is deleting a branch: its forks keep what they inherited, by their records, and
its moves stay for as long as it lives, as it has no writer to record them in a checkpoint.

**Shared points** *(cladefs, TASK-395.7, format 8).* A point forks only into cells of its own tenant's,
unless its record says `shared`: a base image or a VM snapshot's point many tenants fork. Only a point's record
says it (another's is corrupt), and only the trusted control API sets it, at the point's making
(ForkCell's `shared`, after the point is made) or later (SharePoint, `cladefsctl share`), and clears
it (`unshare`). The check is step 2's read, which every fork of a point makes, on any host, so that
unsharing stops the forks whose reads come after, and those made stand. A fork refused leaves C's
record being made, which its host deletes, as for a point deleted. *(TASK-411.4)* A point's fork keeps the keys it inherits
rewrapped under its own cell's KEK, so that the point's tenant shredding its KEK stops new forks
(no copy of the point opens) and breaks none made. No tenant is special: the default tenant's
points are shared or not as any other's. Forks of branches with writers into another tenant's cell
(a public base forked into a tenant's directory) are not checked yet (TASK-395.9).

### What a host knows: a restore in 6 round trips (TASK-449)

Measured by TASK-443.5 (docs/measurements/macos-bucket-lifecycle-2026-11-15): a restore, a fork of
a point and its child's first open, asked the bucket 14 requests, 13 one after another (0.41 s at
30 ms a request, 1.3 s at 100 ms) before the VM could boot; 25 in 21 on a host that never saw the
point. The child's record was read 4 times and written twice, its head read twice, for a branch
the host had made moments before, and a point taken from the bucket was opened twice. Now 8
requests in 6 round trips, and 12 in 9 cold (docs/measurements/macos-restore-round-trips-2026-11-16:
7 in 6 and 11 in 9, before TASK-449's review added the cell's read once the head is taken):

| | before | after |
|---|---|---|
| fork of a point | 6 in 6: the child's record read; created; the reference; the point's record; the child's record read; updated | 5 in 4: the child's record created; the reference and the child's cell held, at once; the point's record; the child's record updated from the version its create left |
| the child's first open | 8 in 7: record and head at once; head; the base's head; the cell read; the cell created; the head created; the record | 3 in 2: the head created; then the record and the cell's object, at once |
| a point taken, cold | 11 in 8, opened twice | 4 in 3: the point's record (with the collector's marking looked at); the base's head; the checkpoint at the fork point |

Each read skipped is one no other actor can make wrong, or one whose being wrong costs requests and
never safety:

- **Facts that never change once seen** (`extent_bucket::known`, `Known::epoch`): the epoch of the
  writer of a segment a head names. A head's runs of epochs only grow: an acknowledgement names
  more, a takeover goes on from the end, a deletion keeps what it names, and nothing renames a
  segment named; only a removal deletes a head, with its cell (specs/bucket's action property
  `NamedEpochsStay`, checked in the models with takeovers, deletions, removals, compaction and
  restores). So a fork point's checkpoint, at the key of that epoch (`state_at`), is read with no
  read of the origin's head once a host read it there: every restore after its first on a host,
  and the point's own open before its forks'.
- **A point has no head**, then or ever (rule `points_take_no_writer`; invariant
  `PointsUnwritten`): its copy reads none (`head::Read::of_point`).
- **What a host learned of a branch it is about to open** (`known::Learned`): its record as its own
  fork or take left it, its cell's object as its fork held it, and that it has no head, taken by
  the branch's cell's first opening here (`upload.rs`'s `first_reads`) in place of its first
  reads. Each is what a read at the moment of the write would have found, so using it is that
  read made earlier, which every step after must allow for. A step that writes does: the head's
  taking, and the cell's holding when it changes the cell, are conditional on the version they
  start from, and go on from what is there if another's write came between. A step that decides
  from it and writes nothing checks nothing, so each such fact is read again once the head is
  taken, at once with the recovery: the record (`Writer::take`), as after a first read from
  before the branch's deletion, or its cell's removal (the model's `staleTake` and `OpenGone`, in
  BucketRemovals and BucketForks); and the cell's object, if its holding started from what the
  fork left (`Taker::remembered`, `cell::still_held`; TASK-449's review). The holding finds the
  cell held by this placement already, as the fork left it, and writes nothing; but another host,
  placed later, may have taken the cell since (for another of its vdisks, not taking the fork's
  head), and the head would then be taken with the fork's epoch, a superseded token: the cell
  writing the fork as its writer until the later placement's writer fenced it, what its guest
  wrote meanwhile lost, where the opening should have been refused (`ESTALE`), as it was when it
  read the cell first. Read once the head is taken, the cell found with the same epoch and holder
  was held so as the head was taken (a cell's epoch only grows, each taking by another holder
  the one after); found otherwise, the opening is refused, `Stale`, the head taken with the old
  token fenced by the later placement's first taking. A GET more, no round trip
  (`restores_refused_to_placements_superseded_since_their_forks`). Cells and their holding are
  not in specs/bucket, whose placements give tokens per branch (`Place`), so this is argued here,
  not checked (TASK-487, with the simulation, which learns nothing): the model takes a
  placement's token to be current as it takes a head, which the code makes so by the cell's
  holding, read or conditional, or, from memory, by this read after.
  The other learned facts need no read after: the fork's having no head makes the head's taking
  a create, refused if a head is there. What is learned lives in the host's memory alone, a few
  thousand at most, the oldest going first; the opening of the branch's cell takes it as it
  begins, whatever comes of it after, so nothing learned outlives the opening it was learned for;
  and only a cell whose log goes on from nothing the bucket acknowledged uses it.
- **No look at a point's fork's ID first**: the record's create finds any record there, and refuses it
  as the look did: another's, deleted or not, `IdTaken` (`EEXIST`); ours given up on, its point
  deleted (`ENOENT`); ours being made, resumed (TASK-455's order kept: resumed with a condition,
  then the reference, then the fork made).
- **The fork's record's update from its create's version**: conditional on it as on one a read found
  (`transition_leaving`, `Start::Found`), so its deletion, its giving up, or a resume since makes
  it read the record anew, as before.
- **The child's cell held by its fork**, made, for the host's placement, the vdisk the child's
  cell will be, at once with the reference, after the record (a cell of no record keeps its
  object, Dead cells removed whole): what the child's cell would hold first as it opens, done
  earlier, as a holding before a crash and a reopening is. A fork that fails after leaves the
  cell's object in a cell already kept, a point's fork never made. Only on a host with no KMS, for a fork
  inheriting no keys: otherwise the child makes its cell, encrypted or not, as it opens
  (TASK-485).
- **One open of a point taken from the bucket**: `ExtentStore::take_with` opens the cell its
  making opened, rather than closing and opening it again; the record its making read to see the
  bucket has the branch is learned for that opening.
- **Reads at once**: an opening with nothing learned reads the record, the head and the cell's
  object at once; the recovery starts from the head read with the record (`recover_under_from`),
  which the taking goes on from, rather than reading it again.

**Connections.** The calls from no runtime's task (`extent_store::upload::block_on`, a fork's steps
among them) each ran on a runtime of their own, dropped as they returned: a bucket's connections
are tasks of the runtime that opened them (`reqwest`, as `object_store` uses it), so every
connection such a call opened closed with it, and a fork asking more at once than the host's
runtime had left idle in the pool connected anew each time, a TCP handshake, and a TLS one on a
bucket elsewhere, before its request (`requests_on_runtimes_dropped_after_connect_anew`;
cladefs's `restores_connect_to_the_bucket_no_more`: a connection a restore before). They run in the
context of the bucket runtime now (`extent_store::upload::bucket_runtime`, which the cells'
uploaders and fetches run on), so one runtime serves every connection to the host's buckets,
whichever call opened it, and they stay in the pool (`calls_from_no_task_spawn_on_the_bucket_runtime`).
A runtime of the calls' own beside it, as TASK-449 first had, served from its own two threads the
sockets of the connections they left in the pool, which the host's uploads then took. A failed
making of that runtime (a thread not spawned, under a limit of the process's threads) fails the
call it was made for, and the next makes it anew (`calls_after_a_failed_making_of_the_runtime_make_it_anew`):
kept failed, every fork, take and deletion of the host would have failed until its daemon
restarted. *Measured (TASK-449's review, macOS, debug build, 15 cores; cladefs's
`uploads_after_restores`, 512 MiB committed after 8 restores, against the S3 server in memory,
over HTTP, as the tree has no TLS one):* 186 MiB/s on the one runtime of 8 workers, 235 with the
calls' own runtime of 2 beside it, 241 on one runtime of 10: the uploads go as fast as the threads
serving them, wherever they are; TASK-486 for the runtime's size.

`bucket::lifecycle::restores_ask_the_bucket_what_the_protocol_needs` pins each phase's requests and
round trips one after another (the longest chain of requests each begun once the one before it was
answered); `bucket_lifecycle_by_phase` measures them at any base size and latency.

## Versions

*Designed 2026-11-16 (TASK-476, doc-18; the user's decisions of 2026-11-15 and 2026-11-16),
model-checked in specs/bucket; in extent_bucket and extent_store since, the simulation's
`sim::versions_*` tests and a hand mutant checking it; cladefs's interfaces next.* A version is a named state of a vdisk kept in
its own cell, the name of the branch's state as of a segment its head names. It has no record, no
head and no cell of its own: **the branch's head names it** (`Head::versions`: its ID, the segment
it is at, the cell's cut it is part of, whether it is shared), for as long as the version is kept.

- **Its cut** is a commit of the branch, its cell quiescent, that closes its segment, as a fork's
  does (Forks). The segment's footer names the version (`Contents::versions`), its ID random,
  unique to its making, as owners are. The snapshot returns once that commit is local, synced on the
  host's disk: the version is **local**, local-first. The acknowledgement whose swap names the segment
  names the version too (rule `versions_acked`): the version is then **uploaded**, and costs the
  bucket the segment's create and the head's swap, as any commit does. A WAL put after the
  branch's end (`Wal::rebase`) renumbers the segment, never the version's ID.
- **Takeovers carry versions** (rule `versions_carried`), as they carry what the head names. A
  deletion's final head names none: a branch's versions go with it, and deleting a vdisk that
  has versions is refused unless the deletion is asked to delete them too.
- **Dropping one** is its writer's swap of the head without it, one request, as a window's oldest
  is dropped in the swap of the acknowledgement that names a new version. A host holding no
  writer of the branch takes the head first (The head) and recovers nothing.
- **A restore of a version** into C, a new branch, is a point's fork's steps (Points), with the
  branch's head in place of the point's record: C's record being made, naming the branch and the
  version; its reference under the branch's cell (References); the head read, which must name the
  version (`forks_check_points`), shared if C is of another tenant; for C of another cell, the
  checkpoint at the version's segment, created if none is there, by the first restore into
  another cell alone (`recovery::checkpoint_at`: C's recovery reads its parent across cells by that
  key); then C's record made. The collector gives up on a restore being made of a version its
  branch's head names no more (`collector_abandons`), and passes over one into another cell whose
  checkpoint is not there yet, which holds nothing (doc-18, For the code).
- **The collector keeps each version's state** (rule `versions_kept`): a pass recovering a live
  branch from its head keeps, for each version the head names, the branch's whole state at it
  and what recovering it reads, as it keeps a fork point's (A pass over a cell). A version dropped
  is kept by no pass after the swap: its data goes at the next pass, unless a fork of it holds it by its
  reference.
- **A cell's cut** is versions of each of its vdisks cut at one moment by the one process
  holding them all (cladefsd), which then names the cut in the cell's object (Cells). The bucket's
  protocol holds it as versions alone. specs/bucket does not model cells' objects.

specs/bucket: the head's `vers`, the commit `"version"`, `DropVersion`, `StartRestoreVersion`; the
invariant `VersionsStay` (a version acknowledged stays named until its writer drops it or a deletion
ends the head), and `NothingNeededGone` and `HistoriesOwn` applied to every version a live branch's
head names. Models `BucketVersions`, `BucketVersionsTakeovers` and `BucketCellsVersions`. Mutations
`NoVersionsKept`, `NoVersionsCarried` and `NoVersionsAcked`, and three of the restore's rules
removed for versions: `NoForksCheckVersions`, `NoForksReferFirstVersions` and
`NoCollectorAbandonsVersions`.

## Reading

- **The pager does not block on a fetch.** A page-in reads through the cell, on the pager's
  threads: an extent in the open segment or the WAL from its file, one the bucket holds
  (`extent_store::BucketData`) through the host's fetcher, asynchronously (`crate::cache`), so that
  a GET holds no thread while it waits.
- **One fetch scheduler per host** (`extent_bucket::fetch`): parts of 1 MiB of objects' data, keyed
  by (object, part), each fetched by its stored bytes, which the object's table says where are;
  concurrent misses on a part share one GET; misses go before read-ahead; 64 GETs in flight at
  most, within 64 MiB, for the host's fetchers together. Bodies are streamed into place
  (`get_opts`, not `get_ranges`, whose 10-way fan-out is fixed). An extent the collector moved is
  read where it went. Every part is checked against its CRC; one that fails is corrupt, `EIO`
  (TASK-407.4: a key names one object for good, so a part failing its tail's CRC is no other
  object's; until then, it was read again, once, by its object's tail fetched anew).
- **The part cache** (`bucket_cell::cache`, `CLADEFSD_PART_CACHE`), one per host, shared by its
  cells: sparse copies of objects at their keys (`cladefs-parts/<key>`), their tails and the parts
  kept, as stored (compressed), at their real offsets, filled by fetches and by acknowledged WAL
  files moved in whole (`Cache::adopt`), and emptied by punching holes. It keeps no index file:
  opening it rebuilds what it keeps from its files' tails, each checked, so a host's restart
  refetches nothing it had (TASK-165.4). The parts read least recently go first (a clock of uses,
  `by_use`), an object's tail with its last part, to keep within its limit: its budget (cladefsd:
  `CLADEFSD_PART_CACHE_BYTES`, unbounded if unset, TASK-406.1) and what the disk governor leaves it
  of its filesystem, the cells first (doc-22; until TASK-539.6, a floor of 4 GiB free,
  `CACHE_FLOOR`). It holds copies of what the bucket has, never data the bucket lacks. Without a
  cache (`CLADEFSD_PART_CACHE` empty),
  every page-in of an extent in the bucket is a GET.
- **Peers** (TASK-406.2, `extent_bucket::peer`, `cladefs::bucket::peers`, `cladefs::cladefsd::peers`):
  hosts sharing a bucket serve each other parts, so that a part many hosts read, as a popular base
  booting on many cold hosts is, comes from the bucket about once for them all, not once each.
  Each part has one owner, by rendezvous hashing (SipHash-1-3 of fixed keys) of each host's
  `HOST:PORT` with the object's key and the part's number; a host asks the owner, under its own
  GET budget, before the bucket, unless it is the owner. The owner serves it from its memory or
  part cache, or by one GET however many ask, keeping it (`Fetcher::stored_part`), and never asks
  another peer for it: a flight keys on whether it asks, so hosts that disagree on an owner for a
  while never ask round in a ring. It is asked for a part by its object's key and number alone
  (TASK-407.4; NOT_FOUND if it holds none, no failure), and only of framed objects (segments,
  extents, checkpoints, moves), never records, heads, cells or references. The asker
  checks what it is given against its tail's CRC and length; a part that fails, an error, or a
  peer past its deadline (1 s to connect, 5 s a request) falls back to the bucket and puts the
  peer down for 30 s, its parts going to the bucket meanwhile, never to another peer. Tails are
  always the bucket's own: a tail is what checks a part. gRPC over TCP, unauthenticated, on the hosts' own network
  (`proto/cladefs/peer/v1/peer.proto`): every host reads the whole bucket anyway. cladefsd:
  `CLADEFSD_PEER_ADDRESS` (this host's address, listened at), `CLADEFSD_PEERS` (the
  list at start, comma-separated), `SetPeers` (the list at any time); it needs a part cache. The
  stats file's `peers:` line counts what was asked, given (and `given-bytes`, their stored bytes:
  what the peers saved the bucket), missing, failed and served (and `served-bytes`); its
  `fetches:` line says where the host's fetchers found each part they fetched, for its cells and
  its peers alike, and its stored bytes: `memory`, `part-cache`, `peer` or `bucket` (each found
  once, however many reads shared its fetch), and where they read each object's tail,
  `tail-part-cache` or `tail-bucket`, which no peer gives (counted, not in bytes: a tail from the
  bucket may take two GETs, of more than it keeps). The metrics say the same: `cladefsd_peer_*`,
  `cladefsd_part_fetches_total`, `cladefsd_part_fetch_bytes_total` and
  `cladefsd_tail_fetches_total`, by `source` (`cladefsd::metrics`).
- **Read-ahead** follows each object's reads (1,024 objects at most): along sequential reads its
  window doubles, from 1 part to 16 (`fetch::AHEAD`), and a read out of sequence starts it again at
  1; the parts read ahead go into the cache, and are read only where a cache is. Profiles of what
  a branch reads at boot are recorded and replayed into the extent cache as a fork boots
  (`cladefs::profile`).
- **Not yet** (TASK-225): a host whose cache holds none of a fork's data, one forking another
  host's base or a fresh host after a host's loss, pages it in as a host without a cache did
  (r812, docs/measurements/real-bucket-guest-suites-2026-11-06.md): a ranged GET a page-in, one
  after another as the guest makes them, again after each eviction from the extent cache.

## Garbage collection

*Rewritten 2026-11-13 (TASK-395.1): per cell, conservative.* The protocol below is model-checked
in `specs/bucket` (Bucket.tla, the `BucketCells*` models and every other model extended to cells)
and is the design of record for TASK-395.2-.8. The code runs it since TASK-395.2-.4 (format 9,
`extent_bucket::collector`): the whole-bucket pass is gone. `cladefs-gc` sweeps every cell, the
cells found by delimiter listings of `tenants/` and each tenant's `cells/`, a page of 1,000 at a
time, listing none of their objects (`cell::listed`), `--at-once` passes at once (16 by default;
`extent_bucket::sweep`, TASK-395.5), or passes over the one `--cell TENANT/CELL` names;
`--dry-run` and `--branches` go per cell the same way. Any number of processes
sweep one bucket at once, each cell's collector lease keeping two passes off one cell (Sweeps,
below), and a cell unchanged since its last pass, whichever process made it, costs a pass its lease
and one
listing (Passes that skip, below).

`cladefs-gc` is the only thing that deletes; writers only add. A live branch is one whose record says
so, whether or not a host holds it, which only hosts know: `cladefs-gc URL --branches --held FILE`
lists those no host holds, FILE naming what they do, and `cladefs-gc URL --delete-branch ID` deletes
one for the next pass to reclaim (an encrypted one whose fork into another cell it records, the child
unrecorded, under `CLADEFS_KMS`'s KMS, failing partway without one: doc-16, TASK-411.14).

**Decided with the user (2026-11-13, TASK-395):** the collector may be **conservative**, reclaiming
late and wasting space for a time; **the unit of collection is the cell**, not the tenant, so that a
tenant of a million branches is collected as independently as a million tenants. Everything a
cell's collection decides by is under the cell's prefix: its branches' objects, their moves, its
collector lease, and **references** from forks in other cells. A pass over a cell lists nothing
else, and deletes nothing else but the references it retires; it reads other cells' objects
(GETs) only where its branches inherit from them, or to read a point's record.

### The layout (TASK-395.2, a format change)

`<C>` is a cell's prefix, `tenants/<tenant>/cells/<cell>/`; numbers fixed-width base 32 as elsewhere.

| Key | What | Written |
|---|---|---|
| `<C>gc/lease` | the cell's collector lease (`passed::CollectorLease`): the format; its epoch and holder; until when its pass holds the cell, and when the last pass over it that went through ended (TASK-395.5); and what the last pass over the cell to end recorded, carried by each taking to the next (Passes that skip, TASK-395.6, TASK-395.8); replaces `gc/lease` | created, then updated with a condition, by passes over the cell |
| `<C>moves/<rest>/<pass>` | the moves of the object at `<C><rest>` by the cell's pass of epoch `pass`, and `<C>moves/moves/<rest>/<pass>/<pass>` those moves' moves: a reader that finds `<C><rest>` gone lists `<C>moves/<rest>/` and follows the latest pass's moves that name the extent, then those moves' (TASK-407.1: a pass slow to create its moves, after later passes made and deleted theirs, creates its own, never again a key once read; `moves_by_pass`, `NoMovesByPass`) | create-only, by the cell's passes |
| `<C>refs/<parent>/<at>/<tenant>.<cell>.<child>` | a reference: the fork of the cell's branch `parent` at its segment `at` to `child` of cell `<cell>` of `<tenant>`, each ID 13 base-32 digits; its bytes the format and the fork's owner (a writable fork's, from its footer; a point's fork's, its own), unique to the fork, so that every writer of it writes the same | create-only (an object of identical bytes there is success), before the child's record; deleted by the passes of the child's cell |

A listing of `<C>refs/` with delimiter `/` gives the cell's parents with forks in other cells; of
`<C>refs/<parent>/` with delimiter `/`, that parent's distinct fork points
(`<C>refs/<parent>/<at>/`), which is what a pass keeps by; a fork point's children are listed only
when its state is found lost (below) or to count references. The child's key needs no listing to be
found: its record's origin names the parent, with its cell, and the fork point. `<C>cell`, `<C>gc/`
and `<C>refs/` are never a pass's candidates; branches' records are kept as before (Forks).

### References

A fork whose child is in another cell, as every fork, point and point's fork of the hosts' is (each
makes a new cell), writes a reference under the **parent's** cell, the cell holding what the child
inherits. For a fork of a point, that is the cell of the branch the point names (the point's
origin), as the fork's record names that origin as its own.

- **A writable fork** (or a point, which a fork of its branch makes): the reference before the
  child's record, by whoever writes the record: the fork's host, the parent's writers recording the
  forks they recover, the parent's deletion. A deletion writes its forks' references before it
  marks the parent deleted (rule `referencesFirst`).
- **A fork of a point**: the child's record being made (`forking`), then the reference (rule
  `forksRecordFirst`, TASK-395.10), then the read of the point's record (rule `forksReferFirst`).
  So every point's fork's reference has a record naming its origin, by which the child's cell's
  pass retires it, whatever comes of the fork: it fails as it finds the point deleted, its record
  deleted; it is given up on by the collector as its point goes; its host dies and its directory,
  left unmade, is deleted knowing nothing of the child. One refused by a record of its child's ID
  there writes none. (Written first, before TASK-395.10, a host dying before the record left a
  reference no record named, which nothing retired.) A point's fork writes its reference
  **whatever cell it is in**, the origin's too (as no host makes: every point's fork is a new
  cell): the origin's cell's pass reads its records before the states and its references after, so
  a point's fork in that cell, made after the records were read, whose point (in another cell) is deleted
  and its own reference retired before the references are read, would be seen by neither
  (`BucketOverlap` found it, 2026-11-13).
- **A failed fork's claim** writes none: nothing must recover a claim (one that can't be is given
  up on). Writing one would be harmless.
- **Taken back** (rule `referencesTakenBack`, TASK-395.10): whoever finds the record of a fork's
  child naming another origin, or none, deletes the fork's reference, marked first (below), which no
  record will ever name (records are kept, and their origins never change): a writable fork's writer whose read of
  the child's record, or whose create of it, finds another branch's, or a deletion's naming no
  origin; the parent's next writer and its deletion, which record every fork in the parent's
  state again before any checkpoint drops it, so that a writer dying between its refused create
  and the delete leaves it to them. A reference named by its child's record is that record's to
  retire (`ReferencesNamed` checks that every reference is so named, or pending).
- **Retired** by a pass over the child's cell, once that cell has **no live branch and no reference
  of its own** (rule `referencesHeld`): then nothing anywhere inherits from its children, as a fork
  of one of them in the cell has a record there, and one in another cell a reference there. The pass
  deletes, for each of its cell's deleted records with an origin in another cell, the reference that
  origin gives, marked first (below), once: passes that skip the cell, dead and unchanged, send
  nothing (TASK-395.14). A reference whose child's record names another origin, or none, is taken
  back by the fork's writers (above), never left for a pass.
- **Marked** (rule `retirementsMarked`, TASK-395.13, TASK-395.14): a reference retired or taken back
  gets a mark first, `<C>retired/<parent>/<at>/<child>` under the same cell, outside `<C>refs/`,
  kept for good; a pass over the parent's cell deletes the references it lists beside their marks.
  For a writer whose read of the child's record came before the retirement writes the reference
  after it: one that read no record, the child then deleted or its ID taken and the reference taken
  back by another recorder, dying before its own create (TASK-395.13); or one that read none, the
  fork then recorded by another, the child deleted and its cell's passes retiring it, which skip the
  dead cell from then on (TASK-395.14). Nothing else would look at that reference again: no record
  names it, the fork is recorded, and the child's cell's listing shows nothing. Its write changes
  the parent's cell's listing, so that cell's next pass goes in full and finds it marked. A writer
  that reads the child's record live, its own, writes no reference at all: its maker wrote it first
  (`referencesFirst`), and it stands. *Not:* the mark at the reference's own key (an emptied
  reference, which a stale create-only write would find there): the parent's pass lists fork points
  by their prefixes, not references, and every dead fork point would keep a key under it, and its
  state, for good (dead-ends/reference-tombstones-in-place.md). *Not:* a marker per fork in the
  child's cell before the reference (TASK-395.13's first candidate): a PUT per fork across cells,
  and a pass it wakes may run before the reference lands. *Not:* writable forks' records first,
  pending, as points' forks' (its second): a writer reading the pending record stale writes after its
  retirement as well, and it changes writers, hosts, claims, deletions and the collector.
- *Decided (TASK-395.1):* retiring is the **one delete a pass makes outside its cell**, a key it
  computes from its own records, never lists. Whether a reference may go is a fact of the child's
  cell (its records, its references), which only that cell's pass lists; the reference must be
  under the parent's cell, which the parent's pass lists. The two other ways: the child's pass
  writing a tombstone in its own cell that the parent's pass reads, or the parent's pass reading
  the child's record, each cost the parent's pass a GET per reference per pass (a million for a base
  forked a million times) and leave the parent's listing unchanged when a child goes, so that
  TASK-395.6's idle pass would never see it. A retirement changes the parent's listing, which is
  what makes its next pass look again. The ordering is checked by `NoReferencesHeld`: retired once
  the child is deleted, its cell still holding the reference of the child's own fork, the
  parent's pass frees what the grandchild, live in a third cell, inherited through it.

### A pass over a cell

1. **Takes `<C>gc/lease`**, at a new epoch, and stops before deleting or retiring if another pass
   over the cell took it since; so it does too, without failing, where it finds lost what a live
   branch needs (TASK-180). Passes over other cells run at once, unfenced by it. The lease also
   says for how long its pass holds the cell, which other passes leave to it (Sweeps), and what the
   last pass to end recorded, by which a pass over an unchanged cell skips it (Passes that skip):
   one object, read by the taking.
2. **Lists `<C>` once.** What is written under it after the listing is no candidate (rule
   `candidatesFirst`), and what is outside it never is: objects of other cells its branches name are
   kept by those cells, by reference.
3. **Reads the cell's records**, listed again until no new one appears, and gives up on forks of
   points deleted being made (Points), reading the point's record wherever it is.
4. **Recovers each live branch** of the cell, by each origin it is named by (TASK-173), reading
   other cells' objects where it inherits. Of the forks in the states it recovers, a child in the
   cell with no record yet is recovered by its parent's state, as before; for a child in another
   cell, the parent's state at the fork point is kept (below), as the child may lack its reference
   yet (rule `forksFromStates`).
5. **Lists the cell's records again** (while a state it recovered is from a checkpoint, as before)
   **and its references** (rule `referencesRelisted`), going back to 3 for new records. For each
   fork point of a reference it recovers the parent's **state at the fork point** once, however
   many references name it (a base forked a million times is recovered once), and keeps it whole:
   the extents it names, the objects and moves holding them along their ways from where they were
   sealed (as a child with no checkpoint of its own names them where it read them), and what
   recovering it reads: the parent's checkpoint at or before the fork point, or its segments from
   its origin's state, and its record (rule `forkPointsKept`). What the child frees of it since is
   ignored: the conservative step. A fork point's state found lost fails the pass if a child named
   under it is live (its record, read then); one whose children are not (deleted, being made of a
   deleted point, no record yet) loses nothing.
6. **Marks, compacts and deletes** within the cell as the whole-bucket pass did (steps below), its
   live branches' states and the fork points' together. A cell with no live branch and no reference
   is reclaimed whole but its records and its cell object; and those too, with its heads and its
   lease, if every record of it is a given root's or point's fork's (Dead cells removed whole, TASK-455).
7. **Retires** its deleted children's references, if the cell has no live branch and no reference,
   marking each first; and deletes its own references listed beside their marks, written again
   since their retirements (References, Marked).

Why each ordering, as the model checks it (each rule's mutation in `specs/bucket/mutations` loses
an acknowledged commit's data: `NothingNeededGone`):

- A writable fork's child inherits the parent's state at the fork point from the parent's cell. A
  pass there reading the parent live finds the fork in its state (a checkpoint drops a fork only
  once its child is deleted) and keeps the fork point; one reading the parent deleted read it after
  the deletion marked it, which came after the fork's reference, and lists the references after
  (`NoReferences`, `NoReferencesFirst`).
- A point's fork that read the point live wrote its reference before the point's deletion. A pass
  over the origin's cell that keeps nothing for the point read the point deleted (a point of its
  cell), after the deletion, or found the point's own reference retired, after the deletion too; in
  both it lists the references after that, finding the fork's (`NoForksReferFirst`). Listed with
  the candidates instead, the fork's comes too late where a checkpoint of the origin, dropping the
  deleted point, makes the pass recover the origin past the fork point (`NoReferencesRelisted`).
- A child's own forks inherit through it what it inherited: their references in its cell hold its
  reference in its parent's (`NoReferencesHeld`).
- A child with no checkpoint recovers through the parent's checkpoint or segments, which hold no
  extent of its own, at the fork point (`NoForkPointsKept`).

**What a pass over `<C>` requests outside `<C>`**, so that *per cell* is exact (everything else, its
lease, its LISTs, its other GETs and every PUT and DELETE, is under `<C>`):

| Request | When | How many per pass |
|---|---|---|
| LIST | never | 0 |
| GET of a parent's checkpoint at the fork point, by its key (another cell's) | recovering a live branch of `<C>` with no checkpoint of its own, forked from another cell; or a fork point of `<C>` whose parent has no checkpoint at or before it, and inherits from another cell | one per such branch or fork point; 0 for a branch with a checkpoint |
| GET of a point's record | a point's fork in `<C>` still being made | one per such fork (they last one fork) |
| GET of a child's record | a fork point's state found lost | one per child of that fork point (never, when nothing is lost) |
| PUT of a mark, then DELETE of a reference, under the parent's cell | `<C>` has no live branch and no reference | one each per deleted record of `<C>` with an origin elsewhere, each pass in full; none when it skips the cell (TASK-395.6, Passes that skip; TASK-395.14) |

None of them scales with another cell's size: what a pass costs grows with its own cell's objects,
branches and fork points, plus its branches' ancestry where it has no checkpoint. A reference a
parent's slow writer re-creates after its retirement is deleted by the parent's cell's next pass,
by its mark (References, Marked).

**The LISTs a pass makes** (TASK-395.16), all under `<C>`. A pass in full over a cell of one live
branch with a checkpoint, as most are, makes 4 LISTs and 1 by delimiter (7 and 1 before: the
listing of the records once more after reading them, as the pass's first listing of them; each
branch's checkpoints listed once more, as its recovery's first; and the records listed once more
after the states, finding the records read before new). `extent_bucket::collector`'s test
`passes_list_their_cell_once_and_what_the_spec_relists` pins them, a branch and several.

| LIST | What for | Why it can't be the cell's listing | How many |
|---|---|---|---|
| `<C>`, whole | the candidates, the digest and what the cell takes (step 2); and the first listing of the records (step 3) and of each live branch's checkpoints, as of it | it is that listing | 1 (on S3 a request per 1,000 keys) |
| `<C>branches/` | the records, listed until a listing finds none new (step 3) | it comes after the reads of the records listed: a deleted branch's children got theirs before it was marked deleted, maybe after the cell's listing (Bucket.tla's `GcRecords`) | 1, and 1 per listing that finds new ones |
| `<C>checkpoints/<branch>/` | a recovery's check, once it read its branch's segments to the first missing, that no newer checkpoint has come, which may cover that segment, gone (rule `newestCheckpoint`) | it comes after the reads of the segments | 1 per live branch, and 2 per recovery started over (it lists anew) |
| `<C>branches/` again | the records listed after the states, while one is from a checkpoint (rule `recordsRelisted`), as step 3 again, ending on a listing that finds no record not read before | it comes after the states | 1, and as in step 3 per one finding new ones |
| `<C>refs/` by delimiter, and `<C>refs/<parent>/` by delimiter for each parent there | the fork points the references name (step 5) | it comes after the states (rule `referencesRelisted`); and a listing of the references whole, as the cell's is, may miss a fork point whose point's fork's reference lands behind its cursor as the point's own, ahead, is retired (For the code, below) | 1, and 1 per parent with references in other cells |

Rarer: a pass over a cell with no lease yet and no cell object lists `<C>branches/` and `<C>` by
delimiter before it takes the lease (`passable`); a fork's in the cell read from its parent's
checkpoints lists them, the cell's listing serving each branch's first listing alone; a fork
point's state the pass keeps lists them only to start over, the cell's listing serving each one's
first (TASK-395.19: a branch forked at a hundred points listed them a hundred times more); a recovery finding what it inherited lost lists its checkpoints (`newestCheckpoint`,
TASK-177); a fork point found lost lists its references (`needing`). *Not done:* one listing of `<C>` after the states serving the records' relisting
and every branch's check: it would list every segment and reference of the cell again, a request a
1,000 keys, where those prefixes hold a few, and move the check out of the recovery it ends. The
cell's listing holds every reference too (a million for a base forked a million times), as the
digest goes by them: TASK-395.6's skipping costs that listing anyway.

**Chains of forks.** A fork of a fork of a fork, each in its own cell (A forks B, B forks C, and so
on): each cell keeps, for the reference of its child, its own branch's whole state at that fork
point, and that state names what the branch inherited where the ancestors' cells keep it. A
reference is retired only once its child's cell is dead, so **every ancestor's fork-point state
stays while any descendant lives**, however deep: A's cell keeps A's state at B's fork point while
B, C or anything after lives. What that holds for a long time is the sum over the chain of each
ancestor's state at its fork point, less what they share (an extent inherited down the chain is
one object), plus each ancestor's history to its fork point that recovering it reads. A lineage
where each generation replaces the last (fork the VM, delete the old one, again) holds every
generation's state at its fork: up to the chain's length times a disk's worth of data that was
overwritten since, where an exact collector would hold one disk. Shallow chains (a base and its
forks, a VM and its points) cost nothing of note; a long replacing lineage is the case to
watch. *Left open:* bounding it would take a child's cell rewriting what it still names of its
inheritance into its own objects, with a checkpoint of its own, and then retiring its reference
early, a copy across cells the model doesn't cover.

**Rules a point's fork's reference covers too.** With every point's fork's reference listed after
the states, TLC finds no violation without two older rules: listing the records again after the
states (`recordsRelisted`: the fork, made after the records were read, is found by its reference)
and recovering a branch once by each origin naming it (`recoveriesByOrigins`: a point's fork's
origin is kept by its reference's fork point). Their mutations now remove `references` with them. A pass
keeps both, which cost one listing of the records and nothing; TASK-395.4 may drop them once
models of more branches agree.

**What it wastes:** what a writable branch's forks freed of what they inherited, until they go, and
the parent's history to the fork point; a live point's forks waste nothing, as the point keeps
that state anyway. *Instead:* forks' cells publishing what they still hold of their parents',
exact, but a protocol across cells every pass.

**For the code, beyond the model** (TASK-395.3, 395.4):

- **Listings are atomic in the model; a LIST is not**, its pages read one after another. A listing
  of the references whole would miss a fork point whose point's fork's reference is created behind
  its cursor while the point's own, ahead of it, is retired. The code lists the fork points'
  prefixes, by delimiter, once: a point's fork's reference and its point's own share the prefix
  `<C>refs/<origin>/<at>/`, the fork's created before the point's is retired, so the prefix holds
  a key all along, and a listing reaching it shows it. (Listed twice until TASK-395.4's review.) The model's rule `referencesRelisted`, the
  references listed after the states, is the code's still.
- **A fork's recovery reads its parent in another cell by the checkpoint at the fork point, by its
  key** (TASK-395.4's review): a LIST of the parent's checkpoints, to find the newest at or before
  the fork point, would be a pass's LIST outside its cell. So whoever records a fork across cells
  (`branch::record_fork`: the fork's writer, the next, the parent's deletion; and a failed fork's
  live claim) first makes sure the parent has a checkpoint at the fork point
  (`recovery::checkpoint_at`): the state any reader finds there, created only where none is, its
  extents named where they were sealed, never further along their moves than a reader names them.
  A point's forks read the same, which recording the point wrote; a point in its origin's
  own cell, which no host makes, has none, and its forks into other cells recover not. A pass over
  the parent's cell keeps it as the newest checkpoint at or before the fork point, which is what the
  model's fork point keeps; the checkpoint is a late one, as the model's writers' may land, of a
  segment acknowledged, so the model needs no change (`StateAt` reads the newest checkpoint up to
  the fork point, which it is). Gone, what the fork inherited is: kept while a reference names it.
  The parent's state at the fork point is gone only once the child is deleted (TASK-395.11): the
  parent's state names the fork until a checkpoint drops it, which only a child's deleted record
  lets it, and the parent's deletion records the child before it marks the parent deleted. So a
  writer whose read found no record, the child deleted before its checkpoint's recovery (its
  host's fork failing, a later writer's checkpoint dropping the fork, a pass freeing the fork
  point), finds it `Lost`, reads the record again, finds it deleted, and writes nothing: a stale
  read, not a fork the writer should not have acknowledged. None there would break that, and
  fails `Lost`. A failed fork's claim whose fork point is gone is deleted from the first.
- **The model's recoveries are atomic; the code's are not.** A point's fork being made whose recovery fails
  is given up on if its point's record, read again, says deleted, rather than failing the pass.
- **Several vdisks in a cell:** retirement waits for the whole cell, so a deleted vdisk of a
  cell forked whole (TASK-364.1) keeps its parent's fork point until the cell goes.
- **A writable fork's writer reads its child's record before its reference** (TASK-395.3): a child
  deleted, or another's, gets no reference, as nothing inherits through it and nothing would retire
  it, the record naming no such fork (a fork deleted before its host learned its origin, recorded as
  a branch of its own, among them); another's taken back. The record is read again after the
  checkpoint at the fork point. The model reads and writes in two steps, as the code does
  (TASK-395.13): a writer that read no record writes the reference after a retirement or a
  take-back that came between, which its mark has the parent's next pass delete. One that read the
  record live, its own, writes none (TASK-395.14).
  Without
  the rule `references_first`, the reference comes after the record, and the deletion's after it
  marks the parent deleted, as the model's mutation has it.
- **A failed point's fork's cleanup names its origin** (`Uploader::unfork` of a point's copy: a deleted
  forking record), so that its cell's pass retires its reference.
- **References never retired**: none since TASK-395.13: a stale recorder's goes by its mark. A
  point's fork's record comes before its reference, and a reference whose child's record names another
  origin is taken back. *Instead:* a pass retiring unnamed references a grace period old, by their
  last-modified time against the longest a point's fork takes: a pass lists fork points by
  delimiter, not references, so it would list every reference (a million for a base forked a
  million times) and
  GET each child's record, every pass.
- **A lost fork point** is recovered again each pass (64 restarts, as any recovery) while a
  reference names it, its children's records read only then.
- **Retiring is repeated** by every pass in full over a dead cell, the pass unable to tell the
  references gone from those not without listing other cells: a mark and a delete each (the deletes
  sent in batches), counted in `Report::retired`, with the stale references it deleted. Passes that
  skip the cell send none (TASK-395.14): a reference written again after its retirement goes by its
  mark.
- **A pass checks the cell before taking its collector lease**: the format of its first record, refused
  before anything is written, and, the cell holding no record, whether it holds anything at all: a
  pass over a cell of nothing writes nothing. Only the first: one finding the lease there, of this
  format, which a pass that checked wrote, checks nothing more (TASK-395.6).
- **A collector keeps nothing of a cell from one pass to the next** (TASK-395.4's review): a sweep
  over every cell holds no more than the cell it passes over; what passes keep for those after
  them is in the cell's collector lease (Passes that skip).

### Sweeps (TASK-395.5)

A sweep is a pass over each cell, so many at once (`cladefs-gc --at-once`, 16 by default), the cells
taken from their listing only as a pass ends: it holds a page of tenants, a page of cells and the
passes in flight, each holding what it read of its cell alone (a `Collector` keeps nothing across
passes), so its memory is bounded by its passes at once times what a pass over the largest cell
takes, whatever the bucket holds. Every listing by delimiter is a page a request: S3, GCS and
Azure through `object_store`'s paged listings, with continuation tokens; files and memory, which
can only list a directory whole, cut their pages out of the whole level.

**Passes at once run at once** (TASK-395.15): `cladefs-gc` runs on a runtime of a thread a core, each
pass a task of its own (`Sweep::spawned`), so that their work between requests (digests, decoding
checkpoints, compacting) runs on several threads; before, every pass shared the sweep's one task.
A file bucket locks the objects of a directory, not itself, for what replaces or removes one
(doc-14, The local-filesystem bucket): before, the passes at once waited on its one lock, which an
update holds over its `fsync`, and on ubu1 a sweep at 16 at once took 492 s, at 4 320 s (TASK-395.5's
measurement); on macOS, at 16 at once, a dozen of the passes' threads waited on it at any time.

**A pass holds its cell by its collector lease** for `--lease` seconds (600 by default), from its taking or
last renewal, which it makes between its steps (after reading the cell, before deleting), and lets
it go as it ends. Another pass, of this process or another, that finds the lease held, unexpired,
**leaves the cell**, counted, and goes on to the next, waiting for nothing; so does one whose cell
another pass went over since its own sweep began (the lease's `ended`, after the sweep's start).
So processes sweeping a bucket at once split its cells, each passed over once: without the second
rule, a process behind another would pass again every cell the one ahead let go. A process gone
holds its cells until their leases expire; the next sweep after takes them, fencing its passes,
should they run on, which then delete nothing. Time only spreads the work: the protocol's
fencing (step 1) is as before, a pass taking an expired lease from one still working fencing it,
and a clock ahead takes cells early, late passes never wrong. Tests and the simulation run passes
holding cells for no time, the later fencing the earlier, as they raced before: no renewal, no
letting go, the lease written only by the taking and by what a pass records.

The collector lease is one object (`passed::CollectorLease`): format, epoch, holder, `until`, `ended`, and what the
last pass to go through recorded (Passes that skip). A pass's letting go writes what it records in
the same conditional write, so a pass in full ends with one write, as one holding its cell for no
time does; a pass that skips writes no new record, and one that fails keeps the old. A pass that
skips ends as one in full does, setting `ended`.

A sweep says, per pass and in total, what its passes did (objects and bytes deleted and compacted,
references retired), the cells gone over and how many of them it skipped unchanged, left to passes
holding them, left to passes since, and failed, the requests of each kind (each pass's counted apart, and the listing's), how long it took
and its slowest passes; on standard error, and with `--metrics FILE`, in Prometheus' text format
after each sweep, for a node exporter's textfile collector, with the process's peak memory.

The rest of a pass, unchanged within the cell:

- **Marking.** The objects holding the extents the states name, and the moves the way to them goes
  through, whose maps are needed even once their data moved on. A branch's writer names its
  extents where the checkpoint it recovered from, or its own since, said, which the state the pass
  read may name further along their moves: a checkpoint of another writer's landing after the
  writer recovered the branch, or the parent's state a branch inherited them from, which its writer
  read as it was then. So **the way starts where each extent was sealed**, every moves on it kept,
  unless the state's checkpoint is by the writer holding the branch's head, the head naming it
  (TASK-175, TASK-407); for a fork point's state, always.
- **Compaction** of objects whose live extents are under a fraction of their data: segments no
  recovery reads, and moves. Their live extents go to the object's moves, data and map in one
  object, written whole, so there is never compaction output without its map, and no orphan of it.
  A reader that finds an object gone reads its moves. *(TASK-411.6)* An object of an encrypted
  cell (doc-16) is read under its branch's DEK and its moves encrypted under the same key, the
  generation its trailer names, with a salt of their own: a pass with something encrypted to compact
  unwraps the cell's KEK through `cladefs-gc`'s KMS (`CLADEFS_KMS`), once for the pass; marking, and
  passes compacting nothing encrypted, ask it nothing. The KEK not to be had (the tenant's KEK
  revoked or destroyed, no KMS), the pass compacts nothing of the cell, every object encrypted
  (TASK-411.28), counted in its report (`locked`, `uncompacted`), deleting as ever; `cladefs-gc`
  refuses to collect with no KMS.
- **Deletion** of what is listed and not needed:
  - segments a checkpoint the head names covers that hold no live extent, or were compacted a grace
    period ago; and segments no head names nor may yet name *(rule `collector_epochs`, TASK-407,
    replacing TASK-388's pins)*: of an epoch before the head's, whose writer's swaps can no longer
    succeed, or of its epoch or later but before its end. Never a live branch's segment of the
    head's epoch or later at or past its end, which its writer may yet name (`Ended::ahead`;
    specs/bucket's `NoCollectorEpochs`);
  - checkpoints no recovery read, but those of the head's epoch or later newer than the one it
    names, which its writer may yet name;
  - extents of their own no state names, once no segment will name them: by what their keys
    declare, the writer that uploaded each and the segment that names it, by the same rule: of an
    epoch before the head's, or of its epoch or later before its end. Not by the branch's next
    sequence number: extents are committed in no order of their sequence numbers (TASK-79.3). *Decided 2026-11-03 (TASK-153.7):* a writer declares
    what it has in flight by these keys, written with the objects, rather than by an object of
    its own, which would have to land before what it covers and be read after the listing, two
    orderings more (`dead-ends/collector-in-flight-declarations.md`);
  - moves no state's way goes through, once compacted in turn or once their object is gone;
  - no record, deleted or not (Forks, TASK-174), but with its cell removed whole (TASK-455); no
    head but so, or in a cell of no record (a stale taker's); a deleted branch's final one fencing its
    writers.

**Time** (the grace period, by the cell's clock) only spares readers that just looked an extent up
a round trip; correctness does not depend on it.

**The bucket's clock** (board 8467, 8471) is the backend's, which dates objects, never a host's
own: every window measured from an object's date (the grace period, an unmade head's hour, a
failed head's marks' day, a mirror's pin going stale, read evidence's week) and every collector
lease's `until` and `ended`, and a sweep's start, are read by `Bucket::now`, which for a bucket over
HTTP keeps the best lower bound the dates of the backend's responses give (`Date`, whole seconds),
gone on since by the host's monotonic clock less 500 ppm of drift (`bucket_cell::clock`). So it is
never ahead of the backend's, and a second and a round trip behind at most of a busy bucket: a
window closes late, never early, whatever a host's own clock reads or however it steps, and every
host's sweeps and leases go by one clock, a host whose clock ran fast starving no other's sweep
(`Left::Swept`) nor holding cells past their time. It assumes the backend's clock goes on, never
back, as a cloud's does. Only responses to requests naming the bucket date it, never its
credentials' services' (an instance's metadata, STS, OAuth); a host's routed bucket reads the least
of the clocks of the buckets it reached, each a lower bound. A bucket of files or memory dates
objects by the host's clock, its own. A
bucket's probe, at a host's first attach and `cladefs-gc`'s start, refuses one whose clock is more
than 10 s off the date the backend gives what the probe writes (`clock::SKEW`), or whose responses
carry no date.

**The model's bounds** (`scripts/check-tla.sh`; on a laptop, every model and mutation of the default
run under ten minutes): the models of before, with a cell each for two branches (`CellEach`,
every fork, point and point's fork across cells, as hosts make them) and the root's cell shared with
branch 2 for three (`Pair`, forks within a cell and across), passes of any cell; `BucketCells`, a
root, its child and grandchild in three cells, any deleted, three passes of any cells one after
another, retiring down the chain; `BucketCellsPoints`, a point of the root forked into a third
cell, point and root deleted, two passes of any cells at once. Passes of different cells overlap
where a model has "overlap" (BucketOverlap, BucketCellsPoints). Invariant `ReferencesStand`: every
live branch forked from another cell, and every point's fork, has its reference. The existing rules'
mutations keep one cell (`OneCell`), the whole-bucket pass they were written against.

*Split models (TASK-405, 2026-11-14).* Four models took 14 minutes to hours whole: BucketForks
(27 million states), BucketOverlap (12.6 million), BucketStrays (36 million) and BucketTakeovers
(over 200 million, unfinished on ubu1 at 16 GB). Each is now split into parts, each the same
configuration with constants that fix choices every behaviour makes at most once (Bucket.tla's
splits): the pattern of the takings' hosts (`Takers`), the step of the first pass as each taking or
commit happens (`TakePhases`, `CommitPhases`), the takings before each commit (`CommitTakes`), the
ID of the one fork's child (`ForkTo`), the cells of the passes (`PassCells`). Every behaviour of the
whole is some part's, so nothing the whole checked goes unchecked; `check-tla.sh cover` shows it
on each model made small, every state the whole reaches one some part reaches, and a full run
checks it. BucketForks is 6 parts (its pass's cell, and the takings before it), BucketOverlap 5
(the point's cell, and the passes'), BucketStrays 20 (the third writer on the first's host or the
second's, the pass's step as each writer takes the branch, and, the pass late, the takings before
each commit), each part under eight minutes on a laptop (more while other runs load it); parts cost
more in all than the whole did (a part checks again the states before its choice).
BucketTakeovers, the hunt for a fourth way to lose a commit, which found none, is a deep model,
which the default run skips: its 72 parts, each in minutes, take hours in all (`check-tla.sh deep`).

**Watching before deleting** *(added 2026-11-08, TASK-264).* Two passes delete nothing, for an
operator to see what the collector would do before trusting it with a bucket:

- `cladefs-gc URL --dry-run [--grace S] [--compact-below F]` writes nothing at all. It does not take
  its cell's `<C>gc/lease`, which would bump the epoch and fence a pass running meanwhile out of its
  deletes; it reads the lease's epoch as it starts instead, and says it was fenced if a pass took
  the lease before it ended, what it read being possibly older than that pass's deletes. Nor does it
  write what giving up on forks writes (a fork of a deleted point being made, a failed fork's
  claim): it takes them as given up on. It compacts nothing, asking the KMS nothing, and prints each object a pass would
  delete, then each it would compact by its listed size, `KEY KIND SIZE delete|compact`, and their
  counts and bytes. It **undercounts**: what a pass compacts it deletes a grace period after, which
  a dry run never finds doomed. With `--compact-below 0`, a pass deletes exactly what it lists.
- *Gone (board 10545):* `cladefs-gc --mark-only`, a pass that wrote what it would delete to
  `<C>gc/marks/<epoch>` instead, with `gc/marking` for every reader of the bucket to watch (a HEAD
  a minute, and a listing of each cell's marks while marked), and `--clear-marks`. Pre-production,
  no bucket held marks worth keeping, and a dry run's output, specs/bucket and the simulation
  validate the collector without writing to the bucket or hooking its readers' path. Keys under
  `<C>gc/marks/` and `gc/marking` are of no kind now (`Kind::Unknown`).

**Not yet:** merging small objects. Compaction writes each object's live extents to its own moves;
merging several into one needs the moves of each to name it, and a moves object can be deleted only
while none of them could still be written.

### Passes that skip, and what a cell takes (TASK-395.6, TASK-395.8)

Most cells are idle between sweeps: a stopped VM, a base image, a point. A pass records, as it
ends, in the cell's collector lease (`extent_bucket::passed`), in the write that lets the lease go,
conditional on the lease being its own taking still (a pass fenced records nothing), what the next
goes by; every taking of the lease reads it and carries it to the next:

- **the digest of its listing** of the cell, the one it decided by: SHA-256 over each object's key,
  size, time written, ETag and version, in the order of their keys, but the collector's own
  (`<C>gc/`: its lease, which every pass writes, and its marks, which no pass decides by);
- **the options** it decided by (`--grace`, `--compact-below`);
- **what it deferred**: what it found no live branch needs but for the time since an object was
  written (a compacted object whose moves are too recent; moves of an object gone, or compacted in
  turn, too recent), each with when it may go;
- **what the cell takes** (TASK-395.8): its objects and bytes by kind, as of its listing, and when
  that began by the cell's clock, less what the pass deleted and with the moves it compacted to,
  the lease counting itself as written.

A pass takes the lease, a GET and a conditional PUT, and lists the cell. If its listing has the
digest recorded, of the same options, it **skips**: it recovers and reads nothing, and deletes what
was deferred once due (after its check of the lease, as every pass), then records that the next
pass goes in full, as what goes once those are gone (moves of an object deleted) none worked out.
Otherwise it passes in full. *(TASK-455: a pass first **looks**: it reads the lease and, if the
lease records a listing, lists the cell; a listing of the digest recorded, of the same options,
nothing deferred due (and no KEK to be had for what was left encrypted), it ends there, writing
nothing, as a pass that writes nothing and deletes nothing fences no other: an idle cell costs a
sweep two requests, the lease's GET and the LIST. Otherwise it takes the lease, and goes by the
look's listing if its taking is the lease's next epoch, no pass taking it between, as if it listed
once it took, else lists again. A look records nothing, so `ended` stays the last pass in full's.
And a pass in full over a dead cell it does not remove, deferring nothing, records the digest of
what its listing leaves once its deletes land, so that the next skips it rather than go over it in
full for those deletes, retiring its references again.)* Before: an idle cell, dead or not, costs a pass three requests: the lease's
GET and PUT, and one LIST; holding it for a time (`--lease`, Sweeps), the letting go of the lease,
a GET and a PUT, more. Dry runs never skip, and record nothing.

**Whoever passed meanwhile.** The record is the cell's, not a process's: any collector process
reads it with the lease, and a pass that skips by one another process wrote decides as that one
did. It is written only by a pass still holding its own taking, as it ends; every taking carries
it, a pass that skips writing none new, so it stays the last pass in full's however many skipping
passes of however many processes came between; the lease's holder, epoch and times are under
`<C>gc/`, outside the digest. Two processes of different options make each other pass in full, as
each records its own: sweep a bucket with one set of options.

**Why a pass that skips is as safe as one in full.** What a pass decides is a function of what it
reads. What it reads under the cell's prefix is in its listing: an object written, written again (a
record's compare-and-swap, a head's swap, a writer's takeover), or deleted since changes the listing's
keys, ETags, versions, sizes or times; what is written after the listing began, behind its cursor,
is a candidate of neither pass (`candidatesFirst`). So a listing of the digest recorded means the
recorded pass's candidates are all there, listed before its reads, and nothing under the prefix it
read changed. What a pass reads outside the prefix, case by case:

- *A parent's state at a fork point, for a branch of the cell forked from another cell*: the
  parent's checkpoint at the fork point, by its key, create-only, written before the child's record
  (TASK-395.4's review), and kept by the child's reference. It never changes.
- *A child in another cell reading the cell's objects*: reading changes nothing. What the child
  inherits the cell keeps by its reference, which is under the prefix: a reference written (a fork,
  a point's fork) or retired (by the child's cell's pass) changes the listing, which retiring under the
  parent's cell was chosen for (References).
- *The state at a fork point the cell keeps*: of its own branch, changed only by the cell's own
  compactions and checkpoints, under the prefix.
- *Heads and takeovers*: branches' heads are under the prefix, and a takeover, or a writer's
  acknowledgement, writes its branch's again. The collector's lease is left out of the digest, as every pass writes it: passes at once
  are fenced by it as before.
- *A point's record in another cell*, read for a point's fork of the cell being made, to give it up once
  its point is deleted: it changes with nothing of the cell's. A pass that finds such a fork live
  records no digest, and the next goes in full. So too a pass that found a fork point lost (its
  children's records read, in their cells), or a branch's recovery lost and nothing lost after all
  (its record read again, and its point's).
- *Time*: only for the grace period, which what is deferred carries.
- *The KMS* (TASK-411.6, TASK-411.13): a pass that left encrypted objects uncompacted, their cell's
  KEK refused or no KMS given, went by something outside the cell. It records its digest as any
  pass does, and how many it left (`Passed::uncompacted`); a pass after it whose listing has that
  digest skips only while the tenant's KEK is still not to be had, and goes in full, compacting,
  once it is. Whether it is, a sweep asks the KMS once a tenant, for all of the tenant's cells
  (`collector::Heard`: a wrap of a key of no use, which the KMS makes only with the tenant's KEK,
  and refuses as it refuses an unwrap when that KEK is revoked or destroyed, or the KMS fails);
  without a KMS it is not, nothing asked. So a revoked tenant's idle cells cost a sweep three
  requests each, as any idle cell, and one KMS call for all of them; a skipping pass reports what
  is left (`locked`, `uncompacted`), and cladefs-gc counts it in the sweep's line and metrics, not on
  a line of its own. Deciding by the KMS this way is as safe as by the cell: only compaction goes
  by the KEK, and a skip compacts nothing; what the recorded pass would delete went by the cell
  alone. A KMS that wraps for the tenant but unwraps not the cell's KEK (another than the one that
  wrapped it) has the cell passed in full each sweep, and left so, as before.

A pass that skips makes the recorded pass's deletes, late: what the model's pass may do, slow, its
deletes coming any time after its reads while no other pass took the lease. Passes that took it
between changed nothing under the prefix before the listing (it would show), are fenced by the
skipping pass's taking, and what they write after the listing is none of what the recorded pass
deferred: it defers only objects whose moves it listed, which no pass compacts again, and records no
digest while a point's fork is being made, which a pass may give up on. So Bucket.tla needs no change: a
pass that skips is the tail of the pass it goes by.

*What it costs:* a pass that deleted or compacted anything changed its cell's listing, so the next
goes in full too, and finds the cell settled. A dead cell's passes that skip it retire nothing
again (TASK-395.14): a reference written after its retirement, which nothing of the dead cell's
shows, kept, would hold the parent's state at the fork point for good (the simulation's `restores`,
seed 53, found one once passes first skipped dead cells, written by a recorder that read the
child's record live). A recorder finding the record live, its own, writes no reference now; one
that read none before writes it after, and the parent's cell's next pass, which its write makes go
in full, deletes it by its mark (References, Marked). A
cell with a reference at a fork point found lost (a point's fork's left by its host dying, TASK-395.10)
never skips.

*Decided (TASK-395.6):* **fork-point states are not cached.** A pass in full recovers the state at
each fork point its references name: for a fork across cells one GET of the checkpoint at the fork
point. A cache under the cell's prefix would hold the same states, as many bytes; and would have to
be checked against the listing for a checkpoint of the parent written at or before the fork point
since it was cached (a fork across cells writes one at its fork point where none is), or the pass
would keep the older checkpoint it cached and delete the newer, which the child's recovery reads by
its key: the child lost. Idle cells, where most fork points are (bases, points), are skipped
whole; a written cell with many fork points is TASK-395.12's.

**What each cell and tenant takes** (TASK-395.8): `cladefs-gc URL --usage [--tenant TENANT]` reads
each cell's collector lease (one GET a cell, 32 at once, the tenants and each one's cells found by delimiter
listings a page at a time, as a sweep finds them) and writes a JSON object a line, a cell's then its
tenant's sum, IDs in base 32, each with when it was measured: a cell as of its last pass in
full, which nothing under its prefix changed since if passes since skipped it; a cell no pass ended
on, nulls. It holds a page of tenants, a page of cells and the leases in flight, whatever the
bucket holds. TASK-394's sum by a listing of the whole bucket is gone, with what it said of what is
no cell's (object-ID blocks).

### Dead cells removed whole (TASK-455, format 12; 13 since its review)

Agent sandboxes make and delete 10^4 to 10^6 branches a day. Before, every dead cell kept its
cell's object, its records, its heads and its collector lease, and a point's fork its mark under its base's
cell, for good: 5 requests a dead cell every sweep, and a base's pass listing a mark a fork ever
retired (docs/measurements/macos-gc-dead-cells-2026-11-15). Now a pass in full over a cell that is
dead (no live branch, no reference), with no mark under it (of a reference retired, which a stale
writer may write again), deferring nothing, removes it whole when **every
record of it is a deleted root's or a deleted point's fork's made** (`record::Kind::Clone`, what
`Forking` becomes as its fork is made; format 12), **of an ID an allocator gave** (`objectid::given`:
its block's object there, never block 0): after retiring its references, it deletes its heads and
its object, then its records, then its lease. A pass stopping between finds the records, or the
lease alone, and goes on; a cell of no record keeps its object (a cell being made has one before its
record) but loses its heads and, nothing else left, its lease.

Why it is safe: those records are made once, by their makers alone. A root's by its maker, a point's fork's
by its host (`fork_point`), each of an ID the allocator gave it, which no fork names (hosts take
every ID from the allocator; a guest naming one is outside the protocol): so no parent's writer or
deletion, nor its next writer, records it again from a state naming a fork to it, as they would a
writable fork's child, and a point's, whose records therefore stay, as do claims, a deletion's of a
branch it found none of (`Own`), and a point's fork's never made, its host perhaps yet to write its
reference. Writers of the removed branches fail: a head swap is conditional on the version its
writer holds, which is gone; a taking from a read of the record before the deletion creates a head
and stops at its read of the record again, finding none, and that head, in a cell of no record, the
next pass deletes, being no fence (below); a late segment is garbage the next pass deletes. A
deletion run again after
leaves a deleted record (`Own`), which stays: such a cell costs sweeps as before.

**Points' forks' references retired unmarked.** A point's fork's reference has one writer, its host, which wrote it
before it made the fork; no recorder writes it, no fork naming the ID. So a point's fork made, of a given
ID, is retired by deleting its reference, unmarked (`Record::retires_unmarked`); every other
retirement is marked first, as before. A base's cell then holds its live forks' references and
nothing of the forks gone, and its pass lists that much however many forks were made.

**But a fork resumed is marked** (TASK-455's review). A fork of a point may be finished by another
than its host: a cell opening the fork (its host dead, or slow and its placement moved), or a
fork of the point forked again finding the record being made its own. Its host may then still
write the reference, late, after the fork was made, deleted and its cell removed, where an
unmarked retirement would leave it standing for good, keeping the base's state at the fork point.
So whoever resumes a fork says so in its record first, with a condition, while it is being made
(`Record::resumed`, format 13), and only then writes the reference: a resume reading the record
after it was made writes none, and a fork made says it was resumed whenever anyone but its host
may write its reference after. Its retirement is marked (rule `resumes_marked`), the base's next
pass deleting a late write by the mark. A resume writes the reference before it makes the fork
(rule `resumes_refer`): before, a cell's opening made it with none, and a host dying between
the record and the reference left a fork whose origin's state at the fork point no pass kept once
the point was gone.

**Fences kept** (TASK-455's review). A deletion ends the branch's head first, made final where it
has none, then writes its record (deleted, of its own if none is there): a fork's child deleted
before its parent's writer recorded it (the TASK-79.78 race) has a final head and no record in
between, for as long as the deletion and the slow writer take. A head of a branch whose record a
pass did not list therefore goes only if it is not final, and a GET finds no record after all (a
listing of many pages may miss one): a stale taker's, of a branch removed, whose record never
comes back. A final one is a fence: it stays, and keeps its cell from removal, so that a writer
taking the child once the slow writer records it finds it and fails `Deleted`. Before, a pass over
a cell of no record deleted every head in it, and removal deleted the heads of branches of no
record with the cell: the slow writer's record then let a writer take the child, which the
deletion, going on, marked deleted under it, its acknowledged writes collected. *Costs:* two GETs
a head no record was listed with; such a fence, its deletion never finished, keeps its cell, and
its lease, as before TASK-455.

specs/bucket models it: `Given`, the allocator's IDs, which forks and contests never name (rule
`idsGivenOnce`), forks of points taking one each once; `GcFinish` removing a dead cell of given roots and
points' forks made (rule `recordsKept`, now saying which records may go), retiring a given point's fork's
reference unmarked (rule `forksMadeUnmarked`); a stale taking after a removal (`OpenGone`).
Invariant `RemovedStayGone`: a removed branch never lives again. Mutations: `NoRecordsKept` (any
dead cell removed: a slow writer makes a deleted fork's child's record again), `NoIdsGivenOnce`
(a fork names a given point's fork's ID, and its slow writer records it after that fork's cell went) and
`NoForksMadeUnmarked` (a point's fork being made retired unmarked, its host writing its reference after);
model `BucketRemovals`. And (TASK-455's review) deletions of forks' children before their records
(`deleteEarly`) and resumes by another host (`resume`): rules `fencesKept`, `resumesRefer` and
`resumesMarked`, invariant `DeletedUntaken` (no writer holds a deleted branch); mutations
`NoFencesKept` (a pass deletes a deletion's fence, and a writer takes the child once recorded),
`NoResumesRefer` (a point's fork resumed with no reference) and `NoResumesMarked` (a point's fork resumed
retired unmarked, its host's reference landing after); models `BucketFences`, `BucketResumes`.

*Costs:* a GET of the ID's block per deleted root or point's fork a pass in full reads; nothing a sweep
after. *Not removed:* dead cells of writable forks' children and points (their parents' writers may
record them again from states naming the forks, for as long as any such state may be read), of
points' forks never made, of IDs no allocator gave; and the marks of their references.

**LISTs counted by their pages** (TASK-455): `cladefs-gc`'s counts, and a cell's, count a listing
of N objects as ceil(N / 1,000) requests, one at least, as S3 and GCS serve it.

## Testing

The protocol was settled by a simulation before the code it checks (doc-2's risk: "the reclamation
rules need a model and tests before code"): `crates/extent_remote` (now `extent_bucket`), its
`sim` module (TASK-28.1),
since TASK-88 extent_store's (`crates/extent_store/src/sim`), whose hosts' cells are
extent_store's and their uploaders `extent_store::upload`'s, on its own clock.

- **The simulation** runs writers on hosts for their guests, forks, takeovers (a second writer taking
  a branch from one still running), crashes that may lose a host's disk, branch deletions, and
  collectors that stop midway or run two at once, over a bucket whose requests take effect when a
  seeded scheduler says: in any order, failing before or after taking effect, or after whoever made
  them has gone. Each seed is deterministic.
- **After every step** it recovers every live branch from the bucket and checks it against what its
  guests did: a path of the branch's own commits from where it started, past every commit a guest
  was told is uploaded, holding exactly the extents those commits made, each reading back its bytes,
  following moves. The writers no later one took over read what their guests hold. No extent ID is
  minted twice.
- **At the end** it lets everything finish, takes every branch over twice more, and runs the
  collector until nothing changes: the bucket must hold only what the live branches need.
- **Every acknowledged segment's objects exist:** after each step, what recovering each live branch
  read, and what holds each extent it names, or the moves saying where that went. Nothing writes a
  point: no segment, checkpoint or head of one exists.
- **Each case** the survey found is a profile that makes it likely, run over hundreds of seeds:
  1. frees before and after a fork, by parent and child (the madsim world's `workloads::forks`,
     its `Generations` step, board 14567);
  2. chains of generations, with branches in the middle deleted (`Generations`);
  3. a fork racing collection and compaction (the madsim world's `workloads::collector`, board
     14568);
  4. a takeover while the old writer is still uploading (the madsim world's
     `uploaded_commits_survive_zombie_writers`; its large extents listed by a pass ahead of their
     segments, `takeovers_racing_collection_needs_a_pass_over_an_extent_before_its_segment`,
     board 16603);
  5. crashes between uploads, and between a fork and its record (the madsim world's attrition
     and `workloads::forks`' killed and abandoned forks, board 16564);
  6. frees in commits a crash lost (the madsim world's unsure blocks, its search
     `crashes_needs_a_free_a_crash_lost`, board 16564);
  7. collectors crashing, running twice, or fenced (the madsim world's
     `collectors_killed_midway_keep_what_is_live`, board 14568);
  8. writers' indexes older than compactions (`collectors_killed_midway_keep_what_is_live`, the
     writers' reads);
  9. a stale writer recreating a deleted object, its create held past the deleting pass (the
     `recreated` profile: `stale_creates_landing_past_deletions`);
  10. IDs minted after a takeover (every profile);
  11. one point forked on several hosts at once, racing each other, passes of the collector and
     the point's deletion, on copies gone stale, hosts dying at each step (`restores`);
  12. two forks naming one child within a round trip, neither's segment landing, each taking a
     record of its own (`failed_forks_deleted_anywhere`, its `twins`);
  13. a fork of a point naming the child of a fork whose segment is not yet acknowledged,
     whichever's record comes first taking the ID (`restores_taking_forks_ids`, TASK-173);
  14. a root taking the ID of a fork's child whose segment is not yet acknowledged, and deleted,
     as the fork's parent is deleted and collectors run (`forks_ids_taken_by_roots_deleted`,
     TASK-174);
  15. branches forking, deleted twice at once, by a placement cut off and the latest one, their
     fork segments in flight (`branches_deleted_twice_while_forking`, TASK-183).
- **Each rule** has a test that turns it off and expects a seed to find what it violates: the head's
  swap on its condition, keys naming their writers' epochs, the collector keeping what a head may
  yet name (the madsim world's `takeovers_needs_head_swaps`, `takeovers_needs_epoch_keys`,
  `collection_needs_epochs`, TASK-407), minting from the epoch's range,
  recording forks after their acknowledgement, listing before reading states, finding forks in
  states, deleting an earlier writer's extents only after a later one's segment, readers
  checking for a newer checkpoint, points refusing writers, forks of points reading the point after
  their records and saying they are being made, the collector giving those up, its listing the
  records after the states, records naming their owners, its keeping deleted roots' records
  (`collection_needs_records_kept`, of `forks_ids_taken_by_roots_deleted`'s profile). Moves
  keyed by their pass are shown needed by a test of their own
  (`passes_creating_moves_late_need_moves_by_pass`, TASK-407.1), as are ways starting at extents'
  seals (`writers_reading_past_checkpoints_landing_after_they_took_over_need_ways_from_seals`, and
  `ways_from_seals`, found by `recreated`'s seeds) and writers naming what their checkpoints move
  before writing them (`writers_naming_what_their_checkpoints_move_need_moves_taken_first`), and
  the collector recovering a branch by each origin it is named by
  (`children_restored_from_points_keeping_their_origins_need_recoveries_by_origins`: no seed
  reaches its window). These tests search seeds: a change to the simulation can move the
  seed that finds a violation past a test's range, which then fails; widen it, or make its profile
  likelier to find the case.
- **TLA+** *(added 2026-11-05, TASK-165.2):* `specs/bucket/Bucket.tla` models the protocol, with
  doc-14's WAL, at the level of what each step reads and writes, and TLC exhausts small models of
  it (`specs/bucket/*.cfg`) where the simulation samples. Each rule above is a member of its
  `Rules`, and a mutation of `specs/bucket/mutations` removes it and must find the violation it
  prevents, run by `scripts/check-tla.sh` (`make check-tla`). Since TASK-407 (2026-11-15), the
  head's: `head_swap` (`NoHeadSwap`), `epoch_keys` (`NoEpochKeys`), `collector_epochs`
  (`NoCollectorEpochs`) and `moves_by_pass` (`NoMovesByPass`, TASK-407.1), which keep the
  properties `KeysWrittenOnce` and `HeadsCurrent`; and of before, `epoch_sequences`
  (`NoEpochSequences`), `records_after_ack` (`NoRecordsAfterAck`), `candidates_first`
  (`NoCandidatesFirst`), `forks_from_states` (`NoForksFromStates`), `tokens` (`NoTokens`),
  `delete_tokens` (`NoDeleteTokens`), `fork_claims_ids` (`NoForkClaimsIds`), `fork_claims_landed`
  (`NoForkClaimsLanded`), `points_take_no_writer` (`NoPointsTakeNoWriter`), `forks_check_points`
  (`NoForksCheckPoints`), `forks_pending` (`NoForksPending`), `collector_abandons`
  (`NoCollectorAbandons`), `records_relisted` (`NoRecordsRelisted`), `records_owned`
  (`NoRecordsOwned`), `ways_from_seals` (`NoWaysFromSeals`, TASK-175's case, a fork's since the
  head), `moves_taken_first` (`NoMovesTakenFirst`), `passes_fenced_stop` (`NoPassesFencedStop`),
  `recoveries_by_origins` (`NoRecoveriesByOrigins`, TASK-173), `records_kept` (`NoRecordsKept`,
  TASK-174), the references' (`NoReferences`, `NoReferencesFirst`, `NoReferencesHeld`,
  `NoReferencesRelisted`, `NoReferencesTakenBack`, `NoRetirementsMarked`, `NoForkPointsKept`,
  `NoForksReferFirst`, `NoForksRecordFirst`), and doc-14's `wal_follows` (`NoWalFollows`),
  `acks_between_commits` (`NoAcksBetweenCommits`) and `whole_commits_kept` (`NoWholeCommitsKept`).
  The head took away 22 rules and their mutations (TASK-407): the pins' cases (`pins_fences`,
  `pins_old_fences`, `pins_void_strays`, `pins_late_strays`, `pins_takings`, which kept
  `CreatesNeverFreed`), `forks_after_lease`, `fence`, `continuity`, `newest_checkpoint`,
  `orphans_after_successor`, `footers`, `extent_keys_name_segments`, `leases_by_takings`,
  `deletions_fence`, `deletions_reread`, and doc-14's `wal_after_fence` and `wal_continues`, of
  what the head does by itself. Before it, `newest_checkpoint` had a second mutation, of what a fork
  inherited
  (`NoNewestCheckpointInherited`, TASK-177), and branch::delete's taking a deletion done by another
  as done, which is no field of `Rules`, one of its own (`NoDeletionsDoneByOthers`, TASK-178). It
  found three holes, each fixed as a rule since: TASK-173, a child the collector recovered once, by
  its parent's state, though a record found on relisting names a restore's origin
  (`recoveries_by_origins`); TASK-174, a deleted root's record dropped and made again by a parent's
  slow writer as a fork's child (`records_kept`); and TASK-183, two deletions of a branch at once,
  a never-acknowledged fork's segment landing between their recoveries, the second recording the
  fork's child after a pass, reading the branch deleted, let go of its origin (`deletions_fence`,
  which the head's final swap does since TASK-407).
  The spec's header says where it differs from the code.
- `SIM_SOAK=<n>` runs the profiles over n times the seeds; `SIM_SEED`, `SIM_SEEDS`, `SIM_PROFILE` and
  `SIM_OFF` run the ignored test `one` to debug a seed.
- **RustFS** for the S3 backend, in the workspace tests.
- **GCE** for GCS, and for throughput: a host should reach 1 GB/s of ranged GETs, and the part size is
  chosen by measuring 256 KiB to 4 MiB.

## Survey

Sources read, in `~/src`:

| Project | License | Taken |
|---|---|---|
| SlateDB | Apache-2.0 | create-only sequences as commit and fence; ambiguous creates resolved by reading back; a boundary against recreated deletions (its RFC 0026); orphans of uploads not yet indexed (RFC 0029); block-indexed tables |
| Neon | Apache-2.0 | the epoch in every object name; deletes only by a validated collector; fork points pinning parents; ordered upload queue, indexes after the data they name |
| Graft | Apache-2.0 | data first, then a create-only commit; lookups across a fork chain |
| ZeroFS | AGPL-3.0 | self-describing segments with a footer; compaction thresholds; prefetch windows |
| lsvd-rbd, lsvd | GPL-2.0, none | self-describing log objects; checkpoint before deleting cleaned objects; cleaning by utilisation |
| JuiceFS | Apache-2.0 | per-32 KiB CRCs on the cache; 2-random eviction; uploaded blocks adopted into the cache |
| mountpoint-s3 | Apache-2.0 | prefetch windows; demand ahead of prefetch; a memory budget for fetches |
| Litestream, AutoMQ | Apache-2.0 | ordered acknowledgement of parallel uploads; backpressure at a lag bound |
| delta-rs, rocksdb-cloud | Apache-2.0, GPL-2.0 | what not to do: no handling of ambiguous creates; clones with nothing pinning their source |
| s3backer | GPL-2.0 | what not to do: an object per small block |
| object_store | Apache-2.0/MIT | the client: `PutMode::Create` and `Update`; no conditional multipart or delete |
