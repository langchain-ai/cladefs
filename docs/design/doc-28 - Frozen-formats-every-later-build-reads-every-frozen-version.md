---
id: doc-28
title: 'Frozen formats: every later build reads every frozen version'
type: specification
created_date: '2026-11-23 12:00'
updated_date: '2026-11-26 18:30'
---
# Frozen formats: every later build reads every frozen version

Design, 2026-11-23 (the user: "as this goes into production, we really need to finalize these
formats ... so that we can no longer make backwards incompatible changes"). It ends AGENTS.md's
"No migrations, ever" (2026-11-05) for every format it freezes, and replaces doc-11's rules 1, 2
and 4 for them. The work is board 10033's subtasks. Decisions taken without the user are hotbed
questions 494–498 (project cladefs).

## What changes

Until now a reader refused every version but its own, and a format changed outright: cells and
buckets of the old format were made again, never read. That was right while nothing held data
anyone kept. In production a bucket holds tenants' only copy of their disks, an ephemeral host
the only copy of its cells, a replica directory acked commits no bucket has yet. None of it can
be made again.

So, once a format is **frozen**:

1. **Every later build reads every version of it from its frozen one on**, `oldest..=current`,
   and refuses any other by name (newer ones too: a rollback past a change is still refused).
2. **A change is a new version, never an edit of an old one.** The old version's decoder, and the
   types it decodes into, stay as they are for good; the new reader converts what it reads into
   the current types (e.g., `From<V27> for V28`). Or the change goes
   through an extension point the format already has (an unknown key kind the collector keeps, a
   protobuf field), which needs no version.
3. **Nothing frozen is rewritten to convert it, new versions wait for the ratchet, and writing has a
   floor (the user, 2026-12-17).** Old versions are read as they are, for as long as they exist.
   A build writes `CURRENT_STORAGE` and `CURRENT_STORAGE - 1`
   (`formats::gates::OLDEST_WRITABLE_STORAGE`), keeping rolling upgrades and one-step rollbacks
   safe while mixed old and new nodes run side by side, and refuses hard to write to any bucket
   ratcheted below `OLDEST_WRITABLE_STORAGE` (naming the bucket's level, the floor, and
   `cladefsctl ratchet`). When adding version `N+1`, the `N` writer stays and the `N-1` writer is
   deleted in the same change. New buckets initialize every family's gate to `current` at format
   time. Every reader and writer also checks `metadata.json`'s `storage_versions` against
   `OLDEST_STORAGE..=CURRENT_STORAGE` and refuses hard if the bucket names a version this build
   does not read.
4. **What proves it: a golden corpus.** Each frozen format keeps, in the repo, objects of every
   version it reads, written by the build that froze or changed it, and what each decodes to.
   Those files are append-only (`scripts/format-freeze.py`, in CI and the commit-msg hook): a
   change that stops reading one fails its test, and deleting or editing one fails the push.
5. **New versions are welcome when they are the best design — confirm with the user first.** Do not
   bend designs around an awkward old format to avoid a version bump; propose the new version and
   get direct confirmation from the user.

What isn't frozen keeps the old rule: refused unless it is this build's.

## Which formats are frozen

| Class | Formats | Frozen? |
|---|---|---|
| Only copy, in the bucket | cell heads, collector leases, the bucket's identity and registry, references, retired marks, mirrors, pins, holds, the ephemeral index and tombstones (keys), checkpoints, segment and moves footers, marks, objectid blocks, read evidence; extent frames; KMS objects and wrapped keys of every backend; the key grammar | Yes |
| Only copy, on a host's disk | cell directories (`store`, segment logs, `wal`, local checkpoints, ephemeral keys, migration markers, attached bases and ancestry); an unborn cell's making record (`making`, `unborn making`, JSON keeping fields it doesn't know, board 18522); local POSIX WAL (`local-wal`); ephemeral host directories; block devices' roots and nodes | Yes |
| Only copy, inside a cell | block devices (Fxfs was retired; `Kind::RemovedFxfs` is decode-only in cell metadata) | Yes |
| Long-lived files | Firecracker snapshots' extent device state (zygotes outlive builds) | Yes |
| Wire across builds | the peer service (a rolling upgrade's hosts), the control and mount APIs (a VM manager upgraded apart), the virtio device (a guest restored onto a newer VMM) | Grows only, checked (`buf breaking` in CI, `go/compat.sh`; versioned state) |
| Wire within a build | VM process and daemon (`wire::VERSION`): installed together, and a daemon's restart ends its VMs | No: exact, as now |
| Caches and diagnostics | the part cache, read traces, stats | No: refused and rebuilt |

## One version per family, read by range

A family is the formats one writer writes together: the bucket's objects (`bucket_cell::layout`),
a cell directory's files (`local_cell::layout`), an ephemeral host directory, a local WAL, a block
device, extent frames, each KMS backend's. Each family has one version number: every object it
writes says the version it was written in, and a type
that didn't change between two versions decodes the same in both (`27.. => HeadV27`). A bump for
a checkpoint's change doesn't darken a bucket's identity: the identity of 27 is still read.

Each family declares itself once, in the `formats` crate's type:

```rust
pub const FORMAT: formats::Format = formats::Format::new("bucket layout", 28, 28);
```

`oldest` is fixed when the family freezes and never rises; `current` only rises. `Format::check`
is every reader's one version check, its refusal naming the family, the version found and the
range read. `scripts/format-freeze.py` refuses a push that raises `oldest` or lowers `current` of
a frozen family.

## The golden corpus

`formats/<family>/<version>/` at the repo's root, for each version of `oldest..=current`:

- `<case>.bin`: an object as that version's writer wrote it, made once by the build that froze or
  changed the family (`CLADEFS_FORMATS_WRITE=1` on its corpus test writes cases missing, never
  rewrites one);
- `<case>.txt`: what it decodes into, as that version's type (`{:#?}` of `HeadV27`), which
  never changes, as `HeadV27` never does;
- `fingerprint`, for families bincode serializes: `fprint::TypeFingerprint` of the version's
  types, so that editing a frozen type, or the current one without a new version, fails, where no
  case exercises what changed (an enum's variant). A JSON family's cases cover each variant
  instead, as JSON names what it holds.

Each family's corpus test (`formats::golden::check`) asserts that every version of
`oldest..=current` has a case, that each case decodes, by its version's decoder, into its
`.txt`, and that the family's current reader reads it; and that the current version's cases are
exactly what this build's writers write, byte for byte, so that a writer changing what it writes
is a new version. A conversion (`From<V2> for V3`) has a test of its own over the old version's
cases (`formats::golden::cases`): the corpus proves an old version is read, not what it is read
as. The script refuses a push that changes or
deletes any file under `formats/`, or a frozen family's `oldest`; the only way past it is a
`Breaks-format:` line in the commit's message naming the hotbed question in which the user
agreed to that break.

## Last changes before the freeze

A frozen format can grow only through what it can say. So each family first takes one last
incompatible change, where it lacks the means to grow (board 10033's subtasks):

- **Every object says its version.** Checkpoints (`TableFooter`, `State`, appendix), segment
  footers, own-extent footers, objectid blocks and read evidence are versioned under
  `bucket_cell::layout::FORMAT` (frozen at version 31, board 10038; moves and marks went in
  boards 6216 and 10545), alongside heads, collector leases, identity, registry, references,
  retired marks and mirrors, with bucket numbers in keys in base 32 (`Padded`). The `wal` start,
  local checkpoints, ephemeral keys, migration markers and the cell directory's records say theirs
  (board 10044). A block device's nodes and owners' lists say theirs (board 10052). Every KMS
  backend's KEK objects and wrapped keys are frozen under `extent_keys::kms::*::FORMAT` (board
  10042). Fxfs was frozen at version 66 (board 10050) and later retired (hotbed question 673); its
  corpus was removed while `format-gates` v1 keeps the frozen `fxfs 66` wire line for compatibility.
- **Extent frames name their version as a number**, not one ASCII digit, which reads frames of 10
  on as corrupt; the table's MAC covers it (board 10040).
- **Unknown fields are refused, not ignored**: the `store` file's unknown keys, a migration
  marker's unknown fields. Bincode reads of frozen types refuse trailing bytes. Done for cell
  directories (board 10044): their `store`'s keys, each once; the `wal` start's slots, each segment
  log's records and a local checkpoint's rest say their version before their bincode and refuse
  bytes past it; cladefs's records in a cell directory are a family of their own, `cell records`
  (hotbed questions 528, 529).
- **The peer service says each family's version**, not one opaque string compared whole, so that
  a member reads a writer's logs whenever it reads their versions (board 10054, checked by
  `buf breaking` in CI).
- **A snapshot's extent device state says its version before decoding** (`virtio_extent::persist::FORMAT`,
  frozen at version 2 with `dax_private_max_bytes` in bytes; board 10058).
- **The segment log's fallback to older records goes** (board 10062): a second, unversioned format.
- **Numbers in keys and file names are base 32**, as every other: the ephemeral index's bucket,
  holds', replica directories' and the ephemeral host's names. Replica directories' done (board 10046), with
  their own logs' frames each saying the directory's version, and the logs they hold read by
  range, the cell directory's.

Each family freezes when its corpus lands, with `oldest` its version then.

## Version ratchets (partial upgrades and rollbacks)

Reading `oldest..=current` alone makes an upgrade forward-compatible once every node runs the new
build, but it does not protect a **partial/rolling upgrade** or a **rollback**: as soon as the first
upgraded node writes version `V+1`, any node still on version `V` (or rolled back to `V`) refuses
it.

Golden-corpus pinning (`formats/<family>/` + `Format::check`) stays per format, while upgrade
ratchets use one active monotonic version number stored at the bucket root key `formats` (itself a
frozen family, `format-gates` v1, under `formats/format-gates/1/`), alongside the frozen retired
`fxfs 66` compatibility line:

```text
cladefs format 1
storage 6
fxfs 66
```

**`metadata.json` (board 17383).** Since board 17383 a bucket keeps its gates in `metadata.json`
(`bucket_cell::metadata`, frozen family `bucket metadata`): JSON holding `storage`, `fxfs`, and
`storage_versions`, every storage version the bucket's gates have been at, recorded in the same
write that moves the gates, so the bucket never holds objects of a version the list lacks (only
added to for now; a later scan that rewrites old objects will take versions out). Its readers keep
fields they don't know and write them back, so a field is added with no version bumped. The text
`formats` refused unknown keys, so it could not grow: the first write of a bucket's gates by a build
of board 17383 or later moves the bucket, writing `formats` as format gates v2 (the gates it had
then, which every build before the move refuses by name), then `metadata.json`, read alone from then
on. The move is one-way: hosts and collectors before it no longer open the bucket.

- **`storage`** (reads `OLDEST_STORAGE..=CURRENT_STORAGE`, currently `6..=CURRENT_STORAGE` after
  bucket layout's `oldest` was raised to 39 / `storage` 6 by hotbed question 738; writes
  `OLDEST_WRITABLE_STORAGE..=CURRENT_STORAGE` where `OLDEST_WRITABLE_STORAGE = CURRENT_STORAGE - 1`):
  single linear monotonic version for the host binary release train (`cladefsd`, `cladefs-gc`,
  `cladefsctl`, VMM). Writers branch on `ratchet.storage() >= CURRENT_STORAGE` only where a format
  actually changes between `CURRENT_STORAGE - 1` and `CURRENT_STORAGE`; existing per-format header
  numbers stay private to each format's decoder (bump by 1 whenever a host storage format change
  ships, keeping the `N` writer and deleting the `N-1` writer in the same change). Any writer
  opening a readable bucket ratcheted below `OLDEST_WRITABLE_STORAGE` refuses hard with
  `BelowWriteFloor` naming the bucket's level, the floor, and `cladefsctl ratchet` (buckets gated
  below `OLDEST_STORAGE` or lacking gates while non-empty are refused hard as `IncompatibleGate`);
  `[bucket] ratchet = "latest"` ratchets readable older buckets first and checks after; read-only
  paths and `cladefsctl ratchet` still work on buckets in
  `OLDEST_STORAGE..OLDEST_WRITABLE_STORAGE`.
- **`storage_versions` readability check:** every reader and writer opening a bucket for cells
  checks `metadata.json`'s `storage_versions` against `OLDEST_STORAGE..=CURRENT_STORAGE`, refusing
  hard with `UnreadableStorageVersions` if any listed version falls outside what this build reads.
  Metadata inspection (`cladefsctl formats`, `cladefsctl buckets`) and `cladefsctl ratchet` keep
  working so operators can see why a bucket was refused.
- **`fxfs` (`removed_fxfs`, frozen at `66`)**: retired guest Fxfs format version (hotbed question
  673), preserved in the `format-gates` v1 wire format so existing buckets stay readable. Guest
  filesystems now run Linux XFS or ext4 on `/dev/vextN` (`VIRTIO_EXTENT_F_DISK`), so `fxfs` is
  never bumped.
- **Format time:** `cladefsctl format-bucket` (and automatic `identity::format`) creates `formats`
  and `metadata.json` with this build's current `storage` version (and frozen `fxfs 66`), so
  freshly formatted buckets immediately use the latest formats without a separate step.
- **Multi-bucket `add-bucket`:** copies the root bucket's gates into the newly added bucket so
  adding a bucket to an existing cluster never jumps ahead of existing hosts, and refuses if the
  root bucket is below this build's write floor.
- **Boot & live polling:** `cladefsd` loads and validates `metadata.json` (`formats` on unmoved
  buckets) from its home bucket and reachable registry buckets at boot — refusing unreadable
  `storage_versions`, gates above `CURRENT_STORAGE`, or (under `ratchet = "manual"`) buckets below
  `OLDEST_WRITABLE_STORAGE` — and polls via `If-None-Match` alongside `events` so ratchets take
  effect live without restarts.
- **Writers & peers:** host writers branch on `ratchet.storage() >= CURRENT_STORAGE` only where a
  format actually differs between `CURRENT_STORAGE - 1` and `CURRENT_STORAGE` (failing hard with
  `ENOTSUP` / `Error::FormatGated` if a caller explicitly asks for a `CURRENT_STORAGE`-only
  feature while gated at `CURRENT_STORAGE - 1`). Peer RPCs (`cladefsd::peers`) advertise the active
  gated write versions so upgraded hosts gated at `CURRENT_STORAGE - 1` interoperate cleanly with
  older peers on `CURRENT_STORAGE - 1`.
- **Advancing the ratchet:** once all nodes run the new build and rollback is no longer needed, an
  operator runs `cladefsctl ratchet URL` (or `--storage N`), which conditionally updates
  `metadata.json` via CAS (strictly monotonic: never lowers a version) and spreads it to every
  bucket in the registry.

## Upgrading, once frozen

A host's upgrade is still its drain (`docs/operating.md`), and with ratchets a rolling upgrade
across a format version bump is two-phase:

1. Roll out the new build across all hosts (daemons, `cladefs-gc`, VMMs). Because each build writes
   `CURRENT_STORAGE - 1` and `CURRENT_STORAGE`, the bucket must already be ratcheted to at least
   `CURRENT_STORAGE - 1` before upgrading. While mixed builds run or during bake, writers stay at
   `CURRENT_STORAGE - 1` so old and new hosts interoperate and any host can roll back cleanly.
2. Once the fleet is upgraded and rollback is no longer needed, run `cladefsctl ratchet` to ungate
   `CURRENT_STORAGE`. After ratcheting, older builds refuse the bucket on boot.

To upgrade a bucket across more than one storage version, either step through the last build that
writes each version in turn, or run `cladefsctl ratchet` first (or boot with `[bucket] ratchet =
"latest"`) once no older hosts remain on the bucket.

## Undoing it

Unfreezing a family is deleting its corpus and its range with a `Breaks-format:` line; the
user's decision alone.
