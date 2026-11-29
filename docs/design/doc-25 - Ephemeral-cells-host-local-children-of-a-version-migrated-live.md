---
id: doc-25
title: 'Ephemeral cells: host-local children of a version, migrated live'
type: specification
created_date: '2026-11-20 16:20'
updated_date: '2026-11-20 19:43'
---
# Ephemeral cells: host-local children of a version, migrated live

Design, 2026-11-20. The user's decisions are marked *(decided)*.

## Why

The sandboxes' local mode today is overlayfs inside the guest. Its lower layer is a JuiceFS
snapshot held on JuiceFS, and its upper layer is a virtio block device on the host's local NVMe.
The upper layer never leaves the host, so nothing in it costs an upload, a framing or a bucket round
trip, and losing the host loses it. cladefs has no such cell: every cell's durable copy is in the
bucket (CONTEXT.md, Cell), and its sync, syncfs and unmount wait for an upload (doc-12).

## Decisions

1. *(decided)* **An ephemeral cell** is kept on one host's disk alone and never uploaded: either
   forked from a version of a cell in a bucket (its parent's version its lower layer, read through
   the extent cache, part cache, and bucket; its own extents its upper layer), or a **standalone
   (parentless) ephemeral cell** (cell-directory v19, `LocalCheckpoint::parent == None`), such as a
   host-local ephemeral memory cell (`CELL_KIND_MEMORY`) for local VM suspend/resume. Standalone
   ephemeral cells hold no bucket reference and require no `CLADEFSD_EPHEMERAL` journal entry, while
   still allocating a unique cell ID from the daemon's bucket allocator and encrypting under a
   tenant-wrapped cell KEK via the host's KMS (so tenant shredding still invalidates them).
2. *(decided)* **No bucket of its own.** The extent store keeps an ephemeral cell's segments raw in its
   directory, with no uploader and no framing. The other design, a `file://` bucket per host disk
   holding ephemeral cells as cells homed there (doc-23's cross-bucket fork), was rejected once
   promotion was ruled out (below). It would have framed, encrypted and checkpointed data that never
   leaves the host. It would also have spent a bucket number per host, and hosts come and go.
3. *(updated 2026-11-29, board 14975)* **Promotion to bucket (disk cells).** Originally ruled out
   (never promoted), ephemeral disk cells (both forked and standalone; memory cells excluded for
   now) may now be promoted into their home bucket via `PromoteEphemeralCell` (with optional
   background pre-copy while running via `PrepareEphemeralPromotion` / `AbortEphemeralPromotion`).
   Because ephemeral cells already allocate globally unique `CellId`s from their home bucket and
   keep KMS-wrapped `EphemeralKeys`, promotion reuses the cell's `CellId` and keys with no storage
   format bump: it creates the bucket `Head` (`Made::Clone(origin)` or `Made::Root`) and regular
   clone reference (surviving a dropped parent version, Dekker-fenced against decommissioning),
   re-packs live own extents from sector-encrypted/hole-punched local segments into framed bucket
   segments under a single multi-segment commit (`Contents::continued`), atomically writes the
   initial checkpoint (preserving `Spent`) and swaps `Head`, flips the local cell directory from
   ephemeral to bucket-backed, and retires the ephemeral reference (`specs/promote`).
4. *(decided)* **No versions; host-local in-place suspend/resume only.** An ephemeral cell is a
   leaf. It has no `MakeVersion` and no forks of it. A VM running on an ephemeral cell may still
   suspend and resume **in place on the same host** (`snapshot-extent-state` v3,
   `CellSnapshot::LocalEphemeral { tenant, cell, committed }`): on snapshot, `cladefsd` verifies
   quiescence, flushes commits locally, folds closed segments into `local-checkpoint` (punching
   freed runs), and returns the cell's `(tenant, cell, committed)`; on restore, `cladefsd` reopens
   the same cell directory in place only if `(tenant, cell)` and `committed` still match (`EEXIST`
   otherwise, preserving TASK-194's stale-restore safety). Combined with standalone ephemeral memory
   cells (`PUT /snapshot/create` / `PUT /snapshot/load` with `memory_cell.ephemeral: true`), a VM
   can park to local SSD and stop its Firecracker process with zero bucket uploads.
5. *(decided)* **The parent's version is kept by a reference.** The reference is in the parent's
   bucket and names the holding host's incarnation. A daemon retires its own stale references when
   it starts. **Decommissioning** a host, the VM manager's call for a host gone for good, retires every
   reference naming its incarnation. This uses no lease and assumes nothing about clocks.
6. *(decided)* **Survives what keeps the host's disk:** a daemon's restart, its crash, its upgrade, and
   the host's reboot. Losing the disk loses the cell.
7. *(decided)* **Live migration, by pre-copy.** A VM whose disk is an ephemeral cell moves to another
   host with its cell. Guest RAM is the VM manager's to move, not cladefs's.

## The cell

- **Its ID** comes from the parent's bucket's allocator, as every new cell's does, so that its
  extent IDs, extent cache keys and part cache keys stay unique. Nothing in the bucket names it but
  its reference. Its cell directory's description says it is ephemeral (`ephemeral yes`).
- **Its keys:** what a fork's head would get (`keys::Inheriting::given`): a cell KEK of its own,
  wrapped by its tenant's KEK, its first DEK and the DEKs it inherits, rewrapped under its KEK. They
  are kept wrapped in its local checkpoint, and opening it unwraps them through the host's KMS, as a fork's
  head would be (`upload::open_ephemeral`). Shredding the tenant makes it unreadable, as it does any
  cell.
- **Its levels:** Ordered and Local only. It has no uploader, so its sync, syncfs and unmount wait
  for Local (`OpenCell` without an uploader), or for nothing on a device with `cache_type` Unsafe
  (TASK-363). Versions and replicas need an uploader and are refused.
- **Its writes:** commits append to the open segment as they do today. Closed segments frame
  through the same pipeline as any cell's (`Phase::Framing` → `Phase::Closed` in `segments/`),
  always in place as `Encryption::Sectors` without compression (board 6905). Reads of closed
  ephemeral segments decrypt sector-by-sector (`Source::Raw`) so freed 4 KiB sectors can be
  punched in place without invalidating 1 MiB part tags. Its extents are all in segments: none is
  stored on its own (`large_extent` is unbounded for it).
- **Its local checkpoint**, `local-checkpoint`: encoded as an authenticated `extent_frame::table`
  under the child's DEK (readable with `NoKeys` by CRC for `settle` and metadata lookups; board
  6905). Its table entries hold the cell's own extents keyed by segment number at epoch 0
  (recovery stamps footers anew, so their chain's numbers can't key runs), and its footer's `rest`
  holds the parent origin, the parent's extents it freed, root, sequence numbers, spent set,
  capacity, the runs its last checkpoint gave back, the last covered segment number (`through`),
  and its wrapped keys. It holds none of the parent's map, which the opener gives
  (`EphemeralOpening::parent`, recovered with `recovery::recover_version` under the child's ring
  and shared as the version's layer).
- **A checkpoint** covers the closed, framed segments whose commits are local, once eight wait
  (`CHECKPOINT_SEGMENTS`), or all of them as the cell closes. In order: await framing of the
  covered segments; apply their footers to the local checkpoint; write the authenticated local
  checkpoint whole; move the write-ahead log's start past them; and acknowledge the covered
  segments in `Segments` so freed runs are punched once views release them and empty segments are
  reaped. The next opening finishes a checkpoint a crash cut short (`settle`) before the
  write-ahead log is recovered (`wal::recover` skips segments `<= through` while preserving
  `segments/`).
- **Its frees:** a free of a sealed extent waits, as for an uploader, until a checkpoint covers the
  commit that freed it (`release_kept`), then for views to let go (`trim_kept`). Letting go of a
  run in an acknowledged ephemeral segment queues it to give back (`Segments::take_punches`), and
  the flush or checkpoint after punches it (`File::punch`: `FALLOC_FL_PUNCH_HOLE` on Linux,
  `F_PUNCHHOLE` on macOS). Segments are written in whole 4 KiB XTS sectors, so every run is whole
  blocks and no compaction is needed. An acknowledged segment with nothing left in it is reaped
  and unlinked from `segments/`. The runs a checkpoint gave back are also written in the local
  checkpoint, and the next opening punches them again: punching is idempotent, and a crash may
  have cut it short.
- **Its footprint** counts segments under `segments/` by the blocks allocated (`File::allocated`,
  `st_blocks`), so that a punched hole gives its space back to the tenant's allotment (doc-22).
- **Its recovery:** settle, then recover the write-ahead log skipping segments `<= through`. Any
  open segment after `through` is closed in place as `Encryption::Sectors` (`Recovered::close`),
  the authenticated local checkpoint is applied over the parent's version, the recovered footers
  are applied over that, any unreferenced segments `<= through` are removed, and the runs the last
  checkpoint gave back are punched again. Recovery reads only the segments after the local
  checkpoint, at most a checkpoint's worth.

## Forking one

`ForkCell` with `ephemeral` set, from a version (`version`, `tenant`, `cell`), on a daemon with
`CLADEFSD_EPHEMERAL`:

1. The child's ID is taken from the parent's bucket's allocator, and its keys from the host's pool
   (`Uploader::inheriting`).
2. **The host notes the child** in its journal, durably: its origin, its cell directory's path and its
   parent's bucket.
3. **The reference is written** in the parent's bucket, its index entry first, before anything reads
   the version (`lifecycle::fork_ephemeral`, `forksReferFirst`). The reference sits among the
   version's children's references, `<P>refs/<at>/ephemeral.<INC>.<T>.<C>`, so the parent's passes
   keep the origin's state for it as for theirs. No pass retires it, because no record of the
   child's is ever in a bucket. The index entry, `ephemeral/<INC>/<PT>.<PC>.<AT>.<T>.<C>` at the
   bucket's root, is what decommissioning lists. It is written before the reference and deleted
   after it.
4. **The parent's head is read**, and must name the version (`ENOENT`), shared if the child is
   another tenant's (`EACCES`). If it doesn't, the reference and index entry are deleted.
5. The child's cell directory is made: its local checkpoint is the version's state, with its keys.

A fork that fails leaves nothing: its directory is removed, its reference retired, and its note
forgotten. `DeleteCell` of an ephemeral cell retires its reference, then forgets its note.

**The host's incarnation:** a random number made with `CLADEFSD_EPHEMERAL`'s directory and kept in
it (`incarnation`), on the disk the ephemeral cells' directories are on. It is new when that disk is
lost. It is separate from doc-21's replica directory's, which a host may not have.

**Retiring references:** a daemon starting goes through its journal before it serves, and retires
the reference of each entry whose cell directory is not there as an ephemeral cell's of its cell: a fork
that crashed after its reference, or a deletion cut short. `DecommissionHost(incarnation)` lists
the incarnation's index entries and retires each reference.

## Live migration

Host S migrates an ephemeral cell to host T, both daemons with `CLADEFSD_EPHEMERAL` and peer
addresses (`CLADEFSD_PEER_ADDRESS`). Since everything an ephemeral cell holds past its local checkpoint is
files, and its kept segments never change once kept but for holes, a migration copies its cell directory's
files rather than streaming its log (`cladefsd::migration`):

1. **Prepare** (`MigrateCell` on S, naming T's peer address and the cell directory's path on T): S
   notes the cell's next epoch in its journal entry, durably, and reserves the cell's path, so a
   second `MigrateCell` of it at once gets `EBUSY`. T notes the cell in its journal as being taken
   by the migration, writes its own reference before anything is sent (`targetRefersFirst`),
   makes a staging directory beside the path, and answers its incarnation and a token new to this
   take of the migration. A prepare whose answer is lost S asks again, with the same migration,
   three times at most, then aborts it by ID. T takes a migration older than the one it holds, by
   the epoch, never (`ABORTED`); a newer one supersedes it (board 5732).
2. **Rounds**, every 500 ms while the guest runs: S sends the kept segments it has not sent yet,
   whole and sparse (`SEEK_DATA`/`SEEK_HOLE`), and once a second tells T the migration goes on.
   T gives up a migration it hears nothing of for `CLADEFSD_MIGRATION_IDLE` (five minutes by
   default): its source crashed, or the source's abort was lost (board 5734).
3. **Hand-over** (`HandOverCell` on S): refused while anything has the cell open (`EBUSY`), so the
   VM manager stops the VM process first. S then writes a `migrating` marker in the cell directory, durably,
   and from then on refuses to open it (`sourceGivesUpFirst`). It sends the rest: every directory
   (the empty ones too, which opening lists), the files the rounds did not send, whole, and the holes
   the kept segments already sent have gained since. Then it asks T to take over, naming T's
   incarnation and token from the prepare's answer, and every file with its length and the CRC32C
   of each one that is not a kept segment.
4. **T's answer:** T accepts only if its staging directory holds every named file at that length and
   CRC (`openAtNamed`), and only for the token of its take (`boundToPrepare`): a prepare arriving
   late, taken again after T answered no, makes a new token, so a late copy of the first
   hand-over is refused. It then syncs the staging tree, renames it into place, records the
   migration in `accepted/` (`remembersAccepted`), and notes the cell as its own. If the check
   fails, T removes the staging directory and retires its reference, and any later ask gets no
   (`refuseFinal`). A migration T never prepared also gets no. Asked of another incarnation of
   T's, T answers neither yes nor no (`FAILED_PRECONDITION`): that incarnation, its disk lost, knows
   nothing of the migration, and a no would have S serve again without what T's guest wrote.
5. **S's response:** accepted, S notes the hand-over in the cell's journal entry, durably, then
   removes its cell directory, tells T it may forget it accepted the migration
   (`MigrateRelease`, so `accepted/` holds only migrations whose source may still ask), then
   retires its own reference and the entry (`sourceRetiresLast`). Asking again, or the daemon
   starting again, finishes what a crash left of these (board 5730). The note is the entry, kept
   by the cell's ID, so a later cell at the same path is never taken for it. Refused, S removes the
   marker and serves the cell again (`EAGAIN`). Not answered (`ENOTCONN`), the marker stays and the
   cell stays unopened; `HandOverCell` asked again, after a restart too, asks T again, which
   answers as it did. T restarted mid-migration gives the migration up as it starts (its journal
   entry is a migration's), dropping what it staged, and the cell directory too if the hand-over
   renamed it into place before T remembered it accepted (board 5728), and retiring its reference.

6. **Abort** (`AbortMigration` on S, board 8577): a migration whose hand-over has not begun ends at
   S's word, its guest running on: S stops the rounds, tells T to give it up (`MigrateAbort`), and
   the cell may migrate again, to another host too. That is how a migration T gave up (restarted,
   or idle) is ended, which otherwise kept `MigrateCell` refusing (`EBUSY`). Once the hand-over
   gave the cell up, the cell's fate is T's: S tells T to give the migration up, then asks it to
   take the cell over as `HandOverCell` does; T refuses, and S serves the cell again (`EAGAIN`, as
   `HandOverCell` answers), or, having accepted before, T has the cell (`EEXIST`) and S lets it go.

**One request at a time:** T serves one request of a cell's migrations at a time, each run to its
end even if its asker goes, and bounds its bucket calls (30 s): a prepare whose reference times out
gives the migration up (board 5732). S bounds each of its requests (board 8577): a piece of a file
30 s, a hand-over 120 s (T's CRCs, fsyncs and reference), a renewal 5 s; past its bound a round
fails and goes on later, and a hand-over answers `ENOTCONN`. A round never holds what the
hand-over needs across a request: the hand-over stops the rounds, then sends alone.

**One writer:** S gives the cell up before T can open it, and T opens only the cell directory S named in full.

**Downtime** is the guest's stop, plus copying the raw segments since the last checkpoint (at most
eight of 32 MiB) and the logs, plus T's check and rename. No bucket request is made meanwhile, but
T's preparation wrote its reference earlier. T reads the parent's pages cold. While a cell is
open, its ring is held among the host's keys (`RingHold`), which T's fetchers read inherited
extents with.

## The spec

`specs/ephemeral` (TLA+, every model under ten minutes): the parent's version, its dropping, the
collector's passes, ephemeral forks crashing at each step, daemon restarts retiring references,
decommissioning, and migration with S or T dying at each step. Every migration message, prepares
and their answers among them, may arrive late and again (board 5732).

- **Invariants:** every live ephemeral cell's version is whole in its bucket, a migration's on T
  while S pursues it (`NothingNeededGone`: a prepare arriving after S's disk was lost and the
  version collected is taken, reads nothing, and is given up); at most one host is a cell's writer
  (`OneWriter`); a writer on T holds every commit S told its guest was Local
  (`HandOverLosesNothing`); a migration S lost never keeps the cell from migrating to T again
  (`MigratesAgain`).
- **Rules, each with a mutation TLC finds:** `forksReferFirst`, `targetRefersFirst`,
  `sourceGivesUpFirst`, `sourceRetiresLast`, `retireOnlyUnheld`, `refuseFinal`, `openAtNamed`,
  `remembersAccepted`, `supersedes`, `boundToPrepare`.

## Order of work

1. The spec.
2. The extent store: an ephemeral mode in `local_cell` (raw segments kept, frees punched, footprint by
   allocated blocks, local checkpoints, recovery from them).
3. Forks: `ForkCell`'s `ephemeral`, the host's incarnation, the references and their retiring,
   `DecommissionHost`; levels refused.
4. Live migration: `MigrateCell`, the bulk copy, the rounds, the hand-over; a guest case moving a
   running VM's disk between two daemons, with its downtime measured on the test host.
5. The full-stack simulation (doc-24): ephemeral forks, restarts and migrations under faults.
6. CONTEXT.md, docs/architecture.md, the proto's docs.
