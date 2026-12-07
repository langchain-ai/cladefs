---
id: doc-33
title: 'Commits acknowledged by a read: the head split into a taking record and per-epoch state'
type: specification
created_date: '2026-12-05 12:00'
updated_date: '2026-12-05 12:00'
---
# Commits acknowledged by a read: the head split into a taking record and per-epoch state

Design, 2026-12-05, board 16161. Nothing here is built. The user chose the approach (the workerd
cluster's leader fencing, `src/workerd/server/cluster/leader.rs`); this doc fits it to cladefs. It
changes the frozen bucket layout; the user approved the new layout as described here (2026-12-05, in conversation;
written as 38 then, renumbered 39 once main's shared fast WAL took 38 and storage 5).

## Why

A commit is uploaded once its segment's PUT lands **and the head is swapped to name it**, a
conditional write of one object per cell (doc-7, The head; TASK-407). So:

- **Every commit writes one hot object.** GCS takes about one write a second of an object, so
  swaps are spaced (`Bucket::rewritable`, TASK-690): on GCS the *uploaded* level waits up to ~1 s,
  however fast the segment's PUT was.
- **The swap is serialised** under `Writer::held`: one swap in flight per cell, the next waiting
  for its answer.
- **The head carries progress** (`end`, `checkpoint`, `versions`, `fast_wal`) and **identity**
  (`epoch`, `holder`, `token`, keys) in one object, so every progress change goes through the
  fence's condition, and S3's MD5 ETags need the `swaps` counter so no two writes of it are equal.

The fence needs only one thing: that a writer taken over **acknowledges nothing**. A conditional
write per commit is one way; a read after the write is another.

## The rule

**A writer's write counts only once a GET of the taking record, sent after the write returned,
still names the writer's epoch.** A take is a conditional write of the taking record to the next
epoch, then a LIST of what the epoch before wrote.

Why no acknowledged write is lost (any write `w` of epoch E, the take's CAS to E+1 at `c`, its
LIST at `l > c`):

1. `w` returned before `c`: the LIST after `c` sees it (strongly consistent LIST). Kept, whether or
   not it was acknowledged.
2. `w` returned after `c`: the writer's GET, sent after `w` returned, is after `c` and sees E+1.
   Not acknowledged; the taker may see `w` or not, and either is right.

What it needs:

- **Strongly consistent GET and LIST**, across clients: S3, GCS, Azure, the file and memory
  buckets. A backend's contract, as conditional writes are: `object_bucket::probe` can smoke-check
  GET and LIST from one process (it checks neither today), never another client's view, so a
  backend is trusted to it by name, like its conditional writes.
- **The GET strictly after the write's answer.** A write that failed or whose answer was lost is
  never acknowledged (its retry is a create of the same key, written once: doc-7, Keys written
  once).
- **Late writes stay nothing.** A write of E landing after the taker's LIST must never be read as
  the cell's later, by a later taker, a recovery or the collector. The taking record names where
  E ended (`runs`), and anything of E past it is garbage, as an unnamed segment of an earlier epoch
  is today (`collector_epochs`).

## Layout

### Keys: one path per epoch, `/` the only delimiter (the user, 2026-12-06)

Every object of an epoch E at or past the record's **`paths_from`** is under one path, `<C>e/<E>/`;
an epoch before it keeps the flat keys of format 38. So that a bucket whose cells all have
`paths_from` at or below their oldest epoch holding data runs on S3 Express One Zone directory buckets and GCS Rapid (zonal,
hierarchical-namespace) buckets: they list only by prefixes ending in `/`, with `/` the only
delimiter, S3 Express in no order and with no `StartAfter` (AWS ListObjectsV2, "Directory buckets").

| Object | Epoch before `paths_from` (format 38's keys) | Epoch at or past `paths_from` |
|---|---|---|
| record / head | `<C>head` | `<C>head` |
| state | — | `<C>e/<E>/state/<n>` |
| segment | `<C>segments/<E>.<seg>` | `<C>e/<E>/seg/<seg>` |
| checkpoint | `<C>checkpoints/<E>.<seg>` | `<C>e/<E>/ckpt/<seg>` |
| extent stored alone | `<C>extents/<E>.<seg>.<id>` (`extent_key`) | `<C>e/<E>/ext/<seg>/<id>` |
| fast WAL (fast bucket) | `<C>wal/<E>/<seg>` | `<C>e/<E>/wal/<seg>` |
| zonal made record (fast bucket) | — | `<C>made` |

Numbers stay `Padded` base32 as today; references, marks and the collector's lease keep their keys
(under `<C>`, not per epoch). **Nothing depends on a LIST's order or on `StartAfter`**: a take lists
`<C>e/<F>/` once (F's states and segments in one request) and sorts what it gets; the collector
lists `<C>e/` with delimiter `/`, the epochs coming back as common prefixes, then each epoch it
needs; readers list `<C>e/` by delimiter beside their GET of the record and `<C>e/<E>/state/` after
it (Readers; boards 16604, 16633). A tail too long for one page is paged by continuation token
and sorted whole; an epoch's objects are bounded by its writer's life, and states keep the walk
short.

**Two settings, independent** (the user, 2026-12-06):

1. **The algorithm**, the record's `format`: 38, a head swapped by a CAS per commit; 39, the record
   and per-epoch states of this doc. A cell goes from 38 to 39 once, by its first take once the
   bucket's storage gate is 6 (every host upgraded), and never back. **Nothing writes the old
   algorithm after the gate**: the head-CAS commit path exists only for buckets below it.
2. **The key layout, per epoch**, the record's `paths_from` (format 39): epochs `< paths_from` keep
   format 38's flat keys, epochs `>= paths_from` are under `<C>e/<E>/`. A cell made at gate 6 has
   `paths_from` 1; a converted cell has its conversion's epoch, so everything written after the
   conversion is under the new paths and its older data keeps its keys, read where it is.

So three states: **old** (a format-38 head, not converted), **converted with old data** (format 39,
epochs below `paths_from` holding data), and **new** (format 39, nothing below `paths_from`; every
cell made at gate 6). A key is a function of (cell, epoch, `paths_from`): one comparison.

**Moving old epochs, offline and epoch by epoch:** copy epoch `paths_from - 1`'s objects to its
`<C>e/<E>/` paths (server-side, within the bucket), then lower `paths_from` by one with a CAS of the
record (rare, like a key rotation; the writer's epoch and holder unchanged), then delete the old
copies once no reader can hold the old `paths_from` (the collector's next pass after a grace; a
reader finding an old key gone reads the record again). Newest first, so that one number says
which keys an epoch has. A cell with nothing below `paths_from` is new; a bucket of new cells alone
may move to S3 Express or Rapid (a copy between buckets, not part of this). Its design and tool are
board 16396's follow-up; compaction moves old data as it rewrites it anyway.

**A child keys its origin's checkpoint without reading its parent's record:** a format-39 record
also holds `origin_paths_from`, the parent's `paths_from` when the fork was made (the fork reads the
parent's record, trusted, anyway), so that a child's recovery GETs its origin's checkpoint at the
key its epoch had then (the user, 2026-12-06, hotbed question 694; doc-23: a child in bucket B need
not read its parent's bucket A at its open). A key gone after a later move lowered the parent's
`paths_from` sends the child to read the parent's record.

**New buckets** start at storage gate 6: every cell made there is new, and a new bucket may be an
S3 Express or Rapid bucket. A fork is a new cell (format 39, `paths_from` 1), its parent in any of
the three states.

### The taking record: `<C>head`, format 39

The head object keeps its key and loses its progress. It holds what a take, a deletion, a shred or
a key rotation changes, and is written only by those, with the condition every head write has
(S3 `If-Match`, GCS generation, Azure ETag):

| Field | As today | Note |
|---|---|---|
| `format`, `owner`, `made`, `kind` | yes | |
| `keks`, `shredded`, `deks`, `inherited` | yes | |
| `epoch`, `holder`, `token` | yes | |
| `promoting` | yes | cut over by a CAS (rare) |
| `swaps` | yes | kept: S3's ETag is the bytes' MD5, and record writes can repeat bytes (`transfer_promotion` A→B→A, a promotion resetting the token to 0) |
| `runs` | moved | to the state (below): a record write per take would carry them, and no take writes the record but its claim |
| `opened` | new | the epoch a cell's **first** claim opened (a cell never opened before, nothing to carry); later takes open by their first state alone, so readers take the opened epoch from the **newest state** (no open swap: the user's decision, 2026-12-05) |
| `level` | new | the level its maker made the cell at, Ordered or Fast WAL (none: made without fast WAL), set by its making and carried by every record write after, as `made` is (board 16425; the user approved the field in conversation, 2026-12-06). While no state names a fast WAL, a cell made at a fast WAL level has its epoch 1's WAL named by its zonal made record alone: a taker that finds none (no Fast WAL configured, or an allowlist without the maker's zonal bucket) refuses the cell before any claim rather than open it at the Ordered level, where a commit told durable would be lost (`levelInRecord`: NoLevelInRecord, ReachesLevelRefused). Appended last: a record of 39 written before it is the same bytes less the field, and decodes naming none (`layout::v39_first`) |

Gone from it: `end`, `checkpoint`, `versions`, `fast_wal`, and `replication` (doc-21 was removed,
bf443870d9; a 38-or-older head naming it still decodes and is refused at take, as `head.rs` does
now).

### Per-epoch state: `<C>e/<epoch>/state/<n>`

Written by the writer of `epoch` alone, `n` from 0 up, each a create (written once, like segments),
**never conditional on another object**. A state names, as of its writing:

- `end`: the segments of its epoch acknowledged, a lower bound of the cell's;
- `runs`, `closed_end`: the epochs closed before its own, `(start, epoch)` runs and where the last
  ended (its take's frozen end of F), carried from state to state: segments `0..closed_end` take
  their epoch from `runs`, `closed_end..` are the state's epoch's (an origin's `epoch_of`,
  `segments`, for live and deleted cells alike);
- `checkpoint`: the newest checkpoint named;
- `versions`: the cell's versions (cuts are already in segment footers, `footer.contents.versions`;
  drops and shares are new states);
- `dropped`: the versions dropped whose cutting segments the state's `end` does not cover yet, so
  that a taker counting those segments past `end` does not bring them back from their footers;
- `fast_wal`: the active fast WAL (doc-29).

A state is written only after everything it names is acknowledged, and counts by the rule: once a
GET of the record after it names its epoch. **States are serialised**, each built on the one before
(`n` + 1, under the writer's state lock), so that a drop, a checkpoint and a fast WAL switch
written at once cannot lose a change already counted. It is written lazily: on a version drop or
share, a checkpoint, a fast WAL switch, a clean close, and every few hundred segments so a take's
walk stays short. Never per commit.

## Operations

**Acknowledge** (`Writer::acknowledge`): segments 0..s of the epoch returned, s ending a commit
(acksBetweenCommits), **the prefix fixed before the GET is sent** (a segment joining it after would
be acknowledged without a GET after its write), then one GET of the
record. **The GET succeeds only if the record is still this writer's taking, whole:** its `epoch`
and `holder` the writer's, not `FINAL`, not `shredded` (a shred keeps the epoch: `keys.rs`'s
`shred`). Then s and everything before it are uploaded; the cell directory lets them go. Anything
else: `Fenced`, `EROFS`, the VM stopped, as today. The same predicate counts a state. One GET covers every segment that
returned before it was sent, so acknowledgements group as swaps do now, with no spacing and no
lock: a GET may be in flight while segments upload.

**Take** (`head::take`):

1. CAS the record: `epoch` E+1, `holder`, `token`. Refused as now (`Stale`, deleted, shredded). F,
   the epoch it goes on from, is the newest epoch with a state (or the record's `opened`, for a
   cell opened by its first claim and no state yet). A format-38 cell's first take at gate 6
   converts it (Format): the claim writes the 39 record, `legacy` carrying the 38 head's progress
   and `paths_from` E+1, and F's end is the 38 head's `end` with no walk.
2. **Freeze where F ends**, once, before anything else reads F: its newest state (LIST `<C>e/F/`,
   GET it), then its segments past that state's `end`, by GETs of the keys in order (they are
   known: `<C>e/F/seg/<segment>`) until the first missing, or from the same LIST of `<C>e/F/`, which
   names F's states and segments at once, sorted by the taker (no order nor `StartAfter` assumed). The
   contiguous prefix is the cell's, cut back to the last segment ending a commit (acksBetweenCommits:
   a commit begun is never acknowledged); a gap ends it (a segment after a gap was never
   acknowledged: its GET needed the gap's segment returned first). This one frozen end is what
   recovery reads to, what a fast WAL replay deduplicates against, and what step 4 records as
   `closed_end`: a cold PUT of F landing after the freeze is garbage, never read, even if the WAL
   replay flushes the same commit under E+1 (without the freeze, both would hold it).
3. Recover from the newest checkpoint as today (`recovery.rs`), then the footers after it.
   **The cell is open here** (the lazy open, the user's decision, 2026-12-06): the writer serves
   its guest and commits, its segments uploading, with no state and no GET on the open's path.
4. Create `<C>e/E+1/state/0` at once, in the background, beside the first segments' PUTs: the carried
   versions, checkpoint and fast WAL, the runs, and F's frozen end as `closed_end`. Its `end` is
   F's frozen end still: nothing is acknowledged before it counts (step 5).
5. It counts by a GET of the record sent after it landed: the first acknowledgement's GET (its
   segments' and the state's PUTs both returned before it, `stateBeforeAck`), or a GET of its own
   when nothing commits. The record still the claim (epoch, holder; not deleted or shredded), the
   take is whole; else the writer stops, having acknowledged nothing, its state left a lower
   epoch's than the record's. **The writer acknowledges nothing before this.** **Only a taker whose
   host's WAL holds nothing of the cell opens lazily** (`walAcksAfterState`): a host that wrote the
   cell before, its WAL holding a prefix the cell now holds (`wal::rebase`'s acknowledged prefix),
   opens eagerly (state and GET, then serve), since the open acknowledges and trims that prefix.
   TLC found the loss of acknowledging it at a lazy open (BucketLazyOpen, 2026-12-06): a lazy taker
   E+3 tells them uploaded before its state; a state of E+2, whose writer was taken over before its
   GET, lands after E+3's freeze and is the newest; a taker after E+3 goes on from it and loses
   them. Review 708 found the loss of deferring their acknowledgement but trimming them: a crash,
   the disk intact, leaves no copy. A taker on another host, the migration the lazy open is for,
   holds no WAL of the cell.

On the open's path: one CAS, then one or two LISTs and a GET of the newest state (fetchable before
the claim: states are written once, so a LIST after the claim naming the same newest state confirms
it), then recovery's reads. The state's create and its GET ride the first acknowledgement. Against
the eager open (state, then GET, before serving) that is two round trips off every take. Until the
first state counts, readers and the collector see the cell mid-take (`statesTrusted`), as during
any take; the state is written at the open, not with the first commit, so that a cell opened only
to be read is not left mid-take. Takes are rare
(opening, crash, migration). **A first take with nothing to carry** (a fork or a cell just made:
`opened` none, no state) is one CAS that sets `opened` and opens at once, with no walk and no
state until the writer's first: a warm fork's open stays at today's two round trips
(`cladefs_core/src/bucket/lifecycle.rs`). Making a fork reads its parent's version as a trusted
reader (below): cold and warm forks go from 4 round trips to 6, 8 requests (board 16633;
cladefs_core's `restores_of_layout_39_ask_the_bucket_what_doc_33_costs`).

**The writer has a taken, not yet counted phase.** Steps 2-5 are the Writer's, not one call of
`head::take`: a fast WAL takeover (`fast_wal::fence_and_recover`) fences and flushes between 3 and
4, and nothing is acknowledged until 5; the guest is served from 3. **A cell with an active fast
WAL opens eagerly still** (its first state and GET before it serves, the code's `stateFirst` order
that FastWal.tla checks): its takeover replays commits the old writer acknowledged into segments of
E+1, and the lazy open is modelled in Bucket.tla alone, not yet against the WAL's fence and replay.

**No open swap** (the user's decision, 2026-12-05). The epoch readers take as opened is the newest
epoch with a state. A taker that crashes before its state lands opened nothing and acknowledged
nothing; the next starts again from F and may see more of F's late segments, told to nobody. A
taker whose state landed but whose GET found a later claim leaves a state of a lower epoch than
the record's: readers act on states only when the record's epoch is the newest state's
(`statesTrusted`, below), so that state is never acted on while the later take is mid-way, and
once the later taker's state lands (a higher epoch) it is the newest. A later taker going on from
it carries only what was acknowledged: its closed end was frozen after its own claim. TLC agrees:
with the open swap removed (the earlier design's rule `openCas`), no model nor probe finds a
violation (NoOpenCas, NoOpenCasVersions, late states included). One record write per take, and on
GCS no ~1 s spacing on a second one.

**Versions:** made when the segment whose footer cuts them is acknowledged, as now; listed by the
next state, which the writer writes once it acknowledges a cutting segment. `make_version` returns
as now (its commit durable as the cell's level says); a fork of a version waits for the version to
be uploaded today, and now for a counted state naming it. Drops and shares: a state, counted by the
GET. Since states are written lazily, `MAX_VERSIONS` (every acknowledgement rewrote every version,
TASK-570) can rise.

**Fast WAL** (doc-29). Two fences, each where it fits:

- **The WAL keeps its active fence.** A fast-WAL commit is acknowledged by its zonal append alone
  (~2-3 ms); a GET of the regional record after each append would add a regional round trip and
  undo the point. The taker's `Fence` appended at the old WAL's tail (offset-checked) is what
  fences it, with no request on the commit path. Unchanged: offset-checked appends, `Rolled`,
  `Fence`, the 36-byte tombstones, `rollBeforeNext`, the walk by segment number (no LIST in the
  zonal bucket).
- **Cold segments get the passive fence.** Write-once regional objects have no tail to append a
  fence to; the GET after the write is their fence.

What moves from the head:

- `fast_wal` (`fsync`, `active`) is in the state. **Activation** is a state, counted by the GET,
  before the first append to the new WAL, so a taker reading F's newest state finds every WAL its
  writer appended an acknowledged commit to.
- **Take** (doc-29's steps around this doc's): CAS the record; freeze F's end (its newest state,
  `active` among it, then its cold tail); fence and read the old WAL; replay the WAL's commits past
  the frozen end, flushed as cold segments of E+1 (large extents copied under E+1 keys); create
  `<C>e/E+1/state/0` naming the flushed segments and the taker's own WAL as active; the GET. doc-29's
  `keepOldWalInHead` (the head keeps naming the old WAL until activation) and `activateAfterFlush`
  (acknowledge the flush and switch `active` in one swap) become the first state's landing: until it
  lands, the newest state is F's, which names the old WAL, and it lands only after the flush. A
  taker crashing before it leaves the next taker the same old WAL, already fenced.
- **WAL reclaim** (`deleteWalAfterAck`) waits for the cold acknowledgement, now a GET: on GCS, a WAL
  object is tombstoned up to ~1 s sooner, and the degraded mode (fast bucket down, commits waiting
  for the cold path) no longer waits for the spacing.
- **`protectWalEpoch`**: the collector reads the active WAL epoch from the newest state of the
  newest state's epoch, mid-take too (F's), and keeps that epoch's large extents at or past its
  end, as now.

**The host-shared stream** (main's 60605f0d85: storage 5, layout 38, fast WAL v2; one stream
`hosts/<incarnation>/wal/<stream_epoch>/<segment>` per host multiplexing its fast-WAL cells; spec
specs/shared-fast-wal) fits the same way. `ActiveWal::shared` (the stream's coordinates) moves into
the state with the rest of `fast_wal`. A taker of one cell still fences the host's active stream
(`sharedFenceBeforeRecover`), and the host's other cells still degrade to the cold path
(`sharedDegradeOnFence`). They stay there until reopened today (board 16170). Re-activating one on
the new stream is safe only **after every commit it appended to the old stream is cold
acknowledged** (its state's `end` covers them): a state switching `active` earlier, then a crash,
would send its taker to the new stream alone, losing the old one's commits. Then the
re-activation is a state of that cell, counted by its GET, before its first append to the new
stream. A state may instead name both streams until the old is covered. Reclaiming a rolled shared segment
(`sharedReclaimAllCells`) waits for every cell in it to be acknowledged cold (each sink's
`head_acked`, `fast_wal_shared.rs`), now by GET rather than by a swap. A cell taken over since
never catches up on this host (board 16164); its taker flushed its commits from the stream before
its first state, so a newest state of an epoch past the cell's epoch here acknowledges it too, and
so does a deleted record (`FINAL`) or a removed one; a take mid-way (the record's epoch past, the
newest state still the cell's epoch here) does not. Fast WAL commits carry the versions they cut
(`fast_wal.rs`'s `commit.versions`): a takeover's replay filters them against the state's
`dropped`, which keeps a dropped ID until a cold segment past it is covered by `end`.

specs/fast-wal (FastWal.tla) and specs/shared-fast-wal (SharedFastWal.tla) change with it: the cold head's CAS acknowledgements become GETs, and
`keepOldWalInHead`/`activateAfterFlush` become the taker's first state, landing after the flush.

**Deletion and shredding:** a CAS of the record to `Head::FINAL` or `shredded`, as now; `opened`
unchanged. A writer's next GET fails it (the predicate above). Neither is a take: no epoch opens
after them, and the collector treats them as terminal (below), never as a take mid-way.

**Promotion:** the staged record (`promoting`, the sentinel since v36; the promotion writer takes
at token 0) and its cutover (clearing `promoting`, publishing the final token) are CASes of the
record; the checkpoint and segments named at cutover are a state written
before it. Promotion becomes a take whose first state waits for the upload: `acknowledge_with_checkpoint`
merges into that step, and the `end == 0` tests of an unmade promotion become `opened` none with
no state.

## Cells made off the bucket path (board 16305)

**Requirement (the user, 2026-12-05):** making a cell, a root or memory cell (CreateCell) or a fork
of a version (ForkCell), takes **under 100 ms**, at the Ordered level and at the Fast WAL level, on
any bucket, GCS among them; and no control RPC (CreateCell, ForkCell, PlaceCell, ResizeCell,
StatCell, ServeMemory, DeleteCell) ever waits out a bucket's per-object rate limit. Measured on GCS
today (board 16305): a VM boot spends 6.6 s of 8.4 s in these RPCs, a base's first boot 28 s.

**Why it is slow:** making a cell is a synchronous bucket protocol whatever the cell's level: the
head created, then taken, then changed (a fork's record made, its capacity set, its placement's
token), each write of one object after the other, and GCS takes one write of an object a second.
An Ordered cell promises nothing past the daemon's life, yet waits for the bucket to make it.

**The rule: making a cell is a commit at the cell's level, like any other.**

- **Ordered.** The cell is made on the host alone: its ID from the host's allocator block
  (`objectid`, no request), its DEK drawn and wrapped under the tenant's KEK the host holds (no
  KMS request; one only when the host holds no KEK for the tenant), its cell directory, and its
  writer open at epoch 1, holding the taking it will record. The call returns in microseconds.
  The record is created in the background, **in its final form** (made, kind, keys, capacity,
  holder, token, `opened` = 1: claimed in its create, so its first open writes nothing), one
  create-if-absent of a new key, never rate-limited. Nothing reaches the bucket before it: the
  writer's first upload waits for the record (`recordBeforeUpload`; the collector deletes objects of
  a cell with no record). A host lost before it loses the cell, as Ordered allows.
- **Fast WAL.** As Ordered, and the record's bytes are appended to the fast WAL as the cell's first
  commit (one zonal append, ~2-3 ms) before the call returns: a cell told made survives the host.
  A taker of a cell with no cold record finds it in the zonal record (`<C>made`, create-only, in the
  allowed fast bucket; its format, the taking record's bytes unchanged, approved by the user in conversation, 2026-12-06), then creates the cold record itself, at its own epoch, create-if-absent,
  and goes on as any take, fencing and replaying epoch 1's WAL. The maker's background create then
  finds the key taken, and its writer is fenced as by any take (its GETs see the taker's epoch).
  *Built* (board 16189's branch, `upload::Shared::start_root`, `head::claim_made`): as the record's
  bytes name no WAL, epoch 1's is the per-cell WAL of the zonal bucket holding `<C>made`; the cold
  record then its first state naming it are written behind, before the WAL's writer starts, so
  that no commit is appended before a record exists (`recordBeforeUpload`), a fsync waiting for
  them; a taker finding a record of epoch 1 with no state goes by `<C>made` too
  (`Opening::made_wal`). A format-39 cell's per-cell WAL is at `<C>e/<E>/wal/<seg>` (Layout: Keys;
  `layout::epoch_wal`, `Writer::wal_keys`), a format-38 epoch's at `<C>wal/<E>/<seg>`; sweeps list
  both `/`-ended prefixes, relying on no order. The rest of Keys (states, segments, checkpoints and
  extents under `<C>e/<E>/`) is layout 39's own work (board 16319). ForkCell's zonal make is built too (board 16393, below), and
  ServeMemory goes on from the making's taking at this level (board 16392, below). The sweep of `<C>made` finishes a dead maker's
  making (the user's decision, 2026-12-06; `madeCompleted` below; board 16393), built in the
  collector's sweep of its fast buckets (`Collector::sweep_made`, `lifecycle::complete_made`).
- **ForkCell of a version.** The child is made as above, its writer recovering the parent's state
  at the version from the host's copy of the parent's versions (no request). The fork's protocol
  (the child's record, being made; its reference under the parent; the version read again after
  the reference: `forksRecordFirst`, `forksReferFirst`, `forksCheck`) runs in the background, in that
  order, before the child's first upload. If the check fails (the version dropped meanwhile), the
  child is deleted and its writer halted (`EIO`): no ordered commit of it was promised past the
  daemon, and its inherited reads never came from data the collector may delete once the
  reference stood. Capacity and token are ForkCell's arguments: fork, resize and place are one
  call and one record (16305 ask 2).
  *At the Fast WAL level* (board 16393; ForkCell's `fast_wal` and `fsync`, as CreateCell's;
  `upload::Shared::start_fork`): the child's zonal made record, the bytes of its record being made
  (`Made::Forking`), is created before the call returns, which closes the child behind as CreateCell
  does (one zonal append, ~3 ms; measured 49 ms where every request waits 40 ms). Its commits go to
  epoch 1's WAL only once its fork is made and its first state names that WAL: no commit is told of
  a child its fork's failure gives up (`forkToldAfterMade`). A taker finding no cold record makes
  the fork itself, its record created at its own epoch being made, before its writer opens
  (`lifecycle::claim_made`); one finding a record being made, its maker or a taker lost mid-way,
  makes that claim's fork, the claim kept, then takes as any (`lifecycle::resume_fork`;
  `takeMadeFork`). A maker whose record is found another's is fenced (`fork_claimed`). A fork that
  can't be made (its version dropped) gives its child up only while its record is being made still
  (`lifecycle::give_up_fork`; `giveUpUnmadeOnly`): a check gone stale, its record made since by a
  taker, deleted a child served (TLC, GiveUpMadeFork). A failure that may pass leaves the child, told
  made, to its taker. A child told made is thus lost only if its version is dropped before any of
  its maker, a taker or a sweep makes its fork, a window as long as its maker is lost and no one
  opens it (ReachesMadeForkFailed).
- **PlaceCell** sets the token the cell's record is created or next claimed with: a write only if
  the cell has a record and is closed, else none. The fence holds as before: no writer of a lower
  token claims, and the record carries the token before anything of the cell is uploaded.
- **ResizeCell** of an open cell is a state's field (no record write); of a closed cell, applied at
  its next open (none). **StatCell** reads (record, newest state): it writes nothing. **DeleteCell**
  is one CAS (`FINAL`), or for a cell with no record yet, a local delete and no request.
- **ServeMemory** of a cell made with a token opens it with no take: it was claimed in its create.
  At the Fast WAL level too (board 16392): the opening that closed it here keeps its taking with
  where its writer left the WAL of its epoch, and the next opening here goes on with that WAL at
  the same epoch, with no claim, fence or state. A clean close ends the WAL's open segment with
  `Rolled` (`rollOnClose`), so that a later taker's walk passes all it wrote, and keeps the taking
  only once every commit it holds is acknowledged cold (`keepAfterAck`), as the next opening reads
  no WAL. Its writer of a per-cell WAL begins at the segment after the closer's
  (`fast_wal::WalLeft::Cell`), or, the host having a shared stream for the cell's bucket (a cell
  made here is on epoch 1's per-cell WAL), moves the cell to it by a state, a create, as a take
  would put it there; a cell on the host-shared stream registers on the stream its state names
  again, or, the host having moved on from it (the last cell of a written stream let go of it),
  degrades to cold upload until a state moves it to the host's stream (`sharedDegradeOnFence`,
  `reactivateAfterCover`). As at Ordered, a taking is kept only by an opening that uploaded nothing
  (`upload.rs`'s close): no recovery of the same epoch reads the segments it acknowledged past its
  state's `end`.

**What each request path costs:**

| RPC | Today on GCS (16305) | After, Ordered | After, Fast WAL |
|---|---|---|---|
| CreateCell (memory or root) | 1.16 s | local; record in background | one zonal append (~3 ms); records in background |
| ForkCell (+ capacity, token) | 1.24 s + ResizeCell 3.2 s | local; fork protocol in background | one zonal append; fork protocol in background |
| PlaceCell | 3 ms | local (or one CAS of a closed cell's record) | same |
| ResizeCell | 3.2 s | local (a state, or the next open) | same |
| StatCell (closed) | 1.0 s | reads only | same |
| ServeMemory | 0.96 s | local (no take) | same |
| DeleteCell | 1.07 s | one CAS (or local) | same |

**Collector and readers.** A cell with no record has nothing in the bucket. The fork's reference
lands before the child uploads anything, so a pass that lists references after the states keeps
what the child inherits (as today). A cell's zonal `<C>made` is deleted once a state of the cell
exists (its maker's first, or a taker's), or its cold record is deleted: a taker going by a record
with no state reads it for the WAL of the epoch opened (`madeKeptForState`; TLC, ForgetMadeOnRecord:
deleted once the cold record exists, a taker replays nothing of the maker's commits). The first design
here, a sweep keeping it while no cold record exists and its host incarnation lives, was *found
unsafe* (board 16393, SweepDeletesMade): deleting the record of a maker gone, no cold record there,
loses a cell told made, however well the sweep knows the maker gone; a taker may come at any time.
*Decided* (the user, 2026-12-06) and *built* (`Collector::sweep_made`, run by the sweep of each fast
bucket exclusively its cold bucket's; `lifecycle::complete_made`): a sweep of one older than a
making takes (`collector::MADE_AGE`, 15 minutes by the zonal bucket's clock) completes the making as
its maker would: the cold record of its bytes, create-if-absent (a cell with no record only in a
cold bucket the sweep owns the cell in), then, the record its maker's taking still and its fork
made, the maker's first state naming epoch 1's WAL in that zonal bucket, create-if-absent; then the
zonal record goes. One of a cell with a state, or deleted, goes whatever its age. Safe whatever the
maker's state, the age bound only sparing a live maker the fence (`madeCompleted`, FastWalMakeSweep,
ReachesSweptMade). A deleted cell's `<C>made` goes with its WAL before its record does, and a deleted
record naming a fast WAL level with no state stays while the collector can't look in its fast
buckets: a record gone, a taker going by `<C>made`, or the sweep, would make the cell again. A
DeleteCell of a cell whose making failed ends it as made, its planned record deleted
(`lifecycle::delete_as_made`, board 16492).

**Modelled** (specs/bucket, specs/fast-wal): `MakeLocal` (a writer open at epoch 1 before its
record, `"makeLocal"`), `CreateRecord` (its record in final form, create-if-absent, in the
background), uploads waiting for a made record (`recordBeforeUpload`), a crash before it losing the
cell; `"localFork"` (the child's writer open at the restore's start on the version's state, the
fork's record created claimed, its protocol after, failing after the writer started: models
BucketLocalMake, BucketLocalFork, NoForksReferFirstLocal); FastWal.tla's `MakeFast` (the zonal made
record, `zmade`) and `ColdCreate`, a taker going by the zonal record and fencing the maker
(`zonalMade`: FastWalMake, NoZonalMade, ReachesMakerFenced). Board 16393: a taker reads the zonal
record before its claim and goes by what it read (`madeReadBeforeClaim`: MadeReadAtFreeze,
ReachesGoneAtFreeze), the record it creates holding the made record's `opened` (as
`head::claim_made` does; the spec had it none, which a third take turned into a cell taken for a
new one); its deletion (`madeKeptForState`: ForgetMadeOnRecord, ReachesMadeForgotten); the sweep
(`madeCompleted`: FastWalMakeSweep, SweepDeletesMade, ReachesSweptMade); and ForkCell at this level
(`forkToldAfterMade`, `takeMadeFork`, `giveUpUnmadeOnly`: FastWalMakeFork, ForkToldEarly,
TakeForking, GiveUpMadeFork, ReachesForkTaken, ReachesMadeForkFailed). Board 16392: its `Close` and `Resume`, a clean
close keeping its taking and its host's next opening going on with the WAL at the same epoch
(`rollOnClose`, `keepAfterAck`: FastWalKeep, FastWalKeepMake, NoRollOnClose, NoKeepAfterAck,
ReachesContinued); and SharedFastWal.tla's `CloseCell` and `ReopenCell` on the host-shared stream
(`sharedDegradeOnFence` on a reopen: SharedFastWalReopen, NoDegradeOnReopen, ReachesReopened),
beside the collector's keyless sweep of v3 shared streams (board 16490): a take's claim ends the
kept taking, and the sweep reads a closed cell's state, which names its stream, as any cell's,
keeping the stream (SharedFastWalSweepReopen, ReachesSweepMeetsClosed). With 16490's two-step takes
the reopen model's first bounds run past ten minutes: SharedFastWalReopen checks one commit a cell,
SharedFastWalReopenOneCell one cell's history on both sides of its closes, and SharedFastWalReopenDeep,
by name, the first bounds.

## Why we did not find this first

A client found it: on GCS, cladefs makes a VM's cells two orders of magnitude slower than expected.
Nothing of ours could have:

1. **No test, benchmark or soak ever ran on GCS.** Every one runs on a file bucket with a fixed
   latency per request (`CLADEFS_BUCKET_LATENCY_MS`: `bench-host.sh`, `bench-rounds.sh`,
   `soak-host.sh`, `test-e2e-job.sh`, cladefsd's tests). GCS's write spacing exists only for
   `gcs://` URLs (`object_bucket.rs`: `"gcs" => GCS_REWRITE_EVERY`, zero for any other backend), so
   no run ever paid it. The madsim world's buckets don't model it either.
2. **No latency budget on any control RPC.** docs/testing.md and the benchmarks measure commits,
   fsyncs, reads and density; nothing measures CreateCell, ForkCell, ResizeCell, StatCell or
   ServeMemory. The only end-to-end bound, cells-per-host's, gives a VM boot **10 s**, so an 8.4 s
   boot passes it.
3. **Designs costed commits, never cell making.** TASK-690 accepted one head swap a second on GCS as
   group commit and measured nothing end to end; doc-27 and this doc's first draft costed the
   commit path alone; reviews (625 among them) checked correctness and the commit path's costs. No
   design listed what each control RPC writes.
4. **Durability levels stopped at commits.** Ordered was defined for a commit's fsync; nobody asked
   what making a cell waits for at Ordered, so it waits for the bucket as Uploaded would.

**What changes:**

- **A latency budget per control RPC, checked on every change**: CreateCell, ForkCell, PlaceCell,
  ResizeCell, StatCell, ServeMemory, DeleteCell under 100 ms at Ordered and Fast WAL; a VM boot's
  cell work under 100 ms (cells-per-host's 10 s boot budget becomes the boot's own, cells under 100
  ms of it).
- **Benchmarks against each backend's own behaviour**: the file bucket gains a per-object write
  spacing mode that models GCS (`CLADEFS_BUCKET_REWRITE_EVERY`), the bench and soak scripts run with
  it, and a scheduled run (hotbed schedule) makes cells and boots VMs against a real GCS bucket
  (the GCP project already used for KMS tests), failing on a budget missed.
- **The madsim world spaces writes as GCS does** in one of its bucket profiles, so a request path
  that waits on it shows in simulated time.
- **Every design lists the requests of each control path**, with counts per backend, as this doc's
  table now does; a review checks it.
- **Instrumentation**: a histogram of time spent waiting in `rewritable`, per RPC (16305 ask 7), so
  any wait shows in production metrics.

## Readers

| Reader | Today | After |
|---|---|---|
| Writer's own acknowledgement | CAS | GET |
| Take | GET + CAS | GET + LIST `<C>e/` + LIST states + GET state, CAS, the freeze's LIST `<C>e/` + LIST states + GET state + LIST `<C>e/F/seg/` + tail walk, state create + GET (Costs) |
| Fork of a version (`fork_version`), `version_gone`, `materialize_shared_checkpoint` | GET head | trusted: GET record, then LIST `<C>e/E/state/`, then GET newest state ∥ GET record, LIST `<C>e/` beside the first two: 5 requests in 3 round trips |
| Collector pass | GET head (+ re-read) | GET record, then LIST `<C>e/` ∥ LIST `<C>e/E/state/`, then GET state ∥ **GET record again** |
| Stats, `cladefsctl` | GET head | GET record + newest state; `end` a lower bound |
| Browser client and gateway (`cladefs_wasm`) | swaps the head; the gateway validates each transition (`validate_head_transition`) | GET acks. The gateway validates each state create against the state before it: epoch the record's, `n` the next, `end` not lower, `runs` a prefix kept, versions dropped only by name, `fast_wal` not dropped while active; each record CAS as today, the claim refused when F's newest state names an active Linux fast WAL (`gateway.rs`'s guard, now on the state); a taker's first state's `closed_end` checked by the gateway's own walk of F; `materialize_shared_checkpoint` a trusted reader |

**Trusting a state.** A reader that acts on a state (the collector deleting, `collector::abandon`'s
`version_gone` giving up a fork being made, a fork authorising a child, sharing a version with
another tenant, wrapping a parent's keys for it: `lifecycle.rs`'s `fork_version_keyed_with`, the
gateway's `materialize_shared_checkpoint`) uses a state of epoch X only if a read of the record
after reading the state shows its epoch is X, the newest state's, and the record live; it retries if the record
changed, and waits out a take mid-way (the record's epoch past the newest state's): a version is not gone while its cell is
mid-take. The read after is a live GET, never a cached one (the collector's `Remembered` ETag
cache). A late state of a writer taken over (a
share never counted) is otherwise newer than what the taker carries: a fork reading it would
authorise a cross-tenant child of a version that was never shared in the cell's history.

**Three round trips, in the order each needs** (board 16633, the user's agreement of 2026-12-06).
A trusted read's requests depend on each other only so: the record's GET and the listing of the
cell's epochs' paths (`<C>e/`, by delimiter: board 16604) need nothing, and go at once; the
listing of `<C>e/E/state/` needs the record's epoch E, and goes as soon as the record is read, the
epochs' listing going on beside it (on S3 a delimited LIST takes longer than a GET: waiting for it
before the states' listing would cost more than it saves); the newest state's GET needs both,
and so does the record's second GET (`collectorReread`), which **follows the listing that placed
the state, not the state's GET** (`rereadAfterListing`), and so goes beside it. The record read
again unchanged, no claim came between its two reads, so the listing found the states as they
stood under the record; and a state is created once at its key and never written again
(`Writer::numbered` hands each `n` out once), so its GET, whenever it is answered, reads what was
listed. A state gone by its GET (a pass deleted it, a newer one standing) is listed again. The
epochs' listing may go before the record's GET: a state of an epoch past E stands only after a
claim, which the second GET finds (or it is corrupt, there before both); one of an epoch below E
is a writer's taken over before the record was read, landing whenever its PUT lands. Read before
the listing, the record misses a take landing between the two, then a late state of the writer
taken over (NoRereadAfterListing). A cold copy-open, the checkpoint the state names read after,
is 4 round trips.

**A state newer than the record read before it** is a take landing between the two reads (its
claim, then its first state), never corruption: record epochs only grow and a state of epoch E is
written only after a claim of E, so the reader reads the record again (bounded, then `Raced`); a
take's freeze finding one is fenced (board 16361, found by madsim seed 30). Only a newer state
beside a record unchanged across the read is corrupt. The spec reads record and states in one step
(`OpenedFor`), so its rules never reach this window; the code's BUGGIFY hold between the two reads
does.

## Collector

Today it keeps what the head reaches, and of the head's epoch anything at or past `end`
(`Ended::ahead`). After:

- **Closed epochs:** their ends are in `runs`, written by CAS, monotone. Anything of a closed epoch
  past its end is garbage, as now.
- **The current epoch, opened:** its newest state's reach; anything of the epoch past the state's
  `end` is kept (it may be acknowledged since), as now. The pass recovers the cell **only to the
  state's end**, never through the segments walked past it (`collectorToStateEnd`): TLC found
  (BucketCompaction) a segment landed past the state, not yet acknowledged, relocating extent x;
  a pass taking it as the cell's deleted the segment the live writer's acknowledged state still
  reads x from.
- **Terminal cells** (`FINAL` or `shredded`; the newest state stays F's): not a take mid-way. A deleted
  cell's versions are gone with it (as today); the pass keeps what the references' origins read
  (by `runs`, `closed_end`, and F's segments up to each origin's segment) and deletes the rest.
  Its fast WAL: the union of `fast_wal.active` over **every** state of the cell (a late state,
  never counted, may have switched or cleared the newest), gathered before any state is deleted,
  so `gather_pass_fast_wal` finds every zonal bucket a WAL of it may be in; then its states, and
  the cell whole once dead, as today.
- **States** (`Kind::State` in `Pass::fates`): of the opened epoch, the newest and any after it
  (`n` past it, an in-flight writer's) kept, older ones deleted once a re-read showed the record's
  epoch the newest state's; every state of an epoch past the newest's kept (a taker's first, before its
  open); states of earlier epochs deleted; all of a dead cell's, after its fast WAL's union.
  `Pass::removal` counts them as a dead cell's leftovers.
- **A take mid-way** (the record live, its epoch past the newest state's): **delete
  nothing of the cell's objects.** Record transitions still run: a promotion staged by a host since
  decommissioned (`promoting` set, `opened` none, no state) is given up (`collector::abandon` →
  `abandon_promotion`, board 15005) to `FINAL`, a terminal cell then. F's states are not to be trusted then: a state of F landing after the taker's walk (a
  drop, a checkpoint, never counted) is newer than what the taker carries, and the record does not
  change when it lands, so a re-read cannot catch it. A state of epoch X is trusted only when a
  read of the record after it shows its epoch is X, the newest state's. (Keeping the union of F's states would
  do too; skipping is simpler, and takes are short.)
- **Re-read the record after the states.** A pass reads the record, LISTs and reads the states,
  then reads the record again and gives up on the cell if it changed. Without it: the pass reads
  record E, a take lands, then a late state of E (a drop not acknowledged) lands, the pass reads it
  and deletes a version the taker carried. `dead-ends/fences-naming-their-checkpoints.md` is the
  same class: whatever the collector trusts must stay trusted, and the re-read keeps validity
  monotone.

The counterexample the earlier design's open swap was for: taker E+1 lists E to p1, writes
`<C>e/E+1/state/0` (from E at p1) and stalls; E+2 takes, lists E to p2 > p1, and is about to write its
own state; E+1's state lands. A pass seeing record E+2 and a newest state of E+1 skips the cell:
the record's epoch is past the newest state's, a take mid-way. It acts again once E+2's state
lands, the newest, closing E at p2.

## Costs

| | Today | After |
|---|---|---|
| Uploaded commit, S3 | PUT, CAS (2 RTTs, serialised) | PUT, GET (2 RTTs, GETs in parallel) |
| Uploaded commit, GCS | PUT, then a CAS spaced up to ~1 s | PUT, GET |
| Writes of a hot object | one per acknowledgement (grouped) | none |
| Take | GET, CAS | the read: GET record, LIST `<C>e/` (board 16604), LIST `<C>e/F/state/`, GET state; CAS; the freeze: LIST `<C>e/`, LIST `<C>e/F/state/`, GET state, LIST `<C>e/F/seg/`, the tail walk's GETs at once; then the state create and a GET, on the first acknowledgement's (the lazy open). An epoch whose path holds no state (its claim opened it and it wrote none) has its states listed again and the record read again by each read (`states::place_among`): cladefs_core's `takes_of_layout_39_recover_their_cells_once_by_their_segments_tails` counts 4 GETs, 2 delimited and 6 plain LISTs, a CAS and a create beside the tails |
| First take of a fork or a new cell | GET, CAS | the same: one CAS, no walk |
| A version made | in the acknowledgement's CAS | the acknowledgement, then a state PUT and GET |
| A reader of the cell's progress | 1 GET | GET record, LIST `<C>e/`, LIST `<C>e/E/state/`, GET state: 4 in a row (`head::read`) |
| Acting on it (trusted): a fork, a version's opening, a collector pass | 1 GET | GET record, LIST `<C>e/E/state/`, GET state ∥ GET record, with LIST `<C>e/` beside the first two: 5 requests in 3 round trips; the `<C>e/` listing (board 16604) a request more, no round trip more |
| Cold copy-open (a version opened on a host holding none of it) | 2 round trips | the trusted read, then the checkpoint's GET: 6 requests in 4 round trips |

LIST costs like a PUT on S3 and GCS (class A), but only takes, forks and collector passes list, and
they already list.

## Format

- **Cell format 39**, only once the bucket's `storage` gate is 6 (a new bucket starts there): the
  record without progress, with `paths_from` (Layout, Keys), the states, and the epochs at or past
  `paths_from` under `<C>e/<E>/`.
  Corpus cases added: `head-*` of 39, `state-*`, and the format-39 keys. Every format up to 38 stays
  readable (`From<V38>`: a 38 head reads as a record plus one state built from its `end`,
  `checkpoint`, `versions`, `fast_wal`, and its `runs` up to `end` split into closed runs and the
  current one. `opened`: none for a head never taken (epoch 0) and for a staged promotion not cut
  over (`end == 0` with `promoting`, or v35's `end == 0, token == u64::MAX`); for a deleted head
  (`FINAL`), the epoch of its last run, never `FINAL`; else its epoch).
- **Before the gate is 6**, writers keep the old algorithm (head CAS per commit) and make new cells
  format 38 (AGENTS.md: the `N` encoder stays working), so mixed builds work and rollbacks stay safe.
- **After**, a take of a format-38 cell converts it (the user, 2026-12-06: the old algorithm is not
  kept): its claim writes a format-39 record by the CAS a take does anyway, carrying the 38 head's
  progress whole (`legacy`: its `end`, `runs`, `checkpoint`, `versions`, `fast_wal`), read as F's
  state until a state of a 39 epoch lands, with `paths_from` its own epoch E+1; F's end is the 38
  head's `end` exactly, with no walk (38 commits count only once a head names them). No data is
  copied. Every new cell is format 39 with `paths_from` 1.
- The head-CAS commit path, `Bucket::rewritable` and `swaps` go once no supported bucket is below
  gate 6; reading format-38 heads (`From<V38>`) and flat keys stays.

## Fast WAL v3: an authenticated host-shared stream (board 16189)

Folded into storage 6 (the user's decision, 2026-12-05); **its format approved by the user in conversation, 2026-12-06.**
Review 624 (#3932, #3933) on the host-shared stream (fast WAL v2, `CFWAL002`): recovery filters a
batch's entries by `(tenant, cell, cell_epoch)` read in the clear before it verifies anything, so a
flipped bit skips a durable commit silently; the rolled marker `CFWS` carries no authenticator, the
tombstones `CFTX`/`CFTT` neither an authenticator nor a stream epoch, and another cell's fence
`CFWX` is taken as the stream's end unverified, so a tombstone or fence from elsewhere ends a
recovery early. v3 authenticates everything recovery trusts, keeping each commit's payload under its
own cell's DEK (no tenant reads another's).

**The stream key.** A host draws 32 random bytes, K, for each `(host_incarnation, stream_epoch)` it
opens. Each cell activated on the stream wraps K with its current DEK (AES-KW, as KEKs wrap DEKs:
doc-16) and names it in its state's `fast_wal.active.shared`, so the cell's taker, holding the
cell's DEK, unwraps it:

| `SharedWal` field | v38 | v39 |
|---|---|---|
| `host_incarnation`, `stream_epoch`, `start_seg` | yes | yes |
| `key` | — | `{ dek_generation: u32, wrapped: [u8; 40] }`: K under the cell's DEK of that generation (AES-KW, RFC 3394) |

**MACs.** HMAC-SHA-256, truncated to 16 bytes, under `K_mac = HKDF-SHA-256(K, salt = none,
info = "cladefs fast-wal v3 mac")` (aws-lc-rs, already a dependency). Every MAC's input begins with
the domain string, the record's magic, `host_incarnation`, `stream_epoch`, `segment` and the
record's byte offset: a record copied to another stream, segment or offset fails. No nonce, so the
stream's writer and any cell's taker can MAC records with the one key.

| Record | v2 | v3 |
|---|---|---|
| Header | `CFWAL002`, version, incarnation, stream epoch, segment, flags: 40 bytes | `CFWAL003`, version 3, incarnation, stream epoch, segment, flags, then MAC: 56 bytes |
| Batch `CFWB` | entries, each with its routing in the clear | a directory (count; per entry: tenant, cell, cell epoch, offset, length, and the entry's AEAD tag), the directory's MAC, then the entries, each still encrypted under its cell's DEK |
| Rolled `CFWS` | magic | magic, the next segment, MAC |
| Fence `CFWX` | magic, the taker's cell and epoch | the same, then MAC (the taker's cell unwrapped K) |
| Empty fence `CFTX`, rolled tombstone `CFTT` | 24 bytes: magic, version, incarnation, value | 48 bytes: magic, version, incarnation, stream epoch, value, MAC; still shorter than the header (56), so every writer append at offset 0 or past the header stays refused |

**Recovery.** It verifies the header, then each record's MAC, in order, before it reads anything of
one; a batch's directory MAC covers every entry's tag, so an entry missing, altered or misrouted
fails the whole batch. A MAC that fails is **corruption**: recovery stops and the take fails loudly
(AGENTS.md: no silent fallback), never a record skipped nor a stream treated as ended. Then it
filters the directory by its cell and decrypts its own entries under the cell's DEK, each entry's
AEAD binding the same coordinates.

**Gating.** v3 is written only once the bucket's storage gate is 6; a host writes v2 below it. Every
v2 and v1 object stays readable (`fast_wal_shared::wire` keeps its v2 decoder; recovery dispatches on
the header's magic). A stream's key never outlives its stream epoch: a new epoch draws a new K.

**Built** (board 16189, `local_cell::fast_wal_shared::v3`, `fast wal` 3, corpus `formats/fast-wal/3`),
as written, with what the table leaves to the code:

- `SharedWal::key` is an `Option` in 39's encoding: none names a v2 stream, as a 39 state carrying
  what a 38 head named (its first state since the ratchet) does. A key named means v3: a v2 segment
  is refused for it, and a v3 one for a stream named without (`StreamCodec`).
- A host runs a hub of each format, each its own `host_incarnation`'s streams: v2 for cells of
  buckets at storage 5, v3 for those at 6 (`FastWalConfig::shared_for`).
- A batch's directory entry is `tenant, cell, cell epoch, offset, length (u32), tag`, 52 bytes; an
  entry, at its offset, is its DEK's generation, its salt and its ciphertext (`length` all of it),
  the entries contiguous after the directory's MAC. Its AEAD is v2's with a v3 domain string and
  the entry's offset.
- `K_mac` is `HKDF-SHA-256(K, 32 zero bytes, "cladefs fast-wal v3 mac")` (RFC 5869: no salt is a
  hash's length of zeros); every MAC's input is `"cladefs fast-wal v3 record"`, the magic,
  incarnation, stream epoch, segment and offset, then the record's bytes before its MAC (a
  tombstone's offset 0, its segment its key's).

## The spec

specs/bucket (Bucket.tla) is rewritten in place (board 16161): `head` is the taking record
(`epoch`, `holder`, `token`, `opened`, set by a cell's first claim alone), `states` the per-epoch states landed (`[e, n, end, runs, ckpt, vers, dropped]`, `runs` the
closed runs per segment, their length `closed_end`), each
state's PUT in flight until it lands (`sinflight`), whenever, though its writer has gone. A take is
`Claim` (CAS), `Freeze` (one read: F's newest state, then F's segments walked), `RecoverRead`,
`OpenState` and `OpenGet`; a claim is one step but with `"slowClaim"` (its read, then its
write: NoSwapsInPlace); a first take of a cell never opened opens in its claim. An
acknowledgement is `AckGet` (the prefix fixed, the record read) then `AckApply`. Drops and
checkpoints are states (`WriteState`, `StateLand`, `StateCount`); a drop is told done once its state
counts. Readers go by `ViewFor` (record, opened epoch's newest state, the walk); the collector and
forks act on states only when `TrustedFor`. New invariant `DropsStay` (a drop told done stays
dropped); `VersionsStay` now exempts versions whose drop was asked; `NamedEpochsStay` is over the
record's runs.

Rules, each with a failing mutation and a reachability model (`mutations/Reaches*`, over a `seen`
set of the cases each guards):

| Rule | Mutation, its violation | Reachability |
|---|---|---|
| `headSwap` (now: a write counts only by a GET after it) | NoHeadSwap, NoAckedLost | ReachesAckRefused |
| `prefixBeforeGet` | NoPrefixBeforeGet, NoAckedLost | ReachesLandedAfterGet |
| `statesTrusted` | NoStatesTrusted, NothingNeededGone | ReachesMidTakeSkipped, ReachesLateState |
| `collectorReread` | NoCollectorReread, NothingNeededGone | ReachesRereadChanged |
| `rereadAfterListing` (the record read again after the states' listing, beside the state's GET; board 16633) | NoRereadAfterListing, NothingNeededGone | ReachesTakenAfterListing |
| `contiguousPrefix` | NoContiguousPrefix, NothingNeededGone | ReachesPastEndWalked |
| `droppedNamed` | NoDroppedNamed, DropsStay | ReachesDroppedPastEnd |
| `collectorToStateEnd` | NoCollectorToStateEnd, NothingNeededGone | ReachesPastStateEnd |
| fast-wal `trustedCleanup` (no zonal sweep nor cold GC mid-take) | NoTrustedCleanup, LargeExtentsPresent | ReachesSupersededNewest |
| `recordBeforeUpload` (cells made off the bucket path) | NoRecordBeforeUpload, NoAckedLost | ReachesLocalMade, ReachesPassOverUnmade, ReachesLocalForkFailed |
| `stateBeforeAck` (lazy open: no acknowledgement before the first state counts) | NoStateBeforeAck, NoAckedLost | ReachesUploadBeforeState, ReachesAckOpened |
| `walAcksAfterState` (lazy open only on a host whose WAL holds nothing of the cell) | NoWalAcksAfterState, NoAckedLost | ReachesEagerReturn, ReachesAckOpened, ReachesLazyLateState |

A pass lists the states and reads the record again in one step but where a model names
`"listSplit"` (BucketLateStates, BucketLazyOpenLate, BucketVersions, NoRereadAfterListing,
ReachesTakenAfterListing): the listing (`GcList`, the states as it found them kept) then the
record's second read beside the state's (`GcRecover`), anything landing between. A fork's trusted
read stays one read of record and states (`TrustedFor`), which a record read again unchanged after
the listing makes it. **Results (2026-12-06, board 16633, hotbed):** every specs/bucket model holds
and every mutation and reachability model finds its case, NoRereadAfterListing NothingNeededGone in
6-14 s; with the split, BucketLateStates 10.3M states in 35-76 s, BucketVersions 10.8M in 31 s,
BucketLazyOpenLate 21.3M in 71 s; the largest of the rest 90 s.

An acknowledgement's GET and its answer are one step but where a model names `"ackSplit"`, and a
state lands and counts as it is written but where it names `"lateStates"`: the race models
(NoPrefixBeforeGet, NoStatesTrusted, NoCollectorReread, the open-CAS probes, BucketLateStates)
name them, the rest stay under ten minutes.

`NamedEpochsStay` (closed runs only grow) holds for trusted readers: TLC found (BucketTakeovers)
the runs shrink between two steps of a take mid-way, a superseded taker's state having named a late
segment its successor's walk missed; nothing acts on states then, and the next trusted reader's
runs extend the last's, so the property is checked across steps where both are trusted.

States built one at a time on the one before (doc-33's "serialised") hold by construction: a
session has one state in flight (`sput`); that is the code's lock, not a protocol rule.

**No open swap.** The earlier design's rule `openCas` (open by a second record CAS) was checked
with readers taking the opened epoch from the newest state instead: NoOpenCas and NoOpenCasVersions
found no violation, late states included, and the user dropped it (2026-12-05); the probes went
with it. The open is the first state's landing and a GET (`OpenGet`; ReachesOpenRefused reaches
the GET finding a later claim).

**The lazy open** (`"openLazy"`, the user's decision, 2026-12-06): a take with something to carry
opens at `RecoverRead` (`Opened` reading nothing), its first state written by `LazyState` while it
commits, counted by its first acknowledgement's GET (`AckGet`/`AckApplyWith`, `first`) or by
`StateCount`; `WriteState` waits for it. BucketLazyOpen (three hosts, PUTs landing in any order;
it took over BucketLazyOpenStrays's runs on 2026-12-06), BucketLazyOpenLate (BucketLateStates'
size) and BucketLazyOpenRace (a lazy taker
superseded while its first state or GET is in flight, review 708) check it. TLC's first run found
`walAcksAfterState` missing (doc's Take, step 5).

**Results (2026-12-05, hotbed, ubu1):** every specs/bucket model holds, every mutation finds
its violation and every reachability model reaches its case, but NoOpenCas and NoOpenCasVersions
(the probes of the open swap, since removed). Largest: BucketRelocationsForks 7.1M states, 591 s; BucketVersions 5.5M, 267 s;
BucketLateStates 4.9M, 256 s. doc-33's multi-step takes and states pushed five models past ten
minutes; each was cut to the case it is for, its config saying what and why: BucketCompaction one
cell (no fork makes a second), BucketRelocationsForks and BucketVersions one pass, BucketStrays 4
segments and 2 commits (its 6 were for fences gone with TASK-407), BucketTakeovers 3 takings and 4
segments, BucketVersionsTakeovers and BucketLateStates no checkpoints (checkpoints with a pass
were the blow-up; BucketVersions, NoStatesTrusted and NoCollectorReread keep them).

**Limits revisited on tlx (2026-12-06, hotbed, ubu1):** those cuts were sized for Java TLC. On tlx
BucketTakeovers lands PUTs in any order, with split acknowledgements and late states (15M states,
122 s; `"landInOrder"` is gone from the spec, BucketLazyOpen and BucketRelocationsForks landing in
any order too; BucketStrays and BucketLazyOpenStrays, the same two models on two hosts landing in
any order, are deleted, as the three-host models now check every behaviour of theirs),
BucketCompaction has split acknowledgements and late states (13M, 44 s), and BucketRelocationsForks
runs by default (8.3M, 77 s). A loaded host takes up to three times as long (BucketCompaction 306
s, two passes of BucketVersions 892 s), so a limit came back only where the model stays near two
minutes on a quiet one. Left as they were: two passes in BucketVersions (77M, 270 s quiet),
checkpoints in BucketVersionsTakeovers (65M, 287 s), in BucketLateStates and in
BucketLazyOpenRace (each unfinished in 15 minutes), four takings in BucketTakeovers (55M, 666 s),
two passes in BucketRelocationsForks (47M, 611 s), 5 segments and 3 commits on two hosts (23M,
425 s).

specs/fast-wal (FastWal.tla): the cold head becomes `rec` (`epoch`, and `opened` for a first claim)
and `states` (each epoch's active WAL and the history closed before it, the newest the opened); cold segments land whenever (`coldIF`); a cold acknowledgement
is a GET; a take is `Take` (claim), `Freeze`, fence, `RecoverAndFlush`, `Activate` (state, GET). `keepOldWalInHead` (the claim writes no state of the taker's) and `activateAfterFlush` (open only after
the replay) keep their mutations, recast; new rule `frozenEnd` (NoFrozenEnd: HistoryIsPrefix, a
replayed commit held twice; ReachesLateCold).

**The code's takeover order** (board 16319): the taker's first state lands right after the freeze,
still naming F's WAL and closing F at the frozen end, confirmed by a GET; the fence, replay and
flush follow; a second state switches to the taker's own WAL. specs/fast-wal models it as
`"stateFirst"` (FastWal*StateFirst models, all holding). In that order the first state already names
the taker's flushed cold segments, so `trustedCleanup`'s case cannot arise (its mutation fails only
in the first-written order), while `protectWalEpoch` and `sweepOnlySuperseded` guard the mid-take
sweep and GC as before.

specs/shared-fast-wal (SharedFastWal.tla): new rule `reactivateAfterCover`
(NoReactivateAfterCover: DurableSurvives; ReachesReactivated). Its takeover is still one atomic
step (review 624 #3945: phases, stale-owner appends, same-host reopen, NoSharedFenceBeforeRecover),
next.

## Order of work

1. Spec (above), every model and mutation passing.
2. ~~The user approves the format~~ (approved 2026-12-05; layout 39, storage 6).
3. `layout` 39 and corpus; `head` split into `record` and `state`; `Writer::acknowledge` by GET;
   `head::take` as above; recovery from states; collector rules and re-read; readers.
4. `cladefs_wasm` client and gateway; madsim world faults at each step of a take and of an
   acknowledgement (a PUT landing after the take's LIST, a state landing after a later claim).
5. Measure the uploaded level on S3 and with GCS spacing (the simulated bucket's `rewrites`),
   before and after.
