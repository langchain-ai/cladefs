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
| `runs` | changed | **closed epochs only**: `(start, epoch)` runs as today, and `closed_end`, where the last closed epoch ended (today's last run ends at `end`, which leaves the record): segments `0..closed_end` take their epoch from `runs`, `closed_end..` are `opened`'s, for live and deleted cells alike (an origin's `epoch_of`, `segments`); an epoch that wrote nothing has no run |
| `opened` | new | the last epoch that finished its take; the current epoch's once it has (below) |

Gone from it: `end`, `checkpoint`, `versions`, `fast_wal`, and `replication` (doc-21 was removed,
bf443870d9; a 38-or-older head naming it still decodes and is refused at take, as `head.rs` does
now).

### Per-epoch state: `<C>state/<epoch>.<n>`

Written by the writer of `epoch` alone, `n` from 0 up, each a create (written once, like segments),
**never conditional on another object**. A state names, as of its writing:

- `end`: the segments of its epoch acknowledged, a lower bound of the cell's;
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

1. CAS the record: `epoch` E+1, `holder`, `token`; `opened` unchanged (F, the last epoch that
   opened: E, or earlier if E's take never finished). Refused as now (`Stale`, deleted, shredded).
   A claim of a **38 head** writes a 39 record that keeps the 38 head's progress whole (`legacy`:
   its `end`, `runs`, `checkpoint`, `versions`, `fast_wal`, the active WAL's coordinates among them)
   until the open CAS replaces it with `runs` and the taker's state: a taker crashing in between
   leaves the next one everything the 38 head named. Readers read F's progress from `legacy` while
   `opened` is that 38 epoch.
2. **Freeze where F ends**, once, before anything else reads F: its newest state (LIST `state/F.`,
   GET it), then its segments past that state's `end`, by GETs of the keys in order (they are
   known: `<F>.<segment>`) until the first missing, or by a LIST when the tail is long. The
   contiguous prefix is the cell's, cut back to the last segment ending a commit (acksBetweenCommits:
   a commit begun is never acknowledged); a gap ends it (a segment after a gap was never
   acknowledged: its GET needed the gap's segment returned first). This one frozen end is what
   recovery reads to, what a fast WAL replay deduplicates against, and what step 5 records in
   `runs`: a cold PUT of F landing after the freeze is garbage, never read, even if the WAL replay
   flushes the same commit under E+1 (without the freeze, both would hold it).
   **F of layout 38** (a cell's first take after the ratchet): F's end is the 38 head's `end`
   exactly, with no walk (38 commits count only once a head names them), and its progress is the
   38 head's, carried in the claim (step 1).
3. Recover from the newest checkpoint as today (`recovery.rs`), then the footers after it.
4. Create `state/E+1.0`: the carried versions, checkpoint and fast WAL, and F's end.
5. CAS the record: `opened` = E+1, `runs` += F's run (if it wrote any), `closed_end` = F's end. This is the take's commit point: it fails
   if another take came between, and this taker stops having acknowledged nothing. The writer
   acknowledges nothing before it.

Two CASes, a create and one or two LISTs per take, against one CAS today. Takes are rare
(opening, crash, migration). **A first take with nothing to carry** (a fork or a cell just made:
`opened` none, no epoch before) is one CAS that opens at once, with no walk and no state until the
writer's first: a warm fork's open stays at today's two round trips
(`cladefs_core/src/bucket/lifecycle.rs`). Making a fork reads its parent's version as a trusted
reader (below): cold and warm forks go from 4 round trips to about 7.

**The writer has a taken, not yet opened phase.** Steps 2-5 are the Writer's, not one call of
`head::take`: a fast WAL takeover (`fast_wal::fence_and_recover`) fences and flushes between 3 and
4, and nothing is acknowledged until 5.

**Why `opened`:** a taker that crashes between 1 and 5 opened nothing and acknowledged nothing. The
next taker starts again from F, which the record still names, and may see more of F's late
segments than the crashed one did; nobody was told of them either way. A state of an epoch that
never opened (its create landed, its open CAS failed) is read by nobody: every reader picks the
epoch by the record's `opened`, never by the newest state it lists. Without that, a late state of
a crashed taker could be mistaken for the cell's (the counterexample is in Collector, below).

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
  `state/E+1.0` naming the flushed segments and the taker's own WAL as active; the open CAS. doc-29's `keepOldWalInHead` (the head keeps naming the
  old WAL until activation) and `activateAfterFlush` (acknowledge the flush and switch `active` in
  one swap) become the open CAS: until it lands, `opened` still names F, whose state names the old
  WAL. A taker crashing before it leaves the next taker the same old WAL, already fenced.
- **WAL reclaim** (`deleteWalAfterAck`) waits for the cold acknowledgement, now a GET: on GCS, a WAL
  object is tombstoned up to ~1 s sooner, and the degraded mode (fast bucket down, commits waiting
  for the cold path) no longer waits for the spacing.
- **`protectWalEpoch`**: the collector reads the active WAL epoch from the newest state of the
  record's `opened` epoch, mid-take too (F's), and keeps that epoch's large extents at or past its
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
its open CAS, so a record whose `opened` is past the cell's epoch here acknowledges it too, and so
does a deleted record (`FINAL`) or a removed one; a record mid-take (`epoch` past, `opened` still
the cell's epoch here) does not. Fast WAL commits carry the versions they cut
(`fast_wal.rs`'s `commit.versions`): a takeover's replay filters them against the state's
`dropped`, which keeps a dropped ID until a cold segment past it is covered by `end`.

specs/fast-wal (FastWal.tla) and specs/shared-fast-wal (SharedFastWal.tla) change with it: the cold head's CAS acknowledgements become GETs, and
`keepOldWalInHead`/`activateAfterFlush` become the open CAS.

**Deletion and shredding:** a CAS of the record to `Head::FINAL` or `shredded`, as now; `opened`
unchanged. A writer's next GET fails it (the predicate above). Neither is a take: no epoch opens
after them, and the collector treats them as terminal (below), never as a take mid-way.

**Promotion:** the staged record (`promoting`, the sentinel since v36; the promotion writer takes
at token 0) and its cutover (clearing `promoting`, publishing the final token) are CASes of the
record; the checkpoint and segments named at cutover are a state written
before it. Promotion becomes a take whose open CAS waits for the upload: `acknowledge_with_checkpoint`
merges into the open step, and the `end == 0` tests of an unmade promotion become `opened` none.

## Readers

| Reader | Today | After |
|---|---|---|
| Writer's own acknowledgement | CAS | GET |
| Take | GET + CAS | GET + CAS + LIST + GET state + tail walk + state create + CAS |
| Fork of a version (`fork_version`), `version_gone`, `materialize_shared_checkpoint` | GET head | trusted: GET record + LIST `state/E.` + GET newest state + GET record |
| Collector pass | GET head (+ re-read) | GET record, LIST states, GET state, **GET record again** |
| Stats, `cladefsctl` | GET head | GET record + newest state; `end` a lower bound |
| Browser client and gateway (`cladefs_wasm`) | swaps the head; the gateway validates each transition (`validate_head_transition`) | GET acks. The gateway validates each state create against the state before it: epoch the record's, `n` the next, `end` not lower, `runs` a prefix kept, versions dropped only by name, `fast_wal` not dropped while active; each record CAS as today, the claim refused when F's newest state names an active Linux fast WAL (`gateway.rs`'s guard, now on the state); the open CAS's `closed_end` checked by the gateway's own walk of F; `materialize_shared_checkpoint` a trusted reader |

**Trusting a state.** A reader that acts on a state (the collector deleting, `collector::abandon`'s
`version_gone` giving up a fork being made, a fork authorising a child, sharing a version with
another tenant, wrapping a parent's keys for it: `lifecycle.rs`'s `fork_version_keyed_with`, the
gateway's `materialize_shared_checkpoint`) uses a state of epoch X only if a read of the record
after reading the state shows `epoch == opened == X` and the record live; it retries if the record
changed, and waits out a take mid-way (`epoch != opened`): a version is not gone while its cell is
mid-take. The read after is a live GET, never a cached one (the collector's `Remembered` ETag
cache). A late state of a writer taken over (a
share never counted) is otherwise newer than what the taker carries: a fork reading it would
authorise a cross-tenant child of a version that was never shared in the cell's history.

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
- **Terminal cells** (`FINAL` or `shredded`; `opened` stays F): not a take mid-way. A deleted
  cell's versions are gone with it (as today); the pass keeps what the references' origins read
  (by `runs`, `closed_end`, and F's segments up to each origin's segment) and deletes the rest.
  Its fast WAL: the union of `fast_wal.active` over **every** state of the cell (a late state,
  never counted, may have switched or cleared the newest), gathered before any state is deleted,
  so `gather_pass_fast_wal` finds every zonal bucket a WAL of it may be in; then its states, and
  the cell whole once dead, as today.
- **States** (`Kind::State` in `Pass::fates`): of the opened epoch, the newest and any after it
  (`n` past it, an in-flight writer's) kept, older ones deleted once a re-read showed the record
  `epoch == opened`; every state of an epoch past `opened` kept (a taker's first, before its
  open); states of earlier epochs deleted; all of a dead cell's, after its fast WAL's union.
  `Pass::removal` counts them as a dead cell's leftovers.
- **The current epoch, not opened** (a take mid-way, `epoch != opened`, the record live): **delete
  nothing of the cell's objects.** Record transitions still run: a promotion staged by a host since
  decommissioned (`promoting` set, `opened` none) is given up (`collector::abandon` →
  `abandon_promotion`, board 15005) to `FINAL`, a terminal cell then. F's states are not to be trusted then: a state of F landing after the taker's walk (a
  drop, a checkpoint, never counted) is newer than what the taker carries, and the record does not
  change when it lands, so a re-read cannot catch it. A state of epoch X is trusted only when a
  read of the record after it shows `epoch == opened == X`. (Keeping the union of F's states would
  do too; skipping is simpler, and takes are short.)
- **Re-read the record after the states.** A pass reads the record, LISTs and reads the states,
  then reads the record again and gives up on the cell if it changed. Without it: the pass reads
  record E, a take lands, then a late state of E (a drop not acknowledged) lands, the pass reads it
  and deletes a version the taker carried. `dead-ends/fences-naming-their-checkpoints.md` is the
  same class: whatever the collector trusts must stay trusted, and the re-read keeps validity
  monotone.

The counterexample `opened` rules out, if readers took the newest epoch with a state as the cell's:
Taker E+1 lists E to p1, writes `state/E+1.0` (from E at p1) and stalls; E+2 takes, lists E to
p2 > p1, and is about to write its own state; E+1's state lands. A pass sees record E+2, no E+2
state, a state of E+1 ending E at p1, and deletes E's segments p1..p2, which E+2 recovered.

## Costs

| | Today | After |
|---|---|---|
| Uploaded commit, S3 | PUT, CAS (2 RTTs, serialised) | PUT, GET (2 RTTs, GETs in parallel) |
| Uploaded commit, GCS | PUT, then a CAS spaced up to ~1 s | PUT, GET |
| Writes of a hot object | one per acknowledgement (grouped) | none |
| Take | GET, CAS | GET, CAS, LIST `state/F.`, GET state, tail walk (1+ GETs, or a LIST), state create, CAS: about +5 serial requests; on GCS the claim and open write one key, so the open waits out its ~1 s spacing |
| First take of a fork or a new cell | GET, CAS | the same: one CAS, no walk |
| A version made | in the acknowledgement's CAS | the acknowledgement, then a state PUT and GET |
| A reader of the cell's progress | 1 GET | 1 GET, 1 LIST, 1 GET; acting on it (trusted), a GET of the record more |

LIST costs like a PUT on S3 and GCS (class A), but only takes, forks and collector passes list, and
they already list.

## Format and ratchet

- **Bucket layout 39**, gated by `storage` 6: the record without progress, and
  `state/<epoch>.<n>`. Corpus cases added: `head-*` of 39 and `state-*`. Every format up to 38 stays
  readable (`From<V38>`: a 38 head reads as a record plus one state built from its `end`,
  `checkpoint`, `versions`, `fast_wal`, and its `runs` up to `end` split into closed runs and the
  current one. `opened`: none for a head never taken (epoch 0) and for a staged promotion not cut
  over (`end == 0` with `promoting`, or v35's `end == 0, token == u64::MAX`); for a deleted head
  (`FINAL`), the epoch of its last run, never `FINAL`; else its epoch).
- **Before the ratchet**, writers keep writing 38 (or what the bucket's gate allows) and acknowledging by CAS (AGENTS.md: the `N`
  encoder stays working), so mixed builds work and rollbacks stay safe.
- **After the ratchet**, a take of a 38 cell writes a 39 record by its CAS (a take writes the
  record anyway); its first state carries what the 38 head named. Nothing is rewritten in place.
  A reader of a 38 head after that never meets one: the record's format says which it is.
- `Bucket::rewritable` and `swaps` stay for 38 writers until a later change retires 38 writing (not
  reading).

## The spec

specs/bucket (Bucket.tla) is rewritten in place (board 16161): `head` is the taking record
(`epoch`, `holder`, `token`, `opened`, `runs`, the closed runs per segment, their length being
`closed_end`), `states` the per-epoch states landed (`[e, n, end, runs, ckpt, vers, dropped]`), each
state's PUT in flight until it lands (`sinflight`), whenever, though its writer has gone. A take is
`Claim` (CAS), `Freeze` (one read: F's newest state, then F's segments walked), `RecoverRead`,
`OpenState` and `OpenCas`; a first take of a cell never opened opens in its claim. An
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
| `openCas` | NoOpenCas: **finds no violation** (below) | ReachesOpenRefused |
| `statesTrusted` | NoStatesTrusted, NothingNeededGone | ReachesMidTakeSkipped, ReachesLateState |
| `collectorReread` | NoCollectorReread, NothingNeededGone | ReachesRereadChanged |
| `contiguousPrefix` | NoContiguousPrefix, NothingNeededGone | ReachesPastEndWalked |
| `droppedNamed` | NoDroppedNamed, DropsStay | ReachesDroppedPastEnd |
| `collectorToStateEnd` | NoCollectorToStateEnd, NothingNeededGone | ReachesPastStateEnd |

An acknowledgement's GET and its answer are one step but where a model names `"ackSplit"`, and a
state lands and counts as it is written but where it names `"lateStates"`: the race models
(NoPrefixBeforeGet, NoStatesTrusted, NoCollectorReread, the open-CAS probes, BucketLateStates)
name them, the rest stay under ten minutes.

States built one at a time on the one before (doc-33's "serialised") hold by construction: a
session has one state in flight (`sput`); that is the code's lock, not a protocol rule.

**`openCas` may not be needed.** With readers taking the cell's epoch from the newest state landed
(no open CAS: the take opens once its first state lands and a GET finds the claim its own),
NoOpenCas finds no violation in its model (3 takes, a pass, checkpoints, late states), nor does
NoOpenCasVersions (a version, its drop, a pass, 3 takes, late states). The counterexample above needs a reader to trust a
state of an epoch the record has moved past, which `statesTrusted` already forbids: a state is
trusted only when the record's epoch is the newest state's, so a crashed taker's late state, of a
lower epoch than the claim, is never trusted, and a taker going on from it carries only what was
acknowledged. If it holds, the open CAS, and with it the second write of the record per take (and
its ~1 s GCS spacing), can go. Not decided: the user's.

**Results (2026-12-05, hotbed, ubu1):** every specs/bucket model holds, every mutation finds
its violation and every reachability model reaches its case, but NoOpenCas and NoOpenCasVersions
(above). Largest: BucketRelocationsForks 7.1M states, 591 s; BucketVersions 5.5M, 267 s;
BucketLateStates 4.9M, 256 s. doc-33's multi-step takes and states pushed five models past ten
minutes; each was cut to the case it is for, its config saying what and why: BucketCompaction one
cell (no fork makes a second), BucketRelocationsForks and BucketVersions one pass, BucketStrays 4
segments and 2 commits (its 6 were for fences gone with TASK-407), BucketTakeovers 3 takings and 4
segments, BucketVersionsTakeovers and BucketLateStates no checkpoints (checkpoints with a pass
were the blow-up; BucketVersions, NoStatesTrusted and NoCollectorReread keep them).

specs/fast-wal (FastWal.tla): the cold head becomes `rec` (`epoch`, `opened`, `closed`) and
`states` (each epoch's active WAL); cold segments land whenever (`coldIF`); a cold acknowledgement
is a GET; a take is `Take` (claim), `Freeze`, fence, `RecoverAndFlush`, `Activate` (state, open
CAS). `keepOldWalInHead` (the claim leaves `opened` at F) and `activateAfterFlush` (open only after
the replay) keep their mutations, recast; new rule `frozenEnd` (NoFrozenEnd: HistoryIsPrefix, a
replayed commit held twice; ReachesLateCold).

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
   acknowledgement (a PUT landing after the take's LIST, a state landing after the open CAS).
5. Measure the uploaded level on S3 and with GCS spacing (the simulated bucket's `rewrites`),
   before and after.
