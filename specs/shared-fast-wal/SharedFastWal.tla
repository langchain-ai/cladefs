-------------------------- MODULE SharedFastWal --------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                *)
(* Use of this source code is governed by a BSD-style license that can be  *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Host-shared multi-cell fast WAL group commit (`storage` v5, `bucket     *)
(* layout` v38, `fast wal` v2; v3 at `storage` 6): multiple independent    *)
(* cells on a compute host multiplex commits into one appendable zonal     *)
(* stream `hosts/<h>/wal/<stream>/<seg>` while preserving independent      *)
(* per-cell takeover fencing, per-cell cold heads, and all-cells-acked     *)
(* reclamation.                                                            *)
(*                                                                         *)
(* Appends are offset-checked: a host appends at the length it knows of    *)
(* its open segment (`hostLen`), the first append of a segment creating    *)
(* it at offset 0; any other length there (a taker's fence, a tombstone,   *)
(* the segment deleted) fails the append, and the host rotates to its next *)
(* stream epoch. A segment rolls (`CFWS`) before the next one opens, and a *)
(* cell activating on the stream records the segment last opened           *)
(* (`cur_seg`) as the one its taker walks from (`startSeg`): a rolled one, *)
(* in the window before the next opens. A take is two steps: its claim     *)
(* (`TakeBegin`), which reads the cell's trusted state and the target      *)
(* stream it activates on, then its fence and recovery (`TakeFinish`);     *)
(* between, the cell's newest state may be a late one of the old writer's, *)
(* never counted (doc-33, Trusting a state), and its head is untrusted.    *)
(*                                                                         *)
(* Protocol rules (`AllRules`), each tested by a mutation under            *)
(* `specs/shared-fast-wal/mutations/`:                                     *)
(* - sharedReclaimAllCells: a rolled shared segment is overwritten with a  *)
(*   `rolled_tombstone` (`CFTT`) only once EVERY cell whose commits appear *)
(*   in that segment has acknowledged them in its cold head (`head[c].up`).*)
(* - sharedDegradeOnFence: if a taker fences host `h`'s active shared      *)
(*   stream while `h` is still alive, surviving cells on `h` degrade to    *)
(*   cold upload rather than silently appending to an unregistered stream  *)
(*   epoch without updating their cold head (`NoSharedDegradeOnFence`).    *)
(* - sharedFenceBeforeRecover: a taker fences the active shared segment    *)
(*   (`CFWX`) before recovering commits for its cell.                      *)
(* - reactivateAfterCover (doc-33, review 625): a cell degraded by a fence *)
(*   is activated on its host's new stream (its state naming it, counted   *)
(*   by its GET) only once every commit it has is acknowledged cold: a     *)
(*   state switching the stream earlier sends its taker to the new stream  *)
(*   alone, the old one's commits lost (NoReactivateAfterCover).           *)
(*                                                                         *)
(* The same host's next opening (board 16392, `Reopens`): a cell closed    *)
(* cleanly, its commits acknowledged cold, lets go of its registration     *)
(* (the host moving on to a new stream if it was the last cell of a        *)
(* written one, as `unregister_cell` does) and keeps its taking; its       *)
(* host's next opening, the taking still its, registers it again on the    *)
(* stream its head names, fencing nothing. By sharedDegradeOnFence, which  *)
(* governs a registration on a stream the host moved on from as it governs *)
(* a fence's survivors, it degrades to cold upload until ReactivateCell    *)
(* moves it to the host's stream (NoDegradeOnReopen: registered on the     *)
(* host's new stream while its head names the old, its commits there lost  *)
(* to a takeover). A take's claim (TakeBegin) is where the record stops    *)
(* being the closer's: no opening goes on from the kept taking after it,   *)
(* though the cell stays closed on its host, no writer there to write a    *)
(* late state, until the take finishes. A closed cell's state still names  *)
(* its stream, which its next opening registers on: the sweep reads it as  *)
(* it reads any cell's, and keeps the stream.                              *)
(*                                                                         *)
(* The collector's sweep of shared streams without the stream's key        *)
(* (board 16490: fast WAL v3's records are MAC'd under K, which only the   *)
(* cells on the stream hold, so the collector writes none of them; v2's    *)
(* sweep fences a stream itself, board 16165). A sweep observes a stream's *)
(* barrier, scans every cell's trusted state, one cell at a time, and      *)
(* deletes what the barrier allows if no state named the stream:           *)
(* - sweepScansStates: no cell's state names the stream                    *)
(*   (NoSweepScansStates: deleting while one does).                        *)
(* - sweepTrustedStates: a state mid-take is no answer: the sweep gives up *)
(*   (NoSweepTrustedStates: a late state that moved off the stream, the    *)
(*   take carrying the one before, which names it).                        *)
(* - sweepBarrierFirst: the barrier is observed before the scan, as v2's   *)
(*   fence is (`#4057`): a cell activated on the stream after the scan     *)
(*   read it lands nothing past the barrier (NoSweepBarrierFirst).         *)
(* - sweepSupersededWhole: a stream is deleted whole only once a newer     *)
(*   stream epoch of its host has an object: its host's driver moved on    *)
(*   for good, and appends to it no more. Without, the sweep deletes any   *)
(*   stream no state names (NoSweepSupersededWhole): the host's current    *)
(*   stream, a cell activating on it after the scan read that cell.        *)
(* - sweepKeepsFence: the newest stream of its host, its last segment a    *)
(*   fence (`CFWX` at its end, or a `CFTX` in place of the segment), loses *)
(*   its segments before that fence alone: the fence stays, the barrier    *)
(*   against its host creating that segment or appending to it, as v2's    *)
(*   `CFTX` stays (`#4056`); deleting it too (NoSweepKeepsFence) lets a    *)
(*   live host create the segment for a cell whose taker walks from a      *)
(*   segment deleted.                                                      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Cells,          \* independent cells (e.g. {c1, c2})
    Hosts,          \* compute hosts (e.g. {h1, h2}), each one incarnation
    MaxCommits,     \* max commits per cell
    MaxSegs,        \* shared segments 0..MaxSegs per stream epoch
    MaxStreams,     \* host stream epochs 1..MaxStreams
    Sweeps,         \* the collector's sweeps of shared streams (0: none)
    Reopens,        \* whether cells close and their hosts open them again (board 16392)
    Rules           \* enabled protocol rules

AllRules == {
    "sharedReclaimAllCells",
    "sharedDegradeOnFence",
    "sharedFenceBeforeRecover",
    "reactivateAfterCover",
    "sweepScansStates",
    "sweepTrustedStates",
    "sweepBarrierFirst",
    "sweepSupersededWhole",
    "sweepKeepsFence"
}

ASSUME Rules \subseteq AllRules
ASSUME MaxSegs >= 1
ASSUME MaxStreams >= 2
ASSUME Sweeps \in Nat
ASSUME Reopens \in BOOLEAN

R(rule) == rule \in Rules

Segs == 0..MaxSegs
Streams == 1..MaxStreams
CommitIds == 1..MaxCommits

Fence == [kind |-> "fence", entries |-> <<>>]

Range(s) == {s[i] : i \in DOMAIN s}
IsPrefix(a, b) == Len(a) <= Len(b) /\ a = SubSeq(b, 1, Len(a))
EndsWith(seq, k) == Len(seq) > 0 /\ seq[Len(seq)].kind = k
IsRolled(seq) == EndsWith(seq, "rolled") \/ EndsWith(seq, "rolled_tombstone")
IsFenced(seq) == EndsWith(seq, "fence")

RECURSIVE FilterCell(_, _, _)
FilterCell(seq, c, i) ==
    IF i > Len(seq) THEN <<>>
    ELSE IF seq[i].kind = "batch" THEN
        (IF c \in DOMAIN seq[i].entries THEN seq[i].entries[c] ELSE <<>>)
        \o FilterCell(seq, c, i + 1)
    ELSE IF seq[i].kind = "fence" THEN <<>>
    ELSE FilterCell(seq, c, i + 1)

SegCommitsFor(seq, c) == FilterCell(seq, c, 1)

FirstHost == CHOOSE h \in Hosts : TRUE

\* No take of the cell under way.
NoTake == [on |-> FALSE, t |-> FirstHost, host |-> FirstHost, stream |-> 1, start |-> 0,
           up |-> <<>>, tst |-> 1, tseg |-> 0]

\* No late state of the cell's.
NoLate == [on |-> FALSE, activeHost |-> FirstHost, activeStream |-> 1]

\* The collector between sweeps.
ColIdle == [pc |-> "idle", h |-> FirstHost, st |-> 1, mode |-> "whole", k |-> 0, scanned |-> {}]

VARIABLES
    head,           \* [c |-> [owner, up, activeHost, activeStream, startSeg]]: its trusted state
    sharedObj,      \* [h |-> [st |-> [s |-> Seq(Entry)]]]: <<>> for a segment absent
    hostStream,     \* [h |-> current stream epoch 1..MaxStreams]
    hostSeg,        \* [h |-> the segment last opened, `cur_seg`]
    hostNext,       \* [h |-> the segment the next opening opens]
    hostOpen,       \* [h |-> whether a segment is open for appends]
    hostLen,        \* [h |-> the records the host knows its open segment holds]
    hostAlive,      \* [h |-> BOOLEAN]
    cellLog,        \* [c |-> Seq(CommitId) at current owner]
    cellAcked,      \* [c |-> set of durable CommitIds told to guest]
    cellStream,     \* [c |-> stream epoch on current owner (0 = degraded/cold-only)]
    cellNext,       \* [c |-> next commit id 0..MaxCommits]
    pend,           \* [c |-> the take under way: its claim's trusted state and target, or NoTake]
    late,           \* [c |-> a late state, newest but never counted, mid-take, or NoLate]
    col,            \* the collector's sweep under way, or ColIdle
    sweeps,         \* the sweeps begun
    multiBatched,   \* BOOLEAN: whether a multi-cell batch landed (for Reaches*)
    reclaimedMulti, \* BOOLEAN: whether a rolled multi-cell segment was reclaimed (for Reaches*)
    reactivated,    \* BOOLEAN: whether a cell degraded by a fence was activated again (Reaches*)
    closed,         \* the cells closed on their owners, each its taking kept until a claim
    sweptWhole,     \* BOOLEAN: whether a sweep deleted a stream with commits whole (Reaches*)
    sweptBelow,     \* BOOLEAN: whether a sweep deleted commits below a fence (Reaches*)
    reopened        \* BOOLEAN: whether an opening went on from a kept taking (Reaches*)

hostVars == <<hostStream, hostSeg, hostNext, hostOpen, hostLen, hostAlive>>
reachVars == <<multiBatched, reclaimedMulti, reactivated, sweptWhole, sweptBelow, reopened>>
vars == <<head, sharedObj, hostVars, cellLog, cellAcked, cellStream, cellNext, pend, late, col,
          sweeps, closed, reachVars>>

\* The first segment from `s` on that is not rolled (or the last): a taker's walk's tip.
RECURSIVE Tip(_, _, _)
Tip(h, st, s) ==
    IF s < MaxSegs /\ IsRolled(sharedObj[h][st][s]) THEN Tip(h, st, s + 1) ELSE s

\* Cell c's commits in segments `from`..`to` of stream (h, st).
RECURSIVE Walked(_, _, _, _, _)
Walked(h, st, from, to, c) ==
    IF from > to THEN <<>>
    ELSE SegCommitsFor(sharedObj[h][st][from], c) \o Walked(h, st, from + 1, to, c)

RECURSIVE AppendMissing(_, _)
AppendMissing(base, extra) ==
    IF extra = <<>> THEN base
    ELSE IF Head(extra) \in Range(base) THEN AppendMissing(base, Tail(extra))
    ELSE AppendMissing(Append(base, Head(extra)), Tail(extra))

TypeOK ==
    /\ \A c \in Cells : head[c].owner \in Hosts /\ head[c].activeHost \in Hosts
    /\ \A c \in Cells : head[c].startSeg \in Segs
    /\ \A h \in Hosts : hostStream[h] \in Streams /\ hostSeg[h] \in Segs /\ hostAlive[h] \in BOOLEAN
    /\ \A h \in Hosts : hostNext[h] \in 0..(MaxSegs + 1) /\ hostOpen[h] \in BOOLEAN
    /\ \A c \in Cells : cellAcked[c] \subseteq CommitIds
    /\ col.pc \in {"idle", "scan"}
    /\ closed \subseteq Cells
    /\ multiBatched \in BOOLEAN
    /\ reclaimedMulti \in BOOLEAN

Init ==
    /\ head = [c \in Cells |-> [owner |-> FirstHost, up |-> <<>>, activeHost |-> FirstHost,
                                activeStream |-> 1, startSeg |-> 0]]
    /\ sharedObj = [h \in Hosts |-> [st \in Streams |-> [s \in Segs |-> <<>>]]]
    /\ hostStream = [h \in Hosts |-> 1]
    /\ hostSeg = [h \in Hosts |-> 0]
    /\ hostNext = [h \in Hosts |-> 0]
    /\ hostOpen = [h \in Hosts |-> FALSE]
    /\ hostLen = [h \in Hosts |-> 0]
    /\ hostAlive = [h \in Hosts |-> TRUE]
    /\ cellLog = [c \in Cells |-> <<>>]
    /\ cellAcked = [c \in Cells |-> {}]
    /\ cellStream = [c \in Cells |-> 1]
    /\ cellNext = [c \in Cells |-> 0]
    /\ pend = [c \in Cells |-> NoTake]
    /\ late = [c \in Cells |-> NoLate]
    /\ col = ColIdle
    /\ sweeps = 0
    /\ multiBatched = FALSE
    /\ reclaimedMulti = FALSE
    /\ reactivated = FALSE
    /\ sweptWhole = FALSE
    /\ closed = {}
    /\ sweptBelow = FALSE
    /\ reopened = FALSE

\* Cell c commits locally into memory on its owning host.
LocalCommit(c) ==
    LET h == head[c].owner IN
    /\ hostAlive[h]
    /\ c \notin closed
    /\ cellNext[c] < MaxCommits
    /\ LET id == cellNext[c] + 1 IN
       /\ cellNext' = [cellNext EXCEPT ![c] = id]
       /\ cellLog' = [cellLog EXCEPT ![c] = Append(@, id)]
    /\ UNCHANGED <<head, sharedObj, hostVars, cellAcked, cellStream, pend, late, col, sweeps,
                   closed, reachVars>>

\* Host h's driver begins its next stream epoch (`begin`), no segment of it open nor written.
BeginNext(h) ==
    /\ hostStream[h] < MaxStreams
    /\ hostStream' = [hostStream EXCEPT ![h] = @ + 1]
    /\ hostSeg' = [hostSeg EXCEPT ![h] = 0]
    /\ hostNext' = [hostNext EXCEPT ![h] = 0]
    /\ hostOpen' = [hostOpen EXCEPT ![h] = FALSE]
    /\ hostLen' = [hostLen EXCEPT ![h] = 0]

\* Whether host h's driver opened a segment of its current stream (`stream_written`).
Written(h) == hostOpen[h] \/ hostNext[h] > 0

\* Host h moves on to its next stream epoch: its cells on the old one degrade to cold upload
\* (sharedDegradeOnFence), or, without, follow it unregistered.
Rotate(h) ==
    LET st == hostStream[h] IN
    /\ BeginNext(h)
    /\ cellStream' = [c \in Cells |->
         IF head[c].owner = h /\ cellStream[c] = st THEN
             IF R("sharedDegradeOnFence") THEN 0 ELSE st + 1
         ELSE cellStream[c]]

\* Host h multiplexes unacked commits from a non-empty subset S of cells it owns into ONE shared
\* append, offset-checked, at the end it knows of its open segment, or creating the next segment
\* at offset 0. Another length there fails it: the host rotates.
SharedAppend(h) ==
    LET st == hostStream[h]
        seg == IF hostOpen[h] THEN hostSeg[h] ELSE hostNext[h]
        known == IF hostOpen[h] THEN hostLen[h] ELSE 0
        ready == {c \in Cells :
            head[c].owner = h
            /\ c \notin closed
            /\ cellStream[c] = st
            /\ Range(cellLog[c]) \ cellAcked[c] # {}}
    IN
    /\ hostAlive[h]
    /\ ready # {}
    /\ seg <= MaxSegs
    /\ IF Len(sharedObj[h][st][seg]) # known THEN
           \* A taker's fence, a tombstone, or the segment deleted: rotate the stream epoch.
           /\ Rotate(h)
           /\ UNCHANGED <<head, sharedObj, hostAlive, cellLog, cellAcked, cellNext, pend, late, col,
                          sweeps, closed, reachVars>>
       ELSE
           \E S \in ((SUBSET ready) \ {{}}) :
               LET entries == [c \in S |->
                       LET unacked == {i \in 1..Len(cellLog[c]) : cellLog[c][i] \notin cellAcked[c]}
                           first == CHOOSE i \in unacked : \A j \in unacked : i <= j
                       IN SubSeq(cellLog[c], first, Len(cellLog[c]))]
                   rec == [kind |-> "batch", entries |-> entries]
               IN
               /\ sharedObj' = [sharedObj EXCEPT ![h][st][seg] = Append(@, rec)]
               /\ hostSeg' = [hostSeg EXCEPT ![h] = seg]
               /\ hostOpen' = [hostOpen EXCEPT ![h] = TRUE]
               /\ hostLen' = [hostLen EXCEPT ![h] = known + 1]
               /\ cellAcked' = [c \in Cells |->
                    IF c \in S THEN cellAcked[c] \cup Range(entries[c]) ELSE cellAcked[c]]
               /\ multiBatched' = (multiBatched \/ Cardinality(S) >= 2)
               /\ UNCHANGED <<head, hostStream, hostNext, hostAlive, cellLog, cellStream,
                              cellNext, pend, late, col, sweeps, closed, reclaimedMulti,
                              reactivated, sweptWhole, sweptBelow, reopened>>

\* Host h rolls its open shared segment (`CFWS`, offset-checked); the next opens with the next
\* append, and until then cells activating record the rolled one.
SharedRoll(h) ==
    LET st == hostStream[h]
        seg == hostSeg[h]
        obj == sharedObj[h][st][seg]
    IN
    /\ hostAlive[h]
    /\ hostOpen[h]
    /\ seg < MaxSegs
    /\ Len(obj) = hostLen[h]
    /\ sharedObj' = [sharedObj EXCEPT ![h][st][seg] = Append(@, [kind |-> "rolled", entries |-> <<>>])]
    /\ hostOpen' = [hostOpen EXCEPT ![h] = FALSE]
    /\ hostNext' = [hostNext EXCEPT ![h] = seg + 1]
    /\ hostLen' = [hostLen EXCEPT ![h] = 0]
    /\ UNCHANGED <<head, hostStream, hostSeg, hostAlive, cellLog, cellAcked, cellStream, cellNext,
                   pend, late, col, sweeps, closed, reachVars>>

\* Cold regional uploader acknowledges cell c's commits into `head[c].up`; not once a take of the
\* cell claimed it, which fences the writer's states.
ColdAck(c) ==
    LET h == head[c].owner IN
    /\ hostAlive[h]
    /\ ~pend[c].on
    /\ Len(head[c].up) < Len(cellLog[c])
    /\ head' = [head EXCEPT ![c].up = cellLog[c]]
    /\ cellAcked' = [cellAcked EXCEPT ![c] = cellAcked[c] \cup Range(cellLog[c])]
    /\ UNCHANGED <<sharedObj, hostVars, cellLog, cellStream, cellNext, pend, late, col, sweeps,
                   closed, reachVars>>

\* Host h reclaims a rolled shared segment `seg` by overwriting with `rolled_tombstone` (`CFTT`).
\* Under `sharedReclaimAllCells`, EVERY cell with commits in `obj` must have `head[c].up` cover
\* them; without that rule, reclaiming once ANY one cell's cold head covers it loses the other cell!
ReclaimSharedRolled(h, seg) ==
    LET st == hostStream[h]
        obj == sharedObj[h][st][seg]
        cellsInSeg == {c \in Cells : SegCommitsFor(obj, c) # <<>>}
        canReclaim ==
            IF R("sharedReclaimAllCells")
            THEN \A c \in cellsInSeg : Range(SegCommitsFor(obj, c)) \subseteq Range(head[c].up)
            ELSE \E c \in cellsInSeg : Range(SegCommitsFor(obj, c)) \subseteq Range(head[c].up)
    IN
    /\ hostAlive[h]
    /\ EndsWith(obj, "rolled")
    /\ cellsInSeg # {}
    /\ canReclaim
    /\ sharedObj' = [sharedObj EXCEPT ![h][st][seg] = <<[kind |-> "rolled_tombstone", entries |-> <<>>]>>]
    /\ reclaimedMulti' = (reclaimedMulti \/ Cardinality(cellsInSeg) >= 2)
    /\ UNCHANGED <<head, hostVars, cellLog, cellAcked, cellStream, cellNext, pend, late, col, sweeps,
                   closed, multiBatched, reactivated, sweptWhole, sweptBelow, reopened>>

\* Compute host h crashes (loses volatile memory for all cells it owned).
CrashHost(h) ==
    /\ hostAlive[h]
    /\ hostAlive' = [hostAlive EXCEPT ![h] = FALSE]
    /\ UNCHANGED <<head, sharedObj, hostStream, hostSeg, hostNext, hostOpen, hostLen, cellLog,
                   cellAcked, cellStream, cellNext, pend, late, col, sweeps, closed, reachVars>>

\* Taker `t` claims cell `c`: it reads c's trusted state (the stream to fence and recover, the
\* segment to walk from, the progress acknowledged cold) and the stream it activates c on, t's
\* current one and the segment t last opened (`current_stream`, read before the recovery). The
\* old writer's states count no more (ColdAck); its fast WAL appends land until the fence. The
\* record is the closer's no more: a cell closed on its owner, its taking kept, opens there from it
\* no more (ReopenCell), though it stays closed, no writer there, until the take finishes.
TakeBegin(c, t) ==
    /\ ~pend[c].on
    /\ t # head[c].owner
    /\ hostAlive[t]
    /\ pend' = [pend EXCEPT ![c] = [on |-> TRUE, t |-> t, host |-> head[c].activeHost,
                                    stream |-> head[c].activeStream, start |-> head[c].startSeg,
                                    up |-> head[c].up, tst |-> hostStream[t], tseg |-> hostSeg[t]]]
    /\ UNCHANGED <<head, sharedObj, hostVars, cellLog, cellAcked, cellStream, cellNext, late, col,
                   sweeps, closed, reachVars>>

\* The take fences the old stream at its tip, walked from the claimed state's segment (`CFWX`, or
\* a `CFTX` in place of a segment absent), replays ONLY c's commits past the claimed progress, and
\* activates c on the target stream it read: registered there if it is still t's current stream,
\* degraded if t moved on meanwhile (`register_cell`'s stale check).
TakeFinish(c) ==
    LET p == pend[c]
        t == p.t
        tip == Tip(p.host, p.stream, p.start)
        tipObj == sharedObj[p.host][p.stream][tip]
        recovered == Walked(p.host, p.stream, p.start, tip, c)
        newLog == AppendMissing(p.up, recovered)
    IN
    /\ p.on
    /\ hostAlive[t]
    /\ sharedObj' =
        IF R("sharedFenceBeforeRecover") /\ ~IsFenced(tipObj) /\ ~IsRolled(tipObj)
        THEN [sharedObj EXCEPT ![p.host][p.stream][tip] = Append(@, Fence)]
        ELSE sharedObj
    /\ head' = [head EXCEPT ![c] = [owner |-> t, up |-> newLog, activeHost |-> t,
                                    activeStream |-> p.tst, startSeg |-> p.tseg]]
    /\ cellLog' = [cellLog EXCEPT ![c] = newLog]
    /\ cellStream' = [cellStream EXCEPT ![c] =
         IF p.tst = hostStream[t] \/ ~R("sharedDegradeOnFence") THEN hostStream[t] ELSE 0]
    /\ pend' = [pend EXCEPT ![c] = NoTake]
    /\ late' = [late EXCEPT ![c] = NoLate]
    \* The cell open on its taker, closed on its old owner no more.
    /\ closed' = closed \ {c}
    /\ UNCHANGED <<hostVars, cellAcked, cellNext, col, sweeps, reachVars>>

\* Cell c, degraded to cold upload by a fence of its host's stream, is activated on the host's
\* current stream: its state naming the stream, counted by its GET (doc-33). By
\* reactivateAfterCover, only once every commit it has is acknowledged cold.
ReactivateCell(c) ==
    LET h == head[c].owner IN
    /\ hostAlive[h]
    /\ ~pend[c].on
    /\ c \notin closed
    /\ cellStream[c] = 0
    /\ head[c].activeHost = h
    /\ ~R("reactivateAfterCover") \/ Range(cellLog[c]) \subseteq Range(head[c].up)
    /\ head' = [head EXCEPT ![c].activeStream = hostStream[h], ![c].startSeg = hostSeg[h]]
    /\ cellStream' = [cellStream EXCEPT ![c] = hostStream[h]]
    /\ reactivated' = TRUE
    /\ UNCHANGED <<sharedObj, hostVars, cellLog, cellAcked, cellNext, pend, late, col, sweeps,
                   closed, multiBatched, reclaimedMulti, sweptWhole, sweptBelow, reopened>>

\* A late state of a writer whose cell a take claimed (doc-33): degraded by a fence, it uploads its
\* commits cold, then reactivates onto its host's current stream, writing states never counted (the
\* claim fences them): nothing acknowledged, nothing registered, but its cell's newest state, past
\* the trusted one the take carries (`head`). Of interest to a reader of states alone: the sweep.
\* A cell closed on its owner has no writer there to write one.
LateMove(c) ==
    LET h == head[c].owner IN
    /\ Sweeps > 0
    /\ pend[c].on
    /\ hostAlive[h]
    /\ c \notin closed
    /\ cellStream[c] = 0
    /\ head[c].activeHost = h
    /\ hostStream[h] # (IF late[c].on THEN late[c].activeStream ELSE head[c].activeStream)
    /\ late' = [late EXCEPT ![c] = [on |-> TRUE, activeHost |-> h, activeStream |-> hostStream[h]]]
    /\ UNCHANGED <<head, sharedObj, hostVars, cellLog, cellAcked, cellStream, cellNext, pend, col,
                   sweeps, closed, reachVars>>

\* Cell c closes cleanly on its owner h, every commit it has acknowledged cold, keeping its taking:
\* its registration let go of (`cellStream` 0: no stream), the host moving on to a new stream if c
\* was the last cell registered on a written one (`SharedFastWalHub::unregister_cell`), as no future
\* cell reuses a stream the collector may sweep. It writes no state: its state still names its
\* stream. A take may have claimed it already, unknown to its writer.
CloseCell(c) ==
    LET h == head[c].owner
        st == hostStream[h]
        others == {d \in Cells \ closed : d # c /\ head[d].owner = h /\ cellStream[d] = st}
    IN
    /\ Reopens
    /\ hostAlive[h]
    /\ c \notin closed
    /\ head[c].activeHost = h
    /\ Range(cellLog[c]) \subseteq Range(head[c].up)
    /\ closed' = closed \cup {c}
    /\ cellStream' = [cellStream EXCEPT ![c] = 0]
    /\ IF cellStream[c] = st /\ Written(h) /\ others = {} /\ st < MaxStreams
       THEN BeginNext(h)
       ELSE UNCHANGED <<hostStream, hostSeg, hostNext, hostOpen, hostLen>>
    /\ UNCHANGED <<head, sharedObj, hostAlive, cellLog, cellAcked, cellNext, pend, late, col, sweeps,
                   reachVars>>

\* Host h opens cell c again, going on from the taking it kept, no take having claimed the cell
\* since: registered on the stream its head names, fencing nothing, writing no state. The host moved
\* on from that stream, by sharedDegradeOnFence it degrades to cold upload, ReactivateCell moving
\* it to the host's stream once its commits are covered; without, it appends to the host's stream
\* at once.
ReopenCell(c) ==
    LET h == head[c].owner
        st == head[c].activeStream
    IN
    /\ c \in closed
    /\ ~pend[c].on
    /\ hostAlive[h]
    /\ closed' = closed \ {c}
    /\ cellStream' = [cellStream EXCEPT ![c] =
                         IF st = hostStream[h] THEN st
                         ELSE IF R("sharedDegradeOnFence") THEN 0
                         ELSE hostStream[h]]
    /\ reopened' = (reopened \/ st = hostStream[h])
    /\ UNCHANGED <<head, sharedObj, hostVars, cellLog, cellAcked, cellNext, pend, late, col, sweeps,
                   multiBatched, reclaimedMulti, reactivated, sweptWhole, sweptBelow>>

(***************************************************************************)
(* The collector's sweep of shared streams, keyless (board 16490).         *)
(***************************************************************************)

\* Whether stream (h, st) has an object: listed.
Listed(h, st) == \E s \in Segs : sharedObj[h][st][s] # <<>>

\* The last segment of a listed stream.
TailSeg(h, st) ==
    CHOOSE s \in Segs :
        sharedObj[h][st][s] # <<>> /\ \A s2 \in Segs : s2 > s => sharedObj[h][st][s2] = <<>>

\* A newer stream epoch of the host has an object: its driver moved on for good.
Superseded(h, st) == \E st2 \in Streams : st2 > st /\ Listed(h, st2)

\* The last segment a fence, with a segment before it to delete.
FencedBelow(h, st) ==
    /\ Listed(h, st)
    /\ IsFenced(sharedObj[h][st][TailSeg(h, st)])
    /\ \E s \in Segs : s < TailSeg(h, st) /\ sharedObj[h][st][s] # <<>>

\* What allows a sweep of mode `mode` of stream (h, st).
Barrier(h, st, mode) ==
    IF mode = "whole" THEN Listed(h, st) /\ (~R("sweepSupersededWhole") \/ Superseded(h, st))
    ELSE FencedBelow(h, st)

\* A sweep begins: it lists a stream and observes its barrier (sweepBarrierFirst).
ColObserve(h, st, mode) ==
    /\ sweeps < Sweeps
    /\ col.pc = "idle"
    /\ Listed(h, st)
    /\ ~R("sweepBarrierFirst") \/ Barrier(h, st, mode)
    /\ col' = [pc |-> "scan", h |-> h, st |-> st, mode |-> mode, k |-> TailSeg(h, st),
               scanned |-> {}]
    /\ sweeps' = sweeps + 1
    /\ UNCHANGED <<head, sharedObj, hostVars, cellLog, cellAcked, cellStream, cellNext, pend, late,
                   closed, reachVars>>

\* Cell c's newest state, as a reader of its states finds it: a late one, mid-take, if any. A cell
\* closed on its owner is read as any: its state names the stream its next opening registers on.
Newest(c) == IF late[c].on THEN late[c] ELSE head[c]

\* The sweep reads cell c's state: mid-take, it gives up (sweepTrustedStates); naming the stream,
\* it gives up (sweepScansStates).
ColScan(c) ==
    /\ col.pc = "scan"
    /\ c \notin col.scanned
    /\ col' =
        IF R("sweepTrustedStates") /\ pend[c].on THEN ColIdle
        ELSE IF R("sweepScansStates")
                /\ Newest(c).activeHost = col.h /\ Newest(c).activeStream = col.st
        THEN ColIdle
        ELSE [col EXCEPT !.scanned = @ \cup {c}]
    /\ UNCHANGED <<head, sharedObj, hostVars, cellLog, cellAcked, cellStream, cellNext, pend, late,
                   sweeps, closed, reachVars>>

\* Every cell read, none naming the stream: the sweep deletes the stream whole, or its segments
\* before its fence (and the fence too, without sweepKeepsFence).
ColDelete ==
    LET h == col.h
        st == col.st
        k == IF R("sweepBarrierFirst") THEN col.k ELSE TailSeg(h, st)
        gone(s) == IF col.mode = "whole" THEN s <= k
                   ELSE s < k \/ (s = k /\ ~R("sweepKeepsFence"))
        deleted == {s \in Segs :
            gone(s) /\ \E c \in Cells : SegCommitsFor(sharedObj[h][st][s], c) # <<>>}
    IN
    /\ col.pc = "scan"
    /\ col.scanned = Cells
    /\ R("sweepBarrierFirst") \/ Barrier(h, st, col.mode)
    /\ sharedObj' = [sharedObj EXCEPT ![h][st] = [s \in Segs |-> IF gone(s) THEN <<>> ELSE @[s]]]
    /\ col' = ColIdle
    /\ sweptWhole' = (sweptWhole \/ (col.mode = "whole" /\ deleted # {}))
    /\ sweptBelow' = (sweptBelow \/ (col.mode = "below" /\ deleted # {}))
    /\ UNCHANGED <<head, hostVars, cellLog, cellAcked, cellStream, cellNext, pend, late, sweeps,
                   closed, multiBatched, reclaimedMulti, reactivated, reopened>>

Next ==
    \/ \E c \in Cells : LocalCommit(c) \/ ColdAck(c) \/ ReactivateCell(c) \/ TakeFinish(c)
                        \/ LateMove(c) \/ ColScan(c) \/ CloseCell(c) \/ ReopenCell(c)
    \/ \E h \in Hosts : SharedAppend(h) \/ SharedRoll(h) \/ CrashHost(h)
    \/ \E h \in Hosts, seg \in Segs : ReclaimSharedRolled(h, seg)
    \/ \E c \in Cells, t \in Hosts : TakeBegin(c, t)
    \/ \E h \in Hosts, st \in Streams, mode \in {"whole", "below"} : ColObserve(h, st, mode)
    \/ ColDelete

Spec == Init /\ [][Next]_vars

\* The cells are interchangeable: nothing of the spec, nor any invariant, tells one from another
\* (a model may check one state of each permutation of them, `SYMMETRY CellSymmetry`).
CellSymmetry == Permutations(Cells)

\* Every durable commit acknowledged to any cell's guest survives in its current owner's log.
DurableSurvives ==
    \A c \in Cells : cellAcked[c] \subseteq Range(cellLog[c])

\* Cold head is always a prefix of the current owner's log.
HistoryIsPrefix ==
    \A c \in Cells : IsPrefix(head[c].up, cellLog[c])

\* Reachability negation used by mutations/ReachesSharedBatchAndReclaim.cfg.
NoMultiCellBatchReclaimed == ~(multiBatched /\ reclaimedMulti)

\* Reachability negation used by mutations/ReachesReactivated.cfg.
NoReactivated == ~reactivated

\* Reachability negations used by mutations/ReachesSweptWhole.cfg and ReachesSweptBelow.cfg.
NoSweptWhole == ~sweptWhole
NoSweptBelow == ~sweptBelow

\* Reachability negation used by mutations/ReachesReopened.cfg: a cell opened again on its host
\* went on from its kept taking on the stream its head names.
NoReopened == ~reopened

\* Reachability negation used by mutations/ReachesSweepMeetsClosed.cfg: a sweep of a superseded
\* stream, its barrier observed, is yet to read the state of a cell closed on its host, which names
\* the stream (and keeps it).
NoSweepMeetsClosed ==
    ~(col.pc = "scan" /\ col.mode = "whole"
      /\ \E c \in closed : c \notin col.scanned /\ head[c].activeHost = col.h
                          /\ head[c].activeStream = col.st)

=============================================================================
