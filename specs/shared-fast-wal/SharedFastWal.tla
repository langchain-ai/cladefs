-------------------------- MODULE SharedFastWal --------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                *)
(* Use of this source code is governed by a BSD-style license that can be  *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Host-shared multi-cell fast WAL group commit (`storage` v5, `bucket     *)
(* layout` v38, `fast wal` v2): multiple independent cells on a compute    *)
(* host multiplex commits into one appendable zonal stream                 *)
(* `hosts/<h>/wal/<stream>/<seg>` while preserving independent per-cell    *)
(* takeover fencing, per-cell cold heads, and all-cells-acked reclamation. *)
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
(* cleanly, its commits acknowledged cold, lets go of its registration (the *)
(* host moving on to a new stream if it was the last cell of a written one)*)
(* and keeps its taking; its host's next opening, the taking still its     *)
(* (no takeover since), registers it again on the stream its head names,   *)
(* fencing nothing. By sharedDegradeOnFence, which governs a registration  *)
(* on a stream the host moved on from as it governs a fence's survivors,   *)
(* it degrades to cold upload until ReactivateCell moves it to the host's  *)
(* stream (NoDegradeOnReopen: registered on the host's new stream while    *)
(* its head names the old, its commits there lost to a takeover).          *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Cells,          \* independent cells (e.g. {c1, c2})
    Hosts,          \* compute hosts (e.g. {h1, h2})
    MaxCommits,     \* max commits per cell
    MaxSegs,        \* shared segments 0..MaxSegs per stream epoch
    MaxStreams,     \* host stream epochs 1..MaxStreams
    Reopens,        \* whether cells close and their hosts open them again (board 16392)
    Rules           \* enabled protocol rules

AllRules == {
    "sharedReclaimAllCells",
    "sharedDegradeOnFence",
    "sharedFenceBeforeRecover",
    "reactivateAfterCover"
}

ASSUME Rules \subseteq AllRules
ASSUME MaxSegs >= 1
ASSUME MaxStreams >= 2
ASSUME Reopens \in BOOLEAN

R(rule) == rule \in Rules

Segs == 0..MaxSegs
Streams == 1..MaxStreams
CommitIds == 1..MaxCommits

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

VARIABLES
    head,           \* [c \in Cells |-> [owner \in Hosts, up \in Seq, activeStream \in 0..MaxStreams, activeHost \in Hosts]]
    sharedObj,      \* [h \in Hosts |-> [st \in Streams |-> [s \in Segs |-> Seq(Entry)]]]
    hostStream,     \* [h \in Hosts |-> current stream epoch 1..MaxStreams]
    hostSeg,        \* [h \in Hosts |-> current open seg 0..MaxSegs]
    hostAlive,      \* [h \in Hosts |-> BOOLEAN]
    cellLog,        \* [c \in Cells |-> Seq(CommitId) at current owner]
    cellAcked,      \* [c \in Cells |-> set of durable CommitIds told to guest]
    cellStream,     \* [c \in Cells |-> stream epoch on current owner (0 = degraded/cold-only)]
    cellNext,       \* [c \in Cells |-> next commit id 0..MaxCommits]
    multiBatched,   \* BOOLEAN: whether a multi-cell batch landed (for Reaches*)
    reclaimedMulti, \* BOOLEAN: whether a rolled multi-cell segment was reclaimed (for Reaches*)
    reactivated,    \* BOOLEAN: whether a cell degraded by a fence was activated again (Reaches*)
    closed,         \* the cells closed on their owners, each its taking kept for the next opening
    reopened        \* BOOLEAN: whether an opening went on from a kept taking on its stream (Reaches*)

vars == <<head, sharedObj, hostStream, hostSeg, hostAlive, cellLog, cellAcked, cellStream, cellNext, multiBatched, reclaimedMulti, reactivated, closed, reopened>>

RECURSIVE AllSharedCommits(_, _, _, _)
AllSharedCommits(h, st, seg, c) ==
    IF seg = 0 THEN SegCommitsFor(sharedObj[h][st][0], c)
    ELSE AllSharedCommits(h, st, seg - 1, c) \o SegCommitsFor(sharedObj[h][st][seg], c)

RECURSIVE AppendMissing(_, _)
AppendMissing(base, extra) ==
    IF extra = <<>> THEN base
    ELSE IF Head(extra) \in Range(base) THEN AppendMissing(base, Tail(extra))
    ELSE AppendMissing(Append(base, Head(extra)), Tail(extra))

TypeOK ==
    /\ \A c \in Cells : head[c].owner \in Hosts /\ head[c].activeHost \in Hosts
    /\ \A h \in Hosts : hostStream[h] \in Streams /\ hostSeg[h] \in Segs /\ hostAlive[h] \in BOOLEAN
    /\ \A c \in Cells : cellAcked[c] \subseteq CommitIds
    /\ multiBatched \in BOOLEAN
    /\ reclaimedMulti \in BOOLEAN

FirstHost == CHOOSE h \in Hosts : TRUE

Init ==
    /\ head = [c \in Cells |-> [owner |-> FirstHost, up |-> <<>>, activeHost |-> FirstHost, activeStream |-> 1]]
    /\ sharedObj = [h \in Hosts |-> [st \in Streams |-> [s \in Segs |-> <<>>]]]
    /\ hostStream = [h \in Hosts |-> 1]
    /\ hostSeg = [h \in Hosts |-> 0]
    /\ hostAlive = [h \in Hosts |-> TRUE]
    /\ cellLog = [c \in Cells |-> <<>>]
    /\ cellAcked = [c \in Cells |-> {}]
    /\ cellStream = [c \in Cells |-> 1]
    /\ cellNext = [c \in Cells |-> 0]
    /\ multiBatched = FALSE
    /\ reclaimedMulti = FALSE
    /\ reactivated = FALSE
    /\ closed = {}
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
    /\ UNCHANGED <<head, sharedObj, hostStream, hostSeg, hostAlive, cellAcked, cellStream, multiBatched, reclaimedMulti, reactivated, closed, reopened>>

\* Host h multiplexes unacked commits from a non-empty subset S of cells it owns into ONE shared
\* append on `sharedObj[h][hostStream[h]][hostSeg[h]]`.
SharedAppend(h) ==
    LET st == hostStream[h]
        seg == hostSeg[h]
        obj == sharedObj[h][st][seg]
        ready == {c \in Cells :
            head[c].owner = h
            /\ cellStream[c] = st
            /\ Range(cellLog[c]) \ cellAcked[c] # {}}
    IN
    /\ hostAlive[h]
    /\ ready # {}
    /\ ~IsRolled(obj)
    /\ IF IsFenced(obj) THEN
           \* Segment was fenced by a taker of some cell: rotate stream epoch.
           /\ st < MaxStreams
           /\ hostStream' = [hostStream EXCEPT ![h] = st + 1]
           /\ hostSeg' = [hostSeg EXCEPT ![h] = 0]
           /\ cellStream' = [c \in Cells |->
                IF head[c].owner = h /\ cellStream[c] = st THEN
                    IF R("sharedDegradeOnFence") THEN 0 ELSE st + 1
                ELSE cellStream[c]]
           /\ UNCHANGED <<head, sharedObj, hostAlive, cellLog, cellAcked, cellNext, multiBatched, reclaimedMulti, reactivated, closed, reopened>>
       ELSE
           \E S \in ((SUBSET ready) \ {{}}) :
               LET entries == [c \in S |->
                       LET unacked == {i \in 1..Len(cellLog[c]) : cellLog[c][i] \notin cellAcked[c]}
                           first == CHOOSE i \in unacked : \A j \in unacked : i <= j
                       IN SubSeq(cellLog[c], first, Len(cellLog[c]))]
                   rec == [kind |-> "batch", entries |-> entries]
               IN
               /\ sharedObj' = [sharedObj EXCEPT ![h][st][seg] = Append(@, rec)]
               /\ cellAcked' = [c \in Cells |->
                    IF c \in S THEN cellAcked[c] \cup Range(entries[c]) ELSE cellAcked[c]]
               /\ multiBatched' = (multiBatched \/ Cardinality(S) >= 2)
               /\ UNCHANGED <<head, hostStream, hostSeg, hostAlive, cellLog, cellStream, cellNext, reclaimedMulti, reactivated, closed, reopened>>

\* Host h rolls its active shared segment `seg -> seg + 1`.
SharedRoll(h) ==
    LET st == hostStream[h]
        seg == hostSeg[h]
        obj == sharedObj[h][st][seg]
    IN
    /\ hostAlive[h]
    /\ seg < MaxSegs
    /\ obj # <<>>
    /\ ~IsRolled(obj)
    /\ ~IsFenced(obj)
    /\ sharedObj' = [sharedObj EXCEPT ![h][st][seg] = Append(@, [kind |-> "rolled", entries |-> <<>>])]
    /\ hostSeg' = [hostSeg EXCEPT ![h] = seg + 1]
    /\ UNCHANGED <<head, hostStream, hostAlive, cellLog, cellAcked, cellStream, cellNext, multiBatched, reclaimedMulti, reactivated, closed, reopened>>

\* Cold regional uploader acknowledges cell c's commits into `head[c].up`.
ColdAck(c) ==
    LET h == head[c].owner IN
    /\ hostAlive[h]
    /\ Len(head[c].up) < Len(cellLog[c])
    /\ head' = [head EXCEPT ![c].up = cellLog[c]]
    /\ cellAcked' = [cellAcked EXCEPT ![c] = cellAcked[c] \cup Range(cellLog[c])]
    /\ UNCHANGED <<sharedObj, hostStream, hostSeg, hostAlive, cellLog, cellStream, cellNext, multiBatched, reclaimedMulti, reactivated, closed, reopened>>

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
    /\ seg < hostSeg[h]
    /\ EndsWith(obj, "rolled")
    /\ cellsInSeg # {}
    /\ canReclaim
    /\ sharedObj' = [sharedObj EXCEPT ![h][st][seg] = <<[kind |-> "rolled_tombstone", entries |-> <<>>]>>]
    /\ reclaimedMulti' = (reclaimedMulti \/ Cardinality(cellsInSeg) >= 2)
    /\ UNCHANGED <<head, hostStream, hostSeg, hostAlive, cellLog, cellAcked, cellStream, cellNext, multiBatched, reactivated, closed, reopened>>

\* Compute host h crashes (loses volatile memory for all cells it owned).
CrashHost(h) ==
    /\ hostAlive[h]
    /\ hostAlive' = [hostAlive EXCEPT ![h] = FALSE]
    /\ UNCHANGED <<head, sharedObj, hostStream, hostSeg, cellLog, cellAcked, cellStream, cellNext, multiBatched, reclaimedMulti, reactivated, closed, reopened>>

\* Taker `t` independently takes over cell `c` from `oldH`, fences `oldH`'s active shared stream
\* at its tip (`CFWX`), replays ONLY `c`'s commits past `head[c].up`, flushes to `head[c].up`, and
\* activates `c` on `t`'s own shared stream.
TakeoverCell(c, t) ==
    LET oldH == head[c].activeHost
        oldSt == head[c].activeStream
        tipSeg == CHOOSE s \in Segs :
            /\ \A k \in 0..(s - 1) : IsRolled(sharedObj[oldH][oldSt][k])
            /\ (s = MaxSegs \/ ~IsRolled(sharedObj[oldH][oldSt][s]))
        tipObj == sharedObj[oldH][oldSt][tipSeg]
        recovered == AllSharedCommits(oldH, oldSt, tipSeg, c)
        newLog == AppendMissing(head[c].up, recovered)
    IN
    /\ t # head[c].owner
    /\ hostAlive[t]
    /\ sharedObj' =
        IF R("sharedFenceBeforeRecover") /\ ~IsFenced(tipObj) /\ ~IsRolled(tipObj)
        THEN [sharedObj EXCEPT ![oldH][oldSt][tipSeg] = Append(@, [kind |-> "fence", entries |-> <<>>])]
        ELSE sharedObj
    /\ head' = [head EXCEPT ![c] = [owner |-> t, up |-> newLog, activeHost |-> t, activeStream |-> hostStream[t]]]
    /\ cellLog' = [cellLog EXCEPT ![c] = newLog]
    /\ cellStream' = [cellStream EXCEPT ![c] = hostStream[t]]
    \* A taking kept is gone with a takeover: the record no longer its.
    /\ closed' = closed \ {c}
    /\ UNCHANGED <<hostStream, hostSeg, hostAlive, cellAcked, cellNext, multiBatched, reclaimedMulti, reactivated, reopened>>

\* Cell c, degraded to cold upload by a fence of its host's stream, is activated on the host's
\* current stream: its state naming the stream, counted by its GET (doc-33). By
\* reactivateAfterCover, only once every commit it has is acknowledged cold.
ReactivateCell(c) ==
    LET h == head[c].owner IN
    /\ hostAlive[h]
    /\ c \notin closed
    /\ cellStream[c] = 0
    /\ head[c].activeHost = h
    /\ ~R("reactivateAfterCover") \/ Range(cellLog[c]) \subseteq Range(head[c].up)
    /\ head' = [head EXCEPT ![c].activeStream = hostStream[h]]
    /\ cellStream' = [cellStream EXCEPT ![c] = hostStream[h]]
    /\ reactivated' = TRUE
    /\ UNCHANGED <<sharedObj, hostStream, hostSeg, hostAlive, cellLog, cellAcked, cellNext, multiBatched, reclaimedMulti, closed, reopened>>

\* Cell c closes cleanly on its owner h, every commit it has acknowledged cold, keeping its taking:
\* its registration let go of, the host moving on to a new stream if c was the last cell registered
\* on a written one (`SharedFastWalHub::unregister_cell`), as no future cell reuses a stream the
\* collector may sweep.
CloseCell(c) ==
    LET h == head[c].owner
        st == hostStream[h]
        others == {d \in Cells \ closed : d # c /\ head[d].owner = h /\ cellStream[d] = st}
        rotate == cellStream[c] = st /\ sharedObj[h][st][0] # <<>> /\ others = {} /\ st < MaxStreams
    IN
    /\ Reopens
    /\ hostAlive[h]
    /\ c \notin closed
    /\ head[c].activeHost = h
    /\ Range(cellLog[c]) \subseteq Range(head[c].up)
    /\ closed' = closed \cup {c}
    /\ hostStream' = IF rotate THEN [hostStream EXCEPT ![h] = st + 1] ELSE hostStream
    /\ hostSeg' = IF rotate THEN [hostSeg EXCEPT ![h] = 0] ELSE hostSeg
    /\ UNCHANGED <<head, sharedObj, hostAlive, cellLog, cellAcked, cellStream, cellNext, multiBatched, reclaimedMulti, reactivated, reopened>>

\* Host h opens cell c again, going on from the taking it kept (no takeover since): registered on the
\* stream its head names, fencing nothing. The host moved on from that stream, by
\* sharedDegradeOnFence it degrades to cold upload, ReactivateCell moving it to the host's stream
\* once its commits are covered; without, it appends to the host's stream at once.
ReopenCell(c) ==
    LET h == head[c].owner
        st == head[c].activeStream
    IN
    /\ c \in closed
    /\ hostAlive[h]
    /\ closed' = closed \ {c}
    /\ cellStream' = [cellStream EXCEPT ![c] =
                         IF st = hostStream[h] THEN st
                         ELSE IF R("sharedDegradeOnFence") THEN 0
                         ELSE hostStream[h]]
    /\ reopened' = (reopened \/ st = hostStream[h])
    /\ UNCHANGED <<head, sharedObj, hostStream, hostSeg, hostAlive, cellLog, cellAcked, cellNext, multiBatched, reclaimedMulti, reactivated>>

Next ==
    \/ \E c \in Cells : LocalCommit(c) \/ ColdAck(c) \/ ReactivateCell(c)
    \/ \E c \in Cells : CloseCell(c) \/ ReopenCell(c)
    \/ \E h \in Hosts : SharedAppend(h) \/ SharedRoll(h) \/ CrashHost(h)
    \/ \E h \in Hosts, seg \in Segs : ReclaimSharedRolled(h, seg)
    \/ \E c \in Cells, t \in Hosts : TakeoverCell(c, t)

Spec == Init /\ [][Next]_vars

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

\* Reachability negation used by mutations/ReachesReopened.cfg: a cell opened again on its host
\* went on from its kept taking on the stream its head names.
NoReopened == ~reopened

=============================================================================
