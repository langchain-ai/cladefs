---------------------------- MODULE FastWal ----------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                  *)
(* Use of this source code is governed by a BSD-style license that can be *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Fast-WAL commits (doc-29): low-latency (~2-3 ms) host-loss-proof        *)
(* commits using an appendable object store (S3 Express One Zone via       *)
(* PutObject x-amz-write-offset-bytes, or GCS Rapid Storage via            *)
(* BidiWriteObject) with ZERO load-bearing local SSD state on compute      *)
(* hosts.                                                                  *)
(*                                                                         *)
(* What is modelled, per doc-29:                                           *)
(*                                                                         *)
(* - The cold regional bucket holds the cell's taking record (`rec`,      *)
(*   doc-33: its epoch), each epoch's state (`states`: its active fast-WAL *)
(*   epoch and the history of the epochs closed before it; the newest      *)
(*   epoch with one is the opened one), each epoch's cold segments (`cold`, *)
(*   landing whenever, though                                              *)
(*   their writer has gone: `coldIF`), and large extents (`coldExt`:       *)
(*   extents >= threshold uploaded directly to the cold bucket so they     *)
(*   never traverse or bloat the fast zonal bucket).                       *)
(* - A cold commit is acknowledged by a GET of the record after its        *)
(*   segment landed (doc-33), not by a swap: the record names the writer's *)
(*   epoch still.                                                          *)
(* - The fast zonal bucket holds appendable WAL objects `walObj[ep][seg]`  *)
(*   (`0..MaxSegs`), each bounded to at most `MaxParts` appends (S3        *)
(*   Express's 10,000-part cap modelled in miniature). Every append carries*)
(*   its expected offset (`off`), rejected unless `off = Len(obj)`.        *)
(* - Adaptive group-commit batching: a serving writer commits 1..K commits *)
(*   into its in-memory log and appends any contiguous batch `from..to` in *)
(*   a single fast-WAL append request (`inFlight`).                        *)
(* - Large-write optimization: a large commit's extent is uploaded directly*)
(*   to `coldExt` BEFORE the fast-WAL batch referencing it is sent; the    *)
(*   collector (`GcCold`) protects unacknowledged large extents of both    *)
(*   `head.epoch` and `head.wal`.                                          *)
(* - Takeover (doc-33 around doc-29): claims the record's next epoch, its  *)
(*   epoch opened left at F (`Take`); freezes F's end once: F's state's    *)
(*   active WAL and F's cold segments landed (`Freeze`); fences the old    *)
(*   WAL (walking past `rolled` segments and appending `fence` at the      *)
(*   open/empty segment); replays its commits past the frozen end         *)
(*   (copying any unacked large extents to the new epoch), flushed as the *)
(*   taker's own cold segments; then its first state, naming its own WAL *)
(*   and F closed at the frozen end, open once it landed and a GET finds   *)
(*   the claim its own (`Activate`; no open swap, 2026-12-05).             *)
(* - Failures: compute hosts can crash at any point (`CrashHost`), losing  *)
(*   all in-memory and local disk state; in-flight network requests from   *)
(*   zombie or crashed writers remain in `inFlight` and may arrive late.   *)
(*                                                                         *)
(* Protocol rules (`AllRules`), each tested by a mutation under            *)
(* specs/fast-wal/mutations/ that removes it and expects TLC to catch it:  *)
(*                                                                         *)
(* - fenceBeforeRecover: taker fences old WAL before recovering (NoFence). *)
(* - offsetChecked: fast bucket checks expected offset on every append     *)
(*   (NoOffsetCheck).                                                      *)
(* - rollBeforeNext: writer waits for `rolled` to land on `seg` before     *)
(*   opening `seg + 1` (NoRollBeforeNext).                                 *)
(* - fenceFollowsRoll: taker seeing `rolled` on `seg` continues fencing at *)
(*   `seg + 1` (NoFenceFollowsRoll).                                       *)
(* - rollBeforeLimit: writer stops appending batches to `seg` while at     *)
(*   least one part slot remains for `rolled` or `fence`                   *)
(*   (NoRollBeforeLimit).                                                  *)
(* - keepOldWalInHead: `Take` leaves F the epoch opened, its state naming *)
(*   the old WAL, until the taker's own state lands in `Activate`          *)
(*   (ClearWalOnTake: the claim writes the taker's state at once).         *)
(* - activateAfterFlush: the take's first state and open come only after   *)
(*   the old WAL's commits are flushed cold (ActivateBeforeFlush).         *)
(* - trustedCleanup (doc-33's statesTrusted, for the zonal sweep and cold  *)
(*   GC): nothing is deleted while a take is mid-way (the record's epoch   *)
(*   past the newest state's): a superseded taker's state, landed, may be  *)
(*   the newest then, naming its own WAL and extents it copied (NoTrusted- *)
(*   Cleanup: GC deletes such an extent; ReachesSupersededNewest).         *)
(* - zonalMade (doc-33, cells made off the bucket path): a cell made at the *)
(*   Fast WAL level is told made once its zonal made record (`zmade`) is   *)
(*   appended, before its cold record exists; a taker finding no cold      *)
(*   record goes by the zonal one, creating the cold record at its own     *)
(*   epoch and replaying the maker's WAL, which fences the maker           *)
(*   (NoZonalMade: the taker takes the cell for a new one, losing the      *)
(*   maker's commits).                                                     *)
(* - madeCompleted (board 16393): the sweep of a zonal made record no cold *)
(*   record follows completes its making, as its maker would: the cold     *)
(*   record, create-if-absent, then the maker's first state naming its     *)
(*   WAL. It never deletes the made record of a cell with no cold record:  *)
(*   a taker may yet come, and the maker may yet live, its age bound       *)
(*   (`MakeTimeout`) only sparing a live maker the fence (SweepDeletesMade:*)
(*   doc-33's first rule, deleting one whose maker is gone, loses a cell   *)
(*   told made).                                                           *)
(* - levelInRecord (board 16425): the taking record names the level the    *)
(*   cell was made at, so that a host that can't serve the Fast WAL level  *)
(*   (no Fast WAL configuration, or an allowlist without the maker's zonal *)
(*   bucket: it finds no zonal made record) refuses the take, whatever     *)
(*   states there are (NoLevelInRecord: a record whose opened epoch has no *)
(*   state says nothing of the level; such a host takes it at the Ordered  *)
(*   level, replaying no WAL and telling its commits from its memory: a    *)
(*   commit told durable is lost; ReachesLevelRefused).                    *)
(* - madeKeptForState: a zonal made record is deleted (its maker's, its    *)
(*   taker's or the sweep's delete) only once a state of the cell exists:  *)
(*   a taker going by a record with no state reads it for the WAL of the   *)
(*   epoch opened (ForgetMadeOnRecord: deleted once the cold record exists,*)
(*   the taker of a record with no state replays nothing of the maker's).  *)
(* - forkToldAfterMade (board 16393): a fork's child made at the Fast WAL  *)
(*   level (its zonal made record the child's record, being made) tells no *)
(*   commit before its fork is made, the reference and the version read   *)
(*   again behind it (ForkToldEarly: its version dropped, the fork fails   *)
(*   and the child goes, a commit told).                                   *)
(* - takeMadeFork: a taker of a fork's child being made, its record found  *)
(*   cold or created going by the zonal made record, makes the fork first  *)
(*   (TakeForking: it serves the child unmade, a commit told, and the fork *)
(*   fails, its version dropped).                                          *)
(* - giveUpUnmadeOnly: a fork's failed check gives its child up only while *)
(*   its record is still being made (GiveUpMadeFork: a check of a record   *)
(*   read being made, failing once another made the fork and its version  *)
(*   was dropped, deletes a child served, a commit told).                  *)
(* - madeReadBeforeClaim: a taker reads the zonal made record before its   *)
(*   claim, and goes by what it read at its freeze (MadeReadAtFreeze: read *)
(*   at the freeze, a superseded taker's state having let it go meanwhile, *)
(*   the epoch it goes on from, chosen at its claim, has no state, and it  *)
(*   fences no WAL).                                                       *)
(* - frozenEnd: the replay deduplicates against F's end frozen before the  *)
(*   fence, and the open closes F there; a cold segment of F landing after *)
(*   is garbage (NoFrozenEnd: F closed at its end re-read at the open, the *)
(*   replayed commit then held twice; review 625).                         *)
(* - largeBeforeWal: a large commit's extent must land in `coldExt` before *)
(*   any fast-WAL batch naming it is sent (WalBeforeLarge).                *)
(* - protectWalEpoch: `GcCold` keeps unnamed `coldExt` of the opened      *)
(*   epoch's active WAL as well as the record's epoch                      *)
(*   (GcDeletesWalExtents).                                                *)
(* - deleteWalAfterAck: writer deletes a rolled WAL object only after      *)
(*   its GETs acknowledged all commits in it cold (DeleteWalBeforeAck).    *)
(* - sweepOnlySuperseded: fast-WAL sweeper reclaims `walObj[ep]` only when *)
(*   `ep < rec.epoch /\ ep #` the opened epoch's active WAL               *)
(*   (SweepByHeadEpoch).                                                   *)
(* - tombstoneOnSweep: sweeping a superseded WAL object overwrites it with *)
(*   a tiny Fence tombstone (size between 0 and HEADER_LEN) rather than    *)
(*   deleting it to empty, so a delayed zombie `offset = 0` append cannot  *)
(*   resurrect the object without its fence (SweepDeletesFence; found by   *)
(*   TLC on the very first run of FastWalUploads!).                        *)
(* - rolledTombstoneOnDelete: reclaiming a rolled, head-acked WAL segment  *)
(*   overwrites it with a tiny Rolled tombstone rather than Fence or empty,*)
(*   so a taker still walks forward to `seg + 1` while blocking delayed    *)
(*   `offset = 0` retries (DeleteClearsRolled).                            *)
(* - walContiguous: fast-WAL appends never skip a commit not already      *)
(*   acknowledged cold (WalSkipsUnacked).                                  *)
(*                                                                         *)
(* The same host's next opening (board 16392, doc-33 "Cells made off the   *)
(* bucket path"): a writer closing cleanly keeps its taking in its host's  *)
(* memory (`Close`: the session "kept", lost with the host), and the       *)
(* host's next opening goes on from it at the same epoch while the record  *)
(* still names that epoch (`Resume`, the code's `Takings::take` and        *)
(* `head::Read::left_by`): no claim, no fence, its epoch's WAL continued   *)
(* at the segment the kept taking names, its history the cell's as the     *)
(* bucket holds it. A writer resumed after a take is a zombie as any, its  *)
(* appends refused by the taker's fence: the record's check is what keeps  *)
(* it from serving, not a WAL rule.                                        *)
(*                                                                         *)
(* - rollOnClose: a close keeping its taking ends its WAL's open segment   *)
(*   with `rolled` first, the next opening's writer starting at the        *)
(*   segment after, so a taker's walk passes what the closer wrote         *)
(*   (NoRollOnClose: the closer's segment left open, the next opening      *)
(*   appending past the segment a taker's fence stops at).                 *)
(* - keepAfterAck: a taking is kept only once every commit its writer      *)
(*   holds is acknowledged cold, as the next opening reads no WAL of its   *)
(*   epoch (NoKeepAfterAck: a commit told durable by the WAL alone, gone   *)
(*   from the next opening's history).                                     *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Hosts,          \* compute hosts (stateless / cache-only)
    MaxCommits,     \* commits at most, across all writers
    MaxTakes,       \* takes at most: epochs 1..MaxTakes
    MaxSegs,        \* WAL segment numbers 0..MaxSegs per epoch
    MaxParts,       \* max appends per WAL object (models S3 Express 10,000 cap)
    MaxCrashes,     \* compute host crashes at most
    Can,            \* optional action kinds enabled in this model
    Rules           \* protocol rules enabled (AllRules except in mutations)

AllRules == {
    "fenceBeforeRecover",
    "offsetChecked",
    "rollBeforeNext",
    "fenceFollowsRoll",
    "rollBeforeLimit",
    "keepOldWalInHead",
    "activateAfterFlush",
    "largeBeforeWal",
    "protectWalEpoch",
    "deleteWalAfterAck",
    "sweepOnlySuperseded",
    "tombstoneOnSweep",
    "rolledTombstoneOnDelete",
    "walContiguous",
    "frozenEnd",
    "zonalMade",
    "trustedCleanup",
    "madeCompleted",
    "levelInRecord",
    "madeKeptForState",
    "madeReadBeforeClaim",
    "forkToldAfterMade",
    "takeMadeFork",
    "giveUpUnmadeOnly",
    "rollOnClose",
    "keepAfterAck"
}

AllCan == {"upload", "large", "roll", "delete", "sweep", "gc", "skip", "makeFast", "stateFirst",
          "sweepMade", "forkFast", "keep", "unconfigured"}

ASSUME Rules \subseteq AllRules
ASSUME Can \subseteq AllCan
ASSUME MaxParts >= 2
ASSUME MaxTakes >= 1
ASSUME MaxSegs >= 0

R(rule) == rule \in Rules

Ids == 1..MaxCommits
Epochs == 1..MaxTakes
Segs == 0..MaxSegs

Range(s) == {s[i] : i \in DOMAIN s}
IsPrefix(a, b) == Len(a) <= Len(b) /\ a = SubSeq(b, 1, Len(a))
EndsWith(seq, k) == Len(seq) > 0 /\ seq[Len(seq)].kind = k
IsTombstone(seq) == Len(seq) = 1 /\ seq[1].kind \in {"fence_tombstone", "rolled_tombstone"}
IsRolled(seq) == EndsWith(seq, "rolled") \/ EndsWith(seq, "rolled_tombstone")
IsFenced(seq) == EndsWith(seq, "fence") \/ EndsWith(seq, "fence_tombstone")

RECURSIVE Flatten(_, _)
Flatten(seq, i) ==
    IF i > Len(seq) THEN <<>>
    ELSE IF seq[i].kind = "batch" THEN seq[i].commits \o Flatten(seq, i + 1)
    ELSE IF seq[i].kind \in {"fence", "fence_tombstone"} THEN <<>>
    ELSE Flatten(seq, i + 1)

SegCommits(seq) == Flatten(seq, 1)

RECURSIVE DropIn(_, _)
DropIn(seq, S) ==
    IF seq = <<>> THEN <<>>
    ELSE IF Head(seq) \in S THEN DropIn(Tail(seq), S)
    ELSE seq

NoReq == [ep |-> 0, seg |-> 0, off |-> 0, kind |-> "none", commits |-> <<>>, toIdx |-> 0]

NoSes == [
    st         |-> "none",
    ep         |-> 0,
    from       |-> 0,
    oldWal     |-> 0,
    curSeg     |-> 0,
    fencedSeg  |-> 0,
    base       |-> <<>>,
    log        |-> <<>>,
    walSent    |-> 0,
    walAcked   |-> 0,
    walOff     |-> 0,
    pendReq    |-> NoReq,
    coldSent   |-> 0,
    coldLanded |-> 0,
    headAcked  |-> 0,
    made       |-> 0,
    recorded   |-> FALSE,
    forkWait   |-> FALSE,
    resumed    |-> FALSE,
    ordered    |-> FALSE
]

VARIABLES
    rec,        \* the taking record in the cold regional bucket (doc-33): [epoch, opened, forking,
                \* deleted]: opened set by a cell's first claim alone (no open swap: the user's
                \* decision, 2026-12-05); forking, of a fork's child being made; deleted, the cell
                \* given up, its fork failed
    states,     \* the epochs' states landed: [ep, n, wal, closed], the n-th of epoch ep, naming its
                \* active WAL and the history of the epochs closed before it, each [c, x]: a
                \* commit, and the epoch whose cold key holds its large extent, if it has one
    cold,       \* cold[ep]: the commits writer ep's cold segments landed, in order
    coldIF,     \* the cold PUTs in flight: [ep, ids], landing whenever, though their writer has gone
    lateCold,   \* whether a cold PUT landed after a later take claimed its cell (ReachesLateCold)
    zmade,      \* the epoch of the cell's zonal made record (doc-33), 0 if none: the epoch whose
                \* WAL it names, made on its host before any cold record
    makerFenced,\* whether a taker created the cold record before its maker (ReachesMakerFenced)
    madeSeen,   \* what befell a cell made zonally (history): "made", told made; "swept", its cold
                \* record created by the sweep (ReachesSweptMade); "forgotten", its zonal made record
                \* deleted (ReachesMadeForgotten); "goneAtFreeze", a taker going by it at its
                \* freeze, gone by then (ReachesGoneAtFreeze); "fork", the cell made is a fork's
                \* child; "dropped", the version it forks dropped; "checkFailed", a check of the
                \* version by a fork's protocol failed, its process yet to give the child up;
                \* "levelRefused", a host unable to serve the Fast WAL level refused to take it
                \* (ReachesLevelRefused) (all for good)
    coldExt,    \* set of [ep, c] large extents present in the cold regional bucket
    walObj,     \* [ep \in Epochs |-> [seg \in Segs |-> Seq(Entry)]] in the fast zonal bucket
    inFlight,   \* set of in-flight append/roll requests to the fast zonal bucket
    doneReqs,   \* set of requests accepted by the fast zonal bucket (for writer ack)
    ses,        \* [h \in Hosts |-> session state] (volatile memory only; lost on crash): "kept", a
                \* taking a clean close left its host's next opening, at epoch `ep`, its WAL's
                \* next segment `curSeg`
    told,       \* commits acknowledged to the guest (FastWal or Uploaded)
    large,      \* commits that carry a large extent
    pred,       \* [id \in Ids |-> preceding commit ID when created, or 0]
    next,       \* commit ID counter
    crashes     \* compute host crashes so far

vars == <<rec, states, cold, coldIF, lateCold, zmade, makerFenced, madeSeen, coldExt, walObj, inFlight,
          doneReqs, ses, told, large, pred, next, crashes>>
coldVars == <<cold, coldIF, lateCold, zmade, makerFenced, madeSeen>>

RECURSIVE AllSegCommits(_, _)
AllSegCommits(ep, s) ==
    IF s = 0 THEN SegCommits(walObj[ep][0])
    ELSE AllSegCommits(ep, s - 1) \o SegCommits(walObj[ep][s])

HighestExisting(ep) ==
    LET nonEmpty == {s \in Segs : walObj[ep][s] # <<>>}
    IN IF nonEmpty = {} THEN 0
       ELSE CHOOSE s \in nonEmpty : \A t \in nonEmpty : t <= s

IdsOf(hist) == [i \in 1..Len(hist) |-> hist[i].c]

\* The history of epoch F's cold segments landed, each its large extent under F's key.
ColdOf(F) == IF F = 0 THEN <<>> ELSE [i \in 1..Len(cold[F]) |-> [c |-> cold[F][i], x |-> F]]

\* The epoch opened last: the newest epoch with a state; with none, the record's `opened`.
OpenedEp == IF states = {} THEN rec.opened
            ELSE (CHOOSE x \in states : \A y \in states : x.ep >= y.ep).ep
StateOfEp(e) == LET S == {x \in states : x.ep = e} IN
                IF S = {} THEN [ep |-> e, n |-> 0, wal |-> 0, closed |-> <<>>]
                ELSE CHOOSE x \in S : \A y \in S : x.n >= y.n
\* The number epoch e's next state takes.
NextN(e) == Cardinality({x \in states : x.ep = e})

\* The cell as a reader finds it: the epochs its newest state closed, then the opened epoch's cold
\* segments landed; the opened epoch's active WAL, as its state names it (0: none).
View == StateOfEp(OpenedEp).closed \o ColdOf(OpenedEp)
ActiveWal == StateOfEp(OpenedEp).wal

\* The cell made zonally is a fork's child; the version it forks dropped.
IsFork == "fork" \in madeSeen
Dropped == "dropped" \in madeSeen

\* The large extents the cell's history names, at the keys holding them.
NamedExt == {[ep |-> v.x, c |-> v.c] : v \in {v \in Range(View) : v.c \in large}}

TypeOK ==
    /\ rec.epoch \in 0..MaxTakes
    /\ OpenedEp \in 0..MaxTakes
    /\ \A h \in Hosts : ses[h].st \in {"none", "freezing", "fencing", "recovering", "activating",
                                       "serving", "kept"}
    /\ told \subseteq Ids
    /\ large \subseteq Ids

Init ==
    /\ rec = [epoch |-> 0, opened |-> 0, forking |-> FALSE, deleted |-> FALSE]
    /\ states = {}
    /\ cold = [ep \in Epochs |-> <<>>]
    /\ coldIF = {}
    /\ lateCold = FALSE
    /\ zmade = 0
    /\ makerFenced = FALSE
    /\ madeSeen = {}
    /\ coldExt = {}
    /\ walObj = [ep \in Epochs |-> [s \in Segs |-> <<>>]]
    /\ inFlight = {}
    /\ doneReqs = {}
    /\ ses = [h \in Hosts |-> NoSes]
    /\ told = {}
    /\ large = {}
    /\ pred = [id \in Ids |-> 0]
    /\ next = 0
    /\ crashes = 0

(***************************************************************************)
(* Takeover: Take -> Freeze -> FenceStep* -> RecoverAndFlush -> Activate   *)
(***************************************************************************)

\* A compute host claims the cell's record, the next epoch, by a conditional swap. By
\* keepOldWalInHead, the epoch opened stays F, whose state names the old WAL, until the taker's
\* own state lands (Activate); without, the claim writes a state of the taker's at once, naming its
\* own WAL. A cell no take opened opens in the claim (its record's `opened`). The taker reads the
\* zonal made record before its claim, as the code does (`Shared::start`): what it found there it
\* goes by at its freeze, should the epoch it goes on from have no state then. Going by it, the
\* record it creates holds the made record's `opened`, its maker's epoch (`head::claim_made`), and,
\* of a fork's child, its being made: by takeMadeFork the taker makes the fork before its freeze
\* (`FinishFork`), and takes no record being made.
Take(h) ==
    LET zonal == R("zonalMade") /\ rec.epoch = 0 /\ zmade > 0
        e == IF zonal THEN zmade + 1 ELSE rec.epoch + 1
        F == IF zonal THEN zmade ELSE OpenedEp
        fresh == F = 0
    IN
    \* A taking kept, gone with the take (`Takings::take`: once, whatever it finds).
    /\ ses[h].st \in {"none", "kept"}
    /\ e <= MaxTakes
    /\ ~rec.deleted
    /\ R("takeMadeFork") => ~rec.forking
    /\ rec' = [rec EXCEPT !.epoch = e, !.opened = IF fresh THEN e ELSE IF zonal THEN zmade ELSE @,
                          !.forking = IF zonal THEN IsFork ELSE @]
    /\ states' = IF fresh \/ R("keepOldWalInHead") THEN states
                 ELSE states \cup {[ep |-> e, n |-> 0, wal |-> e, closed |-> StateOfEp(F).closed]}
    /\ ses' = [ses EXCEPT ![h] =
        IF fresh THEN [NoSes EXCEPT !.st = "activating", !.ep = e, !.recorded = TRUE]
        ELSE [NoSes EXCEPT !.st = "freezing", !.ep = e, !.from = F, !.made = zmade,
                           !.recorded = TRUE]]
    /\ UNCHANGED <<coldVars, coldExt, walObj, inFlight, doneReqs, told, large, pred, next, crashes>>

\* The take freezes where F ends, once (frozenEnd, review 625): the history closed, then F's cold
\* segments landed; and F's active WAL, as F's state names it. With "stateFirst", as the code does
\* (board 16319): its first state lands at once, still naming F's WAL and closing F at the frozen
\* end, and a GET finds the claim its own (else it stops); without, as doc-33 first had it, its only
\* state lands after the replay (Activate). Then it fences that WAL and replays it. By
\* activateAfterFlush it switches to its own WAL only after the replay; without, at once.
Freeze(h) ==
    LET s == ses[h]
        F == s.from
        S == {x \in states : x.ep = F}
        \* A cell made zonally, its maker's epoch F with no state: the zonal record names F's WAL,
        \* as the taker read it before its claim; a taker at the Ordered level read none.
        made == IF s.ordered THEN 0 ELSE IF R("madeReadBeforeClaim") THEN s.made ELSE zmade
        old == IF S # {} THEN StateOfEp(F).wal ELSE IF F = made THEN made ELSE 0
        base == StateOfEp(F).closed \o ColdOf(F)
        \* A taker at the Ordered level finding a state of F naming a WAL since its claim, which it
        \* can't fence: refused (the code's check of a WAL's bucket at the opening).
        refused == s.ordered /\ old # 0
    IN
    /\ s.st = "freezing"
    /\ ~rec.deleted
    /\ R("takeMadeFork") => ~rec.forking
    /\ states' = IF "stateFirst" \notin Can \/ refused \/ \E x \in states : x.ep = s.ep THEN states
                 ELSE states \cup {[ep |-> s.ep, n |-> 0, wal |-> old, closed |-> base]}
    /\ ses' = [ses EXCEPT ![h] =
        IF refused \/ ("stateFirst" \in Can /\ rec.epoch # s.ep) THEN NoSes
        ELSE IF ~R("activateAfterFlush")
        THEN [s EXCEPT !.st = "activating", !.base = base, !.log = IdsOf(base),
                       !.coldSent = Len(base), !.coldLanded = Len(base)]
        ELSE IF old = 0 THEN [s EXCEPT !.st = "recovering", !.base = base, !.oldWal = 0]
        ELSE [s EXCEPT !.st = "fencing", !.base = base, !.oldWal = old,
                       !.curSeg = HighestExisting(old)]]
    /\ madeSeen' = IF S = {} /\ F = made /\ made > 0 /\ zmade = 0
                   THEN madeSeen \cup {"goneAtFreeze"} ELSE madeSeen
    /\ UNCHANGED <<rec, cold, coldIF, lateCold, zmade, makerFenced, coldExt, walObj, inFlight,
                   doneReqs, told, large, pred, next, crashes>>

\* Taker h fences the active fast-WAL object `curSeg` of `oldWal`.
\* - If `curSeg` ends in `rolled`, walk forward to `curSeg + 1` (fenceFollowsRoll).
\* - If `curSeg` already ends in `fence` (from a prior crashed taker), fencing is done.
\* - Otherwise append `fence` at the current end (fenceBeforeRecover), requiring room (< MaxParts).
FenceStep(h) ==
    LET s == ses[h]
        old == s.oldWal
        k == s.curSeg
        obj == walObj[old][k]
    IN
    /\ s.st = "fencing"
    /\ IF IsRolled(obj) THEN
           IF R("fenceFollowsRoll") /\ k < MaxSegs THEN
               /\ ses' = [ses EXCEPT ![h].curSeg = k + 1]
               /\ UNCHANGED walObj
           ELSE
               /\ ~R("fenceFollowsRoll")
               /\ ses' = [ses EXCEPT ![h].st = "recovering", ![h].fencedSeg = k]
               /\ UNCHANGED walObj
       ELSE IF IsFenced(obj) THEN
           /\ ses' = [ses EXCEPT ![h].st = "recovering", ![h].fencedSeg = k]
           /\ UNCHANGED walObj
       ELSE IF R("fenceBeforeRecover") THEN
           /\ Len(obj) < MaxParts
           /\ walObj' = [walObj EXCEPT ![old][k] = Append(@, [kind |-> "fence", commits |-> <<>>])]
           /\ ses' = [ses EXCEPT ![h].st = "recovering", ![h].fencedSeg = k]
       ELSE
           \* Mutation NoFence: proceed to recovery without fencing the WAL object.
           /\ ses' = [ses EXCEPT ![h].st = "recovering", ![h].fencedSeg = k]
           /\ UNCHANGED walObj
    /\ UNCHANGED <<rec, states, coldVars, coldExt, inFlight, doneReqs, told, large, pred, next,
                   crashes>>

\* Taker h reads the fenced fast WAL, replays the commits past the frozen end, and copies any
\* unacknowledged large extents from oldWal's cold keys into its own epoch's; it flushes them as
\* its own cold segments, landed before its open.
RecoverAndFlush(h) ==
    LET s == ses[h]
        baseIds == IdsOf(s.base)
        extra == IF s.oldWal = 0 THEN <<>>
                 ELSE DropIn(AllSegCommits(s.oldWal, s.fencedSeg), Range(baseIds))
        rec2 == baseIds \o extra
        newLarge == Range(extra) \cap large
        copied == {[ep |-> s.ep, c |-> id] : id \in newLarge}
    IN
    /\ s.st = "recovering"
    \* Every large extent referenced by an unacknowledged recovered commit must exist in coldExt.
    /\ \A id \in newLarge : [ep |-> s.oldWal, c |-> id] \in coldExt
    /\ coldExt' = coldExt \cup copied
    /\ cold' = [cold EXCEPT ![s.ep] = extra]
    /\ ses' = [ses EXCEPT ![h].st = "activating",
                          ![h].log = rec2,
                          ![h].coldSent = Len(rec2),
                          ![h].coldLanded = Len(rec2)]
    /\ UNCHANGED <<rec, states, coldIF, lateCold, zmade, makerFenced, madeSeen, walObj, inFlight,
                   doneReqs, told, large, pred, next, crashes>>

\* Taker h writes its first state, naming its own WAL and the history closed: F's at the end it froze
\* (frozenEnd; without, F's cold segments landed by now). Once it landed, a GET of the record finds
\* the claim h's still: h is open, its history so far acknowledged; else h stops, its state left,
\* a lower epoch's than the claim's. A taker at the Ordered level names no WAL.
Activate(h) ==
    LET s == ses[h]
        closed == IF s.from = 0 THEN <<>>
                  ELSE IF R("frozenEnd") THEN s.base
                  ELSE StateOfEp(s.from).closed \o ColdOf(s.from)
        wal == IF s.ordered THEN 0 ELSE s.ep
    IN
    /\ s.st = "activating"
    /\ states' = states \cup {[ep |-> s.ep, n |-> NextN(s.ep), wal |-> wal, closed |-> closed]}
    /\ ses' = IF rec.epoch = s.ep
              THEN [ses EXCEPT ![h].st = "serving",
                               ![h].oldWal = 0,
                               ![h].curSeg = 0,
                               ![h].walOff = 0,
                               ![h].walSent = Len(s.log),
                               ![h].walAcked = Len(s.log),
                               ![h].headAcked = Len(s.log)]
              ELSE [ses EXCEPT ![h] = NoSes]
    /\ UNCHANGED <<rec, coldVars, coldExt, walObj, inFlight, doneReqs, told, large, pred, next,
                   crashes>>

\* A host that can't serve the Fast WAL level comes to take the cell (board 16425): one without Fast
\* WAL configuration, or whose allowlist lacks the maker's zonal bucket; either finds no zonal made
\* record (`Shared::zonal_made`), and fences no WAL. A cell with no cold record it finds none of
\* (NoCell); one whose epoch opened has a state naming a WAL it refuses (the code's check of the
\* state's fast WAL). By levelInRecord, the record names the level the cell was made at, Fast WAL,
\* and it refuses that too. Without, the record of a cell whose epoch opened has no state says
\* nothing of its level, and it takes it at the Ordered level, as the code took it before: a claim
\* as any, its states naming no WAL, its commits told from its memory (`Commit`).
TakeOrdered(h) ==
    /\ "unconfigured" \in Can
    /\ ses[h] = NoSes
    /\ rec.epoch > 0 /\ rec.epoch < MaxTakes /\ ~rec.deleted /\ ~rec.forking
    /\ ActiveWal = 0
    /\ IF R("levelInRecord")
       THEN /\ madeSeen' = madeSeen \cup {"levelRefused"}
            /\ UNCHANGED <<rec, ses>>
       ELSE /\ rec' = [rec EXCEPT !.epoch = @ + 1]
            /\ ses' = [ses EXCEPT ![h] = [NoSes EXCEPT !.st = "freezing", !.ep = rec.epoch + 1,
                                           !.from = OpenedEp, !.recorded = TRUE,
                                           !.ordered = TRUE]]
            /\ UNCHANGED madeSeen
    /\ UNCHANGED <<states, cold, coldIF, lateCold, zmade, makerFenced, coldExt, walObj, inFlight,
                   doneReqs, told, large, pred, next, crashes>>

\* h makes the cell at the Fast WAL level (doc-33): its zonal made record appended (one zonal
\* append), naming epoch 1's WAL, and it serves at once, no cold record yet. With "forkFast", the
\* cell may be a fork's child (ForkCell, board 16393), its record being made.
MakeFast(h) ==
    /\ "makeFast" \in Can
    /\ rec.epoch = 0 /\ zmade = 0 /\ \A h2 \in Hosts : ses[h2] = NoSes
    /\ zmade' = 1
    /\ \E fork \in IF "forkFast" \in Can THEN BOOLEAN ELSE {FALSE} :
         madeSeen' = madeSeen \cup {"made"} \cup IF fork THEN {"fork"} ELSE {}
    /\ ses' = [ses EXCEPT ![h] = [NoSes EXCEPT !.st = "serving", !.ep = 1]]
    /\ UNCHANGED <<rec, states, cold, coldIF, lateCold, makerFenced, coldExt, walObj, inFlight,
                   doneReqs, told, large, pred, next, crashes>>

\* The maker's cold record, created in the background, create-if-absent: its record and first state
\* (its WAL, nothing closed). Found there, a taker's or the sweep's, the maker is fenced and stops:
\* it can't tell another's create from its own whose answer was lost. A fork's child's record is
\* created being made, its state left for after the fork (`MakerForked`).
ColdCreate(h) ==
    LET s == ses[h] IN
    /\ s.st = "serving" /\ ~s.recorded /\ ~s.forkWait
    /\ IF rec.epoch = 0 /\ IsFork
       THEN /\ rec' = [rec EXCEPT !.epoch = s.ep, !.opened = s.ep, !.forking = TRUE]
            /\ ses' = [ses EXCEPT ![h].forkWait = TRUE]
            /\ UNCHANGED <<makerFenced, states>>
       ELSE IF rec.epoch = 0
       THEN /\ rec' = [rec EXCEPT !.epoch = s.ep, !.opened = s.ep]
            /\ states' = states \cup {[ep |-> s.ep, n |-> 0, wal |-> s.ep, closed |-> <<>>]}
            /\ ses' = [ses EXCEPT ![h].recorded = TRUE]
            /\ UNCHANGED makerFenced
       ELSE /\ ses' = [ses EXCEPT ![h] = NoSes]
            /\ makerFenced' = TRUE
            /\ UNCHANGED <<rec, states>>
    /\ UNCHANGED <<cold, coldIF, lateCold, zmade, madeSeen, coldExt, walObj, inFlight, doneReqs,
                   told, large, pred, next, crashes>>

\* The fork's maker, its child's record created being made, once the fork is made (or failed): its
\* first state, as a root's maker writes it with its record, its claim still the record's; else it
\* stops, fenced, or its child given up.
MakerForked(h) ==
    LET s == ses[h] IN
    /\ s.st = "serving" /\ s.forkWait /\ ~s.recorded
    /\ ~rec.forking \/ rec.epoch # s.ep \/ rec.deleted
    /\ IF rec.epoch = s.ep /\ ~rec.deleted
       THEN /\ states' = states \cup {[ep |-> s.ep, n |-> 0, wal |-> s.ep, closed |-> <<>>]}
            /\ ses' = [ses EXCEPT ![h].recorded = TRUE]
            /\ UNCHANGED makerFenced
       ELSE /\ ses' = [ses EXCEPT ![h] = NoSes]
            /\ makerFenced' = (makerFenced \/ ~rec.deleted)
            /\ UNCHANGED states
    /\ UNCHANGED <<rec, cold, coldIF, lateCold, zmade, madeSeen, coldExt, walObj, inFlight, doneReqs,
                   told, large, pred, next, crashes>>

\* A fork's protocol behind a child's record created being made (`lifecycle::fork_claimed`), run by
\* whoever holds or finds it so (its maker, a taker, the sweep): the reference, then the version
\* read again, then the fork made, a conditional swap keeping the record's claim. The version named
\* still when read, the fork is made (a drop after it finds the reference standing).
FinishFork ==
    /\ "forkFast" \in Can
    /\ rec.epoch > 0 /\ rec.forking /\ ~rec.deleted /\ ~Dropped
    /\ rec' = [rec EXCEPT !.forking = FALSE]
    /\ UNCHANGED <<states, coldVars, coldExt, walObj, inFlight, doneReqs, ses, told, large, pred,
                   next, crashes>>

\* The version read again by a fork's protocol, dropped: the check fails, its process to give the
\* child up. Its process read the record being made at some time before, perhaps long before: the
\* fork may be made since, by another.
CheckFails ==
    /\ "forkFast" \in Can
    /\ IsFork /\ rec.epoch > 0 /\ Dropped /\ "checkFailed" \notin madeSeen
    /\ madeSeen' = madeSeen \cup {"checkFailed"}
    /\ UNCHANGED <<rec, states, cold, coldIF, lateCold, zmade, makerFenced, coldExt, walObj,
                   inFlight, doneReqs, ses, told, large, pred, next, crashes>>

\* A failed check's process gives the child up (`lifecycle::give_up_fork`, or the collector's
\* `abandon`): by giveUpUnmadeOnly, a conditional swap of the record still being made; without,
\* any record of the fork's owner (`lifecycle::delete_fork`).
GiveUp ==
    /\ "checkFailed" \in madeSeen
    /\ rec.epoch > 0 /\ ~rec.deleted
    /\ R("giveUpUnmadeOnly") => rec.forking
    /\ rec' = [rec EXCEPT !.forking = FALSE, !.deleted = TRUE]
    /\ UNCHANGED <<states, coldVars, coldExt, walObj, inFlight, doneReqs, ses, told, large, pred,
                   next, crashes>>

\* The version the fork's child forks is dropped, whenever.
DropVersion ==
    /\ "forkFast" \in Can /\ ~Dropped
    /\ madeSeen' = madeSeen \cup {"dropped"}
    /\ UNCHANGED <<rec, states, cold, coldIF, lateCold, zmade, makerFenced, coldExt, walObj,
                   inFlight, doneReqs, ses, told, large, pred, next, crashes>>

\* A session of a cell given up stops.
CellGone(h) ==
    /\ rec.deleted /\ ses[h] # NoSes
    /\ ses' = [ses EXCEPT ![h] = NoSes]
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, inFlight, doneReqs, told, large, pred,
                   next, crashes>>

\* The sweep of zonal made records (board 16393), of one whose age passed `MakeTimeout` by the
\* bucket's clock: its maker gone, or slow. By madeCompleted, with no cold record it completes the
\* making, as the maker would: the cold record of the made record's bytes, create-if-absent (a live
\* maker's create then finds it, and the maker is fenced). Nothing here needs the maker gone: the
\* age bound spares a live one the fence, no more. Without, as doc-33 first had it ("keeps it while
\* no cold record exists and its host incarnation lives"), it deletes the made record of a maker
\* gone (the oracle: no session of the maker's epoch), however perfect the age bound.
SweepMadeRecord ==
    /\ "sweepMade" \in Can
    /\ zmade > 0 /\ rec.epoch = 0
    /\ IF R("madeCompleted")
       THEN /\ rec' = [rec EXCEPT !.epoch = zmade, !.opened = zmade, !.forking = IsFork]
            /\ madeSeen' = madeSeen \cup {"swept"}
            /\ UNCHANGED zmade
       ELSE /\ \A h \in Hosts : ses[h].ep # zmade
            /\ zmade' = 0
            /\ madeSeen' = madeSeen \cup {"forgotten"}
            /\ UNCHANGED rec
    /\ UNCHANGED <<states, cold, coldIF, lateCold, makerFenced, coldExt, walObj, inFlight, doneReqs,
                   ses, told, large, pred, next, crashes>>

\* The sweep's next step, the cold record there, no state of the maker's epoch: the maker's first
\* state (its WAL, nothing closed), create-if-absent, as the maker would write it. Of a take mid-way
\* since, a state of an epoch below the record's, late, as the maker's own may land. Of a fork's
\* child, once its fork is made (`FinishFork`, which the sweep runs too).
SweepMadeState ==
    /\ "sweepMade" \in Can
    /\ zmade > 0 /\ rec.epoch >= zmade /\ ~rec.forking /\ ~rec.deleted
    /\ ~\E x \in states : x.ep = zmade
    /\ states' = states \cup {[ep |-> zmade, n |-> 0, wal |-> zmade, closed |-> <<>>]}
    /\ UNCHANGED <<rec, coldVars, coldExt, walObj, inFlight, doneReqs, ses, told, large, pred, next,
                   crashes>>

\* The zonal made record deleted: by its maker once its first state is counted, by a taker once
\* open, by the sweep. By madeKeptForState, only once a state of the cell exists, which every take
\* lists after its claim, or the cell given up; without, once the cold record exists (doc-33's
\* "deleted once its cold record exists").
ForgetMade ==
    /\ zmade > 0
    /\ IF R("madeKeptForState") THEN states # {} \/ rec.deleted ELSE rec.epoch > 0
    /\ zmade' = 0
    /\ madeSeen' = madeSeen \cup {"forgotten"}
    /\ UNCHANGED <<rec, states, cold, coldIF, lateCold, makerFenced, coldExt, walObj, inFlight,
                   doneReqs, ses, told, large, pred, next, crashes>>

(***************************************************************************)
(* Serving writer: commits, large extents, adaptive batching, rolling      *)
(***************************************************************************)

\* Guest issues a commit (small or large); ordered in writer's volatile memory only. A writer at
\* the Ordered level (`TakeOrdered`) tells it at once: its guest's fsync waits for no more.
Commit(h) ==
    LET s == ses[h]
        id == next + 1
        prev == IF s.log = <<>> THEN 0 ELSE s.log[Len(s.log)]
    IN
    /\ s.st = "serving"
    /\ next < MaxCommits
    /\ \E isLarge \in (IF "large" \in Can THEN {FALSE, TRUE} ELSE {FALSE}) :
        /\ next' = id
        /\ large' = IF isLarge THEN large \cup {id} ELSE large
        /\ pred' = [pred EXCEPT ![id] = prev]
        /\ ses' = [ses EXCEPT ![h].log = Append(@, id)]
    /\ told' = IF s.ordered THEN told \cup {id} ELSE told
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, inFlight, doneReqs, crashes>>

\* Large-write optimization: writer uploads a large commit's extent straight to the cold
\* regional bucket before referencing it in the fast WAL.
PutLargeExtent(h, id) ==
    LET s == ses[h] IN
    /\ "large" \in Can
    /\ s.st = "serving"
    /\ id \in Range(s.log) \cap large
    /\ [ep |-> s.ep, c |-> id] \notin coldExt
    /\ coldExt' = coldExt \cup {[ep |-> s.ep, c |-> id]}
    /\ UNCHANGED <<rec, states, coldVars, walObj, inFlight, doneReqs, ses, told, large, pred, next,
                   crashes>>

\* Adaptive group-commit batching: writer sends a batch of 1..K pending commits in one
\* offset-checked append to its active fast-WAL object `curSeg`.
\* One append in flight per writer at a time (sequential WriteOffsetBytes / stream order).
SendBatch(h) ==
    LET s == ses[h]
        maxBatchOff == IF R("rollBeforeLimit") THEN MaxParts - 1 ELSE MaxParts
    IN
    /\ s.st = "serving" /\ ~s.ordered
    /\ R("forkToldAfterMade") /\ IsFork => s.recorded
    /\ s.pendReq = NoReq
    /\ s.walSent < Len(s.log)
    /\ s.walOff < maxBatchOff
    /\ \E startIdx \in (s.walSent + 1)..Len(s.log), toIdx \in (s.walSent + 1)..Len(s.log) :
        /\ startIdx <= toIdx
        \* By walContiguous, writer never skips a commit unless it is acknowledged cold.
        /\ (startIdx = s.walSent + 1)
           \/ (Range(SubSeq(s.log, s.walSent + 1, startIdx - 1))
                 \subseteq Range(SubSeq(s.log, 1, s.headAcked)))
           \/ ("skip" \in Can /\ ~R("walContiguous"))
        /\ LET batch == SubSeq(s.log, startIdx, toIdx)
               req == [ep |-> s.ep, seg |-> s.curSeg, off |-> s.walOff,
                       kind |-> "batch", commits |-> batch, toIdx |-> toIdx]
           IN
           \* By largeBeforeWal, every large extent named by the batch must be in coldExt first.
           /\ ~R("largeBeforeWal")
              \/ \A id \in Range(batch) \cap large : [ep |-> s.ep, c |-> id] \in coldExt
           /\ inFlight' = inFlight \cup {req}
           /\ ses' = [ses EXCEPT ![h].pendReq = req, ![h].walSent = toIdx]
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, doneReqs, told, large, pred, next,
                   crashes>>

\* Writer closes its current WAL object with a `rolled` marker to advance to `curSeg + 1`.
SendRoll(h) ==
    LET s == ses[h] IN
    /\ "roll" \in Can
    /\ s.st = "serving"
    /\ s.pendReq = NoReq
    /\ s.curSeg < MaxSegs
    /\ s.walOff > 0
    /\ s.walOff < MaxParts
    /\ IF R("rollBeforeNext") THEN
           LET req == [ep |-> s.ep, seg |-> s.curSeg, off |-> s.walOff,
                       kind |-> "rolled", commits |-> <<>>, toIdx |-> s.walAcked]
           IN /\ inFlight' = inFlight \cup {req}
              /\ ses' = [ses EXCEPT ![h].pendReq = req]
       ELSE
           \* Mutation NoRollBeforeNext: jump straight to curSeg + 1 without landing `rolled`.
           /\ ses' = [ses EXCEPT ![h].curSeg = s.curSeg + 1, ![h].walOff = 0]
           /\ UNCHANGED inFlight
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, doneReqs, told, large, pred, next,
                   crashes>>

\* Fast zonal bucket processes an in-flight append/roll request (including delayed ones
\* from zombie or crashed writers). Rejects if offset mismatches (offsetChecked), object is
\* a tombstone (size between 0 and HEADER_LEN, matching no valid writer offset), or full.
DeliverFastWal(req) ==
    LET obj == walObj[req.ep][req.seg] IN
    /\ req \in inFlight
    /\ Len(obj) < MaxParts
    /\ ~R("offsetChecked") \/ (~IsTombstone(obj) /\ req.off = Len(obj))
    /\ walObj' = [walObj EXCEPT ![req.ep][req.seg] =
                    Append(@, [kind |-> req.kind, commits |-> req.commits])]
    /\ inFlight' = inFlight \ {req}
    /\ doneReqs' = doneReqs \cup {req}
    /\ UNCHANGED <<rec, states, coldVars, coldExt, ses, told, large, pred, next, crashes>>

\* Fast zonal bucket rejects a stale in-flight request (offset mismatch, tombstone, or full).
RejectFastWal(req) ==
    LET obj == walObj[req.ep][req.seg] IN
    /\ req \in inFlight
    /\ (R("offsetChecked") /\ (IsTombstone(obj) \/ req.off # Len(obj))) \/ Len(obj) >= MaxParts
    /\ inFlight' = inFlight \ {req}
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, doneReqs, ses, told, large, pred, next,
                   crashes>>

\* Writer h learns that its pending fast-WAL append/roll landed, advancing offset and
\* acknowledging batch commits to the guest (`told`).
LearnFastWal(h) ==
    LET s == ses[h]
        req == s.pendReq
    IN
    /\ s.st = "serving"
    /\ req # NoReq
    /\ req \in doneReqs
    /\ IF req.kind = "batch" THEN
           /\ ses' = [ses EXCEPT ![h].pendReq = NoReq,
                                 ![h].walOff = s.walOff + 1,
                                 ![h].walAcked = req.toIdx]
           /\ told' = told \cup Range(req.commits)
       ELSE
           \* `rolled` landed: now safe to open `curSeg + 1` at offset 0.
           /\ ses' = [ses EXCEPT ![h].pendReq = NoReq,
                                 ![h].curSeg = s.curSeg + 1,
                                 ![h].walOff = 0]
           /\ UNCHANGED told
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, inFlight, doneReqs, large, pred, next,
                   crashes>>

(***************************************************************************)
(* The same host's next opening: Close keeps the taking, Resume goes on    *)
(***************************************************************************)

\* Writer h closes cleanly, its taking kept for its host's next opening (`Takings::keep`): nothing
\* in flight; by keepAfterAck, every commit it holds acknowledged cold; by rollOnClose, its WAL's
\* open segment ended with `rolled` (SendRoll, landed), the next opening's writer to start at the
\* segment after. Without, it leaves the segment open and the next opening starts past it.
Close(h) ==
    LET s == ses[h] IN
    /\ "keep" \in Can
    /\ s.st = "serving" /\ ~s.ordered
    \* Its taking the record's, opened: a clean close's last GET found it so.
    /\ rec.epoch = s.ep /\ OpenedEp = s.ep
    /\ s.pendReq = NoReq
    /\ R("keepAfterAck") => s.headAcked = Len(s.log)
    /\ R("rollOnClose") => s.walOff = 0
    /\ s.walOff = 0 \/ s.curSeg < MaxSegs
    /\ ses' = [ses EXCEPT ![h] = [NoSes EXCEPT !.st = "kept", !.ep = s.ep,
                                   !.curSeg = IF s.walOff = 0 THEN s.curSeg ELSE s.curSeg + 1]]
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, inFlight, doneReqs, told, large, pred,
                   next, crashes>>

\* h's next opening goes on from the taking it kept, the record still naming its epoch (its object
\* unwritten since, `head::Read::left_by`): no claim, no fence, no state; serving at once on the cell
\* as the bucket holds it, its epoch's WAL continued at the segment the kept taking names.
Resume(h) ==
    LET s == ses[h]
        hist == IdsOf(View)
    IN
    /\ s.st = "kept"
    /\ rec.epoch = s.ep
    /\ ses' = [ses EXCEPT ![h] = [NoSes EXCEPT !.st = "serving", !.ep = s.ep, !.curSeg = s.curSeg,
                                   !.base = StateOfEp(s.ep).closed, !.log = hist,
                                   !.walSent = Len(hist), !.walAcked = Len(hist),
                                   !.coldSent = Len(hist), !.coldLanded = Len(hist),
                                   !.headAcked = Len(hist), !.resumed = TRUE]]
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, inFlight, doneReqs, told, large, pred,
                   next, crashes>>

(***************************************************************************)
(* Background cold uploader, WAL deletion, sweeping, and cold GC           *)
(***************************************************************************)

\* Background uploader sends segments (up to `toCold`) to the cold regional bucket: a PUT in
\* flight, landing whenever. Any large extents in those commits must already be in coldExt.
ColdSend(h) ==
    LET s == ses[h] IN
    /\ "upload" \in Can
    /\ s.st = "serving" /\ s.recorded
    /\ rec.epoch = s.ep
    /\ s.coldSent < Len(s.log)
    /\ \E toCold \in (s.coldSent + 1)..Len(s.log) :
        /\ \A id \in Range(SubSeq(s.log, s.coldSent + 1, toCold)) \cap large :
             [ep |-> s.ep, c |-> id] \in coldExt
        /\ coldIF' = coldIF \cup {[ep |-> s.ep, ids |-> SubSeq(s.log, Len(s.base) + 1, toCold)]}
        /\ ses' = [ses EXCEPT ![h].coldSent = toCold]
    /\ UNCHANGED <<rec, states, cold, lateCold, zmade, makerFenced, madeSeen, coldExt, walObj,
                   inFlight, doneReqs, told, large, pred, next, crashes>>

\* A cold PUT lands, whenever, though its writer has gone: its epoch's segments extended; its
\* writer, if it still is, told: the writer of its epoch whose history it is a prefix of (a writer
\* resumed from a kept taking is told nothing of a PUT its closer sent that it does not hold).
ColdDeliver(m) ==
    /\ m \in coldIF
    /\ coldIF' = coldIF \ {m}
    /\ cold' = [cold EXCEPT ![m.ep] = IF Len(m.ids) > Len(@) THEN m.ids ELSE @]
    /\ lateCold' = (lateCold \/ m.ep < rec.epoch)
    /\ ses' = [h \in Hosts |->
                 IF ses[h].st = "serving" /\ ses[h].ep = m.ep
                    /\ IsPrefix(m.ids, SubSeq(ses[h].log, Len(ses[h].base) + 1, Len(ses[h].log)))
                 THEN [ses[h] EXCEPT !.coldLanded =
                          IF Len(ses[h].base) + Len(m.ids) > @ THEN Len(ses[h].base) + Len(m.ids)
                          ELSE @]
                 ELSE ses[h]]
    /\ UNCHANGED <<rec, states, zmade, makerFenced, madeSeen, coldExt, walObj, inFlight, doneReqs,
                   told, large, pred, next, crashes>>

\* A GET of the record after h's cold segments landed (doc-33): the record names h's epoch
\* still, so they are acknowledged; releases any waiter via Uploaded too.
ColdAck(h) ==
    LET s == ses[h] IN
    /\ "upload" \in Can
    /\ s.st = "serving" /\ s.recorded
    /\ rec.epoch = s.ep
    /\ s.coldLanded > s.headAcked
    /\ ses' = [ses EXCEPT ![h].headAcked = s.coldLanded]
    /\ told' = told \cup Range(SubSeq(s.log, 1, s.coldLanded))
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, inFlight, doneReqs, large, pred, next,
                   crashes>>

\* Serving writer reclaims an already-rolled fast-WAL object once its commits are
\* acknowledged cold (deleteWalAfterAck). By rolledTombstoneOnDelete, it overwrites the object
\* with a tiny `rolled_tombstone` (not `fence_tombstone` and not empty) so a taker still walks
\* past it to `seg + 1` while blocking any delayed `offset = 0` retry.
DeleteWal(h, seg) ==
    LET s == ses[h]
        obj == walObj[s.ep][seg]
        covered == IF R("deleteWalAfterAck") THEN Range(SubSeq(s.log, 1, s.headAcked))
                   ELSE Range(SubSeq(s.log, 1, s.coldSent))
        reclaimed == IF R("rolledTombstoneOnDelete")
                     THEN <<[kind |-> "rolled_tombstone", commits |-> <<>>]>>
                     ELSE <<[kind |-> "fence_tombstone", commits |-> <<>>]>>
    IN
    /\ "delete" \in Can
    /\ s.st = "serving"
    /\ seg < s.curSeg
    /\ obj # <<>>
    /\ ~IsTombstone(obj)
    /\ EndsWith(obj, "rolled")
    /\ Range(SegCommits(obj)) \subseteq covered
    /\ walObj' = [walObj EXCEPT ![s.ep][seg] = reclaimed]
    /\ UNCHANGED <<rec, states, coldVars, coldExt, inFlight, doneReqs, ses, told, large, pred,
                   next, crashes>>

\* Fast-WAL sweeper reclaims WAL objects of superseded epochs (sweepOnlySuperseded:
\* ep < rec.epoch AND ep # the opened epoch's active WAL). By tombstoneOnSweep, it overwrites the
\* object with a tiny `fence_tombstone` rather than deleting it to empty, preventing a delayed
\* zombie `offset = 0` append from resurrecting the object without its fence.
SweepWal(ep, seg) ==
    /\ "sweep" \in Can
    /\ walObj[ep][seg] # <<>>
    /\ ~IsTombstone(walObj[ep][seg])
    /\ ep < rec.epoch
    /\ R("trustedCleanup") => rec.epoch = OpenedEp
    /\ ~R("sweepOnlySuperseded") \/ ep # ActiveWal
    /\ walObj' = [walObj EXCEPT ![ep][seg] =
                    IF R("tombstoneOnSweep")
                    THEN <<[kind |-> "fence_tombstone", commits |-> <<>>]>>
                    ELSE <<>>]
    /\ UNCHANGED <<rec, states, coldVars, coldExt, inFlight, doneReqs, ses, told, large, pred,
                   next, crashes>>

\* Cold-bucket collector (`cladefs-gc`): deletes large extents of superseded epochs the cell's
\* history names not. By protectWalEpoch, it keeps extents of the opened epoch's active WAL.
GcCold(obj) ==
    /\ "gc" \in Can
    /\ obj \in coldExt
    /\ obj \notin NamedExt
    /\ obj.ep < rec.epoch
    /\ R("trustedCleanup") => rec.epoch = OpenedEp
    /\ ~R("protectWalEpoch") \/ obj.ep # ActiveWal
    /\ coldExt' = coldExt \ {obj}
    /\ UNCHANGED <<rec, states, coldVars, walObj, inFlight, doneReqs, ses, told, large, pred, next,
                   crashes>>

(***************************************************************************)
(* Compute host crash (stateless: loses all local session state)           *)
(***************************************************************************)

CrashHost(h) ==
    /\ crashes < MaxCrashes
    /\ ses[h] # NoSes
    /\ crashes' = crashes + 1
    /\ ses' = [ses EXCEPT ![h] = NoSes]
    /\ UNCHANGED <<rec, states, coldVars, coldExt, walObj, inFlight, doneReqs, told, large, pred,
                   next>>

Next ==
    \/ \E h \in Hosts :
        \/ Take(h) \/ TakeOrdered(h) \/ Freeze(h) \/ FenceStep(h) \/ RecoverAndFlush(h)
        \/ Activate(h)
        \/ Commit(h) \/ SendBatch(h) \/ SendRoll(h) \/ LearnFastWal(h)
        \/ ColdSend(h) \/ ColdAck(h) \/ CrashHost(h) \/ MakeFast(h) \/ ColdCreate(h)
        \/ MakerForked(h) \/ CellGone(h)
        \/ Close(h) \/ Resume(h)
        \/ \E id \in Ids : PutLargeExtent(h, id)
        \/ \E seg \in Segs : DeleteWal(h, seg)
    \/ \E req \in inFlight : DeliverFastWal(req) \/ RejectFastWal(req)
    \/ \E m \in coldIF : ColdDeliver(m)
    \/ \E ep \in Epochs, seg \in Segs : SweepWal(ep, seg)
    \/ SweepMadeRecord \/ SweepMadeState \/ ForgetMade \/ FinishFork \/ DropVersion
    \/ CheckFails \/ GiveUp
    \/ \E obj \in coldExt : GcCold(obj)

Spec == Init /\ [][Next]_vars

Symmetry == Permutations(Hosts)

(***************************************************************************)
(* Invariants                                                              *)
(***************************************************************************)

\* The writer whose taking the record is, opened.
Serving(h) == ses[h].st = "serving" /\ ses[h].ep = rec.epoch /\ OpenedEp = rec.epoch

\* Every commit acknowledged to the guest (FastWal or Uploaded) is in the history of the
\* serving writer named by the record.
DurableSurvives ==
    \A h \in Hosts : Serving(h) => told \subseteq Range(ses[h].log)

\* What the cold bucket's history holds, as a reader finds it, is a prefix of the serving
\* writer's history: no commit twice, none missing.
HistoryIsPrefix ==
    \A h \in Hosts : Serving(h) => IsPrefix(IdsOf(View), ses[h].log)

\* No commit appears without its predecessor in the serving writer's history (catches skip gaps).
NoGaps ==
    \A h \in Hosts :
        Serving(h) =>
            \A i \in 1..Len(ses[h].log) :
                IF i = 1 THEN pred[ses[h].log[1]] = 0
                ELSE pred[ses[h].log[i]] = ses[h].log[i - 1]

\* Every large commit acknowledged to the guest has its large extent present in the cold
\* bucket under a key the cell's history names, the active fast-WAL epoch, or the record's.
LargeExtentsPresent ==
    \A id \in told \cap large :
        \/ \E obj \in NamedExt : obj.c = id /\ obj \in coldExt
        \/ (ActiveWal > 0 /\ [ep |-> ActiveWal, c |-> id] \in coldExt)
        \/ (rec.epoch > 0 /\ [ep |-> rec.epoch, c |-> id] \in coldExt)

\* No open (non-rolled, non-fenced) WAL object ever fills to MaxParts, so a taker's Fence
\* append is never blocked by S3 Express's 10,000-part limit.
FenceHasRoom ==
    \A ep \in Epochs, seg \in Segs :
        LET obj == walObj[ep][seg] IN
        Len(obj) = MaxParts => (IsRolled(obj) \/ IsFenced(obj))

\* A cell told made (doc-33's Fast WAL making) is never lost: its cold record or its zonal made
\* record is there.
MadeSurvives == "made" \in madeSeen => rec.epoch > 0 \/ zmade > 0

\* A commit told is of a cell never given up: no fork fails once a commit of its child is told.
ToldNotUnmade == told # {} => ~rec.deleted

\* Reachability (ReachesMadeForkFailed): a fork's child told made is given up, its version dropped
\* before its fork was made.
NoForkFailed == ~rec.deleted

\* Reachability (ReachesForkTaken): a taker makes the fork of a child its maker left being made,
\* and serves it, a commit told.
NoForkTakenServed == ~(IsFork /\ told # {} /\ \E h \in Hosts : Serving(h) /\ ses[h].ep > 1)

\* Reachability (ReachesSweptMade): the sweep completed a making, and a taker serves the cell, the
\* maker's commits told.
NoSweptServed == ~("swept" \in madeSeen /\ told # {} /\ \E h \in Hosts : Serving(h) /\ ses[h].ep > 1)

\* Reachability (ReachesMadeForgotten): the zonal made record deleted, a taker serves the cell, the
\* maker's commits told.
NoForgottenServed ==
    ~("forgotten" \in madeSeen /\ told # {} /\ \E h \in Hosts : Serving(h) /\ ses[h].ep > 1)

\* Reachability (ReachesGoneAtFreeze): a taker goes by the zonal made record it read before its
\* claim, deleted by its freeze (madeReadBeforeClaim).
NoGoneAtFreeze == "goneAtFreeze" \notin madeSeen

\* Reachability (ReachesLevelRefused): a host unable to serve the Fast WAL level refuses a cell
\* whose record names it, where the cell's states name no WAL (levelInRecord).
NoLevelRefused == "levelRefused" \notin madeSeen

\* Reachability (ReachesLateCold): a cold PUT lands after a later take claimed its cell.
NoLateCold == ~lateCold

\* Reachability (ReachesMakerFenced): a taker creates the cold record of a cell made zonally
\* before its maker's background create.
NoMakerFenced == ~makerFenced

\* Reachability (ReachesSupersededNewest): a taker's state is the newest while the record has moved
\* past it (trustedCleanup).
NoSupersededNewest == ~\E x \in states : x.ep = OpenedEp /\ x.ep < rec.epoch /\ x.ep > 1

\* Reachability (ReachesContinued): a writer resumed from a kept taking appended to its epoch's WAL
\* past the segment the closer rolled.
NoContinued == ~\E h \in Hosts : ses[h].resumed /\ ses[h].curSeg > 0 /\ ses[h].walOff > 0

=============================================================================
