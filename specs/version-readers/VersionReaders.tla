------------------------ MODULE VersionReaders ------------------------
\* Copyright 2026 The cladefs Authors. All rights reserved.
\* Use of this source code is governed by a BSD-style license that can be
\* found in the LICENSE file.
\*
\* Board 17046. One origin, one untouched block. The cache always contains
\* version 42's old map, even when the trusted name no longer agrees. Two
\* overlapping reference lifetimes on one host. The first has a second
\* consumer. The original use may be a fault, mapping or fork.
\* A pass sees the writer's state, then the origin prefix, then deletes.
\* Storage, checkpoints, takings and real child recovery: specs/bucket.
EXTENDS Naturals

CONSTANT Omit
On(rule) == Omit # rule

VARIABLES
    name, moved, bytes, gc, swept,  \* writer and per-cell pass
    host,                          \* partition affects only the reader
    pc, index, refs, pending,       \* index, landed and in-flight PUTs
    joiner,                        \* one independent use of reference 1
    child,                         \* independent fork reference
    scan, refused, bad, late, cold \* reconciliation and witness history

writer == <<name, moved, bytes, gc, swept>>
reader == <<host, pc, index, refs, pending, joiner, child, refused, bad, late, cold>>
vars == <<writer, reader, scan>>
Runs == {1, 2}
Key(r) == IF On("freshKey") THEN r ELSE 1
CanRead(r) == (r = 1 /\ joiner = "reading")
              \/ pc[r] \in {"live", "draining", "making", "referred"}
Holds(r) == CanRead(r) \/ (r = 1 /\ joiner = "reserved")
Needed == (\E r \in Runs : Holds(r)) \/ child = "held"
Named == name \in {"shared", "private"}
Referenced == refs # {} \/ child \in {"pending", "held"}

Init ==
    /\ name = "shared" /\ moved = FALSE /\ bytes = TRUE
    /\ gc = "idle" /\ swept = FALSE /\ host = "up"
    /\ pc = [r \in Runs |-> "new"]
    /\ index = {} /\ refs = {} /\ pending = {} /\ child = "none" /\ joiner = "none"
    /\ scan = "idle" /\ refused = "none" /\ bad = FALSE /\ late = FALSE /\ cold = FALSE

\* "other" is an adversarial cache mismatch (same name, different
\* epoch or cut). "private" still retains the bytes for the owner.
ChangeName ==
    /\ Named
    /\ name' \in IF name = "shared" THEN {"private", "gone", "other"}
                 ELSE {"gone", "other"}
    /\ UNCHANGED <<moved, bytes, gc, swept, reader>>

\* Even a writer that missed the reference in its compaction hint can
\* move today's last copy. It cannot rewrite the historical map.
Move ==
    /\ ~moved /\ moved' = TRUE
    /\ UNCHANGED <<name, bytes, gc, swept, reader>>

\* With relist omitted, sample refs before the head (the candidate LIST).
BeginPass ==
    /\ gc = "idle"
    /\ gc' = IF On("relist") THEN IF Named \/ ~moved THEN "keep" ELSE "list"
             ELSE IF Referenced THEN "keep" ELSE "head"
    /\ UNCHANGED <<name, moved, bytes, swept, reader>>

FinishSurvey ==
    /\ gc \in {"list", "head"}
    /\ LET keep == IF gc = "list" THEN Referenced ELSE Named \/ ~moved
       IN gc' = IF keep THEN "held" ELSE "delete"
    /\ UNCHANGED <<name, moved, bytes, swept, reader>>

Apply ==
    /\ gc \in {"keep", "held", "delete"}
    /\ bytes' = (bytes /\ gc # "delete")
    /\ swept' = (swept \/ gc = "held")
    /\ gc' = "idle"
    /\ UNCHANGED <<name, moved, reader>>

Set(r, phase) == pc' = [pc EXCEPT ![r] = phase]

\* A cached lookup may already be out of date. The index lands first.
Start(r) ==
    /\ host = "up" /\ pc[r] = "new"
    /\ Set(r, "sent")
    /\ index' = index \cup {Key(r)} /\ pending' = pending \cup {r}
    /\ UNCHANGED <<writer, host, refs, joiner, child, refused, bad, late, cold>>

\* Single dispatch. An unanswered create can land even after retirement.
Land(r) ==
    /\ r \in pending
    /\ pending' = pending \ {r} /\ refs' = refs \cup {Key(r)}
    /\ Set(r, IF pc[r] = "sent" THEN "check" ELSE pc[r])
    /\ UNCHANGED <<writer, host, index, joiner, child, refused, bad, late, cold>>

Admit(r) ==
    /\ host = "up" /\ pc[r] = "check"
    /\ LET allowed == name = "shared"
           accept == allowed \/ (~On("postCheck") /\ name = "gone")
                     \/ (~On("exactOrigin") /\ name = "other")
       IN /\ Set(r, IF accept THEN "live" ELSE "closing")
          /\ bad' = (bad \/ (accept /\ ~allowed))
          /\ refused' = IF accept THEN refused ELSE name
    /\ UNCHANGED <<writer, host, index, refs, pending, joiner, child, late, cold>>

\* Under the slot lock, either the new consumer acquires a use or the
\* last owner has detached the reference. A detached ID cannot be revived.
Reserve ==
    /\ host = "up" /\ joiner = "none"
    /\ pc[1] = "live" \/ (~On("joinClosing") /\ pc[1] = "closing" /\ 1 \in refs)
    /\ joiner' = "reserved"
    /\ UNCHANGED <<writer, host, pc, index, refs, pending, child, refused, bad, late, cold>>

\* The original user can finish during this consumer's trusted read.
\* "joined" means the second consumer is the only remaining user.
EndUse(r) ==
    LET owns == joiner = "reading" \/ (On("holdReservation") /\ joiner = "reserved")
    IN IF r = 1 /\ owns THEN "joined" ELSE "closing"
DropJoin == Set(1, IF pc[1] = "joined" THEN "closing" ELSE pc[1])

CheckJoin ==
    /\ host = "up" /\ joiner = "reserved"
    /\ LET accept == name = "shared" \/ (~On("reauthorize") /\ name = "private")
       IN /\ joiner' = IF accept THEN "reading" ELSE "none"
          /\ IF accept THEN UNCHANGED pc ELSE DropJoin
          /\ bad' = (bad \/ (accept /\ name # "shared"))
          /\ refused' = IF accept THEN refused ELSE "join"
    /\ UNCHANGED <<writer, host, index, refs, pending, child, late, cold>>

Leave ==
    /\ joiner # "none" /\ joiner' = "none" /\ DropJoin
    /\ UNCHANGED <<writer, host, index, refs, pending, child, refused, bad, late, cold>>

\* Cancellation or failure before exposure leaves cleanup owned by
\* the daemon. A sent PUT with unknown outcome retains its index.
Cancel(r) ==
    /\ pc[r] \in {"sent", "check"}
    /\ Set(r, "closing")
    /\ UNCHANGED <<writer, host, index, refs, pending, joiner, child, refused, bad, late, cold>>

\* Stop new work, then finish the last queued read or DAX unmap.
Stop(r) ==
    /\ pc[r] \in {"live", "draining"}
    /\ Set(r, IF pc[r] = "live" THEN "draining" ELSE EndUse(r))
    /\ UNCHANGED <<writer, host, index, refs, pending, joiner, child, refused, bad, late, cold>>

\* One real fork. Its provisional reference can keep the origin through
\* a concurrent drop, but cannot authorize the child after the drop.
Fork(r) ==
    /\ pc[r] = "live" /\ child = "none"
    /\ \A s \in Runs : pc[s] # "making"
    /\ Set(r, "making")
    /\ UNCHANGED <<writer, host, index, refs, pending, joiner, child, refused, bad, late, cold>>

ReferChild(r) ==
    /\ host = "up" /\ pc[r] = "making"
    /\ Set(r, "referred") /\ child' = "pending"
    /\ UNCHANGED <<writer, host, index, refs, pending, joiner, refused, bad, late, cold>>

Handoff(r) ==
    /\ host = "up" /\ pc[r] = "referred"
    /\ Set(r, EndUse(r))
    /\ LET accept == name = "shared" \/ ~On("checkFork")
       IN /\ child' = IF accept THEN "held" ELSE "aborted"
          /\ bad' = (bad \/ (accept /\ name # "shared"))
    /\ UNCHANGED <<writer, host, index, refs, pending, joiner, refused, late, cold>>

\* Existing child recovery resolves an interrupted making. A successfully
\* handed-off child is independent of its maker's reader incarnation.
AbortChild ==
    /\ host \in {"dead", "retired"} /\ child = "pending"
    /\ child' = "aborted"
    /\ UNCHANGED <<writer, host, pc, index, refs, pending, joiner, refused, bad, late, cold>>

DropChild ==
    /\ child = "held" /\ child' = "gone"
    /\ UNCHANGED <<writer, host, pc, index, refs, pending, joiner, refused, bad, late, cold>>

\* The index is removed only after the reference. A lost reply
\* can leave a second DELETE outstanding when the slot reopens.
Release(r) ==
    /\ host = "up"
    /\ pc[r] = "closing" \/ (pc[r] = "draining" /\ ~On("drain"))
       \/ (pc[r] = "making" /\ ~On("handoff"))
    /\ r \notin pending \/ ~On("trackCreate")
    /\ Set(r, IF Holds(r) THEN pc[r] ELSE "closed")
    /\ refs' = refs \ {Key(r)} /\ index' = index \ {Key(r)}
    /\ UNCHANGED <<writer, host, pending, joiner, child, refused, bad, late, cold>>

LateDelete ==
    /\ pc[1] = "closed" /\ pc[2] = "live" /\ ~late
    /\ Key(2) \in refs
    /\ refs' = refs \ {Key(1)} /\ index' = index \ {Key(1)}
    /\ late' = TRUE
    /\ UNCHANGED <<writer, host, pc, pending, joiner, child, refused, bad, cold>>

\* Partition can last arbitrarily long. No TTL can substitute for loss.
Partition ==
    /\ host \in {"up", "offline"}
    /\ host' = IF host = "up" THEN "offline" ELSE "up"
    /\ UNCHANGED <<writer, pc, index, refs, pending, joiner, child, refused, bad, late, cold>>

Crash ==
    /\ host \in {"up", "offline"}
    /\ host' = "dead" /\ joiner' = "none"
    /\ pc' = [r \in Runs |-> "dead"]
    /\ UNCHANGED <<writer, index, refs, pending, child, refused, bad, late, cold>>

\* A scanner may replace the incarnation to fence a cancelled PUT that
\* has not arrived. Exclusive ownership excludes publication and all
\* remaining uses. The successor uses disjoint IDs, outside this run.
Idle ==
    /\ host = "up"
    /\ \E r \in pending : pc[r] = "closing"
    /\ ~On("idleOnly") \/ (\A r \in Runs : pc[r] \in {"new", "closed", "closing"})

Retire ==
    /\ host = "dead" \/ (host = "offline" /\ ~On("retireDead")) \/ Idle
    /\ host' = "retired"
    /\ refs' = refs \ index /\ index' = {}
    /\ UNCHANGED <<writer, pc, pending, joiner, child, refused, bad, late, cold>>

\* A subsequent pass sees the durable tombstone even if the index is gone.
Reap ==
    /\ host = "retired" /\ refs # {} /\ On("reapLate")
    /\ refs' = {}
    /\ UNCHANGED <<writer, host, pc, index, pending, joiner, child, refused, bad, late, cold>>

ColdRead ==
    /\ host = "up" /\ name = "gone" /\ moved /\ swept
    /\ \E r \in Runs : CanRead(r)
    /\ cold' = TRUE
    /\ UNCHANGED <<writer, host, pc, index, refs, pending, joiner, child, refused, bad, late>>

Protocol ==
    \/ ChangeName \/ Move \/ BeginPass \/ FinishSurvey \/ Apply
    \/ \E r \in Runs : Start(r) \/ Land(r) \/ Admit(r) \/ Cancel(r)
                      \/ Stop(r) \/ Fork(r) \/ ReferChild(r) \/ Handoff(r) \/ Release(r)
    \/ Reserve \/ CheckJoin \/ Leave
    \/ AbortChild \/ DropChild \/ LateDelete \/ Partition \/ Crash \/ Retire \/ Reap \/ ColdRead

\* Look at a single entry of the incarnation index. A sweep that took a
\* snapshot of active IDs *before* listing could miss the reservation of
\* run 1. Once the single PUT has landed, only a closing run is abandoned.
StartScan ==
    /\ host = "up" /\ scan = "idle" /\ pc[1] = "new"
    /\ scan' = "absent" /\ UNCHANGED <<writer, reader>>

Inspect ==
    /\ host = "up" /\ scan = "absent" /\ 1 \in index
    /\ LET active == On("checkOwner") /\ pc[1] # "closing"
           unseen == On("observePut") /\ 1 \notin refs
       IN /\ scan' = IF active THEN "kept" ELSE IF unseen THEN "waiting" ELSE "cleaned"
          /\ refs' = IF active \/ unseen THEN refs ELSE refs \ {1}
          /\ index' = IF active \/ unseen THEN index ELSE index \ {1}
    /\ UNCHANGED <<writer, host, pc, pending, joiner, child, refused, bad, late, cold>>

Step(Action) == Action /\ UNCHANGED scan
Next == Step(Protocol) \/ StartScan \/ Inspect

Spec == Init /\ [][Next]_vars

Authorized == ~bad
Protected == \A r \in Runs : Holds(r) => Key(r) \in refs
ColdBytes == Needed => bytes
Tracked == host # "retired" => refs \subseteq index
LateSafe == (late /\ pc[2] = "live") => Key(2) \in refs

\* Once all uses end and the writer moves on, even a delayed create
\* cannot pin bytes forever. Assume eventual reconnection, retirement
\* of dead hosts, resolution of outstanding publications and fair passes.
\* A PUT that never lands keeps no bytes and can be elided for liveness.
Heal == host = "offline" /\ Partition
FairSpec ==
    /\ Spec
    /\ WF_vars(Step(Heal)) /\ WF_vars(Step(Retire)) /\ WF_vars(Step(Reap))
    /\ WF_vars(Step(AbortChild))
    /\ WF_vars(Step(BeginPass)) /\ WF_vars(Step(FinishSurvey)) /\ WF_vars(Step(Apply))
    /\ \A r \in Runs :
        /\ WF_vars(Step(Land(r)))
        /\ WF_vars(Step(Cancel(r)))
        /\ SF_vars(Step(Release(r)))
Reclaim == (~Named /\ moved /\ ~Needed) ~> (~bytes /\ refs = {} /\ pending = {})

\* Reachability configs check these negations with every rule enabled.
NoColdRead == ~cold
NoRejectedHit == ~(refused = "join" /\ name = "private" /\ (\E r \in Runs : Holds(r)))
NoMismatch == refused # "other"
NoFailedReclaim == ~(refused = "gone" /\ pc[1] = "closed" /\ pc[2] = "new" /\ ~bytes /\ refs = {})
NoReopen == ~(late /\ pc[2] = "live" /\ 2 \in refs)
NoDraining == ~(cold /\ pc[1] = "draining" /\ name = "gone")
NoHandoff == ~(child = "held" /\ refs = {} /\ name = "gone" /\ moved /\ swept /\ bytes)
NoRefusedFork == ~(child = "aborted" /\ name = "private" /\ host = "up")
NoOutage == ~(host = "offline" /\ pc[1] = "live" /\ name = "gone" /\ swept /\ bytes)
NoIdleRotation == ~(host = "retired" /\ pc[1] = "closing" /\ 1 \in pending /\ index = {})
NoRetirement == ~(host = "retired" /\ cold /\ ~bytes /\ refs = {})
NoLatePut == ~(host = "retired" /\ refs # {} /\ index = {})
NoCancelledPut == ~(pc[1] = "closing" /\ 1 \in pending /\ 1 \in index)
NoJoin == ~(pc[1] = "joined" /\ joiner = "reading" /\ name = "gone" /\ swept /\ 1 \in refs)
NoReservation == ~(pc[1] = "joined" /\ joiner = "reserved" /\ 1 \in refs)
NoPendingScan == ~(scan = "waiting" /\ pc[1] = "closing" /\ 1 \in refs /\ 1 \in index)
NoConcurrentScan == ~(scan = "kept" /\ pc[1] = "live" /\ 1 \in refs)
NoLastRelease == ~(cold /\ child = "gone" /\ host = "up" /\ refs = {} /\ ~bytes)

=======================================================================
