------------------------- MODULE HostMigration -------------------------
EXTENDS Naturals
CONSTANT Rules
AllRules == {"own", "writer", "commit", "complete", "recheck", "serial", "synced", "accepted", "installed", "bound", "allRAM", "sealed"}

\* VM 1 models disk and SQLite through recovery. VM 2 abstracts its
\* independent durable installation into one step. VM 3 is a late arrival.
VM == {1, 2}
Cells == {1, 2}
Empty == [c \in Cells |-> "missing"]
Tail == [c \in Cells |-> "current"]
VARIABLES writer, recovered, decision, copied, synced, installed, ram, receipts, ready, done, sealed, retired, live
vars == <<writer, recovered, decision, copied, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
Init ==
    /\ writer = 1 /\ recovered \in {0, 1, 2}
    /\ decision = "running" /\ copied = Empty /\ synced = {} /\ installed = {}
    /\ ram = {} /\ receipts = {} /\ ready = FALSE /\ done = {} /\ live = VM
    /\ sealed = FALSE /\ retired = FALSE

\* Live staging may already match or go stale because of another commit,
\* an upload, or a local file being rewritten. It confers no ownership.
PreCopy(c) ==
    /\ decision = "running"
    /\ \E v \in {"current", "stale", "missing"} : copied' = [copied EXCEPT ![c] = v]
    /\ UNCHANGED <<writer, recovered, decision, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
\* A delayed live response or cleanup must not change a member after
\* final verification, even while the receiver is still syncing its sibling.
Late(c) ==
    /\ decision = "reserved" /\ c \in synced
    /\ "serial" \notin Rules
    /\ copied' = [copied EXCEPT ![c] = "stale"]
    /\ UNCHANGED <<writer, recovered, decision, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
Quiesce ==
    /\ decision = "running" /\ decision' = "quiesced"
    /\ UNCHANGED <<writer, recovered, copied, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
\* Quiesce observed writer 1 at commit 1. Close can advance the log.
\* A force-drop or other take can preserve the token while changing writer.
Take ==
    /\ decision = "quiesced" /\ writer = 1 /\ writer' = 2
    /\ UNCHANGED <<recovered, decision, copied, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
Reserve ==
    /\ decision = "quiesced"
    /\ ("writer" \in Rules => writer = 1)
    /\ ("commit" \in Rules => recovered >= 1)
    /\ decision' = "reserved"
    /\ UNCHANGED <<writer, recovered, copied, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
Copy(c) ==
    /\ decision = "reserved" /\ c \notin synced
    /\ copied' = [copied EXCEPT ![c] = "current"]
    /\ UNCHANGED <<writer, recovered, decision, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
\* The closed digest covers all bytes and the exact set of files, including
\* reused bytes, files truncated or removed, and any post-round commits.
Sync(c) ==
    /\ decision = "reserved" /\ copied[c] # "missing"
    /\ ("recheck" \in Rules => copied[c] = "current")
    /\ synced' = synced \cup {c}
    /\ UNCHANGED <<writer, recovered, decision, copied, installed, ram, receipts, ready, done, sealed, retired, live>>
Decide ==
    /\ decision = "reserved"
    /\ decision' \in {"accept", "abort"}
    /\ decision' = "accept" =>
        /\ ("complete" \in Rules => \A c \in Cells : copied[c] # "missing")
        /\ ("synced" \in Rules => \A c \in Cells : copied[c] # "missing" => c \in synced)
    /\ UNCHANGED <<writer, recovered, copied, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
\* Crash loses unsynced bytes. The decision and already published directories
\* survive. A lost reply leaves the same state, so retry can install the rest.
Restart ==
    /\ copied' = [c \in Cells |-> IF c \in synced THEN copied[c] ELSE "missing"]
    /\ UNCHANGED <<writer, recovered, decision, synced, installed, ram, receipts, ready, done, sealed, retired, live>>
Install(c) ==
    /\ ("accepted" \in Rules => decision = "accept")
    /\ installed' = installed \cup {c}
    /\ UNCHANGED <<writer, recovered, decision, copied, synced, ram, receipts, ready, done, sealed, retired, live>>
Drain(v) ==
    /\ ram' = ram \cup {v}
    /\ UNCHANGED <<writer, recovered, decision, copied, synced, installed, receipts, ready, done, sealed, retired, live>>
Receipt(v) ==
    /\ ("bound" \in Rules => v \in ram)
    /\ receipts' = receipts \cup {v}
    /\ UNCHANGED <<writer, recovered, decision, copied, synced, installed, ram, ready, done, sealed, retired, live>>
SecondInstall ==
    /\ ready' = TRUE
    /\ UNCHANGED <<writer, recovered, decision, copied, synced, installed, ram, receipts, done, sealed, retired, live>>
FinishVM(v) ==
    /\ v \in live
    /\ IF "own" \in Rules THEN v \in receipts ELSE receipts # {}
    /\ ("installed" \in Rules => IF v = 1 THEN (decision = "accept" /\ installed = Cells) ELSE ready)
    /\ done' = done \cup {v}
    /\ UNCHANGED <<writer, recovered, decision, copied, synced, installed, ram, receipts, ready, sealed, retired, live>>
Stop(v) ==
    /\ v \in done
    /\ live' = live \ {v}
    /\ UNCHANGED <<writer, recovered, decision, copied, synced, installed, ram, receipts, ready, done, sealed, retired>>
Finish ==
    /\ done # {}
    /\ ("allRAM" \in Rules => live = {} /\ done = VM)
    /\ sealed' = ("sealed" \in Rules) /\ retired' = TRUE
    /\ UNCHANGED <<writer, recovered, decision, copied, synced, installed, ram, receipts, ready, done, live>>
Admit ==
    /\ ~sealed /\ live' = live \cup {3}
    /\ UNCHANGED <<writer, recovered, decision, copied, synced, installed, ram, receipts, ready, done, sealed, retired>>
Next == Quiesce \/ Take \/ Reserve \/ Decide \/ Restart \/ SecondInstall \/ Finish \/ Admit
        \/ (\E c \in Cells : PreCopy(c) \/ Copy(c) \/ Sync(c) \/ Late(c) \/ Install(c))
        \/ (\E v \in VM : Drain(v) \/ Receipt(v) \/ FinishVM(v) \/ Stop(v))
Spec == Init /\ [][Next]_vars
NoStaleStage == ~(decision = "reserved" /\ copied[1] = "current" /\ copied[2] = "stale")
NoVerifiedPrefix == ~(decision = "reserved" /\ synced = {1} /\ copied[2] = "missing")
Continuity == decision \notin {"running", "quiesced"} => (writer = 1 /\ recovered >= 1)
NoTake == writer = 1
NoAdvance == ~(retired /\ recovered = 2)
Durable == decision = "accept" => (synced = Cells /\ copied = Tail)
Exclusive == installed # {} => decision = "accept"
Independent ==
    /\ done \subseteq ram
    /\ (1 \in done => (decision = "accept" /\ installed = Cells /\ synced = Cells /\ copied = Tail))
    /\ (2 \in done => ready)
    /\ (retired => (done = VM /\ live = {}))
NoEarlyRelease == ~(done = {1} /\ live = {2} /\ ram = {1} /\ ~ready)
NoOtherRelease == ~(done = {2} /\ live = {1} /\ ram = {2} /\ decision = "running")
NoRetirement == ~retired
NoAbort == decision # "abort"
=======================================================================
