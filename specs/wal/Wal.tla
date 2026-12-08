------------------------------- MODULE Wal ----------------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                  *)
(* Use of this source code is governed by a BSD-style license that can be *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Host-shared POSIX WAL (Fsync::Wal) with persistent RFC 9562 UUIDv7     *)
(* identity in <C>head.wal (board 16717):                                  *)
(*                                                                         *)
(* - Two hosts may mount exclusive POSIX WAL volumes (local NVMe or        *)
(*   attached zonal/replicated CSI PVCs that can detach and reattach to    *)
(*   another host after a crash).                                          *)
(* - A writer appends encrypted commits to its mounted WAL, fdatasyncs,    *)
(*   and CAS-sets <C>head.wal = w via the 4-state WalHeadController        *)
(*   (Detached / Attaching / Attached / Detaching) before acknowledging    *)
(*   fsync.                                                                *)
(* - Background cold uploads advance `cold`, clear <C>head.wal = 0 once    *)
(*   caught up with no in-flight append, and reclaim WAL segments.         *)
(* - Cross-host head::take refuses takeover when <C>head.wal = w unless    *)
(*   the taker holds WAL w (preserving <C>head.wal = w until drained) or   *)
(*   explicitly runs disaster-recovery `force_drop_wal`.                   *)
(*                                                                         *)
(* Rules (each with a failing mutation in specs/wal/mutations/):           *)
(* - casBeforeAck: CAS <C>head.wal = w before acknowledging fsync.         *)
(* - refuseForeignWal: refuse head::take when head.wal # host_wal.         *)
(* - preserveWalOnTake: same-WAL head::take preserves head.wal until cold. *)
(* - detachWaitsInFlight: WalHeadController never detaches during an       *)
(*   in-flight append or while cold < max_wal.                             *)
(* - reclaimWaitsColdAck: never reclaim WAL entries above cold_acked.      *)
(* - reclaimKeepsSentinel: keep at least the latest WAL entry pinned while *)
(*   <C>head.wal = w or attach/detach CAS is in flight so a crash before   *)
(*   set_wal(None) always leaves the cell discoverable to the drainer.     *)
(* - replayOnlyIfHeadMatches: only replay WAL entries when head.wal = w    *)
(*   (discarding pre-CAS un-acked or force-dropped entries).               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Hosts,          \* e.g. {1, 2}
    Wals,           \* e.g. {1, 2}
    MaxCommits,     \* e.g. 2
    MaxCrashes,     \* e.g. 2
    Rules           \* subset of AllRules

AllRules == {
    "casBeforeAck",
    "refuseForeignWal",
    "preserveWalOnTake",
    "detachWaitsInFlight",
    "reclaimWaitsColdAck",
    "reclaimKeepsSentinel",
    "replayOnlyIfHeadMatches"
}

ASSUME Rules \subseteq AllRules

CtrlStates == {"detached", "attaching", "attached", "detaching"}

VARIABLES
    host_wal,       \* [Hosts -> Wals \cup {0}] WAL currently mounted (flocked) on host h
    head_owner,     \* Hosts \cup {0}: host currently holding <C>head (0 = closed/crashed)
    head_wal,       \* Wals \cup {0}: <C>head.wal in object storage
    cold,           \* 0..MaxCommits: highest commit acknowledged in cold object storage
    wal_entries,    \* [Wals -> SUBSET (1..MaxCommits)]: durable synced commits in WAL w
    local_log,      \* [Hosts -> 0..MaxCommits]: committed local state on host h (wiped on crash)
    ctrl_state,     \* CtrlStates: 4-state WalHeadController on head_owner
    in_flight,      \* BOOLEAN: whether an Fsync::Wal append is in progress on head_owner
    append_seq,     \* 0..MaxCommits: commit seq currently written by in-flight WAL append
    wal_synced,     \* BOOLEAN: whether append_seq is synced to host_wal[head_owner]
    max_wal,        \* 0..MaxCommits: WalHeadController.max_wal_commit on head_owner
    acked,          \* 0..MaxCommits: highest commit acknowledged to guest
    forced,         \* BOOLEAN: operator explicitly ran force_drop_wal
    resurrected,    \* BOOLEAN: stale pre-CAS or force-dropped WAL entry was replayed
    reattached,     \* BOOLEAN: reachability witness (WAL moved to a different host and drained)
    crashes         \* 0..MaxCrashes

vars == <<host_wal, head_owner, head_wal, cold, wal_entries, local_log,
          ctrl_state, in_flight, append_seq, wal_synced, max_wal,
          acked, forced, resurrected, reattached, crashes>>

On(r) == r \in Rules

MaxSet(S) == IF S = {} THEN 0 ELSE CHOOSE x \in S : \A y \in S : x >= y

TypeOK ==
    /\ host_wal \in [Hosts -> Wals \cup {0}]
    /\ head_owner \in Hosts \cup {0}
    /\ head_wal \in Wals \cup {0}
    /\ cold \in 0..MaxCommits
    /\ wal_entries \in [Wals -> SUBSET (1..MaxCommits)]
    /\ local_log \in [Hosts -> 0..MaxCommits]
    /\ ctrl_state \in CtrlStates
    /\ in_flight \in BOOLEAN
    /\ append_seq \in 0..MaxCommits
    /\ wal_synced \in BOOLEAN
    /\ max_wal \in 0..MaxCommits
    /\ acked \in 0..MaxCommits
    /\ forced \in BOOLEAN
    /\ resurrected \in BOOLEAN
    /\ reattached \in BOOLEAN
    /\ crashes \in 0..MaxCrashes

\* At most one host may hold flock on any WAL volume at a time.
WalExclusivity ==
    \A h1, h2 \in Hosts :
        (host_wal[h1] # 0 /\ host_wal[h1] = host_wal[h2]) => h1 = h2

Init ==
    \* Host 1 starts with WAL 1 mounted; Host 2 starts with WAL 2 mounted.
    /\ host_wal = [h \in Hosts |-> h]
    /\ head_owner = 0
    /\ head_wal = 0
    /\ cold = 0
    /\ wal_entries = [w \in Wals |-> {}]
    /\ local_log = [h \in Hosts |-> 0]
    /\ ctrl_state = "detached"
    /\ in_flight = FALSE
    /\ append_seq = 0
    /\ wal_synced = FALSE
    /\ max_wal = 0
    /\ acked = 0
    /\ forced = FALSE
    /\ resurrected = FALSE
    /\ reattached = FALSE
    /\ crashes = 0

\* ---- PVC / WAL volume detach & reattach across hosts (e.g. Kubernetes StatefulSet) ----

\* A host with no open cell (or after crash) unmounts its WAL so another host can mount it.
UnmountWal(h) ==
    /\ head_owner # h
    /\ host_wal[h] # 0
    /\ host_wal' = [host_wal EXCEPT ![h] = 0]
    /\ UNCHANGED <<head_owner, head_wal, cold, wal_entries, local_log,
                   ctrl_state, in_flight, append_seq, wal_synced, max_wal,
                   acked, forced, resurrected, reattached, crashes>>

\* A host with no mounted WAL mounts an unmounted WAL volume w (acquiring wal.lock flock).
MountWal(h, w) ==
    /\ head_owner # h
    /\ host_wal[h] = 0
    /\ \A other \in Hosts : host_wal[other] # w
    /\ host_wal' = [host_wal EXCEPT ![h] = w]
    /\ UNCHANGED <<head_owner, head_wal, cold, wal_entries, local_log,
                   ctrl_state, in_flight, append_seq, wal_synced, max_wal,
                   acked, forced, resurrected, reattached, crashes>>

\* ---- Opening / taking the cell (head::take + Shared::opened) ----

Take(h) ==
    /\ head_owner = 0
    /\ host_wal[h] # 0
    /\ LET w == host_wal[h]
           can_take == IF On("refuseForeignWal")
                       THEN (head_wal = 0 \/ head_wal = w)
                       ELSE TRUE
       IN
       /\ can_take
       /\ LET should_replay ==
                IF On("replayOnlyIfHeadMatches")
                THEN head_wal = w
                ELSE wal_entries[w] # {}
              replayed_max == IF should_replay THEN MaxSet(wal_entries[w]) ELSE 0
              new_local == IF replayed_max > cold THEN replayed_max ELSE cold
              new_head_wal ==
                IF On("preserveWalOnTake") THEN head_wal ELSE 0
              stale_replayed ==
                /\ should_replay
                /\ head_wal = 0
                /\ replayed_max > cold
          IN
          /\ head_owner' = h
          /\ head_wal' = new_head_wal
          /\ local_log' = [local_log EXCEPT ![h] = new_local]
          /\ ctrl_state' = IF new_head_wal # 0 THEN "attached" ELSE "detached"
          /\ max_wal' = IF new_head_wal # 0 THEN new_local ELSE 0
          /\ in_flight' = FALSE
          /\ append_seq' = 0
          /\ wal_synced' = FALSE
          /\ resurrected' = (resurrected \/ stale_replayed)
          /\ wal_entries' =
                IF head_wal = 0 /\ ~should_replay
                THEN [wal_entries EXCEPT ![w] = {}]
                ELSE wal_entries
          /\ UNCHANGED <<host_wal, cold, acked, forced, reattached, crashes>>

\* Operator disaster-recovery takeover with `force_drop_wal = true`: clears foreign head_wal.
ForceDropTake(h) ==
    /\ head_owner = 0
    /\ host_wal[h] # 0
    /\ head_wal # 0
    /\ head_wal # host_wal[h]
    /\ head_owner' = h
    /\ head_wal' = 0
    /\ local_log' = [local_log EXCEPT ![h] = cold]
    /\ ctrl_state' = "detached"
    /\ max_wal' = 0
    /\ in_flight' = FALSE
    /\ append_seq' = 0
    /\ wal_synced' = FALSE
    /\ forced' = TRUE
    /\ UNCHANGED <<host_wal, cold, wal_entries, acked, resurrected, reattached, crashes>>

\* ---- Fsync::Wal write path (LocalCell::commit -> PosixWal::append -> WalHeadController::ensure_attached -> ack) ----

\* Step 1: Begin an Fsync::Wal commit locally and mark in_flight = TRUE.
BeginWalCommit ==
    /\ head_owner # 0
    /\ ~in_flight
    /\ local_log[head_owner] < MaxCommits
    /\ LET next == local_log[head_owner] + 1
       IN
       /\ local_log' = [local_log EXCEPT ![head_owner] = next]
       /\ in_flight' = TRUE
       /\ append_seq' = next
       /\ wal_synced' = FALSE
       /\ UNCHANGED <<host_wal, head_owner, head_wal, cold, wal_entries,
                      ctrl_state, max_wal, acked, forced, resurrected, reattached, crashes>>

\* Step 2: Sync append_seq to the host's mounted POSIX WAL (O_DIRECT + fdatasync).
SyncWalCommit ==
    /\ head_owner # 0
    /\ in_flight
    /\ ~wal_synced
    /\ LET w == host_wal[head_owner]
       IN
       /\ w # 0
       /\ wal_entries' = [wal_entries EXCEPT ![w] = @ \cup {append_seq}]
       /\ wal_synced' = TRUE
       /\ UNCHANGED <<host_wal, head_owner, head_wal, cold, local_log,
                      ctrl_state, in_flight, append_seq, max_wal,
                      acked, forced, resurrected, reattached, crashes>>

\* Step 3a: WalHeadController::ensure_attached transitions Detached -> Attaching.
StartAttachCas ==
    /\ head_owner # 0
    /\ in_flight
    /\ wal_synced
    /\ ctrl_state = "detached"
    /\ cold < append_seq
    /\ ctrl_state' = "attaching"
    /\ max_wal' = IF append_seq > max_wal THEN append_seq ELSE max_wal
    /\ UNCHANGED <<host_wal, head_owner, head_wal, cold, wal_entries, local_log,
                   in_flight, append_seq, wal_synced, acked, forced, resurrected, reattached, crashes>>

\* Step 3b: Writer::set_wal(Some(w)) CAS lands on <C>head; Attaching -> Attached.
FinishAttachCas ==
    /\ head_owner # 0
    /\ ctrl_state = "attaching"
    /\ head_wal' = host_wal[head_owner]
    /\ ctrl_state' = "attached"
    /\ UNCHANGED <<host_wal, head_owner, cold, wal_entries, local_log,
                   in_flight, append_seq, wal_synced, max_wal,
                   acked, forced, resurrected, reattached, crashes>>

\* Step 4: Acknowledge Fsync::Wal commit to guest and release in_flight guard.
AckWalCommit ==
    /\ head_owner # 0
    /\ in_flight
    /\ wal_synced
    /\ IF On("casBeforeAck")
       THEN (ctrl_state = "attached" \/ cold >= append_seq)
       ELSE TRUE
    /\ max_wal' = IF append_seq > max_wal THEN append_seq ELSE max_wal
    /\ acked' = IF append_seq > acked THEN append_seq ELSE acked
    /\ in_flight' = FALSE
    /\ append_seq' = 0
    /\ wal_synced' = FALSE
    /\ UNCHANGED <<host_wal, head_owner, head_wal, cold, wal_entries, local_log,
                   ctrl_state, forced, resurrected, reattached, crashes>>

\* ---- Cold background upload, detach CAS, segment reclamation, and clean close ----

\* Cold uploader uploads and acknowledges one more local commit in object storage.
ColdAck ==
    /\ head_owner # 0
    /\ cold < local_log[head_owner]
    /\ cold' = cold + 1
    /\ UNCHANGED <<host_wal, head_owner, head_wal, wal_entries, local_log,
                   ctrl_state, in_flight, append_seq, wal_synced, max_wal,
                   acked, forced, resurrected, reattached, crashes>>

\* WalHeadController::maybe_detach transitions Attached -> Detaching once cold caught up.
StartDetachCas ==
    /\ head_owner # 0
    /\ ctrl_state = "attached"
    /\ IF On("detachWaitsInFlight")
       THEN (~in_flight /\ cold >= max_wal)
       ELSE TRUE
    /\ ctrl_state' = "detaching"
    /\ UNCHANGED <<host_wal, head_owner, head_wal, cold, wal_entries, local_log,
                   in_flight, append_seq, wal_synced, max_wal,
                   acked, forced, resurrected, reattached, crashes>>

\* Writer::set_wal(None) CAS lands on <C>head; Detaching -> Detached.
FinishDetachCas ==
    /\ head_owner # 0
    /\ ctrl_state = "detaching"
    /\ head_wal' = 0
    /\ ctrl_state' = "detached"
    /\ reattached' = (reattached \/ (head_owner = 2 /\ host_wal[2] = 1 /\ cold > 0))
    /\ UNCHANGED <<host_wal, head_owner, cold, wal_entries, local_log,
                   in_flight, append_seq, wal_synced, max_wal,
                   acked, forced, resurrected, crashes>>

\* PosixWal::release_cell_through reclaims WAL entries already acknowledged in cold storage,
\* retaining at least the latest WAL entry as a discovery sentinel while head_wal names w or an
\* attach/detach CAS is in flight (board 16717, review 899 #5287/#5301).
ReclaimWal ==
    /\ head_owner # 0
    /\ LET w == host_wal[head_owner]
       IN
       /\ w # 0
       /\ wal_entries[w] # {}
       /\ LET pinned == (ctrl_state # "detached" \/ head_wal = w)
              keep_sentinel == On("reclaimKeepsSentinel") /\ pinned
              max_entry == CHOOSE m \in wal_entries[w] : \A x \in wal_entries[w] : m >= x
              remaining ==
                IF On("reclaimWaitsColdAck")
                THEN IF keep_sentinel
                     THEN {e \in wal_entries[w] : e > cold \/ e = max_entry}
                     ELSE {e \in wal_entries[w] : e > cold}
                ELSE {}
          IN
          /\ remaining # wal_entries[w]
          /\ wal_entries' = [wal_entries EXCEPT ![w] = remaining]
       /\ UNCHANGED <<host_wal, head_owner, head_wal, cold, local_log,
                      ctrl_state, in_flight, append_seq, wal_synced, max_wal,
                      acked, forced, resurrected, reattached, crashes>>

\* Clean close: waits until cold catches up, no append in flight, and head_wal detached.
CleanClose ==
    /\ head_owner # 0
    /\ ~in_flight
    /\ cold >= local_log[head_owner]
    /\ ctrl_state = "detached"
    /\ head_wal = 0
    /\ head_owner' = 0
    /\ UNCHANGED <<host_wal, head_wal, cold, wal_entries, local_log,
                   ctrl_state, in_flight, append_seq, wal_synced, max_wal,
                   acked, forced, resurrected, reattached, crashes>>

\* ---- Hard host crash (loses in-memory state + local JBOD, keeps durable WAL volume on PVC) ----

Crash ==
    /\ head_owner # 0
    /\ crashes < MaxCrashes
    /\ LET h == head_owner
       IN
       /\ crashes' = crashes + 1
       /\ head_owner' = 0
       /\ local_log' = [local_log EXCEPT ![h] = 0]
       /\ ctrl_state' = "detached"
       /\ in_flight' = FALSE
       /\ append_seq' = 0
       /\ wal_synced' = FALSE
       /\ max_wal' = 0
       \* Note: host_wal[h] stays mounted until UnmountWal(h) detaches the PVC or h restarts.
       /\ UNCHANGED <<host_wal, head_wal, cold, wal_entries, acked, forced, resurrected, reattached>>

Next ==
    \/ \E h \in Hosts : UnmountWal(h)
    \/ \E h \in Hosts, w \in Wals : MountWal(h, w)
    \/ \E h \in Hosts : Take(h)
    \/ \E h \in Hosts : ForceDropTake(h)
    \/ BeginWalCommit
    \/ SyncWalCommit
    \/ StartAttachCas
    \/ FinishAttachCas
    \/ AckWalCommit
    \/ ColdAck
    \/ StartDetachCas
    \/ FinishDetachCas
    \/ ReclaimWal
    \/ CleanClose
    \/ Crash

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

\* Every acknowledged Fsync::Wal commit (unless explicitly force-dropped by operator) is
\* recoverable from cold storage + the WAL named by <C>head.wal, and any active writer holds it.
AckedNeverLost ==
    ~forced =>
        /\ (acked > cold =>
                /\ head_wal # 0
                /\ \A s \in (cold + 1)..acked : s \in wal_entries[head_wal])
        /\ (head_owner # 0 => local_log[head_owner] >= acked)

\* No un-acknowledged pre-CAS or force-dropped WAL entry is ever replayed.
NoPhantomResurrection == ~resurrected

\* WAL-Presence Invariant (board 16717, review 899 #5301): whenever <C>head.wal names a WAL
\* volume w, volume w retains at least one durable entry naming C so startup/reattach scanning
\* always discovers C and clears <C>head.wal = 0 even after a crash between cold-ack and detach.
WalPresenceInvariant ==
    head_wal # 0 => wal_entries[head_wal] # {}

\* ---- Reachability Negations (used only by Reaches*.cfg, which expect violation) ----

NoFullAttachDetachReclaim ==
    ~(acked = MaxCommits /\ cold = MaxCommits /\ head_wal = 0 /\ wal_entries[1] = {})

NoReattachDrain == ~reattached

NoForceDrop == ~(forced /\ head_wal = 0 /\ head_owner # 0)

=============================================================================
