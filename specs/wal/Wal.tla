------------------------------- MODULE Wal ----------------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                  *)
(* Use of this source code is governed by a BSD-style license that can be *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Host-shared POSIX WAL (Fsync::Wal + Fsync::Ordered) with persistent     *)
(* RFC 9562 UUIDv7 identity in <C>head.wal (board 16717):                  *)
(*                                                                         *)
(* - Two hosts may mount exclusive POSIX WAL volumes (local NVMe or        *)
(*   attached zonal/replicated CSI PVCs that can detach and reattach to    *)
(*   another host after a crash).                                          *)
(* - Fsync::Wal: writer appends encrypted commits to its mounted WAL,      *)
(*   fdatasyncs, and CAS-sets <C>head.wal = w via the 4-state              *)
(*   WalHeadController (Detached / Attaching / Attached / Detaching)       *)
(*   before acknowledging fsync.                                           *)
(* - Fsync::Ordered: writer shares the same PosixWal asynchronously        *)
(*   without attaching <C>head.wal, releases WAL entries once framed       *)
(*   locally (`ordered_local_durable`) or cold-acked, and on same-host     *)
(*   crash recovery replays only entries whose stamped `head_epoch`        *)
(*   matches `<C>head.epoch` (framing locally and discarding immediately). *)
(*                                                                         *)
(* Rules (each with a failing mutation in specs/wal/mutations/):           *)
(* - casBeforeAck: CAS <C>head.wal = w before acknowledging fsync.         *)
(* - refuseForeignWal: refuse head::take when head.wal # host_wal.         *)
(* - preserveWalOnTake: same-WAL head::take preserves head.wal until cold. *)
(* - detachWaitsInFlight: WalHeadController never detaches during an       *)
(*   in-flight append or while cold < max_wal.                             *)
(* - reclaimWaitsColdAck: never reclaim WAL entries above cold (Wal) or    *)
(*   max(cold, ordered_local_durable) (Ordered).                           *)
(* - reclaimKeepsSentinel: keep at least the latest WAL entry pinned while *)
(*   <C>head.wal = w or attach/detach CAS is in flight so a crash before   *)
(*   set_wal(None) always leaves the cell discoverable to the drainer.     *)
(* - replayOnlyIfHeadMatches: only replay Fsync::Wal WAL entries when      *)
(*   head.wal = w (discarding pre-CAS un-acked or force-dropped entries).  *)
(* - orderedChecksHeadEpoch: only replay Fsync::Ordered WAL entries whose  *)
(*   stamped head_epoch equals the pre-take <C>head.epoch (discarding      *)
(*   stale entries after another host took the cell and bumped head.epoch).*)
(* - orderedPreservesFlushed: replay (and frame locally) matching-epoch    *)
(*   Fsync::Ordered WAL entries on same-host recovery before discarding.   *)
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
    "replayOnlyIfHeadMatches",
    "orderedChecksHeadEpoch",
    "orderedPreservesFlushed"
}

ASSUME Rules \subseteq AllRules

CtrlStates == {"detached", "attaching", "attached", "detaching"}
CellLevels == {"wal", "ordered"}
MaxEpochs == MaxCrashes + 3

VARIABLES
    cell_level,             \* "wal" (Fsync::Wal) or "ordered" (Fsync::Ordered on PosixWal)
    host_wal,               \* [Hosts -> Wals \cup {0}] WAL currently mounted (flocked) on host h
    head_owner,             \* Hosts \cup {0}: host currently holding <C>head (0 = closed/crashed)
    head_epoch,             \* 0..MaxEpochs: monotonic <C>head.epoch bumped on every Take / ForceDropTake
    head_wal,               \* Wals \cup {0}: <C>head.wal in object storage
    cold,                   \* 0..MaxCommits: highest commit acknowledged in cold object storage
    wal_entries,            \* [Wals -> SUBSET ((0..MaxEpochs) \X (1..MaxCommits))]: synced (epoch, seq) entries
    local_log,              \* [Hosts -> 0..MaxCommits]: committed local state on host h (wiped on crash)
    ordered_local_durable,  \* [Hosts -> 0..MaxCommits]: locally framed durable commits on host h (Ordered)
    ordered_flushed,        \* 0..MaxCommits: highest Ordered commit flushed to PosixWal since foreign take
    ordered_flushed_host,   \* Hosts \cup {0}: host that flushed ordered_flushed (0 if none / foreign-taken)
    ctrl_state,             \* CtrlStates: 4-state WalHeadController on head_owner
    in_flight,              \* BOOLEAN: whether an Fsync::Wal append is in progress on head_owner
    append_seq,             \* 0..MaxCommits: commit seq currently written by in-flight WAL append
    wal_synced,             \* BOOLEAN: whether append_seq is synced to host_wal[head_owner]
    max_wal,                \* 0..MaxCommits: WalHeadController.max_wal_commit on head_owner
    acked,                  \* 0..MaxCommits: highest commit acknowledged to guest (Fsync::Wal)
    forced,                 \* BOOLEAN: operator explicitly ran force_drop_wal
    resurrected,            \* BOOLEAN: stale pre-CAS, force-dropped, or stale-epoch WAL entry replayed
    reattached,             \* BOOLEAN: reachability witness (WAL moved to a different host and drained)
    ordered_replayed,       \* BOOLEAN: reachability witness (Ordered cell replayed WAL after crash)
    crashes                 \* 0..MaxCrashes

vars == <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, wal_entries,
          local_log, ordered_local_durable, ordered_flushed, ordered_flushed_host,
          ctrl_state, in_flight, append_seq, wal_synced, max_wal, acked, forced,
          resurrected, reattached, ordered_replayed, crashes>>

On(r) == r \in Rules

MaxSet(S) == IF S = {} THEN 0 ELSE CHOOSE x \in S : \A y \in S : x >= y
SeqsOf(S) == {p[2] : p \in S}
MaxSeq(S) == MaxSet(SeqsOf(S))

TypeOK ==
    /\ cell_level \in CellLevels
    /\ host_wal \in [Hosts -> Wals \cup {0}]
    /\ head_owner \in Hosts \cup {0}
    /\ head_epoch \in 0..MaxEpochs
    /\ head_wal \in Wals \cup {0}
    /\ cold \in 0..MaxCommits
    /\ wal_entries \in [Wals -> SUBSET ((0..MaxEpochs) \X (1..MaxCommits))]
    /\ local_log \in [Hosts -> 0..MaxCommits]
    /\ ordered_local_durable \in [Hosts -> 0..MaxCommits]
    /\ ordered_flushed \in 0..MaxCommits
    /\ ordered_flushed_host \in Hosts \cup {0}
    /\ ctrl_state \in CtrlStates
    /\ in_flight \in BOOLEAN
    /\ append_seq \in 0..MaxCommits
    /\ wal_synced \in BOOLEAN
    /\ max_wal \in 0..MaxCommits
    /\ acked \in 0..MaxCommits
    /\ forced \in BOOLEAN
    /\ resurrected \in BOOLEAN
    /\ reattached \in BOOLEAN
    /\ ordered_replayed \in BOOLEAN
    /\ crashes \in 0..MaxCrashes

\* At most one host may hold flock on any WAL volume at a time.
WalExclusivity ==
    \A h1, h2 \in Hosts :
        (host_wal[h1] # 0 /\ host_wal[h1] = host_wal[h2]) => h1 = h2

Init ==
    \* Check both Fsync::Wal and Fsync::Ordered cells sharing the same PosixWal engine.
    /\ cell_level \in CellLevels
    \* Host 1 starts with WAL 1 mounted; Host 2 starts with WAL 2 mounted.
    /\ host_wal = [h \in Hosts |-> h]
    /\ head_owner = 0
    /\ head_epoch = 0
    /\ head_wal = 0
    /\ cold = 0
    /\ wal_entries = [w \in Wals |-> {}]
    /\ local_log = [h \in Hosts |-> 0]
    /\ ordered_local_durable = [h \in Hosts |-> 0]
    /\ ordered_flushed = 0
    /\ ordered_flushed_host = 0
    /\ ctrl_state = "detached"
    /\ in_flight = FALSE
    /\ append_seq = 0
    /\ wal_synced = FALSE
    /\ max_wal = 0
    /\ acked = 0
    /\ forced = FALSE
    /\ resurrected = FALSE
    /\ reattached = FALSE
    /\ ordered_replayed = FALSE
    /\ crashes = 0

\* ---- PVC / WAL volume detach & reattach across hosts (e.g. Kubernetes StatefulSet) ----

\* A host with no open cell (or after crash) unmounts its WAL so another host can mount it.
UnmountWal(h) ==
    /\ cell_level = "wal"
    /\ head_owner # h
    /\ host_wal[h] # 0
    /\ host_wal' = [host_wal EXCEPT ![h] = 0]
    /\ UNCHANGED <<cell_level, head_owner, head_epoch, head_wal, cold, wal_entries,
                   local_log, ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ctrl_state, in_flight, append_seq, wal_synced, max_wal, acked, forced,
                   resurrected, reattached, ordered_replayed, crashes>>

\* A host with no mounted WAL mounts an unmounted WAL volume w (acquiring wal.lock flock).
MountWal(h, w) ==
    /\ cell_level = "wal"
    /\ head_owner # h
    /\ host_wal[h] = 0
    /\ \A other \in Hosts : host_wal[other] # w
    /\ host_wal' = [host_wal EXCEPT ![h] = w]
    /\ UNCHANGED <<cell_level, head_owner, head_epoch, head_wal, cold, wal_entries,
                   local_log, ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ctrl_state, in_flight, append_seq, wal_synced, max_wal, acked, forced,
                   resurrected, reattached, ordered_replayed, crashes>>

\* ---- Opening / taking the cell (head::take + Shared::opened) ----

Take(h) ==
    /\ head_owner = 0
    /\ head_epoch < MaxEpochs
    /\ host_wal[h] # 0
    /\ LET w == host_wal[h]
           can_take == IF cell_level = "ordered"
                       THEN TRUE
                       ELSE IF On("refuseForeignWal")
                            THEN (head_wal = 0 \/ head_wal = w)
                            ELSE TRUE
       IN
       /\ can_take
       /\ IF cell_level = "wal" THEN
            LET should_replay ==
                    IF On("replayOnlyIfHeadMatches")
                    THEN head_wal = w
                    ELSE wal_entries[w] # {}
                replayed_max == IF should_replay THEN MaxSeq(wal_entries[w]) ELSE 0
                new_local == IF replayed_max > cold THEN replayed_max ELSE cold
                new_head_wal ==
                    IF On("preserveWalOnTake") THEN head_wal ELSE 0
                stale_replayed ==
                    /\ should_replay
                    /\ head_wal = 0
                    /\ replayed_max > cold
            IN
            /\ head_owner' = h
            /\ head_epoch' = head_epoch + 1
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
            /\ UNCHANGED <<cell_level, host_wal, cold, ordered_local_durable, ordered_flushed,
                           ordered_flushed_host, acked, forced, reattached, ordered_replayed,
                           crashes>>
          ELSE
            \* Fsync::Ordered on PosixWal: never attaches head.wal; replays local WAL entries iff
            \* their stamped head_epoch matches pre-take head_epoch, frames them locally, and
            \* releases/discards the prior-epoch entries.
            LET matching == {p \in wal_entries[w] : p[1] = head_epoch}
                candidates ==
                    IF On("orderedChecksHeadEpoch")
                    THEN matching
                    ELSE wal_entries[w]
                should_replay ==
                    IF On("orderedPreservesFlushed")
                    THEN candidates # {}
                    ELSE FALSE
                replayed_max == IF should_replay THEN MaxSeq(candidates) ELSE 0
                \* Same-host local framed state is only valid if no foreign host took over;
                \* foreign takeover starts from cold object storage.
                same_host == (ordered_flushed_host = h)
                local_base ==
                    IF same_host /\ ordered_local_durable[h] > cold
                    THEN ordered_local_durable[h]
                    ELSE cold
                new_local == IF replayed_max > local_base THEN replayed_max ELSE local_base
                stale_replayed ==
                    should_replay /\ (\E p \in candidates : p[1] # head_epoch /\ p[2] > local_base)
                valid_replayed ==
                    should_replay /\ (matching # {}) /\ MaxSeq(matching) > local_base
            IN
            /\ head_owner' = h
            /\ head_epoch' = head_epoch + 1
            /\ head_wal' = 0
            /\ local_log' = [local_log EXCEPT ![h] = new_local]
            /\ ordered_local_durable' = [ordered_local_durable EXCEPT ![h] = new_local]
            /\ ordered_flushed' = IF same_host THEN ordered_flushed ELSE 0
            /\ ordered_flushed_host' = IF same_host THEN ordered_flushed_host ELSE 0
            /\ ctrl_state' = "detached"
            /\ max_wal' = 0
            /\ in_flight' = FALSE
            /\ append_seq' = 0
            /\ wal_synced' = FALSE
            /\ resurrected' = (resurrected \/ stale_replayed)
            /\ ordered_replayed' = (ordered_replayed \/ valid_replayed)
            /\ wal_entries' = [wal_entries EXCEPT ![w] = {}]
            /\ UNCHANGED <<cell_level, host_wal, cold, acked, forced, reattached, crashes>>

\* Operator disaster-recovery takeover with `force_drop_wal = true`: clears foreign head_wal.
ForceDropTake(h) ==
    /\ cell_level = "wal"
    /\ head_owner = 0
    /\ head_epoch < MaxEpochs
    /\ host_wal[h] # 0
    /\ head_wal # 0
    /\ head_wal # host_wal[h]
    /\ head_owner' = h
    /\ head_epoch' = head_epoch + 1
    /\ head_wal' = 0
    /\ local_log' = [local_log EXCEPT ![h] = cold]
    /\ ctrl_state' = "detached"
    /\ max_wal' = 0
    /\ in_flight' = FALSE
    /\ append_seq' = 0
    /\ wal_synced' = FALSE
    /\ forced' = TRUE
    /\ UNCHANGED <<cell_level, host_wal, cold, wal_entries, ordered_local_durable,
                   ordered_flushed, ordered_flushed_host, acked, resurrected, reattached,
                   ordered_replayed, crashes>>

\* ---- Fsync::Ordered write path (async local commit + 50ms group-committed PosixWal, no head.wal CAS) ----

OrderedCommit ==
    /\ cell_level = "ordered"
    /\ head_owner # 0
    /\ local_log[head_owner] < MaxCommits
    /\ local_log' = [local_log EXCEPT ![head_owner] = @ + 1]
    /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, wal_entries,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host, ctrl_state,
                   in_flight, append_seq, wal_synced, max_wal, acked, forced, resurrected,
                   reattached, ordered_replayed, crashes>>

\* Background 50ms group-commit syncs all ordered commits through local_log[head_owner] to PosixWal.
SyncOrderedWal ==
    /\ cell_level = "ordered"
    /\ head_owner # 0
    /\ LET h == head_owner
           w == host_wal[h]
           seq == local_log[h]
           durable == IF ordered_local_durable[h] > cold THEN ordered_local_durable[h] ELSE cold
           new_entries == {<<head_epoch, s>> : s \in (durable + 1)..seq}
       IN
       /\ w # 0
       /\ seq > durable
       /\ ~(new_entries \subseteq wal_entries[w])
       /\ wal_entries' = [wal_entries EXCEPT ![w] = @ \cup new_entries]
       /\ ordered_flushed' = IF seq > ordered_flushed THEN seq ELSE ordered_flushed
       /\ ordered_flushed_host' = h
       /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, local_log,
                      ordered_local_durable, ctrl_state, in_flight, append_seq, wal_synced,
                      max_wal, acked, forced, resurrected, reattached, ordered_replayed, crashes>>

\* Background segment framing (`flush_framed`) makes an Ordered commit durable on local disk
\* without waiting on cold object storage.
OrderedFrameLocal ==
    /\ cell_level = "ordered"
    /\ head_owner # 0
    /\ LET h == head_owner
       IN
       /\ ordered_local_durable[h] < local_log[h]
       /\ ordered_local_durable' = [ordered_local_durable EXCEPT ![h] = @ + 1]
       /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, wal_entries,
                      local_log, ordered_flushed, ordered_flushed_host, ctrl_state, in_flight,
                      append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                      ordered_replayed, crashes>>

\* ---- Fsync::Wal write path (LocalCell::commit -> PosixWal::append -> WalHeadController::ensure_attached -> ack) ----

\* Step 1: Begin an Fsync::Wal commit locally and mark in_flight = TRUE.
BeginWalCommit ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ ~in_flight
    /\ local_log[head_owner] < MaxCommits
    /\ LET next == local_log[head_owner] + 1
       IN
       /\ local_log' = [local_log EXCEPT ![head_owner] = next]
       /\ in_flight' = TRUE
       /\ append_seq' = next
       /\ wal_synced' = FALSE
       /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, wal_entries,
                      ordered_local_durable, ordered_flushed, ordered_flushed_host, ctrl_state,
                      max_wal, acked, forced, resurrected, reattached, ordered_replayed, crashes>>

\* Step 2: Sync append_seq to the host's mounted POSIX WAL (O_DIRECT + fdatasync).
SyncWalCommit ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ in_flight
    /\ ~wal_synced
    /\ LET w == host_wal[head_owner]
       IN
       /\ w # 0
       /\ wal_entries' = [wal_entries EXCEPT ![w] = @ \cup {<<head_epoch, append_seq>>}]
       /\ wal_synced' = TRUE
       /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, local_log,
                      ordered_local_durable, ordered_flushed, ordered_flushed_host, ctrl_state,
                      in_flight, append_seq, max_wal, acked, forced, resurrected, reattached,
                      ordered_replayed, crashes>>

\* Step 3a: WalHeadController::ensure_attached transitions Detached -> Attaching.
StartAttachCas ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ in_flight
    /\ wal_synced
    /\ ctrl_state = "detached"
    /\ cold < append_seq
    /\ ctrl_state' = "attaching"
    /\ max_wal' = IF append_seq > max_wal THEN append_seq ELSE max_wal
    /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, wal_entries,
                   local_log, ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   in_flight, append_seq, wal_synced, acked, forced, resurrected, reattached,
                   ordered_replayed, crashes>>

\* Step 3b: Writer::set_wal(Some(w)) CAS lands on <C>head; Attaching -> Attached.
FinishAttachCas ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ ctrl_state = "attaching"
    /\ head_wal' = host_wal[head_owner]
    /\ ctrl_state' = "attached"
    /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, cold, wal_entries, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host, in_flight,
                   append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                   ordered_replayed, crashes>>

\* Step 4: Acknowledge Fsync::Wal commit to guest and release in_flight guard.
AckWalCommit ==
    /\ cell_level = "wal"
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
    /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, wal_entries,
                   local_log, ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ctrl_state, forced, resurrected, reattached, ordered_replayed, crashes>>

\* ---- Cold background upload, detach CAS, segment reclamation, and clean close ----

\* Cold uploader uploads and acknowledges one more local commit in object storage.
ColdAck ==
    /\ head_owner # 0
    /\ cold < local_log[head_owner]
    /\ cold' = cold + 1
    /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, wal_entries, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host, ctrl_state,
                   in_flight, append_seq, wal_synced, max_wal, acked, forced, resurrected,
                   reattached, ordered_replayed, crashes>>

\* WalHeadController::maybe_detach transitions Attached -> Detaching once cold caught up.
StartDetachCas ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ ctrl_state = "attached"
    /\ IF On("detachWaitsInFlight")
       THEN (~in_flight /\ cold >= max_wal)
       ELSE TRUE
    /\ ctrl_state' = "detaching"
    /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, wal_entries,
                   local_log, ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   in_flight, append_seq, wal_synced, max_wal, acked, forced, resurrected,
                   reattached, ordered_replayed, crashes>>

\* Writer::set_wal(None) CAS lands on <C>head; Detaching -> Detached.
FinishDetachCas ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ ctrl_state = "detaching"
    /\ head_wal' = 0
    /\ ctrl_state' = "detached"
    /\ reattached' = (reattached \/ (head_owner = 2 /\ host_wal[2] = 1 /\ cold > 0))
    /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, cold, wal_entries, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host, in_flight,
                   append_seq, wal_synced, max_wal, acked, forced, resurrected, ordered_replayed,
                   crashes>>

\* PosixWal::release_cell_through reclaims WAL entries already durable elsewhere:
\* - Fsync::Wal: cold-acknowledged (`cold`), retaining at least the latest WAL entry as a
\*   discovery sentinel while head_wal names w or an attach/detach CAS is in flight (board 16717).
\* - Fsync::Ordered: locally framed (`ordered_local_durable[h]`) or cold-acknowledged (`cold`),
\*   so WAL usage stays bounded even during bucket outages (review 1040 #5684).
ReclaimWal ==
    /\ head_owner # 0
    /\ LET h == head_owner
           w == host_wal[h]
       IN
       /\ w # 0
       /\ wal_entries[w] # {}
       /\ LET pinned == (ctrl_state # "detached" \/ head_wal = w)
              keep_sentinel == On("reclaimKeepsSentinel") /\ pinned
              max_seq == MaxSeq(wal_entries[w])
              durable_floor ==
                IF cell_level = "ordered" /\ ordered_local_durable[h] > cold
                THEN ordered_local_durable[h]
                ELSE cold
              remaining ==
                IF On("reclaimWaitsColdAck")
                THEN IF keep_sentinel
                     THEN {p \in wal_entries[w] : p[2] > durable_floor \/ p[2] = max_seq}
                     ELSE {p \in wal_entries[w] : p[2] > durable_floor}
                ELSE {}
          IN
          /\ remaining # wal_entries[w]
          /\ wal_entries' = [wal_entries EXCEPT ![w] = remaining]
       /\ UNCHANGED <<cell_level, host_wal, head_owner, head_epoch, head_wal, cold, local_log,
                      ordered_local_durable, ordered_flushed, ordered_flushed_host, ctrl_state,
                      in_flight, append_seq, wal_synced, max_wal, acked, forced, resurrected,
                      reattached, ordered_replayed, crashes>>

\* Clean close: waits until cold catches up, no append in flight, and head_wal detached.
CleanClose ==
    /\ head_owner # 0
    /\ ~in_flight
    /\ cold >= local_log[head_owner]
    /\ ctrl_state = "detached"
    /\ head_wal = 0
    /\ head_owner' = 0
    /\ UNCHANGED <<cell_level, host_wal, head_epoch, head_wal, cold, wal_entries, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host, ctrl_state,
                   in_flight, append_seq, wal_synced, max_wal, acked, forced, resurrected,
                   reattached, ordered_replayed, crashes>>

\* ---- Hard host crash (loses in-memory state; keeps durable WAL + locally framed Ordered segments) ----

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
       /\ UNCHANGED <<cell_level, host_wal, head_epoch, head_wal, cold, wal_entries,
                      ordered_local_durable, ordered_flushed, ordered_flushed_host, acked, forced,
                      resurrected, reattached, ordered_replayed>>

Next ==
    \/ \E h \in Hosts : UnmountWal(h)
    \/ \E h \in Hosts, w \in Wals : MountWal(h, w)
    \/ \E h \in Hosts : Take(h)
    \/ \E h \in Hosts : ForceDropTake(h)
    \/ OrderedCommit
    \/ SyncOrderedWal
    \/ OrderedFrameLocal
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
                /\ \A s \in (cold + 1)..acked : s \in SeqsOf(wal_entries[head_wal]))
        /\ (head_owner # 0 => local_log[head_owner] >= acked)

\* Every flushed Fsync::Ordered commit on host h (until a foreign host takes over) is recoverable
\* from cold storage + h's locally framed segments + h's matching-epoch PosixWal entries, and
\* same-host recovery preserves it without over-discarding (review 1040 #5686).
OrderedFlushedNeverLost ==
    (cell_level = "ordered" /\ ordered_flushed > cold /\ ordered_flushed_host # 0) =>
        LET h == ordered_flushed_host
            durable == IF ordered_local_durable[h] > cold THEN ordered_local_durable[h] ELSE cold
        IN
        /\ (head_owner = h => local_log[h] >= ordered_flushed)
        /\ (head_owner = 0 /\ ordered_flushed > durable =>
                \A s \in (durable + 1)..ordered_flushed :
                    <<head_epoch, s>> \in wal_entries[host_wal[h]])

\* No un-acknowledged pre-CAS, force-dropped, or stale-epoch Ordered WAL entry is ever replayed.
NoPhantomResurrection == ~resurrected

\* WAL-Presence Invariant (board 16717, review 899 #5301): whenever <C>head.wal names a WAL
\* volume w, volume w retains at least one durable entry naming C so startup/reattach scanning
\* always discovers C and clears <C>head.wal = 0 even after a crash between cold-ack and detach.
WalPresenceInvariant ==
    head_wal # 0 => wal_entries[head_wal] # {}

\* Fsync::Ordered cells on PosixWal never attach <C>head.wal and never block foreign takeovers.
OrderedNeverAttachesHeadWal ==
    cell_level = "ordered" => (head_wal = 0 /\ ctrl_state = "detached")

\* ---- Reachability Negations (used only by Reaches*.cfg, which expect violation) ----

NoFullAttachDetachReclaim ==
    ~(acked = MaxCommits /\ cold = MaxCommits /\ head_wal = 0 /\ wal_entries[1] = {})

NoReattachDrain == ~reattached

NoForceDrop == ~(forced /\ head_wal = 0 /\ head_owner # 0)

NoOrderedWalReplay == ~ordered_replayed

=============================================================================
