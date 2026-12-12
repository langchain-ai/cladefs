------------------------------- MODULE Wal ----------------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                  *)
(* Use of this source code is governed by a BSD-style license that can be *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Host-shared / per-disk POSIX WAL (Fsync::Wal + Fsync::Ordered) with     *)
(* persistent RFC 9562 UUIDv7 identity in <C>head.wal (boards 16717,       *)
(* 16996):                                                                 *)
(*                                                                         *)
(* - Each host may mount multiple exclusive POSIX WAL volumes concurrently *)
(*   (`host_wals[h] \subseteq Wals`, e.g. one per JBOD NVMe disk or        *)
(*   multiple reattachable CSI PVCs), with single-disk WAL unmount/loss    *)
(*   affecting neither the host's boot nor its other healthy WALs.         *)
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
(* - orderedTakePreservesLineage: when foreground Ordered head::take       *)
(*   advances head_epoch over matching WAL entries, stamp head.holder with *)
(*   a per-WAL nonced MAC lineage proof so a second crash before local     *)
(*   framing still recovers on the same host (review 1068 #5759).          *)
(* - orderedForeignBreaksLineage: any foreign takeover resets head.holder  *)
(*   to an unrelated value, breaking prior-WAL lineage so stale entries    *)
(*   invalidated by the foreign take can never resurrect (review 1083).    *)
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
    "orderedPreservesFlushed",
    "orderedTakePreservesLineage",
    "orderedForeignBreaksLineage"
}

ASSUME Rules \subseteq AllRules

CtrlStates == {"detached", "attaching", "attached", "detaching"}
CellLevels == {"wal", "ordered"}
MaxEpochs == MaxCrashes + 3

VARIABLES
    cell_level,             \* "wal" (Fsync::Wal) or "ordered" (Fsync::Ordered on PosixWal)
    host_wals,              \* [Hosts -> SUBSET Wals]: WAL volumes currently mounted (flocked) on host h
    head_owner,             \* Hosts \cup {0}: host currently holding <C>head (0 = closed/crashed)
    owner_wal,              \* Wals \cup {0}: specific WAL on head_owner bound to the open cell
    head_epoch,             \* 0..MaxEpochs: monotonic <C>head.epoch bumped on every Take / ForceDropTake
    head_wal,               \* Wals \cup {0}: <C>head.wal in object storage
    head_lineage_wal,       \* Wals \cup {0}: WAL proven by <C>head.holder recovery lineage (0 if none)
    head_lineage_origin,    \* 0..MaxEpochs: origin epoch proven by <C>head.holder lineage (0 if none)
    cold,                   \* 0..MaxCommits: highest commit acknowledged in cold object storage
    wal_entries,            \* [Wals -> SUBSET ((0..MaxEpochs) \X (1..MaxCommits))]: synced (epoch, seq) entries
    ordered_invalidated,    \* [Wals -> SUBSET ((0..MaxEpochs) \X (1..MaxCommits))]: ghost oracle of WAL entries invalidated by a foreign take
    local_log,              \* [Hosts -> 0..MaxCommits]: committed local state on host h (wiped on crash)
    ordered_local_durable,  \* [Hosts -> 0..MaxCommits]: locally framed durable commits on host h (Ordered)
    ordered_flushed,        \* 0..MaxCommits: highest Ordered commit flushed to PosixWal since foreign take
    ordered_flushed_host,   \* Hosts \cup {0}: host that flushed ordered_flushed (0 if none / foreign-taken)
    ordered_flushed_wal,    \* Wals \cup {0}: specific per-disk WAL on ordered_flushed_host holding ordered_flushed
    ordered_opening,        \* BOOLEAN: TRUE between Ordered head::take and Shared::opened local framing
    ordered_take_origin,    \* 0..MaxEpochs: pre-take matched origin epoch carried in memory across Ordered open
    ordered_mid_take_crashed,   \* BOOLEAN: witness that a crash hit while ordered_opening held unframed WAL entries
    ordered_mid_take_recovered, \* BOOLEAN: reachability witness (recovered after mid-take crash)
    ordered_upgrade_mid_take_crashed,   \* BOOLEAN: witness that a crash hit mid Ordered->Wal upgrade
    ordered_upgrade_recovered,  \* BOOLEAN: reachability witness (recovered flushed commit after mid-upgrade crash)
    wal_cold_floor,         \* 0..MaxCommits: un-WALed local commit floor required in cold before certifying later Fsync::Wal barrier (upload.rs:6783)
    ctrl_state,             \* CtrlStates: 4-state WalHeadController on head_owner
    in_flight,              \* BOOLEAN: whether an Fsync::Wal append is in progress on head_owner
    append_seq,             \* 0..MaxCommits: commit seq currently written by in-flight WAL append
    wal_synced,             \* BOOLEAN: whether append_seq is synced to owner_wal
    max_wal,                \* 0..MaxCommits: WalHeadController.max_wal_commit on head_owner
    acked,                  \* 0..MaxCommits: highest commit acknowledged to guest (Fsync::Wal)
    forced,                 \* BOOLEAN: operator explicitly ran force_drop_wal
    resurrected,            \* BOOLEAN: stale pre-CAS, force-dropped, or stale-epoch WAL entry replayed
    reattached,             \* BOOLEAN: reachability witness (WAL moved to a different host and drained)
    ordered_replayed,       \* BOOLEAN: reachability witness (Ordered cell replayed WAL after crash)
    multi_wal_served,       \* BOOLEAN: reachability witness (host owning >=2 WALs recovered cell from one)
    crashes                 \* 0..MaxCrashes

vars == <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
          head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated,
          local_log, ordered_local_durable, ordered_flushed, ordered_flushed_host,
          ordered_flushed_wal, ordered_opening, ordered_take_origin, ordered_mid_take_crashed,
          ordered_mid_take_recovered, ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
          wal_cold_floor, ctrl_state, in_flight, append_seq, wal_synced, max_wal,
          acked, forced, resurrected, reattached, ordered_replayed, multi_wal_served, crashes>>

On(r) == r \in Rules

MaxSet(S) == IF S = {} THEN 0 ELSE CHOOSE x \in S : \A y \in S : x >= y
SeqsOf(S) == {p[2] : p \in S}
MaxSeq(S) == MaxSet(SeqsOf(S))

\* Mirrors bucket_cell::head::ordered_matching_origin(wal_id, cell, candidate_epochs, head):
\* refuses attached head.wal; on Ordered prefers a direct head_epoch match over a chained
\* same-WAL lineage match; on unattached Fsync::Wal NEVER accepts a direct head_epoch match
\* (preserving replayOnlyIfHeadMatches for pre-CAS Wal writes) and accepts only a chained
\* origin < head_epoch proven by head.holder lineage (0 if none).
OrderedMatchedOrigin(w) ==
    LET epochs == {p[1] : p \in wal_entries[w]}
    IN IF head_wal # 0 THEN 0
       ELSE IF cell_level = "ordered" /\ head_epoch \in epochs
       THEN head_epoch
       ELSE IF head_lineage_wal = w /\ head_lineage_origin \in epochs /\ head_lineage_origin < head_epoch
       THEN head_lineage_origin
       ELSE 0

TypeOK ==
    /\ cell_level \in CellLevels
    /\ host_wals \in [Hosts -> SUBSET Wals]
    /\ head_owner \in Hosts \cup {0}
    /\ owner_wal \in Wals \cup {0}
    /\ (head_owner = 0) <=> (owner_wal = 0)
    /\ head_owner # 0 => owner_wal \in host_wals[head_owner]
    /\ head_epoch \in 0..MaxEpochs
    /\ head_wal \in Wals \cup {0}
    /\ head_lineage_wal \in Wals \cup {0}
    /\ head_lineage_origin \in 0..MaxEpochs
    /\ (head_lineage_wal = 0) <=> (head_lineage_origin = 0)
    /\ head_lineage_wal # 0 => (head_wal = 0 /\ head_epoch > head_lineage_origin)
    /\ cold \in 0..MaxCommits
    /\ wal_entries \in [Wals -> SUBSET ((0..MaxEpochs) \X (1..MaxCommits))]
    /\ ordered_invalidated \in [Wals -> SUBSET ((0..MaxEpochs) \X (1..MaxCommits))]
    /\ local_log \in [Hosts -> 0..MaxCommits]
    /\ ordered_local_durable \in [Hosts -> 0..MaxCommits]
    /\ ordered_flushed \in 0..MaxCommits
    /\ ordered_flushed_host \in Hosts \cup {0}
    /\ ordered_flushed_wal \in Wals \cup {0}
    /\ ordered_opening \in BOOLEAN
    /\ ordered_opening => head_owner # 0
    /\ ordered_take_origin \in 0..MaxEpochs
    /\ ~ordered_opening => ordered_take_origin = 0
    /\ ordered_mid_take_crashed \in BOOLEAN
    /\ ordered_mid_take_recovered \in BOOLEAN
    /\ ordered_upgrade_mid_take_crashed \in BOOLEAN
    /\ ordered_upgrade_recovered \in BOOLEAN
    /\ wal_cold_floor \in 0..MaxCommits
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
    /\ multi_wal_served \in BOOLEAN
    /\ crashes \in 0..MaxCrashes

\* At most one host may hold flock on any WAL volume at a time.
WalExclusivity ==
    \A h1, h2 \in Hosts :
        h1 # h2 => (host_wals[h1] \cap host_wals[h2] = {})

Init ==
    \* Check both Fsync::Wal and Fsync::Ordered cells sharing the same PosixWal engine.
    /\ cell_level \in CellLevels
    \* Host 1 starts with WAL {1} mounted; Host 2 starts with WAL {2} mounted.
    /\ host_wals = [h \in Hosts |-> {h}]
    /\ head_owner = 0
    /\ owner_wal = 0
    /\ head_epoch = 0
    /\ head_wal = 0
    /\ head_lineage_wal = 0
    /\ head_lineage_origin = 0
    /\ cold = 0
    /\ wal_entries = [w \in Wals |-> {}]
    /\ ordered_invalidated = [w \in Wals |-> {}]
    /\ local_log = [h \in Hosts |-> 0]
    /\ ordered_local_durable = [h \in Hosts |-> 0]
    /\ ordered_flushed = 0
    /\ ordered_flushed_host = 0
    /\ ordered_flushed_wal = 0
    /\ ordered_opening = FALSE
    /\ ordered_take_origin = 0
    /\ ordered_mid_take_crashed = FALSE
    /\ ordered_mid_take_recovered = FALSE
    /\ ordered_upgrade_mid_take_crashed = FALSE
    /\ ordered_upgrade_recovered = FALSE
    /\ wal_cold_floor = 0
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
    /\ multi_wal_served = FALSE
    /\ crashes = 0

\* ---- Multi-WAL / PVC volume detach & reattach across hosts (boards 16717, 16996) ----

\* A host unmounts one of its WALs `w` when no open cell on `h` is bound to `w` (modeling
\* either PVC detach or single-disk JBOD failure while other WALs on `h` stay live).
UnmountWal(h, w) ==
    /\ cell_level = "wal"
    /\ w \in host_wals[h]
    /\ ~(head_owner = h /\ owner_wal = w)
    /\ host_wals' = [host_wals EXCEPT ![h] = @ \ {w}]
    /\ UNCHANGED <<cell_level, head_owner, owner_wal, head_epoch, head_wal,
                   head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, ctrl_state, in_flight,
                   append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                   ordered_replayed, multi_wal_served, crashes>>

\* A host mounts an unmounted WAL volume `w` (acquiring wal.lock flock); a host may hold multiple
\* WAL volumes simultaneously (e.g. per-disk WALs or reattached PVCs alongside local WALs).
MountWal(h, w) ==
    /\ cell_level = "wal"
    /\ \A other \in Hosts : w \notin host_wals[other]
    /\ host_wals' = [host_wals EXCEPT ![h] = @ \cup {w}]
    /\ UNCHANGED <<cell_level, head_owner, owner_wal, head_epoch, head_wal,
                   head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, ctrl_state, in_flight,
                   append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                   ordered_replayed, multi_wal_served, crashes>>

\* ---- Opening / taking the cell (head::take + Shared::opened) ----

Take(h, w) ==
    /\ head_owner = 0
    /\ head_epoch < MaxEpochs
    /\ w \in host_wals[h]
    /\ LET can_take == IF cell_level = "ordered"
                       THEN TRUE
                       ELSE IF On("refuseForeignWal")
                            THEN (head_wal = 0 \/ head_wal = w)
                            ELSE TRUE
           matched_origin == OrderedMatchedOrigin(w)
           chained_wal_upgrade_recovery ==
               (cell_level = "wal" /\ head_wal = 0 /\ matched_origin # 0)
           same_host == (ordered_flushed_host = h /\ ordered_flushed_wal = w)
           local_base ==
               IF same_host /\ ordered_local_durable[h] > cold
               THEN ordered_local_durable[h]
               ELSE cold
           new_invalidated ==
               [w2 \in Wals |->
                   IF w2 = w
                   THEN ordered_invalidated[w2]
                   ELSE ordered_invalidated[w2] \cup wal_entries[w2]]
       IN
       /\ can_take
       /\ IF cell_level = "wal" /\ ~chained_wal_upgrade_recovery THEN
            LET should_replay ==
                    IF On("replayOnlyIfHeadMatches")
                    THEN head_wal = w
                    ELSE wal_entries[w] # {}
                replayed_max == IF should_replay THEN MaxSeq(wal_entries[w]) ELSE 0
                new_local == IF replayed_max > local_base THEN replayed_max ELSE local_base
                new_head_wal ==
                    IF On("preserveWalOnTake") THEN head_wal ELSE 0
                stale_replayed ==
                    /\ should_replay
                    /\ head_wal = 0
                    /\ replayed_max > local_base
                next_lineage_wal ==
                    IF ~On("orderedForeignBreaksLineage")
                    THEN head_lineage_wal
                    ELSE 0
                next_lineage_origin ==
                    IF ~On("orderedForeignBreaksLineage")
                    THEN head_lineage_origin
                    ELSE 0
            IN
            /\ head_owner' = h
            /\ owner_wal' = w
            /\ head_epoch' = head_epoch + 1
            /\ head_wal' = new_head_wal
            /\ head_lineage_wal' = IF new_head_wal # 0 THEN 0 ELSE next_lineage_wal
            /\ head_lineage_origin' = IF new_head_wal # 0 THEN 0 ELSE next_lineage_origin
            /\ ordered_invalidated' = new_invalidated
            /\ local_log' = [local_log EXCEPT ![h] = new_local]
            /\ ordered_flushed' = IF same_host THEN ordered_flushed ELSE 0
            /\ ordered_flushed_host' = IF same_host THEN ordered_flushed_host ELSE 0
            /\ ordered_flushed_wal' = IF same_host THEN ordered_flushed_wal ELSE 0
            /\ wal_cold_floor' = IF local_base > cold /\ ~should_replay THEN local_base ELSE 0
            /\ ctrl_state' = IF new_head_wal # 0 THEN "attached" ELSE "detached"
            /\ max_wal' = IF new_head_wal # 0 THEN new_local ELSE 0
            /\ in_flight' = FALSE
            /\ append_seq' = 0
            /\ wal_synced' = FALSE
            /\ resurrected' = (resurrected \/ stale_replayed)
            /\ multi_wal_served' =
                    (multi_wal_served \/ (Cardinality(host_wals[h]) > 1 /\ head_wal = w /\ wal_entries[w] # {}))
            /\ wal_entries' =
                    IF head_wal = 0 /\ ~should_replay
                    THEN [wal_entries EXCEPT ![w] = {}]
                    ELSE wal_entries
            /\ UNCHANGED <<cell_level, host_wals, cold, ordered_local_durable,
                           ordered_opening, ordered_take_origin, ordered_mid_take_crashed,
                           ordered_mid_take_recovered, ordered_upgrade_mid_take_crashed,
                           ordered_upgrade_recovered, acked, forced, reattached,
                           ordered_replayed, crashes>>
          ELSE
            \* Fsync::Ordered step 1 (head::take), or chained retry of an interrupted
            \* Ordered -> Fsync::Wal upgrade: advances head_epoch BEFORE Shared::opened
            \* replays and locally frames prior-epoch WAL entries, leaving an explicit crash
            \* window (`ordered_opening = TRUE`). With orderedTakePreservesLineage, head.holder
            \* carries a per-WAL nonced MAC lineage proof so a second crash in this window still
            \* recovers on the same host; with orderedForeignBreaksLineage, any foreign takeover
            \* resets lineage to 0 and invalidates entries on other WALs (review 1083 #5787).
            LET next_lineage_wal ==
                    IF On("orderedTakePreservesLineage") /\ matched_origin # 0
                    THEN w
                    ELSE IF ~On("orderedForeignBreaksLineage")
                         THEN head_lineage_wal
                         ELSE 0
                next_lineage_origin ==
                    IF On("orderedTakePreservesLineage") /\ matched_origin # 0
                    THEN matched_origin
                    ELSE IF ~On("orderedForeignBreaksLineage")
                         THEN head_lineage_origin
                         ELSE 0
            IN
            /\ head_owner' = h
            /\ owner_wal' = w
            /\ head_epoch' = head_epoch + 1
            /\ head_wal' = 0
            /\ head_lineage_wal' = next_lineage_wal
            /\ head_lineage_origin' = next_lineage_origin
            /\ ordered_invalidated' = new_invalidated
            /\ ordered_opening' = TRUE
            /\ ordered_take_origin' = matched_origin
            /\ local_log' = [local_log EXCEPT ![h] = local_base]
            /\ ordered_flushed' = IF same_host THEN ordered_flushed ELSE 0
            /\ ordered_flushed_host' = IF same_host THEN ordered_flushed_host ELSE 0
            /\ ordered_flushed_wal' = IF same_host THEN ordered_flushed_wal ELSE 0
            /\ wal_cold_floor' = 0
            /\ ctrl_state' = "detached"
            /\ max_wal' = 0
            /\ in_flight' = FALSE
            /\ append_seq' = 0
            /\ wal_synced' = FALSE
            /\ UNCHANGED <<cell_level, host_wals, cold, wal_entries, ordered_local_durable,
                           ordered_mid_take_crashed, ordered_mid_take_recovered,
                           ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                           acked, forced, resurrected, reattached, ordered_replayed,
                           multi_wal_served, crashes>>

\* Upgrade an existing Fsync::Ordered cell to Fsync::Wal (`CreateCell(cell != 0, fsync=Wal)`):
\* step 1 (`head::take`) atomically sets `cell_level = "wal"` and bumps `head_epoch` while
\* stamping same-WAL recovery lineage on `head.holder` so a mid-upgrade crash before
\* `Shared::opened` still preserves pre-upgrade flushed Ordered commits (review 1083 #5788,
\* review 1086).
UpgradeOrderedToWal(h, w) ==
    /\ cell_level = "ordered"
    /\ head_owner = 0
    /\ head_epoch > 0
    /\ head_epoch < MaxEpochs
    /\ w \in host_wals[h]
    /\ LET matched_origin == OrderedMatchedOrigin(w)
           same_host == (ordered_flushed_host = h /\ ordered_flushed_wal = w)
           local_base ==
               IF same_host /\ ordered_local_durable[h] > cold
               THEN ordered_local_durable[h]
               ELSE cold
           next_lineage_wal ==
               IF On("orderedTakePreservesLineage") /\ matched_origin # 0
               THEN w
               ELSE IF ~On("orderedForeignBreaksLineage")
                    THEN head_lineage_wal
                    ELSE 0
           next_lineage_origin ==
               IF On("orderedTakePreservesLineage") /\ matched_origin # 0
               THEN matched_origin
               ELSE IF ~On("orderedForeignBreaksLineage")
                    THEN head_lineage_origin
                    ELSE 0
           new_invalidated ==
               [w2 \in Wals |->
                   IF w2 = w
                   THEN ordered_invalidated[w2]
                   ELSE ordered_invalidated[w2] \cup wal_entries[w2]]
       IN
       /\ cell_level' = "wal"
       /\ head_owner' = h
       /\ owner_wal' = w
       /\ head_epoch' = head_epoch + 1
       /\ head_wal' = 0
       /\ head_lineage_wal' = next_lineage_wal
       /\ head_lineage_origin' = next_lineage_origin
       /\ ordered_invalidated' = new_invalidated
       /\ ordered_opening' = TRUE
       /\ ordered_take_origin' = matched_origin
       /\ local_log' = [local_log EXCEPT ![h] = local_base]
       /\ ordered_flushed' = IF same_host THEN ordered_flushed ELSE 0
       /\ ordered_flushed_host' = IF same_host THEN ordered_flushed_host ELSE 0
       /\ ordered_flushed_wal' = IF same_host THEN ordered_flushed_wal ELSE 0
       /\ wal_cold_floor' = 0
       /\ ctrl_state' = "detached"
       /\ max_wal' = 0
       /\ in_flight' = FALSE
       /\ append_seq' = 0
       /\ wal_synced' = FALSE
       /\ UNCHANGED <<host_wals, cold, wal_entries, ordered_local_durable,
                      ordered_mid_take_crashed, ordered_mid_take_recovered,
                      ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                      acked, forced, resurrected, reattached, ordered_replayed,
                      multi_wal_served, crashes>>

\* Step 2 (`Shared::opened`) for Ordered takes and Ordered -> Wal upgrade takes: replays
\* matching-origin WAL entries, frames them durably onto local disk, and discards prior-epoch
\* WAL entries.
FinishOrderedOpen ==
    /\ head_owner # 0
    /\ ordered_opening
    /\ LET h == head_owner
           w == owner_wal
           matching ==
               IF ordered_take_origin # 0
               THEN {p \in wal_entries[w] : p[1] = ordered_take_origin}
               ELSE {}
           candidates ==
               IF On("orderedChecksHeadEpoch")
               THEN matching
               ELSE wal_entries[w]
           should_replay ==
               IF On("orderedPreservesFlushed")
               THEN candidates # {}
               ELSE FALSE
           replayed_max == IF should_replay THEN MaxSeq(candidates) ELSE 0
           local_base == local_log[h]
           new_local == IF replayed_max > local_base THEN replayed_max ELSE local_base
           \* Independent ground-truth oracle (review 1083 #5787): flags ANY replayed entry
           \* invalidated by a foreign take (even if orderedChecksHeadEpoch matched a leaked
           \* lineage) as well as any non-matching-origin entry.
           stale_replayed ==
               should_replay /\ (\E p \in candidates :
                   (p \in ordered_invalidated[w] \/ p[1] # ordered_take_origin) /\ p[2] > local_base)
           valid_replayed ==
               should_replay /\ ~stale_replayed /\ (matching # {}) /\ MaxSeq(matching) > local_base
       IN
       /\ ordered_opening' = FALSE
       /\ ordered_take_origin' = 0
       /\ local_log' = [local_log EXCEPT ![h] = new_local]
       /\ ordered_local_durable' = [ordered_local_durable EXCEPT ![h] = new_local]
       /\ resurrected' = (resurrected \/ stale_replayed)
       /\ ordered_replayed' = (ordered_replayed \/ valid_replayed)
       /\ ordered_mid_take_recovered' =
               (ordered_mid_take_recovered \/ (ordered_mid_take_crashed /\ valid_replayed))
       /\ ordered_upgrade_recovered' =
               (ordered_upgrade_recovered \/ (ordered_upgrade_mid_take_crashed /\ valid_replayed))
       /\ wal_entries' = [wal_entries EXCEPT ![w] = {}]
       /\ ordered_invalidated' = [ordered_invalidated EXCEPT ![w] = {}]
       /\ wal_cold_floor' = IF cell_level = "wal" /\ new_local > cold THEN new_local ELSE 0
       /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                      head_lineage_wal, head_lineage_origin, cold, ordered_flushed,
                      ordered_flushed_host, ordered_flushed_wal, ordered_mid_take_crashed,
                      ordered_upgrade_mid_take_crashed,
                      ctrl_state, in_flight, append_seq, wal_synced, max_wal, acked, forced,
                      reattached, multi_wal_served, crashes>>

\* Background boot drainer (`cladefsd::cells::drain_recovered_wal_cells`):
\* - On settled `Fsync::Ordered` cells, replays matching-origin WAL entries locally without
\*   bumping `<C>head.epoch` (`drain_ordered_wal_to_local`), or discards stale entries.
\* - On unattached upgraded `Fsync::Wal` cells (or absent/UNMADE local directories after a
\*   mid-upgrade crash; review 1086), takes via temporary staging guarded by
\*   `require_ordered_lineage`, uploads to cold storage, and releases WAL entries.
BootDrainOrdered(h, w) ==
    /\ head_owner # h
    /\ head_wal = 0
    /\ w \in host_wals[h]
    /\ wal_entries[w] # {}
    /\ (cell_level = "ordered" \/ (head_owner = 0 /\ head_epoch < MaxEpochs /\ OrderedMatchedOrigin(w) # 0))
    /\ LET matched == OrderedMatchedOrigin(w)
           matching == IF matched # 0 THEN {p \in wal_entries[w] : p[1] = matched} ELSE {}
           candidates ==
               IF On("orderedChecksHeadEpoch")
               THEN matching
               ELSE wal_entries[w]
           should_replay ==
               IF On("orderedPreservesFlushed")
               THEN candidates # {}
               ELSE FALSE
           replayed_max == IF should_replay THEN MaxSeq(candidates) ELSE 0
           same_host == (ordered_flushed_host = h /\ ordered_flushed_wal = w)
           local_base ==
               IF same_host /\ ordered_local_durable[h] > cold
               THEN ordered_local_durable[h]
               ELSE cold
           new_durable == IF replayed_max > local_base THEN replayed_max ELSE local_base
           stale_replayed ==
               should_replay /\ (\E p \in candidates :
                   (p \in ordered_invalidated[w] \/ p[1] # matched) /\ p[2] > local_base)
           valid_replayed ==
               should_replay /\ ~stale_replayed /\ (matching # {}) /\ MaxSeq(matching) > local_base
           cold_drain == (cell_level = "wal")
       IN
       /\ head_epoch' = IF cold_drain THEN head_epoch + 1 ELSE head_epoch
       /\ head_lineage_wal' = IF cold_drain THEN 0 ELSE head_lineage_wal
       /\ head_lineage_origin' = IF cold_drain THEN 0 ELSE head_lineage_origin
       /\ cold' = IF cold_drain /\ should_replay /\ new_durable > cold THEN new_durable ELSE cold
       /\ ordered_local_durable' =
               IF ~cold_drain /\ should_replay /\ new_durable > ordered_local_durable[h]
               THEN [ordered_local_durable EXCEPT ![h] = new_durable]
               ELSE ordered_local_durable
       /\ wal_entries' = [wal_entries EXCEPT ![w] = {}]
       /\ ordered_invalidated' = [ordered_invalidated EXCEPT ![w] = {}]
       /\ resurrected' = (resurrected \/ stale_replayed)
       /\ ordered_replayed' = (ordered_replayed \/ valid_replayed)
       /\ ordered_mid_take_recovered' =
               (ordered_mid_take_recovered \/ (ordered_mid_take_crashed /\ valid_replayed))
       /\ ordered_upgrade_recovered' =
               (ordered_upgrade_recovered \/ (ordered_upgrade_mid_take_crashed /\ valid_replayed))
       /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_wal,
                      local_log, ordered_flushed, ordered_flushed_host, ordered_flushed_wal,
                      ordered_opening, ordered_take_origin, ordered_mid_take_crashed,
                      ordered_upgrade_mid_take_crashed, wal_cold_floor,
                      ctrl_state, in_flight, append_seq, wal_synced, max_wal, acked, forced,
                      reattached, multi_wal_served, crashes>>

\* Operator disaster-recovery takeover with `force_drop_wal = true`: clears foreign head_wal.
ForceDropTake(h, w) ==
    /\ cell_level = "wal"
    /\ head_owner = 0
    /\ head_epoch < MaxEpochs
    /\ w \in host_wals[h]
    /\ head_wal # 0
    /\ head_wal \notin host_wals[h]
    /\ head_owner' = h
    /\ owner_wal' = w
    /\ head_epoch' = head_epoch + 1
    /\ head_wal' = 0
    /\ head_lineage_wal' = 0
    /\ head_lineage_origin' = 0
    /\ ordered_invalidated' =
            [w2 \in Wals |->
                IF w2 = w
                THEN ordered_invalidated[w2]
                ELSE ordered_invalidated[w2] \cup wal_entries[w2]]
    /\ local_log' = [local_log EXCEPT ![h] = cold]
    /\ ordered_flushed' = 0
    /\ ordered_flushed_host' = 0
    /\ ordered_flushed_wal' = 0
    /\ wal_cold_floor' = 0
    /\ ctrl_state' = "detached"
    /\ max_wal' = 0
    /\ in_flight' = FALSE
    /\ append_seq' = 0
    /\ wal_synced' = FALSE
    /\ forced' = TRUE
    /\ UNCHANGED <<cell_level, host_wals, cold, wal_entries, ordered_local_durable,
                   ordered_opening, ordered_take_origin, ordered_mid_take_crashed,
                   ordered_mid_take_recovered, ordered_upgrade_mid_take_crashed,
                   ordered_upgrade_recovered, acked, resurrected, reattached,
                   ordered_replayed, multi_wal_served, crashes>>

\* ---- Fsync::Ordered write path (async local commit + 50ms group-committed PosixWal, no head.wal CAS) ----

OrderedCommit ==
    /\ cell_level = "ordered"
    /\ head_owner # 0
    /\ ~ordered_opening
    /\ local_log[head_owner] < MaxCommits
    /\ local_log' = [local_log EXCEPT ![head_owner] = @ + 1]
    /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                   head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, ctrl_state, in_flight,
                   append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                   ordered_replayed, multi_wal_served, crashes>>

\* Background 50ms group-commit syncs all ordered commits through local_log[head_owner] to owner_wal.
SyncOrderedWal ==
    /\ cell_level = "ordered"
    /\ head_owner # 0
    /\ ~ordered_opening
    /\ LET h == head_owner
           w == owner_wal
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
       /\ ordered_flushed_wal' = w
       /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                      head_lineage_wal, head_lineage_origin, cold, ordered_invalidated, local_log,
                      ordered_local_durable, ordered_opening, ordered_take_origin,
                      ordered_mid_take_crashed, ordered_mid_take_recovered,
                      ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                      wal_cold_floor, ctrl_state, in_flight,
                      append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                      ordered_replayed, multi_wal_served, crashes>>

\* Background segment framing (`flush_framed`) makes an Ordered commit durable on local disk
\* without waiting on cold object storage.
OrderedFrameLocal ==
    /\ cell_level = "ordered"
    /\ head_owner # 0
    /\ ~ordered_opening
    /\ LET h == head_owner
       IN
       /\ ordered_local_durable[h] < local_log[h]
       /\ ordered_local_durable' = [ordered_local_durable EXCEPT ![h] = @ + 1]
       /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                      head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated, local_log,
                      ordered_flushed, ordered_flushed_host, ordered_flushed_wal,
                      ordered_opening, ordered_take_origin, ordered_mid_take_crashed,
                      ordered_mid_take_recovered, ordered_upgrade_mid_take_crashed,
                      ordered_upgrade_recovered, wal_cold_floor, ctrl_state, in_flight, append_seq, wal_synced,
                      max_wal, acked, forced, resurrected, reattached, ordered_replayed,
                      multi_wal_served, crashes>>

\* ---- Fsync::Wal write path (LocalCell::commit -> PosixWal::append -> WalHeadController::ensure_attached -> ack) ----

\* Step 1: Begin an Fsync::Wal commit locally and mark in_flight = TRUE.
BeginWalCommit ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ ~ordered_opening
    /\ ~in_flight
    /\ local_log[head_owner] < MaxCommits
    /\ LET next == local_log[head_owner] + 1
       IN
       /\ local_log' = [local_log EXCEPT ![head_owner] = next]
       /\ in_flight' = TRUE
       /\ append_seq' = next
       /\ wal_synced' = FALSE
       /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                      head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated,
                      ordered_local_durable, ordered_flushed, ordered_flushed_host,
                      ordered_flushed_wal, ordered_opening, ordered_take_origin,
                      ordered_mid_take_crashed, ordered_mid_take_recovered,
                      ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                      wal_cold_floor, ctrl_state, max_wal,
                      acked, forced, resurrected, reattached, ordered_replayed, multi_wal_served,
                      crashes>>

\* Step 2: Sync append_seq to the cell's bound POSIX WAL (O_DIRECT + fdatasync), waiting for
\* `wal_cold_floor` so any pre-existing un-WALed local commits are cold-acknowledged before
\* certifying a later WAL barrier (`upload.rs:3136`, review 899 #5305).
SyncWalCommit ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ in_flight
    /\ ~wal_synced
    /\ cold >= wal_cold_floor
    /\ LET w == owner_wal
       IN
       /\ w # 0
       /\ wal_entries' = [wal_entries EXCEPT ![w] = @ \cup {<<head_epoch, append_seq>>}]
       /\ wal_synced' = TRUE
       /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                      head_lineage_wal, head_lineage_origin, cold, ordered_invalidated, local_log,
                      ordered_local_durable, ordered_flushed, ordered_flushed_host,
                      ordered_flushed_wal, ordered_opening, ordered_take_origin,
                      ordered_mid_take_crashed, ordered_mid_take_recovered,
                      ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                      wal_cold_floor, ctrl_state, in_flight,
                      append_seq, max_wal, acked, forced, resurrected, reattached,
                      ordered_replayed, multi_wal_served, crashes>>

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
    /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                   head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, in_flight, append_seq,
                   wal_synced, acked, forced, resurrected, reattached, ordered_replayed,
                   multi_wal_served, crashes>>

\* Step 3b: Writer::set_wal(Some(w)) CAS lands on <C>head; Attaching -> Attached.
FinishAttachCas ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ ctrl_state = "attaching"
    /\ head_wal' = owner_wal
    /\ head_lineage_wal' = 0
    /\ head_lineage_origin' = 0
    /\ ctrl_state' = "attached"
    /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch,
                   cold, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, in_flight, append_seq,
                   wal_synced, max_wal, acked, forced, resurrected, reattached, ordered_replayed,
                   multi_wal_served, crashes>>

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
    /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                   head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, ctrl_state, forced,
                   resurrected, reattached, ordered_replayed, multi_wal_served, crashes>>

\* ---- Cold background upload, detach CAS, segment reclamation, and clean close ----

\* Cold uploader uploads and acknowledges one more local commit in object storage.
ColdAck ==
    /\ head_owner # 0
    /\ ~ordered_opening
    /\ cold < local_log[head_owner]
    /\ cold' = cold + 1
    /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                   head_lineage_wal, head_lineage_origin, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, ctrl_state, in_flight,
                   append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                   ordered_replayed, multi_wal_served, crashes>>

\* WalHeadController::maybe_detach transitions Attached -> Detaching once cold caught up.
StartDetachCas ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ ctrl_state = "attached"
    /\ IF On("detachWaitsInFlight")
       THEN (~in_flight /\ cold >= max_wal)
       ELSE TRUE
    /\ ctrl_state' = "detaching"
    /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                   head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, in_flight, append_seq,
                   wal_synced, max_wal, acked, forced, resurrected, reattached, ordered_replayed,
                   multi_wal_served, crashes>>

\* Writer::set_wal(None) CAS lands on <C>head; Detaching -> Detached.
FinishDetachCas ==
    /\ cell_level = "wal"
    /\ head_owner # 0
    /\ ctrl_state = "detaching"
    /\ head_wal' = 0
    /\ ctrl_state' = "detached"
    /\ reattached' = (reattached \/ (head_owner = 2 /\ owner_wal = 1 /\ cold > 0))
    /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch,
                   head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, in_flight, append_seq,
                   wal_synced, max_wal, acked, forced, resurrected, ordered_replayed,
                   multi_wal_served, crashes>>

\* PosixWal::release_cell_through reclaims WAL entries already durable elsewhere:
\* - Fsync::Wal: cold-acknowledged (`cold`), retaining at least the latest WAL entry as a
\*   discovery sentinel while head_wal names w or an attach/detach CAS is in flight (board 16717).
\* - Fsync::Ordered: locally framed (`ordered_local_durable[h]`) or cold-acknowledged (`cold`),
\*   so WAL usage stays bounded even during bucket outages (review 1040 #5684).
ReclaimWal ==
    /\ head_owner # 0
    /\ ~ordered_opening
    /\ LET h == head_owner
           w == owner_wal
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
       /\ UNCHANGED <<cell_level, host_wals, head_owner, owner_wal, head_epoch, head_wal,
                      head_lineage_wal, head_lineage_origin, cold, ordered_invalidated, local_log,
                      ordered_local_durable, ordered_flushed, ordered_flushed_host,
                      ordered_flushed_wal, ordered_opening, ordered_take_origin,
                      ordered_mid_take_crashed, ordered_mid_take_recovered,
                      ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                      wal_cold_floor, ctrl_state, in_flight,
                      append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                      ordered_replayed, multi_wal_served, crashes>>

\* Clean close: waits until cold catches up, no append in flight, and head_wal detached.
CleanClose ==
    /\ head_owner # 0
    /\ ~ordered_opening
    /\ ~in_flight
    /\ cold >= local_log[head_owner]
    /\ ctrl_state = "detached"
    /\ head_wal = 0
    /\ head_owner' = 0
    /\ owner_wal' = 0
    /\ UNCHANGED <<cell_level, host_wals, head_epoch, head_wal,
                   head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated, local_log,
                   ordered_local_durable, ordered_flushed, ordered_flushed_host,
                   ordered_flushed_wal, ordered_opening, ordered_take_origin,
                   ordered_mid_take_crashed, ordered_mid_take_recovered,
                   ordered_upgrade_mid_take_crashed, ordered_upgrade_recovered,
                   wal_cold_floor, ctrl_state, in_flight,
                   append_seq, wal_synced, max_wal, acked, forced, resurrected, reattached,
                   ordered_replayed, multi_wal_served, crashes>>

\* ---- Hard host crash (loses in-memory state; keeps durable WAL + locally framed Ordered segments) ----

Crash ==
    /\ head_owner # 0
    /\ crashes < MaxCrashes
    /\ LET h == head_owner
           w == owner_wal
           mid_take_pending ==
               /\ ordered_opening
               /\ ordered_flushed_host = h
               /\ ordered_flushed_wal = w
               /\ ordered_flushed > ordered_local_durable[h]
               /\ ordered_flushed > cold
           upgrade_mid_take_pending ==
               /\ mid_take_pending
               /\ cell_level = "wal"
       IN
       /\ crashes' = crashes + 1
       /\ head_owner' = 0
       /\ owner_wal' = 0
       /\ local_log' = [local_log EXCEPT ![h] = 0]
       /\ ordered_opening' = FALSE
       /\ ordered_take_origin' = 0
       /\ ordered_mid_take_crashed' = (ordered_mid_take_crashed \/ mid_take_pending)
       /\ ordered_upgrade_mid_take_crashed' =
               (ordered_upgrade_mid_take_crashed \/ upgrade_mid_take_pending)
       /\ wal_cold_floor' = 0
       /\ ctrl_state' = "detached"
       /\ in_flight' = FALSE
       /\ append_seq' = 0
       /\ wal_synced' = FALSE
       /\ max_wal' = 0
       \* Note: host_wals[h] stays mounted until UnmountWal(h, w) detaches a PVC or h restarts.
       /\ UNCHANGED <<cell_level, host_wals, head_epoch, head_wal,
                      head_lineage_wal, head_lineage_origin, cold, wal_entries, ordered_invalidated,
                      ordered_local_durable, ordered_flushed, ordered_flushed_host,
                      ordered_flushed_wal, ordered_mid_take_recovered,
                      ordered_upgrade_recovered, acked, forced, resurrected,
                      reattached, ordered_replayed, multi_wal_served>>

Next ==
    \/ \E h \in Hosts, w \in Wals : UnmountWal(h, w)
    \/ \E h \in Hosts, w \in Wals : MountWal(h, w)
    \/ \E h \in Hosts, w \in Wals : Take(h, w)
    \/ \E h \in Hosts, w \in Wals : UpgradeOrderedToWal(h, w)
    \/ FinishOrderedOpen
    \/ \E h \in Hosts, w \in Wals : BootDrainOrdered(h, w)
    \/ \E h \in Hosts, w \in Wals : ForceDropTake(h, w)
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

\* Every flushed Fsync::Ordered commit on host h's per-disk WAL (until a foreign host takes over)
\* is recoverable on that host and disk from cold storage + h's locally framed segments +
\* matching-epoch/lineage PosixWal entries on ordered_flushed_wal, and same-host recovery
\* preserves it even across a second crash between head::take and local framing (including
\* mid-upgrade `Ordered -> Fsync::Wal` crashes; review 1040 #5686, review 1068 #5759, review 1086).
OrderedFlushedNeverLost ==
    (ordered_flushed > cold /\ ordered_flushed_host # 0
        /\ ordered_flushed_wal \in host_wals[ordered_flushed_host]) =>
        LET h == ordered_flushed_host
            w == ordered_flushed_wal
            durable == IF ordered_local_durable[h] > cold THEN ordered_local_durable[h] ELSE cold
            matched == OrderedMatchedOrigin(w)
        IN
        /\ (head_owner = h /\ ~ordered_opening => local_log[h] >= ordered_flushed)
        /\ (head_owner = h /\ ordered_opening /\ ordered_flushed > durable =>
                /\ ordered_take_origin # 0
                /\ \A s \in (durable + 1)..ordered_flushed :
                       <<ordered_take_origin, s>> \in wal_entries[w])
        /\ (head_owner = 0 /\ ordered_flushed > durable =>
                /\ matched # 0
                /\ \A s \in (durable + 1)..ordered_flushed :
                       <<matched, s>> \in wal_entries[w])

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

NoOrderedMidTakeCrashRecovery == ~ordered_mid_take_recovered

NoOrderedToWalUpgradeCrashRecovery == ~ordered_upgrade_recovered

NoMultiWalServed == ~multi_wal_served

=============================================================================
