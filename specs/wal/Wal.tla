------------------------------- MODULE Wal ----------------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                  *)
(* Use of this source code is governed by a BSD-style license that can be *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Durable-volume cell directory (`WalVolume`, boards 17271/17308-10): *)
(*                                                                         *)
(* - Each host mounts one or more exclusive durable volumes (`volume.sb`   *)
(*   RFC 9562 UUIDv7 + `volume.lock` flock, e.g. EBS/CSI PVCs or per-disk  *)
(*   roots) holding `<disk>/cells/<TENANT>/<CELL>` directly. There is no   *)
(*   separate host-shared POSIX WAL ring buffer.                           *)
(* - Fsync::Ordered (the cell's `level`, chosen once): writer commits into *)
(*   the cell directory and acknowledges with no CAS; a crash may lose     *)
(*   what it acknowledged, a graceful drain never.                         *)
(* - Fsync::Wal: writer commits directly into the cell directory on its    *)
(*   bound `WalVolume`, fsyncs local segments, and CAS-sets            *)
(*   `<C>head.wal = w` via the 4-state `VolumeHeadAttachment`              *)
(*   (Detached / Attaching / Attached / Detaching) before acknowledging    *)
(*   fsync.                                                                *)
(* - Fast SIGTERM (`DrainMode::Wal`): flushes uncommitted local state to   *)
(*   the durable volume and exits without waiting on object storage or     *)
(*   detaching `<C>head.wal`. On restart or PVC reattach, startup          *)
(*   discovery scans `<disk>/cells/` in O(cells), spawns background        *)
(*   drainers (`keep_draining`), and lets foreground VMs adopt draining    *)
(*   cells in place without `EBUSY`.                                       *)
(* - Pre-upload coalescing + local EBS hole-punching (`storage = 9` / v21):*)
(*   dead extents in closed local segments may be hole-punched after       *)
(*   durably recording `local-punch` (`vol_punched[w]`); any subsequent    *)
(*   coalesced cold upload group MUST cover through at least               *)
(*   `vol_punched[w]` so cold storage never acknowledges a root naming a   *)
(*   locally punched extent.                                               *)
(*                                                                         *)
(* Rules (each with a failing mutation in specs/wal/mutations/):           *)
(* - casBeforeAck: CAS <C>head.wal = w before acknowledging fsync.         *)
(* - refuseForeignWal: refuse head::take when head.wal # 0 /\ head.wal # w.*)
(* - preserveWalOnTake: same-volume head::take preserves head.wal until    *)
(*   cold catches up and detaches.                                         *)
(* - detachWaitsInFlight: VolumeHeadAttachment never detaches during an    *)
(*   in-flight commit or while cold < max_wal.                             *)
(* - localCleanWaitsColdAck: never remove local un-uploaded commits above  *)
(*   cold.                                                                 *)
(* - keepDirWhileAttached: keep cell_dir present on volume w while         *)
(*   <C>head.wal = w or attach/detach CAS is in flight so restart/reattach *)
(*   discovery always finds C and clears <C>head.wal = 0.                  *)
(* - replayOnlyIfHeadMatches: discard un-uploaded local commits when       *)
(*   <C>head.wal = 0 (pre-CAS crash or after force_drop_wal).              *)
(* - fastShutdownPreservesHeadWal: DrainMode::Wal shutdown preserves       *)
(*   <C>head.wal while un-uploaded commits remain on disk.                 *)
(* - fastShutdownOnlyWal: DrainMode::Wal shutdown leaves without uploading *)
(*   only an Fsync::Wal cell; an Fsync::Ordered cell, whose acknowledged   *)
(*   commits no <C>head.wal fences, closes cleanly, uploading them first   *)
(*   (board 17370).                                                        *)
(* - coalesceCoversPunched: any coalesced cold upload when vol_punched >   *)
(*   cold MUST cover through at least vol_punched so no acknowledged cold  *)
(*   root references a locally punched extent.                             *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Hosts,          \* e.g. {1, 2}
    Wals,           \* e.g. {1, 2} (WalVolume UUIDv7 identities)
    MaxCommits,     \* e.g. 2
    MaxCrashes,     \* e.g. 2
    Rules           \* subset of AllRules

AllRules == {
    "casBeforeAck",
    "refuseForeignWal",
    "preserveWalOnTake",
    "detachWaitsInFlight",
    "localCleanWaitsColdAck",
    "keepDirWhileAttached",
    "replayOnlyIfHeadMatches",
    "fastShutdownPreservesHeadWal",
    "fastShutdownOnlyWal",
    "coalesceCoversPunched"
}

ASSUME Rules \subseteq AllRules

CtrlStates == {"detached", "attaching", "attached", "detaching"}

VARIABLES
    host_wals,              \* [Hosts -> SUBSET Wals]: WalVolumes currently mounted (volume.lock) on host h
    head_owner,             \* Hosts \cup {0}: host currently holding <C>head (0 = closed/crashed)
    owner_wal,              \* Wals \cup {0}: specific WalVolume on head_owner bound to the open cell
    head_wal,               \* Wals \cup {0}: <C>head.wal in object storage
    drainer_active,         \* BOOLEAN: TRUE while background boot drainer holds the cell in keep_draining
    cold,                   \* 0..MaxCommits: highest commit acknowledged in cold object storage
    vol_dir,                \* [Wals -> BOOLEAN]: whether cell_dir exists on volume w (O(cells) discovery)
    vol_commits,            \* [Wals -> 0..MaxCommits]: highest commit durably synced in cell_dir on volume w
    vol_punched,            \* [Wals -> 0..MaxCommits]: durable local-punch floor (`punched_through_commit`) on w
    local_log,              \* [Hosts -> 0..MaxCommits]: committed in-memory state on host h (wiped on crash)
    ctrl_state,             \* CtrlStates: 4-state VolumeHeadAttachment on head_owner
    in_flight,              \* BOOLEAN: whether a VolumeCommitGuard is active on head_owner
    append_seq,             \* 0..MaxCommits: commit seq currently being synced locally
    local_synced,           \* BOOLEAN: whether append_seq is synced to cell_dir on owner_wal
    max_wal,                \* 0..MaxCommits: VolumeHeadAttachment.max_wal_commit on head_owner
    acked,                  \* 0..MaxCommits: highest commit acknowledged to guest (Fsync::Wal)
    forced,                 \* BOOLEAN: operator explicitly ran force_drop_wal
    resurrected,            \* BOOLEAN: stale pre-CAS or force-dropped local commit resurrected
    corrupted,              \* BOOLEAN: coalesced cold upload stopped before vol_punched (referencing punched extent)
    reattached,             \* BOOLEAN: reachability witness (volume moved to a different host and drained)
    multi_wal_served,       \* BOOLEAN: reachability witness (host owning >=2 volumes recovered cell from one)
    fast_shutdown_done,     \* BOOLEAN: witness that DrainMode::Wal exited with un-uploaded acked commits
    fast_shutdown_recovered,\* BOOLEAN: reachability witness (recovered after DrainMode::Wal fast shutdown)
    adopted,                \* BOOLEAN: reachability witness (foreground VM adopted drainer-held cell in place)
    punched_coalesced,      \* BOOLEAN: reachability witness (local hole-punching + coalesced cold upload)
    crashes,                \* 0..MaxCrashes
    level,                  \* {"wal", "ordered"}: the cell's fsync level (Fsync::Wal / Fsync::Ordered)
    ordered_drained         \* BOOLEAN: reachability witness (Fsync::Ordered cell drained with acked commits)

vars == <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
          vol_dir, vol_commits, vol_punched, local_log, ctrl_state, in_flight,
          append_seq, local_synced, max_wal, acked, forced, resurrected, corrupted,
          reattached, multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
          adopted, punched_coalesced, crashes, level, ordered_drained>>

On(r) == r \in Rules

TypeOK ==
    /\ host_wals \in [Hosts -> SUBSET Wals]
    /\ head_owner \in Hosts \cup {0}
    /\ owner_wal \in Wals \cup {0}
    /\ (head_owner = 0) <=> (owner_wal = 0)
    /\ head_owner # 0 => owner_wal \in host_wals[head_owner]
    /\ head_wal \in Wals \cup {0}
    /\ drainer_active \in BOOLEAN
    /\ drainer_active => head_owner # 0
    /\ cold \in 0..MaxCommits
    /\ vol_dir \in [Wals -> BOOLEAN]
    /\ vol_commits \in [Wals -> 0..MaxCommits]
    /\ vol_punched \in [Wals -> 0..MaxCommits]
    /\ \A w \in Wals : vol_punched[w] <= vol_commits[w]
    /\ local_log \in [Hosts -> 0..MaxCommits]
    /\ ctrl_state \in CtrlStates
    /\ in_flight \in BOOLEAN
    /\ append_seq \in 0..MaxCommits
    /\ local_synced \in BOOLEAN
    /\ max_wal \in 0..MaxCommits
    /\ acked \in 0..MaxCommits
    /\ forced \in BOOLEAN
    /\ resurrected \in BOOLEAN
    /\ corrupted \in BOOLEAN
    /\ reattached \in BOOLEAN
    /\ multi_wal_served \in BOOLEAN
    /\ fast_shutdown_done \in BOOLEAN
    /\ fast_shutdown_recovered \in BOOLEAN
    /\ adopted \in BOOLEAN
    /\ punched_coalesced \in BOOLEAN
    /\ crashes \in 0..MaxCrashes
    /\ level \in {"wal", "ordered"}
    /\ ordered_drained \in BOOLEAN

\* At most one host may hold volume.lock flock on any WalVolume at a time.
WalExclusivity ==
    \A h1, h2 \in Hosts :
        h1 # h2 => (host_wals[h1] \cap host_wals[h2] = {})

Init ==
    /\ host_wals = [h \in Hosts |-> {h}]
    /\ head_owner = 0
    /\ owner_wal = 0
    /\ head_wal = 0
    /\ drainer_active = FALSE
    /\ cold = 0
    /\ vol_dir = [w \in Wals |-> FALSE]
    /\ vol_commits = [w \in Wals |-> 0]
    /\ vol_punched = [w \in Wals |-> 0]
    /\ local_log = [h \in Hosts |-> 0]
    /\ ctrl_state = "detached"
    /\ in_flight = FALSE
    /\ append_seq = 0
    /\ local_synced = FALSE
    /\ max_wal = 0
    /\ acked = 0
    /\ forced = FALSE
    /\ resurrected = FALSE
    /\ corrupted = FALSE
    /\ reattached = FALSE
    /\ multi_wal_served = FALSE
    /\ fast_shutdown_done = FALSE
    /\ fast_shutdown_recovered = FALSE
    /\ adopted = FALSE
    /\ punched_coalesced = FALSE
    /\ crashes = 0
    /\ level \in {"wal", "ordered"}
    /\ ordered_drained = FALSE

\* ---- Multi-volume / EBS PVC detach & reattach across hosts ----

UnmountWal(h, w) ==
    /\ w \in host_wals[h]
    /\ ~(head_owner = h /\ owner_wal = w)
    /\ host_wals' = [host_wals EXCEPT ![h] = @ \ {w}]
    /\ UNCHANGED <<head_owner, owner_wal, head_wal, drainer_active, cold,
                   vol_dir, vol_commits, vol_punched, local_log, ctrl_state, in_flight,
                   append_seq, local_synced, max_wal, acked, forced, resurrected, corrupted,
                   reattached, multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                   adopted, punched_coalesced, crashes, level, ordered_drained>>

MountWal(h, w) ==
    /\ \A other \in Hosts : w \notin host_wals[other]
    /\ host_wals' = [host_wals EXCEPT ![h] = @ \cup {w}]
    /\ UNCHANGED <<head_owner, owner_wal, head_wal, drainer_active, cold,
                   vol_dir, vol_commits, vol_punched, local_log, ctrl_state, in_flight,
                   append_seq, local_synced, max_wal, acked, forced, resurrected, corrupted,
                   reattached, multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                   adopted, punched_coalesced, crashes, level, ordered_drained>>

\* ---- Opening / taking the cell (foreground VM or background startup drainer) ----

Take(h, w, as_drainer) ==
    /\ head_owner = 0
    /\ w \in host_wals[h]
    \* The startup drainer takes only cells whose head names a volume: Fsync::Wal cells'.
    /\ as_drainer => (level = "wal" /\ vol_dir[w] /\ (head_wal = w \/ vol_commits[w] > cold))
    /\ LET can_take ==
               IF On("refuseForeignWal")
               THEN (head_wal = 0 \/ head_wal = w)
               ELSE TRUE
           \* An Fsync::Ordered cell's local commits, which no CAS precedes, replay as they are;
           \* only an Fsync::Wal cell's are discarded with no head.wal naming them.
           should_replay ==
               IF level = "wal" /\ On("replayOnlyIfHeadMatches")
               THEN (head_wal = w /\ vol_dir[w])
               ELSE (vol_dir[w] /\ vol_commits[w] > cold)
           replayed_max == IF should_replay THEN vol_commits[w] ELSE 0
           new_local == IF replayed_max > cold THEN replayed_max ELSE cold
           new_head_wal == IF On("preserveWalOnTake") THEN head_wal ELSE 0
           stale_replayed == level = "wal" /\ should_replay /\ head_wal = 0 /\ replayed_max > cold
           new_vol_commits ==
               IF head_wal = 0 /\ ~should_replay THEN cold ELSE vol_commits[w]
           new_vol_punched ==
               IF head_wal = 0 /\ ~should_replay THEN 0
               ELSE IF vol_punched[w] > new_vol_commits THEN new_vol_commits
               ELSE vol_punched[w]
       IN
       /\ can_take
       /\ head_owner' = h
       /\ owner_wal' = w
       /\ head_wal' = new_head_wal
       /\ drainer_active' = as_drainer
       /\ vol_dir' = [vol_dir EXCEPT ![w] = TRUE]
       /\ vol_commits' = [vol_commits EXCEPT ![w] = new_vol_commits]
       /\ vol_punched' = [vol_punched EXCEPT ![w] = new_vol_punched]
       /\ local_log' = [local_log EXCEPT ![h] = new_local]
       /\ ctrl_state' = IF new_head_wal # 0 THEN "attached" ELSE "detached"
       /\ max_wal' = IF new_head_wal # 0 THEN new_local ELSE 0
       /\ in_flight' = FALSE
       /\ append_seq' = 0
       /\ local_synced' = FALSE
       /\ resurrected' = (resurrected \/ stale_replayed)
       /\ multi_wal_served' =
               (multi_wal_served \/ (Cardinality(host_wals[h]) > 1 /\ head_wal = w /\ vol_dir[w]))
       /\ fast_shutdown_recovered' =
               (fast_shutdown_recovered \/ (fast_shutdown_done /\ head_wal = w /\ should_replay /\ acked > cold /\ new_local >= acked))
       /\ UNCHANGED <<host_wals, cold, acked, forced, corrupted, reattached,
                      fast_shutdown_done, adopted, punched_coalesced, crashes, level,
                      ordered_drained>>

\* Foreground VM adopts a drainer-opened cell (`keep_draining` + `AdoptableFor`) in place
\* with zero `EBUSY` and without cutting short the running uploader.
AdoptDraining ==
    /\ head_owner # 0
    /\ drainer_active
    /\ drainer_active' = FALSE
    /\ adopted' = TRUE
    /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, cold,
                   vol_dir, vol_commits, vol_punched, local_log, ctrl_state, in_flight,
                   append_seq, local_synced, max_wal, acked, forced, resurrected, corrupted,
                   reattached, multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                   punched_coalesced, crashes, level, ordered_drained>>

\* Operator disaster-recovery takeover with `force_drop_wal = true`: clears foreign head_wal.
ForceDropTake(h, w) ==
    /\ head_owner = 0
    /\ w \in host_wals[h]
    /\ head_wal # 0
    /\ head_wal \notin host_wals[h]
    /\ head_owner' = h
    /\ owner_wal' = w
    /\ head_wal' = 0
    /\ drainer_active' = FALSE
    /\ vol_dir' = [vol_dir EXCEPT ![w] = TRUE]
    /\ vol_commits' = [vol_commits EXCEPT ![w] = cold]
    /\ vol_punched' = [vol_punched EXCEPT ![w] = 0]
    /\ local_log' = [local_log EXCEPT ![h] = cold]
    /\ ctrl_state' = "detached"
    /\ max_wal' = 0
    /\ in_flight' = FALSE
    /\ append_seq' = 0
    /\ local_synced' = FALSE
    /\ forced' = TRUE
    /\ UNCHANGED <<host_wals, cold, acked, resurrected, corrupted, reattached,
                   multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                   adopted, punched_coalesced, crashes, level, ordered_drained>>

\* ---- Fsync::Wal write path (LocalCell::commit -> LocalCell::flush -> VolumeHeadAttachment::ensure_attached -> ack) ----

BeginWalCommit ==
    /\ level = "wal"
    /\ head_owner # 0
    /\ ~drainer_active
    /\ ~in_flight
    /\ local_log[head_owner] < MaxCommits
    /\ LET next == local_log[head_owner] + 1
       IN
       /\ local_log' = [local_log EXCEPT ![head_owner] = next]
       /\ in_flight' = TRUE
       /\ append_seq' = next
       /\ local_synced' = FALSE
       /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
                      vol_dir, vol_commits, vol_punched, ctrl_state, max_wal, acked, forced,
                      resurrected, corrupted, reattached, multi_wal_served,
                      fast_shutdown_done, fast_shutdown_recovered, adopted,
                      punched_coalesced, crashes, level, ordered_drained>>

SyncLocalCommit ==
    /\ head_owner # 0
    /\ in_flight
    /\ ~local_synced
    /\ LET w == owner_wal
       IN
       /\ vol_dir' = [vol_dir EXCEPT ![w] = TRUE]
       /\ vol_commits' = [vol_commits EXCEPT ![w] = IF append_seq > @ THEN append_seq ELSE @]
       /\ local_synced' = TRUE
       /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
                      vol_punched, local_log, ctrl_state, in_flight, append_seq, max_wal,
                      acked, forced, resurrected, corrupted, reattached, multi_wal_served,
                      fast_shutdown_done, fast_shutdown_recovered, adopted,
                      punched_coalesced, crashes, level, ordered_drained>>

StartAttachCas ==
    /\ head_owner # 0
    /\ in_flight
    /\ local_synced
    /\ ctrl_state = "detached"
    /\ cold < append_seq
    /\ ctrl_state' = "attaching"
    /\ max_wal' = IF append_seq > max_wal THEN append_seq ELSE max_wal
    /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
                   vol_dir, vol_commits, vol_punched, local_log, in_flight, append_seq,
                   local_synced, acked, forced, resurrected, corrupted, reattached,
                   multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                   adopted, punched_coalesced, crashes, level, ordered_drained>>

FinishAttachCas ==
    /\ head_owner # 0
    /\ ctrl_state = "attaching"
    /\ head_wal' = owner_wal
    /\ ctrl_state' = "attached"
    /\ UNCHANGED <<host_wals, head_owner, owner_wal, drainer_active, cold,
                   vol_dir, vol_commits, vol_punched, local_log, in_flight, append_seq,
                   local_synced, max_wal, acked, forced, resurrected, corrupted, reattached,
                   multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                   adopted, punched_coalesced, crashes, level, ordered_drained>>

AckWalCommit ==
    /\ head_owner # 0
    /\ in_flight
    /\ local_synced
    /\ IF On("casBeforeAck")
       THEN (ctrl_state = "attached" \/ cold >= append_seq)
       ELSE TRUE
    /\ max_wal' = IF append_seq > max_wal THEN append_seq ELSE max_wal
    /\ acked' = IF append_seq > acked THEN append_seq ELSE acked
    /\ in_flight' = FALSE
    /\ append_seq' = 0
    /\ local_synced' = FALSE
    /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
                   vol_dir, vol_commits, vol_punched, local_log, ctrl_state, forced,
                   resurrected, corrupted, reattached, multi_wal_served,
                   fast_shutdown_done, fast_shutdown_recovered, adopted,
                   punched_coalesced, crashes, level, ordered_drained>>

\* ---- Fsync::Ordered write path: synced into cell_dir and acknowledged, no <C>head.wal CAS ----

OrderedCommit ==
    /\ level = "ordered"
    /\ head_owner # 0
    /\ ~drainer_active
    /\ local_log[head_owner] < MaxCommits
    /\ LET next == local_log[head_owner] + 1
           w == owner_wal
       IN
       /\ local_log' = [local_log EXCEPT ![head_owner] = next]
       /\ vol_dir' = [vol_dir EXCEPT ![w] = TRUE]
       /\ vol_commits' = [vol_commits EXCEPT ![w] = IF next > @ THEN next ELSE @]
       /\ acked' = next
       /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
                      vol_punched, ctrl_state, in_flight, append_seq, local_synced, max_wal,
                      forced, resurrected, corrupted, reattached, multi_wal_served,
                      fast_shutdown_done, fast_shutdown_recovered, adopted,
                      punched_coalesced, crashes, level, ordered_drained>>

\* ---- Pre-upload local EBS hole-punching (`storage = 9`) and coalesced cold upload ----

\* Punch dead extents from an earlier un-uploaded closed local segment after durably recording
\* `local-punch` (`vol_punched[w]`) through the freeing commit.
PunchLocal ==
    /\ head_owner # 0
    /\ LET w == owner_wal
       IN
       /\ vol_commits[w] > cold + 1
       /\ vol_punched[w] < vol_commits[w]
       /\ vol_punched' = [vol_punched EXCEPT ![w] = vol_commits[w]]
       /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
                      vol_dir, vol_commits, local_log, ctrl_state, in_flight, append_seq,
                      local_synced, max_wal, acked, forced, resurrected, corrupted, reattached,
                      multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                      adopted, punched_coalesced, crashes, level, ordered_drained>>

\* Cold uploader acknowledges a tumbling coalesced group ending at `end_seq`.
\* When `vol_punched[w] > cold`, the group MUST extend through at least `vol_punched[w]` so
\* cold storage never acknowledges an intermediate root referencing locally punched extents.
ColdAck(end_seq) ==
    /\ head_owner # 0
    /\ LET w == owner_wal
           punched_active == vol_punched[w] > cold
       IN
       /\ end_seq \in (cold + 1)..vol_commits[w]
       /\ IF On("coalesceCoversPunched") /\ punched_active
          THEN end_seq >= vol_punched[w]
          ELSE TRUE
       /\ cold' = end_seq
       /\ corrupted' = (corrupted \/ (punched_active /\ end_seq < vol_punched[w]))
       /\ vol_punched' =
              IF vol_punched[w] > 0 /\ end_seq >= vol_punched[w]
              THEN [vol_punched EXCEPT ![w] = 0]
              ELSE vol_punched
       /\ punched_coalesced' =
              (punched_coalesced \/ (punched_active /\ end_seq >= vol_punched[w]))
       /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active,
                      vol_dir, vol_commits, local_log, ctrl_state, in_flight, append_seq,
                      local_synced, max_wal, acked, forced, resurrected, reattached,
                      multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                      adopted, crashes, level, ordered_drained>>

StartDetachCas ==
    /\ head_owner # 0
    /\ ctrl_state = "attached"
    /\ IF On("detachWaitsInFlight")
       THEN (~in_flight /\ cold >= max_wal)
       ELSE TRUE
    /\ ctrl_state' = "detaching"
    /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
                   vol_dir, vol_commits, vol_punched, local_log, in_flight, append_seq,
                   local_synced, max_wal, acked, forced, resurrected, corrupted, reattached,
                   multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                   adopted, punched_coalesced, crashes, level, ordered_drained>>

FinishDetachCas ==
    /\ head_owner # 0
    /\ ctrl_state = "detaching"
    /\ head_wal' = 0
    /\ ctrl_state' = "detached"
    /\ reattached' = (reattached \/ (head_owner = 2 /\ owner_wal = 1 /\ cold > 0))
    /\ UNCHANGED <<host_wals, head_owner, owner_wal, drainer_active, cold,
                   vol_dir, vol_commits, vol_punched, local_log, in_flight, append_seq,
                   local_synced, max_wal, acked, forced, resurrected, corrupted,
                   multi_wal_served, fast_shutdown_done, fast_shutdown_recovered,
                   adopted, punched_coalesced, crashes, level, ordered_drained>>

\* Removing finished local segments / cell directory on owner_wal.
CleanLocalFiles ==
    /\ head_owner # 0
    /\ LET w == owner_wal
           pinned == (ctrl_state # "detached" \/ head_wal = w)
           can_drop_commits ==
               IF On("localCleanWaitsColdAck")
               THEN FALSE
               ELSE vol_commits[w] > cold
           can_remove_dir ==
               IF On("keepDirWhileAttached")
               THEN (~pinned /\ cold >= vol_commits[w] /\ vol_dir[w])
               ELSE (cold >= vol_commits[w] /\ vol_dir[w])
       IN
       /\ (can_drop_commits \/ can_remove_dir)
       /\ vol_commits' = IF can_drop_commits THEN [vol_commits EXCEPT ![w] = cold] ELSE vol_commits
       /\ vol_punched' = IF can_drop_commits THEN [vol_punched EXCEPT ![w] = 0] ELSE vol_punched
       /\ vol_dir' = IF can_remove_dir THEN [vol_dir EXCEPT ![w] = FALSE] ELSE vol_dir
       /\ UNCHANGED <<host_wals, head_owner, owner_wal, head_wal, drainer_active, cold,
                      local_log, ctrl_state, in_flight, append_seq, local_synced, max_wal,
                      acked, forced, resurrected, corrupted, reattached, multi_wal_served,
                      fast_shutdown_done, fast_shutdown_recovered, adopted,
                      punched_coalesced, crashes, level, ordered_drained>>

\* ---- Shutdown modes (DrainMode::Wal fast SIGTERM vs DrainMode::Bucket clean close) & crash ----

\* Fast SIGTERM (`[daemon].drain_mode = "wal"`): flushes locally and exits immediately without
\* waiting on object storage or detaching `<C>head.wal`.
FastShutdown ==
    /\ head_owner # 0
    /\ ~in_flight
    /\ On("fastShutdownOnlyWal") => level = "wal"
    /\ LET h == head_owner
           w == owner_wal
           next_head_wal ==
               IF On("fastShutdownPreservesHeadWal")
               THEN head_wal
               ELSE 0
       IN
       /\ head_owner' = 0
       /\ owner_wal' = 0
       /\ head_wal' = next_head_wal
       /\ drainer_active' = FALSE
       /\ local_log' = [local_log EXCEPT ![h] = 0]
       /\ ctrl_state' = "detached"
       /\ max_wal' = 0
       /\ fast_shutdown_done' = (fast_shutdown_done \/ (acked > cold /\ head_wal = w))
       /\ UNCHANGED <<host_wals, cold, vol_dir, vol_commits, vol_punched, in_flight,
                      append_seq, local_synced, acked, forced, resurrected, corrupted,
                      reattached, multi_wal_served, fast_shutdown_recovered, adopted,
                      punched_coalesced, crashes, level, ordered_drained>>

\* Full bucket drain (`[daemon].drain_mode = "bucket"`): waits until cold catches up and head_wal detaches.
CleanClose ==
    /\ head_owner # 0
    /\ ~in_flight
    /\ cold >= local_log[head_owner]
    /\ ctrl_state = "detached"
    /\ head_wal = 0
    /\ head_owner' = 0
    /\ owner_wal' = 0
    /\ drainer_active' = FALSE
    /\ ordered_drained' = (ordered_drained \/ (level = "ordered" /\ acked > 0))
    /\ UNCHANGED <<host_wals, head_wal, cold, vol_dir, vol_commits, vol_punched,
                   local_log, ctrl_state, in_flight, append_seq, local_synced, max_wal,
                   acked, forced, resurrected, corrupted, reattached, multi_wal_served,
                   fast_shutdown_done, fast_shutdown_recovered, adopted,
                   punched_coalesced, crashes, level>>

\* Hard host crash: wipes in-memory state; preserves WalVolume cell_dir + local-punch + head.wal.
Crash ==
    /\ head_owner # 0
    /\ crashes < MaxCrashes
    /\ LET h == head_owner
       IN
       /\ crashes' = crashes + 1
       /\ head_owner' = 0
       /\ owner_wal' = 0
       /\ drainer_active' = FALSE
       /\ local_log' = [local_log EXCEPT ![h] = 0]
       /\ ctrl_state' = "detached"
       /\ in_flight' = FALSE
       /\ append_seq' = 0
       /\ local_synced' = FALSE
       /\ max_wal' = 0
       /\ UNCHANGED <<host_wals, head_wal, cold, vol_dir, vol_commits, vol_punched,
                      acked, forced, resurrected, corrupted, reattached, multi_wal_served,
                      fast_shutdown_done, fast_shutdown_recovered, adopted,
                      punched_coalesced, level, ordered_drained>>

Next ==
    \/ \E h \in Hosts, w \in Wals : UnmountWal(h, w)
    \/ \E h \in Hosts, w \in Wals : MountWal(h, w)
    \/ \E h \in Hosts, w \in Wals, d \in BOOLEAN : Take(h, w, d)
    \/ AdoptDraining
    \/ \E h \in Hosts, w \in Wals : ForceDropTake(h, w)
    \/ BeginWalCommit
    \/ SyncLocalCommit
    \/ StartAttachCas
    \/ FinishAttachCas
    \/ AckWalCommit
    \/ OrderedCommit
    \/ PunchLocal
    \/ \E s \in 1..MaxCommits : ColdAck(s)
    \/ StartDetachCas
    \/ FinishDetachCas
    \/ CleanLocalFiles
    \/ FastShutdown
    \/ CleanClose
    \/ Crash

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

\* Every acknowledged Fsync::Wal commit (unless explicitly force-dropped by operator) is
\* recoverable from cold storage + the cell_dir on <C>head.wal, and any active writer holds it.
\* An acknowledged Fsync::Ordered commit, which a crash may lose, is never lost otherwise: its
\* writer holds it, and once the cell is let go it is in cold storage or fenced as Fsync::Wal's.
AckedNeverLost ==
    (~forced /\ (level = "wal" \/ crashes = 0)) =>
        /\ ((acked > cold /\ (level = "wal" \/ head_owner = 0)) =>
                /\ head_wal # 0
                /\ vol_dir[head_wal]
                /\ vol_commits[head_wal] >= acked)
        /\ (head_owner # 0 => local_log[head_owner] >= acked)

\* No un-acknowledged pre-CAS or force-dropped local commit is ever resurrected.
NoPhantomResurrection == ~resurrected

\* Whenever <C>head.wal names a WalVolume w, w retains cell_dir so O(cells) startup/reattach
\* discovery always finds C and clears <C>head.wal = 0 even after a crash between cold-ack and detach.
WalPresenceInvariant ==
    head_wal # 0 => vol_dir[head_wal]

\* Cold storage never acknowledges an intermediate root referencing a locally punched extent.
NoPunchedCorruption == ~corrupted

\* ---- Reachability Negations (used only by Reaches*.cfg, which expect violation) ----

NoFullAttachDetachReclaim ==
    ~(level = "wal" /\ acked = MaxCommits /\ cold = MaxCommits /\ head_wal = 0 /\ ~vol_dir[1])

NoReattachDrain == ~reattached

NoForceDrop == ~(forced /\ head_wal = 0 /\ head_owner # 0)

NoMultiWalServed == ~multi_wal_served

NoFastShutdownRecovery == ~fast_shutdown_recovered

NoDrainerAdoption == ~adopted

NoPunchAndCoalesce == ~punched_coalesced

NoOrderedDrain == ~ordered_drained

=============================================================================
