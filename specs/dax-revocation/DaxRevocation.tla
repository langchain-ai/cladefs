------------------------ MODULE DaxRevocation ------------------------
\* Copyright 2026 The cladefs Authors. All rights reserved.
\* Use of this source code is governed by a BSD-style license that can be
\* found in the LICENSE file.
\*
\* Unified DAX window revocation, stage pinning, demand-fault publication,
\* dirty-tracking handoff, partial-host-page discard, and private-page reclaim
\* state machine (`crates/cladefs_core/src/dax/tracker.rs`, board 17172,
\* board 17073, board 17063).
\*
\* Models one host page composed of two guest sub-pages `Sub == {1, 2}`
\* (e.g. 16 KiB host page / 4 KiB guest sub-pages), a hardware/OS page table
\* (`pte`), arena slab liveness (`arenaLive`), guest-visible `stateTbl`,
\* terminal `revoked` latch, `StagePinGuard` (`pinned`), concurrent host
\* reader (`inRead`), demand faults, dirty commits with transient errors,
\* partial-host-page discard, private-page reclaim, `STAGE_UNMAP(Keep)`, and
\* `RevokeAll`.
EXTENDS Naturals

CONSTANT Omit
On(rule) == Omit # rule

Sub == {1, 2}

VARIABLES
    \* Hardware / OS page table and backing memory
    pte,                  \* "none" | "arena" | "private"
    arenaLive,            \* TRUE while the daemon's arena slab is valid
    pageData,             \* [Sub -> {0, 1, 2}] (0=zero, 1=arena, 2=guest dirty)
    diskData,             \* [Sub -> {0, 1, 2}] durable disk contents
    \* Tracker state (`DaxWindowTracker`)
    stateTbl,             \* [Sub -> {0, 1, 2}] (0=unmapped, 1=clean, 2=dirty)
    revoked,              \* terminal RevocationFence latch
    trackedArena,         \* hp in mapped_hps
    trackedPrivate,       \* hp in private_hps
    reclaiming,           \* hp in reclaiming_hps
    pinned,               \* explicit StagePinGuard ref held
    inRead,               \* host reader currently inside read_guard.read()
    \* Operation state machines
    faultPc,              \* "idle" | "ipc"
    commitPc,             \* "idle" | "copied" | "written"
    commitSub,            \* SUBSET Sub being flushed in current commit
    commitSnap,           \* [Sub -> {0, 1, 2}] snapshotted bytes for current commit
    pendingDirty,         \* SUBSET Sub retained across transient commit errors
    mustBeDurable,        \* SUBSET Sub dirtied by guest (value 2) and not discarded
    hadTransientErr,      \* TRUE once a commit encountered a transient storage error
    discardPc,            \* "idle" | "quiesce"
    reclaimPc,            \* "idle" | "quiesce"
    reclaimDidOnce,       \* bounds reclaim/refault cycles to keep state space crisp
    \* Safety violation latches
    segfault,
    uaf,
    confirmedAfterRevoke,
    reclaimedWhilePinned,
    reclaimedWhileDirty,
    lostDirty,
    \* Reachability witnesses
    didFaultRead,
    didCowWrite,
    didTransientRetry,
    didPartialDiscard,
    didRevokeDuringCommit,
    didReclaimRefault,
    didRevokeDuringFault,
    didUnmapEnd,
    didUnmapEndCommit

hwVars == <<pte, arenaLive, pageData, diskData>>
trackerVars == <<stateTbl, revoked, trackedArena, trackedPrivate, reclaiming, pinned, inRead>>
opVars == <<faultPc, commitPc, commitSub, commitSnap, pendingDirty, mustBeDurable,
            hadTransientErr, discardPc, reclaimPc, reclaimDidOnce>>
errVars == <<segfault, uaf, confirmedAfterRevoke, reclaimedWhilePinned,
             reclaimedWhileDirty, lostDirty>>
witVars == <<didFaultRead, didCowWrite, didTransientRetry, didPartialDiscard,
             didRevokeDuringCommit, didReclaimRefault, didRevokeDuringFault,
             didUnmapEnd, didUnmapEndCommit>>
vars == <<hwVars, trackerVars, opVars, errVars, witVars>>

AllMapped == \A s \in Sub : stateTbl[s] # 0
\* A page with an in-flight uncommitted write (`commitPc = "copied" /\ commitSub # {}`) is still
\* dirty until its durable write succeeds (callers serialize via `fault_lock`, `StagePinGuard`,
\* or `is_pending_dirty`). Once `commitPc = "written"`, disk already holds the durable bytes.
AnyDirty == (\E s \in Sub : stateTbl[s] = 2) \/ pendingDirty # {} \/ (commitPc = "copied" /\ commitSub # {})
PageBacked == trackedArena \/ trackedPrivate

Init ==
    /\ pte = "none"
    /\ arenaLive = TRUE
    /\ pageData = [s \in Sub |-> 0]
    /\ diskData = [s \in Sub |-> 1]
    /\ stateTbl = [s \in Sub |-> 0]
    /\ revoked = FALSE
    /\ trackedArena = FALSE
    /\ trackedPrivate = FALSE
    /\ reclaiming = FALSE
    /\ pinned = FALSE
    /\ inRead = FALSE
    /\ faultPc = "idle"
    /\ commitPc = "idle"
    /\ commitSub = {}
    /\ commitSnap = [s \in Sub |-> 0]
    /\ pendingDirty = {}
    /\ mustBeDurable = {}
    /\ hadTransientErr = FALSE
    /\ discardPc = "idle"
    /\ reclaimPc = "idle"
    /\ reclaimDidOnce = FALSE
    /\ segfault = FALSE
    /\ uaf = FALSE
    /\ confirmedAfterRevoke = FALSE
    /\ reclaimedWhilePinned = FALSE
    /\ reclaimedWhileDirty = FALSE
    /\ lostDirty = FALSE
    /\ didFaultRead = FALSE
    /\ didCowWrite = FALSE
    /\ didTransientRetry = FALSE
    /\ didPartialDiscard = FALSE
    /\ didRevokeDuringCommit = FALSE
    /\ didReclaimRefault = FALSE
    /\ didRevokeDuringFault = FALSE
    /\ didUnmapEnd = FALSE
    /\ didUnmapEndCommit = FALSE

\* ---------------------------------------------------------------------------
\* Demand fault: begin_fault -> STAGE_MAP -> publish_mapped_pages (or anon zero)
\* ---------------------------------------------------------------------------

BeginFault ==
    /\ faultPc = "idle"
    /\ reclaimPc = "idle"
    /\ ~revoked
    /\ ~AllMapped
    /\ faultPc' = "ipc"
    /\ UNCHANGED <<hwVars, trackerVars, commitPc, commitSub, commitSnap,
                   pendingDirty, mustBeDurable, hadTransientErr, discardPc,
                   reclaimPc, reclaimDidOnce, errVars, witVars>>

\* Daemon delivers STAGE_MAP while the fault IPC is in flight.
StageMap ==
    /\ faultPc = "ipc"
    /\ ~revoked
    /\ arenaLive
    /\ ~trackedPrivate
    /\ ~reclaiming
    /\ ~trackedArena
    /\ pte' = "arena"
    /\ pageData' = diskData
    /\ trackedArena' = TRUE
    /\ UNCHANGED <<arenaLive, diskData, stateTbl, revoked, trackedPrivate,
                   reclaiming, pinned, inRead, opVars, errVars, witVars>>

\* Publish state_table = 1 after demand fault (either arena-backed or anon-zero).
\* When `checkRevokeOnFault` is omitted (board 17073), publication runs outside
\* `stage_lock` without checking `~revoked`, republishing state_table = 1 over PROT_NONE.
FinishFaultPublish ==
    /\ faultPc = "ipc"
    /\ IF ~revoked
       THEN /\ IF PageBacked /\ ~reclaiming
               THEN \* publish_mapped_pages: page already installed by StageMap
                    /\ stateTbl' = [s \in Sub |-> IF stateTbl[s] = 0 THEN 1 ELSE stateTbl[s]]
                    /\ UNCHANGED <<pte, pageData, trackedPrivate, reclaiming>>
               ELSE \* install_anon_zero fallback
                    /\ pte' = "private"
                    /\ pageData' = [s \in Sub |-> 0]
                    /\ trackedPrivate' = TRUE
                    /\ reclaiming' = FALSE
                    /\ stateTbl' = [s \in Sub |-> 1]
            /\ didReclaimRefault' = (didReclaimRefault \/ reclaimDidOnce)
            /\ UNCHANGED <<didRevokeDuringFault>>
       ELSE /\ IF On("checkRevokeOnFault")
               THEN /\ UNCHANGED <<pte, pageData, trackedPrivate, reclaiming, stateTbl>>
               ELSE /\ stateTbl' = [s \in Sub |-> 1]
                    /\ UNCHANGED <<pte, pageData, trackedPrivate, reclaiming>>
            /\ didRevokeDuringFault' = TRUE
            /\ UNCHANGED <<didReclaimRefault>>
    /\ faultPc' = "idle"
    /\ UNCHANGED <<arenaLive, diskData, revoked, trackedArena, pinned, inRead,
                   commitPc, commitSub, commitSnap, pendingDirty, mustBeDurable,
                   hadTransientErr, discardPc, reclaimPc, reclaimDidOnce,
                   errVars, didFaultRead, didCowWrite, didTransientRetry,
                   didPartialDiscard, didRevokeDuringCommit,
                   didUnmapEnd, didUnmapEndCommit>>

\* ---------------------------------------------------------------------------
\* Concurrent host reader (`try_read_mapped_slice`)
\* ---------------------------------------------------------------------------

StartHostRead ==
    /\ ~inRead
    /\ ~revoked
    /\ AllMapped
    /\ inRead' = TRUE
    /\ segfault' = (segfault \/ pte = "none")
    /\ uaf' = (uaf \/ (pte = "arena" /\ ~arenaLive))
    /\ didFaultRead' = (didFaultRead \/ (pte # "none"))
    /\ UNCHANGED <<hwVars, stateTbl, revoked, trackedArena, trackedPrivate,
                   reclaiming, pinned, opVars,
                   confirmedAfterRevoke, reclaimedWhilePinned,
                   reclaimedWhileDirty, lostDirty,
                   didCowWrite, didTransientRetry, didPartialDiscard,
                   didRevokeDuringCommit, didReclaimRefault, didRevokeDuringFault,
                   didUnmapEnd, didUnmapEndCommit>>

EndHostRead ==
    /\ inRead
    /\ inRead' = FALSE
    /\ UNCHANGED <<hwVars, stateTbl, revoked, trackedArena, trackedPrivate,
                   reclaiming, pinned, opVars, errVars, witVars>>

\* ---------------------------------------------------------------------------
\* Stage pinning (`pin_host_page` / `StagePinGuard::drop`)
\* ---------------------------------------------------------------------------

PinPage ==
    /\ ~pinned
    /\ ~revoked
    /\ PageBacked
    /\ ~reclaiming
    /\ pinned' = TRUE
    /\ UNCHANGED <<hwVars, stateTbl, revoked, trackedArena, trackedPrivate,
                   reclaiming, inRead, opVars, errVars, witVars>>

UnpinPage ==
    /\ pinned
    /\ pinned' = FALSE
    /\ UNCHANGED <<hwVars, stateTbl, revoked, trackedArena, trackedPrivate,
                   reclaiming, inRead, opVars, errVars, witVars>>

\* ---------------------------------------------------------------------------
\* Guest write (MAP_PRIVATE COW break on arena page + stateTbl[s] := 2)
\* ---------------------------------------------------------------------------

GuestWrite(s) ==
    /\ ~revoked
    /\ AllMapped
    /\ pte # "none"
    /\ stateTbl[s] # 2
    /\ IF pte = "arena" /\ ~arenaLive
       THEN uaf' = TRUE
       ELSE UNCHANGED uaf
    /\ pte' = "private"
    /\ pageData' = [pageData EXCEPT ![s] = 2]
    /\ stateTbl' = [stateTbl EXCEPT ![s] = 2]
    /\ trackedArena' = FALSE
    /\ trackedPrivate' = TRUE
    /\ mustBeDurable' = mustBeDurable \cup {s}
    /\ didCowWrite' = TRUE
    /\ UNCHANGED <<arenaLive, diskData, revoked, reclaiming, pinned, inRead,
                   faultPc, commitPc, commitSub, commitSnap, pendingDirty,
                   hadTransientErr, discardPc, reclaimPc, reclaimDidOnce,
                   segfault, confirmedAfterRevoke, reclaimedWhilePinned,
                   reclaimedWhileDirty, lostDirty,
                   didFaultRead, didTransientRetry, didPartialDiscard,
                   didRevokeDuringCommit, didReclaimRefault, didRevokeDuringFault,
                   didUnmapEnd, didUnmapEndCommit>>

\* ---------------------------------------------------------------------------
\* Dirty commit (`drain_dirty` + `copy_commit_run` + write + `finish_commit_handoff`)
\* ---------------------------------------------------------------------------

BeginCommit ==
    /\ commitPc = "idle"
    /\ discardPc = "idle"
    /\ LET dirtySet == {s \in Sub : stateTbl[s] = 2} \cup pendingDirty
       IN /\ (dirtySet # {} \/ revoked)
          /\ IF dirtySet = {}
             THEN \* Empty commit (e.g. fsync after revoke swept stateTbl to 0)
                  /\ commitSub' = {}
                  /\ commitSnap' = pageData
                  /\ pendingDirty' = {}
                  /\ commitPc' = "written"
                  /\ UNCHANGED <<stateTbl, segfault, uaf>>
             ELSE \* Non-empty commit: rearm dirty slots 2 -> 1 and copy under stage_lock
                  /\ IF ~revoked /\ (PageBacked \/ AllMapped)
                     THEN /\ stateTbl' = [s \in Sub |-> IF stateTbl[s] = 2 THEN 1 ELSE stateTbl[s]]
                          /\ pendingDirty' = {}
                          /\ commitSub' = dirtySet
                          /\ IF On("copyBeforeIpc")
                             THEN /\ segfault' = (segfault \/ pte = "none")
                                  /\ uaf' = (uaf \/ (pte = "arena" /\ ~arenaLive))
                                  /\ commitSnap' = pageData
                             ELSE /\ UNCHANGED <<segfault, uaf, commitSnap>>
                          /\ commitPc' = "copied"
                     ELSE \* Copy failed closed because window is revoked / unmapped
                          /\ pendingDirty' = dirtySet
                          /\ UNCHANGED <<stateTbl, commitSub, commitSnap, commitPc, segfault, uaf>>
    /\ UNCHANGED <<hwVars, revoked, trackedArena, trackedPrivate, reclaiming,
                   pinned, inRead, faultPc, mustBeDurable, hadTransientErr,
                   discardPc, reclaimPc, reclaimDidOnce, confirmedAfterRevoke,
                   reclaimedWhilePinned, reclaimedWhileDirty, lostDirty, witVars>>

\* Commit storage write succeeds. When `copyBeforeIpc` is omitted (board 17063),
\* reading directly from the live window after releasing locks hits `pte = "none"`.
CommitWriteOk ==
    /\ commitPc = "copied"
    /\ IF On("copyBeforeIpc")
       THEN /\ diskData' = [s \in Sub |-> IF s \in commitSub THEN commitSnap[s] ELSE diskData[s]]
            /\ UNCHANGED <<segfault, uaf>>
       ELSE /\ segfault' = (segfault \/ pte = "none")
            /\ uaf' = (uaf \/ (pte = "arena" /\ ~arenaLive))
            /\ diskData' = [s \in Sub |-> IF s \in commitSub THEN pageData[s] ELSE diskData[s]]
    /\ commitPc' = "written"
    /\ UNCHANGED <<pte, arenaLive, pageData, trackerVars, faultPc, commitSub,
                   commitSnap, pendingDirty, mustBeDurable, hadTransientErr,
                   discardPc, reclaimPc, reclaimDidOnce, confirmedAfterRevoke,
                   reclaimedWhilePinned, reclaimedWhileDirty, lostDirty, witVars>>

\* Commit hits a transient storage write error (e.g. ENOSPC): retain `commitSub` in `pendingDirty`.
CommitWriteTransientErr ==
    /\ commitPc = "copied"
    /\ pendingDirty' = IF On("retainOnError")
                       THEN pendingDirty \cup commitSub
                       ELSE pendingDirty
    /\ hadTransientErr' = TRUE
    /\ commitSub' = {}
    /\ commitPc' = "idle"
    /\ UNCHANGED <<hwVars, trackerVars, faultPc, commitSnap, mustBeDurable,
                   discardPc, reclaimPc, reclaimDidOnce, errVars, witVars>>

\* Complete commit handoff (`finish_commit_handoff`).
FinishCommit ==
    /\ commitPc = "written"
    /\ LET allowEmpty == (~On("checkRevokeOnEmptyCommit") /\ commitSub = {})
           succeeds == ~revoked \/ allowEmpty
       IN IF succeeds
          THEN /\ confirmedAfterRevoke' = (confirmedAfterRevoke \/ revoked)
               /\ lostDirty' = (lostDirty \/
                    (\E s \in mustBeDurable :
                        stateTbl[s] # 2 /\ s \notin pendingDirty /\ diskData[s] # 2))
               /\ trackedPrivate' = IF commitSub # {} /\ (~On("checkBackedOnCommitHandoff") \/ PageBacked \/ AllMapped)
                                    THEN TRUE
                                    ELSE trackedPrivate
               /\ didTransientRetry' = (didTransientRetry \/
                    (hadTransientErr /\ commitSub # {} /\ ~revoked))
               /\ didUnmapEndCommit' = (didUnmapEndCommit \/
                    (didUnmapEnd /\ commitSub # {} /\ ~revoked))
               /\ UNCHANGED <<pendingDirty, didRevokeDuringCommit>>
          ELSE /\ pendingDirty' = pendingDirty \cup commitSub
               /\ didRevokeDuringCommit' = TRUE
               /\ UNCHANGED <<confirmedAfterRevoke, lostDirty, trackedPrivate,
                              didTransientRetry, didUnmapEndCommit>>
    /\ commitSub' = {}
    /\ commitPc' = "idle"
    /\ UNCHANGED <<hwVars, stateTbl, revoked, trackedArena, reclaiming, pinned,
                   inRead, faultPc, commitSnap, mustBeDurable, hadTransientErr,
                   discardPc, reclaimPc, reclaimDidOnce, segfault, uaf,
                   reclaimedWhilePinned, reclaimedWhileDirty,
                   didFaultRead, didCowWrite, didPartialDiscard,
                   didReclaimRefault, didRevokeDuringFault, didUnmapEnd>>

\* ---------------------------------------------------------------------------
\* Partial-host-page discard (`discard_subpage_edge` on sub-page 1)
\* ---------------------------------------------------------------------------

BeginPartialDiscard ==
    /\ discardPc = "idle"
    /\ commitPc = "idle"
    /\ ~revoked
    /\ AllMapped
    /\ discardPc' = "quiesce"
    /\ UNCHANGED <<hwVars, trackerVars, faultPc, commitPc, commitSub, commitSnap,
                   pendingDirty, mustBeDurable, hadTransientErr, reclaimPc,
                   reclaimDidOnce, errVars, witVars>>

FinishPartialDiscard ==
    /\ discardPc = "quiesce"
    /\ IF ~revoked /\ AllMapped
       THEN /\ segfault' = (segfault \/ pte = "none")
            /\ uaf' = (uaf \/ (pte = "arena" /\ ~arenaLive))
            /\ pte' = "private"
            /\ pageData' = [pageData EXCEPT ![1] = 0]
            /\ diskData' = [diskData EXCEPT ![1] = 0]
            /\ trackedArena' = FALSE
            /\ trackedPrivate' = TRUE
            /\ stateTbl' = [stateTbl EXCEPT ![1] = 1]
            /\ pendingDirty' = pendingDirty \ {1}
            /\ mustBeDurable' = mustBeDurable \ {1}
            /\ didPartialDiscard' = (didPartialDiscard \/ (pageData[2] # 0))
       ELSE /\ IF On("atomicPartialDiscard")
               THEN UNCHANGED <<pte, pageData, diskData, trackedArena,
                                trackedPrivate, stateTbl, pendingDirty,
                                mustBeDurable, segfault, uaf, didPartialDiscard>>
               ELSE \* Board 17073: stale write of stateTbl[1] = 1 after revoke!
                    /\ stateTbl' = [stateTbl EXCEPT ![1] = 1]
                    /\ UNCHANGED <<pte, pageData, diskData, trackedArena,
                                   trackedPrivate, pendingDirty, mustBeDurable,
                                   segfault, uaf, didPartialDiscard>>
    /\ discardPc' = "idle"
    /\ UNCHANGED <<arenaLive, revoked, reclaiming, pinned, inRead, faultPc,
                   commitPc, commitSub, commitSnap, hadTransientErr, reclaimPc,
                   reclaimDidOnce, confirmedAfterRevoke, reclaimedWhilePinned,
                   reclaimedWhileDirty, lostDirty,
                   didFaultRead, didCowWrite, didTransientRetry,
                   didRevokeDuringCommit, didReclaimRefault, didRevokeDuringFault,
                   didUnmapEnd, didUnmapEndCommit>>

\* ---------------------------------------------------------------------------
\* Private-page reclaim (`reclaim_private_pages`)
\* ---------------------------------------------------------------------------

BeginReclaim ==
    /\ reclaimPc = "idle"
    /\ faultPc = "idle"
    /\ ~reclaimDidOnce
    /\ ~revoked
    /\ trackedPrivate
    /\ ~reclaiming
    /\ (IF On("skipDirtyAndPinnedReclaim") THEN ~pinned /\ ~AnyDirty ELSE TRUE)
    /\ reclaiming' = TRUE
    /\ stateTbl' = [s \in Sub |-> 0]
    /\ reclaimPc' = "quiesce"
    /\ UNCHANGED <<hwVars, revoked, trackedArena, trackedPrivate, pinned, inRead,
                   faultPc, commitPc, commitSub, commitSnap, pendingDirty,
                   mustBeDurable, hadTransientErr, discardPc, reclaimDidOnce,
                   errVars, witVars>>

\* Transient unmap error rolls back reclaim cleanly, restoring clean state_table.
AbortReclaim ==
    /\ reclaimPc = "quiesce"
    /\ IF reclaiming /\ trackedPrivate /\ ~revoked
       THEN stateTbl' = [s \in Sub |-> IF stateTbl[s] = 0 THEN 1 ELSE stateTbl[s]]
       ELSE UNCHANGED stateTbl
    /\ reclaiming' = FALSE
    /\ reclaimPc' = "idle"
    /\ UNCHANGED <<hwVars, revoked, trackedArena, trackedPrivate, pinned, inRead,
                   faultPc, commitPc, commitSub, commitSnap, pendingDirty,
                   mustBeDurable, hadTransientErr, discardPc, reclaimDidOnce,
                   errVars, witVars>>

FinishReclaim ==
    /\ reclaimPc = "quiesce"
    /\ (IF On("readGuardOnProtNone") THEN ~inRead ELSE TRUE)
    /\ IF ~revoked /\ reclaiming
       THEN IF On("skipDirtyAndPinnedReclaim") /\ (pinned \/ AnyDirty)
            THEN \* Became pinned or dirty during quiesce: abort eviction and keep page mapped
                 /\ stateTbl' = [s \in Sub |-> IF stateTbl[s] = 0 THEN 1 ELSE stateTbl[s]]
                 /\ UNCHANGED <<pte, pageData, trackedArena, trackedPrivate,
                                reclaimDidOnce, segfault, reclaimedWhilePinned,
                                reclaimedWhileDirty>>
            ELSE /\ segfault' = (segfault \/ inRead)
                 /\ reclaimedWhilePinned' = (reclaimedWhilePinned \/ pinned)
                 /\ reclaimedWhileDirty' = (reclaimedWhileDirty \/ AnyDirty)
                 /\ pte' = "none"
                 /\ pageData' = [s \in Sub |-> 0]
                 /\ trackedArena' = FALSE
                 /\ trackedPrivate' = FALSE
                 /\ stateTbl' = [s \in Sub |-> 0]
                 /\ reclaimDidOnce' = TRUE
       ELSE UNCHANGED <<pte, pageData, trackedArena, trackedPrivate, stateTbl,
                        reclaimDidOnce, segfault, reclaimedWhilePinned,
                        reclaimedWhileDirty>>
    /\ reclaiming' = FALSE
    /\ reclaimPc' = "idle"
    /\ UNCHANGED <<arenaLive, diskData, revoked, pinned, inRead, faultPc,
                   commitPc, commitSub, commitSnap, pendingDirty, mustBeDurable,
                   hadTransientErr, discardPc, uaf, confirmedAfterRevoke,
                   lostDirty, witVars>>

\* ---------------------------------------------------------------------------
\* Daemon stage callbacks: STAGE_UNMAP(Keep) + arena recycle, and RevokeAll
\* ---------------------------------------------------------------------------

StageUnmapKeep ==
    /\ ~revoked
    /\ trackedArena
    /\ arenaLive
    /\ IF On("cowBreakBeforeUnmap")
       THEN /\ pte' = "private"
            /\ trackedArena' = FALSE
            /\ trackedPrivate' = TRUE
            /\ arenaLive' = FALSE
            /\ uaf' = uaf
            /\ didCowWrite' = TRUE
       ELSE \* Omitting COW break before daemon recycles arena slab -> UAF!
            /\ arenaLive' = FALSE
            /\ uaf' = (uaf \/ pte = "arena")
            /\ UNCHANGED <<pte, trackedArena, trackedPrivate, didCowWrite>>
    /\ UNCHANGED <<pageData, diskData, stateTbl, revoked, reclaiming, pinned,
                   inRead, opVars, segfault, confirmedAfterRevoke,
                   reclaimedWhilePinned, reclaimedWhileDirty, lostDirty,
                   didFaultRead, didTransientRetry, didPartialDiscard,
                   didRevokeDuringCommit, didReclaimRefault, didRevokeDuringFault,
                   didUnmapEnd, didUnmapEndCommit>>

\* STAGE_UNMAP(Private::End): breaks COW in place (keeping RAM mapped and stateTbl non-zero)
\* while clearing both `trackedArena` and `trackedPrivate` so a future `STAGE_MAP` may replace it.
StageUnmapEnd ==
    /\ ~revoked
    /\ (trackedArena \/ trackedPrivate)
    /\ IF trackedArena
       THEN IF On("cowBreakBeforeUnmap")
            THEN /\ pte' = "private"
                 /\ arenaLive' = FALSE
                 /\ uaf' = uaf
            ELSE /\ arenaLive' = FALSE
                 /\ uaf' = (uaf \/ pte = "arena")
                 /\ UNCHANGED pte
       ELSE UNCHANGED <<pte, arenaLive, uaf>>
    /\ trackedArena' = FALSE
    /\ trackedPrivate' = FALSE
    /\ didUnmapEnd' = TRUE
    /\ UNCHANGED <<pageData, diskData, stateTbl, revoked, reclaiming, pinned,
                   inRead, opVars, segfault, confirmedAfterRevoke,
                   reclaimedWhilePinned, reclaimedWhileDirty, lostDirty,
                   didFaultRead, didCowWrite, didTransientRetry,
                   didPartialDiscard, didRevokeDuringCommit,
                   didReclaimRefault, didRevokeDuringFault, didUnmapEndCommit>>

\* STAGE_REMAP(Private::End, Anew::Map): atomically unmaps then installs a fresh arena mapping
\* under `stage_lock` (skipped if reclaiming; daemon only sends Private::End remap for clean/
\* guest-initiated ranges, never clobbering uncommitted dirty guest pages).
StageRemap ==
    /\ ~revoked
    /\ ~reclaiming
    /\ ~AnyDirty
    /\ arenaLive
    /\ (trackedArena \/ trackedPrivate)
    /\ pte' = "arena"
    /\ pageData' = diskData
    /\ trackedArena' = TRUE
    /\ trackedPrivate' = FALSE
    /\ UNCHANGED <<arenaLive, diskData, stateTbl, revoked, reclaiming, pinned,
                   inRead, opVars, errVars, witVars>>

\* Full-host-page discard (`discard_full_pages`): transitions the whole host page to PROT_NONE
\* under `stage_lock` + `read_guard.write()` and drops dirty/pending state for the discarded page.
FullDiscard ==
    /\ ~revoked
    /\ commitPc = "idle"
    /\ discardPc = "idle"
    /\ (PageBacked \/ AllMapped)
    /\ (IF On("readGuardOnProtNone") THEN ~inRead ELSE TRUE)
    /\ segfault' = (segfault \/ inRead)
    /\ pte' = "none"
    /\ pageData' = [s \in Sub |-> 0]
    /\ diskData' = [s \in Sub |-> 0]
    /\ stateTbl' = [s \in Sub |-> 0]
    /\ trackedArena' = FALSE
    /\ trackedPrivate' = FALSE
    /\ reclaiming' = FALSE
    /\ pendingDirty' = {}
    /\ mustBeDurable' = {}
    /\ UNCHANGED <<arenaLive, revoked, pinned, inRead, faultPc, commitPc,
                   commitSub, commitSnap, hadTransientErr, discardPc,
                   reclaimPc, reclaimDidOnce, uaf, confirmedAfterRevoke,
                   reclaimedWhilePinned, reclaimedWhileDirty, lostDirty, witVars>>

RevokeAll ==
    /\ ~revoked
    /\ (IF On("readGuardOnProtNone") THEN ~inRead ELSE TRUE)
    /\ revoked' = TRUE
    /\ segfault' = (segfault \/ inRead)
    /\ stateTbl' = IF On("clearStateOnRevoke") THEN [s \in Sub |-> 0] ELSE stateTbl
    /\ pte' = "none"
    /\ trackedArena' = FALSE
    /\ trackedPrivate' = FALSE
    /\ reclaiming' = FALSE
    /\ pinned' = FALSE
    /\ arenaLive' = FALSE
    /\ uaf' = (uaf \/ (~trackedArena /\ pte = "arena"))
    /\ UNCHANGED <<pageData, diskData, inRead, opVars,
                   confirmedAfterRevoke, reclaimedWhilePinned,
                   reclaimedWhileDirty, lostDirty, witVars>>

Next ==
    \/ BeginFault
    \/ StageMap
    \/ FinishFaultPublish
    \/ StartHostRead
    \/ EndHostRead
    \/ PinPage
    \/ UnpinPage
    \/ \E s \in Sub : GuestWrite(s)
    \/ BeginCommit
    \/ CommitWriteOk
    \/ CommitWriteTransientErr
    \/ FinishCommit
    \/ BeginPartialDiscard
    \/ FinishPartialDiscard
    \/ BeginReclaim
    \/ AbortReclaim
    \/ FinishReclaim
    \/ StageUnmapKeep
    \/ StageUnmapEnd
    \/ StageRemap
    \/ FullDiscard
    \/ RevokeAll

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety invariants (checked in DaxRevocation.cfg)
\* ---------------------------------------------------------------------------

NoSegfault == ~segfault
NoUseAfterRevoke == ~uaf
NoProtNoneVisible == (pte = "none") => (\A s \in Sub : stateTbl[s] = 0)
RevokedStaysClean == revoked => (\A s \in Sub : stateTbl[s] = 0)
RevokedNeverConfirmsCommit == ~confirmedAfterRevoke
ReclaimSafety == ~reclaimedWhilePinned /\ ~reclaimedWhileDirty
DurableAfterCommit == ~lostDirty

\* ---------------------------------------------------------------------------
\* Reachability witnesses (negated in mutations/Reaches*.cfg)
\* ---------------------------------------------------------------------------

NoFaultRead == ~didFaultRead
NoCowWrite == ~didCowWrite
NoTransientRetry == ~didTransientRetry
NoPartialDiscard == ~didPartialDiscard
NoRevokeDuringCommit == ~didRevokeDuringCommit
NoReclaimRefault == ~didReclaimRefault
NoRevokeDuringFault == ~didRevokeDuringFault
NoUnmapEndCommit == ~didUnmapEndCommit
===========================================================================
