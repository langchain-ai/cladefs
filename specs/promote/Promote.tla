----------------------------- MODULE Promote -----------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                  *)
(* Use of this source code is governed by a BSD-style license that can be *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Promoting an ephemeral disk cell into its home bucket (board 14975):    *)
(* an ephemeral fork of a bucket version (which may already have been      *)
(* dropped from the parent's head) transitions to a bucket-backed cell     *)
(* with a regular clone reference while surviving collector passes, host   *)
(* crashes, disk losses, and concurrent decommissioning.                   *)
(*                                                                         *)
(* Rules (each with a mutation in specs/promote/mutations/ that fails):    *)
(* - cloneRefBeforeRetireEphemeral: write the clone reference before       *)
(*   retiring the ephemeral reference (NoCloneRefBeforeRetireEphemeral).   *)
(* - decommBarrier: re-check the incarnation tombstone after writing the   *)
(*   clone reference (NoDecommBarrier).                                    *)
(* - uploadBeforeFlip: swap the bucket head with all local commits before  *)
(*   flipping the local cell directory to bucket-backed                    *)
(*   (NoUploadBeforeFlip).                                                 *)
(* - markerBeforeUpload: durably write PROMOTING_MARKER (blocking new      *)
(*   guest opens/commits) before swapping the bucket head, so a crash      *)
(*   between bucket swap and local flip cannot lose post-crash commits     *)
(*   when retry sees AlreadyUploaded (NoMarkerBeforeUpload).               *)
(* - retireOnlyAfterFlip: daemon startup retires the ephemeral reference   *)
(*   only once the local cell directory is no longer ephemeral             *)
(*   (NoRetireOnlyAfterFlip).                                              *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    MaxCommits,     \* maximum commits before promotion
    MaxCrashes,     \* maximum daemon crashes
    MaxLosses,      \* maximum disk losses
    MaxPasses,      \* maximum collector passes
    Rules           \* rules enabled (all, except in mutations)

AllRules == {"cloneRefBeforeRetireEphemeral", "decommBarrier",
             "uploadBeforeFlip", "markerBeforeUpload", "retireOnlyAfterFlip",
             "incarnationMatch", "transferHeadOnMigrate", "abandonPrefixes"}

ASSUME Rules \subseteq AllRules

LocalStates == {"ephemeral", "head_created", "ref_written", "committing", "uploaded", "bucket", "lost"}
HeadStates  == {"none", "ready", "uploaded", "deleted"}

VARIABLES
    named,      \* parent head still names the forked version
    data,       \* parent version's data is whole in the bucket
    eref,       \* ephemeral reference exists in the parent's bucket (for current inc)
    eref_inc,   \* incarnation named by the ephemeral reference (0 if none)
    cref,       \* regular clone reference exists in the bucket
    decomm,     \* set of decommissioned incarnations
    inc,        \* host's current incarnation (starts at 1)
    phase,      \* host daemon: "serving", "down", "starting"
    lst,        \* local state of the cell on host
    llog,       \* commits committed locally on the ephemeral cell
    told,       \* commits told Local to the guest
    head,       \* bucket Head state of the promoted cell
    head_inc,   \* Record.promoting incarnation (0 when None; board 15005)
    hlog,       \* commits acknowledged in the bucket Head
    gphase,     \* collector pass over parent: "idle", "read", "listed"
    gnamed,     \* parent head named version when pass read it
    grefs,      \* any reference (ephemeral or clone) existed when pass listed
    passes, crashes, losses, migrations, transferred

vars == <<named, data, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
          head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
          migrations, transferred>>

On(r) == r \in Rules

TypeOK ==
    /\ named \in BOOLEAN /\ data \in BOOLEAN
    /\ eref \in BOOLEAN /\ cref \in BOOLEAN
    /\ transferred \in BOOLEAN
    /\ phase \in {"serving", "down", "starting"}
    /\ lst \in LocalStates
    /\ head \in HeadStates
    /\ gphase \in {"idle", "read", "listed"}

Init ==
    \* Start right after an ephemeral fork succeeded on host incarnation 1.
    /\ named = TRUE /\ data = TRUE
    /\ eref = TRUE /\ eref_inc = 1
    /\ cref = FALSE
    /\ decomm = {}
    /\ inc = 1
    /\ phase = "serving"
    /\ lst = "ephemeral"
    /\ llog = 0 /\ told = 0
    /\ head = "none" /\ head_inc = 0 /\ hlog = 0
    /\ gphase = "idle" /\ gnamed = TRUE /\ grefs = FALSE
    /\ passes = 0 /\ crashes = 0 /\ losses = 0 /\ migrations = 0 /\ transferred = FALSE

\* ---- Parent version drop and GC ----

Drop ==
    /\ named
    /\ named' = FALSE
    /\ UNCHANGED <<data, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

GcRead ==
    /\ gphase = "idle" /\ passes < MaxPasses /\ data
    /\ gphase' = "read" /\ gnamed' = named /\ passes' = passes + 1
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, grefs, crashes, losses, migrations, transferred>>

GcList ==
    /\ gphase = "read"
    /\ gphase' = "listed"
    /\ grefs' = (eref \/ cref)
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gnamed, passes, crashes, losses, migrations, transferred>>

GcDelete ==
    /\ gphase = "listed"
    /\ data' = (data /\ (gnamed \/ grefs))
    /\ gphase' = "idle"
    /\ UNCHANGED <<named, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

\* ---- Guest commits while ephemeral ----

Commit ==
    /\ phase = "serving" /\ lst = "ephemeral" /\ llog < MaxCommits
    /\ llog' = llog + 1
    /\ told' = told + 1
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, lst,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

\* ---- Promotion steps ----

\* Step 1: check not decommissioned, create/update Head (promoting = Some(inc)).
PromoteHead ==
    /\ phase = "serving" /\ lst \in {"ephemeral", "committing"}
    /\ inc \notin decomm
    /\ head \in {"none", "ready"}
    /\ head' = "ready"
    /\ head_inc' = inc
    /\ lst' = "head_created"
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, llog, told,
                   hlog, gphase, gnamed, grefs, passes, crashes, losses, migrations, transferred>>

\* Step 2: write regular clone ref, then Dekker re-check of decommissioned tombstone.
PromoteRef ==
    /\ phase = "serving" /\ lst = "head_created"
    /\ cref' = TRUE
    /\ IF On("decommBarrier") /\ inc \in decomm
       THEN \* Detected concurrent decommission: abort and roll back.
            /\ head' = IF head = "ready" /\ head_inc = inc THEN "deleted" ELSE head
            /\ head_inc' = IF head = "ready" /\ head_inc = inc THEN 0 ELSE head_inc
            /\ lst' = "lost"
       ELSE
            /\ head' = head
            /\ head_inc' = head_inc
            /\ lst' = "ref_written"
    /\ UNCHANGED <<named, data, eref, eref_inc, decomm, inc, phase, llog, told,
                   hlog, gphase, gnamed, grefs, passes, crashes, losses, migrations, transferred>>

\* Step 2b: durably mark PROMOTING_MARKER on disk before swapping Head so no VM can reopen.
PromoteMark ==
    /\ phase = "serving" /\ lst = "ref_written"
    /\ lst' = "committing"
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

\* Step 3: upload live extents & checkpoint and swap Head atomically (clearing promoting = None).
PromoteUpload ==
    /\ phase = "serving"
    /\ head = "ready" /\ head_inc = inc
    /\ IF On("markerBeforeUpload")
       THEN lst = "committing"
       ELSE lst \in {"ref_written", "committing"}
    /\ head' = "uploaded"
    /\ head_inc' = 0
    /\ hlog' = llog
    /\ lst' = "uploaded"
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, llog, told,
                   gphase, gnamed, grefs, passes, crashes, losses, migrations, transferred>>

\* Step 4: flip local cell directory from ephemeral to bucket-backed (or finish after a crash
\* where the bucket Head is already uploaded, i.e., `Promoted::AlreadyUploaded`).
PromoteFlip ==
    /\ phase = "serving"
    /\ IF On("uploadBeforeFlip")
       THEN lst = "uploaded" \/ (lst \in {"ephemeral", "committing"} /\ head = "uploaded")
       ELSE lst \in {"ref_written", "committing", "uploaded"} \/ (lst \in {"ephemeral", "committing"} /\ head = "uploaded")
    /\ lst' = "bucket"
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

\* Step 5: retire ephemeral reference once local directory is bucket-backed.
PromoteRetireEphemeral ==
    /\ phase = "serving" /\ eref
    /\ IF On("cloneRefBeforeRetireEphemeral")
       THEN lst = "bucket"
       ELSE lst \in {"ephemeral", "head_created", "bucket"}
    /\ eref' = FALSE /\ eref_inc' = 0
    /\ UNCHANGED <<named, data, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

\* ---- Crashes, restarts, disk loss, and decommission ----

Crash ==
    /\ phase = "serving" /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ phase' = "down"
    \* Durable markers survive crashes: PROMOTING_MARKER ("committing") and flipped "bucket" stay;
    \* if markerBeforeUpload was enabled, "uploaded" already wrote PROMOTING_MARKER so it recovers
    \* as "committing" (blocking new guest commits); if disabled, it falls back to "ephemeral".
    /\ lst' = IF lst \in {"bucket", "lost", "committing"} THEN lst
              ELSE IF lst = "uploaded" /\ On("markerBeforeUpload") THEN "committing"
              ELSE "ephemeral"
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, losses,
                   migrations, transferred>>

Start ==
    /\ phase = "down"
    \* Startup refuses to serve if its own incarnation was decommissioned while holding ephemeral cells.
    /\ ~(inc \in decomm /\ lst \in {"ephemeral", "committing"})
    /\ phase' = "starting"
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, lst, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

Retire ==
    /\ phase = "starting"
    /\ IF eref /\ eref_inc = inc /\ (~On("retireOnlyAfterFlip") \/ lst \in {"bucket", "lost"})
       THEN eref' = FALSE /\ eref_inc' = 0
       ELSE eref' = eref /\ eref_inc' = eref_inc
    /\ phase' = "serving"
    /\ UNCHANGED <<named, data, cref, decomm, inc, lst, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

\* Disk lost: host loses local files and returns in a new incarnation.
LoseDisk ==
    /\ losses < MaxLosses
    /\ losses' = losses + 1
    /\ inc' = inc + 1
    /\ phase' = "down"
    /\ lst' = "lost"
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes,
                   migrations, transferred>>

\* Live-migrate an ephemeral cell (before cutover) to a new host incarnation, transferring its
\* ephemeral reference AND any staged bucket Head (`transferHeadOnMigrate`, board 15127 #1272)
\* to the new incarnation before the source can be decommissioned.
MigrateHost ==
    /\ phase = "serving" /\ migrations < 1
    /\ lst \in {"ephemeral", "head_created", "ref_written"}
    /\ inc \notin decomm
    /\ migrations' = migrations + 1
    /\ inc' = inc + 1
    /\ eref_inc' = IF eref THEN inc + 1 ELSE 0
    /\ head_inc' = IF head = "ready" /\ On("transferHeadOnMigrate") THEN inc + 1 ELSE head_inc
    /\ transferred' = (transferred \/ (head = "ready" /\ head_inc' = inc + 1))
    /\ lst' = "ephemeral"
    /\ UNCHANGED <<named, data, eref, cref, decomm, phase, llog, told,
                   head, hlog, gphase, gnamed, grefs, passes, crashes, losses>>

\* Decommission an incarnation: writes tombstone.
\* In the real system, an operator may even mistakenly decommission a live host; the host must
\* detect the tombstone via decommBarrier before completing promotion.
DecommissionWriteTombstone ==
    /\ \E k \in 1..inc :
        /\ k \notin decomm
        /\ (k < inc \/ lst = "head_created") \* allow racing with in-flight promotion too
        /\ decomm' = decomm \cup {k}
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

\* Either `decommission` or parent GC can retire a decommissioned incarnation's ephemeral ref + index
\* independently of child GC (board 15005, review 236 finding 1218).
DecommissionOrGcRetireEphemeral ==
    /\ eref /\ eref_inc \in decomm
    /\ eref' = FALSE /\ eref_inc' = 0
    /\ UNCHANGED <<named, data, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations, transferred>>

\* Child GC independently checks `head.promoting == Some(head_inc)` against the decommissioned
\* tombstone (works for both forks after parent GC deleted the index AND standalone cells, without
\* affecting any live head owned by another incarnation; board 15005, review 236 findings 1217-1219).
ChildGcAbandonPromotion ==
    /\ head = "ready"
    /\ IF On("incarnationMatch") THEN head_inc \in decomm ELSE decomm # {}
    /\ head' = "deleted"
    /\ head_inc' = 0
    /\ cref' = FALSE
    /\ UNCHANGED <<named, data, eref, eref_inc, decomm, inc, phase, lst, llog, told,
                   hlog, gphase, gnamed, grefs, passes, crashes, losses, migrations, transferred>>

Next ==
    \/ Drop \/ GcRead \/ GcList \/ GcDelete
    \/ Commit
    \/ PromoteHead \/ PromoteRef \/ PromoteMark \/ PromoteUpload \/ PromoteFlip \/ PromoteRetireEphemeral
    \/ Crash \/ Start \/ Retire \/ LoseDisk \/ MigrateHost
    \/ DecommissionWriteTombstone \/ DecommissionOrGcRetireEphemeral \/ ChildGcAbandonPromotion

Spec == Init /\ [][Next]_vars

\* ---- Invariants ----

\* Any live non-decommissioned ephemeral cell or promoted bucket cell always has parent data whole.
NothingNeededGone ==
    /\ (lst \in {"ephemeral", "ref_written", "committing", "uploaded"} /\ inc \notin decomm) => data
    /\ (lst = "bucket" \/ head = "uploaded") => data

\* Once flipped to bucket-backed, the bucket head holds every commit told Local to the guest.
PromotedLosesNothing ==
    (lst = "bucket") => (head = "uploaded" /\ hlog >= told)

\* A live non-decommissioned host holding an ephemeral or promoting cell never has its staged head
\* deleted by decommissioning another incarnation (review 236 #1217, review 241 #1255, review 243 #1272).
LivePromotionNotDeleted ==
    (lst \in {"ephemeral", "head_created", "ref_written", "committing"} /\ inc \notin decomm) => head # "deleted"

\* Reachability checks (violated in ReachesPromotedAfterDrop / ReachesTransferAndDecomm mutations).
NoPromotedAfterDrop == ~(lst = "bucket" /\ ~named /\ ~eref /\ data)
NoTransferredReadyAfterDecomm ==
    ~(transferred /\ head = "ready" /\ head_inc = 2 /\ 1 \in decomm /\ lst = "ephemeral")

\* ---- Paged-listing handoff projection for collector::abandon (board 18894, review 1467 #6291) ----
\* Models a forked ephemeral cell whose old host (incarnation 1) staged both `head` (`promoting = 1`)
\* and its ordinary clone reference (`cref = TRUE`) before being decommissioned:
\*   - Branch A (live migration): the cell lives on incarnation 2 (`eref = TRUE`) and migrates to
\*     incarnation 3 (`gnamed = TRUE`, written behind page 1's cursor before retiring `eref` ahead
\*     of page 2's cursor).
\*   - Branch B (dead host): incarnation 1 crashed with no live migration (`lst = "lost"`,
\*     `eref = FALSE`, `gnamed = FALSE`, `cref = TRUE`).
\* With `abandonPrefixes`, `list_origin_single_page` either reads `<parent>/refs/<at>/` in one
\* atomic non-truncated page (seeing `eref \/ gnamed` while ignoring `cref`, so Branch B still
\* abandons `head` and retires `cref`!) or fails closed (`grefs' = TRUE`) when the page is
\* truncated. Without `abandonPrefixes`, a two-page flat scan splits across `gnamed` and `eref`,
\* misses both keys on Branch A, and deletes the live cell's staged head (`LivePromotionNotDeleted`).
AbandonHandoffInit ==
    /\ named = FALSE /\ data = TRUE
    /\ cref = TRUE
    /\ decomm = {1}
    /\ phase = "serving"
    /\ llog = 0 /\ told = 0
    /\ head = "ready" /\ head_inc = 1 /\ hlog = 0
    /\ gphase = "idle" /\ gnamed = FALSE /\ grefs = FALSE
    /\ passes = 0 /\ crashes = 0 /\ losses = 0 /\ migrations = 0 /\ transferred = FALSE
    /\ ( \/ (lst = "ephemeral" /\ eref = TRUE /\ eref_inc = 2 /\ inc = 2)
         \/ (lst = "lost" /\ eref = FALSE /\ eref_inc = 0 /\ inc = 1) )

AbandonMigrateWriteTarget ==
    /\ lst = "ephemeral" /\ eref /\ ~gnamed /\ migrations = 0
    /\ gnamed' = TRUE
    /\ migrations' = 1
    /\ transferred' = (gphase = "read")
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gphase, grefs, passes, crashes, losses>>

AbandonMigrateRetireSource ==
    /\ lst = "ephemeral" /\ eref /\ gnamed
    /\ eref' = FALSE
    /\ inc' = 3
    /\ eref_inc' = 3
    /\ transferred' = (transferred /\ gphase = "read")
    /\ UNCHANGED <<named, data, cref, decomm, phase, lst, llog, told,
                   head, head_inc, hlog, gphase, gnamed, grefs, passes, crashes, losses,
                   migrations>>

\* Single non-truncated page of `<parent>/refs/<at>/`: atomically observes live ephemeral refs
\* (`eref \/ gnamed`) without being blocked by the staged clone reference `cref`.
AbandonScanSinglePage ==
    /\ On("abandonPrefixes")
    /\ gphase = "idle" /\ passes < MaxPasses
    /\ gphase' = "listed"
    /\ passes' = passes + 1
    /\ grefs' = (eref \/ gnamed)
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gnamed, crashes, losses, migrations, transferred>>

\* Multi-page / truncated scan: with `abandonPrefixes`, page 1 detects truncation and fails closed
\* (`grefs' = TRUE`); without `abandonPrefixes`, a two-page flat scan splits between `gnamed`
\* (behind cursor) and `eref` (ahead of cursor).
AbandonScanPage1 ==
    /\ gphase = "idle" /\ passes < MaxPasses
    /\ gphase' = "read"
    /\ passes' = passes + 1
    /\ grefs' = IF On("abandonPrefixes") THEN TRUE ELSE gnamed
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gnamed, crashes, losses, migrations, transferred>>

AbandonScanPage2 ==
    /\ gphase = "read"
    /\ gphase' = "listed"
    /\ grefs' = (grefs \/ (IF On("abandonPrefixes") THEN TRUE ELSE eref))
    /\ UNCHANGED <<named, data, eref, eref_inc, cref, decomm, inc, phase, lst, llog, told,
                   head, head_inc, hlog, gnamed, passes, crashes, losses, migrations, transferred>>

AbandonDecide ==
    /\ gphase = "listed"
    /\ head' = IF ~grefs THEN "deleted" ELSE head
    /\ head_inc' = IF ~grefs THEN 0 ELSE head_inc
    /\ cref' = IF ~grefs THEN FALSE ELSE cref
    /\ gphase' = "idle"
    /\ UNCHANGED <<named, data, eref, eref_inc, decomm, inc, phase, lst, llog, told,
                   hlog, gnamed, grefs, passes, crashes, losses, migrations, transferred>>

AbandonHandoffNext ==
    \/ AbandonMigrateWriteTarget
    \/ AbandonMigrateRetireSource
    \/ AbandonScanSinglePage
    \/ AbandonScanPage1
    \/ AbandonScanPage2
    \/ AbandonDecide

AbandonHandoffSpec == AbandonHandoffInit /\ [][AbandonHandoffNext]_vars

NoPagedAbandonHandoff ==
    ~(transferred /\ ~eref /\ gnamed /\ cref /\ head = "ready" /\ gphase = "idle" /\ passes > 0)

NoDeadStagedAbandon ==
    ~(lst = "lost" /\ head = "deleted" /\ ~cref /\ gphase = "idle" /\ passes > 0)
=============================================================================
