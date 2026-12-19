--------------------------- MODULE ReaderPins ------------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                  *)
(* Use of this source code is governed by a BSD-style license that can be *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Expiring per-reader GC pins (`<C>refs/<at>/reader-pins/<run>`,          *)
(* storage ratchet v8 / bucket layout v41, board 16957) for placement-free *)
(* read-only opens of a cell's latest uploaded bucket state:               *)
(*                                                                         *)
(* - Two cells: `parent` (root cell, starting at segment 1) and `child`    *)
(*   (a fork of `(parent, 1)` starting with `end = 0`, holding a reference *)
(*   under `parent`'s `refs/1/`).                                          *)
(* - A writer can acknowledge segments by GET, then checkpoint later.      *)
(*   (without rewriting the taking record, layout 39+) or delete the cell. *)
(* - Readers open a cell strictly read-only via:                           *)
(*     1. `states::read_trusted` + `recover_under_from`                    *)
(*     2. `ReaderPin::acquire` on `(cell, end)` when `end > 0`, or on      *)
(*        `(parent, 1)` when opening an `end == 0` fork                    *)
(*     3. Post-pin `states::read_trusted` verifying head + EpochState      *)
(*        unchanged (releasing the pin and retrying if moved)              *)
(*   While open, a reader periodically refreshes its pin (`PutMode::Update`) *)
(*   or crashes; if a refresh observes `Changed` (pin reaped after         *)
(*   outage > PIN_STALE), the reader halts (`ESTALE`).                     *)
(* - A 2-phase collector pass runs `first_listing` (checking the skip      *)
(*   digest and `has_stale_reader_pins`), reads the trusted head, re-lists *)
(*   `refs/` (re-checking stale pins so mid-pass refreshes are never       *)
(*   reaped), reaps stale pins, deletes superseded segments, and retires   *)
(*   `child`'s reference under `parent` once `child` is dead.              *)
(*                                                                         *)
(* Rules (each with a failing mutation in specs/reader-pins/mutations/):   *)
(* - walkDeleted: resolve fresh pins past a deleted cell's state end.      *)
(* - postPinStateCheck: post-pin check verifies EpochState (`state_end`),  *)
(*   not just the taking record version (review 1004 #5601).               *)
(* - endZeroOriginPin: opening an `end == 0` fork acquires a ReaderPin on  *)
(*   `(origin.parent, origin.at)` (review 1004 #5602).                     *)
(* - relistStalePins: collector re-lists `refs/<at>/` after reading head   *)
(*   so a pin that refreshed after `first_listing` is not judged stale     *)
(*   from cached `first_listing` metadata.                                 *)
(* - haltOnReap: a reader whose refresh sees `Changed` halts (`ESTALE`).   *)
(* - staleBreaksSkip: `has_stale_reader_pins` breaks `Looked::Unchanged`   *)
(*   even though pin refresh omits `modified`/`version` from the digest.   *)
(* - readerDeadline: the reader tracks its own last confirmed write time   *)
(*   and halts (`ESTALE`) without sending a late refresh once its local    *)
(*   lease expires, preventing resurrection of a pin the collector has     *)
(*   already decided to reap (review 1006 #5606 / #5607).                  *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Readers,        \* e.g. {1} or {r1, r2}
    MaxSeg,         \* e.g. 2 (parent starts at 1, can advance to 2; child starts at 0)
    MaxTime,        \* e.g. 2 (PinStale = 2: modified + 2 <= clock means stale)
    MaxRuns,        \* e.g. 2 (distinct random pin run IDs)
    DecoupleState,  \* BOOLEAN: TRUE decouples WriterCommit (acknowledge_by_get) from PublishState
    Rules           \* subset of AllRules

AllRules == {
    "postPinStateCheck",
    "endZeroOriginPin",
    "relistStalePins",
    "haltOnReap",
    "staleBreaksSkip",
    "readerDeadline",
    "walkDeleted"
}

ASSUME Rules \subseteq AllRules

Cells == {"parent", "child"}
PinStale == 2
NoCell == "none"

On(r) == r \in Rules

ReaderPerms == Permutations(Readers)

VARIABLES
    \* Bucket state per cell ("parent" / "child")
    head_ver,       \* [Cells -> 1..2]: taking record version (bumped on delete, NOT EpochState)
    end,            \* [Cells -> 0..MaxSeg]: newest segment number (0 = none)
    state_end,      \* [Cells -> 0..MaxSeg]: last segment published by EpochState, checkpointed here
    deleted,        \* [Cells -> BOOLEAN]: taking record marked deleted
    segs,           \* [Cells -> SUBSET (1..MaxSeg)]: segment objects currently in bucket
    child_ref,      \* BOOLEAN: whether child's fork reference exists under parent/refs/1/

    \* Expiring reader pins in bucket: set of records
    \* [run |-> 1..MaxRuns, cell |-> Cells, at |-> 1..MaxSeg, modified |-> 0..MaxTime, ver |-> 1..3]
    pins,
    next_run,       \* 1..(MaxRuns + 1)

    \* Bucket clock
    clock,          \* 0..MaxTime

    \* Reader state machines (per r \in Readers)
    \* pc: "idle" | "recovered" | "pinned" | "open" | "halted" | "crashed"
    r_pc,
    r_cell,         \* [Readers -> Cells \cup {NoCell}]
    r_head_ver,     \* [Readers -> 0..2]
    r_state_end,    \* [Readers -> 0..MaxSeg]
    r_end,          \* [Readers -> 0..MaxSeg]
    r_need_cell,    \* [Readers -> Cells \cup {NoCell}]: cell holding needed segment
    r_need_seg,     \* [Readers -> 0..MaxSeg]: segment needed by snapshot (0 = none)
    r_pin_run,      \* [Readers -> 0..MaxRuns]: 0 if no pin acquired
    r_pin_ver,      \* [Readers -> 0..3]: expected version for conditional refresh
    r_last_refresh, \* [Readers -> 0..MaxTime]: reader's local last-confirmed pin write time
    r_saw_reaped,   \* [Readers -> BOOLEAN]: refresh observed pin missing
    r_refreshed,    \* [Readers -> BOOLEAN]: witness for reachability

    \* Collector pass state (one pass at a time over some cell)
    \* gc_pc: "idle" | "read_head" | "relist_refs" | "apply"
    gc_pc,
    gc_cell,        \* Cells \cup {NoCell}
    gc_state_end,        \* 0..MaxSeg
    gc_deleted,     \* BOOLEAN
    gc_first_pins,  \* set of [run |-> 1..MaxRuns, modified |-> 0..MaxTime] from first_listing
    gc_first_runs,  \* SUBSET (1..MaxRuns): pin runs present at first_listing
    gc_active_ats,  \* SUBSET (1..MaxSeg): ats kept alive after relist
    gc_reap_runs,   \* SUBSET (1..MaxRuns): pin runs decided to reap
    gc_saw_new_ref, \* BOOLEAN: new pin key appeared after first_listing

    \* Unchanged-listing skip digest per cell (review 1004 #5603):
    \* Stores [valid |-> BOOLEAN, head_ver, state_end, deleted, segs, child_ref, pin_runs]
    \* Intentionally omits pin `modified` and `ver` so live refreshes keep the digest identical.
    skip_digest,

    \* Verification witnesses
    skipped_while_stale,  \* BOOLEAN: collector skipped a cell that had a stale pin
    reaped_fresh_pin,     \* BOOLEAN: collector reaped a pin that was fresh at relist or apply
    skipped_after_refresh,\* BOOLEAN: reachability witness (skip succeeded after refresh)
    reclaimed_after_crash \* BOOLEAN: reachability witness (crashed pin reaped & seg collected)

vars == <<head_ver, end, state_end, deleted, segs, child_ref,
          pins, next_run, clock,
          r_pc, r_cell, r_head_ver, r_state_end, r_end,
          r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
          r_saw_reaped, r_refreshed,
          gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
          gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
          skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
          reclaimed_after_crash>>

PinSet(c) == {p \in pins : p.cell = c}
PinRuns(c) == {p.run : p \in PinSet(c)}
IsStale(p) == p.modified + PinStale <= clock
HasStalePin(c) == \E p \in PinSet(c) : IsStale(p)

\* Whether reader r's local lease has expired according to its own last confirmed pin write time
\* (independent of `pins` in the bucket, so a collector deleting a newly-refreshed pin is never
\* excused as "expired"; review 1006 #5607).
\* Note: if r acquired NO pin (r_pin_run[r] = 0), it is NOT expired — so a missing pin bug
\* (NoEndZeroOriginPin) is caught immediately when GC deletes its needed segment.
ReaderSelfExpired(r) ==
    /\ r_pin_run[r] > 0
    /\ r_last_refresh[r] + PinStale <= clock

DigestOf(c) == [
    valid |-> TRUE,
    head_ver |-> head_ver[c],
    state_end |-> state_end[c],
    deleted |-> deleted[c],
    segs |-> segs[c],
    child_ref |-> IF c = "parent" THEN child_ref ELSE FALSE,
    pin_runs |-> PinRuns(c)
]

EmptyDigest == [
    valid |-> FALSE,
    head_ver |-> 0,
    state_end |-> 0,
    deleted |-> FALSE,
    segs |-> {},
    child_ref |-> FALSE,
    pin_runs |-> {}
]

\* Lossless state view for safety models: omits pure reachability witness flags that no action
\* guard or safety invariant reads, and collapses skip digests whose monotonic fields have already
\* advanced past the recorded digest (so DigestOf(c) can never match them again before GcApply
\* overwrites skip_digest[c]).
LiveDigest(c) ==
    IF /\ skip_digest[c].valid
       /\ skip_digest[c].head_ver = head_ver[c]
       /\ skip_digest[c].state_end = state_end[c]
       /\ skip_digest[c].deleted = deleted[c]
       /\ skip_digest[c].segs = segs[c]
       /\ skip_digest[c].child_ref = (IF c = "parent" THEN child_ref ELSE FALSE)
    THEN skip_digest[c]
    ELSE EmptyDigest

SafetyView == <<head_ver, end, state_end, deleted, segs, child_ref,
                pins, next_run, clock,
                r_pc, r_cell, r_head_ver, r_state_end, r_end,
                r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                r_saw_reaped,
                gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                gc_active_ats, gc_reap_runs, gc_saw_new_ref,
                [c \in Cells |-> LiveDigest(c)],
                skipped_while_stale, reaped_fresh_pin>>

Init ==
    /\ head_ver = [c \in Cells |-> 1]
    /\ end = [c \in Cells |-> IF c = "parent" THEN 1 ELSE 0]
    /\ state_end = [c \in Cells |-> IF c = "parent" THEN 1 ELSE 0]
    /\ deleted = [c \in Cells |-> FALSE]
    /\ segs = [c \in Cells |-> IF c = "parent" THEN {1} ELSE {}]
    /\ child_ref = TRUE
    /\ pins = {}
    /\ next_run = 1
    /\ clock = 0
    /\ r_pc = [r \in Readers |-> "idle"]
    /\ r_cell = [r \in Readers |-> NoCell]
    /\ r_head_ver = [r \in Readers |-> 0]
    /\ r_state_end = [r \in Readers |-> 0]
    /\ r_end = [r \in Readers |-> 0]
    /\ r_need_cell = [r \in Readers |-> NoCell]
    /\ r_need_seg = [r \in Readers |-> 0]
    /\ r_pin_run = [r \in Readers |-> 0]
    /\ r_pin_ver = [r \in Readers |-> 0]
    /\ r_last_refresh = [r \in Readers |-> 0]
    /\ r_saw_reaped = [r \in Readers |-> FALSE]
    /\ r_refreshed = [r \in Readers |-> FALSE]
    /\ gc_pc = "idle"
    /\ gc_cell = NoCell
    /\ gc_state_end = 0
    /\ gc_deleted = FALSE
    /\ gc_first_pins = {}
    /\ gc_first_runs = {}
    /\ gc_active_ats = {}
    /\ gc_reap_runs = {}
    /\ gc_saw_new_ref = FALSE
    /\ skip_digest = [c \in Cells |-> EmptyDigest]
    /\ skipped_while_stale = FALSE
    /\ reaped_fresh_pin = FALSE
    /\ skipped_after_refresh = FALSE
    /\ reclaimed_after_crash = FALSE

\* --- Writer Actions ---

\* A GET acknowledges the segment; under DecoupleState, EpochState publication lags behind.
WriterCommit(c) ==
    /\ ~deleted[c]
    /\ end[c] < MaxSeg
    /\ end' = [end EXCEPT ![c] = @ + 1]
    /\ segs' = [segs EXCEPT ![c] = @ \cup {end[c] + 1}]
    /\ state_end' = IF DecoupleState THEN state_end ELSE [state_end EXCEPT ![c] = end[c] + 1]
    /\ UNCHANGED <<head_ver, deleted, child_ref, pins, next_run, clock,
                   r_pc, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Publication can lag by several commits. Deletion need never publish them.
PublishState(c) ==
    /\ DecoupleState
    /\ ~deleted[c]
    /\ state_end[c] < end[c]
    /\ state_end' = [state_end EXCEPT ![c] = end[c]]
    /\ UNCHANGED <<end, segs>>
    /\ UNCHANGED <<head_ver, deleted, child_ref, pins, next_run, clock,
                   r_pc, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Delete cell c: updates taking record (bumps head_ver, sets deleted = TRUE).
DeleteCell(c) ==
    /\ ~deleted[c]
    /\ deleted' = [deleted EXCEPT ![c] = TRUE]
    /\ head_ver' = [head_ver EXCEPT ![c] = 2]
    /\ UNCHANGED <<end, state_end, segs, child_ref, pins, next_run, clock,
                   r_pc, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* --- Clock ---

Tick ==
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   pins, next_run,
                   r_pc, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* --- Reader Actions ---

\* Step 1: states::read_trusted + recover_under_from on cell c.
ReaderReadTrusted(r, c) ==
    /\ r_pc[r] = "idle"
    /\ ~deleted[c]
    /\ LET needCell == IF end[c] > 0 THEN c ELSE "parent"
           needSeg  == IF end[c] > 0 THEN end[c] ELSE 1
       IN /\ needSeg \in segs[needCell]
          /\ r_pc' = [r_pc EXCEPT ![r] = "recovered"]
          /\ r_cell' = [r_cell EXCEPT ![r] = c]
          /\ r_head_ver' = [r_head_ver EXCEPT ![r] = head_ver[c]]
          /\ r_state_end' = [r_state_end EXCEPT ![r] = state_end[c]]
          /\ r_end' = [r_end EXCEPT ![r] = end[c]]
          /\ r_need_cell' = [r_need_cell EXCEPT ![r] = needCell]
          /\ r_need_seg' = [r_need_seg EXCEPT ![r] = needSeg]
          /\ r_pin_run' = [r_pin_run EXCEPT ![r] = 0]
          /\ r_pin_ver' = [r_pin_ver EXCEPT ![r] = 0]
          /\ r_last_refresh' = [r_last_refresh EXCEPT ![r] = 0]
          /\ r_saw_reaped' = [r_saw_reaped EXCEPT ![r] = FALSE]
          /\ r_refreshed' = [r_refreshed EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   pins, next_run, clock,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Step 2: Acquire ReaderPin.
\* Under endZeroOriginPin, an end-0 fork pins (parent, 1). Without it, end-0 takes no pin.
ReaderAcquirePin(r) ==
    /\ r_pc[r] = "recovered"
    /\ LET takePin == r_end[r] > 0 \/ (On("endZeroOriginPin") /\ r_cell[r] = "child")
           pinCell == IF r_end[r] > 0 THEN r_cell[r] ELSE "parent"
           pinAt   == IF r_end[r] > 0 THEN r_end[r] ELSE 1
       IN IF takePin THEN
              /\ next_run <= MaxRuns
              /\ pins' = pins \cup {[run |-> next_run, cell |-> pinCell, at |-> pinAt,
                                     modified |-> clock, ver |-> 1]}
              /\ next_run' = next_run + 1
              /\ r_pin_run' = [r_pin_run EXCEPT ![r] = next_run]
              /\ r_pin_ver' = [r_pin_ver EXCEPT ![r] = 1]
              /\ r_last_refresh' = [r_last_refresh EXCEPT ![r] = clock]
              /\ r_pc' = [r_pc EXCEPT ![r] = "pinned"]
          ELSE
              /\ r_pc' = [r_pc EXCEPT ![r] = "open"]
              /\ UNCHANGED <<pins, next_run, r_pin_run, r_pin_ver, r_last_refresh>>
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref, clock,
                   r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_saw_reaped, r_refreshed,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Step 3: Post-pin verification (`states::read_trusted` + local lease deadline).
\* Under postPinStateCheck, checks head_ver AND state_end; without it, checks only head_ver.
ReaderPostPinCheck(r) ==
    /\ r_pc[r] = "pinned"
    /\ LET c == r_cell[r]
           headOk == ~deleted[c] /\ head_ver[c] = r_head_ver[r]
           stateOk == IF On("postPinStateCheck") THEN state_end[c] = r_state_end[r] ELSE TRUE
           leaseOk == IF On("readerDeadline") THEN ~ReaderSelfExpired(r) ELSE TRUE
       IN IF headOk /\ stateOk /\ leaseOk THEN
              /\ r_pc' = [r_pc EXCEPT ![r] = "open"]
              /\ UNCHANGED <<pins, r_cell, r_head_ver, r_state_end, r_end,
                             r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh>>
          ELSE
              \* Release unverified pin and return to idle (retry).
              /\ pins' = {p \in pins : p.run # r_pin_run[r]}
              /\ r_pc' = [r_pc EXCEPT ![r] = "idle"]
              /\ r_cell' = [r_cell EXCEPT ![r] = NoCell]
              /\ r_head_ver' = [r_head_ver EXCEPT ![r] = 0]
              /\ r_state_end' = [r_state_end EXCEPT ![r] = 0]
              /\ r_end' = [r_end EXCEPT ![r] = 0]
              /\ r_need_cell' = [r_need_cell EXCEPT ![r] = NoCell]
              /\ r_need_seg' = [r_need_seg EXCEPT ![r] = 0]
              /\ r_pin_run' = [r_pin_run EXCEPT ![r] = 0]
              /\ r_pin_ver' = [r_pin_ver EXCEPT ![r] = 0]
              /\ r_last_refresh' = [r_last_refresh EXCEPT ![r] = 0]
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   next_run, clock, r_saw_reaped, r_refreshed,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Background PinKeeper conditional refresh (`PutMode::Update`) with local lease deadline.
ReaderRefresh(r) ==
    /\ r_pc[r] = "open"
    /\ r_pin_run[r] > 0
    /\ r_pin_ver[r] < 3
    /\ LET matching == {p \in pins : p.run = r_pin_run[r] /\ p.ver = r_pin_ver[r]}
       IN IF matching = {} THEN
              \* Pin was reaped (`Updated::Changed`): halt under haltOnReap.
              /\ r_saw_reaped' = [r_saw_reaped EXCEPT ![r] = TRUE]
              /\ r_pc' = IF On("haltOnReap")
                         THEN [r_pc EXCEPT ![r] = "halted"]
                         ELSE r_pc
              /\ UNCHANGED <<pins, r_pin_ver, r_last_refresh, r_refreshed>>
          ELSE IF On("readerDeadline") /\ ReaderSelfExpired(r) THEN
              \* Local lease deadline reached: halt without sending a late refresh that could
              \* resurrect a pin an in-flight collector pass already decided to reap
              \* (review 1006 #5606 / #5607).
              /\ r_pc' = [r_pc EXCEPT ![r] = "halted"]
              /\ UNCHANGED <<pins, r_pin_ver, r_last_refresh, r_refreshed, r_saw_reaped>>
          ELSE
              LET old == CHOOSE p \in matching : TRUE
                  upd == [old EXCEPT !.modified = clock, !.ver = @ + 1]
              IN /\ pins' = (pins \ {old}) \cup {upd}
                 /\ r_pin_ver' = [r_pin_ver EXCEPT ![r] = @ + 1]
                 /\ r_last_refresh' = [r_last_refresh EXCEPT ![r] = clock]
                 /\ r_refreshed' = [r_refreshed EXCEPT ![r] = TRUE]
                 /\ UNCHANGED <<r_pc, r_saw_reaped>>
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   next_run, clock, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Clean close: unconditionally deletes own pin (disjoint run ID).
ReaderClose(r) ==
    /\ r_pc[r] \in {"open", "halted"}
    /\ pins' = {p \in pins : p.run # r_pin_run[r]}
    /\ r_pc' = [r_pc EXCEPT ![r] = "idle"]
    /\ r_cell' = [r_cell EXCEPT ![r] = NoCell]
    /\ r_head_ver' = [r_head_ver EXCEPT ![r] = 0]
    /\ r_state_end' = [r_state_end EXCEPT ![r] = 0]
    /\ r_end' = [r_end EXCEPT ![r] = 0]
    /\ r_need_cell' = [r_need_cell EXCEPT ![r] = NoCell]
    /\ r_need_seg' = [r_need_seg EXCEPT ![r] = 0]
    /\ r_pin_run' = [r_pin_run EXCEPT ![r] = 0]
    /\ r_pin_ver' = [r_pin_ver EXCEPT ![r] = 0]
    /\ r_last_refresh' = [r_last_refresh EXCEPT ![r] = 0]
    /\ r_saw_reaped' = [r_saw_reaped EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   next_run, clock, r_refreshed,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Reader host crashes, leaving its pin orphaned in the bucket.
ReaderCrash(r) ==
    /\ r_pc[r] = "open"
    /\ r_pc' = [r_pc EXCEPT ![r] = "crashed"]
    \* Clear `r_pin_run` if GC already reaped the pin before the crash so `crashedReclaimed`
    \* only witnesses a reader whose pin was actually orphaned by the crash (review 1468 #6304).
    /\ r_pin_run' = [r_pin_run EXCEPT ![r] =
            IF \E p \in pins : p.run = r_pin_run[r] THEN r_pin_run[r] ELSE 0]
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   pins, next_run, clock,
                   r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   gc_pc, gc_cell, gc_state_end, gc_deleted, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* --- 2-Phase Collector Pass ---

\* Phase 1: `first_listing` + `Looked::Unchanged` check (with `has_stale_reader_pins`).
GcFirstList(c) ==
    /\ gc_pc = "idle"
    /\ LET digest == DigestOf(c)
           staleNow == HasStalePin(c)
           canSkip == /\ skip_digest[c] = digest
                      /\ (~On("staleBreaksSkip") \/ ~staleNow)
       IN IF canSkip THEN
              /\ skipped_while_stale' = (skipped_while_stale \/ staleNow)
              /\ skipped_after_refresh' = (skipped_after_refresh \/
                                           (\E r \in Readers : r_refreshed[r] /\ r_pc[r] = "open"))
              /\ UNCHANGED <<gc_pc, gc_cell, gc_first_pins, gc_first_runs>>
          ELSE
              /\ gc_pc' = "read_head"
              /\ gc_cell' = c
              /\ gc_first_pins' = {[run |-> p.run, modified |-> p.modified] : p \in PinSet(c)}
              /\ gc_first_runs' = PinRuns(c)
              /\ UNCHANGED <<skipped_while_stale, skipped_after_refresh>>
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   pins, next_run, clock,
                   r_pc, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   gc_state_end, gc_deleted, gc_active_ats, gc_reap_runs, gc_saw_new_ref,
                   skip_digest, reaped_fresh_pin, reclaimed_after_crash>>

\* Phase 2: Read trusted head (`states::trusted`).
GcReadHead ==
    /\ gc_pc = "read_head"
    /\ gc_state_end' = state_end[gc_cell]
    /\ gc_deleted' = deleted[gc_cell]
    /\ gc_pc' = "relist_refs"
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   pins, next_run, clock,
                   r_pc, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   gc_cell, gc_first_pins, gc_first_runs,
                   gc_active_ats, gc_reap_runs, gc_saw_new_ref, skip_digest,
                   skipped_while_stale, reaped_fresh_pin, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Phase 3: Re-list `refs/` AFTER reading head (`referenced` + `active_referenced`).
GcRelistRefs ==
    /\ gc_pc = "relist_refs"
    /\ LET c == gc_cell
           nowPins == PinSet(c)
           reapPins == IF On("relistStalePins")
                       THEN {p \in nowPins : IsStale(p)}
                       ELSE {p \in nowPins :
                               IsStale(p) \/
                               (\E fp \in gc_first_pins : fp.run = p.run /\ IsStale(fp))}
           childAts == IF c = "parent" /\ child_ref THEN {1} ELSE {}
       \* Pass 1 keeps origins with stale pins active while reaping only the stale pins
       \* (`passPrefixes`, board 18881); pass 2 then reclaims the origin once `<C>refs/<at>/`
       \* is empty in the delimiter listing.
       IN /\ gc_active_ats' = childAts \cup {p.at : p \in nowPins}
          /\ gc_reap_runs' = {p.run : p \in reapPins}
          /\ gc_saw_new_ref' = ~(PinRuns(c) \subseteq gc_first_runs)
          /\ reaped_fresh_pin' = (reaped_fresh_pin \/
                                  (\E p \in reapPins : ~IsStale(p)))
          /\ gc_first_pins' = {}
          /\ gc_first_runs' = {}
          /\ gc_pc' = "apply"
    /\ UNCHANGED <<head_ver, end, state_end, deleted, segs, child_ref,
                   pins, next_run, clock,
                   r_pc, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   gc_cell, gc_state_end, gc_deleted,
                   skip_digest, skipped_while_stale, skipped_after_refresh,
                   reclaimed_after_crash>>

\* Phase 4: Reap stale pins, delete superseded segments, retire dead child's ref, record digest.
GcApply ==
    /\ gc_pc = "apply"
    /\ LET c == gc_cell
           keepLive == IF gc_deleted THEN {} ELSE {s \in segs[c] : s >= gc_state_end}
           \* Before board 17158 the deleted head stopped the walk at the state,
           \* and the lost-origin recheck silently discarded pins above it.
           resolved == IF gc_deleted /\ ~On("walkDeleted")
                       THEN {at \in gc_active_ats : at <= gc_state_end}
                       ELSE gc_active_ats
           keepSegs == keepLive \cup (segs[c] \cap resolved)
           deletedAny == (segs[c] \ keepSegs) # {}
           dead == gc_deleted /\ gc_active_ats = {}
           reapingFreshNow == \E p \in pins : p.run \in gc_reap_runs /\ ~IsStale(p)
           nextPins == {p \in pins : p.run \notin gc_reap_runs}
           nextSegs == [segs EXCEPT ![c] = keepSegs]
           nextChildRef == IF c = "child" /\ dead THEN FALSE ELSE child_ref
           \* Review 1467 finding 6296: witness genuine two-pass crash reclamation — the crashed
           \* reader's pin was already reaped in an earlier pass (`\A p \in pins : p.run # ...`)
           \* and this pass deletes that reader's own pinned segment on its cell.
           crashedReclaimed == \E r \in Readers :
               /\ r_pc[r] = "crashed"
               /\ r_pin_run[r] > 0
               /\ \A p \in pins : p.run # r_pin_run[r]
               /\ c = r_need_cell[r]
               /\ r_need_seg[r] \in (segs[c] \ keepSegs)
           recordedDigest ==
               IF gc_saw_new_ref \/ (gc_reap_runs # {}) \/ deletedAny THEN
                   EmptyDigest
               ELSE
                   DigestOf(c)
       IN /\ pins' = nextPins
          /\ segs' = nextSegs
          /\ child_ref' = nextChildRef
          /\ skip_digest' = [skip_digest EXCEPT ![c] = recordedDigest]
          /\ reaped_fresh_pin' = (reaped_fresh_pin \/ reapingFreshNow)
          /\ reclaimed_after_crash' = (reclaimed_after_crash \/ crashedReclaimed)
          /\ gc_pc' = "idle"
          /\ gc_cell' = NoCell
          /\ gc_state_end' = 0
          /\ gc_deleted' = FALSE
          /\ gc_first_pins' = {}
          /\ gc_first_runs' = {}
          /\ gc_active_ats' = {}
          /\ gc_reap_runs' = {}
          /\ gc_saw_new_ref' = FALSE
    /\ UNCHANGED <<head_ver, end, state_end, deleted, next_run, clock,
                   r_pc, r_cell, r_head_ver, r_state_end, r_end,
                   r_need_cell, r_need_seg, r_pin_run, r_pin_ver, r_last_refresh,
                   r_saw_reaped, r_refreshed,
                   skipped_while_stale, skipped_after_refresh>>

Next ==
    \/ \E c \in Cells : WriterCommit(c)
    \/ \E c \in Cells : PublishState(c)
    \/ \E c \in Cells : DeleteCell(c)
    \/ Tick
    \/ \E r \in Readers : \E c \in Cells : ReaderReadTrusted(r, c)
    \/ \E r \in Readers : ReaderAcquirePin(r)
    \/ \E r \in Readers : ReaderPostPinCheck(r)
    \/ \E r \in Readers : ReaderRefresh(r)
    \/ \E r \in Readers : ReaderClose(r)
    \/ \E r \in Readers : ReaderCrash(r)
    \/ \E c \in Cells : GcFirstList(c)
    \/ GcReadHead
    \/ GcRelistRefs
    \/ GcApply

Spec == Init /\ [][Next]_vars

\* --- Invariants ---

TypeOK ==
    /\ head_ver \in [Cells -> 1..2]
    /\ end \in [Cells -> 0..MaxSeg]
    /\ state_end \in [Cells -> 0..MaxSeg]
    /\ deleted \in [Cells -> BOOLEAN]
    /\ segs \in [Cells -> SUBSET (1..MaxSeg)]
    /\ child_ref \in BOOLEAN
    /\ next_run \in 1..(MaxRuns + 1)
    /\ clock \in 0..MaxTime
    /\ r_last_refresh \in [Readers -> 0..MaxTime]
    /\ gc_pc \in {"idle", "read_head", "relist_refs", "apply"}
    /\ skipped_while_stale \in BOOLEAN
    /\ reaped_fresh_pin \in BOOLEAN

\* Core safety: every live, unhalted reader whose local lease has NOT expired MUST still find its
\* recovered snapshot's segment present in the bucket (independent of whether its pin was deleted
\* by a racing collector pass; review 1006 #5607).
LiveReaderSegmentsPresent ==
    \A r \in Readers :
        (r_pc[r] = "open" /\ r_need_seg[r] > 0 /\ ~ReaderSelfExpired(r)) =>
            r_need_seg[r] \in segs[r_need_cell[r]]

\* Fail-closed: once a reader's refresh observes its pin reaped, it must halt (never stay open).
NoUnhaltedAfterReapDetected ==
    \A r \in Readers : r_saw_reaped[r] => r_pc[r] # "open"

\* Refresh-race safety: a pin that is fresh at relist or apply is never reaped.
RefreshedPinNeverReaped == ~reaped_fresh_pin

\* Skip-invalidation safety: collector never skips a cell that holds a stale reader pin.
NoStuckStaleSkip == ~skipped_while_stale

\* --- Reachability Witnesses (each negated in mutations/Reaches*.cfg) ---

\* A recorded digest of the deleted cell with the pin present witnesses a completed pass.
NoDeletedWalk ==
    ~(\E r \in Readers : \E c \in Cells :
        /\ r_pc[r] = "open" /\ r_cell[r] = c /\ ~ReaderSelfExpired(r)
        /\ deleted[c] /\ r_end[r] > state_end[c]
        /\ skip_digest[c] = DigestOf(c) /\ r_end[r] \in segs[c])

NoRefreshAndSkip == ~skipped_after_refresh

NoCrashExpireAndReclaim == ~reclaimed_after_crash

NoEndZeroForkSurvivesDelete ==
    ~(\E r \in Readers :
        /\ r_pc[r] = "open"
        /\ r_cell[r] = "child"
        /\ r_end[r] = 0
        /\ deleted["child"]
        /\ ~child_ref
        /\ state_end["parent"] > 1
        /\ 1 \in segs["parent"])

=============================================================================
