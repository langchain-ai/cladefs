--------------------------- MODULE FdiskReclaim ---------------------------
\* Copyright 2026 The cladefs Authors. All rights reserved.
\* Use of this source code is governed by a BSD-style license that can be
\* found in the LICENSE file.
\*
\* Board 17409. memory_backend/handler/reclaim.rs, projected onto one page of a
\* reclaim victim. A sibling can make the node a candidate even when this
\* PTE is absent. Values 1 and 2 distinguish a write from a later overwrite.
\* Explore two flushes, one overlapping group at a time (disjoint work
\* stutters). The slow path streams this page before the final chunk.
\* An explicit discard supersedes the guest's previous contents. Only guest
\* stores and discards change 'want', independently of the mapping protocol.
EXTENDS Naturals
CONSTANT Omit
On(rule) == Omit # rule

Lazy == 3
Absent == 4
VARIABLES
    mem, want, trim, vqLazy,    \* PTE, oracle, pending discard, fast-path hint
    rc, scanned, waiting,                 \* reclaim PC and PAGEMAP_SCAN result
    listing, listedEpoch,        \* pinned cold listing, Lazy means no request
    q, mode, buf, snap,          \* worker PC, requested barrier, copy, capture oracle
    epoch, disk,                 \* published sealed root
    stable, saved,               \* last synced root
    ordered, orderedData,        \* latest Ordered reply
    ack, ackData,                \* latest Durable reply
    crashed

window == <<mem, want, trim, vqLazy>>
reclaim == <<rc, scanned, waiting>>
readers == <<listing, listedEpoch>>
worker == <<q, mode, buf, snap>>
root == <<epoch, disk>>
storage == <<stable, saved>>
receipts == <<ordered, orderedData, ack, ackData>>
vars == <<window, reclaim, readers, worker, root, storage, receipts, crashed>>

Base == IF trim THEN 0 ELSE disk
Visible == IF mem = Lazy THEN Base ELSE IF mem = Absent THEN 0 ELSE mem
Protected == rc \in {"armed", "scanned", "clean", "skip", "mapped"}
OpenStage == q \in {"partial", "stream"}
Queued == q \in {"queued", "stream"}
Init ==
    /\ mem = Lazy /\ vqLazy = TRUE /\ want = 1 /\ trim = FALSE
    /\ rc = "idle" /\ scanned = FALSE /\ waiting = 0
    /\ listing = Lazy /\ listedEpoch = 0
    /\ q = "idle" /\ mode = "none" /\ buf = 0 /\ snap = 0
    /\ epoch = 0 /\ disk = 1 /\ stable = 0 /\ saved = 1
    /\ ordered = 0 /\ orderedData = 1 /\ ack = 0 /\ ackData = 1
    /\ crashed = FALSE

\* A WP fault waits until release. Without WP_UNPOPULATED a store can
\* instantiate an absent PTE after the last scan saw no private page.
Store ==
    /\ mem # Lazy
    /\ \E value \in {1, 2} :
        /\ waiting \in {0, value}
        /\ IF Protected /\ (IF mem = Absent THEN On("WpUnpopulated") ELSE On("HoldWp"))
           THEN /\ waiting' = value /\ UNCHANGED <<mem, want>>
           ELSE \* The deferred store retries after release, refaulting first
                \* if the clean node became lazy.
                /\ waiting' = 0 /\ mem' = value /\ want' = value
    /\ UNCHANGED <<trim, vqLazy, rc, scanned, readers, worker, root, storage, receipts, crashed>>

\* discard_disk settles reclaim, drains the queue and in-flight faults, then
\* sends Entry::Zeros only for a materialized page. The overlay also covers
\* lazy faults until the flush containing the discard publishes its root.
Discard ==
    /\ rc = "idle"
    /\ ((q = "idle" /\ listing = Lazy) \/ ~On("DiscardDrain"))
    /\ mem' = IF mem = Lazy THEN Lazy ELSE Absent
    /\ want' = 0 /\ trim' = TRUE
    /\ UNCHANGED <<vqLazy, reclaim, readers, worker, root, storage, receipts, crashed>>

\* A hot fault can win while a cold listing is in flight. Lookahead can
\* inspect even a materialized page. The staged tree has no sealed epoch yet.
Prepare ==
    /\ listing = Lazy /\ rc = "idle"
    /\ LET leaked == OpenStage /\ ~On("SealedListing")
       IN /\ listing' = IF leaked THEN buf ELSE IF trim /\ On("Overlay") THEN 0 ELSE disk
          /\ listedEpoch' = IF leaked THEN epoch + 1 ELSE epoch
    /\ UNCHANGED <<window, reclaim, worker, root, storage, receipts, crashed>>

HotMap ==
    /\ mem = Lazy /\ rc = "idle"
    /\ vqLazy' = ~On("ClearLazy")
    /\ mem' = IF Base = 0 THEN Absent ELSE Base
    /\ UNCHANGED <<want, trim, reclaim, readers, worker, root, storage, receipts, crashed>>

\* apply_nodes_listing: stale or already materialized nodes are dropped.
Apply ==
    /\ listing # Lazy
    /\ vqLazy' = IF listedEpoch = epoch /\ mem = Lazy THEN ~On("ClearLazy") ELSE vqLazy
    /\ mem' = IF listedEpoch = epoch /\ (mem = Lazy \/ ~On("LazyOnly"))
              THEN IF listing = 0 THEN Absent ELSE listing
              ELSE mem
    /\ listing' = Lazy /\ listedEpoch' = 0
    /\ UNCHANGED <<want, trim, reclaim, worker, root, storage, receipts, crashed>>

\* Step through selection, CommitVqWorker barrier + post-fence pending
\* range check, UFFD-WP, scan, byte comparison, send_map and release.
\* Selection can race an in-progress fast copy. No wait on a stale scan
\* suffices: pending ranges must be sampled again after the barrier.
Select ==
    /\ rc = "idle" /\ mem # Lazy /\ listing = Lazy
    /\ q \in {"idle", "fast"}
    /\ rc' = "selected"
    /\ UNCHANGED <<scanned, waiting, window, readers, worker, root, storage, receipts, crashed>>

Arm ==
    /\ rc = "selected" /\ (q = "idle" \/ ~On("PendingFence"))
    /\ rc' = "armed"
    /\ UNCHANGED <<scanned, waiting, window, readers, worker, root, storage, receipts, crashed>>

Scan ==
    /\ rc = "armed"
    /\ scanned' = (mem # Absent /\ On("PrivateScan"))
    /\ rc' = "scanned"
    /\ UNCHANGED <<waiting, window, readers, worker, root, storage, receipts, crashed>>

Verify ==
    /\ rc = "scanned"
    /\ rc' = IF scanned /\ mem # Base /\ On("Compare") THEN "skip" ELSE "clean"
    /\ UNCHANGED <<scanned, waiting, window, readers, worker, root, storage, receipts, crashed>>

Remap ==
    /\ rc = "clean"
    /\ mem' = Lazy /\ rc' = "mapped"
    /\ UNCHANGED <<want, trim, vqLazy, scanned, waiting, readers, worker, root, storage, receipts, crashed>>

Release ==
    /\ rc \in {"skip", "mapped"}
    /\ rc' = "idle" /\ scanned' = FALSE
    /\ vqLazy' = (rc = "mapped")
    /\ UNCHANGED <<mem, want, trim, waiting, readers, worker, root, storage, receipts, crashed>>

\* One CommitVqWorker. Fast normalizes away lazy pages, slow also takes
\* pending discards. Snapshot and enqueue are separate: writes may follow
\* the copy and must survive completion of the older commit.
Copy ==
    /\ q = "idle" /\ epoch < 2
    /\ (rc \in {"idle", "selected"} \/ ~On("CommitFence"))
    /\ (mem # Lazy \/ trim)
    /\ q' \in {"fast", "slow"} /\ (q' = "fast" => ~trim)
    /\ mode' \in {"Ordered", "Durable"}
    \* A stale lazy hint normalizes the dirty range away (Plan::Done).
    /\ buf' = IF q' = "fast" /\ vqLazy THEN disk ELSE Visible
    /\ snap' = want
    /\ UNCHANGED <<window, reclaim, readers, root, storage, receipts, crashed>>

Stage ==
    /\ q = "slow" /\ q' = "partial"
    /\ UNCHANGED <<mode, buf, snap, window, reclaim, readers, root, storage, receipts, crashed>>

\* A later chunk's copy failed. abort_staged restores the last committed
\* tree, preserving complete groups even if the failed one wrote a prefix.
Abort ==
    /\ q = "partial" /\ q' = "idle" /\ mode' = "none"
    /\ buf' = 0 /\ snap' = 0
    /\ disk' = IF On("AbortIsolation") THEN disk ELSE buf
    /\ UNCHANGED <<epoch, window, reclaim, readers, storage, receipts, crashed>>

Enqueue ==
    /\ q \in {"fast", "partial"}
    /\ q' = IF q = "fast" THEN "queued" ELSE "stream"
    /\ ordered' = IF mode = "Ordered" THEN epoch + 1 ELSE ordered
    /\ orderedData' = IF mode = "Ordered" THEN snap ELSE orderedData
    /\ buf' = IF mode = "Ordered" /\ ~On("KeepCopy") THEN Visible ELSE buf
    /\ LET early == mode = "Durable" /\ ~On("DurableBarrier")
       IN /\ ack' = IF early THEN epoch + 1 ELSE ack
          /\ ackData' = IF early THEN snap ELSE ackData
    /\ UNCHANGED <<mode, snap, window, reclaim, readers, root, storage, crashed>>

Publish ==
    /\ Queued
    /\ epoch' = epoch + 1 /\ disk' = buf /\ q' = "sync"
    /\ trim' = FALSE
    /\ UNCHANGED <<mode, buf, snap, mem, want, vqLazy, reclaim, readers, storage, receipts, crashed>>

Sync ==
    /\ q = "sync"
    /\ stable' = epoch /\ saved' = disk
    /\ ack' = IF mode = "Durable" THEN epoch ELSE ack
    /\ ackData' = IF mode = "Durable" THEN snap ELSE ackData
    /\ q' = "idle" /\ mode' = "none" /\ buf' = 0 /\ snap' = 0
    /\ UNCHANGED <<window, reclaim, readers, root, ordered, orderedData, crashed>>

\* Terminal host loss, including fatal writeback failure during staging.
\* The Ordered suffix may be lost (CONTEXT.md, Crash bound). Durable
\* replies must still be covered by the recovered root, including its data.
Crash ==
    /\ crashed' = TRUE /\ epoch' = stable /\ disk' = saved
    /\ UNCHANGED <<window, reclaim, readers, worker, storage, receipts>>

Next ==
    /\ ~crashed
    /\ (Store \/ Discard \/ Prepare \/ HotMap \/ Apply
        \/ Select \/ Arm \/ Scan \/ Verify \/ Remap \/ Release
        \/ Copy \/ Stage \/ Abort \/ Enqueue \/ Publish \/ Sync \/ Crash)

Spec == Init /\ [][Next]_vars
LiveBytes == crashed \/ Visible = want
SealedOnly == crashed \/ listedEpoch <= epoch
Exclusive == ~Protected \/ q = "idle"
OrderedRetained ==
    crashed \/ IF ordered > epoch THEN Queued /\ buf = orderedData
               ELSE ordered # epoch \/ disk = orderedData
DurableRetained ==
    /\ (crashed => epoch >= ack)
    /\ (ack > 0 /\ epoch = ack => disk = ackData)

\* Each Reaches configuration falsifies one of these in the intact model.
NeverWpUnpopulated == ~(rc = "clean" /\ mem = Absent /\ ~scanned /\ waiting = 2)
NeverClearLazy == ~(q = "fast" /\ buf = 2 /\ disk = 1 /\ ~vqLazy)
NeverHoldWp == ~(rc = "clean" /\ scanned /\ mem = 1 /\ waiting = 2)
NeverPrivateScan == ~(rc = "scanned" /\ scanned /\ mem # Base)
NeverCompare == ~(rc = "skip" /\ want # 0 /\ want # Base)
NeverPendingFence == ~(rc = "selected" /\ q = "queued" /\ buf # Base)
NeverCommitFence == ~(rc = "clean" /\ mem = 1 /\ epoch = 0)
NeverDiscardDrain == ~(listing = 1 /\ mem = Lazy /\ q = "idle")
NeverOverlay == ~(trim /\ mem = Lazy /\ disk # 0 /\ listing = 0)
NeverLazyOnly == ~(listing = 0 /\ mem = 2 /\ want = 2 /\ listedEpoch = epoch)
NeverSealedListing == ~(q = "partial" /\ listing = disk /\ buf # disk /\ ~trim)
NeverAbortIsolation == ~(q = "partial" /\ ack = 1 /\ buf # ackData)
NeverKeepCopy == ~(q = "stream" /\ mode = "Ordered" /\ buf # want)
NeverDurableBarrier == ~(crashed /\ ack = 1 /\ mode = "Durable" /\ q = "stream" /\ buf # saved)
=============================================================================
