------------------------------ MODULE Bucket ------------------------------
(***************************************************************************)
(* Copyright 2026 The cladefs Authors. All rights reserved.                *)
(* Use of this source code is governed by a BSD-style license that can be  *)
(* found in the LICENSE file.                                              *)
(*                                                                         *)
(* Cells in object storage (backlog doc-7, crates/bucket_cell) with the    *)
(* host's write-ahead log of doc-14 (TASK-165.2): at the level of the      *)
(* protocol, what each step reads and writes in the bucket, and in what    *)
(* order. The simulation (bucket_cell's sim) samples interleavings, and    *)
(* found TASK-79.18 and 79.3 only after the fact; TLC exhausts small ones. *)
(*                                                                         *)
(* Keys are written once (TASK-407): every object a writer writes is at a  *)
(* key naming its writer's epoch. Commits are acknowledged by a read       *)
(* (doc-33): a cell's head is its taking record, swapped with a condition  *)
(* (S3 If-Match, GCS generation) only by a take's claim and open, and by a *)
(* deletion: its epoch, the token and holder of its taking, the epoch      *)
(* opened last, and the runs of the epochs closed before it. A writer's    *)
(* progress is its own per-epoch states, each a create at a key of its     *)
(* epoch: the segments it acknowledged (`end`), the runs it went on from,  *)
(* the newest checkpoint, its versions and those dropped. A write counts   *)
(* only once a GET of the record, after the write returned, finds it the   *)
(* writer's taking (headSwap): a take swaps it to the next epoch, so the   *)
(* writer taken over acknowledges nothing after. The take then freezes     *)
(* where the epoch it goes on from (F, opened) ends, in one read: F's      *)
(* newest state, then F's segments walked past its end to the first one    *)
(* missing; writes F's writer made before the claim all landed before it, *)
(* and the walk finds them; any after were never acknowledged. It writes   *)
(* its first state, and is open once it landed and a GET finds the record *)
(* its claim still (no open swap: the user's decision, 2026-12-05, after   *)
(* NoOpenCas found nothing). Readers read the   *)
(* record, then the opened epoch's newest state, and walk past its end; a *)
(* reader acting on a state (the collector, a fork) trusts it only with no *)
(* take mid-way (statesTrusted), and the collector reads the record again  *)
(* after the states (collectorReread). An object no state of the opened    *)
(* epoch names, of a closed epoch, past where its run ends, never will be  *)
(* named, and the collector deletes it. No key is written twice, so       *)
(* readers need no versions of a key (KeysWrittenOnce).                    *)
(*                                                                         *)
(* The record is one object: read whole, swapped in place with a condition *)
(* on the version its writer last saw (swapsInPlace); never a create-only  *)
(* key per version, which a writer of a cell removed would create anew.    *)
(* No commit swaps it, so no spacing of a commit's for GCS (TASK-690).     *)
(*                                                                         *)
(* The bucket holds, per cell: segments, at <<seq, epoch>>, each a footer  *)
(* naming its writer's epoch, one commit (or none), an extent sealed into  *)
(* it or stored on its own, an extent freed, the cell's next sequence      *)
(* number, the version its commit makes, and the run of a commit it goes   *)
(* on with, which a later segment ends; extents stored on their own, at    *)
(* keys naming their writer's epoch and the segment that names them;       *)
(* checkpoints, a state as of a segment, at <<seq, epoch>>; its record;    *)
(* its head; and the references of its versions' forks, and their marks.   *)
(* A segment's PUT is in flight from its upload until it lands, whenever,  *)
(* though its writer has gone.                                             *)
(*                                                                         *)
(* Hosts run writers. Opening a cell claims its taking record to the next  *)
(* epoch and starts its recovery (the newest state's checkpoint, or the    *)
(* origin's state), then reads the segments that state names; then the     *)
(* writer mints from its epoch's range, and puts its WAL after the cell's  *)
(* end (doc-14, Opening a cell: wal::rebase): the WAL's segments the head  *)
(* names are acknowledged, and the rest restamped after the head's end, if *)
(* the cell's last segment is the last of those, or the cell's last commit *)
(* the commit the WAL started from; otherwise the WAL diverged, and is     *)
(* dropped, as `cladefsctl take` drops it. A commit is a segment of the    *)
(* WAL, stamped by the chain; or, spanning segments (TASK-92.41), segments *)
(* going on with it, a run of it in each, then the one it ends in. Readers *)
(* hold such runs until that one; writers acknowledge, and so states name, *)
(* only between commits. An upload creates its extent of its own, then     *)
(* puts its segment in flight; an acknowledgement writes a state when      *)
(* needed and verifies the taking record via GET to count the WAL's prefix *)
(* landed; with "unrecorded", its record on the host's disk, which trims   *)
(* the WAL, may fail after its commits are told uploaded (board 16616):    *)
(* the writer stops, its WAL whole. A host crashes keeping its WALs, to    *)
(* their last durable commits with "cut" (local recovery keeping commits   *)
(* whole), or losing them. Placements give hosts fencing tokens. Cells are *)
(* deleted by their placements (the taking record updated to the final     *)
(* epoch, then marked deleted: lifecycle::delete), and forks of versions   *)
(* failing by their restores.                                              *)
(*                                                                         *)
(* Versions (TASK-476, doc-18): a version is a name for a cell's state as  *)
(* of a segment its head names, read-only, kept while its states name it,  *)
(* in the cell's own prefix and of no record. Its commit, of a quiescent   *)
(* cell, sealing nothing, closes a segment whose footer names it (its ID,  *)
(* the commit's tag here); the acknowledgement writes a state naming it    *)
(* and verifies the taking record via GET; its writer drops it by writing  *)
(* a state dropping it and verifying via GET; a deletion's final taking    *)
(* record names none. The only fork is a version's (a restore), into a new *)
(* cell, its ID an allocator's: the child's record first, saying the fork  *)
(* is being made, then its reference, then the version read, then the      *)
(* record made. Cells' cuts, versions of several cells cut at one moment,  *)
(* are a host's work alone (doc-18): not modelled.                         *)
(*                                                                         *)
(* The collector runs passes per cell (TASK-395), each under its cell's    *)
(* collector lease, at once with other cells' and with writers: the cell's *)
(* listing, its record, the cell recovered from its head if it lives, its  *)
(* state at each version the head names makings, its references listed again, *)
(* each one's origin's state makings, then deletion within the cell; the      *)
(* cell's own reference retired once it is deleted and nothing             *)
(* in it lives, and the cell removed whole once dead (TASK-455). A         *)
(* reference is under the cell of the version forked, its parent, and      *)
(* names the parent, the version's segment and the child: it keeps the     *)
(* parent's whole state there while it stands, whatever the child frees of *)
(* it since: the collector is conservative.                                *)
(*                                                                         *)
(* Writers compact (doc-27): a writer relocates live extents of its own    *)
(* cell's acknowledged segments into a new segment of its own, a commit    *)
(* like any other, which the head names as it names any; the collector     *)
(* moves nothing, holds no key, and deletes what no state it keeps reads.  *)
(* Gone with the collector's moves: their keys naming their passes, the    *)
(* collector keeping every moves on the way from an extent's seal, and     *)
(* writers naming what their checkpoints moved before writing them         *)
(* (movesByPass, waysFromSeals, movesTakenFirst; TASK-407.1, TASK-175).    *)
(*                                                                         *)
(* Each rule is a member of Rules; specs/bucket/mutations removes one      *)
(* each, and must find the violation it prevents (each mutation's model    *)
(* says which, and how):                                                   *)
(*                                                                         *)
(* - headSwap (NoHeadSwap): a writer's write (its segments, its states)   *)
(*   counts only once a GET of the record, sent after it returned, finds   *)
(*   the record the writer's taking: without it, a writer taken over       *)
(*   acknowledges a segment landing after the taker froze the cell, lost   *)
(*   (doc-33).                                                             *)
(* - prefixBeforeGet (NoPrefixBeforeGet): the segments an acknowledgement  *)
(*   names are fixed as its GET is sent: one landing between the GET and   *)
(*   its answer, after a take froze the cell, is otherwise told uploaded.  *)
(* - statesTrusted (NoStatesTrusted): a reader acting on a state (the      *)
(*   collector, a fork) does so only with no take mid-way: a state of F    *)
(*   landing after the take's walk, never counted, is newer than what the  *)
(*   taker carries.                                                        *)
(* - collectorReread (NoCollectorReread): a pass reads the record again    *)
(*   after the states, and gives up on a cell whose record changed.        *)
(* - rereadAfterListing (NoRereadAfterListing): that read follows the      *)
(*   listing that placed the newest state, beside the state's read (a      *)
(*   state is written once, never again; board 16633): read before it, a   *)
(*   take and a late state landing between the two are read as the cell's. *)
(*   Checked where a model names "listSplit", the listing a step of its    *)
(*   own; a fork's trusted read stays one read of record and states, which *)
(*   the record read again, unchanged across the listing, makes it.        *)
(* - contiguousPrefix (NoContiguousPrefix): a walk stops at the first      *)
(*   segment missing: one past a gap was never acknowledged.               *)
(* - droppedNamed (NoDroppedNamed): a state names the versions dropped, so *)
(*   that a taker counting segments past its end does not bring a version  *)
(*   dropped before its segment was acknowledged back from that footer.    *)
(* - collectorToStateEnd (NoCollectorToStateEnd): a pass recovers a live  *)
(*   cell only to its newest state's end, keeping what lies past it: a     *)
(*   segment landed there, unacknowledged, relocating an extent, would     *)
(*   otherwise make it delete what the writer's state still reads.         *)
(* - swapsInPlace (NoSwapsInPlace): a swap rewrites the one record object, *)
(*   conditional on the version there, so that a swap of a record removed  *)
(*   with its dead cell fails. Without it, each version of the record is a *)
(*   create-only key of its own (head/<k>), which a create of the next     *)
(*   finds free once the collector removed the cell whole, no tombstone    *)
(*   left: a claim slow to write ("slowClaim") brings the removed cell back *)
(*   (RemovedStayGone; the retired specs/head-slots's slotsAtBirth found   *)
(*   the same of slots created as their turns came).                       *)
(* - epochKeys (NoEpochKeys): a segment's and a checkpoint's key names its *)
(*   writer's epoch: without it, two writers' PUTs land at one key, the    *)
(*   later over the earlier, which a head names (KeysWrittenOnce).         *)
(* - collectorEpochs (NoCollectorEpochs): the collector keeps, of a live   *)
(*   cell's objects its head does not name, those of the head's epoch that *)
(*   it may yet name: segments and extents of their own at or past its     *)
(*   end, checkpoints newer than its own; all others are deleted, of an    *)
(*   epoch no swap of whose can succeed.                                   *)
(* - epochSequences (NoEpochSequences): a writer mints from its epoch's    *)
(*   range, having found the head its taking's after recovering.           *)
(* - candidatesFirst (NoCandidatesFirst): the collector lists before it    *)
(*   reads the record and heads. Without it, a pass that read no record    *)
(*   lists the one a restore made since, and removes the cell whole, the   *)
(*   fork's reference left, which no record names (ReferencesNamed).       *)
(* - tokens (NoTokens): a head is taken only with a token as high.         *)
(* - deleteTokens (NoDeleteTokens): a cell is deleted only with a token as *)
(*   high as its head's.                                                   *)
(* - forksCheck (NoForksCheckVersions): a fork of a version reads the head *)
(*   naming the version after it creates its child's record.               *)
(* - forksPending (NoForksPending): that record says the fork is being     *)
(*   made until then.                                                      *)
(* - collectorAbandons (NoCollectorAbandons): the collector gives up on    *)
(*   forks being made of versions dropped.                                 *)
(* - walFollows (NoWalFollows): a WAL is put after the cell only if the    *)
(*   head's last segment is the WAL's last it names, or, naming none of    *)
(*   them, the cell's last commit is the commit the WAL started from.      *)
(* - acksBetweenCommits (NoAcksBetweenCommits): a writer acknowledges      *)
(*   segments only to the last going on with no commit                     *)
(*   (Writer::acknowledge), so that its WAL keeps a commit whole until the *)
(*   bucket has it whole, and a head names no commit begun.                *)
(* - wholeCommitsKept (NoWholeCommitsKept): a host's local recovery keeps  *)
(*   a commit spanning segments only if consecutive segments end it, and   *)
(*   closes the first again without it otherwise (local_cell's             *)
(*   wal::recover): a cell whose log ends inside a commit refuses to       *)
(*   open.                                                                 *)
(* - references (NoReferences): a fork of a version has a reference under  *)
(*   its parent's cell, which that cell's passes keep the parent's state   *)
(*   at the version for: they list nothing of the child's cell, and the    *)
(*   parent deleted, or the version dropped, would delete what the child   *)
(*   inherits.                                                             *)
(* - forksReferFirst (NoForksReferFirst): a fork of a version writes its   *)
(*   reference before it reads the head naming the version: one that read  *)
(*   the version live then wrote it before the version's drop, or its      *)
(*   cell's deletion, which a pass reading the version dropped, or finding *)
(*   its reference retired, read after.                                    *)
(* - referencesHeld (NoReferencesHeld): a reference is retired, by the     *)
(*   pass of its child's cell, only once that cell is dead, its record     *)
(*   deleted and no reference of its own: the forks of its versions        *)
(*   inherit what it did, makings by its reference.                           *)
(* - referencesRelisted (NoReferencesRelisted): a pass lists its cell's    *)
(*   references after the states: listed with the candidates, it misses a  *)
(*   fork's of a version a checkpoint dropped since.                       *)
(* - originsKept (NoOriginsKept): a pass keeps, of the parent's state at a *)
(*   referenced origin, what recovering it reads, not only the objects     *)
(*   holding its extents: a child with no checkpoint of its own recovers   *)
(*   through it.                                                           *)
(* - forksRecordFirst (NoForksRecordFirst): a fork of a version creates    *)
(*   its record, being made, before its reference (and reads the head      *)
(*   naming the version after both, forksReferFirst): a reference always   *)
(*   has a record naming its origin, by which its child's cell's pass      *)
(*   retires it, whatever comes of the fork. Written first, a host dying   *)
(*   between leaves a reference no record names, which no pass retires     *)
(*   (ReferencesNamed).                                                    *)
(* - retirementsMarked (NoRetirementsMarked): a reference retired is       *)
(*   marked, a mark makings for good under its parent's cell beside it,       *)
(*   before it is deleted; a pass deletes the references of its cell it    *)
(*   lists marked. The restore of a fork never made, slow, may write it    *)
(*   after its retirement (TASK-395.14), which its child's cell's passes,  *)
(*   the cell dead and unchanged, or removed, never retire again; its      *)
(*   parent's cell's next pass deletes it, by its mark                     *)
(*   (ReferencesRetiredMarked). A fork's made by its restore alone goes    *)
(*   unmarked: its one writer wrote it before it made the fork, so that    *)
(*   the parent's cell keeps no mark of a fork made and gone (TASK-455).   *)
(*   Without the rule, none is marked.                                     *)
(* - versionsKept (NoVersionsKept): a pass keeps, for each version a live  *)
(*   cell's head names, the cell's state at it whole, and what recovering  *)
(*   it reads, as for an origin (TASK-476, doc-18). Without it, a          *)
(*   checkpoint since covers the version's segments, which the pass        *)
(*   deletes (NothingNeededGone).                                          *)
(* - versionsCarried (NoVersionsCarried): a takeover's swap names the      *)
(*   versions the head named, as it names its segments. Without it, they   *)
(*   are gone though no writer dropped them (VersionsStay).                *)
(* - versionsAcked (NoVersionsAcked): a head names a version only with the *)
(*   segment its commit closed, by the acknowledgement naming that         *)
(*   segment. Without it, a swap names it as its commit is made, before    *)
(*   its segment lands, a state the head does not hold                     *)
(*   (NothingNeededGone).                                                  *)
(*                                                                         *)
(* Gone with writable forks (one log per cell): forks a writer's commit    *)
(* named in its segment's footer, their children recorded after the        *)
(* acknowledgement by the writer, the next or the parent's deletion, their *)
(* references written first and taken back; failed forks' deletions and    *)
(* their claims; IDs guests named; deletions recovering the cell to record *)
(* its forks; the collector finding forks in their parents' states,        *)
(* recovering cells by each origin, listing records again, keeping records *)
(* and deletions' fences for children whose records were yet to come, and  *)
(* stopping a pass fenced on what it found lost, as it read records before *)
(* the states (TASK-180); and the rules of those.                          *)
(*                                                                         *)
(* Gone with the head (TASK-407), with what they guarded: a create where   *)
(* nothing is as a writer's fence, the fence segment a takeover made, gaps *)
(* filled, void and late segments, the collector's pins of where a writer  *)
(* taken over could still create (TASK-388), readers listing checkpoints   *)
(* again, a deletion's fence and its read of the record again, readers     *)
(* going by the footer of the object at an extent's key rather than their  *)
(* state (TASK-79.18), the collector keeping extents of their own by the   *)
(* segments their keys name, the WAL's rules for fences, and readers       *)
(* holding a commit's runs as a rule, as a fence could leave it unended: a *)
(* head names only what its writer acknowledged, whole commits, and a key  *)
(* only one object.                                                        *)
(*                                                                         *)
(* Where this differs from doc-14 and the code, by what TLC found:         *)
(*                                                                         *)
(* - doc-14 put the WAL after the cell by segments: WAL segments whose     *)
(*   footers recovery read were acknowledged. Here by commits, as doc-7's  *)
(*   recovery on the same host was.                                        *)
(* - doc-27 / doc-33: an acknowledgement writes a state naming a           *)
(*   checkpoint landed (or a state of its own when nothing else is to be   *)
(*   acknowledged), verified via GET of the taking record; writers         *)
(*   relocate, the collector compacts nothing and keeps no moves, and the  *)
(*   taking record is one object.                                          *)
(*                                                                         *)
(* Steps are what the code does between two requests, or merged: a         *)
(* writer's taking claims the taking record, the one object saying whether *)
(* its cell lives (TASK-515), in one step; it reads the checkpoint then,   *)
(* and the segments in a step after. The collector's recoveries read the   *)
(* bucket at once. A checkpoint's PUT lands in a step of its own, while    *)
(* its writer's session lasts, and a state names it in another. A          *)
(* relocation is a commit, made, uploaded and acknowledged as any. Passes  *)
(* overlap if                                                              *)
(* "overlap" is in                                                         *)
(* Can, of any cells, a later one of a cell taking its collector lease;    *)
(* MaxPasses bounds them all. A pass lists its cell; reads its head,       *)
(* giving up on a fork being made, and recovers the cell in a step after;  *)
(* lists its references in the next (referencesRelisted); then deletes.    *)
(* Reads of other cells' objects (a parent's state, a                      *)
(* version's head) are a pass's GETs; it lists only its own cell, and      *)
(* deletes only there, but for the reference it retires, whose key its     *)
(* record gives. Listings are atomic, as before.                           *)
(*                                                                         *)
(* An acknowledgement's GET and its answer are one step but with "ackSplit" *)
(* in Can, and a state lands and counts as it is written but with          *)
(* "lateStates": the models naming them check what lands between (states   *)
(* and segments of writers taken over), the others are makings to a size TLC  *)
(* exhausts (doc-33's steps multiply interleavings: BucketCompaction ran   *)
(* past 20M states unbounded).                                             *)
(*                                                                         *)
(* Can bounds what happens: each kind of step needs its name in it, so     *)
(* that a model checks some at a time and a mutation only what it needs.   *)
(* A commit spans three segments at most, two going on with it, each a     *)
(* run of one                                                              *)
(* extent, the one ending it holding nothing else (the code's may hold its *)
(* frees and more). A segment ends a commit and goes on with the next only *)
(* with "spanOn" in Can. Not modelled: a writer's compaction threshold and *)
(* budget (it relocates any extent of its own segments it may, by choice), *)
(* the spacing of a head's swaps, and PUTs failing.                        *)
(***************************************************************************)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
    Hosts,          \* the hosts
    Cells,          \* cell IDs
    Root,           \* the cell the bucket starts with
    Segs,           \* segments per cell: 0..Segs-1
    MaxTakes,       \* head takings, all cells'
    MaxCommits,     \* commits
    MaxMints,       \* extent IDs minted
    MaxPasses,      \* passes of the collector
    MaxPlaces,      \* placements
    MaxCrashes,     \* host crashes
    Can,            \* the kinds of step the model takes
    None,           \* a model value: nothing
    Rules           \* the protocol's rules in force (all, but in a mutation)

AllRules == {"writerCounts", "writerListsAfter", "writerKeepsRecovery", "writerPrefixes",
             "passPrefixes", "headSwap", "swapsInPlace", "epochKeys", "collectorEpochs", "epochSequences",
             "candidatesFirst", "tokens", "deleteTokens", "forksCheck", "forksPending",
             "collectorAbandons", "walFollows", "acksBetweenCommits", "wholeCommitsKept",
             "references", "forksReferFirst", "referencesHeld", "referencesRelisted",
             "originsKept", "forksRecordFirst", "retirementsMarked",
             "versionsKept", "versionsCarried", "versionsAcked",
             "prefixBeforeGet", "statesTrusted", "collectorReread", "contiguousPrefix",
             "droppedNamed", "collectorToStateEnd", "recordBeforeUpload", "stateBeforeAck",
             "walAcksAfterState", "rereadAfterListing", "makingsKept"}

AllCan == {"transfer", "writerClean", "writerSeen", "commit", "mint", "seg", "own", "free", "relocate", "restore", "delete", "place",
           "checkpoint", "collect", "crash", "disk", "overlap", "span", "spanOn", "cut",
           "deleteRoot", "version", "dropVersion", "state", "ackSplit", "lateStates",
           "slowClaim", "makeLocal", "localFork", "openLazy", "listSplit", "unrecorded"}

ASSUME Rules \subseteq AllRules
ASSUME Can \subseteq AllCan
ASSUME Root \in Cells

Seqs == 0..(Segs - 1)
\* The epochs writers take, and the final one, a deletion's, which no writer takes.
Epochs == 1..MaxTakes
Final == MaxTakes + 1

R(rule) == rule \in Rules

\* The epoch a key names: its writer's (epochKeys); without the rule, none, every writer's at one.
KE(e) == IF R("epochKeys") THEN e ELSE 1

VARIABLES
    \* The bucket.
    seg,        \* seg[b][s][e]: segment s of b by the writer of epoch e, or None
    own,        \* the extents stored on their own: [b, e, s, x], at the key of writer e's segment s
    ckpt,       \* ckpt[b][s][e]: b's checkpoint as of segment s by the writer of epoch e, or None
    head,       \* head[b]: b's taking record (doc-33), its one swapped object (TASK-515), or None:
                \* what made it (a Record's fields), and [epoch, token, holder, opened, runs]: epoch 0
                \* never taken, Final deleted; the holder its taking's, unique; opened the last epoch
                \* whose take finished (0: none); runs[s + 1] the epoch of segment s, for the
                \* segments of the epochs closed before opened
    states,     \* states[b]: b's per-epoch states landed (doc-33), each written once at its key
                \* <<e, n>> by the writer of epoch e: [e, n, end, runs, ckpt, vers, dropped]: the
                \* segments its epoch acknowledged to end, the closed epochs' runs it went on from,
                \* the newest checkpoint <<s, e>> or <<>>, the versions [id, at] (the ID its commit's
                \* footer names, its tag, and the segment it is at), and the IDs of versions dropped
    sinflight,  \* the states' PUTs in flight: [h, b, g, o]
    inflight,   \* the segments' PUTs in flight: [h, b, g, s, o]
    refs,       \* the references of versions' forks, [p, at, c]: under p's cell, naming p, the
                \* version's segment at, and the child c
    marked,     \* the marks of the references retired, [p, at, c], under p's cell, kept
                \* (retirementsMarked): a reference marked is garbage, written again or not
    retired,    \* what happened: the references retired (kept with the bucket's variables, as it
                \* changes with them)
    written,    \* what happened: every <<key, object>> written at a segment's or a checkpoint's
                \* key (KeysWrittenOnce)
    gone,       \* what happened: the cells a pass removed whole, whose IDs, an allocator's, no
                \* restore takes again
    \* The hosts.
    ses,        \* ses[h][b]: h's writer of b, or None
    wal,        \* wal[h][b]: h's WAL of b, a sequence of [s, o]: kept by a crash, or lost
    tok,        \* tok[h][b]: the fencing token of h's placement of b
    proc,       \* proc[h]: h's deletion or restore, or None
    makings,    \* makings[h]: the making records h's disk keeps (makingsKept, board 18522), [b, rec]:
                \* of the cells made on h whose records their makings have not created yet
    \* The collector.
    gc,         \* gc[i]: pass i, of the cell gc[i].cell, whose collector lease epoch is i: a cell's
                \* collector lease is its last pass's
    clean,      \* writer inline cleanup state ("writerClean" \in Can) or paged-handoff state (HandoffSpec)
    \* What happened.
    commits,    \* commits[t]: [cell, parent, seals, free, ver, asked, dropped]: its cell, the commit
                \* before it, what it sealed and freed, whether it makes a version, whether a drop
                \* of it was asked, and whether a drop of it was told done (its state counted)
    nextTag,
    acked,      \* acked[b]: the commits a writer of b acknowledged
    minted,     \* the extent IDs minted
    twice,      \* whether an ID was minted twice
    makers,     \* makers[b]: the makings of b told they made it
    doomed,     \* the makings a deletion of was asked by whoever may
    relocated,  \* what happened: the segments a writer relocated an extent out of
    taken,      \* taken[b]: the highest token that took b's head, -1 if none did
    placed,     \* placed[b]: the last placement's token
    errors,     \* what failed that must not
    seen,       \* what happened that a rule guards against: the reachability models' (Reaches*)
    \* Bounds.
    gen, takes, passes, places, crashes, mints

stateVars == <<states, sinflight>>
bucketVars == <<seg, own, ckpt, head, stateVars, inflight, refs, marked, retired, written, gone>>
hostVars == <<ses, wal, tok, proc, makings>>
truthVars == <<seen, commits, nextTag, acked, minted, twice, makers, doomed, relocated, taken, placed,
              errors>>
countVars == <<gen, takes, passes, places, crashes, mints>>
vars == <<bucketVars, hostVars, gc, truthVars, countVars>>

-----------------------------------------------------------------------------
(* Values.                                                                 *)

Max(S) == CHOOSE x \in S : \A y \in S : x >= y
Min(S) == CHOOSE x \in S : \A y \in S : x <= y
\* Pairs <<epoch, n>>, ordered as sequence numbers are: the epoch's range, then n; and keys
\* <<s, e>> of checkpoints, by s, then e.
GE2(a, b) == a[1] > b[1] \/ (a[1] = b[1] /\ a[2] >= b[2])
Max2(a, b) == IF GE2(a, b) THEN a ELSE b

Put(f, x, v) == [y \in DOMAIN f \cup {x} |-> IF y = x THEN v ELSE f[y]]
Drop(f, x) == [y \in DOMAIN f \ {x} |-> f[y]]
Nothing == [x \in {} |-> None]

\* A record: its kind ("root", "forking", "fork": a version's fork being made, or made), its origin
\* <<parent, at>>, the version a fork is of, <<cell, id>> (<<>> if none); and, not in the bucket's
\* bytes, the commit its cell starts from and the making it is of.
Record(kind, origin, o, base) ==
    [kind |-> kind, origin |-> origin, ver |-> <<>>, base |-> base, maker |-> o,
     epoch |-> 0, token |-> 0, holder |-> 0, opened |-> 0, runs |-> <<>>]

\* Whether the head x is a deleted cell's: of the final epoch.
Deleted(x) == x.epoch = Final

\* The keys of segment s of b by the writer of epoch e, and of b's checkpoint as of s by that
\* writer.
SegKey(b, s, e) == <<"seg", b, s, KE(e)>>
CkptKey(b, s, e) == <<"ckpt", b, s, KE(e)>>
\* The key of b's state n by the writer of epoch e: of its epoch, written once.
StateKey(b, e, n) == <<"state", b, e, n>>
StateKeyOf(x, b) == StateKey(b, x.e, x.n)

\* The object at the key k of a segment, a checkpoint or a state, or None.
Obj(k) == CASE k[1] = "seg" -> seg[k[2]][k[3]][k[4]]
            [] k[1] = "ckpt" -> ckpt[k[2]][k[3]][k[4]]
            [] k[1] = "state" -> LET S == {x \in states[k[2]] : x.e = k[3] /\ x.n = k[4]} IN
                                 IF S = {} THEN None ELSE CHOOSE x \in S : TRUE

\* A state: its extents' locations (the keys holding them), its last commit, its next sequence
\* number, the last segment applied, the runs of the commit the segments applied last went on with
\* (State::begun: [commit, runs], runs the locations of its extents; or None), and, not in the
\* bucket's bytes, the commits applied and whether one was applied twice.
Fresh == [ext |-> Nothing, tip |-> 0, next |-> <<0, 0>>, through |-> -1, begun |-> None,
          hist |-> {}, dup |-> FALSE]

\* A fork's child's state before its segments: what it inherits (State::inheriting: no runs
\* begun).
Inherit(st) == [Fresh EXCEPT !.ext = st.ext, !.tip = st.tip, !.hist = st.hist]

\* Whether segment o, following one that went on with commit t, ends it (Contents::ends): it
\* names it. The code's names a commit of t's writer, t or a later one, the last of those its
\* segment ends; here a segment ends one commit at most, and a commit's segments are its writer's,
\* one after another, so that the one after t's last continuation names t.
Ends(o, t) == o.commit = t
\* Whether it goes on with t, ending no commit (Contents::continues).
Continues(o, t) == o.commit = 0 /\ o.cont # None /\ o.cont.commit = t

\* The locations f, those of g sealed over them.
Over(f, g) == [x \in DOMAIN f \cup DOMAIN g |-> IF x \in DOMAIN g THEN g[x] ELSE f[x]]

\* st, segment s of b, whose object is o, applied. First the runs of the commit the segments
\* before went on with: sealed, if o ends it; else held on (a head names a writer's segments only
\* between its commits, so that o goes on with it). Then o's own; then, if o goes on with a commit,
\* its run held until a segment ends it (State::apply_contents). A state a head or a checkpoint
\* names ends between commits, so that it holds none begun; a WAL's may (wholeCommitsKept). Since
\* the head (TASK-407), no rule: sealed at once, the runs would end the same, the segment ending
\* their commit always named with them (spansHeld's mutation found nothing).
Apply(st, b, s, o) ==
    LET bg == st.begun
        at == SegKey(b, s, o.epoch)
        ended == bg # None /\ Ends(o, bg.commit)
        held == IF ended THEN None ELSE bg
        e0 == IF ended THEN Over(st.ext, bg.runs) ELSE st.ext
        e1 == IF o.ext # None THEN Put(e0, o.ext, at) ELSE e0
        e2 == IF o.own # None THEN Put(e1, o.own, <<"own", b, o.epoch, s>>) ELSE e1
        e3 == IF o.free # None /\ o.free \in DOMAIN e2 THEN Drop(e2, o.free) ELSE e2
        run == IF o.cont = None THEN Nothing ELSE Put(Nothing, o.cont.ext, at)
        begun == IF o.cont = None THEN held
                 ELSE IF held = None THEN [commit |-> o.cont.commit, runs |-> run]
                 ELSE [held EXCEPT !.runs = Over(@, run)]
    IN [st EXCEPT !.ext = e3,
                  !.begun = begun,
                  !.tip = IF o.commit # 0 THEN o.commit ELSE st.tip,
                  !.hist = IF o.commit # 0 THEN st.hist \cup {o.commit} ELSE st.hist,
                  !.dup = st.dup \/ o.commit \in st.hist,
                  !.next = Max2(st.next, o.next),
                  !.through = s]

RECURSIVE ApplyAll(_, _, _)
\* st, the WAL ws applied.
ApplyAll(st, b, ws) ==
    IF ws = <<>> THEN st ELSE ApplyAll(Apply(st, b, ws[1].s, ws[1].o), b, Tail(ws))

CommitsOf(ws) == {ws[i].o.commit : i \in DOMAIN ws} \ {0}

-----------------------------------------------------------------------------
(* Recovery, as one read of the bucket: what invariants and the collector see. *)

RECURSIVE FollowChain(_, _, _, _, _, _)
\* st, b's segments from s to before `to` applied, each at the key of the epoch chain names, every
\* one there, and what that read.
FollowChain(b, st, s, to, chain, t) ==
    IF s >= to THEN [ok |-> TRUE, st |-> st, touched |-> t]
    ELSE LET k == SegKey(b, s, chain[s + 1]) IN
         IF Obj(k) = None THEN [ok |-> FALSE, st |-> st, touched |-> t]
         ELSE FollowChain(b, Apply(st, b, s, Obj(k)), s + 1, to, chain, t \cup {k})

\* The newest of the states S of epoch e, or None. Each view of a cell below is of a set of its
\* states, as a listing found them (`...In`), or of those landed now (`...For`, `NewestState`):
\* a collector's pass lists them in a step before it reads the record again ("listSplit").
NewestIn(S, e) ==
    LET T == {x \in S : x.e = e} IN
    IF T = {} THEN None ELSE CHOOSE x \in T : \A y \in T : x.n >= y.n
\* b's newest state of epoch e landed, or None.
NewestState(b, e) == NewestIn(states[b], e)

\* The epoch readers of b take as its last opened (doc-33, the user's decision of 2026-12-05: no
\* open swap): the newest epoch any state of b landed of; with none, the record's `opened`, which a
\* cell's first take, with nothing to carry, sets in its claim.
OpenedIn(S, rec) ==
    LET E == {x.e : x \in S} IN IF E = {} THEN rec.opened ELSE Max(E)
OpenedFor(b, rec) == OpenedIn(states[b], rec)

\* The runs of the epochs closed before it: its newest state's, which its take wrote (<<>> before
\* any).
RunsIn(S, rec) ==
    LET st == NewestIn(S, OpenedIn(S, rec)) IN IF st = None THEN rec.runs ELSE st.runs
RunsFor(b, rec) == RunsIn(states[b], rec)

\* Whether the segment s of b by the writer of epoch e is there, and the object there.
SegAt(b, s, e) == e \in Epochs /\ s \in Seqs /\ seg[b][s][KE(e)] # None

\* The end of b's segments of epoch e from segment `from` on (the take's walk, doc-33): one after
\* another to the first missing (contiguousPrefix), cut back to the last ending a commit
\* (acksBetweenCommits: a commit begun is never acknowledged). Without contiguousPrefix, to after the
\* last there at all, gaps and all.
WalkEnd(b, e, from) ==
    LET to == IF R("contiguousPrefix")
               THEN Max({k \in from..Segs : \A s \in from..(k - 1) : SegAt(b, s, e)})
               ELSE Max({from} \cup {s + 1 : s \in {s \in Seqs : s >= from /\ SegAt(b, s, e)}})
        whole(k) == \/ k = from \/ ~R("acksBetweenCommits")
                    \/ SegAt(b, k - 1, e) /\ seg[b][k - 1][KE(e)].cont = None
    IN Max({k \in from..to : whole(k)})

\* The cell b as a reader of the record rec finds it (doc-33): the opened epoch F, its newest state
\* (or none), the closed epochs' runs, and F's segments walked past that state's end: its end, the
\* epoch of each segment to there (chain), the newest checkpoint, its versions (the state's, and
\* those the walked segments' footers cut, but those it dropped: droppedNamed) and the dropped.
ViewIn(S, b, rec) ==
    LET F == OpenedIn(S, rec)
        st == NewestIn(S, F)
        rn == RunsIn(S, rec)
        base == IF st = None THEN Len(rn) ELSE st.end
        end == IF F = 0 THEN 0 ELSE WalkEnd(b, F, base)
        cuts == {[id |-> seg[b][s][KE(F)].ver, at |-> s] :
                    s \in {s \in base..(end - 1) : SegAt(b, s, F) /\ seg[b][s][KE(F)].ver # None}}
        dropped == IF st = None THEN {} ELSE st.dropped
    IN [opened |-> F, st |-> st, base |-> base, end |-> end,
        chain |-> rn \o [i \in 1..(end - Len(rn)) |-> F],
        ckpt |-> IF st = None THEN <<>> ELSE st.ckpt,
        vers |-> {v \in (IF st = None THEN {} ELSE st.vers) \cup cuts : v.id \notin dropped},
        dropped |-> dropped,
        touched |-> IF st = None THEN {} ELSE {StateKeyOf(st, b)}]
ViewFor(b, rec) == ViewIn(states[b], b, rec)
CellView(b) == ViewFor(b, head[b])

\* Whether a reader of the record rec may act on b's states (statesTrusted, doc-33): rec live, and
\* its epoch the opened one's, no take mid-way. Without the rule, always.
TrustedIn(S, rec) ==
    rec # None /\ rec.epoch # Final /\ (~R("statesTrusted") \/ rec.epoch = OpenedIn(S, rec))
TrustedFor(b, rec) == TrustedIn(states[b], rec)
Trusted(b) == TrustedFor(b, head[b])

\* The versions a reader of b's record finds: those its opened epoch's newest state names.
ReaderVers(b) ==
    LET st == NewestState(b, OpenedFor(b, head[b])) IN IF st = None THEN {} ELSE st.vers

\* Whether a reader may decide whether the version v, <<cell, id>>, is gone: its cell removed or
\* deleted, or its states trusted; and whether it is: named by no trusted state.
VersionDecided(v) == head[v[1]] = None \/ Deleted(head[v[1]]) \/ Trusted(v[1])
VersionGone(v) == head[v[1]] = None \/ Deleted(head[v[1]])
                  \/ (Trusted(v[1]) /\ ~\E x \in ReaderVers(v[1]) : x.id = v[2])

\* b's checkpoints listed as of segment `at` or before: <<s, e>>.
CkptsTo(b, at) == {k \in Seqs \X Epochs : k[1] <= at /\ ckpt[b][k[1]][k[2]] # None}
\* The newest of the checkpoints K.
Newest(K) == CHOOSE k \in K : \A j \in K : GE2(k, j)

\* The epoch of b's segment s, as its record and states say: of a closed epoch's run, or the
\* opened epoch's after them; and that chain to segment `at`, and what reading it reads.
EpochAt(b, s) ==
    LET rn == RunsFor(b, head[b]) IN IF s < Len(rn) THEN rn[s + 1] ELSE OpenedFor(b, head[b])
ChainTo(b, at) == [i \in 1..(at + 1) |-> EpochAt(b, i - 1)]
RunsTouched(b) ==
    LET st == NewestState(b, OpenedFor(b, head[b])) IN
    IF st = None THEN {} ELSE {StateKeyOf(st, b)}

RECURSIVE StateAt(_, _)
\* b's state as of its segment at, a version's or an origin's: its newest checkpoint to there,
\* listed, or its origin's state, then its segments to there, each of the epoch its runs say; or a
\* failure, something gone.
StateAt(b, at) ==
    LET cs == CkptsTo(b, at)
        t == RunsTouched(b)
    IN
    IF head[b] = None THEN [ok |-> FALSE, st |-> Fresh, touched |-> {}]
    ELSE IF cs # {} THEN
       LET c == Newest(cs)
           k == <<"ckpt", b, c[1], c[2]>>
       IN FollowChain(b, Obj(k), c[1] + 1, at + 1, ChainTo(b, at), {k} \cup t)
    ELSE IF head[b].origin = <<>> THEN
       FollowChain(b, Fresh, 0, at + 1, ChainTo(b, at), {<<"head", b>>} \cup t)
    ELSE LET p == StateAt(head[b].origin[1], head[b].origin[2]) IN
         IF ~p.ok THEN p
         ELSE FollowChain(b, Inherit(p.st), 0, at + 1, ChainTo(b, at),
                          p.touched \cup {<<"head", b>>} \cup t)

Lost == [ok |-> FALSE, st |-> Fresh, end |-> 0, touched |-> {}, ckpt |-> <<>>]

\* b's state, forked from origin, as the view v of it says: its checkpoint, or its origin's state,
\* then the segments after it to v's end. Something named gone, a failure.
RecoverView(b, origin, v) ==
    LET newest == v.ckpt
        with(r) == [ok |-> r.ok, st |-> r.st, end |-> v.end, touched |-> r.touched \cup v.touched,
                    ckpt |-> newest]
    IN IF newest # <<>> THEN
          LET k == CkptKey(b, newest[1], newest[2]) IN
          IF Obj(k) = None THEN Lost
          ELSE with(FollowChain(b, Obj(k), newest[1] + 1, v.end, v.chain, {k}))
       ELSE IF origin = <<>> THEN with(FollowChain(b, Fresh, 0, v.end, v.chain, {}))
       ELSE LET p == StateAt(origin[1], origin[2]) IN
            IF ~p.ok THEN Lost
            ELSE with(FollowChain(b, Inherit(p.st), 0, v.end, v.chain, p.touched))
\* As a reader of the record rec finds it: to the end walked.
RecoverFor(b, origin, rec) == RecoverView(b, origin, ViewFor(b, rec))
Recover(b, origin) == RecoverFor(b, origin, head[b])

\* The view the collector acts on (doc-33): the newest state's reach alone, to its end, its versions
\* the state's; what lies past it, landed, perhaps never acknowledged, it keeps (Ended::ahead),
\* never takes as superseding what its writer's state still reads.
\* Without collectorToStateEnd, to the end walked: a segment landed past the state, not yet
\* acknowledged, relocating an extent, then deletes where the writer's state still reads it.
CollectIn(S, b, rec) ==
    LET v == ViewIn(S, b, rec) IN
    IF ~R("collectorToStateEnd") THEN v ELSE
    [v EXCEPT !.end = v.base, !.chain = SubSeq(v.chain, 1, v.base),
              !.vers = IF v.st = None THEN {} ELSE v.st.vers]

\* Whether b's record is the taking of the writer whose session is s, whole: its epoch, and its
\* holder (a deletion's final record, or a shred, is none's).
Taking(s, b) == head[b] # None /\ head[b].epoch = s.epoch /\ head[b].holder = s.gen

\* Whether segment o's footer names a run of x in its data: of a commit it ends, or of the one it
\* goes on with (Contents::runs).
Runs(o, x) == o.ext = x \/ (o.cont # None /\ o.cont.ext = x)

\* Whether a reader of extent x at loc reads x's bytes: the object at loc's key, there, names it.
Readable(x, loc) ==
    IF loc[1] = "own" THEN [b |-> loc[2], e |-> loc[3], s |-> loc[4], x |-> x] \in own
    ELSE Obj(loc) # None /\ Runs(Obj(loc), x)

-----------------------------------------------------------------------------
(* The truth.                                                              *)

RECURSIVE Anc(_)
\* The commits up to t.
Anc(t) == IF t = 0 THEN {} ELSE {t} \cup Anc(commits[t].parent)

RECURSIVE OwnStart(_, _)
\* Where the path of b's own commits to t starts: the commit before the first.
OwnStart(b, t) == IF t # 0 /\ commits[t].cell = b THEN OwnStart(b, commits[t].parent) ELSE t

RECURSIVE Path(_)
\* The commits to t, oldest first.
Path(t) == IF t = 0 THEN <<>> ELSE Append(Path(commits[t].parent), t)

RECURSIVE MadeBy(_, _)
\* The extents the commits of the path p leave.
MadeBy(p, held) ==
    IF p = <<>> THEN held
    ELSE LET c == commits[p[1]]
         IN MadeBy(Tail(p), IF c.free = None THEN held \cup c.seals
                            ELSE (held \cup c.seals) \ {c.free})

Made == UNION {makers[b] : b \in Cells}

\* A writer's guest's state: what it acknowledged, then its WAL.
View(h, b) == ApplyAll(ses[h][b].st, b, wal[h][b])

\* Whether b's head says it lives: a root, a fork made.
LiveRec(b) == head[b] # None /\ ~Deleted(head[b]) /\ head[b].kind \in {"root", "fork"}

\* The reference of the fork of p's version at its segment at to c, under p's cell (TASK-395).
RefOf(p, at, c) == [p |-> p, at |-> at, c |-> c]

\* The references under cell c.
RefsUnder(c) == {r \in refs : r.p = c}

-----------------------------------------------------------------------------
(* Writers.                                                                *)

Stopped(h, b) == ses' = [ses EXCEPT ![h][b].pc = "stopped"]

\* Whether a write of the writer whose session is s counts: a GET of the record, after the write
\* returned, finds it the writer's taking (headSwap, doc-33). Without the rule, it counts unread.
Counts(s, b) == Taking(s, b) \/ ~R("headSwap")

\* s, the session of a writer of b, its recovery started from what its take froze (s.hckpt, its
\* origin): from the checkpoint, or its origin's state; stopped, what that needs gone.
Started(s, b) ==
    LET p == StateAt(s.origin[1], s.origin[2])
        newest == s.hckpt
    IN IF newest # <<>> THEN
          IF Obj(CkptKey(b, newest[1], newest[2])) = None THEN [s EXCEPT !.pc = "stopped"]
          ELSE [s EXCEPT !.pc = "read", !.st = Obj(CkptKey(b, newest[1], newest[2])),
                         !.at = newest[1] + 1]
       ELSE IF s.origin = <<>> THEN [s EXCEPT !.pc = "read", !.st = Fresh, !.at = 0]
       ELSE IF p.ok THEN [s EXCEPT !.pc = "read", !.st = Inherit(p.st), !.at = 0]
       ELSE [s EXCEPT !.pc = "stopped"]

\* h claims b's record, as a writer of b, of its placement's token, its taking's holder, in one
\* conditional swap of the one object that says whether b lives (TASK-515): to the next epoch, the
\* epoch opened unchanged (F, which it goes on from). Not a deleted cell's, nor a fork's being made;
\* nor, its token higher, a later placement's (tokens). A cell no take opened yet (a root, a fork
\* just made: nothing to carry) opens in the claim itself, its recovery starting from its origin.
ClaimAs(h, b, rec) ==
    /\ takes < MaxTakes
    /\ LET e == rec.epoch + 1
           F == OpenedFor(b, rec)
           fresh == F = 0
           s == [gen |-> gen + 1, pc |-> "walk", epoch |-> e, token |-> tok[h][b],
                 origin |-> rec.origin, from |-> F, st |-> Fresh, at |-> 0, end |-> 0,
                 runs |-> <<>>, chain |-> <<>>, hckpt |-> <<>>, seq |-> 0, next |-> <<0, 0>>,
                 up |-> {}, done |-> {}, open |-> {}, ckptThrough |-> -1, ckptPut |-> None,
                 durable |-> None, vers |-> {}, dropped |-> {}, pdrops |-> {}, get |-> None,
                 sn |-> 0, sput |-> None, dirty |-> FALSE, rec |-> rec, unmade |-> FALSE, lazy |-> FALSE]
       IN /\ head' = [head EXCEPT ![b] = [rec EXCEPT !.epoch = e, !.token = tok[h][b],
                                                   !.holder = gen + 1,
                                                   !.opened = IF fresh THEN e ELSE @]]
          /\ ses' = [ses EXCEPT ![h][b] = IF fresh THEN Started(s, b) ELSE s]
    /\ taken' = [taken EXCEPT ![b] = IF tok[h][b] > @ THEN tok[h][b] ELSE @]
    /\ gen' = gen + 1
    /\ takes' = takes + 1
    /\ UNCHANGED <<seg, own, ckpt, stateVars, inflight, refs, marked, retired, written, gone, wal, makings,
                   tok, proc, gc, clean>>
    /\ UNCHANGED <<seen, commits, nextTag, acked, minted, twice, makers, relocated, doomed, placed, errors>>
    /\ UNCHANGED <<passes, places, crashes, mints>>

\* Whether h may claim b from the record rec, as it read it: rec live, not a deleted cell's nor a
\* fork's being made; nor, its token higher, a later placement's (tokens); h's writer of b, if any,
\* stopped.
Claimable(h, b, rec) ==
    /\ IF ses[h][b] = None THEN TRUE ELSE ses[h][b].pc = "stopped"
    \* A making h kept, resumed first: its opening waits for it (board 18522).
    /\ \A k \in makings[h] : k.b # b
    /\ rec # None /\ ~Deleted(rec) /\ rec.kind \in {"root", "fork"}
    /\ R("tokens") => rec.token <= tok[h][b]

\* A claim, its read and its conditional write in one step; with "slowClaim", two (ClaimRead,
\* ClaimWrite), the cell deleted and removed whole between them (swapsInPlace).
Claim(h, b) == "slowClaim" \notin Can /\ Claimable(h, b, head[b]) /\ ClaimAs(h, b, head[b])

ClaimRead(h, b) ==
    /\ "slowClaim" \in Can /\ takes < MaxTakes /\ Claimable(h, b, head[b])
    /\ ses' = [ses EXCEPT ![h][b] = [pc |-> "claiming", rec |-> head[b], gen |-> 0,
                                     ckptPut |-> None, sput |-> None, get |-> None,
                                     unmade |-> FALSE, lazy |-> FALSE]]
    /\ UNCHANGED <<bucketVars, wal, makings, tok, proc, gc, clean, truthVars, countVars>>

\* Its write, conditional on the record it read (swapsInPlace): the record changed since, it stops.
\* Without the rule, a create-only key per version of the record, which a create finds free once the
\* collector removed the cell whole: the claim brings the removed cell back.
ClaimWrite(h, b) ==
    LET s == ses[h][b] IN
    /\ s # None /\ s.pc = "claiming"
    /\ IF head[b] = s.rec \/ (~R("swapsInPlace") /\ head[b] = None)
       THEN ClaimAs(h, b, s.rec)
       ELSE /\ Stopped(h, b)
            /\ UNCHANGED <<bucketVars, wal, makings, tok, proc, gc, clean, truthVars, countVars>>

\* A writer of b on h open before b's record is in the bucket (doc-33, cells made off the bucket
\* path): epoch 1, the holder g, of h's placement's token, from the state st (Fresh, or a fork's
\* origin's), its record to create rec, made later (unmade) or by its fork's protocol.
LocalSession(h, b, origin, st, g, rec, unmade) ==
    [gen |-> g, pc |-> "ready", epoch |-> 1, token |-> tok[h][b], origin |-> origin, from |-> 0,
     st |-> st, at |-> 0, end |-> 0, runs |-> <<>>, chain |-> <<>>, hckpt |-> <<>>, seq |-> 0,
     next |-> IF R("epochSequences") THEN Max2(st.next, <<1, 0>>) ELSE st.next,
     up |-> {}, done |-> {}, open |-> {}, ckptThrough |-> -1, ckptPut |-> None, durable |-> {},
     vers |-> {}, dropped |-> {}, pdrops |-> {}, get |-> None, sn |-> 0, sput |-> None,
     dirty |-> FALSE, rec |-> rec, unmade |-> unmade, lazy |-> FALSE]

\* h makes the cell c on its own, at the Ordered level (doc-33): c's ID its allocator's, no cell's
\* nor a removed one's; its writer open at once, holding the taking its record will say, the call
\* answered, the record to be created later, in its final form (made, claimed: `opened` 1). With
\* makingsKept, its making kept on h's disk before the call is answered (its making record, board
\* 18522), which a crash of h's process keeps.
MakeLocal(h, c) ==
    /\ "makeLocal" \in Can /\ takes < MaxTakes
    /\ c # Root /\ head[c] = None /\ c \notin gone /\ makers[c] = {}
    /\ \A h2 \in Hosts : ses[h2][c] = None /\ IF proc[h2] = None THEN TRUE ELSE proc[h2].b # c
    /\ \A h2 \in Hosts : \A k \in makings[h2] : k.b # c
    /\ LET g == gen + 1
           r == [Record("root", <<>>, <<"made", c, h>>, 0)
                   EXCEPT !.epoch = 1, !.token = tok[h][c], !.holder = g, !.opened = 1]
       IN /\ ses' = [ses EXCEPT ![h][c] = LocalSession(h, c, <<>>, Fresh, g, r, TRUE)]
          /\ makings' = IF R("makingsKept") THEN [makings EXCEPT ![h] = @ \cup {[b |-> c, rec |-> r]}]
                     ELSE makings
    /\ makers' = [makers EXCEPT ![c] = @ \cup {<<"made", c, h>>}]
    /\ taken' = [taken EXCEPT ![c] = IF tok[h][c] > @ THEN tok[h][c] ELSE @]
    /\ seen' = seen \cup {"localMade"}
    /\ gen' = gen + 1 /\ takes' = takes + 1
    /\ UNCHANGED <<bucketVars, wal, tok, proc, gc, clean, passes, places, crashes, mints>>
    /\ UNCHANGED <<commits, nextTag, acked, minted, twice, doomed, relocated, placed, errors>>

\* The background create of a cell made on h alone: its record, in its final form, at a key no
\* other cell's (create-if-absent). Found there, or the ID removed, the writer stops. Its making
\* ended either way, its making record removed.
CreateRecord(h, b) ==
    LET s == ses[h][b] IN
    /\ s # None /\ s.pc = "ready" /\ s.unmade
    /\ IF head[b] = None /\ b \notin gone
       THEN /\ head' = [head EXCEPT ![b] = s.rec]
            /\ ses' = [ses EXCEPT ![h][b].unmade = FALSE]
       ELSE Stopped(h, b) /\ UNCHANGED head
    /\ makings' = [makings EXCEPT ![h] = {k \in @ : k.b # b}]
    /\ UNCHANGED <<seg, own, ckpt, stateVars, inflight, refs, marked, retired, written, gone, wal,
                   tok, proc, gc, clean, truthVars, countVars>>

\* A making h's disk kept (makingsKept, board 18522), its process gone since, resumed as h boots
\* again: the record of the cell made on h created, in the form it was planned in, unless one is
\* there, or the ID removed, which ends it without; its making record removed. Its next writer
\* there takes it as any (Claim), its WAL recovered on.
ResumeMaking(h, b) ==
    /\ \E k \in makings[h] :
         /\ k.b = b /\ ses[h][b] = None
         /\ IF head[b] = None /\ b \notin gone
            THEN head' = [head EXCEPT ![b] = k.rec]
            ELSE UNCHANGED head
         /\ makings' = [makings EXCEPT ![h] = @ \ {k}]
    /\ seen' = seen \cup {"makingResumed"}
    /\ UNCHANGED <<seg, own, ckpt, stateVars, inflight, refs, marked, retired, written, gone, ses,
                   wal, tok, proc, gc, clean, countVars>>
    /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, doomed, relocated, taken, placed,
                   errors>>

\* The take freezes where F ends, once, in one read of the bucket (its GETs and LISTs one after
\* another are this read: a write landing between them is one landing after): F's newest state,
\* then F's segments walked past its end. What it carries: the runs to there, the checkpoint, the
\* versions (versionsCarried) and the dropped. Then its recovery starts.
Freeze(h, b) ==
    LET s == ses[h][b]
        F == s.from
        st == NewestState(b, F)
        rn == IF st = None THEN s.rec.runs ELSE st.runs
        base == IF st = None THEN Len(rn) ELSE st.end
        end == WalkEnd(b, F, base)
        cuts == {[id |-> seg[b][q][KE(F)].ver, at |-> q] :
                    q \in {q \in base..(end - 1) : SegAt(b, q, F) /\ seg[b][q][KE(F)].ver # None}}
        dropped == IF st = None THEN {} ELSE st.dropped
        vers == {v \in (IF st = None THEN {} ELSE st.vers) \cup cuts : v.id \notin dropped}
        chain == rn \o [i \in 1..(end - Len(rn)) |-> F]
    IN /\ s # None /\ s.pc = "walk"
       /\ ses' = [ses EXCEPT ![h][b] =
                    Started([s EXCEPT !.end = end, !.runs = chain, !.chain = chain,
                                      !.hckpt = IF st = None THEN <<>> ELSE st.ckpt,
                                      !.vers = IF R("versionsCarried") THEN vers ELSE {},
                                      !.dropped = dropped], b)]
       /\ seen' = IF \E q \in Seqs : q >= end /\ SegAt(b, q, F) THEN seen \cup {"pastEndWalked"}
                  ELSE seen
       /\ UNCHANGED <<bucketVars, wal, makings, tok, proc, gc, clean, countVars>>
       /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, doomed, relocated, taken,
                      placed, errors>>

RECURSIVE Restamp(_, _, _, _)
\* The WAL's segments R restamped on the chain of epoch e from segment q, minting on from next:
\* their data unchanged, new footers.
Restamp(Rs, q, e, next) ==
    IF Rs = <<>> THEN <<>>
    ELSE LET o == [Rs[1].o EXCEPT !.epoch = e, !.next = Max2(@, next)]
         IN <<[s |-> q, o |-> o]>> \o Restamp(Tail(Rs), q + 1, e, o.next)

\* The first commit segment o is of: the one it ends, or the one it goes on with.
SegCommit(o) == IF o.commit # 0 THEN o.commit ELSE o.cont.commit

\* h's writer of b, whose session s recovered the cell to its head's end, opened: the head read
\* again (epochSequences), and the chain, minting from the epoch's range. Then its WAL put after
\* the cell's end (wal::rebase), by commits: the WAL's segments to the one ending the cell's last
\* commit, if it is one of the WAL's, acknowledged; the rest restamped after the head's end, if
\* the cell's last commit is one of the WAL's or the commit the WAL started from (walFollows);
\* otherwise the WAL diverged, and is dropped. By commits, not by the keys the head names: a cell
\* keeps what it restamps in memory alone, its footers on disk naming the keys of an earlier
\* stamping after a crash. The commit the WAL started from, its first segment's commit's parent,
\* the WAL keeps. The cell keeps the restamped footers in memory alone (TASK-165.9): a crash
\* after finds them stamped as before, which the next opening restamps by the same commits, its
\* own chain, and Max2 with a later floor, to what this would have: so the WAL here holds them
\* restamped. The WAL's segments replayed over the state must end every commit they go on with,
\* or the cell refuses to open (cell/opening.rs: "log ends inside a commit"), its local recovery having
\* kept a commit begun.
Opened(h, b, s) ==
    LET floor == IF R("epochSequences") THEN <<s.epoch, 0>> ELSE <<0, 0>>
        next == Max2(s.st.next, floor)
        ws == wal[h][b]
        base == IF ws = <<>> THEN 0 ELSE commits[SegCommit(ws[1].o)].parent
        \* The guest's last commit as of the WAL's first j segments (Wal::heads): the last any of
        \* them makes, or the WAL's base.
        tipAt(j) == LET C == {i \in 1..j : ws[i].o.commit # 0} IN
                    IF C = {} THEN base ELSE ws[Max(C)].o.commit
        at == {j \in 0..Len(ws) : tipAt(j) = s.st.tip}
        follows == at # {}
        k == IF follows THEN Min(at) ELSE 0
        A == SubSeq(ws, 1, k)
        Rs == SubSeq(ws, k + 1, Len(ws))
        keep == Rs # <<>> /\ (follows \/ ~R("walFollows"))
        new == IF keep THEN Restamp(Rs, s.seq, s.epoch, next) ELSE <<>>
    \* A lazy open (openLazy) reads nothing: the record is read again by its first
    \* acknowledgement's GET, or by its first state's.
    IN IF (R("epochSequences") /\ ~s.lazy /\ ~Taking(s, b)) \/ s.seq + Len(new) > Segs
       THEN /\ ses' = [ses EXCEPT ![h][b] = [s EXCEPT !.pc = "stopped"]]
            /\ UNCHANGED <<wal, makings, acked, errors>>
       ELSE IF ApplyAll(s.st, b, new).begun # None
       THEN /\ ses' = [ses EXCEPT ![h][b] = [s EXCEPT !.pc = "stopped"]]
            /\ errors' = errors \cup {"a store's log ends inside a commit"}
            /\ UNCHANGED <<wal, makings, acked>>
       ELSE /\ wal' = [wal EXCEPT ![h][b] = new]
            /\ UNCHANGED makings
            /\ acked' = [acked EXCEPT ![b] = @ \cup CommitsOf(A)]
            /\ ses' = [ses EXCEPT ![h][b] =
                         [s EXCEPT !.pc = "ready",
                                   !.durable = {new[i].s : i \in DOMAIN new},
                                   !.seq = s.seq + Len(new),
                                   !.next = IF new = <<>> THEN next ELSE new[Len(new)].o.next]]
            \* Diverged, the WAL dropped, though no other writer's commit moved the cell on: its
            \* last is one of the WAL's, or the WAL's base.
            /\ errors' = IF Rs # <<>> /\ ~keep /\ s.st.tip \in CommitsOf(ws) \cup {base}
                         THEN errors \cup {"a WAL diverged from a cell holding its commits"}
                         ELSE errors

\* Recovery's segments, those the take froze after its checkpoint, each at its key; something
\* named gone, the writer stops (taken since, or the bucket lost it: NothingNeededGone). Then a
\* cell opened in its claim is open; any other writes its first state, or, with "openLazy", is open
\* at once, its first state written after (LazyState), counted before it acknowledges anything; but
\* only on a host whose WAL holds nothing of the cell (walAcksAfterState). A host holding some (it
\* wrote the cell before) opens eagerly: its WAL's prefix the cell holds is acknowledged and trimmed
\* by the open, which a lazy one may not do before its state counts. TLC found the loss if it did
\* (BucketLazyOpen: a late state of the epoch before is the newest, a taker going on from it lacks
\* those commits); review 708 the loss of keeping them unacknowledged but trimmed (a crash, the
\* disk intact, leaves no copy). A taker on another host, the case the lazy open is for, has none.
RecoverRead(h, b) ==
    LET s == ses[h][b]
        r == FollowChain(b, s.st, s.at, s.end, s.chain, {})
        s1 == [s EXCEPT !.st = r.st, !.seq = s.end]
    IN /\ s # None /\ s.pc = "read"
       /\ IF ~r.ok THEN Stopped(h, b) /\ UNCHANGED <<wal, makings, acked, errors>>
          ELSE IF s.from = 0 THEN Opened(h, b, s1)
          ELSE IF "openLazy" \in Can /\ (wal[h][b] = <<>> \/ ~R("walAcksAfterState"))
          THEN Opened(h, b, [s1 EXCEPT !.lazy = TRUE])
          ELSE /\ ses' = [ses EXCEPT ![h][b] = [s1 EXCEPT !.pc = "state"]]
               /\ UNCHANGED <<wal, makings, acked, errors>>
       /\ UNCHANGED <<bucketVars, tok, proc, gc, clean, countVars>>
       /\ UNCHANGED <<seen, commits, nextTag, minted, twice, makers, relocated, doomed, taken, placed>>

\* The state the writer whose session is s writes next, its n-th: what it acknowledged, the runs it
\* went on from, its checkpoint named, its versions and those dropped (droppedNamed).
StateOf(s, ck) ==
    [e |-> s.epoch, n |-> s.sn, end |-> s.end, runs |-> s.runs, ckpt |-> ck, vers |-> s.vers,
     dropped |-> IF R("droppedNamed") THEN s.dropped ELSE {}]

\* The take's first state: its PUT in flight.
OpenState(h, b) ==
    LET s == ses[h][b] IN
    /\ s # None /\ s.pc = "state"
    /\ LET o == StateOf(s, s.hckpt)
           late == "lateStates" \in Can
       IN /\ IF late THEN /\ sinflight' = sinflight \cup {[h |-> h, b |-> b, g |-> s.gen, o |-> o]}
                           /\ UNCHANGED <<states, written>>
             ELSE /\ states' = [states EXCEPT ![b] = @ \cup {o}]
                  /\ written' = written \cup {<<StateKeyOf(o, b), o>>}
                  /\ UNCHANGED sinflight
          /\ ses' = [ses EXCEPT ![h][b] = [s EXCEPT !.pc = "opening", !.sn = 1,
                                                   !.sput = [n |-> 0, landed |-> ~late, drops |-> {}]]]
    /\ UNCHANGED <<seg, own, ckpt, head, inflight, refs, marked, retired, gone,
                   wal, makings, tok, proc, gc, clean, truthVars, countVars>>

\* The take's open, once its first state landed: a GET of the record finds it its claim still
\* (doc-33, no open swap: the state landed is the open, readers taking the newest epoch with a
\* state as the cell's). Then the writer opened. Failing, it stops, having acknowledged nothing.
OpenGet(h, b) ==
    LET s == ses[h][b] IN
    /\ s # None /\ s.pc = "opening" /\ s.sput.landed
    /\ IF ~Taking(s, b) THEN /\ Stopped(h, b) /\ UNCHANGED <<wal, makings, acked, errors>>
                             /\ seen' = seen \cup {"openRefused"}
       \* A host back with a WAL of the cell opening eagerly (walAcksAfterState), its open about
       \* to acknowledge and trim a WAL commit the cell holds: ReachesEagerReturn.
       ELSE /\ seen' = IF /\ "openLazy" \in Can
                          /\ \E i \in DOMAIN wal[h][b] : SegCommit(wal[h][b][i].o) \in Anc(s.st.tip)
                       THEN seen \cup {"eagerReturn"} ELSE seen
            /\ Opened(h, b, [s EXCEPT !.sput = None])
    /\ UNCHANGED <<bucketVars, tok, proc, gc, clean, countVars>>
    /\ UNCHANGED <<commits, nextTag, minted, twice, makers, relocated, doomed, taken, placed>>

Ready(h, b) == ses[h][b] # None /\ ses[h][b].pc = "ready"

\* A lazy open's first state (openLazy): written by a writer already open, its PUT in flight while
\* its segments upload, naming the end its take froze (it acknowledged nothing yet: stateBeforeAck),
\* its runs, the checkpoint and versions carried, and drops made since the open. It counts by the
\* GET of its first acknowledgement (AckApplyWith) or one of its own (StateCount).
LazyState(h, b) ==
    LET s == ses[h][b]
        o == StateOf(s, s.hckpt)
        late == "lateStates" \in Can
    IN /\ Ready(h, b) /\ s.lazy /\ s.sput = None /\ s.sn = 0
       /\ IF late THEN /\ sinflight' = sinflight \cup {[h |-> h, b |-> b, g |-> s.gen, o |-> o]}
                       /\ UNCHANGED <<states, written>>
          ELSE /\ states' = [states EXCEPT ![b] = @ \cup {o}]
               /\ written' = written \cup {<<StateKeyOf(o, b), o>>}
               /\ UNCHANGED sinflight
       /\ ses' = [ses EXCEPT ![h][b] = [s EXCEPT !.sn = 1, !.pdrops = {}, !.dirty = FALSE,
                                                !.sput = [n |-> 0, landed |-> ~late, drops |-> s.pdrops]]]
       /\ UNCHANGED <<seg, own, ckpt, head, inflight, refs, marked, retired, gone,
                      wal, makings, tok, proc, gc, clean, truthVars, countVars>>

\* Whether the writer whose session is s may send an acknowledgement's GET: a lazy open's first
\* state landed first (stateBeforeAck), so that the GET counts it with the prefix. Without the rule,
\* a lazy writer acknowledges with no state of its epoch: a taker after it goes on from the epoch
\* before, past the end this one froze and built on.
MayAck(s) == R("stateBeforeAck") => (~s.lazy \/ (s.sput # None /\ s.sput.landed))

\* Whether a GET sent now counts the writer's lazy first state too.
CountsFirst(s) == s.lazy /\ s.sput # None /\ s.sput.landed

\* The guest mints an extent ID, from the chain's next sequence number.
Mint(h, b) ==
    LET s == ses[h][b]
        x == <<b, s.next[1], s.next[2]>>
    IN /\ "mint" \in Can /\ Ready(h, b) /\ mints < MaxMints
       /\ twice' = (twice \/ x \in minted)
       /\ minted' = minted \cup {x}
       /\ ses' = [ses EXCEPT ![h][b].open = @ \cup {x}, ![h][b].next = <<@[1], @[2] + 1>>]
       /\ mints' = mints + 1
       /\ UNCHANGED <<bucketVars, wal, makings, tok, proc, gc, clean>>
       /\ UNCHANGED <<seen, commits, nextTag, acked, makers, relocated, doomed, taken, placed, errors>>
       /\ UNCHANGED <<gen, takes, passes, places, crashes>>

\* What a commit does, besides committing: make a version, the cell quiescent, sealing nothing;
\* seal an open extent into its segment or on its own; free an extent its guest holds; or seal one
\* or two open extents where they were written, in segments filled since the last commit that go
\* on with it, one each, the commit ending in the next (a commit spanning segments: TASK-92.41,
\* segments::Phase::Full). With "spanOn", the first of those segments may be the WAL's last,
\* ending the commit before, not uploaded: it filled after that commit, before this one
\* (Segments::record: "the first alone may hold commits, those made before it filled").
Ops(h, b) ==
    LET s == ses[h][b]
        v == View(h, b)
        op(k, x) == [k |-> k, x |-> x, xs |-> <<>>, on |-> FALSE]
        span(xs, on) == [k |-> "span", x |-> None, xs |-> xs, on |-> on]
        ws == wal[h][b]
        ons == {FALSE} \cup (IF /\ "spanOn" \in Can /\ ws # <<>>
                                 /\ ws[Len(ws)].s \notin s.up /\ ws[Len(ws)].o.cont = None
                              THEN {TRUE} ELSE {})
        open == IF "span" \in Can THEN s.open ELSE {}
        \* What the writer may relocate (doc-27): extents of its own cell's segments acknowledged,
        \* live in its guest's view, where its state acknowledged has them.
        movable == IF "relocate" \notin Can THEN {}
                   ELSE {x \in DOMAIN s.st.ext \cap DOMAIN v.ext :
                           s.st.ext[x][1] = "seg" /\ s.st.ext[x][2] = b /\ v.ext[x] = s.st.ext[x]}
    IN (IF "commit" \in Can THEN {op("plain", None)} ELSE {})
       \* A version's commit (TASK-476): of a quiescent cell, sealing nothing.
       \cup (IF "version" \in Can /\ s.open = {} THEN {op("version", None)} ELSE {})
       \cup {op("seg", x) : x \in IF "seg" \in Can THEN s.open ELSE {}}
       \* A relocation (doc-27): the writer's own commit, copying a live extent's bytes into its
       \* segment, which names it there, as a seal does; its guest's state unchanged.
       \cup {op("relocate", x) : x \in movable}
       \cup {op("own", x) : x \in IF "own" \in Can THEN s.open ELSE {}}
       \cup {op("free", x) : x \in IF "free" \in Can THEN DOMAIN v.ext ELSE {}}
       \cup {span(<<x>>, on) : x \in open, on \in ons}
       \cup {span(<<x, y>>, on) : <<x, y>> \in {p \in open \X open : p[1] # p[2]}, on \in ons}

\* A commit: segments of the WAL, stamped by the chain: those going on with it, if it spans
\* segments (Contents::continued, each naming the commit and its run there), the first perhaps
\* the WAL's last, then the one it ends in. A relocation's commit names the extent it copies, as a
\* seal does, which held it already: the commits' extents are the same.
Commit(h, b) ==
    LET s == ses[h][b]
        t == nextTag
        ws == wal[h][b]
    IN /\ Ready(h, b) /\ t <= MaxCommits
       /\ \E op \in Ops(h, b) :
            LET on == IF op.on THEN 1 ELSE 0
                n == Len(op.xs) - on
                cont(i) == [commit |-> t, ext |-> op.xs[i]]
                part(i) == [s |-> s.seq + i - 1,
                            o |-> [epoch |-> s.epoch, commit |-> 0, ext |-> None, own |-> None,
                                   free |-> None, next |-> s.next, ver |-> None,
                                   cont |-> cont(i + on)]]
                before == IF op.on THEN [ws EXCEPT ![Len(ws)].o.cont = cont(1)] ELSE ws
                o == [epoch |-> s.epoch,
                      commit |-> t,
                      ext |-> IF op.k \in {"seg", "relocate"} THEN op.x ELSE None,
                      own |-> IF op.k = "own" THEN op.x ELSE None,
                      free |-> IF op.k = "free" THEN op.x ELSE None,
                      next |-> s.next,
                      ver |-> IF op.k = "version" THEN t ELSE None,
                      cont |-> None]
                xs == {op.xs[i] : i \in DOMAIN op.xs}
                \* Without versionsAcked, the version named as its commit is made: by the next
                \* swap of the head, whatever it acknowledges.
                early == IF op.k = "version" /\ ~R("versionsAcked")
                         THEN {[id |-> t, at |-> s.seq + n]} ELSE {}
            IN /\ s.seq + n < Segs
               /\ wal' = [wal EXCEPT ![h][b] = before \o [i \in 1..n |-> part(i)]
                                                 \o <<[s |-> s.seq + n, o |-> o]>>]
               /\ UNCHANGED makings
               /\ ses' = [ses EXCEPT ![h][b] =
                            [s EXCEPT !.seq = @ + n + 1, !.open = @ \ ({op.x} \cup xs),
                                      !.vers = @ \cup early, !.dirty = @ \/ early # {}]]
               /\ commits' = [commits EXCEPT ![t] = [cell |-> b, parent |-> View(h, b).tip,
                                                      seals |-> IF op.k \in {"seg", "own", "relocate"}
                                                                THEN {op.x} ELSE xs,
                                                      free |-> o.free,
                                                      ver |-> op.k = "version",
                                                      asked |-> FALSE, dropped |-> FALSE]]
               /\ relocated' = IF op.k = "relocate" THEN relocated \cup {s.st.ext[op.x]}
                               ELSE relocated
       /\ nextTag' = t + 1
       /\ UNCHANGED <<bucketVars, tok, proc, gc, clean>>
       /\ UNCHANGED <<seen, acked, minted, twice, makers, doomed, taken, placed, errors, countVars>>

\* The upload of the WAL's next segment: its extent of its own created, then its PUT in flight.
Upload(h, b) ==
    LET s == ses[h][b]
        ws == wal[h][b]
        I == {i \in DOMAIN ws : ws[i].s \notin s.up}
        w == ws[Min(I)]
    IN /\ Ready(h, b) /\ I # {}
       \* Nothing of a cell reaches the bucket before its record, made (recordBeforeUpload): the
       \* collector deletes the objects of a cell with no record, and a fork's not made yet may fail.
       /\ R("recordBeforeUpload") =>
             /\ ~s.unmade /\ head[b] # None /\ head[b].kind \in {"root", "fork"}
       /\ own' = IF w.o.own = None THEN own
                 ELSE own \cup {[b |-> b, e |-> w.o.epoch, s |-> w.s, x |-> w.o.own]}
       /\ inflight' = inflight \cup {[h |-> h, b |-> b, g |-> s.gen, s |-> w.s, o |-> w.o]}
       /\ ses' = [ses EXCEPT ![h][b].up = @ \cup {w.s}]
       /\ seen' = IF s.lazy /\ s.sput = None THEN seen \cup {"uploadBeforeState"} ELSE seen
       /\ UNCHANGED <<seg, ckpt, head, stateVars, refs, marked, retired, written, gone, wal, makings, tok,
                      proc, gc, clean, countVars>>
       /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, doomed, relocated, taken,
                      placed, errors>>

\* A PUT lands, whenever, though its writer has gone: at its key, its writer's alone, over what
\* is there (nothing, or its own); its writer, if it still is, told. A writer's PUTs land in any
\* order, in every model ("landInOrder", which landed them earliest first to keep BucketTakeovers
\* to a size Java TLC exhausted, went with tlx, 2026-12-06).
Land(m) ==
    LET s == ses[m.h][m.b]
        mine == s # None /\ s.gen = m.g /\ s.pc # "stopped"
        k == SegKey(m.b, m.s, m.o.epoch)
    IN /\ inflight' = inflight \ {m}
       /\ seg' = [seg EXCEPT ![m.b][m.s][k[4]] = m.o]
       /\ written' = written \cup {<<k, m.o>>}
       /\ ses' = IF mine THEN [ses EXCEPT ![m.h][m.b].done = @ \cup {m.s}] ELSE ses
       /\ UNCHANGED <<own, ckpt, head, stateVars, refs, marked, retired, gone, wal, makings, tok, proc, gc, clean,
                      truthVars, countVars>>

\* The WAL's prefix an acknowledgement would name now: landed, one segment after another from its
\* start, to the last going on with no commit (acksBetweenCommits, Writer::acknowledge): a commit
\* spanning segments is acknowledged with the one it ends in, so that the state acknowledged, which
\* states and checkpoints name, holds no commit begun, and the WAL keeps it whole.
AckPrefix(h, b) ==
    LET s == ses[h][b]
        ws == wal[h][b]
    IN Max({k \in 0..Len(ws) : /\ \A i \in 1..k : ws[i].s \in s.done
                               /\ k = 0 \/ ws[k].o.cont = None \/ ~R("acksBetweenCommits")})

\* An acknowledgement's GET (doc-33): sent once the prefix's PUTs returned, the prefix fixed as it is
\* sent; it reads the record, whether it is the writer's taking still (headSwap). No write: nothing
\* swaps the record on a commit.
AckGet(h, b) ==
    LET s == ses[h][b] IN
    /\ "ackSplit" \in Can
    /\ Ready(h, b) /\ s.get = None /\ AckPrefix(h, b) > 0 /\ MayAck(s)
    /\ ses' = [ses EXCEPT ![h][b].get = [n |-> AckPrefix(h, b), ok |-> Counts(s, b),
                                         first |-> CountsFirst(s)]]
    /\ UNCHANGED <<bucketVars, wal, makings, tok, proc, gc, clean, truthVars, countVars>>

\* Its answer: the record the writer's taking, the prefix acknowledged, its commits told uploaded,
\* the versions its segments cut its (versionsAcked), for its next state to name; else the writer
\* stops, taken over. The prefix the one fixed as the GET was sent (prefixBeforeGet); without the
\* rule, the one landed by the answer, a segment landing after the GET among it. Told uploaded
\* before the WAL's record of it on the host's disk trims it (board 16616): with "unrecorded",
\* that record may fail, and the writer stops, its WAL whole, as a crash before it leaves it too.
AckApplyWith(h, b, g) ==
    LET s == ses[h][b]
        ws == wal[h][b]
        \* The lazy first state counted by this GET, unless a GET of its own counted it since.
        first == g.first /\ s.lazy /\ s.sput # None
        n == IF R("prefixBeforeGet") THEN g.n ELSE AckPrefix(h, b)
        P == SubSeq(ws, 1, n)
        V == IF R("versionsAcked")
             THEN {[id |-> P[i].o.ver, at |-> P[i].s] :
                     i \in {i \in 1..n : P[i].o.ver # None /\ P[i].o.ver \notin s.dropped}}
             ELSE {}
        s2 == [s EXCEPT !.st = ApplyAll(s.st, b, P),
                        !.end = P[n].s + 1,
                        !.chain = @ \o [i \in 1..n |-> P[i].o.epoch],
                        !.vers = @ \cup V,
                        !.dirty = @ \/ V # {},
                        !.get = None,
                        !.lazy = @ /\ ~first,
                        !.sput = IF first THEN None ELSE @]
    IN /\ Ready(h, b)
       /\ IF ~g.ok THEN Stopped(h, b) /\ UNCHANGED <<wal, makings, acked>>
          ELSE /\ \E recorded \in IF "unrecorded" \in Can THEN BOOLEAN ELSE {TRUE} :
                    IF recorded
                    THEN /\ wal' = [wal EXCEPT ![h][b] = SubSeq(ws, n + 1, Len(ws))]
                         /\ UNCHANGED makings
                         /\ ses' = [ses EXCEPT ![h][b] = s2]
                    ELSE /\ ses' = [ses EXCEPT ![h][b] = [s2 EXCEPT !.pc = "stopped"]]
                         /\ UNCHANGED <<wal, makings>>
               /\ acked' = [acked EXCEPT ![b] = @ \cup CommitsOf(P)]
               \* A lazy first state counted with it: the drops it names told done.
               /\ commits' = IF first
                             THEN [t \in DOMAIN commits |->
                                     IF t \in s.sput.drops THEN [commits[t] EXCEPT !.dropped = TRUE]
                                     ELSE commits[t]]
                             ELSE commits
       /\ seen' = seen \cup (IF ~g.ok THEN {"ackRefused"} ELSE {})
                       \cup (IF AckPrefix(h, b) > g.n THEN {"landedAfterGet"} ELSE {})
                       \cup (IF g.ok /\ first THEN {"ackOpened"} ELSE {})
                       \cup (IF g.ok /\ ses'[h][b].pc = "stopped" THEN {"ackUnrecorded"} ELSE {})
       /\ ~g.ok => UNCHANGED commits
       /\ UNCHANGED <<bucketVars, tok, proc, gc, clean, countVars>>
       /\ UNCHANGED <<nextTag, minted, twice, makers, relocated, doomed, taken, placed, errors>>

AckApply(h, b) == ses[h][b] # None /\ ses[h][b].get # None /\ AckApplyWith(h, b, ses[h][b].get)

\* Without "ackSplit", the GET and its answer in one step: what lands between them is the models'
\* that name it (NoPrefixBeforeGet, ReachesLandedAfterGet), the others kept to a size TLC exhausts.
AckNow(h, b) ==
    LET s == ses[h][b] IN
    /\ "ackSplit" \notin Can
    /\ Ready(h, b) /\ s.get = None /\ AckPrefix(h, b) > 0 /\ MayAck(s)
    /\ AckApplyWith(h, b, [n |-> AckPrefix(h, b), ok |-> Counts(s, b), first |-> CountsFirst(s)])

\* The writer drops a version (Writer::drop_versions), acknowledged or cut by a segment of its WAL
\* yet to be: named no more by its next state, which says it dropped it (droppedNamed), nor by the
\* acknowledgement of its segment (the writer's `dropped`); told dropped once that state counts.
DropVersion(h, b) ==
    LET s == ses[h][b]
        ws == wal[h][b]
        pending == {[id |-> ws[i].o.ver, at |-> ws[i].s] :
                      i \in {i \in DOMAIN ws : ws[i].o.ver # None /\ ws[i].o.ver \notin s.dropped}}
    IN
    /\ "dropVersion" \in Can /\ Ready(h, b)
    /\ \E v \in s.vers \cup pending :
         /\ ses' = [ses EXCEPT ![h][b] = [s EXCEPT !.vers = @ \ {v}, !.dropped = @ \cup {v.id},
                                                   !.pdrops = @ \cup {v.id}, !.dirty = TRUE]]
         /\ commits' = [commits EXCEPT ![v.id].asked = TRUE]
         /\ seen' = IF v \in pending THEN seen \cup {"droppedPastEnd"} ELSE seen
    /\ UNCHANGED <<bucketVars, wal, makings, tok, proc, gc, clean, countVars>>
    /\ UNCHANGED <<nextTag, acked, minted, twice, makers, relocated, doomed, taken, placed, errors>>

\* A checkpoint as of the last segment acknowledged: its PUT made.
Checkpoint(h, b) ==
    LET s == ses[h][b]
        q == s.st.through
    IN /\ "checkpoint" \in Can /\ Ready(h, b) /\ q >= 0 /\ q > s.ckptThrough /\ s.ckptPut = None
       /\ ses' = [ses EXCEPT ![h][b].ckptThrough = q,
                             ![h][b].ckptPut = [q |-> q, st |-> s.st, landed |-> FALSE]]
       /\ UNCHANGED <<bucketVars, wal, makings, tok, proc, gc, clean, truthVars, countVars>>

\* The checkpoint's PUT lands, at its writer's key, whenever while its writer's session lasts,
\* though it stopped.
CheckpointLand(h, b) ==
    LET s == ses[h][b]
        k == CkptKey(b, s.ckptPut.q, s.epoch)
    IN /\ s # None /\ s.ckptPut # None /\ ~s.ckptPut.landed
       /\ ckpt' = [ckpt EXCEPT ![b][s.ckptPut.q][k[4]] = s.ckptPut.st]
       /\ written' = written \cup {<<k, s.ckptPut.st>>}
       /\ ses' = [ses EXCEPT ![h][b].ckptPut.landed = TRUE]
       /\ UNCHANGED <<seg, own, head, stateVars, inflight, refs, marked, retired, gone, wal, makings, tok,
                      proc, gc, clean, truthVars, countVars>>

\* The writer's next state, built on what it holds (each on the one before, one at a time): its PUT
\* in flight, naming what it acknowledged, its checkpoint landed (doc-27 step 4's naming, now a
\* state's), its versions and those dropped. Written when something is to be named (a version cut
\* or dropped, a checkpoint), or, with "state", whenever: a few hundred segments on, a close.
WriteState(h, b) ==
    LET s == ses[h][b]
        named == s.ckptPut # None /\ s.ckptPut.landed
        ck == IF named THEN <<s.ckptPut.q, s.epoch>> ELSE s.hckpt
        s2 == [s EXCEPT !.sn = @ + 1, !.hckpt = ck, !.dirty = FALSE, !.pdrops = {},
                        !.ckptPut = IF named THEN None ELSE @]
        o == StateOf(s, ck)
    IN /\ Ready(h, b) /\ s.sput = None /\ s.sn <= Segs /\ ~s.lazy
       /\ s.dirty \/ named \/ "state" \in Can
       /\ IF "lateStates" \in Can THEN
             /\ sinflight' = sinflight \cup {[h |-> h, b |-> b, g |-> s.gen, o |-> o]}
             /\ ses' = [ses EXCEPT ![h][b] =
                          [s2 EXCEPT !.sput = [n |-> s.sn, landed |-> FALSE, drops |-> s.pdrops]]]
             /\ UNCHANGED <<states, written, truthVars>>
          ELSE
             /\ UNCHANGED sinflight
             \* Without "lateStates", the state lands and counts in one step: states landing late
             \* are the models' that name it, the others kept to a size TLC exhausts.
             /\ states' = [states EXCEPT ![b] = @ \cup {o}]
             /\ written' = written \cup {<<StateKeyOf(o, b), o>>}
             /\ IF Counts(s, b)
                THEN /\ ses' = [ses EXCEPT ![h][b] = s2]
                     /\ commits' = [t \in DOMAIN commits |->
                                      IF t \in s.pdrops THEN [commits[t] EXCEPT !.dropped = TRUE]
                                      ELSE commits[t]]
                ELSE Stopped(h, b) /\ UNCHANGED commits
             /\ UNCHANGED <<seen, nextTag, acked, minted, twice, makers, doomed, relocated, taken,
                            placed, errors>>
       /\ UNCHANGED <<seg, own, ckpt, head, inflight, refs, marked, retired, gone,
                      wal, makings, tok, proc, gc, clean, countVars>>

\* A state's PUT lands, whenever, though its writer has gone: at its key, its writer's alone; its
\* writer, if it still is, told.
StateLand(m) ==
    LET s == ses[m.h][m.b]
        mine == s # None /\ s.gen = m.g /\ s.pc # "stopped" /\ s.sput # None /\ s.sput.n = m.o.n
    IN /\ sinflight' = sinflight \ {m}
       /\ states' = [states EXCEPT ![m.b] = @ \cup {m.o}]
       /\ written' = written \cup {<<StateKeyOf(m.o, m.b), m.o>>}
       /\ ses' = IF mine THEN [ses EXCEPT ![m.h][m.b].sput.landed = TRUE] ELSE ses
       /\ seen' = IF head[m.b] # None /\ m.o.e < head[m.b].epoch
                  THEN seen \cup {"lateState"} \cup (IF m.o.n = 0 /\ "openLazy" \in Can
                                                    THEN {"lazyLateState"} ELSE {})
                  ELSE seen
       /\ UNCHANGED <<seg, own, ckpt, head, inflight, refs, marked, retired, gone, wal, makings, tok, proc,
                      gc, clean, countVars>>
       /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, doomed, relocated, taken,
                      placed, errors>>

\* A state counts by a GET of the record after it landed (headSwap): the writer's taking still, the
\* drops it names told done; else the writer stops, taken over.
StateCount(h, b) ==
    LET s == ses[h][b] IN
    /\ Ready(h, b) /\ s.sput # None /\ s.sput.landed
    /\ IF ~Counts(s, b) THEN Stopped(h, b) /\ UNCHANGED commits
       ELSE /\ ses' = [ses EXCEPT ![h][b].sput = None, ![h][b].lazy = FALSE]
            /\ commits' = [t \in DOMAIN commits |->
                             IF t \in s.sput.drops THEN [commits[t] EXCEPT !.dropped = TRUE]
                             ELSE commits[t]]
    /\ seen' = IF "writerSeen" \in Can /\ ~Counts(s, b) THEN seen \cup {"writerCountRefused"}
               ELSE seen
    /\ UNCHANGED <<bucketVars, wal, makings, tok, proc, gc, clean, countVars>>
    /\ UNCHANGED <<nextTag, acked, minted, twice, makers, relocated, doomed, taken, placed, errors>>

WriterNext ==
    \/ \E h \in Hosts, b \in Cells :
          \/ Claim(h, b) \/ ClaimRead(h, b) \/ ClaimWrite(h, b) \/ Freeze(h, b)
          \/ MakeLocal(h, b) \/ CreateRecord(h, b) \/ ResumeMaking(h, b) \/ RecoverRead(h, b) \/ OpenState(h, b) \/ OpenGet(h, b)
          \/ LazyState(h, b)
          \/ Mint(h, b) \/ Commit(h, b) \/ Upload(h, b) \/ AckGet(h, b) \/ AckApply(h, b) \/ AckNow(h, b)
          \/ Checkpoint(h, b) \/ CheckpointLand(h, b) \/ WriteState(h, b) \/ StateCount(h, b)
          \/ DropVersion(h, b)
    \/ \E m \in sinflight : StateLand(m)

-----------------------------------------------------------------------------
(* Hosts and placements.                                                   *)

\* The lengths a crash may cut h's WAL of b to, with "cut": its commits to the last a flush made
\* durable, at least those of every segment uploaded, which waited for theirs (uploads.rs's tag:
\* a segment going on with a commit, for that commit), and those durable before the writer's
\* session (its WAL as it opened; all of it, if it has not). Local recovery (wal::recover) keeps a
\* commit spanning segments only whole, if consecutive segments end it, and closes the first
\* again without it otherwise (wholeCommitsKept): the WAL is cut between commits, as a flush
\* appends a commit's records to its segments' logs one after another, a crash stopping it, or
\* their checks against the raw data, at any of them.
Cuts(h, b) ==
    LET ws == wal[h][b]
        s == ses[h][b]
        up == IF s = None \/ s.durable = None THEN Len(ws)
              ELSE Max({0} \cup {i \in DOMAIN ws : ws[i].s \in s.up \cup s.durable})
        whole(k) == k = 0 \/ ws[k].o.cont = None
        lo == Min({k \in up..Len(ws) : whole(k)} \cup {Len(ws)})
    IN IF "cut" \in Can
       THEN {k \in lo..Len(ws) : whole(k) \/ ~R("wholeCommitsKept")}
       ELSE {Len(ws)}

\* Whether q, a host's work, is a local fork's protocol (doc-33), or its giving up of its child,
\* which its host's disk keeps with makingsKept (board 18522): a restore its child's writer opened
\* before, q.lg its holder.
LocalMaking(q) == q # None /\ "lg" \in DOMAIN q /\ q.lg > 0

\* A host crashes: its writers and its other work stop; its WALs stay, or the disk is lost; with
\* "cut", each to its last durable commit. With makingsKept (board 18522), the makings its disk
\* keeps stay with it: the records of cells made on it, and a local fork's protocol, which its
\* next boot goes on with.
Crash(h) ==
    /\ "crash" \in Can /\ crashes < MaxCrashes
    /\ \E lose \in IF "disk" \in Can THEN {FALSE, TRUE} ELSE {FALSE},
          cut \in [Cells -> 0..Segs] :
          /\ \A b \in Cells : cut[b] \in Cuts(h, b)
          /\ wal' = [wal EXCEPT ![h] = [b \in Cells |-> IF lose THEN <<>>
                                                        ELSE SubSeq(@[b], 1, cut[b])]]
          /\ makings' = [makings EXCEPT ![h] = IF lose THEN {} ELSE @]
          \* A local fork's protocol restarted from its first step, as its making record keeps
          \* its plan alone: each step finds what it did before and goes on from it.
          /\ proc' = [proc EXCEPT ![h] =
                         IF lose \/ ~R("makingsKept") \/ ~LocalMaking(@) THEN None
                         ELSE IF @.op = "restore" THEN [@ EXCEPT !.pc = "record"]
                         ELSE @]
    /\ ses' = [ses EXCEPT ![h] = [b \in Cells |-> None]]
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<bucketVars, tok, gc, clean, truthVars, gen, takes, passes, places, mints>>

\* b placed on h: a fencing token above every earlier placement's.
Place(h, b) ==
    /\ "place" \in Can /\ places < MaxPlaces /\ head[b] # None
    /\ tok' = [tok EXCEPT ![h][b] = placed[b] + 1]
    /\ placed' = [placed EXCEPT ![b] = @ + 1]
    /\ places' = places + 1
    /\ UNCHANGED <<bucketVars, ses, wal, makings, proc, gc, clean, gen, takes, passes, crashes, mints>>
    /\ UNCHANGED <<seen, commits, nextTag, acked, minted, twice, makers, relocated, doomed, taken, errors>>

-----------------------------------------------------------------------------
(* Deletions and forks of versions: a host's work, one at a time.          *)

\* A deletion of b, asked on h: the head ended first. Asked by b's last placement, or one as
\* late, it may delete b's making. With "deleteRoot" alone, of the root alone.
StartDelete(h, b) ==
    /\ proc[h] = None
    /\ head[b] # None /\ ~Deleted(head[b])
    /\ \/ "delete" \in Can
       \/ "deleteRoot" \in Can /\ b = Root
    /\ proc' = [proc EXCEPT ![h] = [op |-> "delete", b |-> b, pc |-> "end", o |-> <<>>,
                                    tk |-> tok[h][b], og |-> <<>>, bs |-> 0, v |-> <<>>]]
    /\ doomed' = IF tok[h][b] >= taken[b] THEN doomed \cup {head[b].maker} ELSE doomed
    /\ UNCHANGED <<bucketVars, ses, wal, makings, tok, gc, clean, countVars>>
    /\ UNCHANGED <<seen, commits, nextTag, acked, minted, twice, makers, relocated, taken, placed, errors>>

\* The reference of the fork of a version, the restore q, to its child: under the cell of the
\* version.
ForkRefs(q) == IF R("references") THEN {RefOf(q.og[1], q.og[2], q.b)} ELSE {}

\* The record of the child of the restore q, being made (forksPending), of its version.
Forking(q) == [Record(IF R("forksPending") THEN "forking" ELSE "fork", q.og, q.o, q.bs)
                   EXCEPT !.ver = q.v,
                          \* A fork made on its host first (q.lg, its writer's holder): claimed in its
                          \* record's create.
                          !.epoch = IF q.lg > 0 THEN 1 ELSE 0, !.holder = q.lg,
                          !.token = IF q.lg > 0 THEN q.tk ELSE 0, !.opened = IF q.lg > 0 THEN 1 ELSE 0]

\* The restore q, to its child, begun on h: first the child's record, saying it is being made
\* (forksPending), then its reference (forksRecordFirst), before it reads the head naming the
\* version (forksReferFirst); without forksRecordFirst, the reference first. A fork made on its
\* host first ("localFork") creates its child's record in a step of its own ("record"), its call
\* answered before (board 18522).
Restoring(h, q) ==
    LET refers == R("forksReferFirst") /\ ForkRefs(q) # {}
        first == refers /\ ~R("forksRecordFirst")
    IN /\ IF first THEN
             /\ refs' = refs \cup ForkRefs(q)
             /\ proc' = [proc EXCEPT ![h] = [q EXCEPT !.pc = "fork"]]
             /\ UNCHANGED head
          ELSE IF q.lg > 0 THEN
             /\ proc' = [proc EXCEPT ![h] = [q EXCEPT !.pc = "record"]]
             /\ UNCHANGED <<head, refs>>
          ELSE
             /\ head' = [head EXCEPT ![q.b] = Forking(q)]
             /\ proc' = [proc EXCEPT ![h] = [q EXCEPT !.pc = IF refers THEN "refer" ELSE "check"]]
             /\ UNCHANGED refs
       \* A fork made on its host first ("localFork", doc-33): the child's writer open at once, its
       \* state the version's, read from the host's copy; its protocol the steps after.
       /\ IF q.lg = 0 THEN UNCHANGED <<ses, truthVars, countVars>>
          ELSE /\ ses' = [ses EXCEPT ![h][q.b] =
                             LocalSession(h, q.b, q.og, Inherit(StateAt(q.og[1], q.og[2]).st), q.lg,
                                          Forking(q), FALSE)]
               /\ gen' = gen + 1 /\ takes' = takes + 1
               /\ taken' = [taken EXCEPT ![q.b] = IF q.tk > @ THEN q.tk ELSE @]
               /\ seen' = seen \cup {"localFork"}
               /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, doomed, relocated,
                              placed, errors, passes, places, crashes, mints>>
       /\ UNCHANGED <<seg, own, ckpt, stateVars, inflight, marked, retired, written, gone, wal, makings,
                      tok, gc, clean>>

\* A restore of a version of b to c (TASK-476): of b at the version's segment, its base the
\* version's commit, a version b's states name as the restore begins, trusted (statesTrusted): no
\* take of b mid-way, read again after the state (doc-33). c's ID is an allocator's: no cell's,
\* nor a removed one's. Its record names the version.
StartRestore(h, c, b) ==
    /\ "restore" \in Can /\ proc[h] = None
    /\ head[c] = None /\ c \notin {Root, b} \cup gone
    /\ Trusted(b)
    /\ \A h2 \in Hosts : ses[h2][c] = None
    /\ \E v \in ReaderVers(b) :
         LET local == "localFork" \in Can IN
         /\ local => takes < MaxTakes /\ StateAt(b, v.at).ok
         /\ Restoring(h, [op |-> "restore", b |-> c, pc |-> "check", o |-> <<"restore", c, h>>,
                          tk |-> tok[h][c], og |-> <<b, v.at>>, bs |-> v.id, v |-> <<b, v.id>>,
                          lg |-> IF local THEN gen + 1 ELSE 0])

Done(h) == proc' = [proc EXCEPT ![h] = None]
\* A deletion of the cell proc[h] names, after a failed restore.
Deleting(h) == proc' = [proc EXCEPT ![h] = [@ EXCEPT !.op = "delete", !.pc = "end"]]

\* b's record swapped to the final epoch by a deletion on h, its epoch opened and runs kept (no
\* take: no epoch opens after it); its versions go with it (doc-18), none read of a deleted cell:
\* made so, if b has none, deleted from the first.
Ended(h, b) ==
    head' = [head EXCEPT ![b] = IF @ = None
                                THEN [Record("fork", <<>>, <<"deletion", h>>, 0)
                                         EXCEPT !.epoch = Final]
                                ELSE [@ EXCEPT !.epoch = Final, !.token = 0, !.holder = 0]]

ProcStep(h) ==
    LET q == proc[h]
        b == q.b
        failed == q.op = "restore" /\ q.pc = "check" /\ R("forksCheck") /\ VersionGone(q.v)
    IN /\ q # None
       /\ CASE q.op = "delete" /\ q.pc = "end" ->
                 \* Its taking record updated to the final epoch in one CAS, unless a later placement
                 \* took the cell (deleteTokens). No writer claims it after: the record is the fence.
                 /\ IF head[b] # None /\ ~Deleted(head[b]) /\ R("deleteTokens")
                       /\ head[b].token > q.tk
                    THEN UNCHANGED head
                    ELSE Ended(h, b)
                 /\ Done(h)
                 /\ UNCHANGED <<refs, makers, relocated>>
            [] q.op = "restore" /\ q.pc = "record" ->
                 \* A local fork's child's record, being made, created by its protocol after its
                 \* writer opened (doc-33); found there its own, as a protocol a crash restarted
                 \* finds what it created before (makingsKept), gone on from, being made still, or
                 \* done, made; another's, or the ID removed, the protocol ends.
                 /\ LET next == IF R("forksReferFirst") /\ ForkRefs(q) # {} THEN "refer"
                                ELSE "check"
                    IN IF head[b] = None /\ b \notin gone
                       THEN /\ head' = [head EXCEPT ![b] = Forking(q)]
                            /\ proc' = [proc EXCEPT ![h].pc = next]
                       ELSE /\ IF head[b] # None /\ ~Deleted(head[b]) /\ head[b].holder = q.lg
                                  /\ head[b].kind = "forking"
                               THEN proc' = [proc EXCEPT ![h].pc = next]
                               ELSE Done(h)
                            /\ UNCHANGED head
                 /\ UNCHANGED <<refs, makers, relocated>>
            [] q.op = "restore" /\ q.pc = "refer" ->
                 \* Its reference, its head made (forksRecordFirst), before the version's read.
                 /\ refs' = refs \cup ForkRefs(q)
                 /\ proc' = [proc EXCEPT ![h].pc = "check"]
                 /\ UNCHANGED <<head, makers, relocated>>
            [] q.op = "restore" /\ q.pc = "fork" ->
                 \* Without forksRecordFirst: the child's head, its reference made, unless the
                 \* ID was taken since, the reference then left for good.
                 /\ IF head[b] = None THEN /\ head' = [head EXCEPT ![b] = Forking(q)]
                                           /\ proc' = [proc EXCEPT ![h].pc = "check"]
                    ELSE Done(h) /\ UNCHANGED head
                 /\ UNCHANGED <<refs, makers, relocated>>
            [] q.op = "restore" /\ q.pc = "check" ->
                 \* The states naming the version read after the child's record (forksCheck), once
                 \* they may be trusted: the version named no more, the fork fails, and its host
                 \* deletes the child.
                 /\ VersionDecided(q.v) \/ ~R("forksCheck")
                 /\ IF failed THEN Deleting(h) ELSE proc' = [proc EXCEPT ![h].pc = "make"]
                 /\ UNCHANGED <<head, refs, makers, relocated>>
            [] q.op = "restore" /\ q.pc = "make" ->
                 \* No longer being made, with a condition: unless deleted, given up on. Without
                 \* forksReferFirst, its reference made now, after the version's read.
                 /\ IF head[b] # None /\ ~Deleted(head[b]) THEN
                       /\ head' = [head EXCEPT ![b].kind = IF @ = "forking" THEN "fork" ELSE @]
                       /\ makers' = [makers EXCEPT ![b] = @ \cup {q.o}]
                       /\ refs' = IF R("forksReferFirst") THEN refs ELSE refs \cup ForkRefs(q)
                    ELSE UNCHANGED <<head, makers, relocated, refs>>
                 /\ Done(h)
       /\ doomed' = IF failed THEN doomed \cup {q.o} ELSE doomed
       /\ seen' = seen \cup (IF failed /\ q.lg > 0 THEN {"localForkFailed"} ELSE {})
                       \cup (IF failed /\ "writerSeen" \in Can THEN {"restoreRefused"} ELSE {})
       /\ UNCHANGED <<seg, own, ckpt, stateVars, inflight, marked, retired, written, gone, ses, wal, makings,
                      tok, gc, clean, countVars>>
       /\ UNCHANGED <<commits, nextTag, acked, minted, twice, relocated, taken, placed, errors>>

HostNext ==
    \/ \E h \in Hosts : Crash(h) \/ ProcStep(h)
    \/ \E h \in Hosts, b \in Cells : Place(h, b) \/ StartDelete(h, b)
    \/ \E h \in Hosts, c, p \in Cells : StartRestore(h, c, p)
    \/ \E m \in inflight : Land(m)

-----------------------------------------------------------------------------
(* The collector.                                                          *)

\* A pass: its cell, what it listed, the record it read, the cell recovered, keyed by the cell (if
\* it lives), the references it listed, and the origins' and versions' states it keeps, each
\* [ext, touched]. Idle, a pass keeps its cell: its epoch is that cell's collector lease's.
GcIdle == [pc |-> "idle", cell |-> 0, objs |-> {}, rec |-> None, rec0 |-> None, live |-> Nothing,
           refs |-> {}, pts |-> {}, stale |-> {}, sts |-> {}, fresh |-> FALSE]
Idle(g) == [GcIdle EXCEPT !.cell = g.cell]

\* Every object's key under cell c's prefix but references, which are no pass's candidates: the
\* child's cell's pass retires them.
Listing(c) ==
    {<<"seg", c, k[1], k[2]>> : k \in {k \in Seqs \X Epochs : seg[c][k[1]][k[2]] # None}}
    \cup {<<"own", o.b, o.e, o.s, o.x>> : o \in {o \in own : o.b = c}}
    \cup {<<"ckpt", c, k[1], k[2]>> : k \in {k \in Seqs \X Epochs : ckpt[c][k[1]][k[2]] # None}}
    \cup {StateKeyOf(x, c) : x \in states[c]}
    \cup (IF head[c] # None THEN {<<"head", c>>} ELSE {})

\* The state of p at its origin at, as a pass keeps it for a reference, or a version: the extents
\* it names, and what recovering it reads (originsKept); without the rule, the extents alone.
Origin(p, at) ==
    LET r == StateAt(p, at) IN
    [ok |-> r.ok, ext |-> r.st.ext, touched |-> IF R("originsKept") THEN r.touched ELSE {}]
Kept(fp) == [ext |-> fp.ext, touched |-> fp.touched]

\* The origins of the references Rs: the states kept, and whether one is lost that a live child of
\* theirs needs. A child not live (deleted, being made, or of no record yet: ReferencesNamed)
\* loses nothing.
RefOrigins(Rs) ==
    LET P == {<<r.p, r.at>> : r \in Rs}
        lost(pt) == /\ ~Origin(pt[1], pt[2]).ok
                    /\ \E r \in Rs : <<r.p, r.at>> = pt /\ LiveRec(r.c)
    IN [pts |-> {Kept(Origin(pt[1], pt[2])) : pt \in {pt \in P : Origin(pt[1], pt[2]).ok}},
        lost |-> \E pt \in P : lost(pt)]

\* Whether a later pass of its cell took the cell's collector lease from pass i.
Fenced(i) == \E j \in (i + 1)..passes : gc[j].cell = gc[i].cell

\* A pass's start over cell c, taking the cell's collector lease, once the others are done (but
\* with "overlap", which lets passes of any cells, c's or others', run at once; a model without it
\* checks the cells' passes one after another, kept to a size TLC exhausts): the listing of c's
\* prefix (candidatesFirst), before its record is read. Without referencesRelisted, its references
\* listed now, and not again. The listing holds the cell's references and marks too: those of the
\* references it lists marked, retired, written again by a slow restore since, are garbage, which
\* it deletes (retirementsMarked). Then its record read (rec0), before the states (doc-33): listed
\* in a step of their own where a model names "listSplit" (GcList), else as the record is read
\* again (GcRecover).
GcStart(c) ==
    LET i == passes + 1 IN
    /\ "collect" \in Can /\ passes < MaxPasses
    /\ "overlap" \in Can \/ \A j \in DOMAIN gc : gc[j].pc = "idle"
    /\ gc' = [gc EXCEPT ![i] = [GcIdle EXCEPT !.pc = IF "listSplit" \in Can THEN "list"
                                                        ELSE "recover",
                                               !.cell = c,
                                               !.objs = IF R("candidatesFirst") THEN Listing(c)
                                                        ELSE {},
                                               !.refs = IF R("referencesRelisted") THEN {}
                                                        ELSE RefsUnder(c),
                                               !.stale = RefsUnder(c) \cap marked,
                                               !.rec0 = head[c]]]
    /\ seen' = IF head[c] = None /\ \E h \in Hosts : ses[h][c] # None /\ ses[h][c].pc = "ready"
               THEN seen \cup {"passOverUnmade"} ELSE seen
    /\ passes' = i
    /\ UNCHANGED <<bucketVars, hostVars, clean, gen, takes, places, crashes, mints>>
    /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, doomed, relocated, taken, placed,
                   errors>>

\* Where a model names "listSplit" (board 16633): the cell's states listed (sts), the state they
\* place the newest read whenever after, as it is written once at its key, never again; the record
\* read again only after this listing, beside that state's read (rereadAfterListing), in
\* GcRecover. Without the rule, the record read again first, here (collectorReread: changed since
\* the pass read it, the pass gives up on the cell), and the states listed after it, in GcRecover:
\* a take and a late state of the writer it took over, landing between the two, read as the
\* cell's. Whether the record was still the one the pass read first (fresh), only to see that a
\* take landing after the listing is reached (ReachesTakenAfterListing).
GcList(i) ==
    LET g == gc[i]
        c == g.cell
        changed == head[c] # g.rec0
    IN /\ g.pc = "list"
       /\ IF R("rereadAfterListing") THEN
             /\ gc' = [gc EXCEPT ![i] = [g EXCEPT !.sts = states[c], !.fresh = ~changed,
                                                 !.pc = "recover"]]
             /\ UNCHANGED seen
          ELSE IF R("collectorReread") /\ changed THEN
             /\ gc' = [gc EXCEPT ![i] = Idle(g)]
             /\ seen' = seen \cup {"rereadChanged"}
          ELSE
             /\ gc' = [gc EXCEPT ![i] = [g EXCEPT !.pc = "recover"]]
             /\ UNCHANGED seen
       /\ UNCHANGED <<bucketVars, hostVars, clean, countVars>>
       /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, relocated, doomed, taken, placed,
                      errors>>

\* The cell's states read, its record read again (collectorReread, doc-33): changed since the pass
\* read it, the pass gives up on the cell; without the rule, it goes on by the record it read
\* first. Where a model names "listSplit", the states those GcList listed, and the record read
\* again after them; without rereadAfterListing, read again before them, in GcList, and the
\* states listed now. A live cell with a take mid-way (statesTrusted: its epoch not the opened one) it gives up
\* on too: a state of F landing after the take's walk (a drop, a checkpoint, never counted) is
\* newer than what the taker carries. Then a fork being made of a version dropped given up on
\* (collectorAbandons), and the cell, if it lives, recovered from its states, its state at each
\* version they name kept whole (versionsKept), in one read of the bucket: what it finds lost is
\* lost now, whatever later pass took the lease from it. A version of another cell's is read now,
\* a GET of that cell's record and states (TASK-476).
GcRecover(i) ==
    LET g == gc[i]
        c == g.cell
        r0 == g.rec0
        split == "listSplit" \in Can
        S == IF split /\ R("rereadAfterListing") THEN g.sts ELSE states[c]
        reread == R("collectorReread") /\ (~split \/ R("rereadAfterListing"))
        changed == head[c] # r0
        ab == /\ R("collectorAbandons") /\ r0 # None /\ ~Deleted(r0) /\ r0.kind = "forking"
              /\ VersionGone(r0.ver)
        r1 == IF ab THEN [r0 EXCEPT !.epoch = Final] ELSE r0
        live == r1 # None /\ ~Deleted(r1)
        midTake == live /\ ~TrustedIn(S, r1)
        v == CollectIn(S, c, r1)
        got == RecoverView(c, r1.origin, v)
        vs == IF R("versionsKept") THEN {Origin(c, x.at) : x \in v.vers} ELSE {}
    IN /\ g.pc = "recover"
       /\ IF (reread /\ changed) \/ midTake THEN
             /\ gc' = [gc EXCEPT ![i] = Idle(g)]
             /\ seen' = seen \cup (IF changed THEN {"rereadChanged"} ELSE {})
                             \cup (IF midTake THEN {"midTakeSkipped"} ELSE {})
                             \cup (IF reread /\ changed /\ split /\ g.fresh
                                   THEN {"takenAfterListing"} ELSE {})
             /\ UNCHANGED <<head, errors>>
          ELSE
             /\ seen' = IF live /\ ViewIn(S, c, r1).end > ViewIn(S, c, r1).base
                        THEN seen \cup {"pastStateEnd"} ELSE seen
             /\ head' = [head EXCEPT ![c] = IF ab /\ ~changed THEN r1 ELSE @]
             /\ IF live /\ (~got.ok \/ \E fp \in vs : ~fp.ok) THEN
                   /\ errors' = errors \cup {"a pass lost what a live cell needs"}
                   /\ gc' = [gc EXCEPT ![i] = Idle(g)]
                ELSE
                   \* Each recovery keeps what its writer may yet name: of the opened epoch, the
                   \* segments from its newest state's end, its states from it on, and the
                   \* checkpoints after its own; every object of a later epoch.
                   /\ gc' = [gc EXCEPT ![i] =
                               [g EXCEPT !.rec = r1,
                                         !.live = IF ~live THEN Nothing
                                                  ELSE Put(Nothing, c,
                                                         [ext |-> got.st.ext, end |-> v.base,
                                                          epoch |-> v.opened, ckpt |-> got.ckpt,
                                                          sn |-> IF v.st = None THEN 0 ELSE v.st.n,
                                                          touched |-> got.touched]),
                                         !.pts = IF live THEN {Kept(fp) : fp \in vs} ELSE {},
                                         !.pc = "relist"]]
                   /\ UNCHANGED errors
       /\ UNCHANGED <<seg, own, ckpt, stateVars, inflight, refs, marked, retired, written, gone,
                      hostVars, clean, countVars>>
       /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, relocated, doomed, taken, placed>>

\* After the states: the cell's references listed (referencesRelisted), each origin's state kept.
\* A reference written after this listing is of a fork whose parent's state at its origin this
\* pass kept, or never listed: a version's fork writes its reference before it reads the head
\* naming the version, so that one reading it live made its reference before the version's drop,
\* before the pass read the version dropped, or its own reference retired by its cell's pass,
\* after.
GcRelist(i) ==
    LET g == gc[i]
        listed == IF R("referencesRelisted") THEN RefsUnder(g.cell) ELSE g.refs
        kept == RefOrigins(listed)
    IN /\ g.pc = "relist"
       /\ IF kept.lost THEN
             /\ errors' = errors \cup {"a pass lost what a live cell needs"}
             /\ gc' = [gc EXCEPT ![i] = Idle(g)]
          ELSE
             /\ gc' = [gc EXCEPT ![i] = [g EXCEPT !.refs = listed, !.pts = @ \cup kept.pts,
                                                 !.pc = "finish"]]
             /\ UNCHANGED errors
       /\ UNCHANGED <<bucketVars, hostVars, clean, countVars>>
       /\ UNCHANGED <<seen, commits, nextTag, acked, minted, twice, makers, relocated, doomed, taken, placed>>

\* Whether the reference of the fork whose record is r is retired unmarked (retirementsMarked): its
\* fork made, by its one restore, having written it before it made it.
Unmarked(r) == r.kind = "fork"

\* Deletion, unless a later pass of the cell took its lease: of what was listed, what the live
\* cell and the origins and versions kept do not read, nor its head may yet name
\* (collectorEpochs). Then the cell's reference, the cell deleted, retired, under its parent's
\* cell, once the cell has no reference of its own (referencesHeld): no cell anywhere inherits
\* from it then; without the rule, once it is deleted. A dead cell, no mark under it, goes whole
\* (TASK-455): its record and head too, the rest of it doomed already. It reads no object's data
\* and writes none (doc-27): it holds no key.
GcFinish(i) ==
    LET g == gc[i]
        c == g.cell
        r == g.rec
        objs == IF R("candidatesFirst") THEN g.objs ELSE Listing(c)
        L == g.live
        touched == (UNION {L[k].touched : k \in DOMAIN L}) \cup (UNION {p.touched : p \in g.pts})
        locs == (UNION {{<<x, L[k].ext[x]>> : x \in DOMAIN L[k].ext} : k \in DOMAIN L})
                \cup (UNION {{<<x, p.ext[x]>> : x \in DOMAIN p.ext} : p \in g.pts})
        \* The objects the states kept name their extents in: segments, and extents of their own.
        named == {l[2] : l \in {l \in locs : l[2][1] = "seg"}}
                 \cup {<<"own", l[2][2], l[2][3], l[2][4], l[1]>> :
                         l \in {l \in locs : l[2][1] = "own"}}
        \* Whether b's head, as the recovery of b read it, may yet name its segment or extent of
        \* its own at s by the writer of epoch e: of the head's epoch, or a later one, at or past
        \* its end (collectorEpochs). Of an earlier epoch, its writer's swaps all fail.
        ahead(b, s, e) ==
            b \in DOMAIN L /\ R("collectorEpochs") /\ e >= L[b].epoch /\ s >= L[b].end
        \* Likewise its checkpoint as of s by that writer: newer than the head's, by s, then by
        \* epoch (a writer taking over may checkpoint what the head's did, at its own key).
        ckptAhead(b, s, e) ==
            /\ b \in DOMAIN L /\ R("collectorEpochs") /\ e >= L[b].epoch
            /\ L[b].ckpt = <<>> \/ ~GE2(L[b].ckpt, <<s, e>>)
        \* Its states from the newest of the opened epoch on, and every later epoch's.
        stateAhead(b, e, n) ==
            /\ b \in DOMAIN L /\ R("collectorEpochs")
            /\ e > L[b].epoch \/ (e = L[b].epoch /\ n >= L[b].sn)
        dead == (r = None \/ Deleted(r)) /\ g.refs = {}
        \* Removed whole: dead, and no mark of a reference under it, which a slow restore's
        \* reference written again goes by.
        removed == dead /\ \A m \in marked : m.p # c
        doomedKey(k) ==
            CASE k[1] = "ckpt" -> k \notin touched /\ ~ckptAhead(k[2], k[3], k[4])
              [] k[1] = "seg" -> ~ahead(k[2], k[3], k[4]) /\ k \notin touched /\ k \notin named
              [] k[1] = "own" -> k \notin named /\ ~ahead(k[2], k[4], k[3])
              [] k[1] = "state" -> k \notin touched /\ ~stateAhead(k[2], k[3], k[4])
              \* The head only with the cell: a deleted cell's final head fences its writers.
              [] k[1] = "head" -> removed
        D == IF Fenced(i) THEN {} ELSE {k \in objs : doomedKey(k)}
        \* The cell's reference, of the origin its record names, never listed, marked unless its
        \* fork was made by its restore alone (retirementsMarked), whether it is there or not
        \* (collector's retired).
        retiring == IF \/ Fenced(i) \/ r = None \/ ~Deleted(r) \/ r.origin = <<>>
                       \/ (R("referencesHeld") /\ ~dead)
                    THEN {} ELSE {RefOf(r.origin[1], r.origin[2], c)}
        \* The cell's own references listed marked: retired before.
        stale == IF Fenced(i) THEN {} ELSE g.stale
    IN /\ g.pc = "finish"
       /\ seg' =[b \in Cells |-> [s \in Seqs |-> [e \in Epochs |->
                    IF <<"seg", b, s, e>> \in D THEN None ELSE seg[b][s][e]]]]
       /\ own' = {o \in own : <<"own", o.b, o.e, o.s, o.x>> \notin D}
       /\ ckpt' = [b \in Cells |-> [s \in Seqs |-> [e \in Epochs |->
                     IF <<"ckpt", b, s, e>> \in D THEN None ELSE ckpt[b][s][e]]]]
       /\ states' = [b \in Cells |-> {x \in states[b] : StateKeyOf(x, b) \notin D}]
       /\ head' = [b \in Cells |-> IF <<"head", b>> \in D THEN None ELSE head[b]]
       /\ gone' = gone \cup {b \in Cells : <<"head", b>> \in D}
       /\ refs' = refs \ (retiring \cup stale)
       /\ retired' = retired \cup retiring
       /\ marked' = marked \cup (IF retiring # {} /\ R("retirementsMarked") /\ ~Unmarked(r)
                                 THEN retiring ELSE {})
       /\ gc' = [gc EXCEPT ![i] = Idle(g)]
       /\ UNCHANGED <<inflight, sinflight, written, hostVars, clean, truthVars, countVars>>

GcNext ==
    \/ \E c \in Cells : GcStart(c)
    \/ \E i \in DOMAIN gc : GcList(i) \/ GcRecover(i) \/ GcRelist(i) \/ GcFinish(i)

-----------------------------------------------------------------------------

Init ==
    /\ seg = [b \in Cells |-> [s \in Seqs |-> [e \in Epochs |-> None]]]
    /\ own = {}
    /\ ckpt = [b \in Cells |-> [s \in Seqs |-> [e \in Epochs |-> None]]]
    /\ head = [b \in Cells |-> IF b = Root THEN Record("root", <<>>, <<"root", Root>>, 0)
                               ELSE None]
    /\ states = [b \in Cells |-> {}]
    /\ sinflight = {}
    /\ inflight = {}
    /\ refs = {}
    /\ marked = {}
    /\ retired = {}
    /\ written = {}
    /\ gone = {}
    /\ ses = [h \in Hosts |-> [b \in Cells |-> None]]
    /\ wal = [h \in Hosts |-> [b \in Cells |-> <<>>]]
    /\ tok = [h \in Hosts |-> [b \in Cells |-> 0]]
    /\ proc = [h \in Hosts |-> None]
    /\ makings = [h \in Hosts |-> {}]
    /\ gc = [i \in 1..MaxPasses |-> GcIdle]
    /\ commits = [t \in 1..MaxCommits |-> [cell |-> 0, parent |-> 0, seals |-> {}, free |-> None,
                                           ver |-> FALSE, asked |-> FALSE, dropped |-> FALSE]]
    /\ nextTag = 1
    /\ acked = [b \in Cells |-> {}]
    /\ minted = {}
    /\ twice = FALSE
    /\ makers = [b \in Cells |-> IF b = Root THEN {<<"root", Root>>} ELSE {}]
    /\ doomed = {}
    /\ relocated = {}
    /\ taken = [b \in Cells |-> -1]
    /\ placed = [b \in Cells |-> 0]
    /\ errors = {}
    /\ seen = {}
    /\ gen = 0 /\ takes = 0 /\ passes = 0 /\ places = 0 /\ crashes = 0 /\ mints = 0

\* Writer inline cleanup in full Bucket.tla ("writerClean" \in Can; board 18874, 18880):
\* A writer deletes only its own cell's dead data objects (segments, own extents, checkpoints and
\* states) using the same decision rule as GcFinish, decided against a counted EpochState
\* (writerCounts), after listing refs/ (writerListsAfter), keeping both extents and recovery
\* objects of every named version and kept reference (writerKeepsRecovery), and never ahead of
\* that state. Planned deletes live in clean.pend so they may land after a takeover or alongside
\* a collector pass. When "writerClean" \notin Can, clean stays None with zero state overhead.
CleanupVars == <<vars, clean>>

WriterPreList(h, b) ==
    /\ "writerClean" \in Can /\ ~R("writerListsAfter")
    /\ Ready(h, b) /\ clean.pre[h][b] = None
    /\ clean' = [clean EXCEPT !.pre[h][b] = RefsUnder(b)]
    /\ UNCHANGED vars

WriterCleanPlan(h, b) ==
    /\ "writerClean" \in Can
    /\ clean.pend = None
    /\ Ready(h, b)
    /\ LET s == ses[h][b]
           uncounted == ~R("writerCounts") /\ s.sput # None
           counted == s.sput = None /\ s.sn > 0
           st == IF uncounted
                 THEN [e |-> s.epoch, n |-> s.sput.n, end |-> s.end, runs |-> s.runs,
                       ckpt |-> s.hckpt, vers |-> s.vers, dropped |-> s.dropped]
                 ELSE NewestState(b, s.epoch)
       IN /\ ~s.lazy
          /\ (uncounted \/ (counted /\ st # None))
          /\ LET v == [opened |-> s.epoch, st |-> st, base |-> st.end, end |-> st.end,
                       chain |-> st.runs \o [i \in 1..(st.end - Len(st.runs)) |-> s.epoch],
                       ckpt |-> st.ckpt, vers |-> st.vers, dropped |-> st.dropped,
                       touched |-> {StateKeyOf(st, b)}]
                 cur == RecoverView(b, s.origin, v)
                 usedPre == ~R("writerListsAfter") /\ clean.pre[h][b] # None
                 listedRefs == IF usedPre THEN clean.pre[h][b] ELSE RefsUnder(b)
                 origAts == {x.at : x \in st.vers} \cup {r.at : r \in listedRefs}
                 origs == {StateAt(b, at) : at \in origAts}
                 allOk == cur.ok /\ \A r \in origs : r.ok
                 origTouched == IF R("writerKeepsRecovery")
                                THEN UNION {r.touched : r \in origs} ELSE {}
                 touched == cur.touched \cup origTouched
                 locs == {<<x, cur.st.ext[x]>> : x \in DOMAIN cur.st.ext}
                         \cup (UNION {{<<x, r.st.ext[x]>> : x \in DOMAIN r.st.ext} : r \in origs})
                 named == {l[2] : l \in {l \in locs : l[2][1] = "seg"}}
                          \cup {<<"own", l[2][2], l[2][3], l[2][4], l[1]>> :
                                  l \in {l \in locs : l[2][1] = "own"}}
                 ahead(q, e) == e >= s.epoch /\ q >= st.end
                 ckptAhead(q, e) == e >= s.epoch /\ (st.ckpt = <<>> \/ ~GE2(st.ckpt, <<q, e>>))
                 stateAhead(e, n) == e > s.epoch \/ (e = s.epoch /\ n >= st.n)
                 doomedKey(k) ==
                     CASE k[1] = "ckpt"  -> k \notin touched /\ ~ckptAhead(k[3], k[4])
                       [] k[1] = "seg"   -> ~ahead(k[3], k[4]) /\ k \notin touched /\ k \notin named
                       [] k[1] = "own"   -> k \notin named /\ ~ahead(k[4], k[3])
                       [] k[1] = "state" -> k \notin touched /\ ~stateAhead(k[3], k[4])
                       [] OTHER          -> FALSE
                 D == {k \in Listing(b) : doomedKey(k)}
             IN /\ allOk /\ D # {}
                /\ clean' = [clean EXCEPT
                               !.pend = [b |-> b, e |-> s.epoch, sn |-> st.n, D |-> D,
                                         kept |-> (origTouched \ cur.touched # {})],
                               !.pre[h][b] = IF usedPre THEN None ELSE @]
                /\ UNCHANGED vars

WriterCleanApply ==
    /\ "writerClean" \in Can /\ clean.pend # None
    /\ LET w == clean.pend
           b == w.b
           D == w.D
           late == head[b] # None /\ head[b].epoch > w.e
           overlap == \E i \in DOMAIN gc : gc[i].pc = "finish" /\ gc[i].cell = b
           dropped == \E t \in DOMAIN commits : commits[t].dropped /\ commits[t].cell = b
           forkWin == dropped /\ (\E c \in Cells : LiveRec(c) /\ head[c].origin # <<>> /\ head[c].origin[1] = b)
           dropWin == dropped /\ ("restoreRefused" \in seen)
       IN /\ seg' = [c \in Cells |-> [s \in Seqs |-> [e \in Epochs |->
                       IF <<"seg", c, s, e>> \in D THEN None ELSE seg[c][s][e]]]]
          /\ own' = {o \in own : <<"own", o.b, o.e, o.s, o.x>> \notin D}
          /\ ckpt' = [c \in Cells |-> [s \in Seqs |-> [e \in Epochs |->
                        IF <<"ckpt", c, s, e>> \in D THEN None ELSE ckpt[c][s][e]]]]
          /\ states' = [c \in Cells |-> {x \in states[c] : StateKeyOf(x, c) \notin D}]
          /\ clean' = [clean EXCEPT !.pend = None]
          /\ seen' = IF "writerSeen" \notin Can THEN seen
                     ELSE seen \cup (IF late THEN {"writerLateDelete"} ELSE {})
                               \cup (IF overlap THEN {"writerOverlapDelete"} ELSE {})
                               \cup (IF forkWin THEN {"writerForkWin"} ELSE {})
                               \cup (IF dropWin THEN {"writerDropWin"} ELSE {})
                               \cup (IF w.kept THEN {"writerKeptRecovery"} ELSE {})
          /\ UNCHANGED <<head, sinflight, inflight, refs, marked, retired, written, gone,
                         hostVars, gc, countVars>>
          /\ UNCHANGED <<commits, nextTag, acked, minted, twice, makers, relocated, doomed,
                         taken, placed, errors>>

WriterCleanNext ==
    \/ \E h \in Hosts, b \in Cells : WriterPreList(h, b) \/ WriterCleanPlan(h, b)
    \/ WriterCleanApply

\* Paged-listing handoff projection (HandoffSpec; boards 18881, 18883):
\* Full Bucket.tla models atomic Listings and Fork-only references. Ephemeral migration and
\* promotion can transfer an already-held origin after its version is dropped by writing a new
\* key under <C>refs/<at>/ before retiring the old key. This projection checks a two-page flat
\* scan against a common-prefix delimiter scan for both the writer (writerPrefixes) and a
\* collector pass (passPrefixes, e.g. active_referenced's stale-pin relist).
Deleters == {"writer", "pass"}
CutKeys == {"extent", "checkpoint"}
HandoffInit ==
    /\ Init
    /\ clean = [take |-> 0, frozen |-> FALSE, put |-> FALSE, counted |-> FALSE,
                holder |-> IF "transfer" \in Can THEN "source" ELSE "idle",
                stage |-> [d \in Deleters |-> 0], seen |-> [d \in Deleters |-> FALSE],
                plan |-> [d \in Deleters |-> {}], remaining |-> CutKeys \cup {"dead"},
                late |-> FALSE, crossed |-> FALSE]

DroppedCut == IF clean.take = 2 THEN clean.frozen ELSE clean.put
HandoffPublish ==
    \/ /\ ~clean.put
       /\ clean' = [clean EXCEPT !.put = TRUE]
    \/ /\ clean.put /\ ~clean.counted
       /\ (clean.take = 0 \/ "writerCounts" \notin Rules)
       /\ clean' = [clean EXCEPT !.counted = TRUE]
    \/ /\ clean.take = 0
       /\ clean' = [clean EXCEPT !.take = 1]
    \/ /\ clean.take = 1
       /\ clean' = [clean EXCEPT !.take = 2, !.frozen = clean.put]

HandoffHolder ==
    \/ /\ clean.holder = "idle"
       /\ clean' = [clean EXCEPT !.holder = "checking"]
    \/ /\ clean.holder = "checking" /\ clean.take # 1
       /\ clean' = [clean EXCEPT !.holder = IF DroppedCut THEN "refused" ELSE "fork"]
    \/ /\ clean.holder = "source"
       /\ clean' = [clean EXCEPT !.holder = "both",
                     !.crossed = \A d \in Deleters : clean.stage[d] = 2]
    \/ /\ clean.holder = "both"
       /\ clean' = [clean EXCEPT !.holder = "target",
                     !.crossed = @ /\ (\A d \in Deleters : clean.stage[d] = 2)]

\* Page one crosses the destination key, page two the source key. With delimiter '/' only one
\* common-prefix entry <C>refs/<at>/ exists and remains non-empty throughout the handoff.
FlatScan(d) == IF d = "writer" THEN "writerPrefixes" \notin Rules
               ELSE "passPrefixes" \notin Rules
HandoffList(d) ==
    \/ /\ clean.stage[d] = 0
       /\ IF d = "writer" THEN clean.counted \/ "writerListsAfter" \notin Rules
          ELSE clean.take # 1 /\ DroppedCut
       /\ clean' = [clean EXCEPT !.stage[d] = 1]
    \/ /\ clean.stage[d] = 1
       /\ clean' = [clean EXCEPT !.stage[d] = 2,
                     !.seen[d] = IF FlatScan(d)
                                    THEN clean.holder \in {"checking", "fork", "both", "target"}
                                    ELSE clean.holder \notin {"idle", "refused"}]
    \/ /\ clean.stage[d] = 2
       /\ clean' = [clean EXCEPT !.stage[d] = 3,
                     !.seen[d] = @ \/ (FlatScan(d) /\ clean.holder \in {"source", "both"})]

HandoffDecide(d) ==
    /\ clean.stage[d] = 3
    /\ d = "pass" \/ clean.counted
    /\ LET keep == IF ~clean.seen[d] THEN {}
                   ELSE IF d = "pass" \/ "writerKeepsRecovery" \in Rules THEN CutKeys
                   ELSE {"extent"}
       IN clean' = [clean EXCEPT !.stage[d] = 4, !.plan[d] = (CutKeys \cup {"dead"}) \ keep]

HandoffDelete(d) ==
    /\ clean.stage[d] = 4
    /\ clean' = [clean EXCEPT !.stage[d] = 5, !.remaining = @ \ clean.plan[d],
                  !.late = @ \/ (d = "writer" /\ clean.take = 2)]

HandoffNext ==
    /\ UNCHANGED vars
    /\ \/ HandoffPublish
       \/ HandoffHolder
       \/ \E d \in Deleters : HandoffList(d) \/ HandoffDecide(d) \/ HandoffDelete(d)
HandoffSpec == HandoffInit /\ [][HandoffNext]_CleanupVars

CutRecoverable ==
    ((clean.take # 1 /\ ~DroppedCut) \/ clean.holder \in {"fork", "source", "both", "target"})
        => CutKeys \subseteq clean.remaining
NoPagedTransfer == ~(clean.crossed /\ clean.holder = "target" /\ clean.remaining = CutKeys
                      /\ (\A d \in Deleters : clean.stage[d] = 5))

\* Full-Spec writer cleanup reachability invariants (Reaches*):
NoWriterCountRefused == "writerCountRefused" \notin seen
NoWriterLateDelete == "writerLateDelete" \notin seen
NoWriterOverlapDelete == "writerOverlapDelete" \notin seen
NoWriterForkWin == "writerForkWin" \notin seen
NoWriterDropWin == "writerDropWin" \notin seen
NoWriterKeptRecovery == "writerKeptRecovery" \notin seen

Next == WriterNext \/ HostNext \/ GcNext \/ WriterCleanNext

SpecInit == Init /\ clean = IF "writerClean" \in Can
                            THEN [pend |-> None, pre |-> [h \in Hosts |-> [b \in Cells |-> None]]]
                            ELSE None
Spec == SpecInit /\ [][Next]_CleanupVars

\* Hosts are alike.
HostPerms == Permutations(Hosts)

-----------------------------------------------------------------------------
(* What must hold.                                                         *)

\* The cells whose records say they live: roots, forks made.
LiveRecs == {b \in Cells : LiveRec(b)}

\* Nothing a live cell needs is deleted: it recovers as a reader of its record finds it (doc-33),
\* every extent it names reads back as itself, and a record a writer took is there; so does its
\* state at each version it names (TASK-476); and the writer whose taking the record is reads every
\* extent its guest holds where its state acknowledged says it is.
NothingNeededGone ==
    /\ \A b \in LiveRecs :
          LET r == Recover(b, head[b].origin) IN
          /\ r.ok
          /\ \A x \in DOMAIN r.st.ext : Readable(x, r.st.ext[x])
          /\ taken[b] >= 0 => head[b] # None
    /\ \A b \in LiveRecs : \A v \in CellView(b).vers :
          LET r == StateAt(b, v.at) IN
          /\ r.ok
          /\ \A x \in DOMAIN r.st.ext : Readable(x, r.st.ext[x])
    /\ \A h \in Hosts, b \in LiveRecs :
          (Ready(h, b) /\ Taking(ses[h][b], b)) =>
              \A x \in DOMAIN ses[h][b].st.ext \cap DOMAIN View(h, b).ext :
                  Readable(x, ses[h][b].st.ext[x])

\* Each live cell's history is a path of its own commits from the commit it started from, every
\* one applied once, holding what they made; and its state at each version it names is that
\* history to the version's commit (TASK-476).
HistoriesOwn ==
    /\ \A b \in LiveRecs :
          LET r == Recover(b, head[b].origin) IN
          r.ok => /\ OwnStart(b, r.st.tip) = head[b].base
                  /\ ~r.st.dup
                  /\ r.st.hist = Anc(r.st.tip)
                  /\ DOMAIN r.st.ext = MadeBy(Path(r.st.tip), {})
    /\ \A b \in LiveRecs : \A v \in CellView(b).vers :
          LET r == StateAt(b, v.at) IN
          r.ok => /\ r.st.tip = v.id
                  /\ ~r.st.dup
                  /\ r.st.hist = Anc(v.id)
                  /\ DOMAIN r.st.ext = MadeBy(Path(v.id), {})

\* A version a writer of its cell acknowledged stays the cell's until a drop of it is asked, or a
\* deletion ends the cell (TASK-476): takeovers carry it, and nothing else names it no more.
VersionsStay ==
    \A b \in Cells :
        head[b] # None /\ head[b].epoch # Final =>
            \A t \in acked[b] :
                commits[t].ver /\ commits[t].cell = b /\ ~commits[t].asked =>
                    \E v \in CellView(b).vers : v.id = t

\* A version told dropped stays dropped (doc-33): no take brings it back from the footer that cut
\* it (droppedNamed).
DropsStay ==
    \A b \in Cells :
        head[b] # None /\ head[b].epoch # Final =>
            \A t \in DOMAIN commits :
                commits[t].dropped /\ commits[t].cell = b => ~\E v \in CellView(b).vers : v.id = t

\* No acknowledged commit is lost: each is in its cell's history, and in the guest's of the writer
\* whose taking the head is.
NoAckedLost ==
    /\ \A b \in LiveRecs :
          LET r == Recover(b, head[b].origin) IN r.ok => acked[b] \subseteq Anc(r.st.tip)
    /\ \A h \in Hosts, b \in LiveRecs :
          (Ready(h, b) /\ Taking(ses[h][b], b)) =>
              acked[b] \subseteq Anc(View(h, b).tip)

\* A cell made on its host, told made, its record not created yet, is lost with its host's disk
\* alone (board 18522): its writer is open, or the host's disk keeps its making; and a local fork's
\* record left being made has its protocol under way on some host, which ends it, made or given up.
MakingsKept ==
    "disk" \notin Can =>
        \* A cell some writer took (a cell made on its host, a local fork's child, its call answered
        \* at once) and with no record yet.
        /\ \A c \in Cells :
              (taken[c] # -1 /\ head[c] = None /\ c \notin gone)
                  => \E h \in Hosts :
                        \/ ses[h][c] # None
                        \/ \E k \in makings[h] : k.b = c
                        \/ proc[h] # None /\ proc[h].b = c
        /\ \A c \in Cells :
              (head[c] # None /\ ~Deleted(head[c]) /\ head[c].kind = "forking"
                  /\ head[c].holder # 0)
                  => \E h \in Hosts : proc[h] # None /\ proc[h].b = c

\* Reachability (Reaches*): each rule's guarded case happens, its model expecting the violation.
NoAckRefused == "ackRefused" \notin seen
NoMakingResumed == "makingResumed" \notin seen
NoLandedAfterGet == "landedAfterGet" \notin seen
NoOpenRefused == "openRefused" \notin seen
NoLateState == "lateState" \notin seen
NoMidTakeSkipped == "midTakeSkipped" \notin seen
NoRereadChanged == "rereadChanged" \notin seen
NoTakenAfterListing == "takenAfterListing" \notin seen
NoUploadBeforeState == "uploadBeforeState" \notin seen
NoAckOpened == "ackOpened" \notin seen
NoLazyLateState == "lazyLateState" \notin seen
NoEagerReturn == "eagerReturn" \notin seen
NoAckUnrecorded == "ackUnrecorded" \notin seen
NoPastEndWalked == "pastEndWalked" \notin seen
NoDroppedPastEnd == "droppedPastEnd" \notin seen
NoPastStateEnd == "pastStateEnd" \notin seen
NoLocalMade == "localMade" \notin seen
NoLocalForkFailed == "localForkFailed" \notin seen
NoPassOverUnmade == "passOverUnmade" \notin seen

\* No extent ID is minted twice.
NoIdTwice == ~twice

\* No placement takes a cell back from a later one.
HeadsCurrent == \A b \in Cells : head[b] # None /\ head[b].epoch # Final =>
                                     head[b].token >= taken[b]

\* A making told it made a cell loses it only to a deletion of it asked by who may.
DeletedOnlyByDeletes ==
    \A b \in Cells : head[b] # None /\ Deleted(head[b]) /\ head[b].maker \in Made =>
                         head[b].maker \in doomed

\* One making, not deleted, is told it made each cell.
OneMaker == \A b \in Cells : Cardinality(makers[b] \ doomed) <= 1

\* Not a rule's: a segment a writer relocated an extent out of is never deleted. Its violation is
\* reached (mutations/ReachesRelocatedFreed): writers' compaction frees what it copied out of.
NothingRelocatedFreed == \A k \in relocated : Obj(k) # None

\* Nothing failed that must not: a pass of the collector, a cell opened (its log ending inside a
\* commit), a WAL diverging from a cell whose last commit is its own.
NoErrors == errors = {}

\* A key names one object, ever (TASK-407): every PUT at a segment's or a checkpoint's key
\* writes what every other at it did, if any did, deleted since or not. Readers need no versions of
\* a key: what the host keeps of it, in memory, in its part cache, or asked of its peers, is of
\* the one object.
KeysWrittenOnce == \A p, q \in written : p[1] = q[1] => p[2] = q[2]

\* Every reference is named by its child's record, its origin the reference's origin, which the
\* child's cell's pass retires it by once the child is deleted (TASK-395.10); or is of a fork of a
\* version being made, its record yet to come; or it is marked, retired before, a slow restore's,
\* which its parent's cell's next pass deletes (retirementsMarked). Any other no pass retires, for
\* ever.
ReferencesNamed ==
    \A r \in refs :
        \/ head[r.c] # None /\ head[r.c].origin = <<r.p, r.at>>
        \/ \E h \in Hosts : /\ proc[h] # None /\ proc[h].op = "restore" /\ proc[h].b = r.c
                           /\ proc[h].og = <<r.p, r.at>>
        \/ r \in marked

\* A reference standing after its retirement is marked (TASK-395.14): a slow restore wrote it
\* again, the child deleted or its cell removed since. No record will name it, nor will its
\* child's cell's passes retire it again, skipping the dead cell, whose listing it changes not; its
\* parent's cell's listing it changes, and that cell's next pass deletes it, by its mark.
ReferencesRetiredMarked == \A r \in refs \cap retired : r \in marked

\* A cell a pass removed whole never lives again, nor is being made again (TASK-455): no restore
\* takes its ID. A deletion run again may leave it a record deleted.
RemovedStayGone == \A b \in gone : head[b] = None \/ Deleted(head[b])

\* No writer holds a deleted cell (TASK-455's review): a deletion's final record, its fence,
\* stands; no writer takes it, and the one that held it stops at its next GET.
DeletedUntaken ==
    \A h \in Hosts, b \in Cells :
        (Ready(h, b) /\ Taking(ses[h][b], b)) => head[b] # None /\ ~Deleted(head[b])

\* A closed run keeps its epochs, as trusted readers find them (TASK-449, board 6017; doc-33): from one
\* step to the next where both may act on b's states (no take mid-way), the runs only grow. While a
\* take is mid-way they may change (a superseded taker's state, landed, naming a late segment its
\* successor's walk missed: TLC's BucketTakeovers trace of 2026-12-05), but nothing acts on them
\* then; and a taker goes on from the newest state its claim found, so the runs the next trusted
\* reader sees extend those the last one did. So an origin keeps the epoch of its parent's segment,
\* and recovery reads the checkpoint there by its key, whenever after.
NamedEpochsStay ==
    [][\A b \in Cells :
          head[b] # None /\ head'[b] # None /\ Trusted(b) /\ Trusted(b)' =>
              LET r == RunsFor(b, head[b])
                  r2 == RunsFor(b, head[b])'
              IN /\ Len(r) <= Len(r2)
                 /\ \A q \in 1..Len(r) : r2[q] = r[q]
      ]_vars

\* Every fork made has its reference under its parent's cell, naming its origin (TASK-395):
\* written before it is made, retired only once it is deleted.
ReferencesStand ==
    \A b \in LiveRecs :
        head[b].origin # <<>> => RefOf(head[b].origin[1], head[b].origin[2], b) \in refs
=============================================================================
