# Reading a named version after its name goes away

An NFS client opens version 42 and reads block A. The owner drops 42,
overwrites B and compacts the disk. The collector runs. When that client
first asks for B, it gets **the bytes from 42**, even if B has never been
on this host. A new open fails. After the last reader and dependent fork
are gone, a later pass can reclaim B.

## What is shared

Each daemon has one [reader table](../../crates/cladefsd/src/versions.rs)
for its routed bucket. The key is the full cell ID (including tenant) and
the version ID. The trusted name identifies a cut by closed segment and
writer epoch. Cache shards only determine where bytes are cached. A second
shard cannot create a second recovery of the same live reader.

A slot holds a weak pointer. Upgrading it reserves a use before any wait
for authorization. If the last release won that race, the upgrade fails
and the next open publishes a fresh reference. A per-slot lock serializes
recovery. Unrelated versions can open concurrently. The table limits the
number of slots to 4096, queued callers per slot to 1024 and concurrent
recoveries to 16.

[VersionReader](../../crates/cladefs_core/src/read_only.rs) owns the
immutable extent map, root, capacity, kind, keys and protection. The
governor counts recovered states held outside the decoded cache. Warm
work, mounts and forks all hold the same reader while they use it. An idle
checkpoint in the cache carries no right to read it.

## Opening a version

1. Check the trusted head. A local writer can have committed a version
   before uploading it. For a same-tenant miss, wait for the maker and
   synchronize that cut. A fenced writer defers to bucket history.
2. Check deletion, shredding, the exact cut and permission. Use the
   consumer's tenant to decide whether sharing is required. The reference
   is in the source tenant, so shredding one consumer cannot release
   another consumer's protection. A cache hit still requires this check.
3. On a miss, create the incarnation index entry, then the origin reference,
   then check the incarnation tombstone. Reread the trusted name and check
   the cut, kind and permission again. Only then recover and serve bytes.
   A drop or unshare before this check refuses the open. Afterwards, a drop
   or unshare blocks new consumers. Key revocation and shredding still halt
   affected reads.

The [read-only device](../../crates/cladefs_fs/src/storage/device.rs) serves
immutable mounts and the in-process 9P and NFS disks directly. There is
no parent directory or writable export child. Live disks keep their
existing writable path. The export holds its reader until the guest
stops and the DAX mappings and pinned pages are released. In-flight reads
also own their source.

A real fork still creates a child. A local fork copies the parent's hold
into the [child's plan](../../crates/local_cell/src/takings.rs) before
returning to the caller. If the first opening closes while publication is
pending, the next opening adopts the same hold. Successful publication
releases it for everyone after the child's reference and trusted check.
On failure it lasts through the last opening's teardown. This check matters even
if the parent can still supply every byte.

## Why collection is safe

The collector reads the trusted state **before** listing references for
each origin. A pass that sees 42 keeps the cut. A pass that sees its
removal started that observation after the admitting check, which followed
publication. Its listing must therefore see the reference while a reader
still depends on it. Skipped passes delete nothing. This relies on unique
committed cuts, the existing listing consistency and no revival of a
dropped name.

The collector groups references by cell and segment. Reader admission also
checks the epoch. The writer's relocation planner includes ephemeral
references in `referenced_at`. Even if a writer misses that hint and copies
current data elsewhere, only the collector can delete old objects. Its
normal retention of checkpoints, segments and transitive parents applies.

## Outages and cleanup

The existing host-incarnation reference works on older storage ratchets.
A storage-v8 reader pin can expire during a long bucket outage. A named
reader must resume afterwards without reopening a name that may be gone.
Its reference therefore has no refresh deadline. Reads that need the
bucket can still stall or fail while the bucket is unavailable.

Every publication uses a new ID. A late delete cannot erase a reopened
reader's reference. Register the ID before publishing either key. After
the last use, delete the reference before its index. A background scan
retries failed cleanup in pages, checking live IDs **after** listing.
Each create is dispatched once. If the reference PUT went unanswered,
a negative HEAD cannot rule out its late arrival. Keep the index until
the reference is observed or the incarnation is retired. If a PUT never
lands, the scanner retires the incarnation once no publisher, user or
release still holds it. New publications wait while the scanner installs
the replacement ID. A failed retirement blocks publication until retry.

[Reader incarnations](../../crates/cladefs_core/src/ephemeral_host.rs)
are separate from the host's recoverable ephemeral children. An exclusive
directory lock stays held through the last reader. On restart, retire the
prior reader incarnation in all bucket members before publishing under a
new one in that directory. When no ephemeral journal is configured, a
degraded boot can place the reader journal on a different managed disk.
Boot checks every configured disk and retries inaccessible journals
independently, including when no new reader opens. With lost storage or
an unmanaged host without a journal, an operator must establish that the
old process and workers have stopped and decommission the logged reader
incarnation. A timeout cannot prove that.
See the [failed lease approach](../../dead-ends/lease-fenced-mirror-deletes.md).

## Checking the contract

Run `bazel test //crates/cladefsd:cladefsd_test` for cold reads, sharing,
export teardown and restart. Run
`bazel test --config=madsim //crates/cladefs:madsim_test` for remote
deletion, an interrupted cold read, collector races and failed forks.
The export test uses the in-process disk with a test server. It exercises
the storage path without booting a guest kernel.

[VersionReaders](../../specs/version-readers/VersionReaders.tla) models two
overlapping reference lifetimes, an always-warm stale candidate, a foreign
join, a fork, a superseded block and a concurrent pass. A second consumer of
the first reference reserves, checks permission and leaves independently.
It can outlive the original consumer, even while awaiting authorization.
The reader host can be partitioned while writer and collector progress.
The last outstanding use stands for a
read or mapping. A crash ends all local uses only once external work has
stopped. The model assumes this quiescence. The implementation must establish
it even for external workers that survive a daemon crash. The model folds
index publication into dispatch and ordered successful deletes into one
step plus a delayed duplicate. A new boot uses disjoint
keys. An unanswered PUT that never lands has no effect on data retention.

`Authorized` checks admission, `Protected` and `LateSafe` check ownership,
`ColdBytes` checks availability of the original object, and `Tracked` checks
cleanup reachability. `Reclaim` requires eventual deletion after the writer moves
on and all users leave, assuming reconnection, eventual retirement of dead
hosts, resolved requests, fair cleanup and recurring passes. Safety makes no
such timing assumption. Run `bazel test //specs:version_readers_tla_test`.
Each row names the broken rule configurations and intact witnesses in
[`mutations/`](../../specs/version-readers/mutations). The runner requires
the specified invariant or temporal property to fail.

| Obligation | Mutation | Reachable with all rules |
| --- | --- | --- |
| Recheck the cut and the caller | NoPostCheck, NoExactOrigin, NoReauthorize | ReachesFailedReclaim, ReachesMismatch, ReachesRejectedHit |
| Retain the original object through a pass | NoRelist | ReachesColdRead |
| Serialize same-reference admission and last release | NoJoinClosing, NoHoldReservation | ReachesJoin, ReachesReservation |
| Close only after the final use | NoDrain, NoHandoff, NoCheckFork | ReachesDraining, ReachesHandoff, ReachesRefusedFork |
| Isolate retries and concurrent index scans | NoFreshKey, NoCheckOwner | ReachesReopen, ReachesConcurrentScan |
| Keep unresolved writes discoverable | NoTrackCreate, NoObservePut | ReachesCancelledPut, ReachesPendingScan |
| Distinguish a partition from permanent loss | NoRetireDead | ReachesOutage, ReachesRetirement |
| Retire an idle generation only after its final use | NoIdleOnly | ReachesIdleRotation |
| Reclaim even with delayed requests | NoReapLate | ReachesLatePut, ReachesLastRelease |

This finite model abstracts trusted reads, index routing, bulk recovery,
physical DAX teardown, keys and byte authenticity. It assumes the existing
bucket, mirror, ephemeral and reader-pin protocols. It cannot test the Rust
implementation, prove a partitioned process dead or predict fork cost.
