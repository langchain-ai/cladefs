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
for authorization, skipping any reader whose pin has expired or whose ring
was revoked. If the last release won that race, the upgrade fails and the
next open acquires a fresh expiring reader pin. A per-slot lock serializes
recovery. Unrelated versions can open concurrently. The table limits the
number of slots to 4096 and queued callers per slot to 1024.

[VersionReader](../../crates/cladefs_core/src/read_only.rs) owns the
immutable extent map, root, capacity, kind, keys and expiring
[`ReaderPin`](../../crates/bucket_cell/src/reader_pin.rs) keeper
(`PinKeeper`, shared via `VersionHold`). The governor counts recovered
states held outside the decoded cache. Warm work, mounts and forks all hold
the same reader while they use it. An idle checkpoint in the cache carries
no right to read it.

## Opening a version

1. Check the trusted head. A local writer can have committed a version
   before uploading it. For a same-tenant miss, wait for the maker and
   synchronize that cut. A fenced writer defers to bucket history.
2. Check deletion, shredding, the exact cut and permission. Use the
   consumer's tenant to decide whether sharing is required. The pin lives
   under the source cell's `refs/<at>/reader-pins/<run>`, so shredding one
   consumer cannot release another consumer's protection. A cache hit still
   requires this check.
3. On a miss, acquire a storage-v8 expiring `ReaderPin` on
   `(origin.parent, origin.at)` (refused with `ENOTSUP` below storage v8).
   Reread the trusted name and check the cut, kind and permission again
   (releasing the pin on mismatch, expiry, error or cancellation). Start
   `PinKeeper` to refresh the pin and attach its shared `PinStatus` to
   `BucketSnapshot`. Only then recover and serve bytes. A drop or unshare
   before this check refuses the open. Afterwards, a drop or unshare blocks
   new consumers. Key revocation, shredding and pin lease expiry still halt
   affected reads.

The [read-only device](../../crates/cladefs_fs/src/storage/device.rs) serves
immutable mounts and the in-process 9P and NFS disks directly. There is
no parent directory or writable export child. Live disks keep their
existing writable path. The export holds its reader until the guest
stops and the DAX mappings and pinned pages are released. In-flight reads
also own their source.

A real fork still creates a child. A local fork copies the parent's
`VersionHold` (`Arc<PinKeeper>`) into the
[child's plan](../../crates/local_cell/src/takings.rs) before returning to
the caller. If the first opening closes while publication is pending, the
next opening adopts the same hold. Successful publication releases it for
everyone after the child's reference and trusted check. On failure it lasts
through the last opening's teardown. This check matters even if the parent
can still supply every byte.

## Why collection is safe

The collector reads the trusted state **before** listing `refs/` for each
origin. A pass that sees 42 keeps the cut. A pass that sees its removal
started that observation after the admitting check, which followed
`ReaderPin::acquire`. Its listing must therefore see the pin while a reader
still depends on it. Skipped passes delete nothing. This relies on unique
committed cuts, the existing listing consistency and no revival of a
dropped name.

The collector groups references by cell and segment. Reader admission also
checks the epoch. The writer's relocation planner includes `refs/` in
`referenced_at`. Even if a writer misses that hint and copies current data
elsewhere, only the collector (or writer inline cleanup, which lists
`refs/` first) can delete old objects. Normal retention of checkpoints,
segments and transitive parents applies.

## Expiration and cleanup

Each open acquires a disjoint `ReaderPin` (`<C>refs/<at>/reader-pins/<run>`)
under storage ratchet v8 (`STORAGE_READER_PINS`) and runs a `PinKeeper` task
that refreshes it every `PIN_REFRESH` (~3m20s) within a local monotonic
`PIN_LIVE` deadline (9 min — 1 min inside `PIN_STALE`, 10 min). If the
bucket is unreachable past `PIN_LIVE` or a refresh observes that the pin was
reaped, `PinKeeper` marks `PinStatus` lost without sending further refreshes
so every `VersionReader`, `open_view()` handle, and `ExtentCache` page-in
halts with `ESTALE` before the collector can reap the pin and its data.

When the last `Arc<VersionReader>` and any provisional `LocalFork` drop,
`PinKeeper` deletes the pin object with a bounded best-effort `DELETE`
(`PIN_RELEASE_TIMEOUT`, 5 s). On daemon crash or bucket outage during close,
no per-disk reader journal, boot recovery scanner, or manual
`DecommissionHost` is needed: the collector automatically reaps the stale
pin once `PIN_STALE` (10 min) elapses.

## Checking the contract

Run `bazel test //crates/cladefsd:cladefsd_test` for cold reads, sharing,
export teardown and provisional fork handoff. Run
`bazel test --config=madsim //crates/cladefs:madsim_test` for remote
deletion, an interrupted cold read, collector races, inline cleanup and
failed forks. The export test uses the in-process disk with a test server.
It exercises the storage path without booting a guest kernel.

The `ReaderPin` acquire/verify/refresh/lease-expiry/reap protocol is
model-checked by [ReaderPins](../../specs/reader-pins/ReaderPins.tla)
(`bazel test //specs:reader_pins_tla_test`).
