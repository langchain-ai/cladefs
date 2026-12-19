# Writers delete their own cell's dead data; the collector becomes a backstop

Board 18874. Implemented and enabled by default (`[bucket].inline_cleanup = true`,
board 18895). The user's direction (2026-12-17): a sweep over every cell should
not be the only way garbage goes, and a cell that never has children should
never need an asynchronous pass.

A VM's disk cell runs for a week and is never forked. Today a pass lists it
every 6 hours, 28 times, and each time finds what its writer already knew: the
segments it relocated out of are dead. Under this design the writer deletes
them at the checkpoint round that made them dead, and no pass visits the cell
except a rare backstop.

## Why

- **Requests.** A sweep costs every cell at least one GET of its collector
  lease and one LIST, idle or not, and one more LIST for each 1000 objects
  the cell holds. LIST is the expensive request class; DELETE is free. At list
  prices (not measured, see Staging), 120 sweeps a month over a million cells
  is about $580 on R2 and $650 on S3 before any cell that changed.
- **Delay.** Dead data stays up to 6 hours, longer when a sweep's budget stops
  it.
- **The writer already knows.** The work a pass does to find a live cell's
  garbage repeats what the cell's writer holds in memory.

## What the writer already has

The [relocation round](../../crates/local_cell/src/relocations.rs), run by
the uploader at each checkpoint round, already:

- reads the versions its state names (`writer.versions()`);
- lists `<C>refs/` for the origins other cells hold, by delimiter, one
  `<at>/` prefix for each origin (`cleanup::list_refs`; see Listing by
  prefix, below, for why not key by key);
- recovers the state at each such `at` once and keeps the keys it reads
  (`Pins`);
- counts the live bytes of each of the cell's own segments
  (`LocalCell::sparse`).

It uses them to choose what to relocate. The same facts say what may be
deleted. Every holder of a cell's state is a key under `<C>refs/<at>/`, and
the set is closed: `layout::Keeper` names forks' references, ephemeral cells'
references, reader pins, mirror holds and mirror pins, and a key there that
nothing recognizes counts as a keeper.

## The rule

The writer deletes only its own cell's data objects: segments, extents stored
on their own, checkpoints and states (`layout::CellData`). It never deletes a
taking record, a reference or its retired mark, a reader pin, a mirror marker,
read evidence, the collector lease, or anything of another cell.

An object of those four kinds may go when all of these hold:

1. **A counted state no longer needs it.** No extent of that state's map is in
   it, and recovery from the checkpoint that state names reads past it.
2. **No kept origin needs it.** For each `at` among the versions that state
   names and each keeper under `<C>refs/`, listed after the state counted:
   neither what recovering the state at `at` reads, nor an object its extents
   are in. These are the pass's `touched` and `named` sets.
3. **The writer wrote it, or holds it in its map.** Its candidates come from
   memory, not a listing, so nothing it uploaded for a state it has yet to
   write is ever one. This replaces the pass's guess at what the head may yet
   name (`Ended::ahead`) with knowledge.

This is the pass's own decision for these kinds
([`Pass::doomed`](../../crates/bucket_cell/src/collector.rs)), given
different candidates. It must be one function that both callers use, not a
second copy.

The first cut is conservative where a pass is not. Every keeper present
counts as standing: a stale reader pin, a reference of a fork given up on,
one of a decommissioned host. A listing that fails, or holds a key under
`refs/` nothing recognizes, deletes nothing that round and says so. The
writer only ever keeps more than a pass would.

## Why the order makes it safe

The writer: writes its state, counts it (a GET of the taking record finds its
taking still), lists `<C>refs/`, decides, deletes.

A holder: writes its keeper, then reads the cell's trusted head and requires
what it holds to be there still.

So one of two things is true of any holder. Its check came before the
writer's state, and then its keeper was written before the writer's listing,
which shows it. Or its check came after, and it sees the newer state and
fails or retries. Holders that do this today:

- a fork of a version: its reference, then the head read, which must name the
  version (rule `forks_check_versions`, `NoForksCheckVersions.cfg`);
- a read-only open: its reader pin, then `states::read_trusted`, retrying at
  the newer state
  ([read_only.rs](../../crates/cladefs_core/src/read_only.rs), review 1004);
- a version reader: its reference, then the trusted name read again
  ([version-readers.md](version-readers.md)).

The audit (board 18880) read the rest, and each does the same:

- an ephemeral cell's reference: then `states::trusted_waiting`, which
  refuses and takes the reference back
  (`lifecycle::fork_ephemeral_with`);
- a mirror hold: then `states::trusted_waiting` in `mirror::copy`, before any
  object is copied;
- a mirror pin: it lives in the mirror's bucket, and the hold or reference it
  leads to in the cell's own bucket is checked as above.

The audit originally found two unheld version paths — `OpenCell::create_at_version`
(used by standalone / `cladefs_fskit` readers) and `OpenCell::fork_local`
(`Uploader::version_source()` passing `protection: None`). Both are now fixed
(board 18895): `Shared::version` writes a `ReaderPin` before verifying the
trusted head via `states::trusted_waiting`, keeps it refreshed with
`bucket_cell::reader_pin::PinKeeper` for the lifetime of the open (halting reads
with `ESTALE` on expiry/loss and releasing on clean close), and `VersionSource`
/ `LocalFork` require a non-optional hold (`VersionHold` / `LocalForkHold`) so
an unheld version open cannot be constructed. With every holder following the
keeper-before-head-check order, `[bucket].inline_cleanup` defaults to `true`.
When a cell's dead candidates exceed `states::MAX_CLEANUP_CANDIDATES` (65,536),
the writer deletes the tracked set in `DELETE_BATCH` chunks without stalling,
frees tracking slots for subsequent writes, and leaves any overflow to the
collector's backstop sweep (which keeps its 6-hour cadence).

Three more facts carry the rest:

- **A late delete is harmless.** A data key names its epoch and segment and is
  written once. What rule 1 found dead is dead in every later state of the
  cell, so a delete landing after a takeover removes what nothing can name.
  This is why
  [lease-fenced deletes](../../dead-ends/lease-fenced-mirror-deletes.md) do
  not apply: they failed on keys written again.
- **A takeover cannot go back.** A take freezes its predecessor's epoch at the
  newest state it finds there (`states::freeze`), listed after its claim. A
  state the old writer counted was written before that claim, so the taker
  goes on from it or a later one.
- **Two deleters need no fence between them.** A pass and the writer may
  delete in the same cell at once. Both apply one rule to garbage that stays
  garbage. The collector lease goes on fencing passes for what only passes
  do.

### Listing by prefix

A holder may hand an origin to another: an ephemeral cell migrates to a new
incarnation, or is promoted and its reference becomes a fork's. Each writes
the new key before it retires the old, both under `<C>refs/<at>/`.

A listing key by key that runs to several pages can still show neither: the
new key is written behind the page already read, the old one retired ahead of
the page to come (`NoWriterPrefixes.cfg`). So the writer lists `<C>refs/` by
delimiter, as a pass's `collector::referenced` does: an origin is then one
entry, `<at>/`, which is never empty during a handoff and so never missing
(rule `writerPrefixes`, `BucketHandoff.cfg`). A key directly under `refs/`,
or a prefix that is no `<at>`, deletes nothing that round.

A pass is exposed today where it lists `<C>refs/<at>/` key by key: its
relisting of an origin with a stale reader pin (board 18881), and its checks
before abandoning a promotion (board 18894). Each has a reproducer, ignored
under its task, and neither is fixed by this change.

## What stays the collector's

- **Cells with no writer.** A deleted cell's removal whole and the references
  it retires; a base no longer written whose version children hold; what the
  last child's deletion frees in its parent.
- **What the writer cannot see.** Objects dead before its take, which its map
  never held: older epochs' checkpoints and states, segments uploaded and
  never named. A take lists its predecessor's segments and states already
  (`states::freeze`'s walk), so it can clear those; anything older waits for
  a pass.
- **Everything outside the four kinds.** Reaping stale reader pins, trimming
  read evidence, giving up on forks of dropped versions, recording usage.

So passes still run. What changes is how often, and that a cell never forked
or read from elsewhere has nothing left for them.

## The backstop

Two ways, in order of cost to build:

1. **The same sweep, rarely.** Weekly instead of every 6 hours: about a
   thirtieth of the requests, no new mechanism.
2. **Passes only where needed.** A small index in the bucket of cells that
   need one (a reference retired, a cell deleted, a take that found
   leftovers), listed instead of every cell.

Start with the first. The second is worth building only if the measurement
says the weekly sweep still costs too much.

`cladefs-gc --usage` reads what each cell's last pass recorded in its
collector lease. With passes rare, and writers deleting between them, that
goes stale. Whatever bills or enforces quotas by it needs another source
before the cadence drops.

## Formats

The first cut adds no storage version and no field. A writer recomputes what
is dead from its map and its listings. If keeping the pending garbage across
a take in the state proves worth it, that is a format change to bring to the
user then.

## Verification, in the same change as the code

- **TLA+** (`specs/bucket`): an action for the writer's delete, with a
  mutation and a reachability witness for each rule:
  - deletes only on a counted state (`NoWriterCounts`: a take that froze
    before the state loses what it dropped);
  - lists `<C>refs/` after the state, not before (`NoWriterListsAfter`: a
    fork that checked in between loses its origin);
  - keeps what each kept origin's recovery reads, not only what its extents
    are in (`NoWriterKeepsRecovery`);
  - witnesses: a writer's delete lands after a takeover; a writer and a pass
    delete in one cell; a fork races a version's drop and each side wins
    once.
- **The madsim world**: a workload in the swarm with writers cleaning up
  while forks, version readers, read-only opens, takeovers and passes run.
  Its oracle reads every live cell and every kept version to the last byte.
  BUGGIFY sites hold the writer between its count and its listing, between
  its listing and its deletes, and hold a delete past a takeover.
- **Shuttle**: the checkpoint round's cleanup against close, handoff and
  drain.
- **Hostile bounds**: a listing of `refs/` with unknown keys, an `at` of 0,
  of the cell's end, past it, and `u64::MAX`.
- **Transient faults**: a path in `tests::transient`'s `Rig`. A bucket that
  refuses deletes or listings delays cleanup and fails no commit; cleanup
  resumes with no restart.
- **Hand mutants** for each rule, pinned to the test that kills it.

Cleanup runs in the uploader's checkpoint round, never in a commit's reply
(the `fsync` rule). A failed delete is retried the next round and counted in
a metric, not dropped.

## Staging

0. **Measure.** On the fleet bucket: a sweep's requests by kind
   (`cladefs_gc_sweep_requests`), the dead bytes a pass finds and how long
   they waited, and the share of cells with any keeper. Recorded in
   `profiles/runs/`. This decides the backstop, and whether the rest is worth
   its risk.
1. **Refactor.** Lift the pass's decision for the four data kinds into one
   function of its candidates, the trusted head and the kept origins'
   recoveries. No change in behaviour.
2. **Audit the holders.** Every `Keeper` kind writes its key and then checks
   the trusted head. Those that do not are fixed first, each with its spec
   rule.
3. **The writer's cleanup,** in the checkpoint round, with the verification
   above. Passes keep their cadence: they now find nothing in cells with a
   live writer, which is itself a check.
4. **The take clears its predecessor's leftovers.**
5. **Drop the cadence,** once usage has another source.

## Dead ends read

- [lease-fenced-mirror-deletes](../../dead-ends/lease-fenced-mirror-deletes.md):
  a delete can land any time after it is sent. Kept as a constraint; met by
  deleting only what stays dead.
- [collector-in-flight-declarations](../../dead-ends/collector-in-flight-declarations.md):
  writers telling the collector what they have in flight. Not needed here:
  the writer decides for itself.
- [reference-tombstones-in-place](../../dead-ends/reference-tombstones-in-place.md):
  on retiring references, which stays the collector's.

None records a writer deleting its own cell's data.
