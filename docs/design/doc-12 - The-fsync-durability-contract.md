---
id: doc-12
title: The fsync durability contract
type: other
created_date: '2026-10-31 22:17'
updated_date: '2026-11-20 19:43'
---
# What an acknowledged fsync survives (TASK-66)

doc-2's requirement 2 is the rule: a crash may lose a suffix of recent history, and the filesystem
recovers to a prefix of it. fsync keeps its ordering, and need not wait for a commit to be local. This says
what that means, failure by failure. The *Tested by* column names what shows it, or says nothing
does: a claim no test shows is a design statement, not a result.

*Revised 2026-11-04 (doc-13, TASK-164):* with DAX as without it, writeback is the write path. A DAX
file's written pages are private pages in host memory, as the page cache's are folios in guest RAM,
and reach the cell only as writeback `WRITE`s them, then commits. The window plays no part in
recovery.

## The levels a commit reaches

| Level | What it means | When |
|---|---|---|
| Ordered | `COMMIT` returned: cladefsd has it, in order: its data in the cell directory's files, its commit record in cladefsd's memory (`Pending`, `Store::commit_locked`) | as `fsync` returns |
| Local | the data synced, then the record written and synced (`Store::make_durable`) | within 50 ms at the median (32 ms on main); the crash bound, 1 s, at most (below) |
| Replicated | of a replicated cell (doc-21): on the disks of f+1 of its configuration's 2f+1 members, the writer's own Local copy one, each synced; or Uploaded | a member's round trip and sync, overlapping the writer's own (TASK-537.3.3) |
| Fast WAL | of a fast-WAL cell (doc-29, removed 2026-12-06, board 16674): appended via offset-checked write to an appendable zonal object store | removed |
| WAL | of an `FSYNC_LEVEL_WAL` cell (storage ratchet v7, board 16717): encrypted under the cell's DEK, synced to the daemon's host-shared POSIX WAL (`[wal].dir`, `O_DIRECT` + `fdatasync`), with that WAL's persistent UUIDv7 CAS-recorded in `<C>head.wal` before ack; cleared back to `None` once cold uploads catch up | one group-committed `fdatasync` (~0.1-1 ms on NVMe/EBS/Hyperdisk; one head CAS only when transitioning from detached to attached) |
| Uploaded | in the bucket, a contiguous prefix, acknowledged by the head's swap while the writer holds it | the lag (below) |

*Revised 2026-11-08 (TASK-221, the user's decision: the window is what main achieves):* "within
50 ms" is the **median**: cladefsd makes the commits ordered local every 50 ms, a flush behind the
host's disk at worst. Measured on main (08d444ef7, GCE n2-standard-16, jailed, 3 rounds each of
fxfs-guest-pgbench and -pgbench-dax, ~365,000 commits a round, cladefsd's `durable_lag_*` stats): the
median 32 ms or less, p99 64 ms or less, 85% within 50 ms, and the longest under 1,024 ms (about
0.7% of commits over 64 ms). What a daemon or host crash may lose is bounded by that longest lag:
**the crash bound, 1 s**. The daemon-killed test holds cladefsd to it (`CRASH_LOSS_BOUND_MS`), and the
pgbench cases to the median (`durable_lag_within_50ms`). Shortening the tail is performance work
(TASK-221's notes: commits whose sealing copies whole extents into the open segment).

A guest's **fsync, fdatasync, msync and O_SYNC** wait for *ordered*. **sync, syncfs, unmount and
freeze** ask for `COMMIT_UPLOADED`, and wait for *local*, and with a bucket, for *uploaded*.
So an acknowledged fsync is not yet local: it is ordered, and survives what leaves cladefsd alive.

*Added 2026-11-12 (TASK-384):* *uploaded* needs *local* of the commits, not of the
segment's framed file. A segment's upload waits for its commits' records synced in its log (the
flush), and for its framed file written, not synced: the framed file's sync, and its directory's,
go on at once with the upload, and the open cell hears of the acknowledgement only once they are done,
its files leaving then as before. A crash meanwhile keeps every commit: the segment's raw file and
log, which hold them, stay until its framed file is synced; once the bucket acknowledged it,
recovery takes its commits as the bucket's (`wal::recover`: a log's commits the start acknowledged
are the bucket's), and, the cell not told yet, the bucket's state, which the cell opens on, holds
them. And the next segment's raw file and log are made ahead of it, under their names, their
entries synced off the commits: a raw file and log holding no record, past the last segment,
hold nothing, and an opening removes them (`ending`, TASK-334). An uploaded commit, closing a segment
and opening the next for its upload, waited for those syncs one after another, ext4 journal
commits, some 8 ms over the bucket's round trip on ubu1; 2 ms after
(`durable_commits_through_the_daemon`, crash test `segments_upload_before_their_framed_files_are_durable`).

*Noted 2026-11-15 (TASK-397):* none of the figures above ran with the cell directory on ubu1's home, which
is ZFS. The median, the p99 and the crash bound are GCE's (TASK-221), and TASK-384's 8 ms and 2 ms
are of a cell directory on ubu1's ext4 scratch disk (/mnt/fxdax-scratch) with the bucket on tmpfs. What did
run on ZFS is every measurement scripts/bench-rounds.sh made before 2026-11-15: its results'
directory, in the home, held each run's cell directories and its file bucket. Their local commits' sync rates
(TASK-371's 3.2/s, 6.1/s, 10.8/s and 15.9/s; docs/measurements' ubu1-loop-baseline-2026-11-11, its
-governed run and ubu1-unsafe-2026-11-11) are ZFS's syncs' as much as cladefs's, 91 ms a sync there
against 32.5 ms with the cell directory on ext4 and the bucket in memory, and say nothing of this
contract's *local*. bench-rounds.sh now keeps a run's cell directories on ext4 and its bucket on
tmpfs, and refuses another filesystem (scripts/test-e2e-job.sh).

The lag is bounded by commits and bytes (`upload::Options`: 4096 commits, 1 GiB, by default) and in
time by the segment's age. Past the bound, commits wait: the lag is what a lost host can cost, and
it stays within the bound.

## What each failure keeps

| Failure | fsync acknowledged | sync acknowledged | Tested by |
|---|---|---|---|
| Guest crash or panic, VM reset | kept | kept | fxfs-guest-crash, -crash-dax; guest/sim's `cow_crash_between_bytes_and_commit` (a commit held after its bytes) |
| VMM killed (SIGKILL) | kept | kept | fxfs-guest-crash-dax-killed |
| cladefsd killed | what was ordered within the crash bound (1 s) may go, its records unwritten; a prefix stays, a file whose fsync returned in that time found short or empty at worst. The VM exits 158 | kept | fxfs-guest-crash-dax-daemon-killed (1 of 296 files told of went, GCE r342), fxfs-guest-daemon-lost |
| Host reboot or kernel crash, disk kept | what was ordered within the crash bound may go; a prefix stays | kept | **nothing: no test loses a host's page cache (TASK-67)** |
| Host lost, disk with it, with a bucket | the unuploaded lag goes; a prefix stays | kept | the madsim world (doc-7, its unsure blocks, board 16564); **no guest test (TASK-67)** |
| Host lost, without a bucket | everything goes | everything goes | not a recovery case: a cell with no bucket, or whose bucket is a file bucket beside it (an image's, `<image>.bucket`), lives on one disk; cladefsd refuses to start without a bucket (`CLADEFSD_REMOTE`, TASK-45) |
| The bucket failing for good: out of reach, full, refusing its credentials | kept: waits at the lag bound, then fails nothing (below) | kept: waits | extent_bucket's `writes_failing_say_why_until_they_land` (a full disk's `ENOSPC`, logged); cladefs's `commits_wait_at_the_lag_bound_while_the_bucket_is_full`, `commits_wait_at_the_lag_bound` (TASK-314); for minutes, slow, full, then out of service, then answering, VM processes writing all the while: cladefs's `cladefsd::tests::soak` (5 min in CI, 30 each night), `fxfs-guest-bucket-soak` with guests (TASK-330.3) |

Every row keeps ordering: what survives is a prefix of the commits, never a later commit without an
earlier one. Filesystems recover by replaying their journal to that prefix. Open-but-unnamed files
are freed as the cell is next mounted.

### A replicated cell's (doc-21, TASK-537.3.6)

*Added 2026-11-19 (TASK-537.3.6):* a cell made or taken with `replicas` f >= 1 (CreateCell) waits
for *replicated* where the table above says *uploaded*: its sync family's `COMMIT_UPLOADED`
returns once f+1 copies hold the commit, or the bucket does, whichever first. Its fsync waits for
the level its `fsync` asks (`FsyncLevel`: Ordered or Replicated; deprecated `FSYNC_LEVEL_LOCAL` maps to Ordered with a warning). Every row keeps ordering,
as above. With f = 1 (three members):

| Failure | fsync (Replicated) acknowledged | sync acknowledged | Tested by |
|---|---|---|---|
| Guest crash, VMM killed | kept | kept | the rows above |
| cladefsd killed, or the host rebooted, disk kept | kept: the reopen is a take, which recovers from the members and its own write-ahead log, whichever goes further | kept | cladefs's `replicated_commits_survive_their_daemon_killed_and_reopened` (the writer's daemon killed mid-workload with the bucket out of reach, started again on its directory, the store opened again); local_cell's `members_go_past_own_logs_by_writer_then_commit` (the choice alone) |
| Writer's host lost, its disk with it | kept: a take on another host fences the two members and recovers from them | kept | cladefs's `replicated_commits_survive_their_writer_and_its_disk` (three daemons, the writer's killed and its directory removed, the bucket out of reach meanwhile); local_cell's `takes_recover_what_a_lost_writers_members_hold` |
| Writer's host lost, the other two left | kept, as above; the taker has no configuration of its own to be had, so it serves degraded (f = 0), the head naming the configuration before until the acknowledgement naming what it recovered names its own (doc-21), and is replicated again as a third host answers | kept | cladefs's `replicated_commits_survive_their_writer_and_its_disk` |
| Writer's host and a member lost | Replicated commits not yet uploaded may go: more than f failures. A take is refused until f+1 of the members other than the old writer answer | as fsync | local_cell's `takes_without_enough_members_to_fence_are_refused` |
| A member lost, writer up | kept, Replicated on the other member meanwhile; the writer replaces it after 30 s (`CLADEFSD_REPLACE_AFTER`), the new one given the tail, and its commits are Replicated again | kept | cladefs's `lost_members_are_replaced_then_the_bucket_releases_commits` (four daemons, the bucket out of reach after the replacement); local_cell's `lost_members_are_replaced_and_commits_stay_replicated` |
| Both members lost, writer up | kept: degraded, its commits wait for Uploaded, uploaded at once; with no replacement to be had it drops to f = 0 once the bucket holds what it told, and comes back as members answer | kept | cladefs's `lost_members_are_replaced_then_the_bucket_releases_commits`; local_cell's `degraded_cells_drop_to_f_zero_and_come_back` |
| The bucket failing | kept, Replicated as before, waiting at the lag bound | kept | cladefs's `replicated_commits_survive_their_writer_and_its_disk` (the commits told durable while the bucket is out of reach, its directory moved aside, the head checked unchanged after) |
| The bucket failing and both members lost | waits, as the bucket failing does above | waits | cladefs's `lost_members_are_replaced_then_the_bucket_releases_commits` (both members killed, the bucket out of reach: the commit's reply waits, then comes once the bucket is back) |

StatCell says `degraded`, `members_up` and `active_replicas`; `/metrics` says
`cladefsd_replication_degraded{cell}` and `cladefsd_replication_members_up{cell}`, and the daemon
logs a warning as a cell is degraded and as it is no more.

### A fast-WAL cell's (doc-29, removed 2026-12-06, board 16674)

> **Removed (2026-12-06, board 16674):** Fast WAL over appendable zonal object storage (doc-29) was removed; stored bucket heads naming Fast WAL decode cleanly and are refused on open/take. Kept below as historical context.

*Added 2026-11-25 (doc-29):* a cell made or taken with `fast_wal = true` (`CreateCell`) performs
zero local disk `fsync`s on the commit critical path: compute nodes hold cache-only state and never
rely on local SSD for acknowledged commits. Its sync family (`COMMIT_UPLOADED`) returns once
appended to the cell's fast WAL in the configured appendable zonal bucket
(`CLADEFSD_FAST_WAL_BUCKET`; S3 Express One Zone implemented today, GCS Rapid Storage planned), or
acknowledged in the cold regional bucket, whichever first; `SyncCell` waits for the cold regional
bucket. Its guest `fsync` waits for `FSYNC_LEVEL_FAST_WAL` or `FSYNC_LEVEL_ORDERED` as configured.
Large extents (`>= 256 KiB` by default) are pre-uploaded directly to the cold regional bucket
before writing a metadata-only reference into the fast WAL, avoiding double upload.

| Failure | fsync (FastWal) acknowledged | sync acknowledged | Verified by |
|---|---|---|---|
| Guest crash, VMM killed, cladefsd killed, host lost with disk | kept: takeover fences the active WAL segment across rollovers, replays missing commits (verifying pre-uploaded large extents), flushes cold segments, and switches `head.fast_wal` atomically in one head CAS | kept | `specs/fast-wal/FastWal.tla` (5 models, 14 mutations); `local_cell::fast_wal::tests::upload_open_fast_wal_crash_wipe_local_disk_recovers_inline_and_large_and_cross_az`; `local_cell::fast_wal::tests::takeover_fences_recovers_large_extents_and_rejects_zombie_after_sweep` |
| Fast WAL zonal bucket transiently unavailable | kept: marks `fast_wal_degraded = true`, urges immediate cold regional bucket upload, and releases waiters once the cold head acknowledges | kept | `specs/fast-wal/FastWal.tla` (`FastWalUploads`, `WalSkipsUnacked`); `local_cell::fast_wal::tests::delayed_append_reconciles_offset_without_falsely_acking_next_batch` |
| Writer fenced by takeover on another host (same or different AZ) | old writer's delayed appends fail precondition against fence/rolled 16-byte tombstones; returns `EROFS` | old writer fenced | `specs/fast-wal/FastWal.tla`; `local_cell::fast_wal::tests::takeover_fences_recovers_large_extents_and_rejects_zombie_after_sweep`; `local_cell::fast_wal::tests::cfwf_fence_rejects_tampered_offset_and_epoch_and_preserves_next_sequence` |

`StatCell` reports `fast_wal`, `fast_wal_bucket`, `fast_wal_degraded`, and `fsync`.

### A POSIX WAL cell's (`FSYNC_LEVEL_WAL`, storage ratchet v7, board 16717)

*Added 2026-12-07 (board 16717):* a cell created or forked with `fsync = FSYNC_LEVEL_WAL` (requires
`[wal].dir` configured on the daemon and the bucket ratcheted to `storage >= 7` via `cladefsctl ratchet`)
routes every guest `fsync`, `fdatasync`, `msync`, `O_SYNC`, and `F_DISK` flush through the host-shared
POSIX WAL (`local_cell::posix_wal`, frozen format `local wal` v1). Each commit is encrypted under the
cell's own DEK (`AES-256-GCM`), appended via lock-free leader-election group commit to pre-extended
4 KiB-aligned segments (`O_DIRECT` + `fdatasync` on Linux; `F_NOCACHE` + `F_FULLFSYNC` on macOS), and
the WAL volume's persistent RFC 9562 UUIDv7 (`wal.sb`) is CAS-recorded into `<C>head.wal` via the
4-state `WalHeadController` before acknowledging `fsync`. As soon as background cold uploads catch up
(and on clean close or after startup/reattach drain), `<C>head.wal` is cleared back to `None` and old
WAL segments are recycled/reclaimed.

| Failure | fsync (`FSYNC_LEVEL_WAL`) acknowledged | sync acknowledged | Verified by |
|---|---|---|---|
| Guest crash, VMM killed, `cladefsd` killed, host reboot (WAL disk kept) | kept: startup drainer or reopen replays un-uploaded encrypted entries from `[wal].dir`, uploads them to cold storage, and clears `<C>head.wal = None` | kept | `specs/wal/Wal.tla` (6 safety mutations + 3 reachability models); `local_cell::upload::tests::posix_wal_commit_crash_foreign_refusal_reattach_and_detach` |
| Host lost, WAL mounted on attached zonal/replicated block volume (EBS / Hyperdisk / StatefulSet PVC / LINSTOR / Mayastor) | kept: any other host without that WAL UUID is refused (`Error::WalHeld { cell, wal }`); once the PVC reattaches to a new pod/host, its startup drainer or reopen replays entries using only the WAL + cold bucket + KMS (no local JBOD needed), uploads to cold, and clears `<C>head.wal = None` | kept | `specs/wal/Wal.tla` (`ReachesReattachDrain`); `local_cell::upload::tests::posix_wal_commit_crash_foreign_refusal_reattach_and_detach` |
| Host + WAL volume permanently lost | refused on foreign hosts with `Error::WalHeld` naming the lost WAL's UUIDv7; operator can explicitly take over from cold bucket state with `CreateCellRequest.force_drop_wal = true` (`cladefsctl take --force-drop-wal`) | kept | `specs/wal/Wal.tla` (`ReachesForceDrop`); `local_cell::upload::tests::posix_wal_force_drop_wal_clears_marker_and_takes_over` |

`StatCell` reports `fsync = FSYNC_LEVEL_WAL` and `wal_id` (the owning WAL's hyphenated UUIDv7, or
empty once cold-caught-up); `GetStats` reports the daemon's `wal_id`; `/metrics` exposes
`cladefsd_wal_info{wal_id="..."} 1` for Kubernetes StatefulSet `wal_id -> pod/PVC` lookup.

### An ephemeral cell's (doc-25, TASK-698)

*Added 2026-11-20 (TASK-698.6):* an ephemeral cell is never uploaded, so it has no level past
Local. It has no uploader, so its sync family's `COMMIT_UPLOADED` returns once the commit is Local
(`OpenCell`'s commits wait for Local without an uploader), and its fsync waits for Ordered or Local
as asked. Every row keeps ordering, as above.

| Failure | fsync (Local) acknowledged | sync acknowledged | Tested by |
|---|---|---|---|
| Guest crash, VMM killed | kept | kept | the rows above |
| cladefsd killed, or the host rebooted, disk kept | kept: the opening finishes a checkpoint cut short, then recovers from the local checkpoint and the raw segments' logs after it, the runs a flush held in its logs alone written back into their raw files | kept | local_cell's `crashes_at_every_step_keep_what_was_committed` (a crash at each of the first 400 disk operations, through two checkpoints) |
| The host's disk lost | lost, with the cell: no copy is anywhere else. Its reference stays until the host's incarnation is decommissioned (`DecommissionHost`) | lost | cladefs's `ephemeral_cells_fork_from_versions_and_retire_their_references` (decommissioning) |
| The bucket failing | kept: nothing of the cell's goes to the bucket; reads of what it inherits wait for the bucket or the part cache | kept | (by construction: no uploader) |
| Live migration, the target lost mid-migration | kept on the source: it serves the cell again once the target, restarted, refuses the hand-over; given up and not answered, it opens the cell nowhere until asked again | kept | cladefs's `hand_overs_refused_leave_the_source_serving` |
| Live migration accepted | kept on the target: it accepts only holding every file the source named, the source having stopped serving before | kept | cladefs's `ephemeral_cells_migrate_live_between_hosts` |

### An `F_DISK` block device's (doc-4, board 14870, board 15487)

*Added 2026-12-01 (board 15487):* on an `F_DISK` device (`virtio_extent/disk.c` backing a stock
guest filesystem such as XFS or ext4), Linux's block layer turns every flush (`fsync`, `fdatasync`,
`sync`, `syncfs`, filesystem freeze, and unmount) into `REQ_PREFLUSH`/`REQ_FUA`, which the guest
driver sends as `VIRTIO_EXTENT_T_COMMIT | VIRTIO_EXTENT_COMMIT_DIRTY` (never `COMMIT_UPLOADED`).

- **Guest flush (`Ordered`)**: `cladefsd` copies the reported dirty pages out of guest RAM via
  `process_vm_readv` into a bounded per-VM queue (`MAX_QUEUED_DISK_COMMIT_BYTES = 32 MiB`) before
  replying `Ok(())`, then coalesces queued commits over a short linger window (up to 5 ms,
  flushing early once queued work reaches 2 MiB or 64 commits; board 15519) and flushes
  asynchronously into `BlockDevice` (bypassing the linger immediately on detach, resize, discard,
  reclaim, snapshot, backpressure, and VM exit/kill; each fence drains the commits it requires,
  and VM exit/kill drains every acknowledged commit). So an acknowledged flush survives guest
  panic and VMM `SIGKILL` (tested by
  `memory_backend::tests::disk_async_ordered_commits_snapshot_fence_and_survive_vmm_drop`), while
  a `cladefsd` or host crash recovers to an earlier consistent commit prefix (up to the 1 s crash
  bound).
- **Stronger barriers (`Uploaded` / `Replicated` / `FastWal`)**: because `disk.c` never sets
  `VIRTIO_EXTENT_COMMIT_UPLOADED`, the device's `CacheType` does not affect stock guest flushes on
  `F_DISK`. Explicit `COMMIT_UPLOADED` requests, host-side `SyncCell`, and cell snapshots
  (`Version` / `Mappings { quiescent }`) drain all queued async commits synchronously into
  `BlockDevice` and wait for the cell's uploaded, replicated, or fast-WAL barrier.

## What a guest sees meanwhile

- **A write through a mapping, or a `write(2)`,** is in the page, not in a commit: a private page of
  the VM's on DAX, a folio of the guest's page cache without. It is covered by the next `msync` or
  `fsync` of the file, and may reach the cell before that only by writeback (`sync`, the flusher
  at ~30 s, the guest keeping its private pages under `private_max`), each page as writeback copied
  it. Every crash, of the guest, the VMM or cladefsd, loses what wasn't written back: private pages
  go with the device.
- **A `write(2)` cut short** leaves the bytes it copied, as on ext4: nothing it writes moves.
- **The device's cell failing** fails it: a commit that failed part way leaves it refusing
  what follows (`State::failing`), and the guest's writes and fsyncs return errors.
- **The bucket failing**, for a while or for good, fails nothing (TASK-314; doc-7, decision 3: as
  a hard NFS mount hangs). Every request it fails is retried, from 50 ms apart, doubling, to 5 s,
  until it is answered. Meanwhile the guest's `sync`, `syncfs`, unmount and freeze wait at once,
  as they wait for *uploaded*; its fsyncs go on, ordered and made local, until the lag
  reaches its bound (4,096 commits or 1 GiB of write-ahead log), then wait too; its writes go on,
  and so do its reads of what the host has, but a page-in of what only the bucket holds waits. Its
  kernel says so as a hang does (`fxfs: Write I/O request blocked for N s`, hung tasks), and
  nothing returns an error. Once the bucket answers, within 5 s of its next retry, all of it goes
  on, and nothing was lost: what waited was local all along. *Decided 2026-11-10
  (TASK-314), the most conservative of the options:* failing commits after a bound instead would
  give the guest errors for data that is safe on the host's disk, and a guest filesystem that
  errors on fsync shuts down, or retries what Linux has already dropped from its page cache: a
  failure that frees the bucket's disk, or renews its credentials, cures, made one that loses
  data. It is loud instead: cladefsd logs each kind of request failing as the run of failures
  starts, a warning naming the bucket's own error (a file bucket's `No space left on device`,
  S3's `AccessDenied`), then every 30 s with how many failed, and as it answers again
  (`extent_bucket::object_bucket`, `FAILING_EVERY`); counts them by kind (the stats line's `failed-NAME`,
  GetCounters' `ObjectStorageStats.failures`, the metric `cladefsd_object_storage_failures_total`),
  beside how long each open cell's oldest commit has waited for its upload
  (`cladefsd_upload_oldest_pending_seconds`), what an operator alerts on; and warns as a
  commit first waits at the bound. *Added 2026-11-10 (TASK-317):* meanwhile cladefsd's memory does
  not grow with what waits, which is on the host's disk: what it holds of it is what it uploads at
  once, its upload memory (`CLADEFSD_UPLOAD_MEMORY`, 512 MiB), and it gives back what it
  frees (doc-7, Uploads, Memory). Before, a backlog held its uploads twice and the allocator kept
  what it freed, 4-6 GB of anonymous memory, and the host's OOM killer took the daemon, every VM
  it served with it.
  *Added 2026-11-10 (TASK-330.3):* once the bucket answers, every commit made before is uploaded
  within that retry's 5 s, the upload interval's second, and the time the guests took to write what
  waited, as the bucket, answering, takes it back at least as fast as it took it before it failed;
  and the daemon's anonymous memory stays within its budget meanwhile (doc-7, Memory), every
  sample of it.

## How a host tells them apart

A VM whose daemon goes exits with status 158 (`CladefsdLost`), within the bound its test holds it
to. The README lists the rest ("How a VM process exits").

## Not promised

- That an fsync survives cladefsd or the host going within the crash bound (1 s) of returning. An application that
  needs that must `syncfs`, which costs a round trip to the disk, and to the bucket with one.
- Anything of what the lag holds, across the loss of a host.
