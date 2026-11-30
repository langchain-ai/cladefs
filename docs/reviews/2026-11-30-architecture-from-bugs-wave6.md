# Architecture from bugs, Wave 6 (2026-11-30)

Read-only design review of `main` at `58f752c78`, synthesizing the **16 newly proven major bugs**
filed after Wave 5 (`e24f3aa00`, [2026-11-30-architecture-from-bugs-wave5.md](2026-11-30-architecture-from-bugs-wave5.md)):
boards **15277–15281**, **15283–15286**, **15287–15289**, and **15290–15293**.

Wave 1–5's structural designs are **not repeated here**; the cross-reference table below folds in
only the exact deltas for the **7 Wave 6 bugs** that broaden earlier waves, while the five ranked
sections address the **9 bugs** (plus one systemic async-notification finding) exposing **new
structural fault lines**.

---

## The Wave 6 diagnosis

Wave 5 diagnosed lock-split state transitions inside `F_DISK`, slab pinning, and fallback paths.
Wave 6's bugs — spanning `fxfs`, `cladefs_fs`, `cladefs_core`, `cladefsd`, `block_device`,
`virtio_extent`, and `libmachine` — expose a sixth recurring failure mode across storage commits,
host importers, and VM lifecycle transitions:

**Destructive cleanup, state-table resets, and lock-acquisition loops assume single-step happy
paths — mutating authoritative state before durability/I/O completes, dropping secondary tables
without pruning primary indexes, or assuming a single transaction / single pipe write / single
re-lookup suffices.**

| New structural anti-pattern | Concrete manifestation on `58f752c78` | Wave 6 bugs |
|---|---|---|
| Mutating/freeing live authoritative state before durable commit or transfer I/O completes | `SuperBlockManager::save` frees the active super-block extent when `commit_root` returns an uncertain durability error, permanently bricking remount; `HvfSecondStage::snapshot_dirty_disk` transitions `Unit::Private` to `Unit::CleanPrivate` before temp-file `write_all`/`into_inner` succeeds, silently losing dirty disk writes on `EIO` | 15278, 15290 |
| Lock-recheck loops and cross-lock generation counters missing concurrent mutations | `RootVolume::acquire_transaction_for_remove_volume` re-checks only `object_id`, omitting `LockKey::object` for layers created by a concurrent flush (debug panic / release shared-layer refcount race); `Node::write_fuse` / `setattr_with` / `allocate_fuse` check `security_cap_gen` outside the Fxfs object lock, letting a concurrent `setxattr("security.capability")` survive | 15277, 15291 |
| Single-transaction assumption on unbounded attribute trimming | `StoreObjectHandle::remove_extended_attribute_in_transaction` panics in release mode when `trim_some` returns `TrimResult::Incomplete` on an attribute whose extents exceed one transaction | 15284 |
| Partial reset/reopen leaving stale entries in primary lookup tables | `WindowMemory::create` (macOS HVF) appends a reopened stage behind the dead `Weak` entry in `STAGES`, permanently bricking `window_fault` with `ENOTCONN`; `libmachine` vsock `State::reset_all` clears `accept_backlog` without removing those sockets from `State::conns`, permanently wedging vsock at `MAX_CONNECTIONS` | 15288, 15293 |
| Unbounded sparse-zero decompression and simplex pipe I/O in host `DiskImporter` | `DiskImporter::spill_tar_file` skips charging all-zero blocks to `max_spill_bytes`, allowing a tiny gzip bomb to force unbounded decompression; `DiskImporter::materialize_xfs` writes all `xfs_db` commands to stdin before reading stdout, deadlocking permanently once stdout fills the 64 KiB pipe buffer | 15283, 15289 |

---

## How Wave 6 extends Waves 1–5 (not repeated below)

These **7 bugs** strengthen earlier structural designs directly:

| Earlier change | Wave 6 bugs | Exact delta to fold in |
|---|---|---|
| **Wave 1 #3 Untrusted input bounded by types & pre-MAC validation** | **15279**, **15280**, **15281**, **15285**, **15286**, **15287** (6) | **15279**: tighten `ExtentValue::fits` and `ObjectValue::is_valid_for` (`crates/fxfs/src/object_store/extent_record.rs`) to reject non-`Extent` values, misaligned `Checksums` counts, and multi-block checksums that violate block-size bounds. **15280**: refuse `Mutation::DeleteVolume` targeting `root_parent_store` (or `root_store` / `allocator`) during journal replay before removing it from `ObjectManager`, instead of panicking in `ObjectManager::root_parent_store`. **15281**: validate graveyard entry types during mount-time replay/reaping so a crafted `ObjectValue::Trim` in `root_store`'s graveyard returns `FxfsError::Inconsistent` instead of panicking `ObjectStore::trim`. **15285**: cap `Allocator::open`'s `handle.contents(...)` allocation to a strict format bound (matching `MAX_STORE_INFO_SIZE` / `DEFAULT_MAX_SERIALIZED_RECORD_SIZE` or a bounded allocator-info limit) instead of trusting `handle.get_size()`. **15286**: use `checked_add(1)` on `AttributeId::next` in `ObjectStore::trim_some` so `AttributeId(u64::MAX)` terminates the trim range cleanly instead of panicking in debug or infinite-looping in release. **15287**: replace the release-mode panic (`assert!`) in `block_device::pages::Pages::plan` with a `Corruption` error when a radix-tree leaf maps the same extent block in multiple slots. |
| **Wave 5 #1 Unified `F_DISK` commit, WP-barrier, and VMA-budget owner** | **15292** (1) | **15292**: extend `Vm::detach_disk` (`crates/cladefsd/src/memory_backend/handler.rs:1596-1618`) with the same `pending_faults` pruning already present in `reclaim_disk_private` (lines 1517-1530) — dropping all queued faults in the detached disk's `base..base + window_len` range after `send_map(Entry::None)` and tolerating late stale faults on `disk.is_none()` regions instead of failing `UFFDIO_WRITEPROTECT`/`UFFDIO_WAKE` with `ENOENT`/`EINVAL` and killing the live VM. |

---

## Ranked Wave 6 structural changes

Ranked by **bug classes deleted per unit of cost**:

| # | Change | Wave 6 bugs eliminated | Bug classes deleted | Cost | Format ratchet |
|---|---|---|---|---|---|
| 1 | Two-phase commit-then-release barriers for durable super-blocks and HVF dirty-disk snapshots | 15278, 15290 | Permanent filesystem bricking from freeing the active super-block on uncertain `commit_root`; silent guest disk write loss when `snapshot_dirty_disk` clears `Unit::Private` before transfer-file I/O succeeds | S | None |
| 2 | Fixed-point lock acquisition in `RootVolume` and in-transaction `SET_KILL_SECURITY_CAP` in `fxfs-posix` | 15277, 15291 | Missing `LockKey::object` on concurrently flushed volume layers (debug panic / release shared-layer refcount race); privilege escalation / stale `security.capability` surviving concurrent writes/truncates | S | None |
| 3 | Lifecycle-invariant table ownership in `virtio_extent::STAGES` and `libmachine::vsock::State` | 15288, 15293 | Permanent macOS HVF DAX window brick (`ENOTCONN`) after `release_cell`/`reopen_cell`; permanent vsock exhaustion at `MAX_CONNECTIONS` after guest reset leaks backlog connections | S | None |
| 4 | Multi-commit extended-attribute deletion (`remove_extended_attribute_in_commits`) in `fxfs` | 15284 | Release-mode panic when deleting a large/fragmented extended attribute whose extent trimming spans multiple transactions (`TrimResult::Incomplete`) | S | None |
| 5 | Duplex subprocess runner and logical-byte budget in `cladefs_fs::import::DiskImporter` | 15283, 15289 | Permanent host deadlock on `xfs_db` 64 KiB pipe fill for normal images (>2,000 files); unbounded gzip decompression DoS via all-zero tar bombs bypassing `max_spill_bytes` | S | None |

---

## 1. Two-phase commit-then-release barriers (`SuperBlockManager` & `HvfSecondStage`)

**What's wrong now.** Both `SuperBlockManager::save` (`crates/fxfs/src/object_store/journal/super_block.rs`)
and `HvfSecondStage::snapshot_dirty_disk` (`crates/cladefs_core/src/dax/hvf.rs:702-760`) advance
authoritative cleanup/state-clearing **before** the durable/transfer step is known to have
succeeded:

- **Freeing the active super-block on uncertain `commit_root` (`15278`)**: When `commit_root` fails
  with an uncertain outcome (where the cell may still point to the previous root),
  `SuperBlockManager::save` frees the previous super-block extent anyway. On remount, the root
  references a freed extent and the filesystem is permanently unmountable.
- **Clearing `Unit::Private` before temp-file flush (`15290`)**: Inside `for &at in &dirty`,
  `HvfSecondStage::snapshot_dirty_disk` remaps each unit RO and inserts `Unit::CleanPrivate` before
  calling `writer.write_all` and `writer.into_inner()`. Any `ENOSPC`/`EFBIG`/`EIO` returns
  `Err(Errno::EIO)` with dirty flags already erased; the next snapshot/commit sees 0 dirty units
  (`Ok((0, None))`), silently dropping guest disk writes forever while guest RAM still shows them.

**What changes.**
1. In `SuperBlockManager::save`, treat an uncertain `commit_root` error identically to an
   uncommitted write: **never** free either the old or the new super-block extent unless the new
   root is durably acknowledged (at worst leaking one extent until fsck/GC rather than bricking the
   cell; **15278**).
2. In `HvfSecondStage::snapshot_dirty_disk`, hold `self.state` while remapping RO and streaming all
   dirty unit records, and only flip `Unit::Private -> Unit::CleanPrivate` **after**
   `writer.into_inner()` succeeds (or roll back all flipped units to `Unit::Private` via a guard on
   any error path; **15290**).

---

## 2. Fixed-point lock acquisition and in-transaction `security.capability` clearing

**What's wrong now.** Two lock-scope gaps let concurrent mutations slip between check and commit:

- **Stale layer set in `acquire_transaction_for_remove_volume` (`15291`)**:
  `crates/fxfs/src/object_store/volume.rs:183-242` loads `parent_objects()` before waiting on
  `store.new_transaction(...)`, then exits its retry loop as soon as `id == object_id` — ignoring
  that a concurrent `ObjectStore::flush()` replaced or added persistent layers while waiting.
  `delete_volume_impl` then calls `root_store.adjust_refs(transaction, new_layer, -1)` without
  holding `LockKey::object(root_store, new_layer)` (immediate `debug_assert!` panic; release-mode
  unsynchronized refcount race with concurrent snapshots/deletes).
- **Lockless `security_cap_gen` TOCTOU (`15277`)**: `crates/cladefs_fs/src/filesystem.rs` caches a
  generation counter (`security_cap_gen`) and checks whether to request `SET_KILL_SECURITY_CAP`
  before entering the Fxfs transaction lock. A concurrent `setxattr("security.capability")` racing
  with `write_fuse` / `setattr_with` / `allocate_fuse` leaves `security.capability` intact after a
  data write or truncate.

**What changes.**
1. In `acquire_transaction_for_remove_volume`, compare the full sorted set of `parent_objects`
   (plus `object_id` itself) against the lock keys held by `transaction`, looping until both
   `object_id` and its locked layer set match the current `StoreInfo` under `LockKey::flush`
   (**15291**).
2. Always clear `security.capability` atomically inside `fxfs-posix`'s locked write/setattr/allocate
   transactions (the exact same structural pattern Wave 5 #3 recommended for `SET_KILL_SUID_SGID`,
   eliminating the racy `security_cap_gen` fast path altogether; **15277**).

---

## 3. Lifecycle-invariant table ownership (`virtio_extent::STAGES` & `libmachine::vsock`)

**What's wrong now.** Both bugs stem from storing related lifecycle state in two places (or as an
append-only vector keyed only on drop) so reset/reopen leaves stale entries shadowing or leaking
live capacity:

- **Append-only `STAGES` on macOS HVF `reopen_cell` (`15293`)**:
  `crates/virtio_extent/src/window.rs:289-302` pushes `(start, len, Weak(stage))` to `STAGES` on
  every `WindowMemory::create` and only removes entries in `WindowMemory::drop`. After
  `Device::release_cell` drops `cell1` (killing `Weak` #0) and `Device::reopen_cell` calls
  `window.create(cell2)` (appending `Weak` #1), `window_fault` calls `stages.iter().find(within)`
  and hits dead `Weak` #0 forever (`ENOTCONN`).
- **Backlog leak on `vsock::State::reset_all` (`15288`)**:
  `crates/libmachine/src/devices/virtio/vsock/` clears `accept_backlog` during guest reset without
  removing those unaccepted connections from `State::conns`, leaking slots until `State::conns`
  hits `MAX_CONNECTIONS` and permanently wedges vsock.

**What changes.**
1. Key `STAGES` by guest start address (a `BTreeMap<u64, (u64, Weak<HvfSecondStage>)>` or
   `retain(|(s, _, w)| *s != start && w.strong_count() > 0)` before insert) so at most one live
   stage can ever exist for a window range (**15293**).
2. Make `State::conns` the single source of truth for vsock connection lifetimes: `reset_all`
   drains `State::conns` (or clears `accept_backlog` by removing each popped `ConnKey` from
   `State::conns`) and asserts `conns.is_empty()` after a full reset (**15288**).

---

## 4. Multi-commit extended-attribute deletion in `fxfs`

**What's wrong now.** `StoreObjectHandle::remove_extended_attribute_in_transaction`
(`crates/fxfs/src/object_store/store_object_handle.rs`) calls `trim_some` once and panics in
release mode if `TrimResult::Incomplete` is returned — which happens deterministically whenever an
extended attribute's extents exceed one transaction's room (**15284**).

**What changes.**
- Loop `trim_some` with `transaction.commit_and_continue().await?` (or move oversized xattr data
  attributes into the graveyard via `ObjectValue::Trim` on the final transaction, matching file
  truncation) so removing an extended attribute of any fragmentation level completes without
  panicking or exceeding `TRANSACTION_MAX_JOURNAL_USAGE` (**15284**).

---

## 5. Duplex subprocess I/O and logical-byte budget in `DiskImporter`

**What's wrong now.** The new host-side `ext4`/`XFS` disk-cell importer
(`crates/cladefs_fs/src/import/disk.rs`, `9624e65e5`) has two boundedness/liveness flaws:

- **Simplex pipe deadlock with `xfs_db` (`15289`)**: `DiskImporter::materialize_xfs` writes the
  entire `xfs_db` command script to stdin while stdout and stderr are piped and unread. Once an
  image has ~2,000+ files, `xfs_db`'s stdout fills Linux's 64 KiB pipe buffer, blocking `xfs_db`
  while Rust blocks writing stdin — a permanent deadlock.
- **Zero-block accounting bypass (`15283`)**: `DiskImporter::spill_tar_file` only advances
  `spill_len` for non-zero chunks, allowing a tiny gzip-compressed all-zero tar entry (e.g.
  128 MiB+ of zeros on a 4 MiB disk) to bypass `max_spill_bytes` and force unbounded CPU/decompression
  work.

**What changes.**
1. Run `xfs_db` (and any future `debugfs`/`mke2fs` piped helper) through a shared duplex helper
   that either passes commands via an unlinked/temp script file (`-f` / redirected stdin file) or
   drains stdout/stderr on dedicated reader threads while writing stdin (**15289**).
2. Enforce a separate logical-decompressed-bytes ceiling (e.g. `max_logical_bytes`, bounded by a
   small multiple of `disk_size`) in `spill_tar_file` in addition to `max_spill_bytes`, rejecting
   oversized sparse/all-zero tar entries before decompressing them (**15283**).

---

## Systemic audit watch-list (to prove in Batch 15)

While auditing `bucket_cell` alongside Wave 6, two sites were identified with the **Tokio
`Notify::notified()` + `notify_waiters()` lost-wakeup deadlock** (calling `let f = notify.notified();`
without pinning and calling `f.as_mut().enable()` before re-checking the predicate, unlike
`object_bucket.rs:354-356`):

- `crates/bucket_cell/src/writer.rs:480, 501-505` (`Writer::create_own_once`)
- `crates/bucket_cell/src/sweep.rs:131, 141-147` (`Stop::wait` — whose comment explicitly assumes
  `notified()` registers eagerly before first poll)

Any future shared wait primitive should encapsulate `tokio::pin!(notified); notified.as_mut().enable();`
(or use `tokio::sync::watch` / `event_listener::Event::listen`) so callers cannot silently omit
registration.

---

## Format-version & migration impact

**None of the Wave 6 changes requires a `storage` or `fxfs` on-disk format version bump.** Every
fix tightens replay/decode validation, lock-acquisition fixed points, commit/cleanup ordering,
in-memory lookup tables, or host importer subprocess/accounting bounds while remaining 100%
compatible with all frozen `formats/` corpora.
