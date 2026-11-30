# Architecture from bugs, Wave 7 (2026-11-30)

Read-only design review of `main` at `f32b438c3`, synthesizing the **15 newly proven major bugs**
filed after Wave 6 (`e427e4e6b`, [2026-11-30-architecture-from-bugs-wave6.md](2026-11-30-architecture-from-bugs-wave6.md)):
boards **15294–15296**, **15297–15301**, **15302–15305**, and **15306–15308**.

Wave 1–6's structural designs are **not repeated here**; the cross-reference table below folds in
only the exact deltas for the **4 Wave 7 bugs** that extend earlier waves, while the five ranked
sections address the **11 bugs** exposing **new structural fault lines** — led by a cluster-wide
pattern of unchecked monotonic counters on unauthenticated bucket metadata (**6 bugs**) and a
critical arbitrary host file read in `DiskImporter` (**15306**).

---

## The Wave 7 diagnosis

Wave 6 diagnosed single-step happy-path assumptions in durable commits, lock rechecks, and reset
tables. Wave 7's bugs — spanning `bucket_cell`, `cladefs_fs`, `cladefs_core`, `cladefsd`, `fxfs`,
and `libmachine` — expose a seventh recurring fault line across object-storage control planes,
host image importers, multi-transaction writes, and migration handovers:

**Control-plane state machines treat untrusted counters as infinite raw `u64`s, pass untrusted
strings to option-parsing host subprocesses, infer KMS authority from ambient environment fallbacks,
and split multi-step mutations so safety invariants (privilege drops, file pruning, or guest-credit
draining) run after or outside the step that commits durable state.**

| New structural anti-pattern | Concrete manifestation on `f32b438c3` | Wave 7 bugs |
|---|---|---|
| Raw `u64` monotonic counters without decode ceilings or checked advance on unauthenticated bucket objects | `Head::decode` accepts `epoch == Head::FINAL - 1` (causing `head::take` to silently delete live cells), `swaps == u64::MAX` (`head::write` panics/wraps), and `end == u64::MAX` (`Chain::follow` & `Writer::acknowledge` panic or wrap to segment `0`); `CollectorLease::decode` accepts `epoch == u64::MAX` (`passed::take` panics/wraps to sentinel `0`); checkpoint decode accepts `through == Some(u64::MAX)` (`recovery::attempt_keys`/`walk_keys`/`attempt` panic or wrap `from` to `0`); `events::decode` accepts `latest_seq == u64::MAX` (`events::publish`'s `saturating_add(1)` writes a duplicate-seq `EventLog` that permanently bricks revocation polling cluster-wide); `evidence::decode` accepts unbounded `Unit::mib` (`evidence::ahead` panics on `unit.mib * UNIT`) | 15300, 15301, 15302, 15303, 15307, 15308 |
| Untrusted tar metadata interpolated into GNU `getopt` host subprocess scripts without `--` | `DiskImporter::materialize_ext4` emits `ea_set {path} {name} {val}` to `debugfs -w -f` without `--` or leading-`-` rejection; GNU `getopt` permutes `-f<host_path>` from **either** an untrusted xattr name **or** a completely legal `user.*` xattr value, reading arbitrary host files verbatim into the tenant's ext4 disk image | 15306 |
| Multi-transaction `fxfs` write batching that neither splits fragmented overwrites nor clears privileges on txn 1 | `DataObjectHandle::writes_in_room` never splits a single contiguous `BlocksWrite` over fragmented extents, exceeding the 24 KiB journal cap and panicking `did_commit_transaction`; `DataObjectHandle::write_many_paid` defers `S_ISUID`/`S_ISGID`/`security.capability` clearing to the final transaction (`if after.is_empty()`), leaving attacker-written bytes privileged on `ENOSPC` or crash after txn 1 | 15297, 15298 |
| Validate-before-prune handover ordering & ambient-env KMS authority inheritance | `migration::target::take_over` validates `&staged` with `ephemeral_host::not_its_on` **before** `prune_extra_files`, letting an incomplete manifest delete `local-checkpoint` and install a gutted unopenable cell while signaling `Ok(true)` so the source deletes the only live copy; keyless `bucket_kms::shred_buckets_inner` inherits unnumbered host `CLADEFS_KMS` into `BucketKms` member buckets (`details.kms == None, master_key_id == Some(...)`), silently bypassing cryptographic shredding and skipping `TenantShredded` | 15294, 15296 |
| Unbounded half-closed connection retention in `libmachine` vsock when a guest stalls or stops replying | `vsock::State::release` keeps buffered `tx` (up to 256 KiB/conn) and suppresses `Op::Shutdown`/`Op::Rst` when guest credit is 0, and never evicts `released == true` entries when an unresponsive guest ignores `Shutdown`, permanently exhausting `MAX_CONNECTIONS` (1,024) and bricking the guest agent | 15295 |

---

## How Wave 7 extends Waves 1–6 (not repeated below)

These **4 bugs** extend earlier structural designs directly:

| Earlier change | Wave 7 bugs | Exact delta to fold in |
|---|---|---|
| **Wave 1 #3 Untrusted input bounded by types & pre-MAC validation** | **15299**, **15304**, **15305** (3) | **15299**: cap individual `AllocatorMutation::Allocate` / `ExtentValue` byte lengths at decode/replay (or use checked/saturating `u128`/checked `u64` accumulation returning `FxfsError::Inconsistent`) in `ExtentTable::commit`, `load`, `reach`, `queue_dead`, and `Loading::add` (`crates/fxfs/src/object_store/allocator/extent_table.rs:532`) so two crafted block-aligned extents cannot overflow `alive_bytes: u64`. **15304**: replace unchecked `allocated_bytes += size` and `*allocated_size += len` in `crates/fxfs/src/fsck/store_scanner.rs:524, 627` with `checked_add` emitting a corruption error, preventing crafted `1 << 63` logical extent records from panicking `fsck` in debug or wrapping to `0` in release to mask `ObjectHasAllocatedSizeMismatch`. **15305**: reject `device_range.extent.sequence == u64::MAX` in `Journal::validate_mutation` / `AllocatorValue::is_valid_for` and use `checked_add(1)` in `Allocator` `Inner::commit` (`crates/fxfs/src/object_store/allocator.rs:899`) so mounting a crafted image cannot panic or wrap `next_sequence` to `0` (preventing extent ID collisions). |
| **Wave 6 #3 Lifecycle-invariant table ownership (`libmachine::vsock`)** | **15295** (1) | **15295**: fold host-side `State::release` teardown into the single-owner connection lifecycle — when the host drops a socket, never allow a stalled/unresponsive guest to pin `tx` memory or `MAX_CONNECTIONS` slots indefinitely (also detailed in §5 below because it introduces a distinct guest-stalled-credit DoS surface beyond `reset_all`). |

---

## Ranked Wave 7 structural changes

Ranked by **bug classes deleted per unit of cost**:

| # | Change | Wave 7 bugs eliminated | Bug classes deleted | Cost | Format ratchet |
|---|---|---|---|---|---|
| 1 | Bounded monotonic counter newtypes & `#[deny(clippy::arithmetic_side_effects)]` across `bucket_cell` / `extent_frame` / `evidence` | 15300, 15301, 15302, 15303, 15307, 15308 | Silent live-cell deletion at `Head::FINAL - 1`; segment-chain wrap to segment `0` overwriting live data; permanent cluster-wide `layout::EVENTS` poisoning disabling revocations; `cladefs-gc` sweep panics and sentinel-`0` lease/checkpoint wraps; prefetch task panics | M | None |
| 2 | Eliminate untrusted inline option/argument interpolation in `DiskImporter` (`debugfs` / `xfs_db`) | 15306 | Critical arbitrary host file read into tenant ext4 images via `debugfs ea_set -f` option injection (both untrusted xattr names and legal `user.*` xattr values) | S | None |
| 3 | Extent-aware write splitting and first-transaction privilege clearing in `fxfs::write_many` | 15297, 15298 | Debug panics / journal-cap overruns on single contiguous overwrites of fragmented files; local privilege escalation leaving `S_ISUID`/`S_ISGID`/`security.capability` intact after partial writes fail | S | None |
| 4 | Prune-before-validate migration handover & explicit `KmsMode` dispatch without ambient `CLADEFS_KMS` fallback | 15294, 15296 | Permanent cell loss from installing a pruned/gutted staged directory while telling the source to delete the live copy; silent bypass of `BucketKms` cryptographic shredding and skipped `TenantShredded` events | S | None |
| 5 | Guest-proof `State::release` abort & zombie-reclaim cap in `libmachine` vsock | 15295 | Permanent `MAX_CONNECTIONS` exhaustion (bricking the guest agent) and 256 KiB/conn `tx` memory pinning by a stalled or unresponsive guest | S | None |

---

## 1. Bounded monotonic counter newtypes across unauthenticated bucket metadata

**What's wrong now.** Six separate bugs in `bucket_cell`, `extent_frame`, and `cladefs_core` share
the exact same root cause: unauthenticated control objects in object storage store monotonic
counters as plain `u64`s, decoders accept `u64::MAX` (or `Head::FINAL - 1`), and downstream state
machines advance them with `+ 1`, `saturating_add(1)`, or `* UNIT`:

- **Live cell silently deleted & swap counter overflow (`15302`)**: `Head::decode`
  (`crates/bucket_cell/src/layout.rs`) accepts `epoch == Head::FINAL - 1` and `swaps == u64::MAX`.
  `head::take` (`crates/bucket_cell/src/head.rs:225`) writes `epoch: head.epoch + 1 == Head::FINAL`
  — succeeding cleanly in debug and release builds and marking a live cell **permanently deleted**
  so subsequent opens fail with `Error::Deleted` and `cladefs-gc` reclaims its objects. Meanwhile
  `head::write` (`head.rs:314`) computes `head.swaps + 1` unchecked.
- **Segment chain overflow / wrap to segment `0` (`15308`)**: `Head::decode` accepts
  `head.end == u64::MAX` (with `runs: [(0, 1)]` and `checkpoint: Some((u64::MAX - 1, 1))`).
  `Writer::holding` (`crates/bucket_cell/src/writer.rs:225`) initializes `Chain.next_segment =
  u64::MAX`; on the first admitted segment, `Chain::follow` (`crates/extent_frame/src/segment.rs:314`)
  and `Writer::acknowledge` (`writer.rs:619`) compute `+ 1` unchecked — panicking in debug or
  wrapping to segment `0` in release and overwriting segment `0`.
- **Keyless GC checkpoint recovery overflow / wrap to `0` (`15303`)**: `recovery::attempt_keys`
  (`crates/bucket_cell/src/recovery.rs:1717`), `walk_keys` (`1898, 1905`), and `attempt` (`1172,
  1387`) compute `from = through + 1` unchecked on untrusted checkpoints with
  `through == Some(u64::MAX)`, panicking `cladefs-gc` or wrapping `from` to `0`.
- **GC lease epoch overflow / wrap to sentinel `0` (`15300`)**: `CollectorLease::decode` accepts
  `epoch == u64::MAX`, and `passed::take` (`crates/bucket_cell/src/passed.rs:304`) computes
  `lease.epoch + 1` unchecked, crashing sweeps in debug or wrapping `epoch` to sentinel `0` in
  release.
- **Cluster-wide `layout::EVENTS` self-poisoning (`15307`)**: `events::decode`
  (`crates/bucket_cell/src/events.rs:272-327`) accepts `latest_seq == u64::MAX` (and does not check
  sortedness of `shredded_tenants`/`decommissioned_hosts`/`bucket_peers` queried via
  `binary_search`). When `events::publish` calls `EventLog::apply` (`events.rs:232-235`),
  `self.latest_seq.saturating_add(1)` appends a second `seq == u64::MAX` event and writes an
  undecodable `EventLog` back to `layout::EVENTS`, permanently bricking revocation polling and
  future publishes cluster-wide with `Error::Corrupt`.
- **Read-evidence offset multiplication overflow (`15301`)**: `bucket_cell::evidence::decode`
  accepts arbitrary `Unit::mib: u64`, so `cladefs_core::evidence::ahead` (`evidence.rs:287`) panics
  the prefetch task on `unit.mib * UNIT` (`1 << 20`).

**What changes.**
1. Introduce explicit decode-enforced ceiling invariants and checked-advance methods on every
   bucket control counter (`HeadEpoch::next_live()` refusing `>= Head::FINAL - 1`, `SegmentSeq::next()`,
   `EventSeq::next()`, `LeaseEpoch::next()`, `SwapCount::next()`, and `UnitMib::byte_offset()`
   checked against `u64::MAX / UNIT`).
2. Enforce those ceilings **once at decode** (`Head::decode`, `CollectorLease::decode`,
   `Checkpoint` decode, `events::decode`, `evidence::decode`), and additionally verify sorted
   uniqueness of `shredded_tenants`, `decommissioned_hosts`, and `bucket_peers` in `events::decode`
   (**15307**).
3. Add `#[deny(clippy::arithmetic_side_effects)]` to `head.rs`, `passed.rs`, `events.rs`,
   `recovery.rs`, `writer.rs`, `extent_frame/src/segment.rs`, and `cladefs_core/src/evidence.rs`,
   and replace `EventLog::apply`'s `saturating_add(1)` with `checked_add(1)` returning
   `Error::Corrupt` so a state transition can never serialize an undecodable object (**15300,
   15301, 15302, 15303, 15307, 15308**).

---

## 2. Safe subprocess boundaries in `DiskImporter` (`debugfs` option-injection elimination)

**What's wrong now.** `DiskImporter::materialize_ext4` (`crates/cladefs_fs/src/import/disk.rs:1126-1136`)
applies untrusted PAX extended attributes by formatting text lines into a `debugfs -w -f` script:

```rust
debugfs_cmds.push(format!("ea_set {quoted_path} {quoted_name} {encoded_val}\n"));
```

Neither `debugfs_quote_token` (`disk.rs:2129-2138`) nor `debugfs_encode_value` (`disk.rs:2141-2153`)
prevents leading `-` tokens, and `ea_set` omits `--`. Because `debugfs`'s `do_set_xattr` calls GNU
`getopt(argc, argv, "f:r")`, options are permuted from **any** position in `argv`:

- **Vector 1 (untrusted xattr name)**: `SCHILY.xattr.-f/host/secret = b"user.leaked"` reads
  `/host/secret` verbatim into `/loot`'s `user.leaked` xattr (**15306**).
- **Vector 2 (legal Linux xattr name + `-f` value)**: `SCHILY.xattr.user.leaked = b"-f/host/secret"`
  **also** permutes `-f/host/secret` and reads `/host/secret` verbatim into `/loot`'s `user.leaked`
  xattr with exit status `0` (**15306**).

This means a fix that only validates xattr names still leaves the critical host-file-read
vulnerability wide open via Vector 2.

**What changes.**
1. Validate Linux xattr names at tar ingest (`apply_layer`) against the allowed namespace prefixes
   (`user.`, `security.`, `trusted.`, `system.`) and non-empty suffixes, rejecting leading `-`,
   control chars, and malformed names before staging (**15306**).
2. Never pass untrusted xattr values as inline `debugfs` `ea_set` positional arguments where GNU
   `getopt` can parse them as flags: write each xattr value to an importer-owned scratch file inside
   `self.scratch` (whose path is controlled and absolute, never starting with `-`) and emit
   `ea_set -f <scratch_path> -- {quoted_path} {quoted_name}`, OR pass `--` before positional
   arguments **and** verify `debugfs` honors `--` across supported `e2fsprogs` versions (testing
   both Vector 1 and Vector 2 in CI; **15306**).
3. Audit every other host subprocess script generator in `cladefs_fs` (`debugfs`, `xfs_db`,
   `mkfs.xfs` protofile) against the same rule: untrusted strings must never occupy an unguarded
   option-parsing or control-token slot (Wave 6 #5's duplex subprocess runner is the natural home
   for this boundary).

---

## 3. Extent-aware write splitting and first-transaction privilege drop in `fxfs::write_many`

**What's wrong now.** `DataObjectHandle::write_many_paid` and `writes_in_room`
(`crates/fxfs/src/object_store/data_object_handle/write_many.rs`) break two invariants when a write
either touches many fragmented extents or spans multiple transactions:

- **Unsplit fragmented overwrite overflows journal room (`15297`)**: `writes_in_room` enforces
  `if held > 0 && cost > room { break; }`, so a single contiguous `BlocksWrite` is always taken
  whole regardless of how many fragmented existing extents it overwrites (e.g. 1,024 separate 4 KiB
  extents). All deallocation and checksum mutations land in one transaction, exceeding the 24 KiB
  journal budget and panicking `ObjectManager::did_commit_transaction` in debug builds (or forcing
  unplanned metadata borrowing in release builds).
- **Privilege clearing deferred to the final transaction (`15298`)**: `write_many_paid` only calls
  `txn_apply_write_attrs(&mut transaction, attrs)` when `if after.is_empty()` (line 136). When a
  write splits across two or more transactions and a later transaction fails (`ENOSPC`, I/O error,
  or crash), transaction 1 has already durably committed attacker-controlled bytes while `S_ISUID`,
  `S_ISGID`, and `security.capability` remain intact — a local privilege escalation vulnerability
  (distinct from board 15162's outer 1 MiB loop in `cladefs_fs::Node::write_slice`).

**What changes.**
1. Allow `writes_in_room` to split a single `BlocksWrite` at a block boundary whenever its
   estimated overwrite/checksum mutation cost exceeds `room`, bounding every transaction strictly
   below `TRANSACTION_MAX_JOURNAL_USAGE` regardless of prior file fragmentation (**15297**).
2. Split `WriteAttrs` into **pre-data security invalidations** (`kill_suid_sgid`,
   `kill_security_cap`) applied on the **first** transaction (atomically with or before the first
   committed byte, and cleared from the pending struct once committed) vs **post-data metadata**
   (`mtime`/`ctime`/size) updated on each committed chunk or the final transaction, so no partial
   write can ever leave modified bytes privileged (**15298**).

---

## 4. Prune-before-validate migration handover & explicit `KmsMode` dispatch

**What's wrong now.** Two control-plane operations silently corrupt or weaken security because an
implicit ordering or ambient fallback violates their own contract:

- **Validate-before-prune in `migration::target::take_over` (`15294`)**:
  `crates/cladefsd/src/migration.rs:2529-2563` validates `&staged` with `ephemeral_host::not_its_on`
  **before** calling `prune_extra_files(&staged, &files)?`. A `MigrateHandOverRequest` whose
  `files` manifest omits a required file (e.g. `local-checkpoint`) passes validation while the file
  is still on disk, immediately deletes it during pruning, renames the gutted unopenable directory
  into `&entry.path`, and replies `Ok(true)` — causing the migration source to destroy the only
  intact copy of the cell.
- **Ambient `CLADEFS_KMS` inheritance in keyless `shred_buckets` (`15296`)**:
  `crates/bucket_cell/src/bucket_kms.rs:473-480` computes:
  ```rust
  let configured = entry
      .details
      .kms
      .as_deref()
      .or_else(|| vars.numbered(number).get("CLADEFS_KMS").map(String::as_str));
  ```
  `vars.numbered(number).get("CLADEFS_KMS")` falls back to unnumbered host `CLADEFS_KMS` whenever
  `CLADEFS_BUCKET_<N>_KMS` is unset, ignoring `entry.details.master_key_id`. In a multi-bucket
  deployment where bucket 1 uses an external KMS (`CLADEFS_KMS` set) and member bucket 2 uses
  `BucketKms` (`details.kms == None, details.master_key_id == Some(...)`), keyless `shred_buckets`
  treats bucket 2 as using the external KMS, silently bypassing cryptographic shredding and skipping
  `TenantShredded` event publication.

**What changes.**
1. Reorder `migration::target::take_over` to **prune first, then validate the exact post-prune
   directory** (`prune_extra_files` -> `lacking` -> `ephemeral_host::not_its_on` -> `rename`), so
   nothing deleted by pruning can ever have been relied upon by validation (**15294**).
2. Replace `details.kms` / `details.master_key_id` ad-hoc checks with a single decoded enum
   `KmsMode::External(Option<String>) | KmsMode::BucketKms(KeyId)` derived from the bucket's
   recorded details: `BucketKms` buckets **never** consult ambient `CLADEFS_KMS`, and keyless
   `shred_buckets` must fail hard when a `BucketKms` member bucket lacks its master key rather than
   silently skipping shredding and revocation events (**15296**).

---

## 5. Guest-proof `State::release` abort & zombie-reclaim cap in `libmachine` vsock

**What's wrong now.** In `crates/libmachine/src/devices/virtio/vsock/state.rs`:

- **`State::release` stalls forever on zero guest credit (`15295`)**: `State::release` (lines
  820–841) sets `conn.released = true` and `conn.host_done_sending = true` while leaving `conn.tx`
  populated. `Conn::next_op` (lines 674–690) suppresses `Op::Shutdown` while
  `!self.tx.is_empty() && !self.peer_done_receiving`. A guest that stops advertising credit while
  the host has buffered bytes permanently prevents `Shutdown`/`Rst` from ever being emitted and
  pins up to `TX_CAPACITY` (256 KiB) of host RAM per released connection.
- **Unresponsive guest permanently exhausts `MAX_CONNECTIONS` (`15295`)**: Even when `tx` is empty
  and `Op::Shutdown` is sent, `State::conns` retains `released == true` entries indefinitely waiting
  for the guest to reply with `SHUTDOWN_BOTH` or `RST`. After 1,024 released connections without a
  guest reply, `State::conns.len() == MAX_CONNECTIONS` permanently and every subsequent host
  `State::connect()` fails with `EADDRNOTAVAIL` — bricking host-to-guest vsock (including the guest
  agent).

**What changes.**
1. Once the host releases a connection (`State::release`), if `tx` cannot drain immediately (or if
   peer credit is 0 / host is aborting), drop `conn.tx` immediately to release host memory and emit
   `Op::Rst` (not a credit-gated `Op::Shutdown`), removing the entry from `State::conns` as soon as
   the `RST` is queued (**15295**).
2. Cap total `released` (half-closed) connections in `State::conns` (or evict the oldest `released`
   connection via `Op::Rst` whenever `State::conns` approaches `MAX_CONNECTIONS`), guaranteeing that
   a malicious or hung guest can never starve new host-to-guest connections (**15295**).

---

## Format-version & migration impact

**None of the Wave 7 changes requires a `storage` or `fxfs` on-disk format version bump.** Every
fix tightens decode ceilings, checked arithmetic, subprocess invocation boundaries, write-batch
splitting/privilege ordering, handover validation order, KMS mode dispatch, or in-memory vsock
lifecycle bounds while remaining 100% compatible with all frozen `formats/` corpora.
