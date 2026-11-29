# Architecture from bugs, Wave 2 (2026-11-29)

Read-only design review of `main` at `cb6d10bfc`, synthesizing the 32 newly proven major bugs found
after `78575ddaf` (Wave 1, [2026-11-29-architecture-from-bugs.md](2026-11-29-architecture-from-bugs.md)).
Every symbol, invariant, and `file:line` reference below was verified directly against `cb6d10bfc`.
Terminology follows `CONTEXT.md`; format-compatibility rules follow `AGENTS.md` ("Frozen formats
and storage-version ratchets", `crates/formats/src/gates.rs`: currently `storage = 2`, `fxfs = 66`).

Wave 1's six structural changes (fault classifier, `Forgets` authority + `ForkableVersion`,
untrusted-input bounds, derived-bookkeeping audits, leased flush, and guest DAX dirty truth) are
**not repeated here**; the cross-reference table below notes only the exact deltas where Wave 2 bugs
broaden them. The six ranked sections below address the **new structural bug classes** revealed by
Wave 2.

---

## The Wave 2 diagnosis

Wave 1 diagnosed "repeated classification copied per call site, and upper layers turning transient
faults into permanent failure." The 32 Wave 2 bugs expose a sharper, complementary pattern:

**Critical security, lifetime, and state-machine invariants are opt-in (default-permissive) or split
across two authorities where readers consult different halves.**

| Structural anti-pattern | Concrete manifestation on `cb6d10bfc` | Wave 2 bugs |
|---|---|---|
| Opt-in crypto / authorization (same Rust type for verified & unverified) | `Checkpoints::new` defaults to `KEYLESS`, `Opening::of` returns `Ok(Locked)` skipping MACs, `ObjectBucket::decoded()` mixes keyless/keyed `Arc<State>`, `kept_version` takes `tenant: Option<u64>` | 15053, 15054, 15084, 2770 |
| Opt-in slab punching & imperative mapping lifetimes | `Held::drop` defaults to `may_spare = !listed == true` (unpunched `ArenaState::spares`); `Window::rebind` registers `Source` after dropping state lock; `BlockDevice::commit_root` frees `dying` while `fetches > 0` | 15086, 15087, 15068, 15081 |
| Two-phase durable transitions with split readers | `checkpoints/<seg>.<ep>` vs `Head`; `PROMOTING_MARKER` vs `Head.end`; `accepted/<M>` vs `cells/<T>.<C>`; `entry.path` markers vs `ephemeral_host` journal | 15052, 15065, 15088, 15089 |
| Non-conserving quota mutators & unbudgeted ingress/background work | `Pledge::hold` mints unchecked disk quota; `Footprint::forget` detaches without discharging; `Mirrors` has no global budget; `FastWalSink` drains only in writer loop; `server::stream` drops `Pending` before `wait_idle`; `Vm::connect` blocks without deadline/drain | 15062, 15063, 15067, 15085, 15094, 15097 |
| Missing extent-backed Fxfs invariants | Two size-growth paths (`grow` vs `txn_grow_size`) + unlocked `allocate_impl`; `ExtentInfo` collapses refcounts `0` and `1`; `record_reaches_inner` drops `Pending` reaches; `ChecksumList::verify` propagates `NoExtent` | 15072, 15074, 15075, 15076, 15078 (15077) |
| Hand-rolled `Shared` singleflights & duplicated 1-shard fast paths | 5 `.boxed().shared()` slots cleared only on normal return (poisoned on unwind/cancel); 9 `if self.shards.len() == 1` bypasses in `bucket_cell::cache` skipping `is_offline()` | 15095, 15093 |

---

## How Wave 2 extends Wave 1 (not repeated below)

These 9 bugs (or halves of bugs) reinforce Wave 1's existing changes and should be folded directly
into those implementations rather than solved separately:

| Wave 1 change | Wave 2 bugs | Exact delta to fold into Wave 1 |
|---|---|---|
| **#2 `Forgets` authority & `ForkableVersion`** | **15096**, **15090**, **2770** | **15096**: `CachingKms::revoked_at` (`crates/bucket_cell/src/keys.rs:1083-1109`) skips `revoke_rings()` and `keys::ring()` (`keys.rs:1952,1980`) checks only `told_epoch` (ignoring `by_epochs`); route KMS-reported revocations through the exact same `Forgets` authority as `forget_on`, deleting the `told_epochs` vs `by_epochs` split. **15090**: `cladefs_fuse::Server::detach(force=true)` (`crates/cladefs_fuse/src/server.rs:828`) clears `nodes.halted` while leaving `OpenDir` (`DirCursor.buffered`) alive and letting `Server::reserve` (`server.rs:753-758`) reuse the slot; bind `OpenDir` handles to the slot's `Published`/generation lease and check `self.dirs.open` in `reserve`. **2770**: `ForkableVersion` also governs `at_version` (see Wave 2 #1 below). |
| **#3 Untrusted input bounded by types** | **15098**, **15079**, **15066**, **15077**, **15095** (`expires_in`) | Wave 1 #3 covered only `libmachine::DeviceQueue` and `extent_frame::Footer`. Extend the same boundary-type + `#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]` rule to **five more untrusted seams**: (1) `local_cell::wal::LogRecord::restore` (`crates/local_cell/src/wal.rs:307-339`, bound `run.end <= MAX_RAW_SEGMENT_BYTES` before `raw.resize`), (2) `block_device::format::{decode_ref, Root::decode}` (`crates/block_device/src/format.rs:213-223,334-336`, bound `blocks <= max_extent / block_size` + cap single allocation in `storage_device::buffer::TransferBudget::try_allocate`), (3) `cladefsd::memory_backend::handler` (`handler.rs:371-392,588-618`, decode `FromVmm::Handshake` into a `ValidatedHandshake` rejecting `size == 0`, duplicate/empty/overlong `pmem_id`, overlapping ranges, and checked `image_layout`/`record::at`), (4) `fxfs` `ChecksumList::push`/`for_each_block` (`checksum_list.rs:157-282`, reject misaligned gaps/overlaps before dividing), and (5) `extent_keys::kms::azure::Held::new` (`azure.rs:380-382,728-738`, plus `gcp.rs`/`openbao.rs`, clamp/checked-add untrusted lease durations). *Format note:* tightening `block_device` v2 and local WAL v19 decoders writes no new format; verify all cases under `formats/` still decode and flag reader-side tightening per Wave 1 #3. |
| **#4 Derived bookkeeping audits** | **15069** | `slabs::relief::relieved_total` (`crates/cladefs_core/src/slabs/relief.rs:444-456`) sets per-arena `state.relief.exhausted = true` on `Starved::Total`, which another arena's `Arena::free` (`slabs.rs:648`) never clears. Wave 1 #4 already replaces `relief.exhausted` with a free-count-stamped verdict; keep `Starved::Total` exhaustion strictly on `node.total_exhausted` (stamped with `node`'s populated-free count) and never write `arena.state.relief.exhausted` from `relieved_total`. |

---

## Ranked Wave 2 structural changes

Ranked by **bug classes deleted per unit of cost**:

| # | Change | Wave 2 bugs eliminated | Bug classes deleted | Cost | Format ratchet |
|---|---|---|---|---|---|
| 1 | Fail-closed cryptographic authentication & verified-state types | 15053, 15054, 15084, 2770 | MAC bypasses, metadata laundering, unauthenticated cache poisoning, `Option<u64>` cross-tenant bypass | S | None |
| 2 | Fail-closed slab disposal & pinned mapping lifetimes | 15086, 15087, 15068, 15081 | Unpunched plaintext spares leaking across VMs/shreds; freeing/evicting slabs or extents still mapped | S–M | None |
| 3 | Single-authority durable transition state machines (promotion, migration, checkpoints) | 15052, 15065, 15088, 15089 | Split durable truth deleting accepted cells, corrupting/GC-deleting live versions, bricking deletes, or opening unaccepted cells | M | None (optional marker-unification alt needs `storage` 2→3; flagged below) |
| 4 | Conservation-enforced disk quota `Pledge` & bounded daemon admission | 15062, 15063, 15067, 15085, 15094, 15097 | Unchecked quota minting & permanent quota leaks; unbounded mirror RAM, fast-WAL queues, stream threads, and hung drain handshakes | M | None |
| 5 | Fxfs extent-store invariants: atomic grow/trim gate, exact subrange refcounts, `NoExtent` replay | 15072, 15074, 15075, 15076, 15078 (15077) | Concurrent `fallocate` truncation, resurrected truncated data, double-free killing shared extents, undercounted staging space, unmountable `NoExtent` crash | M (load-bearing) | None (`fxfs` v66 already stores counts `0/1/>1`) |
| 6 | Unwind-safe `SingleFlight` & deletion of single-shard part-cache bypasses | 15095, 15093 | Poisoned `Shared` futures permanently bricking KMS/recovery/fetch slots; failed rebuildable part cache breaking bucket reads | S | None |

---

## 1. Fail-closed cryptographic authentication & verified-state types

**What's wrong now.** Authentication and tenant authorization are optional modifiers on types that
default to unauthenticated or unrestricted:

- `crates/extent_frame/src/lib.rs:649-677` (`Opening::of`): `Encryption::Authenticated` refuses
  an unheld `KeyId` with `Err(Error::NoKey(key))` when `keys.encrypted()` is true, but
  `Encryption::Encrypted` and `Encryption::Sectors` return `Ok(Opening::Locked(key))`
  unconditionally. `Opening::key()` (`lib.rs:681-686`) returns `None` for `Locked`, so
  `Frame::check_footer_opened` (`lib.rs:1541`) and `Parts::in_suffix` (`lib.rs:1670`) silently skip
  table and footer MAC verification (**15084**).
- `crates/bucket_cell/src/recovery.rs:644-653` (`Checkpoints::new`): defaults `keys` to `KEYLESS`
  (`&Ring::empty()`), requiring callers to chain `.holding(&keys)`. `recovery::checkpoint_at`
  (`recovery.rs:1438-1448`) fetches `keys` on line 1438, omits `.holding(&keys)` on line 1439,
  recovers unauthenticated metadata, and re-signs it with `checkpoint::encode(&state, encrypting)`
  under the cell's real DEK (**15053**).
- `crates/bucket_cell/src/recovery.rs:700-722` (`Checkpoints::read_key`): reads and populates
  `ObjectBucket::decoded()` regardless of whether `self.keys` authenticated the object. Production
  keyless `mirror::copy` (`crates/bucket_cell/src/mirror.rs:536-537`) thus poisons `decoded()` with
  tampered `Arc<State>`, which subsequent authenticated `recover_from` / `recover_version` trust
  without verifying MACs (**15054**).
- `crates/cladefsd/src/cells.rs:930-982,1156` (`opened_version`, `at_version`): `opened_version`
  takes `tenant: Option<u64>`, so `at_version` passes `None` and bypasses `!named.shared`
  completely (creating a cross-tenant content-equality oracle). Worse, even when `tenant` is
  `Some`, `opened_version` checks `kept()` (line 937), local `exists(&dir)` (line 942), syncs the
  victim's live writers (lines 949-966), and waits on closing cells (line 970) *before* checking
  `!named.shared` at line 980 (**2770**).

**What changes (single authority / types).**

1. **Fail-closed `Opening::of`:** In `crates/extent_frame/src/lib.rs`, reject `keys.dek(key) == None`
   with `Err(Error::NoKey(key))` whenever `keys.encrypted()` is true across **all** `Encryption`
   variants (`Encrypted`, `Sectors`, and `Authenticated`). `Opening::Locked` is reachable only when
   `!keys.encrypted()` (explicit keyless collector/mirror readers).
2. **Split `Checkpoints` and `State` by verification status:** Delete `Checkpoints::new` +
   `.holding(&keys)`. Expose two distinct constructors/types:
   - `Checkpoints::authenticated(bucket, keep, keys: &'a Ring)` -> yields `Verified<Arc<State>>`.
     Only `Verified<State>` may be passed to `checkpoint::encode` (making **15053** a compile error)
     and only `Checkpoints::authenticated` may read/write `ObjectBucket::decoded()` (making
     **15054** impossible by type).
   - `Checkpoints::unauthenticated(bucket, keep)` -> yields `Unverified<Arc<State>>`, used solely
     by `collector` and `mirror::copy`, bypassing `ObjectBucket::decoded()` completely.
3. **Mandatory `CallerTenant` before any source I/O:** Delete `tenant: Option<u64>` from
   `opened_version` and `kept_version`. Require an explicit `enum VersionAccess { Owner,
   Tenant(u64) }` (constructed from the caller's grant/cell tenant — `at_version` passes
   `Tenant(open_cell.cell().tenant)`). Authorize the version via Wave 1 #2's `ForkableVersion`
   against the bucket `Head` (or cached immutable version-sharing bit) **before** checking `kept`,
   syncing victim writers, or creating a version directory.

**Affected files & rough scope.** Small (`S`): `crates/extent_frame/src/lib.rs`,
`crates/bucket_cell/src/{recovery.rs, checkpoint.rs, collector.rs, mirror.rs}`,
`crates/cladefsd/src/cells.rs`.

**Format ratchet check.** **None.** Zero on-disk or bucket wire changes; all existing
`formats/extent-frame/` and `formats/bucket-layout/` objects remain unchanged.

**Proof.** Ignored reproducers for 15053 (`checkpoint_at_verifies_macs_before_resigning_checkpoint`),
15054 (`keyless_checkpoint_read_does_not_poison_decoded_cache_for_authenticated_recovery`), 15084
(`forged_encrypted_frame_with_unheld_key_id_must_not_bypass_mac_check`,
`recovery_must_reject_forged_segment_footer_with_unheld_encrypted_key_id`), and 2770
(`restores_into_existing_cells_open_no_unshared_version_of_another_tenant`,
`an_unshared_restore_has_no_effect_before_its_refusal`) all pass; attempting to pass an unverified
state to `checkpoint::encode` fails to compile.

---

## 2. Fail-closed slab disposal & pinned mapping lifetimes

**What's wrong now.** Memory-safety invariants around slabs, DAX windows, and mapped block-device
extents rely on callers remembering to opt into cleanup or manually ordering locks:

- **Default-unpunched slab reuse (`15086`, `15087`):** `Held` (`crates/cladefs_core/src/slabs.rs:730-746`)
  initializes `listed = AtomicBool::new(false)` and drops via `arena.free(run, populated, !listed)`.
  Any slab whose caller forgets `slab.list()` returns **populated, unpunched, unzeroed plaintext**
  to `ArenaState::spares`:
  - `cladefsd::memory_backend::handler::page_in_pieces` (`crates/cladefsd/src/memory_backend/handler.rs:1531-1542`)
    maps slabs in `Filling::Eager` without calling `PartSlab::list()` (only Linux `install_with` at
    line 1577 does), leaking future slab reuse into stale `MAP_PRIVATE` VM mappings (**15086**).
  - `CachedExtent::revoke()` (`crates/cladefs_core/src/cache.rs:1935-1951`) delegates to
    `evict_pages_with_cause` (`cache.rs:2025-2065`), which skips `depopulate()` when `parts.revoked`
    is true and drops unlisted full slabs directly into `ArenaState::spares` — leaving shredded
    plaintext readable in the tenant's arena memfd (**15087**).
- **Unlocked `Window` → `Source` registration (`15068`):** `Window::rebind`
  (`crates/cladefs_core/src/dax.rs:1573-1596`) mutates `state.mappings` and `state.by_source` to
  point at `to`, drops `self.state` (line 1592), and only *then* calls `from.unmapped(self)` and
  `to.mapped(self)` (lines 1594-1595) — unlike `Window::place` (`dax.rs:1474`) and
  `Window::unmapped` (`dax.rs:1564`), which notify under `self.state`. A concurrent fault can stage
  `to`'s slab and eviction can free and reuse it while the VM's second stage still maps it.
- **Unpinned `BlockDevice` extent frees (`15081`):** `BlockDevice::refresh`
  (`crates/block_device/src/block_device.rs:319-324`) defers remapping stale DAX window chunks while
  `inner.fetches > 0`, yet `BlockDevice::commit_root` (`block_device.rs:519-522`) frees `dying`
  extents on the extent store device as soon as `dying.len() >= DYING_KEPT`, freeing extents still
  mapped in the window and held by live `fetch()` pointers.

**What changes (single authority / types).**

1. **Invert slab disposal to punch-by-default (or delete `ArenaState::spares`):**
   - Change `Held::drop` (`crates/cladefs_core/src/slabs.rs:741-746`) to **always punch**
     (`may_spare = false`). A slab enters `ArenaState::spares` *only* via an explicit consuming
     method `PartSlab::free_as_spare(self)` called exclusively on non-revoked, non-VM-exposed cache
     eviction — and require `PartSlab` to record `exposed = true` inside the single accessor that
     yields an arena offset for VM mapping (`place_pinned` / `PhysLocation` export), deleting
     ad-hoc `slab.list()` calls altogether. `CachedExtent::revoke()`, panic unwinds, and
     `Filling::Eager` can never park plaintext in `spares`.
   - *Deletion opportunity:* benchmark `keep_spares = false` on the test host (`slabs.rs:350`
     already has the toggle); if latency/throughput impact is negligible, delete `ArenaState::spares`
     entirely (~150 lines of spare accounting removed and the entire class deleted permanently).
2. **RAII `SourceRegistration` inside `WindowState`:** Store a `SourceRegistration` guard in
   `WindowState::by_source` whose constructor calls `source.mapped(window)` (under `self.state`)
   and whose removal calls `source.unmapped(window)` (under `self.state`, matching the existing
   `Window -> Source` lock order). `Window::place`, `Window::unmap`, and `Window::rebind` all go
   through `WindowState` methods, making an unregistered mapped `Source` unrepresentable.
3. **Two-stage mapped-extent reclamation in `BlockDevice`:** Split `Inner::dying` into
   `dying_mapped: Vec<ExtentId>` (extents that may still be mapped in `self.window` while
   `fetches > 0`) and `freeable: Vec<ExtentId>`. `commit_root` moves newly dead extents into
   `dying_mapped` whenever `self.window.is_some()` and `inner.fetches > 0` (or stale chunks remain),
   and frees only `freeable`. Only `BlockDevice::refresh` — after `self.remap()` completes with
   `inner.fetches == 0` — promotes `dying_mapped` into `freeable` and frees them.

**Affected files & rough scope.** Small–Medium (`S–M`): `crates/cladefs_core/src/{slabs.rs,
slabs/arena.rs, cache.rs, dax.rs}`, `crates/cladefsd/src/memory_backend/handler.rs`,
`crates/block_device/src/block_device.rs`.

**Format ratchet check.** **None.** Pure in-memory disposal and lifetime invariants.

**Proof.** Ignored reproducers for 15086
(`eager_vm_slabs_must_be_punched_when_freed_so_reuse_cannot_leak_into_stale_mappings`), 15087
(`revoked_full_slab_extent_must_be_punched_not_left_in_arena_spares`), 15068
(`rebind_registers_new_source_before_faults_can_stage_it`), and 15081
(`commit_root_does_not_free_extent_while_fetched_in_window`) pass; extend `HostSlabs::audit`
(Wave 1 #4) to assert zero populated spares after any `revoke()` or VM-exposed drop.

---

## 3. Single-authority durable transition state machines (promotion, migration, checkpoints)

**What's wrong now.** Three cross-layer transitions split durable state across two stores/files, and
different code paths trust different halves:

- **Unacknowledged checkpoints vs `Head` (`15052`):** `Writer::acknowledge_with_checkpoint`
  (`crates/bucket_cell/src/writer.rs:638-662`) creates `checkpoints/<through>.<epoch>` *before*
  `head::swap`. If attempt 1 (epoch 1, 2 segments) writes `checkpoints/1.1` and is fenced before
  swapping `Head`, and attempt 2 (epoch 2, 1 segment) succeeds at `checkpoints/0.2` (`head.end = 1`,
  `runs = [(0, 2)]`), later live writes at segment 1 (epoch 2) hit `recovery::newest_to`
  (`crates/bucket_cell/src/recovery.rs:1268-1279`), which selects `max((segment, epoch))` without
  checking `head.epoch_of(segment)`. Because `(1, 1) > (0, 2)`, version recovery returns aborted
  epoch 1's state and `Collector::collect_cell` (`attempt_keys_at`, `recovery.rs:1850`) permanently
  deletes live segment `1.2`.
- **`PROMOTING_MARKER` vs `Head` (`15065`):** `promote_inner` (`crates/cladefsd/src/promote.rs:1048`)
  writes `PROMOTING_MARKER` before `acknowledge_with_checkpoint`. If cutover fails before swapping
  `Head` (`Head.end == 0`, `Head.promoting.is_some()`), `cladefsd::cells::delete_alone`
  (`crates/cladefsd/src/cells.rs:1482-1488`) unconditionally refuses `EBUSY` on `PROMOTING_MARKER` —
  shadowing `cladefs_core::host_cell::delete_on` (`crates/cladefs_core/src/host_cell.rs:1130-1156`),
  which already checks `PROMOTING_MARKER` and calls `lifecycle::delete_unpromoted` to clean up
  `Head.end == 0` heads. The cell directory is permanently bricked.
- **`accepted/<M>` vs `cells/<T>.<C>` (`15088`):** `target::take_over`
  (`crates/cladefsd/src/migration.rs:2559-2564`) writes `host.accept(M1, child)` and then
  `host.note(&taken)` in two separate durable writes. If `note` fails, `cells/<T>.<C>` still says
  `Migrating::Receiving { id: M1 }`. While `target::refuse` (`migration.rs:2649`) and
  `ephemeral_host::Host::retire_if_stale` (`crates/cladefs_core/src/ephemeral_host.rs:398`) check
  `host.accepted(M1)` and reconcile, `target::take`'s superseding branch (`migration.rs:2071-2075`)
  does not — calling `supersede` -> `host.drop_moved` and deleting the accepted cell directory while
  `M1` retry still answers `accepted`, causing source `let_go` and **total data loss**.
- **Unmarked `entry.path` vs `ephemeral_host` journal (`15089`):** `target::take_over`
  (`migration.rs:2537`) renames `staged` into `entry.path` without a `migrating` marker *before*
  `refer_ephemeral` (up to 30 s) and `host.accept`. `promote.rs:306` and `fuse_control.rs:519`
  consult `ephemeral_host` and refuse `Migrating::Receiving`, but `Opening::open`
  (`crates/cladefs_core/src/open_cell/opening.rs:107-116`) checks only local marker files
  (`migrating`, `PROMOTING_MARKER`). A VM opens and writes the unaccepted cell, and `target::refuse`
  later wipes it on abort (split-brain + silent data loss).

**What changes (single authority / types).**

1. **`Head` is the sole authority for bucket checkpoint visibility:** Change `recovery::newest_to`
   (and `unless_checkpointed`) to take `&Head` and require `segment < head.end` and
   `head.epoch_of(segment).is_some_and(|e| epoch >= e)`. Unacknowledged checkpoints from fenced
   writers/promotions become invisible everywhere (`state_at`, `attempt_keys_at`, `mirror::copy`).
2. **Self-reconciling `ephemeral_host::Host`:** Make `Host::entry` / `Host::entries` reconcile
   `accepted/<M>` against `Migrating::Receiving { id, .. }` at the single read boundary (returning a
   typed `ReconciledEntry`: `Owned`, `AcceptedPendingNote { migration, .. }`, `UnacceptedReceiving`,
   or `HandedOver`). `Host::drop_moved` and `target::supersede` accept **only**
   `UnacceptedReceiving` by type, making **15088** unrepresentable.
3. **One `CellLifecycleGate` in `cladefs_core::host_cell`:** Replace the scattered ad-hoc marker
   and journal checks in `Opening::open`, `cells::delete_alone`, `promote.rs:306`,
   `fuse_control.rs:519`, and `migration.rs:570` with one gate:
   - `target::take_over` writes/retains the `migrating` marker inside `staged` before renaming into
     `entry.path` and removes it only *after* `host.accept` + `host.note` complete; additionally,
     `CellLifecycleGate::for_open` checks the reconciled `ephemeral_host` entry and refuses
     `UnacceptedReceiving` / `HandedOver` with `EBUSY` (**15089**).
   - Delete `cells::delete_alone`'s redundant `PROMOTING_MARKER` refusal (`cells.rs:1483`) once
     `promote::guard_delete` proves no active in-process promotion holds the cell, letting
     `host_cell::delete_on` consult the bucket `Head` (`Head.end == 0` & `Head.promoting.is_some()`
     -> `delete_unpromoted`; `Head.end > 0` -> refuse `EBUSY` or complete flip) (**15065**).

**Affected files & rough scope.** Medium (`M`): `crates/bucket_cell/src/recovery.rs`,
`crates/cladefs_core/src/{ephemeral_host.rs, host_cell.rs, open_cell/opening.rs}`,
`crates/cladefsd/src/{migration.rs, cells.rs, promote.rs, fuse_control.rs}`.

**Format ratchet check.**
- **Recommended design above: None.** `bucket layout` v36 (`storage = 2`, which already has
  `Head::promoting`), `ephemeral host` v2, and `cell directory` v19 remain completely unchanged.
- **Optional cleaner alternative — REQUIRES USER CONFIRMATION (`AGENTS.md`):** Consolidating the
  four separate cell-directory marker files (`migrating`, `PROMOTING_MARKER`,
  `PROMOTE_PREPARED_MARKER`, `PROMOTED_MARKER`) into a single typed `phase` field inside
  `local_cell`'s cell-directory description would bump frozen `cell directory` (`19 -> 20`) and the
  `storage` ratchet (`2 -> 3`, gated by `ratchet.storage() >= 3`). That is **not** required to
  eliminate 15052/15065/15088/15089, and if preferred over the marker-preserving gate above, must be
  explicitly confirmed by the user in conversation before implementation.

**Proof.** Ignored reproducers for 15052
(`unacknowledged_earlier_epoch_checkpoint_does_not_corrupt_version_recovery`,
`unacknowledged_earlier_epoch_checkpoint_does_not_cause_gc_to_delete_live_version_segment`), 15065
(`audit_promote_failed_after_promoting_marker_blocks_delete_cell_forever`), 15088
(`superseded_prepare_does_not_drop_an_accepted_migration`), and 15089
(`unaccepted_receiving_cell_cannot_be_opened_and_wiped_on_abort`) pass; add a crash-matrix test
injecting failure at every step between `rename`, `refer_ephemeral`, `accept`, and `note` verifying
no open succeeds unaccepted and no superseding prepare deletes an accepted cell.

---

## 4. Conservation-enforced disk quota `Pledge` & bounded daemon admission

**What's wrong now.** Resource budgets are bypassable, non-conserving, or unenforced on background
and ingress paths inside the shared multi-tenant extent daemon:

- **Unchecked `Pledge` minting & open-extent overwrite bypass (`15062`):** `LocalCell::granted_rest`
  (`crates/local_cell/src/cell.rs:2368-2371`) computes `ceiling - state.space.unavailable(wasted)`,
  where `unavailable` includes inherited/uploaded bucket extents taking **0 bytes on host disk**.
  Freeing those bucket extents triggers `LocalCell::regrant` (`cell.rs:2376-2384`) ->
  `Pledge::hold(rest)` (`crates/local_cell/src/footprint.rs:992-998`), which **unconditionally
  inflates `pledged`** past host disk allowance, tenant limit, and total limit — DoSing other
  tenants and allowing writes past every cap. Separately, overwriting an open extent in
  `begin_write_locked` (`cell.rs:1994-2003`) has `grows == 0`, staying under `ceiling` while
  calling unchecked `Footprint::admit_granted` repeatedly.
- **Permanent quota leak on close + forget (`15063`):** `LocalCell::close` (`cell.rs:1845-1851`)
  clears `footprint.set_open(0)` and drops the directory claim without clearing `state.granted`.
  When `remove_cell_dir_on` then calls `Footprint::forget()` (`footprint.rs:445-459`), `forget()`
  sets `charging.allotment = None` without discharging remaining `pledged` or `unflushed` from
  `Allotment` and `Total`; when the stale `Arc<LocalCell>`'s `Pledge` later drops (`footprint.rs:1007-1011`),
  `allotment` is `None` and the tenant/global disk quota is leaked until daemon restart.
- **Unbounded cross-bucket mirroring (`15097`):** `Mirrors` (`crates/bucket_cell/src/mirror.rs:275-305`)
  serializes only identical `(parent, at)` versions; `copy_objects` (`mirror.rs:555-611`) issues
  `COPIES_AT_ONCE = 8` full-object `bucket::get` downloads per distinct version with no global
  concurrency cap, no `fetch::Budget`, and no `HotBudget` charge (`K * 8` full segments/own-extents
  buffered in `cladefsd` RAM).
- **Unbounded `FastWalSink` queue during fast-bucket outage (`15094`):** `FastWalWriter::append_record`
  (`crates/local_cell/src/fast_wal.rs:1416-1420`) excludes `WalRecord::Rolled` from the
  `head_acked >= last_epoch` early exit, trapping the writer inside `roll_current_segment()` during
  a fast-bucket outage. Meanwhile `FastWalSink::head_acknowledged` (`fast_wal.rs:901-908`) advances
  `head_acked` without draining `state.queue`, accumulating every subsequent `StagedCommit` and its
  `HotBudget` `Holding` without bound.
- **Unbounded guest-stream reconnect threads (`15067`):** `server::stream::Connection::begins`
  (`crates/cladefsd/src/server/stream.rs:662,688`) drops its `Pending` (`MAX_PENDING = 8`) slot as
  soon as the 16-byte token is read, then blocks in `self.streaming.wait_idle()`. Reconnecting `N`
  times while one request is in flight spawns `2 * N` live OS threads and `N` descriptors.
- **Unbounded blocking handshake wedging `drain_daemon` (`15085`):** `memory_backend::handler::Vm::connect`
  (`crates/cladefsd/src/memory_backend/handler.rs:562-681`) enforces `limits.connect` and
  `drain::draining` only inside `accept_within`, then blocks indefinitely in `protocol::recv`/`send`
  (`Handshake`, `Map`, `Mapped`) while holding `EmbeddedCell` (`daemon.embedded_work`), wedging
  both the cell lock and `drain_daemon`.

**What changes (two tightly coupled invariants).**

1. **Conservation-enforced `Pledge` (`15062`, `15063`):**
   - **Delete upward `Pledge::hold`:** Make `Pledge` strictly conserving — a `Pledge` may only
     **shrink** (`release(delta)`) or **carve out** an already-admitted child write pledge
     (`split(charge) -> Option<Pledge>`), never mint new bytes without `Footprint::admit`.
   - **Local-only grant budget:** `LocalCell::grant` admits and holds a `Pledge` sized strictly to
     **host-disk local charge** (never crediting bucket-resident inherited/uploaded extents as local
     disk). Every physical write and open-extent overwrite (`len` + `grows` + `overwrites`) debits
     from the grant's held `Pledge`; if the held `Pledge` lacks room (e.g. repeated overwrites), it
     must go through checked `Footprint::admit`.
   - **Atomic residual discharge:** `LocalCell::close` (and `fail`) drops `state.granted` before
     releasing `self.opened`. `Footprint::forget()` atomically subtracts all remaining `charging`
     totals (`bytes`, `unframed`, `open`, `unflushed`, `pledged`, `cells`) from `Allotment` and
     `Total` under the `charging` lock before clearing `charging.allotment = None`, and marks the
     footprint detached so late `Pledge::drop` updates only `disk.cells` without double-subtracting.
     Add a test-build `Footprint::audit` (per Wave 1 #4) asserting `allotment.tally ==
     sum(attached footprints)`.
2. **Bounded host admission & deadline-scoped handshakes (`15097`, `15094`, `15067`, `15085`):**
   - **`Mirrors` budget:** Give `Mirrors` a host-wide concurrency semaphore (`COPIES_AT_ONCE`) and
     route `copy_one` through the host's `fetch::Budget` / `HotBudget` (or bounded streaming copy)
     so `K` concurrent mirrors share one constant RAM & GET ceiling.
   - **Producer/ack-side queue drain in `FastWalSink`:** Drain `c.epoch <= head_acked` commits (and
     drop their `HotBudget` holdings) directly inside `FastWalSink::head_acknowledged` under
     `self.state` lock — decoupling memory reclamation from `FastWalWriter`'s retry loop — and bound
     `roll_current_segment` when `head_acked >= max_epoch` (preserving `walContiguous` /
     `rollBeforeNext`).
   - **Single waiting superseder in `server::stream`:** Keep `Pending` held until `wait_idle()`
     completes, or track one `waiting_superseder` slot per `Connection` that immediately shuts down
     and replaces any older waiting stream *before* spawning/waiting, bounding live stream threads
     per VM connection to `O(1)`.
   - **One `DeadlineStream` in `memory_backend::handler`:** Wrap the accepted `UnixStream` in a
     non-blocking `poll(2)` wrapper carrying `deadline = Instant::now() + limits.connect` and
     checking `drain::draining(daemon)` across the entire `Vm::connect` exchange (`Handshake`,
     initial `Map`, `Mapped`), returning `Err` and dropping `EmbeddedCell` promptly on timeout or
     drain.

**Affected files & rough scope.** Medium (`M`): `crates/local_cell/src/{cell.rs, footprint.rs,
fast_wal.rs}`, `crates/bucket_cell/src/mirror.rs`, `crates/cladefsd/src/{server/stream.rs,
memory_backend/handler.rs}`.

**Format ratchet check.** **None.** Pure in-memory quota accounting, admission control, and
connection lifecycle.

**Proof.** All seven ignored reproducers pass: 15062
(`audit_grant_free_inherited_bypasses_disk_cap_and_starves_disk`,
`audit_grant_overwrite_open_extent_bypasses_disk_cap`), 15063
(`audit_closed_cell_grant_leaks_allotment_pledge_across_remove`), 15067
(`audit_authenticated_reconnects_spawn_unbounded_threads`), 15085
(`stalled_vm_before_handshake_must_respect_connect_deadline_and_drain`), 15094
(`roll_blocked_during_outage_must_not_grow_sink_queue_unboundedly`), and 15097
(`concurrent_mirrors_of_distinct_versions_bound_inflight_object_gets`).

---

## 5. Fxfs extent-store invariants: atomic grow/trim gate, exact subrange refcounts, and `NoExtent` replay

**What's wrong now.** Three core invariants in cladefs's extent-backed Fxfs crates drift between
operations or from upstream's flat-block-device assumptions:

- **Split file-growth paths & racy `allocate` (`15072`, `15074`):**
  - `DataObjectHandle::grow` (`crates/fxfs/src/object_store/data_object_handle.rs:263-288`) finishes
    any pending graveyard `ObjectValue::Trim` (`store.trim_some(..., TrimMode::FromOffset(old_size))`)
    before `txn_zero_tail` + `txn_update_size`. However, `txn_grow_size`
    (`crates/fxfs/src/object_store/data_object_handle/tail.rs:59-73`) — used by `txn_write`
    (`data_object_handle.rs:175`), `write_many`, and `clone_range_in_commits` — skips `trim_some`,
    so writing past EOF after an incomplete multi-transaction truncate (or after
    `truncate_with_options` swallows a trim-loop error at `data_object_handle.rs:382-389`) raises
    `Attribute.size` across untrimmed extents and resurrects deleted data permanently once the
    graveyard runs `TrimMode::UseSize` (**15074**).
  - `fxfs-posix::Fxfs::allocate_impl` (`crates/fxfs-posix/src/lib.rs:647-684`) reads `self.attr(ino)`
    *outside* the object's transaction lock and then calls `self.setattr(ino, &set)` ->
    `truncate_with_options(range.end)`, silently truncating a concurrent extending write (**15072**).
- **Lossy subrange refcount compression & overloaded `is_alive()` in `ExtentTable` (`15075`, `15078`):**
  - `ExtentInfo` (`crates/fxfs/src/object_store/allocator/extent_table.rs:200-221`) stores only a
    scalar `allocated` byte count plus `references: RangeCounts` for subranges with count `> 1`,
    clamping absent subranges to `1` (`*count = (*count).max(1)`). A duplicate `Deallocate` on an
    already-freed subrange (`count == 0`) decrements `1 -> 0`, drives `allocated` to `0`, and frees
    a live shared extent (**15078**).
  - `Allocator::record_reaches_inner` (`crates/fxfs/src/object_store/allocator.rs:1524`) filters
    `unrecorded_reaches` with `extents.is_alive(range.extent)`, which returns `false` for
    `ExtentState::Pending` staging extents (`extent_table.rs:139-141`), permanently discarding
    dropped-transaction reaches whenever `fs.sync()` runs before the sibling transaction commits —
    undercounting device usage on remount (**15075**).
- **Flat-block-device assumption in `ChecksumList::verify` (`15076`, plus `15077`):**
  - On an extent store device with `barriers_enabled = false`, reading a newly minted extent that
    was never written before a crash returns `Err(NoExtent)` rather than stale block bytes.
    `ChecksumList::verify` (`crates/fxfs/src/object_store/journal/checksum_list.rs:308`) propagates
    `?` instead of marking the block `ChecksumState::Invalid` and rewinding `journal_offset`,
    permanently bricking mount (**15076**).

**What changes (single authority / invariants).**

1. **One atomic `grow_to_at_least` / pending-trim barrier on `DataObjectHandle` (`15072`, `15074`):**
   - Route **every** file-size increase (`grow`, `txn_write`, `write_many`, `clone_range_in_commits`,
     and `fxfs-posix::Fxfs::allocate_impl`) through one method under the object's transaction lock
     that: (a) compares `target_size > txn_get_size(txn)` atomically under lock (so `allocate_impl`
     can never shrink a file), (b) completes any pending `ObjectValue::Trim` (`trim_some` loop from
     `old_size`) before raising `Attribute.size`, and (c) zeroes the old tail block when not in
     `replaced`. Make `txn_update_size` private to this barrier for increases (and ensure
     `truncate_with_options` / `O_TMPFILE` `link` cannot strand an untracked trim).
2. **Exact subrange refcounts & explicit `ExtentState` predicates (`15078`, `15075`):**
   - Store exact per-subrange counts (`0`, `1`, `>= 2`) in `ExtentInfo::references` (deleting the
     `.max(1)` clamp at `extent_table.rs:217` and populating `1` on `Loading::add` and
     `ExtentTable::commit`), with `allocated` audited against the sum of `count > 0` ranges. Any
     `Deallocate` or positive `Reference` on a `0`-count subrange immediately returns
     `Err(FxfsError::Inconsistent)`.
   - Split `ExtentTable::is_alive()` into explicit predicates (`is_retained()` for
     `Pending | Allocated | Empty` vs `is_committed_alive()` for `Allocated | Empty`). In
     `record_reaches_inner`, drop reaches only when `!extents.is_retained(extent)`, flush those
     where `extents.is_committed_alive(extent)`, and keep `Pending` reaches queued until the
     staging extent commits or unpins and dies.
3. **Extent-store `ChecksumList` semantics (`15076`, `15077`):**
   - Treat `NoExtent` (and short/unwritten extent tail errors) from `device.read` inside
     `ChecksumList::verify` as `ChecksumState::Invalid` so replay rewinds `journal_offset` past
     torn transactions, and harden `ChecksumList::push`/`for_each_block` with chunk-alignment checks
     and `#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]`.

**Affected files & rough scope.** Medium (`M`, load-bearing `fxfs` — requires two reviews and
crash/replay coverage): `crates/fxfs/src/object_store/{data_object_handle.rs,
data_object_handle/tail.rs, allocator.rs, allocator/extent_table.rs, journal/checksum_list.rs}`,
`crates/fxfs-posix/src/lib.rs`.

**Format ratchet check.** **None.** Verified directly at
`crates/fxfs/src/object_store/allocator/extent_table.rs:385-412`: the on-disk Fxfs v66 allocator
tree (`AllocatorValue::Abs { count, owner_object_id }`) already stores exact counts `0`, `1`, and
`> 1`; `ExtentInfo` simply discarded the `0` vs `1` distinction in memory on load. Neither `fxfs`
(v66) nor `storage` (v2) changes.

**Proof.** Ignored reproducers for 15072
(`concurrent_allocate_does_not_truncate_extending_write`), 15074
(`test_write_past_eof_after_incomplete_truncate_does_not_resurrect_data`), 15075
(`test_dropped_pending_shared_allocation_reach_survives_sync_and_remount`), 15076
(`test_verify_unwritten_extent_rewinds_instead_of_erroring`), 15077
(`test_overlapping_misaligned_chunk_checksums_do_not_panic`), and 15078
(`duplicate_deallocate_does_not_free_live_shared_extent`) all pass.

---

## 6. Unwind-safe `SingleFlight` & deletion of single-shard part-cache bypasses

**What's wrong now.** Two localized infrastructure idioms silently turn recoverable faults into
permanent wedging:

- **Unprotected `Shared<BoxFuture>` singleflight slots (`15095`, plus 4 sibling sites):**
  `extent_keys::kms::azure::Tokens::token` (`crates/extent_keys/src/kms/azure.rs:610-625`) inserts a
  `Shared<BoxFuture>` into `slot.fetching` and clears `slot.fetching = None` *only after*
  `fetch.clone().await` returns normally. When an untrusted `expires_in: u64::MAX` panics
  `Held::new` (`azure.rs:381`, propagated via `resume_unwind` in `background.rs:43`), `slot.fetching`
  stays populated with the panicked `Shared` future forever — bricking every subsequent KMS call for
  that audience until restart (**15095**). The exact same post-`.await` cleanup pattern (vulnerable
  to unwind or sole-waiter cancellation) exists at four other singleflight sites in `bucket_cell`:
  `Checkpoints::read_key` (`recovery.rs:703-744`), `CachingKms` `TakingEntry::InFlight`
  (`keys.rs:1485-1510`) and `pool.filling` (`keys.rs:1298-1302`), and `Fetching::tail_at`
  (`fetch.rs:1767-1785`).
- **Duplicated single-shard fast paths & cache-as-error-authority (`15093`):**
  `crates/bucket_cell/src/cache.rs` has **nine** `if self.shards.len() == 1` fast paths (lines
  1303, 1327, 1471, 1487, 1512, 1521, 1547, 1586, 1605). Five (`ranked_shards`, `tail`, `holds`,
  `part`, `adopt`) bypass `!shard.health.is_offline()`, so a failed single-disk part cache keeps
  returning `Err` forever instead of missing. Worse, `Fetching::kept` and `Fetching::kept_tail`
  (`crates/bucket_cell/src/fetch.rs:1737-1741,1821-1825`) propagate any part-cache `io::Error` as
  `Error::Read(...)` instead of recording the shard error and falling back to the authoritative
  bucket object (**15093**).

**What changes (delete special cases; one unwind-safe primitive).**

1. **One drop-guarded `SingleFlight` helper:** Wrap in-flight deduplication in a small helper whose
   future (or waiter RAII guard) clears the slot on `Drop` — covering normal return, error,
   cancellation, and panic unwind uniformly — and isolate panics at the `Background::run` /
   singleflight boundary so one bad response can never poison a shared slot. Adopt it in
   `extent_keys::kms::azure::Tokens` first (plus clamping `expires_in` per Wave 1 #3) and replace
   the four `bucket_cell` `.boxed().shared()` slots in the same sweep.
2. **Delete `self.shards.len() == 1` bypasses & downgrade part-cache read errors to misses:**
   - Remove the single-shard special cases in `bucket_cell::cache::Cache::{ranked_shards, tail,
     holds, part, adopt}` (and audit the remaining four) so a 1-shard host executes the exact same
     `!shard.health.is_offline()` code path as JBOD hosts.
   - In `Fetching::kept` and `Fetching::kept_tail` (`fetch.rs:1737-1741,1821-1825`), treat any
     part-cache read `io::Error` as a logged cache miss (`Ok(None)`, with shard health notified) so
     a degraded rebuildable disk cache never fails reads the bucket can serve. (Consistent with
     `AGENTS.md`'s "No silent fallbacks": the part cache is explicitly a rebuildable cache over an
     authoritative bucket, and `ShardHealth::Offline` surfaces the failed disk via metrics/logs
     rather than silently keeping broken I/O.)

**Affected files & rough scope.** Small (`S`): `crates/extent_keys/src/kms/azure.rs` (plus
`gcp.rs`/`openbao.rs` duration check), `crates/bucket_cell/src/{cache.rs, fetch.rs, recovery.rs,
keys.rs}`.

**Format ratchet check.** **None.** Pure in-memory concurrency and cache-failover logic.

**Proof.** Ignored reproducers for 15095
(`overflowing_expires_in_must_not_panic_or_poison_token_slot`) and 15093
(`single_shard_offline_cache_bypasses_health_and_breaks_reads`) pass, plus a unit test verifying a
panicking or cancelled `SingleFlight` task clears its slot and succeeds on the next call.

---

## Order of work (combined with Wave 1)

1. **Immediate `S` wins (parallel, zero format risk):** Wave 2 **#1** (fail-closed auth/MAC +
   `Verified<State>` + `TenantAuth`), Wave 2 **#6** (unwind-safe `SingleFlight` + delete 1-shard
   cache bypasses), and the Wave 1 #3 boundary extensions (**15098, 15079, 15066, 15077**).
2. **Security & data-loss `S–M` / `M` core:** Wave 2 **#2** (punch-by-default slabs + RAII
   `WindowState` registration + two-stage `BlockDevice` free; pair with Wave 1 #4's `HostSlabs::audit`
   for **15069**) and Wave 2 **#3** (head-anchored `newest_to`, self-reconciling `ephemeral_host`,
   unified `CellLifecycleGate`). Fold **15096** and **15090** into Wave 1 #2 (`Forgets`).
3. **Multi-tenant stability & load-bearing Fxfs (`M`):** Wave 2 **#4** (conserving `Pledge` +
   bounded `Mirrors`/`FastWalSink`/`stream`/`Vm::connect`) and Wave 2 **#5** (Fxfs atomic grow/trim
   gate, exact subrange refcounts, `NoExtent` replay — with two load-bearing reviews).
4. **User decision only if desired:** All 6 Wave 2 changes eliminate all 32 bugs with **zero format
   version bumps** (`storage = 2`, `fxfs = 66`). Only the optional Wave 2 #3 cleanup unifying the
   four cell-directory marker files into `cell directory` v20 (`storage` `2 -> 3`) requires direct
   user confirmation before starting.
