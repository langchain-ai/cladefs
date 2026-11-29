# Architecture from bugs, Wave 4 (2026-11-29)

Read-only design review of `main` at `af9c005e5`, synthesizing the **20 newly proven major bugs**
filed after Wave 3 (`99ee86f27`, [2026-11-29-architecture-from-bugs-wave3.md](2026-11-29-architecture-from-bugs-wave3.md)):
boards **15175–15184**, **15188–15191**, **15199–15202**, and **15205–15206** (of which **15178**
was fixed in `dad6fc70e` and the `refer`/`retire`/`evidence` slice of **15200** was fixed in
`eb49695f0`).

Wave 1–3's structural designs are **not repeated here**; the cross-reference table below folds in
only the exact deltas for the **10 Wave 4 bugs** that broaden earlier waves, while the five ranked
sections address the **10 bugs** exposing **new structural fault lines**.

---

## The Wave 4 diagnosis

Waves 1–3 exposed drifted fault checks, split durable authorities, and mutate-before-I/O ordering.
Wave 4's bugs expose a fourth pattern across multi-bucket storage, UFFD sub-page tracking, Fxfs
tree/allocator invariants, and retry state machines:

**Cross-boundary handles carry the wrong authority (home ratchet instead of target bucket, raw
bytes instead of target-encoded records, stale in-memory state after retry or eviction), and
secondary/retry code paths duplicate only half of the primary path's state transitions.**

| New structural anti-pattern | Concrete manifestation on `af9c005e5` | Wave 4 bugs |
|---|---|---|
| Per-bucket ratchet leaked through `RoutedBucket::ratchet()` & verbatim cross-bucket copies | `Writer::open`/`bucket_format`/`checkpoint`/`acknowledge_with_checkpoint` and `promote::check_storage_gate` read `home.ratchet()`; `mirror::write_hold` writes home-ratchet v36 holds into storage-1 parent buckets and `mirror::refer_here` copies raw v36 references verbatim into storage-1 home buckets; `RoutedBucket::storage_for` loops forever on permanent member errors because `member()` erases `NoBucket`/corrupt errors into `Error::Unavailable` | 15199, 15200, 15205 |
| Sub-host-page UFFD tracking conflating host-page WP flags with 4 KiB slot masks | `UffdSecondStage::map` strips `UFFDIO_WRITEPROTECT` from `wp_partial` host pages mapped alongside an installed page; `UffdSecondStage::remap` skips `take_away_bytes` on `kept` sub-host-page slots, leaving phantom `mapped_mask` bits and leaking `private_pages()` | 15175, 15176 |
| Duplicated retry / teardown state transitions missing tail steps | `migration::target::take_over` `accepted_before` retry skips `pool.register_cell`, `forget`, and `note_incoming_accepted`, wedging `WaitEphemeralHandOver` forever; `machined::Server::shutdown` aborts before draining `cladefsd` when the Unix socket is already absent; `Vmm::load` rewrites only the first `cladefsd_socket` in multi-device snapshots | 15206, 15191, 15190 |
| Fxfs reservation/cache accounting & directory-tree invariants missing atomic commit boundaries | `Allocator::give_back` lowers `self.granted` before `device.grant` RPC and ignores errors (permanent quota leak); `ObjectManager::close_volume` drops store reservation without reconciling `metadata_reservation`; `TreeCache::drop` vs `TreeCacheBudget::enforce` double-decrements `budget.used` to `usize::MAX`; `replace_child`/`Fxfs::rename` lacks ancestor cycle check | 15201, 15179, 15184, 15188 |
| GC removal erasing cryptographic-shredding evidence before post-gap event reconciliation | `cladefsd::events` post-gap reconciliation sees `head::get == Ok(None)` after GC removes a shredded+deleted root head (`Head::removable`) and treats the cell as unshredded, never calling `forget_on` while plaintext stays live in memory/cache | 15202 |

---

## How Wave 4 extends Waves 1–3 (not repeated below)

These **10 bugs** strengthen earlier structural designs directly:

| Earlier change | Wave 4 bugs | Exact delta to fold in |
|---|---|---|
| **Wave 1 #2 `Forgets` authority & revocation completeness** | **15177**, **15202** (2) | **15177**: `ExtentCache::forget` / `CachedExtent::revoke` (`crates/cladefs_core/src/cache.rs`) revokes the promoted extent's new slab but never revokes `Promoted.from`, leaving shredded tenant plaintext resident in the tenant arena; make `CachedExtent::revoke` walk every slab held by the state enum exhaustively (compile-time match with no wildcard). **15202** (also in Section 5 below): `events` post-gap reconciliation (`crates/cladefsd/src/events.rs`) must treat `head::get == Ok(None)` (or `deleted()`) for an open bucket-backed cell as revoked/shredded, never as "still alive". |
| **Wave 1 #3 Untrusted input bounded by types** | **15181**, **15182**, **15183**, **15189** (4) | **15181**: reserve the internal `cladefs.symlink.*` xattr namespace in `cladefs_fs::import` (`crates/cladefs_fs/src/import.rs`) and reject or strip it from untrusted tar PAX headers before applying xattrs. **15182**: `OciImage::open` (`crates/cladefs_fs/src/import.rs`) must open `blobs/` and `blobs/sha256/` with `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` (or component-by-component symlink checks) so untrusted OCI archives cannot traverse host files. **15183**: `StoreObjectHandle::read_aligned_locked` (`crates/fxfs/src/object_store/store_object_handle.rs`) must use `checked_add` on `offset + buf.len()` and return `FxfsError::OutOfRange` / `EINVAL` on overflow. **15189**: `libmachine/src/arch/aarch64/boot.rs` (`boot::load`) must use checked `u64` additions on kernel header fields and verify `image_size >= image.len()` before placing the FDT so a crafted Linux arm64 Image header cannot wrap or overwrite the FDT. |
| **Wave 2 #5 Fxfs extent-store & transaction invariants** | **15180**, **15188** (2) | **15180**: `StoreObjectHandle::set_extended_attribute_impl` (`crates/fxfs/src/object_store/store_object_handle.rs`) scans only committed layers when allocating an `AttributeId`; include uncommitted mutations in the active `Transaction` (or track the next free `AttributeId` per object in the transaction) so multiple large xattrs in one transaction cannot collide. **15188**: `directory::replace_child` / `Fxfs::rename` (`crates/fxfs/src/object_store/directory.rs:888`, `crates/fxfs-posix/src/lib.rs:1275`) must enforce a parent-chain ancestor check (under the rename/directory transaction locks) returning `EINVAL` whenever `src` is an ancestor of `dst`. |
| **Wave 3 #1 Transactional prepare-then-commit** | **15201** (1) | **15201** (also in Section 4 below): `Allocator::give_back` (`crates/fxfs/src/object_store/allocator.rs:1893-1920`) lowers `self.granted` before awaiting `device.grant(target)` and discards RPC errors; apply Wave 3 #1 by keeping `self.granted` as host-acknowledged truth and mutating it only after `device.grant(target)` returns `Ok(())`. |
| **Wave 3 #3 Multi-bucket ownership & target-bucket ratchet** | **15178** (fixed), **15199**, **15200**, **15205** (4) | **15178** (fixed in `dad6fc70e`): `Host::refuse_decommissioned` now deduplicates by `(bucket_url, bucket_number)`. **15199/15200/15205** expand Wave 3 #3 into a first-class scoped target-bucket handle (Section 1 below). |

---

## Ranked Wave 4 structural changes

Ranked by **bug classes deleted per unit of cost**:

| # | Change | Wave 4 bugs eliminated | Bug classes deleted | Cost | Format ratchet |
|---|---|---|---|---|---|
| 1 | Scoped target-bucket handle (`ResolvedBucket` / `Bucket::storage_for_cell`) & removal of `RoutedBucket::ratchet()` for foreign writes | 15199, 15200, 15205 | Cross-bucket v36 leaks into storage-1 buckets across `Writer`, `mirror`, `promote`; infinite retry hangs on permanent member resolution errors | S–M | None (enforces existing `storage` ratchet) |
| 2 | Single post-acceptance & teardown completion helpers (no duplicated retry/shutdown tails) | 15206, 15191, 15190 | Permanent `WaitEphemeralHandOver` hangs on `accepted_before` retry; skipped `cladefsd` drain on missing socket; multi-device snapshot restore failures | S | None |
| 3 | Sub-host-page UFFD state machine with per-host-page effective protection invariant | 15175, 15176 | Silent WP stripping on `wp_partial` host pages (snapshot memory corruption); stale `mapped_mask` bits & `private_pages()` leaks on sub-page remap | S–M | None |
| 4 | Atomic reservation & cache-budget ownership in Fxfs (`Allocator`, `ObjectManager`, `TreeCache`) | 15201, 15179, 15184, 15188 | Permanent host disk quota leak on transient `RESERVE` failure; volume-close metadata reservation drift; `TreeCacheBudget` underflow to `usize::MAX`; directory rename cycles | M | None |
| 5 | Fail-closed post-gap `events` reconciliation & non-removable shredded heads (or durable shredded-cell set) | 15202 | Shredded cell plaintext surviving in open daemon cache after GC removes its root head | S | None (fail-closed `Ok(None)` check needs no format bump; optional durable `shredded_cells` protobuf field in `events` is backwards-compatible) |

---

## 1. Scoped target-bucket handle & typed permanent member errors

**What's wrong now.** `eb49695f0` fixed `refer`, `mark_retired`, and `evidence::write`, yet three
more cross-bucket ratchet bugs surfaced immediately (**15199**, **15200**, **15205**):

- `crates/bucket_cell/src/writer.rs:267,711,904` (`Writer::bucket_format`, `Writer::checkpoint`,
  `Writer::acknowledge_with_checkpoint`) reads `self.bucket.ratchet().storage()`, which on
  `RoutedBucket` returns `home.ratchet()` instead of the cell's owning member bucket's gate
  (**15200**).
- `crates/cladefsd/src/promote.rs:394` (`check_storage_gate`) checks `bucket.ratchet().storage()`
  instead of `bucket.storage_for(meta.cell)` (**15200**).
- `crates/bucket_cell/src/mirror.rs:207-224,486-488` (`Pin::take` + `write_hold`) encodes the hold
  `Reference` with `own.ratchet()` (v36) and writes it into the storage-1 parent bucket; conversely,
  `mirror.rs:633-636` (`refer_here`) copies raw v36 `Reference` bytes verbatim from a storage-2
  parent bucket into a storage-1 home bucket (**15205**).
- `crates/bucket_cell/src/routed.rs:215-225,338-364` (`RoutedBucket::member` & `storage_for`):
  `member()` maps *every* `crate::Error` from `numbered()` (`NoBucket`, `Mismatched`, corrupt
  registry, `Refused`) to `bucket::Error::Unavailable`, while `storage_for()` loops forever on
  anything other than `bucket::Error::Refused` (**15199**).

**Why this keeps recurring.** `RoutedBucket` exposes a single `ratchet(&self)` method that silently
returns `home.ratchet()`, while `member(&self, key)` erases permanent vs transient errors. Every new
cross-bucket writer must remember to call `storage_for(cell)` instead of `ratchet()` AND re-encode
any object copied across buckets.

**What changes (single deep-module fix).**
1. **Resolve the owning bucket handle once**: add `RoutedBucket::for_cell(&self, cell) -> Result<TargetBucket<'_, B>, Error>` (or make `Writer` resolve and cache the cell's owning storage
   version from `bucket.storage_for(cell)` at `Writer::open` / `Writer::holding`, refreshing only
   monotonically).
2. **Preserve error permanence in `RoutedBucket::member`**: reuse the exact classification in
   `numbered_answered` (`routed.rs:151-170`) — map `crate::identity::unreached(&err)` to
   `Error::Unavailable` and permanent errors (`NoBucket`, `Mismatched`, `Refused`, corrupt identity)
   to `Error::Refused(Refusal::Unreadable)` so neither `storage_for()` nor `bucket::get/put` can
   ever spin forever (**15199**).
3. **Never copy raw layout bytes across buckets**: `mirror::write_hold` encodes `Reference` using
   `bucket.storage_for(parent).await?`; `mirror::refer_here` decodes `Reference` and re-encodes it
   with `layout::format_for_storage(own.ratchet().storage())` (**15205**).

---

## 2. Single post-acceptance & teardown completion helpers

**What's wrong now.** Three bugs share one shape: a secondary/retry/multi-device path duplicates
part of the primary path and omits critical tail transitions:

- `crates/cladefsd/src/migration.rs:2468-2505` (`target::take_over` `accepted_before` retry): after
  recovering from a failure between `host.accept(migration, child)` and `host.note(&taken)`, the
  retry runs `noted_taken` + `transfer_promotion` and returns `Ok(true)` early, skipping
  `pool.register_cell`, `forget(&daemon, migration)`, and `note_incoming_accepted(migration, child)`.
  Because `incoming.active` permanently retains `(child, migration)`, `wait_hand_over_on` skips its
  on-disk fallback and hangs forever (**15206**).
- `crates/machined/src/server.rs` (`Server::shutdown`): returns early with `Err` if removing the
  Unix control socket hits `ENOENT`, skipping `cladefsd` drain and VM teardown (**15191**).
- `crates/libmachine-firecracker/src/hvf.rs` (`Vmm::load`): rewrites `cladefsd_socket` only on the
  first virtio-extent device in a multi-device snapshot, rejecting valid restores onto a new socket
  (**15190**).

**What changes.**
1. Extract `finish_accepted(daemon, migration, child, path)` in `crates/cladefsd/src/migration.rs`
   and call it from **both** the `accepted_before` retry branch and the first-attempt acceptance
   path (`lines 2623-2633`). Make it idempotent (`register_cell`, `forget`, `note_incoming_accepted`)
   so no accepted migration can ever leave `incoming.active` uncleared (**15206**).
2. In `machined::Server::shutdown`, treat `ErrorKind::NotFound` on socket unlink as already-clean
   and always execute drain/teardown in a guaranteed cleanup sequence (**15191**).
3. In `Vmm::load`, iterate over *all* extent devices in the snapshot config when rebinding
   `cladefsd_socket` (**15190**).

---

## 3. Sub-host-page UFFD effective-protection invariant

**What's wrong now.** On 16 KiB host pages (Apple Silicon / arm64 Linux) serving 4 KiB guest pages,
one host page contains four 4 KiB guest slots. Two bugs in `crates/cladefs_core/src/dax/uffd.rs`
come from maintaining `mapped_mask`, `wp_partial`, and `private_pages()` as loosely coupled fields:

- `UffdSecondStage::map` clears `UFFDIO_WRITEPROTECT` on a host page already marked `wp_partial`
  when another guest slot in the same host page is installed, silently allowing guest writes to
  bypass dirty tracking and corrupt snapshots (**15175**).
- `UffdSecondStage::remap` skips `take_away_bytes` on `kept` sub-host-page slots when unmapping a
  sub-range, leaving stale bits in `mapped_mask`, permitting phantom `make_private` transitions, and
  leaking `private_pages()` (**15176**).

**What changes.**
- Derive host-page UFFD write-protection from a single pure function of the host page's slot masks:
  `needs_wp(host_page) = any slot is shared/read-only OR dirty-tracked (wp_partial)`. Apply
  `UFFDIO_WRITEPROTECT` monotonically from `needs_wp()` after every slot mutation in both `map()`
  and `remap()` so installing a sibling slot can never strip WP from a `wp_partial` host page
  (**15175**).
- Route every slot removal in `remap()` — including `kept` host pages losing a subset of 4 KiB
  slots — through one `clear_slots(host_page, removed_mask)` transition that updates `mapped_mask`,
  `wp_partial`, and `private_pages()` together (**15176**).

---

## 4. Atomic reservation & cache-budget ownership in Fxfs

**What's wrong now.** Four Fxfs bugs stem from mutating in-memory accounting or directory pointers
outside a single owning transition:

- `crates/fxfs/src/object_store/allocator.rs:1893-1920` (`Allocator::give_back`): lowers
  `self.granted` before `device.grant(target)` completes and swallows RPC errors, permanently
  leaking host disk quota until unmount (**15201**).
- `crates/fxfs/src/object_store/object_manager.rs` (`ObjectManager::close_volume`): drops the
  store's reservation without reconciling `metadata_reservation` (**15179**).
- `crates/fxfs/src/object_store/tree_cache.rs` (`TreeCache::drop` vs `TreeCacheBudget::enforce`):
  both paths can subtract the same cache entry's bytes concurrently, underflowing `budget.used` to
  `usize::MAX` (**15184**).
- `crates/fxfs/src/object_store/directory.rs:888` (`replace_child` / `Fxfs::rename`): performs
  directory rename without checking whether `src` is an ancestor of `dst`, allowing directory cycles
  that break lookups and `fsck` (**15188**).

**What changes.**
1. Split or stage `Allocator::give_back` so `self.granted` is updated strictly after
   `device.grant(target).await` returns `Ok(())` (serialize with `self.granting` so concurrent
   `reserve()` and `give_back()` never observe inconsistent grant ceilings) (**15201**).
2. Reconcile `metadata_reservation` inside `ObjectManager::close_volume` before releasing the store
   reservation (**15179**).
3. Track each cached entry's accounting ownership via a single atomic/locked token (`charged: usize`,
   taken once via `swap(0)`) so `enforce()` and `Drop` can never double-decrement `budget.used`
   (**15184**).
4. Add an ancestor-walk check under transaction locks in `replace_child` / `Fxfs::rename` rejecting
   directory cycles with `EINVAL` (**15188**).

---

## 5. Fail-closed post-gap `events` reconciliation for shredded cells

**What's wrong now.** When a cell is shredded (`ShredCell`) and deleted, GC removes the dead root
head once `Head::removable()` holds. If a daemon misses the `CellShredded` event in the bounded
1024-event tail of `layout::EVENTS` (e.g., after a network partition or high churn), post-gap
reconciliation (`crates/cladefsd/src/events.rs`) inspects open cells via `head::get(bucket, cell)`:
seeing `Ok(None)` (head removed by GC), it concludes the cell is not shredded and **never calls
`forget_on`**, leaving the shredded cell's keys and cached plaintext live in memory (**15202**).

**What changes.**
- In `cladefsd::events` post-gap reconciliation, treat **`Ok(None)` or `head.shredded || head.deleted()`**
  for any open bucket-backed cell as revoked and invoke `forget_on(cell)` immediately: a live
  bucket-backed cell's head can never legitimately vanish from the bucket while the cell is open,
  so `Ok(None)` is strictly fail-closed and requires **no format bump**.
- Optionally (no format bump required, as `EventLog` is Protobuf), retain a bounded/durable
  `shredded_cells` or refuse `Head::removable()` when `head.shredded == true` so operators and
  delayed daemons can always distinguish shredded heads from uncreated IDs.

---

## Format-version & migration impact

**None of the five Wave 4 changes requires a `storage` or `fxfs` format version bump.** All
multi-bucket ratchet fixes (**15199**, **15200**, **15205**) enforce the existing frozen `storage`
ratchet (`crates/formats/src/gates.rs:51-57`), and every other fix tightens in-memory state
machines, input validation, or fail-closed reconciliation with full compatibility across all frozen
`formats/` corpora.
