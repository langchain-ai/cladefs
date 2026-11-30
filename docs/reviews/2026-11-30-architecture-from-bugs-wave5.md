# Architecture from bugs, Wave 5 (2026-11-30)

Read-only design review of `main` at `e82f848ec`, synthesizing the **18 newly proven major bugs**
filed after Wave 4 (`7759696e6`, [2026-11-29-architecture-from-bugs-wave4.md](2026-11-29-architecture-from-bugs-wave4.md)):
boards **15225–15227**, **15248–15251**, **15260**, **15262–15265**, **15269–15270**, and
**15273–15276** (of which **15227** was fixed in `866087e68`, and **15228** was superseded/fixed by
`c07343ca1` and excluded from the 18).

Wave 1–4's structural designs are **not repeated here**; the cross-reference table below folds in
only the exact deltas for the **7 Wave 5 bugs** that broaden earlier waves, while the five ranked
sections address the **11 bugs** exposing **new structural fault lines**.

---

## The Wave 5 diagnosis

Waves 1–4 exposed split durable authorities, leaked home ratchets, and half-duplicated retry tails.
Wave 5's bugs expose a fifth pattern concentrated in `F_DISK`, eager DAX slab pinning, fallback/error
paths, and read-only/guest boundaries:

**Multi-step state transitions split ownership across lock drops, flush boundaries, or fallback
branches — letting concurrent eviction, revocation, WP faults, transient errors, or optional-field
omissions observe half-committed or freed state.**

| New structural anti-pattern | Concrete manifestation on `e82f848ec` | Wave 5 bugs |
|---|---|---|
| `F_DISK` flushing `disk.blocks`, unprotecting WP pages, and splitting VMAs outside one unified disk-commit & budget owner | Read fault `map_node -> rewrite -> blocks.flush()` committed uncommitted discards (fixed in `866087e68`); `Vm::resize_disk` flushes `disk.blocks` without committing `disk.dirty` (committing discards & zeroing rewritten pages on crash); `Vm::commit_disk` unprotects WP-faulting pages before `Changed::commit` finishes `process_vm_readv`; `Vm::discard_disk` ignores `budget.windows` and splits VMAs past `vm.max_map_count` | 15227 (fixed), 15251, 15264, 15269 |
| Eager DAX slab pinning split across `place()` lock drop and ignored by `revoke()` | `CachedExtent::place_pinned` awaits `place()` before incrementing `table.pins`, letting `evict_least_used` free a staged part's slab and returning a freed `PhysLocation` (`is_free == true`); `CachedExtent::revoke` frees pinned sub-slabs still `mmap`'d by a live eager VM, leaking subsequent allocations' plaintext into that VM | 15260, 15274 |
| Lock-split read-modify-write, broken fallback branches, and transient-error policy mismatch | `Node::setattr_with` computes `kill_suid_sgid` outside the Fxfs object lock and reverts concurrent `chmod(0o600)` to `0o755`; `frame_segment` falls back from `Dir::link` `Unsupported` by writing empty/AES-GCM `packed` bytes under an `Encryption::Sectors` tail; `server::flush_behind` permanently exits on transient `EMFILE` even though board 15015 keeps the cell healthy | 15249, 15265, 15273 |
| Unconditional `.unwrap()` on write-mode-only `OnceLock` from read-only/observability paths | `ObjectManager::init_metadata_reservation` skips setting `metadata_reservation` on read-only mounts, yet `metadata_reservation()` unwraps it — reading `/proc/fs/cladefs/<tag>` or answering `STATS_ASK` panics the guest kernel | 15262 |
| LIFO event replay aliasing concurrent host sockets in `libmachine` TCP stack | `Stack::host_event` replays queued host events LIFO, swapping concurrent host TCP streams and letting failed connects hijack succeeded sockets | 15263 |

---

## How Wave 5 extends Waves 1–4 (not repeated below)

These **7 bugs** strengthen earlier structural designs directly:

| Earlier change | Wave 5 bugs | Exact delta to fold in |
|---|---|---|
| **Wave 1 #3 Untrusted input bounded by types & pre-MAC validation** | **15248**, **15275**, **15276** (3) | **15248**: validate `offset.checked_add(len)` inside `extent_frame::segment::Footer::decode` (before any caller like `Fetcher::located` touches extent ranges, and before MAC verification). **15275**: enforce `spans.len() < MAX_ROOT_SPANS` (`64`) inside `JournalExtentHandle::try_push_stream_span` (`crates/fxfs/src/object_store/journal/bootstrap_handle.rs:351-374`) so crafted journals cannot amplify memory (`unused_tail`) or run `allocator.on_replay_complete` past 64 spans. **15276**: replace the `O(|delta|)` loop in `ChecksumList::mark_referenced` (`crates/fxfs/src/object_store/journal/checksum_list.rs:233-239`) with `O(1)` saturating/checked arithmetic so untrusted `AllocatorMutation::Reference { delta: i64::MAX }` cannot permanently hang guest mount or wrap `Block::shared` to `0`. |
| **Wave 3 #3 & Wave 4 #1 Scoped target-bucket handle & per-bucket ratchet** | **15225**, **15226** (2) | **15225**: pass the target cell's resolved storage version (`bucket.storage_for(cell)`) into `local_cell` framing/upload instead of deriving `bucket_layout_format` from the host's home ratchet. **15226**: load the opened bucket's own `formats` gate in `host_cell::bucket_on` instead of stamping the host's home ratchet onto URL-opened buckets. |
| **Wave 3 #1 Transactional prepare-then-commit & conditional rollback** | **15250**, **15270** (2) | **15250**: in `bucket_cell::lifecycle::promote_ephemeral`, only retire the parent clone reference (`refs/<at>/<child>`) when `abandon_promotion` actually rolled the promotion back; if the promoted head is already live, leave the reference intact so `cladefs-gc` never deletes live inherited extents. **15270**: give open `Packing::Own` raw files an opening/generation nonce in their filename (or remove stale `doomed` entries when reopening the same `ExtentId`, or unlink `open_extent_path` synchronously on `free` of an uncommitted opening) so flushing an earlier commit cannot unlink a newly reopened live raw file. |

---

## Ranked Wave 5 structural changes

Ranked by **bug classes deleted per unit of cost**:

| # | Change | Wave 5 bugs eliminated | Bug classes deleted | Cost | Format ratchet |
|---|---|---|---|---|---|
| 1 | Unified `F_DISK` commit/discard/WP-barrier/VMA-budget owner (`DiskState`) | 15227 (fixed), 15251, 15264, 15269 | Partial disk flushes committing uncommitted discards or zeroing dirty pages on crash; post-commit writes leaking into prior commit via early WP unprotect; `vm.max_map_count` exhaustion from `discard_disk` VMA splitting | M | None |
| 2 | Atomic `place_pinned` inside `parts` lock + quarantine-aware `CachedExtent::revoke` | 15260, 15274 | Freed/evicted slabs returned to eager VMs via `list_extent`; cross-extent/cross-tenant plaintext disclosure to live eager VMs after `revoke()` frees pinned sub-slabs | S–M | None |
| 3 | Atomic `SET_KILL_SUID_SGID` in Fxfs, unified `frame_in_place` fallback, and transient-error retry in `flush_behind` | 15249, 15265, 15273 | Privilege/permission TOCTOU reverting concurrent `chmod`; silent segment corruption when `Dir::link` returns `Unsupported`; permanent loss of background flushing after transient `EMFILE` | S | None |
| 4 | Total read-only accessors on `ObjectManager::metadata_reservation` | 15262 | Guest Linux kernel panics on `/proc/fs/cladefs/<tag>` and `STATS_ASK` for read-only mounts | S | None |
| 5 | FIFO event queue & monotonic socket identity in `libmachine::net::stack` | 15263 | Cross-connection TCP stream swaps and failed-connect socket hijacking under concurrent host events | S | None |

---

## 1. Unified `F_DISK` commit, WP-barrier, and VMA-budget owner

**What's wrong now.** Four separate `F_DISK` bugs in `crates/cladefsd/src/memory_backend/handler.rs`
stem from manipulating `disk.blocks`, `disk.dirty`, UFFD WP state, and `budget.windows` independently
across `fault`, `map_node`, `commit_disk`, `discard_disk`, and `resize_disk`:

- **Partial flush bypassing `disk.dirty`**: `Vm::map_node -> rewrite() -> blocks.flush()` on a read
  fault (**15227**, fixed in `866087e68`) and `Vm::resize_disk` (**15269**) flushed `disk.blocks`
  without committing `disk.dirty`, durably committing uncommitted discards and silently turning
  discarded-then-rewritten dirty pages into zeros after a crash.
- **Early WP unprotect racing `Changed::commit`**: `Vm::commit_disk` swaps `disk.dirty` and releases
  the lock before `Changed::commit` finishes `process_vm_readv`; `Vm::fault` immediately unprotects
  WP-faulting pages while `process_vm_readv` is still reading them, silently leaking post-commit
  writes into Commit #1 (**15251**).
- **Unbudgeted VMA splitting**: `Vm::discard_disk` punches holes in `F_DISK` VMAs without consulting
  `budget.windows`, splitting VMAs unboundedly past `vm.max_map_count` (**15264**).

**What changes (single deep-module fix).**
1. Make `disk.blocks.flush()` private to a single `DiskCommit` path that always commits `disk.dirty`
   and `disk.blocks` together under one atomic state transition. `resize_disk` and `map_node` either
   invoke that full commit path or mutate only uncommitted metadata without flushing `disk.blocks`
   (**15269**).
2. Track an active commit-read fence (`committing_pages` / per-commit barrier) in `DiskState`: any WP
   fault on a page currently being read by `Changed::commit`'s `process_vm_readv` waits on that
   commit's read-complete signal (or copies the pre-write page first) before clearing
   `UFFDIO_WRITEPROTECT` (**15251**).
3. Route every VMA-creating or VMA-splitting operation on `F_DISK` — including `discard_disk` —
   through the same `budget.windows` admission/reclaim gate used by `map_node` (**15264**).

---

## 2. Atomic `place_pinned` and quarantine-aware `CachedExtent::revoke`

**What's wrong now.** `CachedExtent` (`crates/cladefs_core/src/cache.rs`) serves two VM modes — UFFD
(which tracks staged slabs via `slab.stage_to(vm)` and quarantines them until `vm.gone()`) and eager
non-UFFD `mmap` (`Filling::Eager`, which uses `place_pinned` + `list_extent`). Two bugs expose
missing invariants on the eager-pin path:

- **Pinning after lock drop (`15274`)**: `CachedExtent::place_pinned` (`cache.rs:2290-2307`) awaits
  `self.place(pages.clone()).await?` first and increments `table.pins[part]` only afterward. While
  suspended on part 1 (`Filling`), relief (`evict_least_used`) sees `pins[0] == 0`, cannot keep a
  staged slab as a home, frees slab 0, and `place_pinned` returns the freed `PhysLocation`
  (`is_free == Some(true)`) to `list_extent`.
- **Revoking pinned slabs mapped by a live eager VM (`15260`)**: `CachedExtent::revoke` frees pinned
  sub-slabs back to the arena while a live eager VM still holds an active `mmap` over those offsets,
  letting the VM read plaintext from whatever extent reuses the sub-slab next.

**What changes.**
1. Fold pinning directly into `CachedExtent::place_inner(pages, pin: bool)` so `table.placements[p]`
   and `table.pins[p]` are incremented **together inside the same `self.parts` lock acquisition**
   before recording each part's `PhysLocation`, protected by a RAII `PlaceGuard` that rolls back both
   counts on cancellation, error, or concurrent revocation (simultaneously closing **15274** and
   Wave 4's cancellation leak **15135**).
2. Bind eager `place_pinned` callers to a `VmProcessId` (calling `slab.stage_to(vm)` when pinning, or
   quarantining pinned slabs in `CachedExtent::revoke` until all pinning `VmProcessId`s exit via
   `vm.gone()`), so `revoke()` can **never** return a slab still `mmap`'d by any live VM process back
   to the arena allocator (**15260**).

---

## 3. Atomic `SET_KILL_SUID_SGID`, unified `frame_in_place` fallback, and `flush_behind` retry parity

**What's wrong now.** Three independent bugs share one pattern: an outer layer performs half a
transition or misclassifies an expected fallback/transient return from its callee:

- `crates/cladefs_fs/src/filesystem.rs:1265-1284` (`Node::setattr_with`): reads `fxfs.attr(ino)`
  outside the Fxfs object lock to clear `S_ISUID`/`S_ISGID`, then sends `SET_MODE` with the stale
  mode bits, reverting a concurrent `chmod(0o600)` back to `0o755` (**15265**).
- `crates/local_cell/src/segments.rs:1984-2047` (`frame_segment`): overwrites `packer` with
  `Packer::in_place(sectors)` (`Encryption::Sectors`) before trying `frame_in_place`; when
  `Dir::link` returns `io::ErrorKind::Unsupported` (`Ok(None)`), the fallback writes empty (when
  `sampled`) or AES-GCM (when `!sampled`) `packed` bytes under the `Encryption::Sectors` tail,
  silently corrupting the segment (**15273**).
- `crates/cladefsd/src/server.rs` (`flush_behind`): treats any `Err` from `LocalCell::flush()` as
  fatal and exits the background flusher loop permanently, even though board 15015 specifically keeps
  the cell healthy and re-queues commits on transient OS errors (`EMFILE`/`ENOSPC`) (**15249**).

**What changes.**
1. Move `SET_KILL_SUID_SGID` into `fxfs_posix::setattr` inside the object transaction lock (matching
   how `SET_KILL_SECURITY_CAP` is already applied atomically) so `cladefs_fs` never computes
   `SET_MODE` from a lockless `attr()` read (**15265**).
2. Share one `frame_in_place_or_copy(dir, raw, path, len, tail)` helper between ephemeral and
   non-ephemeral `frame_segment`: when `frame_in_place` returns `Ok(None)`, copy the raw XTS sectors
   into the fresh framed file before appending the `Encryption::Sectors` tail (never mixing an
   `Encryption::Sectors` tail with `packed`) (**15273**).
3. Have `server::flush_behind` inspect `local_cell::is_transient_io` (or a typed `FlushError::Transient`
   vs `FlushError::Fatal` returned by `LocalCell::flush()`), backing off and retrying on transient
   errors and exiting only on permanent failure or close (**15249**).

---

## 4. Total read-only accessors on `ObjectManager::metadata_reservation`

**What's wrong now.** `ObjectManager::init_metadata_reservation`
(`crates/fxfs/src/object_store/object_manager.rs:1046-1050`) intentionally returns early without
initializing `self.metadata_reservation: OnceLock<Reservation>` when `options().read_only` is true.
However, `ObjectManager::metadata_reservation(&self)` unconditionally calls `.get().unwrap()`, so
reading `/proc/fs/cladefs/<tag>` or servicing host `STATS_ASK` on any read-only mount panics the
guest Linux kernel (**15262**).

**What changes.**
- Expose `try_metadata_reservation(&self) -> Option<&Reservation>` (or a dedicated
  `metadata_reservation_bytes(&self) -> u64` returning `0` when uninitialized) and route all stats,
  `/proc`, and `STATS_ASK` readers through it, reserving panicking access strictly for write-mode
  commit paths (**15262**).

---

## 5. FIFO event queue and monotonic socket identity in `libmachine::net::stack`

**What's wrong now.** `Stack::host_event` (`crates/libmachine/src/net/stack.rs`) replays deferred
host TCP events in LIFO order and matches sockets in a way that allows concurrent connect completions
and failures to swap active TCP streams or let a failed connect hijack a succeeded socket (**15263**).

**What changes.**
- Drain deferred host events in strict FIFO order (`VecDeque`), and tag every host connect/socket
  event with a monotonic `ConnId` allocated on socket creation rather than reusable indices or
  4-tuples alone, dropping stale events for closed/aborted connections cleanly (**15263**).

---

## Format-version & migration impact

**None of the five Wave 5 changes requires a `storage` or `fxfs` format version bump.** All
multi-bucket ratchet fixes (**15225**, **15226**) enforce the existing frozen `storage` ratchet
(`crates/formats/src/gates.rs`), and every other fix tightens in-memory state machines, lock scopes,
pre-MAC/replay validation, or fallback writers with full compatibility across all frozen `formats/`
corpora.
